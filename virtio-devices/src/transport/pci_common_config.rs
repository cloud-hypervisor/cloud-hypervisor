// Copyright 2018 The Chromium OS Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE-BSD-3-Clause file.
//
// Copyright © 2019 Intel Corporation
//
// SPDX-License-Identifier: Apache-2.0 AND BSD-3-Clause

use std::result;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::AtomicU8;
use std::sync::atomic::AtomicU16;
use std::sync::atomic::Ordering;

use log::debug;
use log::error;
use serde::Deserialize;
use serde::Serialize;
use virtio_queue::Queue;
use virtio_queue::QueueT;
use vm_migration::ComponentError;
use vm_migration::Pausable;
use vm_migration::Snapshot;
use vm_migration::Snapshottable;
use vm_virtio::AccessType;
use vm_virtio::VirtioDeviceType;

use super::pci_device::VIRTQ_MSI_NO_VECTOR;
use crate::DEVICE_FEATURES_OK;
use crate::VirtioDevice;

pub const VIRTIO_PCI_COMMON_CONFIG_ID: &str = "virtio_pci_common_config";

pub(super) const VIRTIO_PCI_COMMON_DEVICE_FEATURE_SELECT: u64 = 0x00;
pub(super) const VIRTIO_PCI_COMMON_DEVICE_FEATURE: u64 = 0x04;
pub(super) const VIRTIO_PCI_COMMON_DRIVER_FEATURE_SELECT: u64 = 0x08;
pub(super) const VIRTIO_PCI_COMMON_DRIVER_FEATURE: u64 = 0x0c;
pub(super) const VIRTIO_PCI_COMMON_MSIX_CONFIG: u64 = 0x10;
pub(super) const VIRTIO_PCI_COMMON_NUM_QUEUES: u64 = 0x12;
pub(super) const VIRTIO_PCI_COMMON_DEVICE_STATUS: u64 = 0x14;
pub(super) const VIRTIO_PCI_COMMON_CONFIG_GENERATION: u64 = 0x15;
pub(super) const VIRTIO_PCI_COMMON_QUEUE_SELECT: u64 = 0x16;
pub(super) const VIRTIO_PCI_COMMON_QUEUE_SIZE: u64 = 0x18;
pub(super) const VIRTIO_PCI_COMMON_QUEUE_MSIX_VECTOR: u64 = 0x1a;
pub(super) const VIRTIO_PCI_COMMON_QUEUE_ENABLE: u64 = 0x1c;
pub(super) const VIRTIO_PCI_COMMON_QUEUE_NOTIFY_OFF: u64 = 0x1e;
pub(super) const VIRTIO_PCI_COMMON_QUEUE_DESC_LOW: u64 = 0x20;
pub(super) const VIRTIO_PCI_COMMON_QUEUE_DESC_HIGH: u64 = 0x24;
pub(super) const VIRTIO_PCI_COMMON_QUEUE_AVAIL_LOW: u64 = 0x28;
pub(super) const VIRTIO_PCI_COMMON_QUEUE_AVAIL_HIGH: u64 = 0x2c;
pub(super) const VIRTIO_PCI_COMMON_QUEUE_USED_LOW: u64 = 0x30;
pub(super) const VIRTIO_PCI_COMMON_QUEUE_USED_HIGH: u64 = 0x34;

#[derive(Clone, Serialize, Deserialize)]
pub struct VirtioPciCommonConfigState {
    pub driver_status: u8,
    pub config_generation: u8,
    #[serde(default)]
    pub config_changed: bool,
    pub device_feature_select: u32,
    pub driver_feature_select: u32,
    #[serde(default)]
    pub driver_features: u64,
    pub queue_select: u16,
    pub msix_config: u16,
    pub msix_queues: Vec<u16>,
}

/* The standard layout for the ring is a continuous chunk of memory which
 * looks like this.  We assume num is a power of 2.
 *
 * struct vring
 * {
 *	// The actual descriptors (16 bytes each)
 *	struct vring_desc desc[num];
 *
 *	// A ring of available descriptor heads with free-running index.
 *	__virtio16 avail_flags;
 *	__virtio16 avail_idx;
 *	__virtio16 available[num];
 *	__virtio16 used_event_idx;
 *
 *	// Padding to the next align boundary.
 *	char pad[];
 *
 *	// A ring of used descriptor heads with free-running index.
 *	__virtio16 used_flags;
 *	__virtio16 used_idx;
 *	struct vring_used_elem used[num];
 *	__virtio16 avail_event_idx;
 * };
 * struct vring_desc {
 *	__virtio64 addr;
 *	__virtio32 len;
 *	__virtio16 flags;
 *	__virtio16 next;
 * };
 *
 * struct vring_avail {
 *	__virtio16 flags;
 *	__virtio16 idx;
 *	__virtio16 ring[];
 * };
 *
 * // u32 is used here for ids for padding reasons.
 * struct vring_used_elem {
 *	// Index of start of used descriptor chain.
 *	__virtio32 id;
 *	// Total length of the descriptor chain which was used (written to)
 *	__virtio32 len;
 * };
 *
 * Kernel header used for this reference: include/uapi/linux/virtio_ring.h
 * Virtio Spec: https://docs.oasis-open.org/virtio/virtio/v1.2/csd01/virtio-v1.2-csd01.html
 *
 */
const VRING_DESC_ELEMENT_SIZE: usize = 16;
const VRING_AVAIL_ELEMENT_SIZE: usize = 2;
const VRING_USED_ELEMENT_SIZE: usize = 8;

#[derive(Copy, Clone)]
pub(super) enum VringType {
    Desc,
    Avail,
    Used,
}

pub(super) fn get_vring_size(t: VringType, queue_size: u16) -> u64 {
    let (length_except_ring, element_size) = match t {
        VringType::Desc => (0, VRING_DESC_ELEMENT_SIZE),
        VringType::Avail => (6, VRING_AVAIL_ELEMENT_SIZE),
        VringType::Used => (6, VRING_USED_ELEMENT_SIZE),
    };
    (length_except_ring + element_size * queue_size as usize) as u64
}

/// Contains the data for reading and writing the common configuration structure
/// of a virtio PCI device.
///
/// * Registers:
///
/// ** About the whole device.
///    le32 device_feature_select;     // 0x00 // read-write
///    le32 device_feature;            // 0x04 // read-only for driver
///    le32 driver_feature_select;     // 0x08 // read-write
///    le32 driver_feature;            // 0x0C // read-write
///    le16 msix_config;               // 0x10 // read-write
///    le16 num_queues;                // 0x12 // read-only for driver
///    u8 device_status;               // 0x14 // read-write (driver_status)
///    u8 config_generation;           // 0x15 // read-only for driver
///
/// ** About a specific virtqueue.
///    le16 queue_select;              // 0x16 // read-write
///    le16 queue_size;                // 0x18 // read-write, power of 2, or 0.
///    le16 queue_msix_vector;         // 0x1A // read-write
///    le16 queue_enable;              // 0x1C // read-write (Ready)
///    le16 queue_notify_off;          // 0x1E // read-only for driver
///    le64 queue_desc;                // 0x20 // read-write
///    le64 queue_avail;               // 0x28 // read-write
///    le64 queue_used;                // 0x30 // read-write
pub struct VirtioPciCommonConfig {
    pub device: Arc<Mutex<dyn VirtioDevice>>,
    pub driver_status: Arc<AtomicU8>,
    pub config_generation: Arc<AtomicU8>,
    /// Set when a Config interrupt fires. Cleared on the next read of
    /// the device specific configuration region, which also bumps
    /// config_generation.
    pub config_changed: Arc<AtomicBool>,
    pub device_feature_select: u32,
    pub driver_feature_select: u32,
    /// Last written driver features. A write replaces only the selected
    /// 32-bit half.
    pub driver_features: u64,
    pub queue_select: u16,
    pub msix_config: Arc<AtomicU16>,
    pub msix_queues: Arc<Mutex<Vec<u16>>>,
}

impl VirtioPciCommonConfig {
    pub fn new(
        state: VirtioPciCommonConfigState,
        device: Arc<Mutex<dyn VirtioDevice>>,
    ) -> Self {
        VirtioPciCommonConfig {
            device,
            driver_status: Arc::new(AtomicU8::new(state.driver_status)),
            config_generation: Arc::new(AtomicU8::new(state.config_generation)),
            config_changed: Arc::new(AtomicBool::new(state.config_changed)),
            device_feature_select: state.device_feature_select,
            driver_feature_select: state.driver_feature_select,
            driver_features: state.driver_features,
            queue_select: state.queue_select,
            msix_config: Arc::new(AtomicU16::new(state.msix_config)),
            msix_queues: Arc::new(Mutex::new(state.msix_queues)),
        }
    }

    /// If a Config interrupt has fired since the last device specific
    /// configuration read, increment config_generation and clear the
    /// pending flag.
    pub fn consume_config_change(&self) {
        if self.config_changed.swap(false, Ordering::AcqRel) {
            // Wrap at u8 max is intentional per the virtio spec.
            self.config_generation.fetch_add(1, Ordering::Release);
        }
    }

    fn state(&self) -> VirtioPciCommonConfigState {
        VirtioPciCommonConfigState {
            driver_status: self.driver_status.load(Ordering::Acquire),
            config_generation: self.config_generation.load(Ordering::Acquire),
            config_changed: self.config_changed.load(Ordering::Acquire),
            device_feature_select: self.device_feature_select,
            driver_feature_select: self.driver_feature_select,
            driver_features: self.driver_features,
            queue_select: self.queue_select,
            msix_config: self.msix_config.load(Ordering::Acquire),
            msix_queues: self.msix_queues.lock().unwrap().clone(),
        }
    }

    /// Returns the common configuration to its power-on state. Per the virtio
    /// spec a device reset must restore the values that a fresh driver would
    /// observe.
    pub fn reset(&mut self) {
        self.driver_status.store(0, Ordering::Release);
        self.config_changed.store(false, Ordering::Release);
        self.device_feature_select = 0;
        self.driver_feature_select = 0;
        self.driver_features = 0;
        self.queue_select = 0;
        self.msix_config
            .store(VIRTQ_MSI_NO_VECTOR, Ordering::Release);
        self.msix_queues.lock().unwrap().fill(VIRTQ_MSI_NO_VECTOR);
    }

    pub fn read(&mut self, offset: u64, data: &mut [u8], queues: &[Queue]) {
        assert!(data.len() <= 8);

        match data.len() {
            1 => {
                let v = self.read_common_config_byte(offset);
                data[0] = v;
            }
            2 => {
                let v = self.read_common_config_word(offset, queues);
                data.copy_from_slice(&v.to_le_bytes());
            }
            4 => {
                let v = self.read_common_config_dword(offset);
                data.copy_from_slice(&v.to_le_bytes());
            }
            8 => {
                let v = self.read_common_config_qword(offset);
                data.copy_from_slice(&v.to_le_bytes());
            }
            _ => debug!(
                "invalid data length for virtio read: len {}",
                data.len()
            ),
        }
    }

    pub fn write(&mut self, offset: u64, data: &[u8], queues: &mut [Queue]) {
        assert!(data.len() <= 8);

        match data.len() {
            1 => self.write_common_config_byte(offset, data[0]),
            2 => self.write_common_config_word(
                offset,
                u16::from_le_bytes(
                    *data.as_array().expect("data should be 2 bytes"),
                ),
                queues,
            ),
            4 => {
                self.write_common_config_dword(
                    offset,
                    u32::from_le_bytes(
                        *data.as_array().expect("data should be 4 bytes"),
                    ),
                    queues,
                );
            }
            8 => self.write_common_config_qword(
                offset,
                u64::from_le_bytes(
                    *data.as_array().expect("data should be 8 bytes"),
                ),
                queues,
            ),
            _ => debug!(
                "invalid data length for virtio write: len {}",
                data.len()
            ),
        }
    }

    fn read_common_config_byte(&self, offset: u64) -> u8 {
        debug!("read_common_config_byte: offset 0x{offset:x}");
        // The driver is only allowed to do aligned, properly sized access.
        match offset {
            VIRTIO_PCI_COMMON_DEVICE_STATUS => {
                self.driver_status.load(Ordering::Acquire)
            }
            VIRTIO_PCI_COMMON_CONFIG_GENERATION => {
                self.config_generation.load(Ordering::Acquire)
            }
            _ => {
                debug!("invalid virtio config byte read: 0x{offset:x}");
                0
            }
        }
    }

    fn write_common_config_byte(&mut self, offset: u64, value: u8) {
        debug!("write_common_config_byte: offset 0x{offset:x}");
        match offset {
            VIRTIO_PCI_COMMON_DEVICE_STATUS => {
                let mut status = value;
                if status & DEVICE_FEATURES_OK as u8 != 0 {
                    let device = self.device.lock().unwrap();
                    if let Err(e) = device.check_features() {
                        debug!(
                            "Rejecting FEATURES_OK for {}: {e}",
                            VirtioDeviceType::from(device.device_type())
                        );
                        status &= !(DEVICE_FEATURES_OK as u8);
                    }
                }
                self.driver_status.store(status, Ordering::Release);
            }
            _ => {
                debug!("invalid virtio config byte write: 0x{offset:x}");
            }
        }
    }

    fn read_common_config_word(&self, offset: u64, queues: &[Queue]) -> u16 {
        debug!("read_common_config_word: offset 0x{offset:x}");
        match offset {
            VIRTIO_PCI_COMMON_MSIX_CONFIG => {
                self.msix_config.load(Ordering::Acquire)
            }
            VIRTIO_PCI_COMMON_NUM_QUEUES => queues.len() as u16,
            VIRTIO_PCI_COMMON_QUEUE_SELECT => self.queue_select,
            VIRTIO_PCI_COMMON_QUEUE_SIZE => {
                self.with_queue(queues, |q| q.size()).unwrap_or(0)
            }
            VIRTIO_PCI_COMMON_QUEUE_MSIX_VECTOR => self
                .msix_queues
                .lock()
                .unwrap()
                .get(usize::from(self.queue_select))
                .copied()
                .unwrap_or(VIRTQ_MSI_NO_VECTOR),
            VIRTIO_PCI_COMMON_QUEUE_ENABLE => u16::from(
                self.with_queue(queues, |q| q.ready()).unwrap_or(false),
            ),
            VIRTIO_PCI_COMMON_QUEUE_NOTIFY_OFF => self.queue_select,
            _ => {
                debug!("invalid virtio register word read: 0x{offset:x}");
                0
            }
        }
    }

    fn write_common_config_word(
        &mut self,
        offset: u64,
        value: u16,
        queues: &mut [Queue],
    ) {
        debug!("write_common_config_word: offset 0x{offset:x}");
        match offset {
            VIRTIO_PCI_COMMON_MSIX_CONFIG => {
                self.msix_config.store(value, Ordering::Release)
            }
            VIRTIO_PCI_COMMON_QUEUE_SELECT => self.queue_select = value,
            VIRTIO_PCI_COMMON_QUEUE_SIZE => {
                self.with_queue_mut(queues, |q| q.set_size(value))
            }
            VIRTIO_PCI_COMMON_QUEUE_MSIX_VECTOR => {
                if let Some(entry) = self
                    .msix_queues
                    .lock()
                    .unwrap()
                    .get_mut(usize::from(self.queue_select))
                {
                    *entry = value;
                }
            }
            VIRTIO_PCI_COMMON_QUEUE_ENABLE => {
                self.with_queue_mut(queues, |q| {
                    let ready = value == 1;
                    // Virtio 1.4, 3.1.1: negotiate features before setting up
                    // queues.
                    if ready
                        && self.driver_status.load(Ordering::Acquire)
                            & DEVICE_FEATURES_OK as u8
                            == 0
                    {
                        debug!(
                            "Cannot enable virtqueue before feature negotiation"
                        );
                        return;
                    }
                    let access_platform = if ready {
                        self.device.lock().unwrap().access_platform()
                    } else {
                        None
                    };
                    if let Some(access_platform) = access_platform {
                        let desc_table = match access_platform.translate_gva(
                            q.desc_table(),
                            get_vring_size(VringType::Desc, q.size()),
                            AccessType::Read,
                        ) {
                            Ok(addr) => addr,
                            Err(e) => {
                                error!(
                                    "Failed to translate desc_table GVA: {e}"
                                );
                                return;
                            }
                        };
                        let avail_ring = match access_platform.translate_gva(
                            q.avail_ring(),
                            get_vring_size(VringType::Avail, q.size()),
                            AccessType::Read,
                        ) {
                            Ok(addr) => addr,
                            Err(e) => {
                                error!(
                                    "Failed to translate avail_ring GVA: {e}"
                                );
                                return;
                            }
                        };
                        let used_ring = match access_platform.translate_gva(
                            q.used_ring(),
                            get_vring_size(VringType::Used, q.size()),
                            AccessType::Write,
                        ) {
                            Ok(addr) => addr,
                            Err(e) => {
                                error!(
                                    "Failed to translate used_ring GVA: {e}"
                                );
                                return;
                            }
                        };
                        q.set_desc_table_address(
                            Some((desc_table & 0xffff_ffff) as u32),
                            Some((desc_table >> 32) as u32),
                        );
                        q.set_avail_ring_address(
                            Some((avail_ring & 0xffff_ffff) as u32),
                            Some((avail_ring >> 32) as u32),
                        );
                        q.set_used_ring_address(
                            Some((used_ring & 0xffff_ffff) as u32),
                            Some((used_ring >> 32) as u32),
                        );
                    }
                    q.set_ready(ready);
                })
            }
            _ => {
                debug!("invalid virtio register word write: 0x{offset:x}");
            }
        }
    }

    fn read_common_config_dword(&self, offset: u64) -> u32 {
        debug!("read_common_config_dword: offset 0x{offset:x}");
        match offset {
            VIRTIO_PCI_COMMON_DEVICE_FEATURE_SELECT => {
                self.device_feature_select
            }
            VIRTIO_PCI_COMMON_DEVICE_FEATURE => {
                let locked_device = self.device.lock().unwrap();
                if self.device_feature_select < 2 {
                    (locked_device.features()
                        >> (self.device_feature_select * 32))
                        as u32
                } else {
                    0
                }
            }
            VIRTIO_PCI_COMMON_DRIVER_FEATURE_SELECT => {
                self.driver_feature_select
            }
            _ => {
                debug!("invalid virtio register dword read: 0x{offset:x}");
                0
            }
        }
    }

    fn write_common_config_dword(
        &mut self,
        offset: u64,
        value: u32,
        queues: &mut [Queue],
    ) {
        debug!("write_common_config_dword: offset 0x{offset:x}");

        match offset {
            VIRTIO_PCI_COMMON_DEVICE_FEATURE_SELECT => {
                self.device_feature_select = value
            }
            VIRTIO_PCI_COMMON_DRIVER_FEATURE_SELECT => {
                self.driver_feature_select = value
            }
            VIRTIO_PCI_COMMON_DRIVER_FEATURE => {
                // Virtio 1.4, 3.1.1: features are fixed once FEATURES_OK is
                // set. Enabled queues were set up for the features accepted
                // at that point and stay enabled until reset, even if the
                // driver clears FEATURES_OK again.
                if self.driver_status.load(Ordering::Acquire)
                    & DEVICE_FEATURES_OK as u8
                    != 0
                    || queues.iter().any(|q| q.ready())
                {
                    debug!(
                        "Cannot change driver features after feature negotiation"
                    );
                    return;
                }
                if self.driver_feature_select < 2 {
                    let shift = self.driver_feature_select * 32;
                    let remaining_half =
                        self.driver_features & !(0xffff_ffff << shift);
                    self.driver_features =
                        remaining_half | (u64::from(value) << shift);
                    self.device
                        .lock()
                        .unwrap()
                        .ack_features(self.driver_features);
                } else if value != 0 {
                    debug!(
                        "Ignoring driver features above bit 63: select {}, value 0x{value:x}",
                        self.driver_feature_select
                    );
                }
            }
            VIRTIO_PCI_COMMON_QUEUE_DESC_LOW => {
                self.with_queue_mut(queues, |q| {
                    q.set_desc_table_address(Some(value), None)
                });
            }
            VIRTIO_PCI_COMMON_QUEUE_DESC_HIGH => {
                self.with_queue_mut(queues, |q| {
                    q.set_desc_table_address(None, Some(value))
                });
            }
            VIRTIO_PCI_COMMON_QUEUE_AVAIL_LOW => {
                self.with_queue_mut(queues, |q| {
                    q.set_avail_ring_address(Some(value), None)
                });
            }
            VIRTIO_PCI_COMMON_QUEUE_AVAIL_HIGH => {
                self.with_queue_mut(queues, |q| {
                    q.set_avail_ring_address(None, Some(value))
                });
            }
            VIRTIO_PCI_COMMON_QUEUE_USED_LOW => {
                self.with_queue_mut(queues, |q| {
                    q.set_used_ring_address(Some(value), None)
                });
            }
            VIRTIO_PCI_COMMON_QUEUE_USED_HIGH => {
                self.with_queue_mut(queues, |q| {
                    q.set_used_ring_address(None, Some(value))
                });
            }
            _ => {
                debug!("invalid virtio register dword write: 0x{offset:x}");
            }
        }
    }

    fn read_common_config_qword(&self, _offset: u64) -> u64 {
        debug!("read_common_config_qword: offset 0x{_offset:x}");
        0 // Assume the guest has no reason to read write-only registers.
    }

    fn write_common_config_qword(
        &mut self,
        offset: u64,
        value: u64,
        queues: &mut [Queue],
    ) {
        debug!("write_common_config_qword: offset 0x{offset:x}");

        let low = Some((value & 0xffff_ffff) as u32);
        let high = Some((value >> 32) as u32);

        match offset {
            VIRTIO_PCI_COMMON_QUEUE_DESC_LOW => {
                self.with_queue_mut(queues, |q| {
                    q.set_desc_table_address(low, high)
                });
            }
            VIRTIO_PCI_COMMON_QUEUE_AVAIL_LOW => {
                self.with_queue_mut(queues, |q| {
                    q.set_avail_ring_address(low, high)
                });
            }
            VIRTIO_PCI_COMMON_QUEUE_USED_LOW => {
                self.with_queue_mut(queues, |q| {
                    q.set_used_ring_address(low, high)
                });
            }
            _ => {
                debug!("invalid virtio register qword write: 0x{offset:x}");
            }
        }
    }

    fn with_queue<U, F>(&self, queues: &[Queue], f: F) -> Option<U>
    where
        F: FnOnce(&Queue) -> U,
    {
        queues.get(self.queue_select as usize).map(f)
    }

    fn with_queue_mut<F: FnOnce(&mut Queue)>(
        &self,
        queues: &mut [Queue],
        f: F,
    ) {
        if let Some(queue) = queues.get_mut(self.queue_select as usize) {
            // PCI queues cannot be disabled or reconfigured without a reset
            // (virtio 1.4, 4.1.4.3.2).
            if queue.ready() {
                debug!("Cannot change enabled virtqueue {}", self.queue_select);
                return;
            }
            f(queue);
        }
    }
}

impl Pausable for VirtioPciCommonConfig {}

impl Snapshottable for VirtioPciCommonConfig {
    fn id(&self) -> String {
        String::from(VIRTIO_PCI_COMMON_CONFIG_ID)
    }

    fn snapshot(&mut self) -> result::Result<Snapshot, ComponentError> {
        Snapshot::new_from_state(&self.state())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ActivateResult;
    use crate::ActivationContext;
    use crate::DEVICE_ACKNOWLEDGE;
    use crate::DEVICE_DRIVER;

    struct DummyDevice(u32);
    const QUEUE_SIZE: u16 = 256;
    const QUEUE_SIZES: &[u16] = &[QUEUE_SIZE];
    const DUMMY_FEATURES: u64 = 0x5555_aaaa;
    impl VirtioDevice for DummyDevice {
        fn device_type(&self) -> u32 {
            self.0
        }
        fn queue_max_sizes(&self) -> &[u16] {
            QUEUE_SIZES
        }
        fn activate(&mut self, _context: ActivationContext) -> ActivateResult {
            Ok(())
        }

        fn features(&self) -> u64 {
            DUMMY_FEATURES
        }

        fn ack_features(&mut self, _value: u64) {}

        fn read_config(&self, _offset: u64, _data: &mut [u8]) {}

        fn write_config(&mut self, _offset: u64, _data: &[u8]) {}
    }

    #[test]
    fn write_base_regs() {
        let dev: Arc<Mutex<dyn VirtioDevice>> =
            Arc::new(Mutex::new(DummyDevice(0)));
        let mut regs = VirtioPciCommonConfig {
            device: Arc::clone(&dev),
            driver_status: Arc::new(AtomicU8::new(0xaa)),
            config_generation: Arc::new(AtomicU8::new(0x55)),
            config_changed: Arc::new(AtomicBool::new(false)),
            device_feature_select: 0x0,
            driver_feature_select: 0x0,
            driver_features: 0,
            queue_select: 0xff,
            msix_config: Arc::new(AtomicU16::new(0)),
            msix_queues: Arc::new(Mutex::new(vec![0; 3])),
        };

        let mut queues = Vec::new();

        // Can set all bits of driver_status.
        regs.write(VIRTIO_PCI_COMMON_DEVICE_STATUS, &[0x55], &mut queues);
        let mut read_back = vec![0x00];
        regs.read(VIRTIO_PCI_COMMON_DEVICE_STATUS, &mut read_back, &queues);
        assert_eq!(read_back[0], 0x55);

        // The config generation register is read only.
        regs.write(VIRTIO_PCI_COMMON_CONFIG_GENERATION, &[0xaa], &mut queues);
        let mut read_back = vec![0x00];
        regs.read(VIRTIO_PCI_COMMON_CONFIG_GENERATION, &mut read_back, &queues);
        assert_eq!(read_back[0], 0x55);

        // Device features is read-only and passed through from the device.
        regs.write(
            VIRTIO_PCI_COMMON_DEVICE_FEATURE,
            &[0, 0, 0, 0],
            &mut queues,
        );
        let mut read_back = [0; 4];
        regs.read(VIRTIO_PCI_COMMON_DEVICE_FEATURE, &mut read_back, &queues);
        assert_eq!(u32::from_le_bytes(read_back), DUMMY_FEATURES as u32);

        // Feature select registers are read/write.
        regs.write(
            VIRTIO_PCI_COMMON_DEVICE_FEATURE_SELECT,
            &[1, 2, 3, 4],
            &mut queues,
        );
        let mut read_back = [0; 4];
        regs.read(
            VIRTIO_PCI_COMMON_DEVICE_FEATURE_SELECT,
            &mut read_back,
            &queues,
        );
        assert_eq!(u32::from_le_bytes(read_back), 0x0403_0201);
        regs.write(
            VIRTIO_PCI_COMMON_DRIVER_FEATURE_SELECT,
            &[1, 2, 3, 4],
            &mut queues,
        );
        let mut read_back = [0; 4];
        regs.read(
            VIRTIO_PCI_COMMON_DRIVER_FEATURE_SELECT,
            &mut read_back,
            &queues,
        );
        assert_eq!(u32::from_le_bytes(read_back), 0x0403_0201);

        // 'queue_select' can be read and written.
        regs.write(VIRTIO_PCI_COMMON_QUEUE_SELECT, &[0xaa, 0x55], &mut queues);
        let mut read_back = vec![0x00, 0x00];
        regs.read(VIRTIO_PCI_COMMON_QUEUE_SELECT, &mut read_back, &queues);
        assert_eq!(read_back[0], 0xaa);
        assert_eq!(read_back[1], 0x55);
    }

    #[test]
    fn oob_queue_select_does_not_panic() {
        let dev: Arc<Mutex<dyn VirtioDevice>> =
            Arc::new(Mutex::new(DummyDevice(0)));
        let mut regs = VirtioPciCommonConfig {
            device: Arc::clone(&dev),
            driver_status: Arc::new(AtomicU8::new(0)),
            config_generation: Arc::new(AtomicU8::new(0)),
            config_changed: Arc::new(AtomicBool::new(false)),
            device_feature_select: 0,
            driver_feature_select: 0,
            driver_features: 0,
            queue_select: 0,
            msix_config: Arc::new(AtomicU16::new(0)),
            msix_queues: Arc::new(Mutex::new(vec![0; 1])),
        };

        let mut queues = vec![Queue::new(256).unwrap()];

        // Set queue_select to an out-of-bounds value.
        regs.write(VIRTIO_PCI_COMMON_QUEUE_SELECT, &[0xFF, 0xFF], &mut queues);

        // Read queue_msix_vector — must not panic, should return
        // VIRTQ_MSI_NO_VECTOR.
        let mut read_back = [0x00, 0x00];
        regs.read(VIRTIO_PCI_COMMON_QUEUE_MSIX_VECTOR, &mut read_back, &queues);
        assert_eq!(u16::from_le_bytes(read_back), VIRTQ_MSI_NO_VECTOR);

        // Write queue_msix_vector — must not panic.
        regs.write(
            VIRTIO_PCI_COMMON_QUEUE_MSIX_VECTOR,
            &[0xAB, 0xCD],
            &mut queues,
        );
    }

    #[test]
    fn reset_returns_initial_state() {
        let dev: Arc<Mutex<dyn VirtioDevice>> =
            Arc::new(Mutex::new(DummyDevice(0)));
        let mut regs = VirtioPciCommonConfig {
            device: dev,
            driver_status: Arc::new(AtomicU8::new(0x55)),
            config_generation: Arc::new(AtomicU8::new(0xab)),
            config_changed: Arc::new(AtomicBool::new(true)),
            device_feature_select: 1,
            driver_feature_select: 1,
            driver_features: 0,
            queue_select: 7,
            msix_config: Arc::new(AtomicU16::new(3)),
            msix_queues: Arc::new(Mutex::new(vec![1, 2, 3])),
        };

        regs.reset();

        assert_eq!(regs.driver_status.load(Ordering::Acquire), 0);
        assert_eq!(regs.config_generation.load(Ordering::Acquire), 0xab); // unchanged across reset
        assert!(!regs.config_changed.load(Ordering::Acquire));
        assert_eq!(regs.device_feature_select, 0);
        assert_eq!(regs.driver_feature_select, 0);
        assert_eq!(regs.queue_select, 0);
        assert_eq!(
            regs.msix_config.load(Ordering::Acquire),
            VIRTQ_MSI_NO_VECTOR
        );
        assert!(
            regs.msix_queues
                .lock()
                .unwrap()
                .iter()
                .all(|v| *v == VIRTQ_MSI_NO_VECTOR)
        );
    }

    fn make_regs(config_generation: u8) -> VirtioPciCommonConfig {
        let dev: Arc<Mutex<dyn VirtioDevice>> =
            Arc::new(Mutex::new(DummyDevice(0)));
        VirtioPciCommonConfig {
            device: dev,
            driver_status: Arc::new(AtomicU8::new(0)),
            config_generation: Arc::new(AtomicU8::new(config_generation)),
            config_changed: Arc::new(AtomicBool::new(false)),
            device_feature_select: 0,
            driver_feature_select: 0,
            driver_features: 0,
            queue_select: 0,
            msix_config: Arc::new(AtomicU16::new(0)),
            msix_queues: Arc::new(Mutex::new(vec![0; 1])),
        }
    }

    #[test]
    fn restore_preserves_pending_config_change() {
        let mut regs = make_regs(0x10);
        regs.config_changed.store(true, Ordering::Release);
        let state = regs.snapshot().unwrap().to_state().unwrap();
        let restored =
            VirtioPciCommonConfig::new(state, Arc::clone(&regs.device));

        restored.consume_config_change();
        assert_eq!(restored.config_generation.load(Ordering::Acquire), 0x11);
        restored.consume_config_change();
        assert_eq!(restored.config_generation.load(Ordering::Acquire), 0x11);
    }

    #[test]
    fn consume_config_change_bumps_when_flag_set() {
        let regs = make_regs(0x10);
        regs.config_changed.store(true, Ordering::Release);
        regs.consume_config_change();
        assert_eq!(regs.config_generation.load(Ordering::Acquire), 0x11);
        assert!(!regs.config_changed.load(Ordering::Acquire));
    }

    #[test]
    fn consume_config_change_is_noop_when_flag_clear() {
        let regs = make_regs(0x10);
        regs.consume_config_change();
        assert_eq!(regs.config_generation.load(Ordering::Acquire), 0x10);
        assert!(!regs.config_changed.load(Ordering::Acquire));
    }

    #[test]
    fn consume_config_change_coalesces_multiple_sets() {
        let regs = make_regs(0x10);
        regs.config_changed.store(true, Ordering::Release);
        regs.config_changed.store(true, Ordering::Release);
        regs.config_changed.store(true, Ordering::Release);
        regs.consume_config_change();
        assert_eq!(regs.config_generation.load(Ordering::Acquire), 0x11);
        regs.consume_config_change();
        assert_eq!(regs.config_generation.load(Ordering::Acquire), 0x11);
    }

    #[test]
    fn consume_config_change_wraps_at_u8_max() {
        let regs = make_regs(0xff);
        regs.config_changed.store(true, Ordering::Release);
        regs.consume_config_change();
        assert_eq!(regs.config_generation.load(Ordering::Acquire), 0x00);
    }

    #[test]
    fn queue_enable_requires_features_ok() {
        let mut regs = make_regs(0);
        let mut queues = vec![Queue::new(QUEUE_SIZE).unwrap()];

        regs.write(
            VIRTIO_PCI_COMMON_QUEUE_ENABLE,
            &1u16.to_le_bytes(),
            &mut queues,
        );
        assert!(!queues[0].ready());

        regs.driver_status
            .store(DEVICE_FEATURES_OK as u8, Ordering::Release);
        for value in [0u16, 2, u16::MAX] {
            regs.write(
                VIRTIO_PCI_COMMON_QUEUE_ENABLE,
                &value.to_le_bytes(),
                &mut queues,
            );
            assert!(!queues[0].ready());
        }
        regs.write(
            VIRTIO_PCI_COMMON_QUEUE_ENABLE,
            &1u16.to_le_bytes(),
            &mut queues,
        );
        assert!(queues[0].ready());
    }

    #[test]
    fn enabled_queue_configuration_is_immutable() {
        let mut regs = make_regs(0);
        regs.driver_status
            .store(DEVICE_FEATURES_OK as u8, Ordering::Release);
        let mut queues = vec![Queue::new(QUEUE_SIZE).unwrap()];
        let addresses = [0x1000u64, 0x2000, 0x3000];

        regs.write(
            VIRTIO_PCI_COMMON_QUEUE_SIZE,
            &8u16.to_le_bytes(),
            &mut queues,
        );
        for (offset, address) in [
            VIRTIO_PCI_COMMON_QUEUE_DESC_LOW,
            VIRTIO_PCI_COMMON_QUEUE_AVAIL_LOW,
            VIRTIO_PCI_COMMON_QUEUE_USED_LOW,
        ]
        .into_iter()
        .zip(addresses)
        {
            regs.write(offset, &address.to_le_bytes(), &mut queues);
        }
        regs.write(
            VIRTIO_PCI_COMMON_QUEUE_ENABLE,
            &1u16.to_le_bytes(),
            &mut queues,
        );
        assert!(queues[0].ready());

        regs.write(
            VIRTIO_PCI_COMMON_QUEUE_SIZE,
            &16u16.to_le_bytes(),
            &mut queues,
        );
        for offset in [
            VIRTIO_PCI_COMMON_QUEUE_DESC_LOW,
            VIRTIO_PCI_COMMON_QUEUE_AVAIL_LOW,
            VIRTIO_PCI_COMMON_QUEUE_USED_LOW,
        ] {
            regs.write(offset, &u64::MAX.to_le_bytes(), &mut queues);
        }
        regs.write(
            VIRTIO_PCI_COMMON_QUEUE_ENABLE,
            &0u16.to_le_bytes(),
            &mut queues,
        );

        assert!(queues[0].ready());
        assert_eq!(queues[0].size(), 8);
        assert_eq!(
            [
                queues[0].desc_table(),
                queues[0].avail_ring(),
                queues[0].used_ring()
            ],
            addresses
        );
    }

    struct FeatureDevice(u64);

    impl VirtioDevice for FeatureDevice {
        fn device_type(&self) -> u32 {
            0
        }
        fn queue_max_sizes(&self) -> &[u16] {
            QUEUE_SIZES
        }
        fn activate(&mut self, _context: ActivationContext) -> ActivateResult {
            Ok(())
        }
        fn ack_features(&mut self, value: u64) {
            self.0 = value;
        }
    }

    #[test]
    fn driver_feature_writes_replace_earlier_values() {
        let device = Arc::new(Mutex::new(FeatureDevice(0)));
        let mut regs = make_regs(0);
        regs.device = Arc::clone(&device) as Arc<Mutex<dyn VirtioDevice>>;
        let mut queues = vec![Queue::new(QUEUE_SIZE).unwrap()];

        // A driver may write its features again with fewer bits before
        // FEATURES_OK, as FreeBSD's vtnet does with hw.vtnet.lro_disable=0.
        // Only the last write counts.
        regs.write(
            VIRTIO_PCI_COMMON_DRIVER_FEATURE,
            &0b11u32.to_le_bytes(),
            &mut queues,
        );
        regs.write(
            VIRTIO_PCI_COMMON_DRIVER_FEATURE_SELECT,
            &1u32.to_le_bytes(),
            &mut queues,
        );
        regs.write(
            VIRTIO_PCI_COMMON_DRIVER_FEATURE,
            &1u32.to_le_bytes(),
            &mut queues,
        );
        regs.write(
            VIRTIO_PCI_COMMON_DRIVER_FEATURE_SELECT,
            &0u32.to_le_bytes(),
            &mut queues,
        );
        regs.write(
            VIRTIO_PCI_COMMON_DRIVER_FEATURE,
            &0b10u32.to_le_bytes(),
            &mut queues,
        );
        assert_eq!(device.lock().unwrap().0, (1 << 32) | 0b10);

        // After a reset, the next negotiation starts from no features, as
        // OpenBSD's vio needs when it negotiates again without TSO.
        regs.reset();
        regs.write(
            VIRTIO_PCI_COMMON_DRIVER_FEATURE,
            &0b100u32.to_le_bytes(),
            &mut queues,
        );
        assert_eq!(device.lock().unwrap().0, 0b100);
    }

    #[test]
    fn driver_features_are_fixed_after_negotiation() {
        let device = Arc::new(Mutex::new(FeatureDevice(0)));
        let mut regs = make_regs(0);
        regs.device = Arc::clone(&device) as Arc<Mutex<dyn VirtioDevice>>;
        let mut queues = vec![Queue::new(QUEUE_SIZE).unwrap()];
        let status = (DEVICE_ACKNOWLEDGE | DEVICE_DRIVER) as u8;

        regs.write(VIRTIO_PCI_COMMON_DEVICE_STATUS, &[status], &mut queues);
        regs.write(
            VIRTIO_PCI_COMMON_DRIVER_FEATURE,
            &1u32.to_le_bytes(),
            &mut queues,
        );
        regs.write(
            VIRTIO_PCI_COMMON_DEVICE_STATUS,
            &[status | DEVICE_FEATURES_OK as u8],
            &mut queues,
        );
        regs.write(
            VIRTIO_PCI_COMMON_DRIVER_FEATURE,
            &2u32.to_le_bytes(),
            &mut queues,
        );
        assert_eq!(device.lock().unwrap().0, 1);

        regs.write(
            VIRTIO_PCI_COMMON_QUEUE_ENABLE,
            &1u16.to_le_bytes(),
            &mut queues,
        );
        regs.write(VIRTIO_PCI_COMMON_DEVICE_STATUS, &[status], &mut queues);
        regs.write(
            VIRTIO_PCI_COMMON_DRIVER_FEATURE,
            &2u32.to_le_bytes(),
            &mut queues,
        );
        assert_eq!(device.lock().unwrap().0, 1);
    }

    #[test]
    fn features_ok_is_cleared_when_check_features_fails() {
        use crate::FeatureError;
        use crate::FeatureResult;

        struct ValidatingDevice {
            acked: u64,
        }
        impl VirtioDevice for ValidatingDevice {
            fn device_type(&self) -> u32 {
                0
            }
            fn queue_max_sizes(&self) -> &[u16] {
                QUEUE_SIZES
            }
            fn activate(
                &mut self,
                _context: ActivationContext,
            ) -> ActivateResult {
                Ok(())
            }
            fn ack_features(&mut self, value: u64) {
                self.acked = value;
            }
            fn check_features(&self) -> FeatureResult {
                if (self.acked & 0b10) != 0 && (self.acked & 0b01) == 0 {
                    return Err(FeatureError::AccessPlatformNotAcknowledged);
                }
                Ok(())
            }
        }

        let device = Arc::new(Mutex::new(ValidatingDevice { acked: 0 }));
        let mut regs = make_regs(0);
        regs.device = Arc::clone(&device) as Arc<Mutex<dyn VirtioDevice>>;
        let mut queues = vec![Queue::new(QUEUE_SIZE).unwrap()];
        let base_status = (DEVICE_ACKNOWLEDGE | DEVICE_DRIVER) as u8;

        // Invalid combination (bit 1 without bit 0): transport clears
        // FEATURES_OK.
        regs.write(
            VIRTIO_PCI_COMMON_DEVICE_STATUS,
            &[base_status],
            &mut queues,
        );
        regs.write(
            VIRTIO_PCI_COMMON_DRIVER_FEATURE,
            &0b10u32.to_le_bytes(),
            &mut queues,
        );
        regs.write(
            VIRTIO_PCI_COMMON_DEVICE_STATUS,
            &[base_status | DEVICE_FEATURES_OK as u8],
            &mut queues,
        );
        let mut read_back = [0u8];
        regs.read(VIRTIO_PCI_COMMON_DEVICE_STATUS, &mut read_back, &queues);
        assert_eq!(read_back[0], base_status);

        // Rewriting a valid combination (bits 0 and 1) before retry succeeds.
        regs.write(
            VIRTIO_PCI_COMMON_DRIVER_FEATURE,
            &0b11u32.to_le_bytes(),
            &mut queues,
        );
        regs.write(
            VIRTIO_PCI_COMMON_DEVICE_STATUS,
            &[base_status | DEVICE_FEATURES_OK as u8],
            &mut queues,
        );
        regs.read(VIRTIO_PCI_COMMON_DEVICE_STATUS, &mut read_back, &queues);
        assert_eq!(read_back[0], base_status | DEVICE_FEATURES_OK as u8);
    }
}
