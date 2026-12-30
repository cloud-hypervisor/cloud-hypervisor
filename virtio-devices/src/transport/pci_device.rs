// Copyright 2018 The Chromium OS Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE-BSD-3-Clause file.
//
// Copyright © 2019 Intel Corporation
//
// SPDX-License-Identifier: Apache-2.0 AND BSD-3-Clause

use std::any::Any;
use std::cmp;
use std::io;
use std::ops::Deref;
use std::result;
use std::sync::Arc;
use std::sync::Barrier;
use std::sync::Mutex;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::AtomicU8;
use std::sync::atomic::AtomicU16;
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;

use hypervisor::IoEventAddress;
use libc::EFD_NONBLOCK;
use log::debug;
use log::error;
use log::info;
use log::warn;
use pci::MsixCap;
use pci::MsixConfig;
use pci::PciBarConfiguration;
use pci::PciBarRegionType;
use pci::PciBdf;
use pci::PciCapability;
use pci::PciCapabilityId;
use pci::PciClassCode;
use pci::PciConfiguration;
use pci::PciDevice;
use pci::PciDeviceError;
use pci::PciMassStorageSubclass;
use pci::PciNetworkControllerSubclass;
use pci::PciSubclass;
use pci::UNASSIGNED_BAR_ADDRESS;
use serde::Deserialize;
use serde::Serialize;
use thiserror::Error;
use virtio_queue::Queue;
use virtio_queue::QueueT;
use vm_device::PciBarType;
use vm_device::Resource;
use vm_device::dma_mapping::ExternalDmaMapping;
use vm_device::interrupt::InterruptIndex;
use vm_device::interrupt::InterruptManager;
use vm_device::interrupt::InterruptSourceGroup;
use vm_device::interrupt::MsiIrqGroupConfig;
use vm_memory::GuestAddress;
use vm_memory::GuestAddressSpace;
use vm_migration::ComponentError;
use vm_migration::Migratable;
use vm_migration::Pausable;
use vm_migration::Snapshot;
use vm_migration::Snapshottable;
use vm_virtio::AccessPlatform;
use vmm_sys_util::eventfd::EventFd;
use zerocopy::FromBytes;
use zerocopy::Immutable;
use zerocopy::IntoBytes;
use zerocopy::KnownLayout;
use zerocopy::little_endian::U32 as Le32;

use super::pci_common_config::VIRTIO_PCI_COMMON_MSIX_CONFIG;
use super::pci_common_config::VIRTIO_PCI_COMMON_QUEUE_MSIX_VECTOR;
use super::pci_common_config::VirtioPciCommonConfigState;
use crate::ActivateError;
use crate::ActivateResult;
use crate::ActivationContext;
use crate::DEVICE_ACKNOWLEDGE;
use crate::DEVICE_DRIVER;
use crate::DEVICE_DRIVER_OK;
use crate::DEVICE_FAILED;
use crate::DEVICE_FEATURES_OK;
use crate::DEVICE_INIT;
use crate::GuestMemory;
use crate::VirtioDevice;
use crate::VirtioDeviceType;
use crate::VirtioInterrupt;
use crate::VirtioInterruptType;
use crate::mark_device_needs_reset;
use crate::transport::VIRTIO_PCI_COMMON_CONFIG_ID;
use crate::transport::VirtioPciCommonConfig;

/// Vector value used to disable MSI for a queue.
pub(super) const VIRTQ_MSI_NO_VECTOR: u16 = 0xffff;

enum PciCapabilityType {
    Common = 1,
    Notify = 2,
    Isr = 3,
    Device = 4,
    Pci = 5,
    SharedMemory = 8,
}

// This offset represents the 2 bytes omitted from the VirtioPciCap structure
// as they are already handled through add_capability(). These 2 bytes are the
// fields cap_vndr (1 byte) and cap_next (1 byte) defined in the virtio spec.
const VIRTIO_PCI_CAP_OFFSET: usize = 2;

#[repr(C, packed)]
#[derive(Clone, Copy, Default, FromBytes, Immutable, IntoBytes)]
struct VirtioPciCap {
    cap_len: u8,      // Generic PCI field: capability length
    cfg_type: u8,     // Identifies the structure.
    pci_bar: u8,      // Where to find it.
    id: u8,           // Multiple capabilities of the same type
    padding: [u8; 2], // Pad to full dword.
    offset: Le32,     // Offset within bar.
    length: Le32,     // Length of the structure, in bytes.
}

impl PciCapability for VirtioPciCap {
    fn bytes(&self) -> &[u8] {
        self.as_bytes()
    }

    fn id(&self) -> PciCapabilityId {
        PciCapabilityId::VendorSpecific
    }
}

const VIRTIO_PCI_CAP_LEN_OFFSET: u8 = 2;

impl VirtioPciCap {
    pub(crate) fn new(
        cfg_type: PciCapabilityType,
        pci_bar: u8,
        offset: u32,
        length: u32,
    ) -> Self {
        VirtioPciCap {
            cap_len: (size_of::<VirtioPciCap>() as u8)
                + VIRTIO_PCI_CAP_LEN_OFFSET,
            cfg_type: cfg_type as u8,
            pci_bar,
            id: 0,
            padding: [0; 2],
            offset: Le32::from(offset),
            length: Le32::from(length),
        }
    }
}

#[repr(C, packed)]
#[derive(Clone, Copy, Default, FromBytes, Immutable, IntoBytes)]
struct VirtioPciNotifyCap {
    cap: VirtioPciCap,
    notify_off_multiplier: Le32,
}

impl PciCapability for VirtioPciNotifyCap {
    fn bytes(&self) -> &[u8] {
        self.as_bytes()
    }

    fn id(&self) -> PciCapabilityId {
        PciCapabilityId::VendorSpecific
    }
}

impl VirtioPciNotifyCap {
    pub(crate) fn new(
        cfg_type: PciCapabilityType,
        pci_bar: u8,
        offset: u32,
        length: u32,
        multiplier: Le32,
    ) -> Self {
        VirtioPciNotifyCap {
            cap: VirtioPciCap {
                cap_len: (size_of::<VirtioPciNotifyCap>() as u8)
                    + VIRTIO_PCI_CAP_LEN_OFFSET,
                cfg_type: cfg_type as u8,
                pci_bar,
                id: 0,
                padding: [0; 2],
                offset: Le32::from(offset),
                length: Le32::from(length),
            },
            notify_off_multiplier: multiplier,
        }
    }
}

#[repr(C, packed)]
#[derive(Clone, Copy, Default, FromBytes, Immutable, IntoBytes)]
struct VirtioPciCap64 {
    cap: VirtioPciCap,
    offset_hi: Le32,
    length_hi: Le32,
}

impl PciCapability for VirtioPciCap64 {
    fn bytes(&self) -> &[u8] {
        self.as_bytes()
    }

    fn id(&self) -> PciCapabilityId {
        PciCapabilityId::VendorSpecific
    }
}

impl VirtioPciCap64 {
    pub(crate) fn new(
        cfg_type: PciCapabilityType,
        pci_bar: u8,
        id: u8,
        offset: u64,
        length: u64,
    ) -> Self {
        VirtioPciCap64 {
            cap: VirtioPciCap {
                cap_len: (size_of::<VirtioPciCap64>() as u8)
                    + VIRTIO_PCI_CAP_LEN_OFFSET,
                cfg_type: cfg_type as u8,
                pci_bar,
                id,
                padding: [0; 2],
                offset: Le32::from(offset as u32),
                length: Le32::from(length as u32),
            },
            offset_hi: Le32::from((offset >> 32) as u32),
            length_hi: Le32::from((length >> 32) as u32),
        }
    }
}

#[repr(C, packed)]
#[derive(
    Clone, Copy, Default, FromBytes, Immutable, IntoBytes, KnownLayout,
)]
struct VirtioPciCfgCap {
    cap: VirtioPciCap,
    pci_cfg_data: [u8; 4],
}

impl PciCapability for VirtioPciCfgCap {
    fn bytes(&self) -> &[u8] {
        self.as_bytes()
    }

    fn id(&self) -> PciCapabilityId {
        PciCapabilityId::VendorSpecific
    }
}

impl VirtioPciCfgCap {
    fn new() -> Self {
        VirtioPciCfgCap {
            cap: VirtioPciCap {
                cap_len: (size_of::<VirtioPciCfgCap>() as u8)
                    + VIRTIO_PCI_CAP_LEN_OFFSET,
                cfg_type: PciCapabilityType::Pci as u8,
                pci_bar: 0,
                id: 0,
                padding: [0; 2],
                offset: Le32::from(0),
                length: Le32::from(0),
            },
            ..Default::default()
        }
    }

    /// Return the BAR offset and clamped access length for a PCI CFG cap
    /// indirect BAR access at `window_offset` within `pci_cfg_data`.
    fn bar_access_params(
        &self,
        window_offset: usize,
        data_len: usize,
    ) -> (u64, usize) {
        let bar_offset = u64::from(self.cap.offset.get())
            .saturating_add(window_offset as u64);
        let cap_length = self.cap.length.get() as usize;
        let rem_length = cap_length.saturating_sub(window_offset);
        (bar_offset, cmp::min(rem_length, data_len))
    }
}

#[derive(Clone, Copy, Default)]
struct VirtioPciCfgCapInfo {
    offset: usize,
    cap: VirtioPciCfgCap,
}

#[derive(Copy, Clone)]
pub(super) enum PciVirtioSubclass {
    NonTransitionalBase = 0xff,
}

impl PciSubclass for PciVirtioSubclass {
    fn get_register_value(&self) -> u8 {
        *self as u8
    }
}

/// Max number of virtio queues Cloud Hypervisor supports.
/// This is set by the current size of the notification BAR.
const MAX_QUEUES: u16 = 0x400;

// Automatically compute the position of the next entry in the BAR.
// This handles alignment properly and is much less error-prone than
// manual calculation.
const fn next_bar_addr_align(offset: u64, size: u64, align: u64) -> u64 {
    assert!(align >= 0x2000, "too small alignment for structure in BAR");
    assert!(align.is_power_of_two(), "alignment must be a power of 2");
    (offset + size).next_multiple_of(align)
}
// Same as next_bar_addr_align(), but with the default alignment (8K).
const fn next_bar_addr(offset: u64, size: u64) -> u64 {
    next_bar_addr_align(offset, size, 0x2000)
}

// Allocate one bar for the structs pointed to by the capability structures.
// As per the PCI specification, because the same BAR shares MSI-X and non
// MSI-X structures, it is recommended to use 8KiB alignment for all those
// structures.
const COMMON_CONFIG_BAR_OFFSET: u64 = 0x0000;
const COMMON_CONFIG_SIZE: u64 = 56;
const ISR_CONFIG_BAR_OFFSET: u64 =
    next_bar_addr(COMMON_CONFIG_BAR_OFFSET, COMMON_CONFIG_SIZE);
const ISR_CONFIG_SIZE: u64 = 1;
const ISR_STATUS_CONFIG_BIT: usize = 0x2;
const DEVICE_CONFIG_BAR_OFFSET: u64 =
    next_bar_addr(ISR_CONFIG_BAR_OFFSET, ISR_CONFIG_SIZE);
const DEVICE_CONFIG_SIZE: u64 = 0x1000;
const NOTIFICATION_BAR_OFFSET: u64 =
    next_bar_addr(DEVICE_CONFIG_BAR_OFFSET, DEVICE_CONFIG_SIZE);
const NOTIFICATION_SIZE: u64 = MAX_QUEUES as u64 * NOTIFY_OFF_MULTIPLIER as u64;
const MSIX_TABLE_BAR_OFFSET: u64 =
    next_bar_addr(NOTIFICATION_BAR_OFFSET, NOTIFICATION_SIZE);

// The size is 256KiB because the table can hold up to 2048 entries, with each
// entry being 128 bits (4 DWORDS).
const MSIX_TABLE_SIZE: u64 = 0x40000;
const MSIX_PBA_BAR_OFFSET: u64 =
    next_bar_addr(MSIX_TABLE_BAR_OFFSET, MSIX_TABLE_SIZE);
// The size is 2KiB because the Pending Bit Array has one bit per vector and it
// can support up to 2048 vectors.
const MSIX_PBA_SIZE: u64 = 0x800;
// The BAR size must be a power of 2.
const CAPABILITY_BAR_SIZE: u64 =
    (MSIX_PBA_BAR_OFFSET + MSIX_PBA_SIZE).next_power_of_two();
pub const VIRTIO_CONFIG_BAR_INDEX: usize = 0;
pub const VIRTIO_SHM_BAR_INDEX: usize = 2;

const NOTIFY_OFF_MULTIPLIER: u32 = 4; // A dword per notification address.

const VIRTIO_PCI_VENDOR_ID: u16 = 0x1af4;
const VIRTIO_PCI_DEVICE_ID_BASE: u16 = 0x1040; // Add to device type to get device ID.

#[derive(Serialize, Deserialize)]
struct QueueState {
    max_size: u16,
    size: u16,
    ready: bool,
    desc_table: u64,
    avail_ring: u64,
    used_ring: u64,
}

#[derive(Serialize, Deserialize)]
pub(super) struct VirtioPciDeviceState {
    device_activated: bool,
    queues: Vec<QueueState>,
    interrupt_status: usize,
    cap_pci_cfg_offset: usize,
    cap_pci_cfg: Vec<u8>,
}

pub struct VirtioPciDeviceActivator {
    interrupt: Arc<dyn VirtioInterrupt>,
    memory: Option<GuestMemory>,
    device: Arc<Mutex<dyn VirtioDevice>>,
    device_activated: Arc<AtomicBool>,
    queues: Option<Vec<(u16, Queue, EventFd)>>,
    barrier: Option<Arc<Barrier>>,
    id: String,
    status: Arc<AtomicU8>,
    restoring: bool,
}

impl VirtioPciDeviceActivator {
    pub fn activate(mut self) -> ActivateResult {
        let result = self.device.lock().unwrap().activate(ActivationContext {
            mem: self.memory.take().unwrap(),
            interrupt_cb: Arc::clone(&self.interrupt),
            queues: self.queues.take().unwrap(),
            device_status: Arc::clone(&self.status),
            restoring: self.restoring,
        });

        if let Err(e) = &result {
            mark_device_needs_reset(
                &self.status,
                self.interrupt.as_ref(),
                format_args!("Activating virtio device {} failed", self.id),
                e,
            );
        } else {
            self.device_activated.store(true, Ordering::SeqCst);
        }

        // Release the barrier regardless of outcome. A failing activate()
        // would otherwise deadlock the vCPU that wrote DRIVER_OK.
        if let Some(barrier) = self.barrier.take() {
            info!("{}: Waiting for barrier", self.id);
            barrier.wait();
            info!("{}: Barrier released", self.id);
        }

        result
    }
}

#[derive(Error, Debug)]
pub enum VirtioPciDeviceError {
    #[error("Failed creating eventfd")]
    CreateQueueEventFd(#[source] io::Error),
    #[error("Failed creating MSI interrupt group")]
    CreateMsiInterruptGroup(#[source] io::Error),
    #[error("Failed to get MsixConfigState from Snapshot")]
    RetrieveMsixConfigState(#[source] ComponentError),
    #[error("Failed to get PciConfigurationState from Snapshot")]
    RetrievePciConfigurationState(#[source] ComponentError),
    #[error("Failed to get VirtioPciCommonConfigState from Snapshot")]
    RetrieveCommonConfigState(#[source] ComponentError),
    #[error("Failed to get VirtioPciDeviceState from Snapshot")]
    RetrieveDeviceState(#[source] ComponentError),
    #[error("Failed activating the device")]
    ActivateDevice(#[source] ActivateError),
}
pub(super) type Result<T> = result::Result<T, VirtioPciDeviceError>;

pub struct VirtioPciDevice {
    id: String,

    // PCI configuration registers.
    configuration: PciConfiguration,

    // virtio PCI common configuration
    common_config: VirtioPciCommonConfig,

    // MSI-X config
    msix_config: Arc<Mutex<MsixConfig>>,

    // Number of MSI-X vectors
    msix_num: u16,

    // Virtio device reference and status
    device: Arc<Mutex<dyn VirtioDevice>>,
    device_activated: Arc<AtomicBool>,

    // PCI interrupts.
    interrupt_status: Arc<AtomicUsize>,
    virtio_interrupt: Arc<dyn VirtioInterrupt>,

    // virtio queues
    queues: Vec<Queue>,
    queue_evts: Vec<EventFd>,

    // Guest memory
    memory: GuestMemory,

    // Whether to use 64-bit bar location or 32-bit
    use_64bit_bar: bool,

    // Add a dedicated structure to hold information about the very specific
    // virtio-pci capability VIRTIO_PCI_CAP_PCI_CFG. This is needed to support
    // the legacy/backward compatible mechanism of letting the guest access the
    // other virtio capabilities without mapping the PCI BARs. This can be
    // needed when the guest tries to early access the virtio configuration of
    // a device.
    cap_pci_cfg_info: VirtioPciCfgCapInfo,

    // EventFd to signal on to request activation
    activate_evt: EventFd,

    // Optional DMA handler
    dma_handler: Option<Arc<dyn ExternalDmaMapping>>,

    // Pending activations
    pending_activations: Arc<Mutex<Vec<VirtioPciDeviceActivator>>>,

    bdf: PciBdf,
}

impl VirtioPciDevice {
    /// Constructs a new PCI transport for the given virtio device.
    #[expect(clippy::too_many_arguments)]
    pub fn new(
        id: String,
        memory: GuestMemory,
        device: Arc<Mutex<dyn VirtioDevice>>,
        access_platform: Option<&Arc<dyn AccessPlatform>>,
        interrupt_manager: &dyn InterruptManager<
            GroupConfig = MsiIrqGroupConfig,
        >,
        bdf: PciBdf,
        activate_evt: EventFd,
        use_64bit_bar: bool,
        dma_handler: Option<Arc<dyn ExternalDmaMapping>>,
        pending_activations: Arc<Mutex<Vec<VirtioPciDeviceActivator>>>,
        snapshot: Option<&Snapshot>,
    ) -> Result<Self> {
        let mut locked_device = device.lock().unwrap();
        let mut queue_evts = Vec::new();
        for _ in locked_device.queue_max_sizes().iter() {
            queue_evts.push(
                EventFd::new(EFD_NONBLOCK)
                    .map_err(VirtioPciDeviceError::CreateQueueEventFd)?,
            );
        }
        let num_queues = locked_device.queue_max_sizes().len() as u16;

        if let Some(access_platform) = access_platform {
            locked_device.set_access_platform(Arc::clone(access_platform));
        }

        let mut queues: Vec<Queue> = locked_device
            .queue_max_sizes()
            .iter()
            .map(|&s| Queue::new(s).unwrap())
            .collect();

        let pci_device_id =
            VIRTIO_PCI_DEVICE_ID_BASE + locked_device.device_type() as u16;

        // Allows support for one MSI-X vector per interrupt needed by the
        // device. It also adds 1 as we need to take into account the
        // dedicated vector to notify about a virtio config change.
        let msix_num = (locked_device.queue_max_sizes().len() + 1) as u16;

        let interrupt_source_group = interrupt_manager
            .create_group(MsiIrqGroupConfig {
                base: 0,
                count: msix_num as InterruptIndex,
            })
            .map_err(VirtioPciDeviceError::CreateMsiInterruptGroup)?;
        let msix_state =
            vm_migration::state_from_id(snapshot, pci::MSIX_CONFIG_ID)
                .map_err(VirtioPciDeviceError::RetrieveMsixConfigState)?;

        let (msix_config, msix_config_clone) = {
            let interrupt_source_group = Arc::clone(&interrupt_source_group);
            let msix_config = Arc::new(Mutex::new(
                MsixConfig::new(
                    msix_num,
                    interrupt_source_group,
                    bdf.into(),
                    msix_state,
                )
                .unwrap(),
            ));
            let msix_config_clone = Arc::clone(&msix_config);
            (msix_config, msix_config_clone)
        };

        let (class, subclass) =
            match VirtioDeviceType::from(locked_device.device_type()) {
                VirtioDeviceType::Net => (
                    PciClassCode::NetworkController,
                    &PciNetworkControllerSubclass::EthernetController
                        as &dyn PciSubclass,
                ),
                VirtioDeviceType::Block => (
                    PciClassCode::MassStorage,
                    &PciMassStorageSubclass::MassStorage as &dyn PciSubclass,
                ),
                _ => (
                    PciClassCode::Other,
                    &PciVirtioSubclass::NonTransitionalBase as &dyn PciSubclass,
                ),
            };

        let pci_configuration_state =
            vm_migration::state_from_id(snapshot, pci::PCI_CONFIGURATION_ID)
                .map_err(VirtioPciDeviceError::RetrievePciConfigurationState)?;

        let configuration = PciConfiguration::new(
            VIRTIO_PCI_VENDOR_ID,
            pci_device_id,
            0x1, // For modern virtio-PCI devices
            class,
            subclass,
            None,
            VIRTIO_PCI_VENDOR_ID,
            pci_device_id,
            Some(msix_config_clone),
            pci_configuration_state,
        );

        let common_config_state =
            vm_migration::state_from_id(snapshot, VIRTIO_PCI_COMMON_CONFIG_ID)
                .map_err(VirtioPciDeviceError::RetrieveCommonConfigState)?;

        let common_config = if let Some(common_config_state) =
            common_config_state
        {
            VirtioPciCommonConfig::new(common_config_state, Arc::clone(&device))
        } else {
            VirtioPciCommonConfig::new(
                VirtioPciCommonConfigState {
                    driver_status: 0,
                    config_generation: 0,
                    config_changed: false,
                    device_feature_select: 0,
                    driver_feature_select: 0,
                    driver_features: 0,
                    queue_select: 0,
                    msix_config: VIRTQ_MSI_NO_VECTOR,
                    msix_queues: vec![VIRTQ_MSI_NO_VECTOR; num_queues as usize],
                },
                Arc::clone(&device),
            )
        };

        let state: Option<VirtioPciDeviceState> = snapshot
            .as_ref()
            .map(|s| s.to_state())
            .transpose()
            .map_err(VirtioPciDeviceError::RetrieveDeviceState)?;

        let (device_activated, interrupt_status, cap_pci_cfg_info) =
            if let Some(state) = state {
                // Update virtqueues indexes for both available and used rings.
                for (i, queue) in queues.iter_mut().enumerate() {
                    queue.set_size(state.queues[i].size);
                    queue.set_ready(state.queues[i].ready);
                    queue
                        .try_set_desc_table_address(GuestAddress(
                            state.queues[i].desc_table,
                        ))
                        .unwrap();
                    queue
                        .try_set_avail_ring_address(GuestAddress(
                            state.queues[i].avail_ring,
                        ))
                        .unwrap();
                    queue
                        .try_set_used_ring_address(GuestAddress(
                            state.queues[i].used_ring,
                        ))
                        .unwrap();
                    if queue.ready() && queue.is_valid(memory.memory().deref())
                    {
                        let used_idx = queue
                            .used_idx(
                                memory.memory().deref(),
                                Ordering::Acquire,
                            )
                            .unwrap()
                            .0;
                        queue.set_next_avail(used_idx);
                        queue.set_next_used(used_idx);
                    }
                }

                (
                    state.device_activated,
                    state.interrupt_status,
                    VirtioPciCfgCapInfo {
                        offset: state.cap_pci_cfg_offset,
                        cap: *VirtioPciCfgCap::ref_from_bytes(
                            &state.cap_pci_cfg,
                        )
                        .unwrap(),
                    },
                )
            } else {
                (false, 0, VirtioPciCfgCapInfo::default())
            };

        // Dropping the MutexGuard to unlock the VirtioDevice. This is required
        // in the context of a restore given the device might require some
        // activation, meaning it will require locking. Dropping the lock
        // prevents from a subtle deadlock.
        drop(locked_device);

        let interrupt_status = Arc::new(AtomicUsize::new(interrupt_status));
        let virtio_interrupt = Arc::new(VirtioInterruptMsix::new(
            Arc::clone(&msix_config),
            Arc::clone(&common_config.msix_config),
            Arc::clone(&common_config.config_changed),
            Arc::clone(&interrupt_status),
            Arc::clone(&common_config.msix_queues),
            Arc::clone(&interrupt_source_group),
        ));

        let mut virtio_pci_device = VirtioPciDevice {
            id,
            configuration,
            common_config,
            msix_config,
            msix_num,
            device,
            device_activated: Arc::new(AtomicBool::new(device_activated)),
            interrupt_status,
            virtio_interrupt,
            queues,
            queue_evts,
            memory,
            use_64bit_bar,
            cap_pci_cfg_info,
            activate_evt,
            dma_handler,
            pending_activations,
            bdf,
        };

        // In case of a restore, we can activate the device, as we know at
        // this point the virtqueues are in the right state and the device is
        // ready to be activated, which will spawn each virtio worker thread.
        if virtio_pci_device.device_activated.load(Ordering::SeqCst)
            && virtio_pci_device.is_driver_ready()
        {
            virtio_pci_device
                .prepare_activator(None, true)
                .activate()
                .map_err(VirtioPciDeviceError::ActivateDevice)?;
        }

        Ok(virtio_pci_device)
    }

    fn state(&self) -> VirtioPciDeviceState {
        VirtioPciDeviceState {
            device_activated: self.device_activated.load(Ordering::Acquire),
            interrupt_status: self.interrupt_status.load(Ordering::Acquire),
            queues: self
                .queues
                .iter()
                .map(|q| QueueState {
                    max_size: q.max_size(),
                    size: q.size(),
                    ready: q.ready(),
                    desc_table: q.desc_table(),
                    avail_ring: q.avail_ring(),
                    used_ring: q.used_ring(),
                })
                .collect(),
            cap_pci_cfg_offset: self.cap_pci_cfg_info.offset,
            cap_pci_cfg: self.cap_pci_cfg_info.cap.bytes().to_vec(),
        }
    }

    /// Gets the list of queue events that must be triggered whenever the VM
    /// writes to `virtio::NOTIFY_REG_OFFSET` past the MMIO base. Each event
    /// must be triggered when the value being written equals the index of
    /// the event in this list.
    fn queue_evts(&self) -> &[EventFd] {
        self.queue_evts.as_slice()
    }

    fn is_driver_ready(&self) -> bool {
        let ready_bits = (DEVICE_ACKNOWLEDGE
            | DEVICE_DRIVER
            | DEVICE_DRIVER_OK
            | DEVICE_FEATURES_OK) as u8;
        let driver_status =
            self.common_config.driver_status.load(Ordering::SeqCst);
        driver_status == ready_bits
            && (driver_status & DEVICE_FAILED as u8) == 0
    }

    /// Determines if the driver has requested the device (re)init / reset
    /// itself
    fn is_driver_init(&self) -> bool {
        self.common_config.driver_status.load(Ordering::SeqCst)
            == DEVICE_INIT as u8
    }

    fn add_pci_capabilities(
        &mut self,
        device_config_size: u64,
    ) -> result::Result<(), PciDeviceError> {
        // Add pointers to the different configuration structures from the PCI
        // capabilities.
        let common_cap = VirtioPciCap::new(
            PciCapabilityType::Common,
            VIRTIO_CONFIG_BAR_INDEX as u8,
            COMMON_CONFIG_BAR_OFFSET as u32,
            COMMON_CONFIG_SIZE as u32,
        );
        self.configuration
            .add_capability(&common_cap)
            .map_err(PciDeviceError::CapabilitiesSetup)?;

        let isr_cap = VirtioPciCap::new(
            PciCapabilityType::Isr,
            VIRTIO_CONFIG_BAR_INDEX as u8,
            ISR_CONFIG_BAR_OFFSET as u32,
            ISR_CONFIG_SIZE as u32,
        );
        self.configuration
            .add_capability(&isr_cap)
            .map_err(PciDeviceError::CapabilitiesSetup)?;

        if device_config_size > 0 {
            let device_cap = VirtioPciCap::new(
                PciCapabilityType::Device,
                VIRTIO_CONFIG_BAR_INDEX as u8,
                DEVICE_CONFIG_BAR_OFFSET as u32,
                device_config_size as u32,
            );
            self.configuration
                .add_capability(&device_cap)
                .map_err(PciDeviceError::CapabilitiesSetup)?;
        }

        let notify_cap = VirtioPciNotifyCap::new(
            PciCapabilityType::Notify,
            VIRTIO_CONFIG_BAR_INDEX as u8,
            NOTIFICATION_BAR_OFFSET as u32,
            NOTIFICATION_SIZE as u32,
            Le32::from(NOTIFY_OFF_MULTIPLIER),
        );
        self.configuration
            .add_capability(&notify_cap)
            .map_err(PciDeviceError::CapabilitiesSetup)?;

        let configuration_cap = VirtioPciCfgCap::new();
        self.cap_pci_cfg_info.offset = self
            .configuration
            .add_capability(&configuration_cap)
            .map_err(PciDeviceError::CapabilitiesSetup)?
            + VIRTIO_PCI_CAP_OFFSET;
        self.cap_pci_cfg_info.cap = configuration_cap;

        let msix_cap = MsixCap::new(
            VIRTIO_CONFIG_BAR_INDEX as u8,
            self.msix_num,
            MSIX_TABLE_BAR_OFFSET as u32,
            VIRTIO_CONFIG_BAR_INDEX as u8,
            MSIX_PBA_BAR_OFFSET as u32,
        );
        self.configuration
            .add_capability(&msix_cap)
            .map_err(PciDeviceError::CapabilitiesSetup)?;

        Ok(())
    }

    fn read_cap_pci_cfg(&mut self, offset: usize, data: &mut [u8]) {
        let cap_slice = self.cap_pci_cfg_info.cap.as_bytes();
        let data_len = data.len();
        let cap_len = cap_slice.len();
        if offset.checked_add(data_len).is_none_or(|end| end > cap_len) {
            error!("Failed to read cap_pci_cfg from config space");
            return;
        }

        let bar_idx = usize::from(self.cap_pci_cfg_info.cap.cap.pci_bar);
        let cap_hdr_size = size_of::<VirtioPciCap>();
        if offset < cap_hdr_size {
            let hdr_len = cmp::min(data_len, cap_hdr_size - offset);
            data[..hdr_len]
                .copy_from_slice(&cap_slice[offset..offset + hdr_len]);

            if data_len > hdr_len {
                let bar_data = &mut data[hdr_len..];
                let (bar_offset, access_len) = self
                    .cap_pci_cfg_info
                    .cap
                    .bar_access_params(0, bar_data.len());
                if access_len > 0 {
                    self.read_bar(
                        bar_idx,
                        bar_offset,
                        &mut bar_data[..access_len],
                    );
                }
            }
        } else {
            let window_offset = offset - cap_hdr_size;
            let (bar_offset, access_len) = self
                .cap_pci_cfg_info
                .cap
                .bar_access_params(window_offset, data_len);
            if access_len > 0 {
                self.read_bar(bar_idx, bar_offset, &mut data[..access_len]);
            }
        }
    }

    fn write_cap_pci_cfg(
        &mut self,
        offset: usize,
        data: &[u8],
    ) -> Option<Arc<Barrier>> {
        let cap_slice = self.cap_pci_cfg_info.cap.as_mut_bytes();
        let data_len = data.len();
        let cap_len = cap_slice.len();
        if offset.checked_add(data_len).is_none_or(|end| end > cap_len) {
            error!("Failed to write cap_pci_cfg to config space");
            return None;
        }

        let cap_hdr_size = size_of::<VirtioPciCap>();
        if offset < cap_hdr_size {
            let hdr_len = cmp::min(data_len, cap_hdr_size - offset);
            cap_slice[offset..offset + hdr_len]
                .copy_from_slice(&data[..hdr_len]);

            if data_len > hdr_len {
                let bar_idx =
                    usize::from(self.cap_pci_cfg_info.cap.cap.pci_bar);
                let bar_data = &data[hdr_len..];
                let (bar_offset, access_len) = self
                    .cap_pci_cfg_info
                    .cap
                    .bar_access_params(0, bar_data.len());
                if access_len > 0 {
                    return self.write_bar(
                        bar_idx,
                        bar_offset,
                        &bar_data[..access_len],
                    );
                }
            }
            None
        } else {
            let bar_idx = usize::from(self.cap_pci_cfg_info.cap.cap.pci_bar);
            let window_offset = offset - cap_hdr_size;
            let (bar_offset, access_len) = self
                .cap_pci_cfg_info
                .cap
                .bar_access_params(window_offset, data_len);
            if access_len > 0 {
                self.write_bar(bar_idx, bar_offset, &data[..access_len])
            } else {
                None
            }
        }
    }

    pub fn virtio_device(&self) -> Arc<Mutex<dyn VirtioDevice>> {
        Arc::clone(&self.device)
    }

    fn write_common_config(&mut self, offset: u64, data: &[u8]) {
        let data = match (offset, data) {
            (
                VIRTIO_PCI_COMMON_MSIX_CONFIG
                | VIRTIO_PCI_COMMON_QUEUE_MSIX_VECTOR,
                [low, high],
            ) if u16::from_le_bytes([*low, *high]) >= self.msix_num => {
                &const { VIRTQ_MSI_NO_VECTOR.to_le_bytes() }
            }
            _ => data,
        };
        self.common_config.write(offset, data, &mut self.queues);
    }

    fn prepare_activator(
        &mut self,
        barrier: Option<Arc<Barrier>>,
        restoring: bool,
    ) -> VirtioPciDeviceActivator {
        let mut queues = Vec::new();

        for (queue_index, queue) in self.queues.iter().enumerate() {
            if !queue.ready() {
                continue;
            }

            if !queue.is_valid(self.memory.memory().deref()) {
                error!("Queue {queue_index} is not valid; skipping activation");
                continue;
            }

            queues.push((
                queue_index as u16,
                vm_virtio::clone_queue(queue),
                self.queue_evts[queue_index].try_clone().unwrap(),
            ));
        }

        VirtioPciDeviceActivator {
            interrupt: Arc::clone(&self.virtio_interrupt),
            memory: Some(self.memory.clone()),
            device: Arc::clone(&self.device),
            queues: Some(queues),
            device_activated: Arc::clone(&self.device_activated),
            barrier,
            id: self.id.clone(),
            status: Arc::clone(&self.common_config.driver_status),
            restoring,
        }
    }

    fn needs_activation(&self) -> bool {
        !self.device_activated.load(Ordering::SeqCst)
            && self.is_driver_ready()
            && self.queues.iter().any(|q| q.ready())
    }

    pub fn dma_handler(&self) -> Option<&dyn ExternalDmaMapping> {
        self.dma_handler.as_deref()
    }
}

pub(super) struct VirtioInterruptMsix {
    msix_config: Arc<Mutex<MsixConfig>>,
    config_vector: Arc<AtomicU16>,
    config_changed: Arc<AtomicBool>,
    interrupt_status: Arc<AtomicUsize>,
    queues_vectors: Arc<Mutex<Vec<u16>>>,
    interrupt_source_group: Arc<dyn InterruptSourceGroup>,
    msix_table_size: usize,
}

impl VirtioInterruptMsix {
    pub(super) fn new(
        msix_config: Arc<Mutex<MsixConfig>>,
        config_vector: Arc<AtomicU16>,
        config_changed: Arc<AtomicBool>,
        interrupt_status: Arc<AtomicUsize>,
        queues_vectors: Arc<Mutex<Vec<u16>>>,
        interrupt_source_group: Arc<dyn InterruptSourceGroup>,
    ) -> Self {
        let msix_table_size = msix_config.lock().unwrap().table_entries.len();
        VirtioInterruptMsix {
            msix_config,
            config_vector,
            config_changed,
            interrupt_status,
            queues_vectors,
            interrupt_source_group,
            msix_table_size,
        }
    }
}

impl VirtioInterrupt for VirtioInterruptMsix {
    fn trigger(&self, int_type: VirtioInterruptType) -> io::Result<()> {
        if matches!(int_type, VirtioInterruptType::Config) {
            self.config_changed.store(true, Ordering::Release);
            // The spec requires this bit to be set even with MSI-X.
            self.interrupt_status
                .fetch_or(ISR_STATUS_CONFIG_BIT, Ordering::AcqRel);
        }

        let vector = match int_type {
            VirtioInterruptType::Config => {
                self.config_vector.load(Ordering::Acquire)
            }
            VirtioInterruptType::Queue(queue_index) => {
                self.queues_vectors.lock().unwrap()[queue_index as usize]
            }
        };

        if vector == VIRTQ_MSI_NO_VECTOR {
            return Ok(());
        }

        if vector as usize >= self.msix_table_size {
            warn!("MSI-X vector {vector} out of range, ignoring interrupt");
            return Ok(());
        }

        let config = &mut self.msix_config.lock().unwrap();
        let entry = &config.table_entries[vector as usize];
        // In case the vector control register associated with the entry
        // has its first bit set, this means the vector is masked and the
        // device should not inject the interrupt.
        // Instead, the Pending Bit Array table is updated to reflect there
        // is a pending interrupt for this specific vector.
        if config.masked() || entry.masked() {
            config.set_pba_bit(vector, false);
            return Ok(());
        }

        self.interrupt_source_group
            .trigger(vector as InterruptIndex)
    }

    fn notifier(
        &self,
        int_type: VirtioInterruptType,
    ) -> io::Result<Option<EventFd>> {
        let vector = match int_type {
            VirtioInterruptType::Config => {
                self.config_vector.load(Ordering::Acquire)
            }
            VirtioInterruptType::Queue(queue_index) => {
                self.queues_vectors.lock().unwrap()[queue_index as usize]
            }
        };

        if vector == VIRTQ_MSI_NO_VECTOR {
            return Ok(None);
        }

        if vector as usize >= self.msix_table_size {
            warn!("MSI-X vector {vector} out of range, notifier unavailable");
            return Ok(None);
        }

        self.interrupt_source_group
            .notifier(vector as InterruptIndex)
    }
}

impl PciDevice for VirtioPciDevice {
    fn write_config_register(
        &mut self,
        reg_idx: usize,
        offset: u64,
        data: &[u8],
    ) -> Option<Arc<Barrier>> {
        // Handle the special case where the capability VIRTIO_PCI_CAP_PCI_CFG
        // is accessed. This capability has a special meaning as it allows the
        // guest to access other capabilities without mapping the PCI BAR.
        let base = reg_idx * 4;
        if base + offset as usize >= self.cap_pci_cfg_info.offset
            && base + offset as usize + data.len()
                <= self.cap_pci_cfg_info.offset
                    + self.cap_pci_cfg_info.cap.bytes().len()
        {
            let offset = base + offset as usize - self.cap_pci_cfg_info.offset;
            self.write_cap_pci_cfg(offset, data)
        } else {
            self.configuration
                .write_config_register(reg_idx, offset, data);
            None
        }
    }

    fn read_config_register(&mut self, reg_idx: usize) -> u32 {
        // Handle the special case where the capability VIRTIO_PCI_CAP_PCI_CFG
        // is accessed. This capability has a special meaning as it allows the
        // guest to access other capabilities without mapping the PCI BAR.
        let base = reg_idx * 4;
        if base >= self.cap_pci_cfg_info.offset
            && base + 4
                <= self.cap_pci_cfg_info.offset
                    + self.cap_pci_cfg_info.cap.bytes().len()
        {
            let offset = base - self.cap_pci_cfg_info.offset;
            let mut data = [0u8; 4];
            self.read_cap_pci_cfg(offset, &mut data);
            u32::from_le_bytes(data)
        } else {
            self.configuration.read_reg(reg_idx)
        }
    }

    fn bar_address(&self, bar_idx: usize) -> Option<u64> {
        self.configuration.bar_address(bar_idx)
    }

    fn configure_bars(
        &mut self,
        resources: Option<Vec<Resource>>,
    ) -> result::Result<Vec<PciBarConfiguration>, PciDeviceError> {
        let mut bars = Vec::new();
        let device_clone = Arc::clone(&self.device);
        let device = device_clone.lock().unwrap();

        let mut settings_bar_address = None;
        let mut shm_bar_address = None;
        let mut use_64bit_bar = self.use_64bit_bar;
        let restoring = resources.is_some();
        if let Some(resources) = resources {
            for resource in resources {
                let Resource::PciBar {
                    index, base, type_, ..
                } = resource
                else {
                    continue;
                };
                if index == VIRTIO_SHM_BAR_INDEX {
                    shm_bar_address = Some(base);
                } else if index == VIRTIO_CONFIG_BAR_INDEX {
                    settings_bar_address = Some(base);
                    use_64bit_bar = match type_ {
                        PciBarType::Io => {
                            return Err(PciDeviceError::InvalidResource(
                                resource,
                            ));
                        }
                        PciBarType::Mmio32 => false,
                        PciBarType::Mmio64 => true,
                    };
                }
            }
            if settings_bar_address.is_none() {
                return Err(PciDeviceError::MissingResource(
                    VIRTIO_CONFIG_BAR_INDEX,
                ));
            }
        }

        // See http://docs.oasis-open.org/virtio/virtio/v1.0/cs04/virtio-v1.0-cs04.html#x1-740004
        let settings_bar_address =
            settings_bar_address.unwrap_or(UNASSIGNED_BAR_ADDRESS);
        let region_type = if use_64bit_bar {
            PciBarRegionType::Memory64BitRegion
        } else {
            PciBarRegionType::Memory32BitRegion
        };

        let bar = PciBarConfiguration::default()
            .set_index(VIRTIO_CONFIG_BAR_INDEX)
            .set_address(settings_bar_address)
            .set_size(CAPABILITY_BAR_SIZE)
            .set_region_type(region_type);

        if !restoring {
            self.configuration.add_pci_bar(&bar).map_err(|e| {
                PciDeviceError::IoRegistrationFailed(settings_bar_address, e)
            })?;

            let device_config_size =
                device.config_size().unwrap_or(DEVICE_CONFIG_SIZE);
            self.add_pci_capabilities(device_config_size)?;
        }

        bars.push(bar);

        if let Some(shm_list) = device.get_shm_regions() {
            let shm_bar_address = if restoring {
                shm_bar_address.ok_or(PciDeviceError::MissingResource(
                    VIRTIO_SHM_BAR_INDEX,
                ))?
            } else {
                UNASSIGNED_BAR_ADDRESS
            };
            let size = shm_list.mapping.lock().unwrap().len();
            let bar = PciBarConfiguration::default()
                .set_index(VIRTIO_SHM_BAR_INDEX)
                .set_address(shm_bar_address)
                .set_size(size.next_power_of_two());

            if !restoring {
                self.configuration.add_pci_bar(&bar).map_err(|e| {
                    PciDeviceError::IoRegistrationFailed(shm_bar_address, e)
                })?;

                for (idx, shm) in shm_list.region_list.iter().enumerate() {
                    let shm_cap = VirtioPciCap64::new(
                        PciCapabilityType::SharedMemory,
                        VIRTIO_SHM_BAR_INDEX as u8,
                        idx as u8,
                        shm.offset,
                        shm.len,
                    );
                    self.configuration
                        .add_capability(&shm_cap)
                        .map_err(PciDeviceError::CapabilitiesSetup)?;
                }
            }

            bars.push(bar);
        }

        Ok(bars)
    }

    fn ioeventfds(
        &self,
        bar_idx: usize,
        base: u64,
    ) -> Vec<(&EventFd, IoEventAddress)> {
        if bar_idx != VIRTIO_CONFIG_BAR_INDEX {
            return Vec::new();
        }
        let notify_base = base + NOTIFICATION_BAR_OFFSET;
        self.queue_evts()
            .iter()
            .enumerate()
            .map(|(i, event)| {
                (
                    event,
                    IoEventAddress::Mmio(
                        notify_base
                            + i as u64 * u64::from(NOTIFY_OFF_MULTIPLIER),
                    ),
                )
            })
            .collect()
    }

    fn move_bar(&mut self, bar_idx: usize, new_base: u64) -> io::Result<()> {
        if bar_idx == VIRTIO_SHM_BAR_INDEX
            && let Some(shm_list) =
                self.device.lock().unwrap().get_shm_regions()
        {
            let mut mapping = shm_list.mapping.lock().unwrap();
            if new_base == UNASSIGNED_BAR_ADDRESS {
                mapping.unassign().map_err(io::Error::other)?;
            } else {
                mapping
                    .assign(GuestAddress(new_base))
                    .map_err(io::Error::other)?;
            }
        }

        Ok(())
    }

    fn read_bar(&mut self, bar_idx: usize, offset: u64, data: &mut [u8]) {
        if bar_idx != VIRTIO_CONFIG_BAR_INDEX {
            return;
        }
        match offset {
            o if o < COMMON_CONFIG_BAR_OFFSET + COMMON_CONFIG_SIZE => {
                self.common_config.read(
                    o - COMMON_CONFIG_BAR_OFFSET,
                    data,
                    &self.queues,
                );
            }
            o if (ISR_CONFIG_BAR_OFFSET
                ..ISR_CONFIG_BAR_OFFSET + ISR_CONFIG_SIZE)
                .contains(&o) =>
            {
                if let Some(v) = data.get_mut(0) {
                    // Reading this register resets it to 0.
                    *v = self.interrupt_status.swap(0, Ordering::AcqRel) as u8;
                }
            }
            o if (DEVICE_CONFIG_BAR_OFFSET
                ..DEVICE_CONFIG_BAR_OFFSET + DEVICE_CONFIG_SIZE)
                .contains(&o) =>
            {
                self.common_config.consume_config_change();
                let device = self.device.lock().unwrap();
                device.read_config(o - DEVICE_CONFIG_BAR_OFFSET, data);
            }
            o if (NOTIFICATION_BAR_OFFSET
                ..NOTIFICATION_BAR_OFFSET + NOTIFICATION_SIZE)
                .contains(&o) =>
            {
                // Handled with ioeventfds.
            }
            o if (MSIX_TABLE_BAR_OFFSET
                ..MSIX_TABLE_BAR_OFFSET + MSIX_TABLE_SIZE)
                .contains(&o) =>
            {
                self.msix_config
                    .lock()
                    .unwrap()
                    .read_table(o - MSIX_TABLE_BAR_OFFSET, data);
            }
            o if (MSIX_PBA_BAR_OFFSET..MSIX_PBA_BAR_OFFSET + MSIX_PBA_SIZE)
                .contains(&o) =>
            {
                self.msix_config
                    .lock()
                    .unwrap()
                    .read_pba(o - MSIX_PBA_BAR_OFFSET, data);
            }
            _ => (),
        }
    }

    fn write_bar(
        &mut self,
        bar_idx: usize,
        offset: u64,
        data: &[u8],
    ) -> Option<Arc<Barrier>> {
        if bar_idx != VIRTIO_CONFIG_BAR_INDEX {
            return None;
        }
        let initial_ready = self.is_driver_ready();
        match offset {
            o if o < COMMON_CONFIG_BAR_OFFSET + COMMON_CONFIG_SIZE => {
                self.write_common_config(o - COMMON_CONFIG_BAR_OFFSET, data);
            }
            o if (ISR_CONFIG_BAR_OFFSET
                ..ISR_CONFIG_BAR_OFFSET + ISR_CONFIG_SIZE)
                .contains(&o) =>
            {
                if let Some(v) = data.first() {
                    self.interrupt_status
                        .fetch_and(!(*v as usize), Ordering::AcqRel);
                }
            }
            o if (DEVICE_CONFIG_BAR_OFFSET
                ..DEVICE_CONFIG_BAR_OFFSET + DEVICE_CONFIG_SIZE)
                .contains(&o) =>
            {
                let mut device = self.device.lock().unwrap();
                device.write_config(o - DEVICE_CONFIG_BAR_OFFSET, data);
            }
            o if (NOTIFICATION_BAR_OFFSET
                ..NOTIFICATION_BAR_OFFSET + NOTIFICATION_SIZE)
                .contains(&o) =>
            {
                // A queue notification (doorbell) is normally delivered to the
                // device through an ioeventfd registered on the
                // notify address, so a plain MMIO write to the notify
                // register never reaches this function.
                //
                // It *does* reach here when the driver rings the doorbell
                // through the VIRTIO_PCI_CAP_PCI_CFG window
                // (write_cap_pci_cfg -> write_bar) instead of
                // through a mapped BAR, or on backends that deliver the write
                // to the VMM (e.g. SEV-SNP).
                //
                // In those cases we must signal the matching queue eventfd
                // ourselves. The virtio spec explicitly allows
                // driving the device purely through the PCI_CFG window, so
                // honour a doorbell that arrives this way.
                let notify_offset = o - NOTIFICATION_BAR_OFFSET;
                let queue_idx =
                    (notify_offset / u64::from(NOTIFY_OFF_MULTIPLIER)) as usize;
                if notify_offset
                    .is_multiple_of(u64::from(NOTIFY_OFF_MULTIPLIER))
                    && let Some(event) = self.queue_evts.get(queue_idx)
                {
                    event.write(1).ok();
                } else {
                    debug!(
                        "Notification BAR write matched no queue: offset = 0x{o:x}"
                    );
                }
            }
            o if (MSIX_TABLE_BAR_OFFSET
                ..MSIX_TABLE_BAR_OFFSET + MSIX_TABLE_SIZE)
                .contains(&o) =>
            {
                self.msix_config
                    .lock()
                    .unwrap()
                    .write_table(o - MSIX_TABLE_BAR_OFFSET, data);
            }
            o if (MSIX_PBA_BAR_OFFSET..MSIX_PBA_BAR_OFFSET + MSIX_PBA_SIZE)
                .contains(&o) =>
            {
                self.msix_config
                    .lock()
                    .unwrap()
                    .write_pba(o - MSIX_PBA_BAR_OFFSET, data);
            }
            _ => (),
        }

        // Try and activate the device if the driver status has changed (from
        // unready to ready)
        if !initial_ready && self.needs_activation() {
            let barrier = Arc::new(Barrier::new(2));
            let activator =
                self.prepare_activator(Some(Arc::clone(&barrier)), false);
            self.pending_activations.lock().unwrap().push(activator);
            info!(
                "{}: Needs activation; writing to activate event fd",
                self.id
            );
            self.activate_evt.write(1).ok();
            info!("{}: Needs activation; returning barrier", self.id);
            return Some(barrier);
        }

        // The driver requested a reset by writing 0 to device_status. Per the
        // virtio spec this is permitted at any point in initialisation.
        if self.is_driver_init() {
            if self.device_activated.swap(false, Ordering::SeqCst) {
                let mut device = self.device.lock().unwrap();
                device.reset();
            }

            // Reset queue readiness, the common configuration and ISR status
            self.queues.iter_mut().for_each(Queue::reset);
            self.common_config.reset();
            self.interrupt_status.store(0, Ordering::Release);
        }

        None
    }

    fn as_any_mut(&mut self) -> &mut dyn Any {
        self
    }

    fn id(&self) -> Option<String> {
        Some(self.id.clone())
    }

    fn bdf(&self) -> PciBdf {
        self.bdf
    }

    fn is_removable(&self) -> bool {
        self.device.lock().unwrap().is_removable()
    }
}

impl Pausable for VirtioPciDevice {
    fn pause(&mut self) -> result::Result<(), ComponentError> {
        Ok(())
    }

    fn resume(&mut self) -> result::Result<(), ComponentError> {
        Ok(())
    }
}

impl Snapshottable for VirtioPciDevice {
    fn id(&self) -> String {
        self.id.clone()
    }

    fn snapshot(&mut self) -> result::Result<Snapshot, ComponentError> {
        let mut virtio_pci_dev_snapshot =
            Snapshot::new_from_state(&self.state())?;

        // Snapshot PciConfiguration
        virtio_pci_dev_snapshot.add_snapshot(
            self.configuration.id(),
            self.configuration.snapshot()?,
        );

        // Snapshot VirtioPciCommonConfig
        virtio_pci_dev_snapshot.add_snapshot(
            self.common_config.id(),
            self.common_config.snapshot()?,
        );

        // Snapshot MSI-X
        {
            let mut msix_config = self.msix_config.lock().unwrap();
            virtio_pci_dev_snapshot
                .add_snapshot(msix_config.id(), msix_config.snapshot()?);
        }

        Ok(virtio_pci_dev_snapshot)
    }
}
impl Migratable for VirtioPciDevice {}

#[cfg(test)]
mod tests {
    use std::assert_matches;
    use std::thread;

    use vm_device::interrupt::InterruptSourceConfig;

    use super::*;
    use crate::ActivateError;
    use crate::DEVICE_NEEDS_RESET;
    use crate::GuestMemory;
    use crate::transport::pci_common_config::VIRTIO_PCI_COMMON_DEVICE_STATUS;
    use crate::transport::pci_common_config::VIRTIO_PCI_COMMON_QUEUE_SELECT;

    struct TestInterruptSourceGroup {
        event_fd: EventFd,
    }

    impl InterruptSourceGroup for TestInterruptSourceGroup {
        fn trigger(&self, _index: InterruptIndex) -> io::Result<()> {
            self.event_fd.write(1)
        }
        fn notifier(
            &self,
            _index: InterruptIndex,
        ) -> io::Result<Option<EventFd>> {
            self.event_fd.try_clone().map(Some)
        }
        fn update(
            &self,
            _index: InterruptIndex,
            _config: InterruptSourceConfig,
            _masked: bool,
            _set_gsi: bool,
        ) -> io::Result<()> {
            Ok(())
        }
        fn set_gsi(&self) -> io::Result<()> {
            Ok(())
        }
    }

    fn make_msix_interrupt(num_vectors: u16) -> VirtioInterruptMsix {
        let isg: Arc<dyn InterruptSourceGroup> =
            Arc::new(TestInterruptSourceGroup {
                event_fd: EventFd::new(0).unwrap(),
            });
        let msix_config = Arc::new(Mutex::new(
            MsixConfig::new(num_vectors, Arc::clone(&isg), 0, None).unwrap(),
        ));
        let config_vector = Arc::new(AtomicU16::new(VIRTQ_MSI_NO_VECTOR));
        let config_changed = Arc::new(AtomicBool::new(false));
        let interrupt_status = Arc::new(AtomicUsize::new(0));
        let queues_vectors = Arc::new(Mutex::new(vec![VIRTQ_MSI_NO_VECTOR; 1]));

        VirtioInterruptMsix::new(
            msix_config,
            config_vector,
            config_changed,
            interrupt_status,
            queues_vectors,
            isg,
        )
    }

    #[test]
    fn trigger_with_oob_vector_does_not_panic() {
        let intr = make_msix_interrupt(2);
        intr.queues_vectors.lock().unwrap()[0] = 0xFFFE;
        intr.trigger(VirtioInterruptType::Queue(0)).unwrap();
    }

    #[test]
    fn trigger_with_no_vector_returns_ok() {
        let intr = make_msix_interrupt(2);
        intr.trigger(VirtioInterruptType::Queue(0)).unwrap();
    }

    #[test]
    fn notifier_with_oob_vector_returns_none() {
        let intr = make_msix_interrupt(2);
        intr.queues_vectors.lock().unwrap()[0] = 0xFFFE;
        assert!(
            intr.notifier(VirtioInterruptType::Queue(0))
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn trigger_with_valid_vector_fires() {
        let intr = make_msix_interrupt(2);
        intr.queues_vectors.lock().unwrap()[0] = 0;
        intr.msix_config.lock().unwrap().set_msg_ctl(1u16 << 15);
        intr.trigger(VirtioInterruptType::Queue(0)).unwrap();
    }

    #[test]
    fn config_vector_oob_does_not_panic() {
        let intr = make_msix_interrupt(2);
        intr.config_vector.store(0xFFFE, Ordering::Release);
        intr.trigger(VirtioInterruptType::Config).unwrap();
    }

    #[test]
    fn trigger_config_sets_config_changed_flag() {
        let intr = make_msix_interrupt(2);
        assert!(!intr.config_changed.load(Ordering::Acquire));
        intr.trigger(VirtioInterruptType::Config).unwrap();
        assert!(intr.config_changed.load(Ordering::Acquire));
    }

    #[test]
    fn trigger_queue_does_not_set_config_changed_flag() {
        let intr = make_msix_interrupt(2);
        intr.trigger(VirtioInterruptType::Queue(0)).unwrap();
        assert!(!intr.config_changed.load(Ordering::Acquire));
    }

    #[test]
    fn trigger_config_sets_isr_config_bit() {
        let intr = make_msix_interrupt(2);
        intr.trigger(VirtioInterruptType::Config).unwrap();
        assert_eq!(
            intr.interrupt_status.load(Ordering::Acquire),
            ISR_STATUS_CONFIG_BIT
        );
    }

    #[test]
    fn trigger_queue_does_not_set_isr_config_bit() {
        let intr = make_msix_interrupt(2);
        intr.trigger(VirtioInterruptType::Queue(0)).unwrap();
        assert_eq!(intr.interrupt_status.load(Ordering::Acquire), 0);
    }

    #[test]
    fn pci_cfg_cap_len_includes_data_window() {
        let cap = VirtioPciCfgCap::new();
        let expected =
            (size_of::<VirtioPciCfgCap>() as u8) + VIRTIO_PCI_CAP_LEN_OFFSET;
        assert_eq!(cap.cap.cap_len, expected);
        assert_eq!(cap.cap.cap_len, 20);
    }

    #[test]
    fn pci_cfg_cap_cfg_type_is_pci() {
        let cap = VirtioPciCfgCap::new();
        assert_eq!(cap.cap.cfg_type, PciCapabilityType::Pci as u8);
        assert_eq!(cap.cap.cfg_type, 5);
    }

    #[test]
    fn compound_caps_size_cap_len_from_own_type() {
        let notify = VirtioPciNotifyCap::new(
            PciCapabilityType::Notify,
            0,
            0,
            0,
            Le32::from(0),
        );
        assert_eq!(
            notify.cap.cap_len,
            (size_of::<VirtioPciNotifyCap>() as u8) + VIRTIO_PCI_CAP_LEN_OFFSET
        );

        let cap64 =
            VirtioPciCap64::new(PciCapabilityType::SharedMemory, 0, 0, 0, 0);
        assert_eq!(
            cap64.cap.cap_len,
            (size_of::<VirtioPciCap64>() as u8) + VIRTIO_PCI_CAP_LEN_OFFSET
        );
    }

    #[test]
    fn bar_access_params_clamps_to_cap_length() {
        let mut cap = VirtioPciCfgCap::new();
        let slice = cap.as_mut_bytes();

        // Program cap.offset = 0x14, cap.length = 1 (byte access)
        slice[6..10].copy_from_slice(
            &(VIRTIO_PCI_COMMON_DEVICE_STATUS as u32).to_le_bytes(),
        );
        slice[10..14].copy_from_slice(&1u32.to_le_bytes());

        // PCI config reads always produce 4 bytes, but cap.length = 1
        let (bar_offset, access_len) = cap.bar_access_params(0, 4);
        assert_eq!(bar_offset, VIRTIO_PCI_COMMON_DEVICE_STATUS);
        assert_eq!(access_len, 1);
    }

    #[test]
    fn bar_access_params_uses_data_len_when_smaller() {
        let mut cap = VirtioPciCfgCap::new();
        let slice = cap.as_mut_bytes();

        // cap.length = 4, but caller provides only 2 bytes
        slice[6..10].copy_from_slice(&0x00u32.to_le_bytes());
        slice[10..14].copy_from_slice(&4u32.to_le_bytes());

        let (bar_offset, access_len) = cap.bar_access_params(0, 2);
        assert_eq!(bar_offset, 0);
        assert_eq!(access_len, 2);
    }

    #[test]
    fn bar_access_params_accounts_for_window_offset() {
        let mut cap = VirtioPciCfgCap::new();
        let slice = cap.as_mut_bytes();

        // Program cap.offset = 0x14, cap.length = 4
        slice[6..10].copy_from_slice(
            &(VIRTIO_PCI_COMMON_DEVICE_STATUS as u32).to_le_bytes(),
        );
        slice[10..14].copy_from_slice(&4u32.to_le_bytes());

        // 2-byte access at window_offset = 2 targets 0x16 with length 2
        let (bar_offset, access_len) = cap.bar_access_params(2, 2);
        assert_eq!(bar_offset, VIRTIO_PCI_COMMON_QUEUE_SELECT);
        assert_eq!(access_len, 2);

        // Access starting at or past cap.length clamps length to 0
        let (bar_offset, access_len) = cap.bar_access_params(3, 2);
        assert_eq!(bar_offset, 0x17);
        assert_eq!(access_len, 1);
    }

    struct TestVirtioDevice {
        result: Mutex<Option<ActivateResult>>,
    }

    impl VirtioDevice for TestVirtioDevice {
        fn device_type(&self) -> u32 {
            0
        }
        fn queue_max_sizes(&self) -> &[u16] {
            &[]
        }
        fn activate(&mut self, _context: ActivationContext) -> ActivateResult {
            self.result.lock().unwrap().take().unwrap()
        }
    }

    struct TestVirtioInterrupt {
        triggers: Mutex<Vec<VirtioInterruptType>>,
    }

    impl VirtioInterrupt for TestVirtioInterrupt {
        fn trigger(&self, int_type: VirtioInterruptType) -> io::Result<()> {
            self.triggers.lock().unwrap().push(int_type);
            Ok(())
        }
    }

    fn make_activator(
        result: ActivateResult,
    ) -> (
        VirtioPciDeviceActivator,
        Arc<AtomicU8>,
        Arc<AtomicBool>,
        Arc<TestVirtioInterrupt>,
        Arc<Barrier>,
    ) {
        let interrupt = Arc::new(TestVirtioInterrupt {
            triggers: Mutex::new(Vec::new()),
        });
        let status = Arc::new(AtomicU8::new(DEVICE_DRIVER_OK as u8));
        let device_activated = Arc::new(AtomicBool::new(false));
        let device = Arc::new(Mutex::new(TestVirtioDevice {
            result: Mutex::new(Some(result)),
        }));
        let memory =
            GuestMemory::from_ranges(&[(GuestAddress(0), 0x1000)]).unwrap();
        let barrier = Arc::new(Barrier::new(2));
        let interrupt_cb = Arc::clone(&interrupt) as Arc<dyn VirtioInterrupt>;
        let activator = VirtioPciDeviceActivator {
            interrupt: interrupt_cb,
            memory: Some(memory),
            device,
            device_activated: Arc::clone(&device_activated),
            queues: Some(Vec::new()),
            barrier: Some(Arc::clone(&barrier)),
            id: "test-dev".to_string(),
            status: Arc::clone(&status),
            restoring: false,
        };
        (activator, status, device_activated, interrupt, barrier)
    }

    #[test]
    fn activate_failure_marks_needs_reset_and_releases_barrier() {
        let (activator, status, device_activated, interrupt, barrier) =
            make_activator(Err(ActivateError::NotActivated));

        // Simulate the vCPU thread blocked on the activation
        // barrier after writing DRIVER_OK.
        let waiter = thread::spawn(move || barrier.wait());

        let result = activator.activate();

        assert_matches!(result, Err(ActivateError::NotActivated));
        assert!(!device_activated.load(Ordering::SeqCst));
        assert_ne!(
            status.load(Ordering::SeqCst) & (DEVICE_NEEDS_RESET as u8),
            0
        );
        let triggers = interrupt.triggers.lock().unwrap();
        assert_eq!(triggers.len(), 1);
        assert_matches!(triggers[0], VirtioInterruptType::Config);

        // The barrier waiter must complete, showing the activator
        // did not deadlock the vCPU thread.
        waiter.join().expect("barrier waiter deadlocked");
    }

    #[test]
    fn activate_success_sets_activated_and_does_not_signal_reset() {
        let (activator, status, device_activated, interrupt, barrier) =
            make_activator(Ok(()));
        let initial_status = status.load(Ordering::SeqCst);

        let waiter = thread::spawn(move || barrier.wait());

        let result = activator.activate();

        result.unwrap();
        assert!(device_activated.load(Ordering::SeqCst));
        assert_eq!(
            status.load(Ordering::SeqCst) & (DEVICE_NEEDS_RESET as u8),
            0
        );
        assert_eq!(status.load(Ordering::SeqCst), initial_status);
        assert!(interrupt.triggers.lock().unwrap().is_empty());

        waiter.join().expect("barrier waiter deadlocked");
    }

    struct TestInterruptManager;

    impl InterruptManager for TestInterruptManager {
        type GroupConfig = MsiIrqGroupConfig;

        fn create_group(
            &self,
            _config: Self::GroupConfig,
        ) -> io::Result<Arc<dyn InterruptSourceGroup>> {
            Ok(Arc::new(TestInterruptSourceGroup {
                event_fd: EventFd::new(0).unwrap(),
            }))
        }
    }

    fn make_virtio_pci_device() -> VirtioPciDevice {
        let memory =
            GuestMemory::from_ranges(&[(GuestAddress(0), 0x1000)]).unwrap();
        let device = Arc::new(Mutex::new(TestVirtioDevice {
            result: Mutex::new(None),
        }));
        VirtioPciDevice::new(
            "test-dev".to_string(),
            memory,
            device,
            None,
            &TestInterruptManager,
            0.into(),
            EventFd::new(EFD_NONBLOCK).unwrap(),
            false,
            None,
            Arc::new(Mutex::new(Vec::new())),
            None,
        )
        .unwrap()
    }

    fn has_device_config_cap(cfg: &PciConfiguration) -> bool {
        let mut ptr = (cfg.read_reg(0x34 / 4) & 0xFF) as usize;
        while ptr != 0 {
            let dword = cfg.read_reg(ptr / 4);
            if dword & 0xFF == 0x09
                && (dword >> 24) & 0xFF == PciCapabilityType::Device as u32
            {
                return true;
            }
            ptr = ((dword >> 8) & 0xFF) as usize;
        }
        false
    }

    #[test]
    fn device_reset_clears_isr_status() {
        let mut dev = make_virtio_pci_device();
        dev.virtio_interrupt
            .trigger(VirtioInterruptType::Config)
            .unwrap();
        assert_eq!(
            dev.interrupt_status.load(Ordering::Acquire),
            ISR_STATUS_CONFIG_BIT
        );

        // Writing 0 to device_status requests a device reset.
        dev.write_bar(
            0,
            COMMON_CONFIG_BAR_OFFSET + VIRTIO_PCI_COMMON_DEVICE_STATUS,
            &[0],
        );
        assert_eq!(dev.interrupt_status.load(Ordering::Acquire), 0);
    }

    #[test]
    fn add_pci_capabilities_includes_device_config_when_sized() {
        let mut dev = make_virtio_pci_device();
        dev.add_pci_capabilities(DEVICE_CONFIG_SIZE).unwrap();
        assert!(has_device_config_cap(&dev.configuration));
    }

    #[test]
    fn add_pci_capabilities_omits_device_config_when_zero() {
        let mut dev = make_virtio_pci_device();
        dev.add_pci_capabilities(0).unwrap();
        assert!(!has_device_config_cap(&dev.configuration));
    }

    struct QueuedTestDevice {
        queue_sizes: Vec<u16>,
    }

    impl VirtioDevice for QueuedTestDevice {
        fn device_type(&self) -> u32 {
            0
        }
        fn queue_max_sizes(&self) -> &[u16] {
            &self.queue_sizes
        }
        fn activate(&mut self, _context: ActivationContext) -> ActivateResult {
            Ok(())
        }
    }

    fn make_virtio_pci_device_with_queues(num_queues: u16) -> VirtioPciDevice {
        let memory =
            GuestMemory::from_ranges(&[(GuestAddress(0), 0x1000)]).unwrap();
        let device = Arc::new(Mutex::new(QueuedTestDevice {
            queue_sizes: vec![256; num_queues as usize],
        }));
        VirtioPciDevice::new(
            "test-dev".to_string(),
            memory,
            device,
            None,
            &TestInterruptManager,
            0.into(),
            EventFd::new(EFD_NONBLOCK).unwrap(),
            false,
            None,
            Arc::new(Mutex::new(Vec::new())),
            None,
        )
        .unwrap()
    }

    #[test]
    fn msix_vector_mapping_checks_table_bounds() {
        let mut dev = make_virtio_pci_device_with_queues(1);
        dev.write_bar(
            VIRTIO_CONFIG_BAR_INDEX,
            COMMON_CONFIG_BAR_OFFSET + VIRTIO_PCI_COMMON_DEVICE_STATUS,
            &[DEVICE_ACKNOWLEDGE as u8],
        );

        for offset in [
            VIRTIO_PCI_COMMON_MSIX_CONFIG,
            VIRTIO_PCI_COMMON_QUEUE_MSIX_VECTOR,
        ] {
            let offset = COMMON_CONFIG_BAR_OFFSET + offset;
            for (vector, expected) in [
                (0u16, 0u16),
                (1, 1),
                (2, VIRTQ_MSI_NO_VECTOR),
                (0xf000, VIRTQ_MSI_NO_VECTOR),
                (0, 0),
                (VIRTQ_MSI_NO_VECTOR, VIRTQ_MSI_NO_VECTOR),
                (1, 1),
            ] {
                dev.write_bar(
                    VIRTIO_CONFIG_BAR_INDEX,
                    offset,
                    &vector.to_le_bytes(),
                );
                let mut read_back = [0; 2];
                dev.read_bar(VIRTIO_CONFIG_BAR_INDEX, offset, &mut read_back);
                assert_eq!(
                    u16::from_le_bytes(read_back),
                    expected,
                    "offset {offset:#x}, vector {vector:#x}"
                );
            }
        }
    }

    // A doorbell that reaches write_bar (e.g. delivered through the
    // VIRTIO_PCI_CAP_PCI_CFG window rather than a mapped BAR) must signal the
    // matching queue eventfd, not be dropped.
    #[test]
    fn notification_write_bar_signals_matching_queue_eventfd() {
        let mut dev = make_virtio_pci_device_with_queues(2);

        // Ring queue 1's doorbell the way write_cap_pci_cfg() would:
        // write_bar(0, notify_offset, ..).
        let offset = NOTIFICATION_BAR_OFFSET + u64::from(NOTIFY_OFF_MULTIPLIER);
        dev.write_bar(0, offset, &[0u8, 0u8]);

        // Queue 1 got exactly one notification; queue 0 was untouched (its
        // non-blocking eventfd read returns an error).
        assert_eq!(dev.queue_evts()[1].read().unwrap(), 1);
        dev.queue_evts()[0].read().unwrap_err();
    }

    // Each notify offset must map to its own queue, so a doorbell for queue 0
    // never wakes queue 1 and vice versa.
    #[test]
    fn notification_write_bar_targets_only_the_addressed_queue() {
        let mut dev = make_virtio_pci_device_with_queues(2);

        dev.write_bar(0, NOTIFICATION_BAR_OFFSET, &[0u8, 0u8]);

        assert_eq!(dev.queue_evts()[0].read().unwrap(), 1);
        dev.queue_evts()[1].read().unwrap_err();
    }

    #[test]
    fn pci_cfg_window_offset_routes_to_matching_bar_register() {
        let mut dev = make_virtio_pci_device_with_queues(2);
        dev.common_config.driver_status.store(1, Ordering::Relaxed);

        // Point the 4-byte window at common config 0x14..0x18:
        // - 0x14 (1B): device_status
        // - 0x15 (1B): config_generation
        // - 0x16 (2B): queue_select
        dev.cap_pci_cfg_info.cap.cap.offset =
            Le32::from(VIRTIO_PCI_COMMON_DEVICE_STATUS as u32);
        dev.cap_pci_cfg_info.cap.cap.length = Le32::from(4);

        let hdr_size = size_of::<VirtioPciCap>();
        // Write queue_select = 1 at window_offset = 2 (capability offset 16).
        dev.write_cap_pci_cfg(hdr_size + 2, &1u16.to_le_bytes());

        let mut queue_sel = [0u8; 2];
        dev.read_cap_pci_cfg(hdr_size + 2, &mut queue_sel);
        assert_eq!(u16::from_le_bytes(queue_sel), 1);

        let mut status = [0u8; 1];
        dev.read_cap_pci_cfg(hdr_size, &mut status);
        assert_eq!(status[0], 1);
    }

    #[test]
    fn pci_cfg_cross_boundary_access_splits_header_and_window() {
        let mut dev = make_virtio_pci_device_with_queues(2);
        dev.common_config.driver_status.store(1, Ordering::Relaxed);

        // Target queue_select (2-byte RW register at common config 0x16).
        dev.cap_pci_cfg_info.cap.cap.offset =
            Le32::from(VIRTIO_PCI_COMMON_QUEUE_SELECT as u32);
        dev.cap_pci_cfg_info.cap.cap.length = Le32::from(2);

        // 4-byte write at offset 12 crosses the 14-byte VirtioPciCap header:
        // - bytes 12..14 write the upper 2 bytes of cap.length (0x0000)
        // - bytes 14..16 write 2 bytes into pci_cfg_data (queue_select = 1)
        dev.write_cap_pci_cfg(12, &[0x00, 0x00, 0x01, 0x00]);

        let mut buf = [0u8; 4];
        dev.read_cap_pci_cfg(12, &mut buf);
        assert_eq!(buf, [0x00, 0x00, 0x01, 0x00]);
    }
}
