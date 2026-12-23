// Copyright 2018 The Chromium OS Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE-BSD-3-Clause file.
//
// SPDX-License-Identifier: Apache-2.0 AND BSD-3-Clause

use std::any::Any;
use std::collections::BTreeMap;
use std::ops::DerefMut;
use std::sync::{Arc, Barrier, Mutex};
use std::{io, process, result};

use log::error;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use vm_device::{Bus, BusDevice, BusDeviceSync, BusError};
use vm_migration::{Migratable, MigratableError, Pausable, Snapshot, Snapshottable, Transportable};

use crate::PciBdf;
use crate::configuration::{
    PciBarConfiguration, PciBarRegionType, PciBridgeSubclass, PciCapability, PciCapabilityId,
    PciClassCode, PciConfiguration,
};
use crate::device::{DeviceRelocation, PciDevice, UNASSIGNED_BAR_ADDRESS};

/// Denotes the PCI device ID of a bus' root bridge device.
pub const PCI_ROOT_DEVICE_ID: u8 = 0;
/// Denotes the maximum number of PCI devices allowed on a bus. 32 per PCI spec.
pub const NUM_DEVICE_IDS: u8 = 32;

const VENDOR_ID_INTEL: u16 = 0x8086;
const DEVICE_ID_INTEL_VIRT_PCIE_HOST: u16 = 0x0d57;

/// Errors for device manager.
#[derive(Error, Debug)]
pub enum PciRootError {
    /// Could not find an available device slot on the PCI bus.
    #[error("All {NUM_DEVICE_IDS} device slots on the PCI bus are in use")]
    NoPciDeviceSlotAvailable,
    /// Invalid PCI device identifier provided.
    #[error("Invalid PCI device identifier provided: {0}")]
    InvalidPciDeviceSlot(usize),
    /// Valid PCI device identifier but already used.
    #[error("Valid PCI device identifier but already used: {0}")]
    AlreadyInUsePciDeviceSlot(usize),
    /// Failed to update a BAR address range on the I/O or MMIO bus.
    #[error("Failed to update BAR {bar} address range")]
    UpdateBarRange {
        bar: usize,
        #[source]
        source: BusError,
    },
    /// Failed to update device mappings for a BAR.
    #[error("Failed to relocate BAR {bar}")]
    MoveBar {
        bar: usize,
        #[source]
        source: io::Error,
    },
}
pub(crate) type Result<T> = result::Result<T, PciRootError>;

struct RootPcieCapability;

impl PciCapability for RootPcieCapability {
    fn bytes(&self) -> &[u8] {
        const VERSION: u8 = 2;
        const ROOT_COMPLEX_INTEGRATED_ENDPOINT: u8 = 0x9;
        const ROLE_BASED_ERROR_REPORTING: u8 = 1 << 7;
        const PAYLOAD: [u8; 0x3c - 2] = {
            let mut bytes = [0; 0x3c - 2];
            bytes[0] = (ROOT_COMPLEX_INTEGRATED_ENDPOINT << 4) | VERSION;
            bytes[3] = ROLE_BASED_ERROR_REPORTING;
            bytes
        };
        &PAYLOAD
    }

    fn id(&self) -> PciCapabilityId {
        PciCapabilityId::PciExpress
    }
}

/// Emulates the PCI Root bridge device.
pub struct PciRoot {
    /// Configuration space.
    config: PciConfiguration,
}

impl PciRoot {
    /// Create an empty PCI root bridge.
    pub fn new(config: Option<PciConfiguration>) -> Self {
        let config = config.unwrap_or_else(|| {
            let mut config = PciConfiguration::new(
                VENDOR_ID_INTEL,
                DEVICE_ID_INTEL_VIRT_PCIE_HOST,
                0,
                PciClassCode::BridgeDevice,
                &PciBridgeSubclass::HostBridge,
                None,
                0,
                0,
                None,
                None,
            );
            config
                .add_capability(&RootPcieCapability)
                .expect("PCI Express capability fits in empty host bridge configuration space");
            config
        });
        PciRoot { config }
    }
}

impl PciDevice for PciRoot {
    fn write_config_register(
        &mut self,
        reg_idx: usize,
        offset: u64,
        data: &[u8],
    ) -> Option<Arc<Barrier>> {
        self.config.write_config_register(reg_idx, offset, data);
        None
    }

    fn read_config_register(&mut self, reg_idx: usize) -> u32 {
        self.config.read_reg(reg_idx)
    }

    fn bar_address(&self, bar_idx: usize) -> Option<u64> {
        self.config.bar_address(bar_idx)
    }

    fn as_any_mut(&mut self) -> &mut dyn Any {
        self
    }

    fn id(&self) -> Option<String> {
        None
    }

    fn bdf(&self) -> PciBdf {
        PciBdf::new(0, 0, PCI_ROOT_DEVICE_ID, 0)
    }
}

/// Forwards accesses on the I/O and MMIO buses to one BAR of a PCI device.
struct PciBarBusDevice {
    device: Arc<Mutex<dyn PciDevice>>,
    bar_idx: usize,
}

impl BusDeviceSync for PciBarBusDevice {
    fn read(&self, _base: u64, offset: u64, data: &mut [u8]) {
        self.device
            .lock()
            .unwrap()
            .read_bar(self.bar_idx, offset, data);
    }

    fn write(&self, _base: u64, offset: u64, data: &[u8]) -> Option<Arc<Barrier>> {
        self.device
            .lock()
            .unwrap()
            .write_bar(self.bar_idx, offset, data)
    }
}

struct PciBar {
    bus_device: Arc<PciBarBusDevice>,
    config: PciBarConfiguration,
    /// Guest address where this BAR is currently mapped on the I/O or MMIO
    /// bus. Differs from PCI config space while decoding is disabled, during
    /// a BAR size probe, or while a move is pending due to an overlap.
    mapped_address: u64,
}

impl PciBar {
    fn update_bus_range(
        &self,
        io_bus: &Bus,
        mmio_bus: &Bus,
        old_base: u64,
        new_base: u64,
    ) -> result::Result<(), BusError> {
        let bus = if self.config.region_type() == PciBarRegionType::IoRegion {
            io_bus
        } else {
            mmio_bus
        };
        let len = self.config.size();
        match (old_base, new_base) {
            (UNASSIGNED_BAR_ADDRESS, UNASSIGNED_BAR_ADDRESS) => Ok(()),
            (UNASSIGNED_BAR_ADDRESS, _) => bus.insert(
                Arc::clone(&self.bus_device) as Arc<dyn BusDeviceSync>,
                new_base,
                len,
            ),
            (_, UNASSIGNED_BAR_ADDRESS) => bus.remove(old_base, len),
            _ => bus.update_range(old_base, len, new_base, len),
        }
    }

    fn relocate(
        &mut self,
        io_bus: &Bus,
        mmio_bus: &Bus,
        device_reloc: &dyn DeviceRelocation,
        new_base: u64,
        dev: &mut dyn PciDevice,
    ) -> Result<()> {
        let idx = self.config.idx();
        let old_base = self.mapped_address;
        if new_base == UNASSIGNED_BAR_ADDRESS {
            device_reloc
                .move_bar(idx, old_base, new_base, dev)
                .map_err(|source| PciRootError::MoveBar { bar: idx, source })?;
            self.update_bus_range(io_bus, mmio_bus, old_base, new_base)
                .map_err(|source| PciRootError::UpdateBarRange { bar: idx, source })?;
        } else {
            self.update_bus_range(io_bus, mmio_bus, old_base, new_base)
                .map_err(|source| PciRootError::UpdateBarRange { bar: idx, source })?;
            device_reloc
                .move_bar(idx, old_base, new_base, dev)
                .map_err(|source| PciRootError::MoveBar { bar: idx, source })?;
        }
        self.mapped_address = new_base;
        Ok(())
    }
}

struct PciBusDevice {
    device: Arc<Mutex<dyn PciDevice>>,
    bars: Vec<PciBar>,
}

impl PciBusDevice {
    fn new(device: Arc<Mutex<dyn PciDevice>>, bars: &[PciBarConfiguration]) -> Self {
        let bars = bars
            .iter()
            .map(|&config| PciBar {
                bus_device: Arc::new(PciBarBusDevice {
                    device: Arc::clone(&device),
                    bar_idx: config.idx(),
                }),
                config,
                mapped_address: UNASSIGNED_BAR_ADDRESS,
            })
            .collect();
        Self { device, bars }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DeviceIdState {
    Free,
    Reserved,
    Allocated,
}

pub struct PciBus {
    /// Devices attached to this bus.
    devices: BTreeMap<u8, PciBusDevice>,
    device_reloc: Arc<dyn DeviceRelocation>,
    io_bus: Arc<Bus>,
    mmio_bus: Arc<Bus>,
    device_ids: [DeviceIdState; NUM_DEVICE_IDS as usize],
}

impl PciBus {
    pub fn new(
        pci_root: Option<PciRoot>,
        device_reloc: Arc<dyn DeviceRelocation>,
        io_bus: Arc<Bus>,
        mmio_bus: Arc<Bus>,
    ) -> Self {
        let mut devices = BTreeMap::new();
        let mut device_ids = [DeviceIdState::Free; NUM_DEVICE_IDS as usize];

        if let Some(pci_root) = pci_root {
            let device: Arc<Mutex<dyn PciDevice>> = Arc::new(Mutex::new(pci_root));
            devices.insert(PCI_ROOT_DEVICE_ID, PciBusDevice::new(device, &[]));
            device_ids[PCI_ROOT_DEVICE_ID as usize] = DeviceIdState::Allocated;
        }

        PciBus {
            devices,
            device_reloc,
            io_bus,
            mmio_bus,
            device_ids,
        }
    }

    /// Adds a device to the bus and maps any BARs already assigned on snapshot
    /// restore.
    pub fn add_device(
        &mut self,
        device_id: u8,
        device: Arc<Mutex<dyn PciDevice>>,
        bars: &[PciBarConfiguration],
    ) -> Result<()> {
        let mut pci_bus_device = PciBusDevice::new(device, bars);
        {
            let mut dev = pci_bus_device.device.lock().unwrap();
            for bar in &mut pci_bus_device.bars {
                if bar.config.addr() != UNASSIGNED_BAR_ADDRESS {
                    bar.relocate(
                        &self.io_bus,
                        &self.mmio_bus,
                        &*self.device_reloc,
                        bar.config.addr(),
                        dev.deref_mut(),
                    )?;
                }
            }
        }

        self.devices.insert(device_id, pci_bus_device);
        Ok(())
    }

    pub fn allocated_device_ids(&self) -> impl Iterator<Item = u8> + '_ {
        self.device_ids
            .iter()
            .enumerate()
            .filter_map(|(id, &state)| (state == DeviceIdState::Allocated).then_some(id as u8))
    }

    /// Returns whether the device occupying this slot supports removal.
    ///
    /// Returns `None` if the slot has no device.
    pub fn is_device_removable(&self, device_id: u8) -> Option<bool> {
        self.devices
            .get(&device_id)
            .map(|pci_bus_device| pci_bus_device.device.lock().unwrap().is_removable())
    }

    /// Removes a device from the bus and unmaps its assigned BARs.
    pub fn remove_by_device(&mut self, device: &Arc<Mutex<dyn PciDevice>>) -> Result<()> {
        let Some(device_id) = self.devices.iter().find_map(|(id, pci_bus_device)| {
            Arc::ptr_eq(&pci_bus_device.device, device).then_some(*id)
        }) else {
            return Ok(());
        };

        {
            let pci_bus_device = self.devices.get_mut(&device_id).unwrap();
            let mut dev = device.lock().unwrap();
            for bar in &mut pci_bus_device.bars {
                if bar.mapped_address != UNASSIGNED_BAR_ADDRESS {
                    bar.relocate(
                        &self.io_bus,
                        &self.mmio_bus,
                        &*self.device_reloc,
                        UNASSIGNED_BAR_ADDRESS,
                        dev.deref_mut(),
                    )?;
                }
            }
        }

        self.devices.remove(&device_id);
        if let Err(e) = self.update_bar_mappings() {
            error!("FATAL: Failed updating PCI BAR mappings: {e:?}");
            process::exit(1);
        }
        Ok(())
    }

    /// Reserves a PCI device ID on the bus, marking it as in-use so
    /// that automatic allocation will not use it.
    ///
    /// - `id`: Preferred ID to reserve on the bus.
    ///
    /// ## Errors
    ///
    /// * Returns [`PciRootError::AlreadyInUsePciDeviceSlot`] if the
    ///   slot is already reserved or allocated.
    /// * Returns [`PciRootError::InvalidPciDeviceSlot`] if the slot
    ///   exceeds [`NUM_DEVICE_IDS`].
    pub fn reserve_device_id(&mut self, id: u8) -> Result<u8> {
        let idx = id as usize;
        if idx < NUM_DEVICE_IDS as usize {
            if self.device_ids[idx] == DeviceIdState::Free {
                self.device_ids[idx] = DeviceIdState::Reserved;
                Ok(id)
            } else {
                Err(PciRootError::AlreadyInUsePciDeviceSlot(idx))
            }
        } else {
            Err(PciRootError::InvalidPciDeviceSlot(idx))
        }
    }

    /// Allocates a PCI device ID on the bus.
    ///
    /// - `id`: ID to allocate on the bus. If [`None`], the next free
    ///   device ID on the bus is allocated, else the ID given is
    ///   allocated
    ///
    /// ## Errors
    ///
    /// * Returns [`PciRootError::AlreadyInUsePciDeviceSlot`] in case
    ///   the ID requested is already allocated.
    /// * Returns [`PciRootError::InvalidPciDeviceSlot`] in case the
    ///   requested ID exceeds the maximum number of devices allowed per
    ///   bus (see [`NUM_DEVICE_IDS`]).
    /// * If `id` is [`None`]: Returns
    ///   [`PciRootError::NoPciDeviceSlotAvailable`] if no free device
    ///   slot is available on the bus.
    pub fn allocate_device_id(&mut self, id: Option<u8>) -> Result<u8> {
        if let Some(idx) = id.map(|i| i as usize) {
            if idx < NUM_DEVICE_IDS as usize {
                if self.device_ids[idx] == DeviceIdState::Allocated {
                    Err(PciRootError::AlreadyInUsePciDeviceSlot(idx))
                } else {
                    self.device_ids[idx] = DeviceIdState::Allocated;
                    Ok(idx as u8)
                }
            } else {
                Err(PciRootError::InvalidPciDeviceSlot(idx))
            }
        } else {
            for (idx, device_id) in self.device_ids.iter_mut().enumerate() {
                if *device_id == DeviceIdState::Free {
                    *device_id = DeviceIdState::Allocated;
                    return Ok(idx as u8);
                }
            }
            Err(PciRootError::NoPciDeviceSlotAvailable)
        }
    }

    /// Frees a PCI device ID on the bus.
    ///
    /// - `id`: ID to free on the bus.
    ///
    /// ## Errors
    /// * Returns [`PciRootError::InvalidPciDeviceSlot`] if the slot
    ///   exceeds [`NUM_DEVICE_IDS`].
    pub fn free_device_id(&mut self, id: u8) -> Result<()> {
        if id < NUM_DEVICE_IDS {
            self.device_ids[id as usize] = DeviceIdState::Free;
            Ok(())
        } else {
            Err(PciRootError::InvalidPciDeviceSlot(id as usize))
        }
    }

    fn write_config_register(
        &mut self,
        device_id: u8,
        register: usize,
        offset: u64,
        data: &[u8],
    ) -> Option<Arc<Barrier>> {
        let ret = self
            .devices
            .get(&device_id)?
            .device
            .lock()
            .unwrap()
            .write_config_register(register, offset, data);
        if let Err(e) = self.update_bar_mappings() {
            error!("FATAL: Failed updating PCI BAR mappings: {e:?}");
            process::exit(1);
        }
        ret
    }

    /// Update every device's I/O and MMIO bus ranges and backing mappings to
    /// match its PCI config space BAR addresses.
    ///
    /// Loops across the bus until no further BAR changes occur so moves that
    /// were blocked by an overlap complete as soon as the conflicting BAR is
    /// moved, disabled, or removed. Overlap errors are expected during guest
    /// resource reassignment: the BAR's previous range is unmapped so swaps
    /// and multi-BAR cycles cannot deadlock. Other bus or device relocation
    /// errors are returned to the caller.
    pub fn update_bar_mappings(&mut self) -> Result<()> {
        loop {
            let mut progress = false;
            for d in self.devices.values_mut() {
                if d.bars.is_empty() {
                    continue;
                }
                let mut dev = d.device.lock().unwrap();
                for bar in &mut d.bars {
                    let Some(new_base) = dev.bar_address(bar.config.idx()) else {
                        continue;
                    };
                    let old_base = bar.mapped_address;
                    if new_base == old_base {
                        continue;
                    }
                    match bar.relocate(
                        &self.io_bus,
                        &self.mmio_bus,
                        &*self.device_reloc,
                        new_base,
                        dev.deref_mut(),
                    ) {
                        Ok(()) => progress = true,
                        Err(PciRootError::UpdateBarRange {
                            source: BusError::Overlap { .. },
                            ..
                        }) => {
                            if old_base != UNASSIGNED_BAR_ADDRESS {
                                bar.relocate(
                                    &self.io_bus,
                                    &self.mmio_bus,
                                    &*self.device_reloc,
                                    UNASSIGNED_BAR_ADDRESS,
                                    dev.deref_mut(),
                                )?;
                                progress = true;
                            }
                        }
                        Err(e) => return Err(e),
                    }
                }
            }
            if !progress {
                return Ok(());
            }
        }
    }
}

pub const PCI_CONFIG_IO_SNAPSHOT_ID: &str = "__pci_config_io";

#[derive(Default, Serialize, Deserialize)]
pub struct PciConfigIoState {
    config_address: u32,
}

pub struct PciConfigIo {
    /// Config space register.
    config_address: u32,
    pci_bus: Arc<Mutex<PciBus>>,
}

impl PciConfigIo {
    pub fn new(pci_bus: Arc<Mutex<PciBus>>, state: Option<PciConfigIoState>) -> Self {
        PciConfigIo {
            config_address: state.unwrap_or_default().config_address,
            pci_bus,
        }
    }

    pub fn config_space_read(&self) -> u32 {
        let enabled = (self.config_address & 0x8000_0000) != 0;
        if !enabled {
            return 0xffff_ffff;
        }

        let (bus, device, function, register) =
            parse_io_config_address(self.config_address & !0x8000_0000);

        // Only support one bus.
        if bus != 0 {
            return 0xffff_ffff;
        }

        // Don't support multi-function devices.
        if function > 0 {
            return 0xffff_ffff;
        }

        self.pci_bus
            .lock()
            .unwrap()
            .devices
            .get(&(device as u8))
            .map_or(0xffff_ffff, |d| {
                d.device.lock().unwrap().read_config_register(register)
            })
    }

    pub fn config_space_write(&mut self, offset: u64, data: &[u8]) -> Option<Arc<Barrier>> {
        if offset as usize + data.len() > 4 {
            return None;
        }

        let enabled = (self.config_address & 0x8000_0000) != 0;
        if !enabled {
            return None;
        }

        let (bus, device, function, register) =
            parse_io_config_address(self.config_address & !0x8000_0000);

        // Only support bus 0 and single-function devices.
        if bus != 0 || function > 0 {
            return None;
        }

        self.pci_bus
            .lock()
            .unwrap()
            .write_config_register(device as u8, register, offset, data)
    }

    fn set_config_address(&mut self, offset: u64, data: &[u8]) {
        if offset == 0
            && let Some(&bytes) = data.as_array::<4>()
        {
            self.config_address = u32::from_le_bytes(bytes);
        }
    }
}

impl BusDevice for PciConfigIo {
    fn read(&mut self, _base: u64, offset: u64, data: &mut [u8]) {
        // `offset` is relative to 0xcf8
        let value = match offset {
            0..=3 => self.config_address,
            4..=7 => self.config_space_read(),
            _ => 0xffff_ffff,
        };

        // Only allow reads to the register boundary.
        let start = offset as usize % 4;
        let end = start + data.len();
        if end <= 4 {
            for i in start..end {
                data[i - start] = (value >> (i * 8)) as u8;
            }
        } else {
            for d in data {
                *d = 0xff;
            }
        }
    }

    fn write(&mut self, _base: u64, offset: u64, data: &[u8]) -> Option<Arc<Barrier>> {
        // `offset` is relative to 0xcf8
        match offset {
            o @ 0..=3 => {
                self.set_config_address(o, data);
                None
            }
            o @ 4..=7 => self.config_space_write(o - 4, data),
            _ => None,
        }
    }
}

impl Snapshottable for PciConfigIo {
    fn id(&self) -> String {
        PCI_CONFIG_IO_SNAPSHOT_ID.to_string()
    }

    fn snapshot(&mut self) -> result::Result<Snapshot, MigratableError> {
        Snapshot::new_from_state(&PciConfigIoState {
            config_address: self.config_address,
        })
    }
}

impl Pausable for PciConfigIo {}
impl Transportable for PciConfigIo {}
impl Migratable for PciConfigIo {}

/// Emulates PCI memory-mapped configuration access mechanism.
pub struct PciConfigMmio {
    pci_bus: Arc<Mutex<PciBus>>,
}

impl PciConfigMmio {
    pub fn new(pci_bus: Arc<Mutex<PciBus>>) -> Self {
        PciConfigMmio { pci_bus }
    }

    fn config_space_read(&self, config_address: u32) -> u32 {
        let (bus, device, function, register) = parse_mmio_config_address(config_address);

        // Only support bus 0 and single-function devices.
        if bus != 0 || function > 0 {
            return 0xffff_ffff;
        }

        self.pci_bus
            .lock()
            .unwrap()
            .devices
            .get(&(device as u8))
            .map_or(0xffff_ffff, |d| {
                d.device.lock().unwrap().read_config_register(register)
            })
    }

    fn config_space_write(
        &mut self,
        config_address: u32,
        offset: u64,
        data: &[u8],
    ) -> Option<Arc<Barrier>> {
        if offset as usize + data.len() > 4 {
            return None;
        }

        let (bus, device, function, register) = parse_mmio_config_address(config_address);

        // Only support bus 0 and single-function devices.
        if bus != 0 || function > 0 {
            return None;
        }

        self.pci_bus
            .lock()
            .unwrap()
            .write_config_register(device as u8, register, offset, data)
    }
}

impl BusDevice for PciConfigMmio {
    fn read(&mut self, _base: u64, offset: u64, data: &mut [u8]) {
        // Only allow reads to the register boundary.
        let start = offset as usize % 4;
        let end = start + data.len();
        if end > 4 || offset > u64::from(u32::MAX) {
            for d in data {
                *d = 0xff;
            }
            return;
        }

        let value = self.config_space_read(offset as u32);
        for i in start..end {
            data[i - start] = (value >> (i * 8)) as u8;
        }
    }

    fn write(&mut self, _base: u64, offset: u64, data: &[u8]) -> Option<Arc<Barrier>> {
        if offset > u64::from(u32::MAX) {
            return None;
        }
        self.config_space_write(offset as u32, offset % 4, data)
    }
}

fn shift_and_mask(value: u32, offset: usize, mask: u32) -> usize {
    ((value >> offset) & mask) as usize
}

// Parse the MMIO address offset to a (bus, device, function, register) tuple.
// See section 7.2.2 PCI Express Enhanced Configuration Access Mechanism (ECAM)
// from the Pci Express Base Specification Revision 5.0 Version 1.0.
fn parse_mmio_config_address(config_address: u32) -> (usize, usize, usize, usize) {
    const BUS_NUMBER_OFFSET: usize = 20;
    const BUS_NUMBER_MASK: u32 = 0x00ff;
    const DEVICE_NUMBER_OFFSET: usize = 15;
    const DEVICE_NUMBER_MASK: u32 = 0x1f;
    const FUNCTION_NUMBER_OFFSET: usize = 12;
    const FUNCTION_NUMBER_MASK: u32 = 0x07;
    const REGISTER_NUMBER_OFFSET: usize = 2;
    const REGISTER_NUMBER_MASK: u32 = 0x3ff;

    (
        shift_and_mask(config_address, BUS_NUMBER_OFFSET, BUS_NUMBER_MASK),
        shift_and_mask(config_address, DEVICE_NUMBER_OFFSET, DEVICE_NUMBER_MASK),
        shift_and_mask(config_address, FUNCTION_NUMBER_OFFSET, FUNCTION_NUMBER_MASK),
        shift_and_mask(config_address, REGISTER_NUMBER_OFFSET, REGISTER_NUMBER_MASK),
    )
}

// Parse the CONFIG_ADDRESS register to a (bus, device, function, register) tuple.
fn parse_io_config_address(config_address: u32) -> (usize, usize, usize, usize) {
    const BUS_NUMBER_OFFSET: usize = 16;
    const BUS_NUMBER_MASK: u32 = 0x00ff;
    const DEVICE_NUMBER_OFFSET: usize = 11;
    const DEVICE_NUMBER_MASK: u32 = 0x1f;
    const FUNCTION_NUMBER_OFFSET: usize = 8;
    const FUNCTION_NUMBER_MASK: u32 = 0x07;
    const REGISTER_NUMBER_OFFSET: usize = 2;
    const REGISTER_NUMBER_MASK: u32 = 0x3f;

    (
        shift_and_mask(config_address, BUS_NUMBER_OFFSET, BUS_NUMBER_MASK),
        shift_and_mask(config_address, DEVICE_NUMBER_OFFSET, DEVICE_NUMBER_MASK),
        shift_and_mask(config_address, FUNCTION_NUMBER_OFFSET, FUNCTION_NUMBER_MASK),
        shift_and_mask(config_address, REGISTER_NUMBER_OFFSET, REGISTER_NUMBER_MASK),
    )
}

#[cfg(test)]
mod tests {
    use std::error::Error;
    use std::result::Result;
    use std::{assert_matches, io};

    use super::*;

    #[derive(Debug)]
    /// Helper struct that mocks the implementation of DeviceRelocation
    struct MockDeviceRelocation;

    impl DeviceRelocation for MockDeviceRelocation {
        fn move_bar(
            &self,
            _bar_idx: usize,
            _old_base: u64,
            _new_base: u64,
            _pci_dev: &mut dyn PciDevice,
        ) -> Result<(), io::Error> {
            Ok(())
        }
    }

    fn setup_bus() -> PciBus {
        let pci_root = PciRoot::new(None);
        let mock_device_reloc = Arc::new(MockDeviceRelocation {});
        PciBus::new(
            Some(pci_root),
            mock_device_reloc,
            Arc::new(Bus::new()),
            Arc::new(Bus::new()),
        )
    }

    fn setup_bus_without_host_bridge() -> PciBus {
        PciBus::new(
            None,
            Arc::new(MockDeviceRelocation {}),
            Arc::new(Bus::new()),
            Arc::new(Bus::new()),
        )
    }

    #[test]
    fn host_bridge_advertises_pcie_capability() {
        let mut config_mmio = PciConfigMmio::new(Arc::new(Mutex::new(setup_bus())));
        let mut status = [0; 2];
        config_mmio.read(0, 0x06, &mut status);
        assert_ne!(u16::from_le_bytes(status) & (1 << 4), 0);

        let mut pointer = [0];
        config_mmio.read(0, 0x34, &mut pointer);
        assert!((0x40..=0xc4).contains(&pointer[0]));
        assert_eq!(pointer[0] & 3, 0);
        let offset = u64::from(pointer[0]);

        let mut capability = [0; 4];
        config_mmio.read(0, offset, &mut capability);
        assert_eq!(capability, [0x10, 0, 0x92, 0]);

        config_mmio.write(0, offset + 2, &[0xff, 0xff]);
        config_mmio.read(0, offset, &mut capability);
        assert_eq!(capability, [0x10, 0, 0x92, 0]);

        let mut device_capabilities = [0; 4];
        config_mmio.read(0, offset + 4, &mut device_capabilities);
        assert_eq!(u32::from_le_bytes(device_capabilities), 1 << 15);
    }

    #[test]
    fn set_config_address() {
        let initial = 0x1122_3344;
        let test_cases: &[(u64, &[u8], u32)] = &[
            (0, &[0xaa], initial),
            (1, &[0xaa], initial),
            (2, &[0xaa], initial),
            (3, &[0xaa], initial),
            (0, &[0xaa, 0x55], initial),
            (1, &[0xaa, 0x55], initial),
            (2, &[0xaa, 0x55], initial),
            (0, &[0xaa, 0x55, 0xcc, 0x77], 0x77cc_55aa),
        ];

        for (offset, data, expected) in test_cases {
            let pci_bus = Arc::new(Mutex::new(setup_bus()));
            let mut config_io = PciConfigIo::new(pci_bus, None);
            config_io.config_address = initial;

            config_io.write(0, *offset, data);

            assert_eq!(config_io.config_address, *expected);
        }
    }

    #[test]
    // Test that requesting specific ID work
    fn allocate_device_id_request_id() -> Result<(), Box<dyn Error>> {
        // The first address is occupied by the root
        let mut bus = setup_bus();
        let max_id = NUM_DEVICE_IDS - 1;
        assert_eq!(0x01_u8, bus.allocate_device_id(Some(0x01))?);
        assert_eq!(0x10_u8, bus.allocate_device_id(Some(0x10))?);
        assert_eq!(max_id, bus.allocate_device_id(Some(max_id))?);
        Ok(())
    }

    #[test]
    fn allocate_device_id_zero_is_taken_by_the_host_bridge() {
        let mut bus = setup_bus();
        assert_matches!(
            bus.allocate_device_id(Some(PCI_ROOT_DEVICE_ID)),
            Err(PciRootError::AlreadyInUsePciDeviceSlot(0))
        );
    }

    #[test]
    fn allocate_device_id_zero_without_host_bridge() -> Result<(), Box<dyn Error>> {
        let mut bus = setup_bus_without_host_bridge();
        assert!(bus.devices.is_empty());

        assert_eq!(
            PCI_ROOT_DEVICE_ID,
            bus.allocate_device_id(Some(PCI_ROOT_DEVICE_ID))?
        );
        assert_matches!(
            bus.allocate_device_id(Some(PCI_ROOT_DEVICE_ID)),
            Err(PciRootError::AlreadyInUsePciDeviceSlot(0))
        );
        Ok(())
    }

    #[test]
    fn allocate_device_id_next_free_without_host_bridge() {
        let mut bus = setup_bus_without_host_bridge();
        for expected_id in 0..NUM_DEVICE_IDS {
            assert_eq!(expected_id, bus.allocate_device_id(None).unwrap());
        }
    }

    #[test]
    // Test that reserved IDs are skipped by automatic allocation
    fn allocate_device_id_fills_gaps() -> Result<(), Box<dyn Error>> {
        // The first address is occupied by the root
        let mut bus = setup_bus();
        bus.reserve_device_id(0x01)?;
        bus.reserve_device_id(0x03)?;
        bus.reserve_device_id(0x06)?;
        assert_eq!(0x02_u8, bus.allocate_device_id(None)?);
        assert_eq!(0x04_u8, bus.allocate_device_id(None)?);
        assert_eq!(0x05_u8, bus.allocate_device_id(None)?);
        assert_eq!(0x07_u8, bus.allocate_device_id(None)?);
        Ok(())
    }

    #[test]
    // Test that reserving the same ID twice fails
    fn reserve_device_id_twice_fails() -> Result<(), Box<dyn Error>> {
        let mut bus = setup_bus();
        let max_id = NUM_DEVICE_IDS - 1;
        bus.reserve_device_id(max_id)?;
        let result = bus.reserve_device_id(max_id);
        assert_matches!(
            result,
            Err(PciRootError::AlreadyInUsePciDeviceSlot(x)) if x == usize::from(max_id)
        );
        Ok(())
    }

    #[test]
    // Test that allocating a previously reserved ID succeeds (idempotent)
    fn allocate_device_id_after_reserve() -> Result<(), Box<dyn Error>> {
        let mut bus = setup_bus();
        bus.reserve_device_id(0x10)?;
        assert_eq!(0x10_u8, bus.allocate_device_id(Some(0x10))?);
        Ok(())
    }

    #[test]
    fn allocated_device_ids() -> Result<(), Box<dyn Error>> {
        let mut bus = setup_bus();
        let id = bus.reserve_device_id(0x10)?;
        assert!(bus.allocated_device_ids().eq([PCI_ROOT_DEVICE_ID]));

        bus.allocate_device_id(Some(id))?;
        assert!(bus.allocated_device_ids().eq([PCI_ROOT_DEVICE_ID, id]));

        bus.free_device_id(id)?;
        assert!(bus.allocated_device_ids().eq([PCI_ROOT_DEVICE_ID]));
        Ok(())
    }

    #[test]
    // Test to request an invalid ID
    fn allocate_device_id_request_invalid_id_fails() -> Result<(), Box<dyn Error>> {
        let mut bus = setup_bus();
        let max_id = NUM_DEVICE_IDS + 1;
        let result = bus.allocate_device_id(Some(max_id));
        assert_matches!(
            result,
            Err(PciRootError::InvalidPciDeviceSlot(x)) if x == usize::from(max_id)
        );
        Ok(())
    }

    #[test]
    // Test to acquire an ID when all IDs were already acquired
    fn allocate_device_id_none_left() {
        // The first address is occupied by the root
        let mut bus = setup_bus();
        for expected_id in 1..NUM_DEVICE_IDS {
            assert_eq!(expected_id, bus.allocate_device_id(None).unwrap());
        }
        let result = bus.allocate_device_id(None);
        assert_matches!(result, Err(PciRootError::NoPciDeviceSlotAvailable));
    }

    #[test]
    fn ecam_rejects_unsupported_functions() {
        let pci_bus = Arc::new(Mutex::new(setup_bus()));
        let mut ecam = PciConfigMmio::new(pci_bus);

        let mut vendor_device = [0u8; 4];
        ecam.read(0, 0, &mut vendor_device);
        assert_ne!(u32::from_le_bytes(vendor_device), 0xffff_ffff);

        // Bus 1 and functions 1..=7 return all ones and ignore writes.
        let mut buf = [0u8; 4];
        ecam.read(0, 1 << 20, &mut buf);
        assert_eq!(u32::from_le_bytes(buf), 0xffff_ffff);

        for function in 1..8u64 {
            let fn_base = function << 12;
            ecam.read(0, fn_base, &mut buf);
            assert_eq!(u32::from_le_bytes(buf), 0xffff_ffff);
            ecam.write(0, fn_base + 0x0c, &[0x40]);
        }

        let mut cache_line = [0u8; 1];
        ecam.read(0, 0x0c, &mut cache_line);
        assert_eq!(cache_line[0], 0);

        ecam.write(0, 0x0c, &[0x40]);
        ecam.read(0, 0x0c, &mut cache_line);
        assert_eq!(cache_line[0], 0x40);
    }

    #[derive(Default)]
    struct RecordingReloc {
        moves: Mutex<Vec<(u8, usize, u64, u64)>>,
    }

    impl DeviceRelocation for RecordingReloc {
        fn move_bar(
            &self,
            bar_idx: usize,
            old_base: u64,
            new_base: u64,
            pci_dev: &mut dyn PciDevice,
        ) -> Result<(), io::Error> {
            self.moves
                .lock()
                .unwrap()
                .push((pci_dev.bdf().device(), bar_idx, old_base, new_base));
            Ok(())
        }
    }

    struct TestBarDevice {
        bdf: PciBdf,
        config: PciConfiguration,
        tag: u8,
    }

    impl TestBarDevice {
        fn new(device_id: u8, tag: u8, bars: &[PciBarConfiguration]) -> Self {
            let mut config = PciConfiguration::new(
                0x1234,
                0x5678,
                0x1,
                PciClassCode::BridgeDevice,
                &PciBridgeSubclass::HostBridge,
                None,
                0,
                0,
                None,
                None,
            );
            for bar in bars {
                config.add_pci_bar(bar).unwrap();
            }
            config.write_reg(1, 0x0002);
            Self {
                bdf: PciBdf::new(0, 0, device_id, 0),
                config,
                tag,
            }
        }
    }

    impl PciDevice for TestBarDevice {
        fn write_config_register(
            &mut self,
            reg_idx: usize,
            offset: u64,
            data: &[u8],
        ) -> Option<Arc<Barrier>> {
            self.config.write_config_register(reg_idx, offset, data);
            None
        }

        fn read_config_register(&mut self, reg_idx: usize) -> u32 {
            self.config.read_reg(reg_idx)
        }

        fn bar_address(&self, bar_idx: usize) -> Option<u64> {
            self.config.bar_address(bar_idx)
        }

        fn read_bar(&mut self, bar_idx: usize, _offset: u64, data: &mut [u8]) {
            data.fill(self.tag + bar_idx as u8);
        }

        fn as_any_mut(&mut self) -> &mut dyn Any {
            self
        }

        fn id(&self) -> Option<String> {
            None
        }

        fn bdf(&self) -> PciBdf {
            self.bdf
        }
    }

    fn mmio_bar(idx: usize, address: u64) -> PciBarConfiguration {
        PciBarConfiguration::default()
            .set_index(idx)
            .set_address(address)
            .set_size(0x1000)
            .set_region_type(PciBarRegionType::Memory32BitRegion)
    }

    fn read_tag(mmio_bus: &Bus, address: u64) -> Option<u8> {
        let mut buf = [0u8; 1];
        mmio_bus.read(address, &mut buf).ok().map(|()| buf[0])
    }

    #[test]
    fn overlapping_bar_swap_across_devices() {
        let mmio_bus = Arc::new(Bus::new());
        let reloc = Arc::new(RecordingReloc::default());
        let mut bus = PciBus::new(
            None,
            Arc::clone(&reloc) as Arc<dyn DeviceRelocation>,
            Arc::new(Bus::new()),
            Arc::clone(&mmio_bus),
        );

        let bar1 = mmio_bar(0, 0x1000_0000);
        let bar2 = mmio_bar(0, 0x2000_0000);
        let dev1 = Arc::new(Mutex::new(TestBarDevice::new(1, 0x10, &[bar1])));
        let dev2 = Arc::new(Mutex::new(TestBarDevice::new(2, 0x20, &[bar2])));
        bus.add_device(1, dev1, &[bar1]).unwrap();
        bus.add_device(2, dev2, &[bar2]).unwrap();
        reloc.moves.lock().unwrap().clear();

        // Moving dev1 onto dev2's range unmaps dev1 and leaves the move pending.
        bus.write_config_register(1, 4, 0, &0x2000_0000u32.to_le_bytes());
        assert_eq!(read_tag(&mmio_bus, 0x1000_0000), None);
        assert_eq!(read_tag(&mmio_bus, 0x2000_0000), Some(0x20));
        assert_eq!(
            bus.devices[&1].bars[0].mapped_address,
            UNASSIGNED_BAR_ADDRESS
        );

        // Moving dev2 frees its old range. The bus retries dev1 before the config write returns.
        bus.write_config_register(2, 4, 0, &0x1000_0000u32.to_le_bytes());
        assert_eq!(read_tag(&mmio_bus, 0x1000_0000), Some(0x20));
        assert_eq!(read_tag(&mmio_bus, 0x2000_0000), Some(0x10));
        assert_eq!(bus.devices[&1].bars[0].mapped_address, 0x2000_0000);
        assert_eq!(
            *reloc.moves.lock().unwrap(),
            vec![
                (1, 0, 0x1000_0000, UNASSIGNED_BAR_ADDRESS),
                (2, 0, 0x2000_0000, 0x1000_0000),
                (1, 0, UNASSIGNED_BAR_ADDRESS, 0x2000_0000),
            ]
        );
    }

    #[test]
    fn overlapping_bar_three_way_cycle() {
        let mut bus = setup_bus_without_host_bridge();
        let mmio_bus = Arc::clone(&bus.mmio_bus);
        for (device_id, tag, address) in [
            (1, 0x10, 0x1000_0000),
            (2, 0x20, 0x2000_0000),
            (3, 0x30, 0x3000_0000),
        ] {
            let bar = mmio_bar(0, address);
            let device = TestBarDevice::new(device_id, tag, &[bar]);
            bus.add_device(device_id, Arc::new(Mutex::new(device)), &[bar])
                .unwrap();
        }

        // A -> B -> C -> A
        bus.write_config_register(1, 4, 0, &0x2000_0000u32.to_le_bytes());
        assert_eq!(read_tag(&mmio_bus, 0x1000_0000), None);
        assert_eq!(
            bus.devices[&1].bars[0].mapped_address,
            UNASSIGNED_BAR_ADDRESS
        );

        // Moving B frees 0x2000_0000, so A immediately completes while B stays pending.
        bus.write_config_register(2, 4, 0, &0x3000_0000u32.to_le_bytes());
        assert_eq!(read_tag(&mmio_bus, 0x2000_0000), Some(0x10));
        assert_eq!(read_tag(&mmio_bus, 0x3000_0000), Some(0x30));
        assert_eq!(bus.devices[&1].bars[0].mapped_address, 0x2000_0000);
        assert_eq!(
            bus.devices[&2].bars[0].mapped_address,
            UNASSIGNED_BAR_ADDRESS
        );

        // Moving C to 0x1000_0000 frees 0x3000_0000, so B completes.
        bus.write_config_register(3, 4, 0, &0x1000_0000u32.to_le_bytes());
        assert_eq!(read_tag(&mmio_bus, 0x1000_0000), Some(0x30));
        assert_eq!(read_tag(&mmio_bus, 0x2000_0000), Some(0x10));
        assert_eq!(read_tag(&mmio_bus, 0x3000_0000), Some(0x20));
        assert_eq!(bus.devices[&2].bars[0].mapped_address, 0x3000_0000);
    }

    #[test]
    fn overlapping_bar_swap_within_same_device() {
        let mmio_bus = Arc::new(Bus::new());
        let mut bus = PciBus::new(
            None,
            Arc::new(MockDeviceRelocation),
            Arc::new(Bus::new()),
            Arc::clone(&mmio_bus),
        );

        let bars = [mmio_bar(0, 0x1000_0000), mmio_bar(1, 0x2000_0000)];
        bus.add_device(
            1,
            Arc::new(Mutex::new(TestBarDevice::new(1, 0x10, &bars))),
            &bars,
        )
        .unwrap();

        bus.write_config_register(1, 4, 0, &0x2000_0000u32.to_le_bytes());
        assert_eq!(read_tag(&mmio_bus, 0x1000_0000), None);
        assert_eq!(read_tag(&mmio_bus, 0x2000_0000), Some(0x11));

        bus.write_config_register(1, 5, 0, &0x1000_0000u32.to_le_bytes());
        assert_eq!(read_tag(&mmio_bus, 0x1000_0000), Some(0x11));
        assert_eq!(read_tag(&mmio_bus, 0x2000_0000), Some(0x10));
        assert_eq!(bus.devices[&1].bars[0].mapped_address, 0x2000_0000);
        assert_eq!(bus.devices[&1].bars[1].mapped_address, 0x1000_0000);
    }

    #[test]
    fn overlapping_bar_resolved_by_disabling_or_removing_blocker() {
        let mmio_bus = Arc::new(Bus::new());
        let mut bus = PciBus::new(
            None,
            Arc::new(MockDeviceRelocation),
            Arc::new(Bus::new()),
            Arc::clone(&mmio_bus),
        );

        let bar1 = mmio_bar(0, 0x1000_0000);
        let bar2 = mmio_bar(0, 0x2000_0000);
        let dev1: Arc<Mutex<dyn PciDevice>> =
            Arc::new(Mutex::new(TestBarDevice::new(1, 0x10, &[bar1])));
        let dev2: Arc<Mutex<dyn PciDevice>> =
            Arc::new(Mutex::new(TestBarDevice::new(2, 0x20, &[bar2])));
        bus.add_device(1, Arc::clone(&dev1), &[bar1]).unwrap();
        bus.add_device(2, Arc::clone(&dev2), &[bar2]).unwrap();

        // Leave dev1 pending on dev2's range, then disable memory decoding on dev2.
        bus.write_config_register(1, 4, 0, &0x2000_0000u32.to_le_bytes());
        assert_eq!(
            bus.devices[&1].bars[0].mapped_address,
            UNASSIGNED_BAR_ADDRESS
        );
        bus.write_config_register(2, 1, 0, &0u16.to_le_bytes());
        assert_eq!(read_tag(&mmio_bus, 0x2000_0000), Some(0x10));
        assert_eq!(bus.devices[&1].bars[0].mapped_address, 0x2000_0000);

        // Re-enabling dev2 leaves it pending on dev1's range, and removing dev1 unblocks it.
        bus.write_config_register(2, 1, 0, &0x0002u16.to_le_bytes());
        assert_eq!(read_tag(&mmio_bus, 0x2000_0000), Some(0x10));
        assert_eq!(
            bus.devices[&2].bars[0].mapped_address,
            UNASSIGNED_BAR_ADDRESS
        );
        bus.remove_by_device(&dev1).unwrap();
        assert_eq!(read_tag(&mmio_bus, 0x2000_0000), Some(0x20));
        assert_eq!(bus.devices[&2].bars[0].mapped_address, 0x2000_0000);
    }

    #[test]
    fn pending_bar_completes_when_reassigned_or_stays_unmapped_when_disabled() {
        let mmio_bus = Arc::new(Bus::new());
        let mut bus = PciBus::new(
            None,
            Arc::new(MockDeviceRelocation),
            Arc::new(Bus::new()),
            Arc::clone(&mmio_bus),
        );

        let bar1 = mmio_bar(0, 0x1000_0000);
        let bar2 = mmio_bar(0, 0x2000_0000);
        bus.add_device(
            1,
            Arc::new(Mutex::new(TestBarDevice::new(1, 0x10, &[bar1]))),
            &[bar1],
        )
        .unwrap();
        bus.add_device(
            2,
            Arc::new(Mutex::new(TestBarDevice::new(2, 0x20, &[bar2]))),
            &[bar2],
        )
        .unwrap();

        // Permanent overlap terminates without looping, then moving to a free address succeeds.
        bus.write_config_register(1, 4, 0, &0x2000_0000u32.to_le_bytes());
        assert_eq!(
            bus.devices[&1].bars[0].mapped_address,
            UNASSIGNED_BAR_ADDRESS
        );
        bus.write_config_register(1, 4, 0, &0x3000_0000u32.to_le_bytes());
        assert_eq!(read_tag(&mmio_bus, 0x3000_0000), Some(0x10));
        assert_eq!(bus.devices[&1].bars[0].mapped_address, 0x3000_0000);

        // Leaving dev1 pending again and then disabling decoding keeps it
        // unmapped even if dev2 moves.
        bus.write_config_register(1, 4, 0, &0x2000_0000u32.to_le_bytes());
        assert_eq!(
            bus.devices[&1].bars[0].mapped_address,
            UNASSIGNED_BAR_ADDRESS
        );
        bus.write_config_register(1, 1, 0, &0u16.to_le_bytes());
        bus.write_config_register(2, 4, 0, &0x4000_0000u32.to_le_bytes());
        assert_eq!(read_tag(&mmio_bus, 0x2000_0000), None);
        assert_eq!(read_tag(&mmio_bus, 0x4000_0000), Some(0x20));
    }

    #[test]
    fn restored_pending_bar_is_retried_when_blocker_moves() {
        let mut bus = setup_bus_without_host_bridge();
        let mmio_bus = Arc::clone(&bus.mmio_bus);

        // Both devices request the same address, but only dev2 was mapped at snapshot time.
        let bar = mmio_bar(0, 0x2000_0000);
        let dev1 = TestBarDevice::new(1, 0x10, &[bar]);
        let dev2 = TestBarDevice::new(2, 0x20, &[bar]);
        let pending = mmio_bar(0, UNASSIGNED_BAR_ADDRESS);
        bus.add_device(1, Arc::new(Mutex::new(dev1)), &[pending])
            .unwrap();
        assert_eq!(
            bus.devices[&1].bars[0].mapped_address,
            UNASSIGNED_BAR_ADDRESS
        );

        // Adding dev2 at 0x2000_0000 succeeds because dev1 was not eagerly mapped.
        bus.add_device(2, Arc::new(Mutex::new(dev2)), &[bar])
            .unwrap();
        assert_eq!(read_tag(&mmio_bus, 0x2000_0000), Some(0x20));

        // Moving dev2 away retries dev1 and maps it at 0x2000_0000.
        bus.write_config_register(2, 4, 0, &0x3000_0000u32.to_le_bytes());
        assert_eq!(read_tag(&mmio_bus, 0x3000_0000), Some(0x20));
        assert_eq!(read_tag(&mmio_bus, 0x2000_0000), Some(0x10));
        assert_eq!(bus.devices[&1].bars[0].mapped_address, 0x2000_0000);
    }

    #[test]
    fn restored_pending_bar_maps_when_blocker_absent_after_restore() {
        let mmio_bus = Arc::new(Bus::new());
        let mut bus = PciBus::new(
            None,
            Arc::new(MockDeviceRelocation),
            Arc::new(Bus::new()),
            Arc::clone(&mmio_bus),
        );

        // Simulate restore after a snapshot taken between a hot-unplug request
        // (which removed the blocker from VmConfig) and guest eject: dev1's
        // config holds 0x2000_0000 with MEM_EN=1, its saved BAR resource is
        // UNASSIGNED, and the blocker is no longer present.
        let dev1_cfg_bar = mmio_bar(0, 0x2000_0000);
        let dev1_restored_bar = mmio_bar(0, UNASSIGNED_BAR_ADDRESS);

        bus.add_device(
            1,
            Arc::new(Mutex::new(TestBarDevice::new(1, 0x10, &[dev1_cfg_bar]))),
            &[dev1_restored_bar],
        )
        .unwrap();
        assert_eq!(read_tag(&mmio_bus, 0x2000_0000), None);

        bus.update_bar_mappings().unwrap();
        assert_eq!(read_tag(&mmio_bus, 0x2000_0000), Some(0x10));
        assert_eq!(bus.devices[&1].bars[0].mapped_address, 0x2000_0000);
    }

    #[test]
    fn update_bar_mappings_returns_relocation_error() {
        struct FailingReloc;

        impl DeviceRelocation for FailingReloc {
            fn move_bar(
                &self,
                _bar_idx: usize,
                _old_base: u64,
                _new_base: u64,
                _pci_dev: &mut dyn PciDevice,
            ) -> result::Result<(), io::Error> {
                Err(io::Error::other("ioeventfd failed"))
            }
        }

        let mmio_bus = Arc::new(Bus::new());
        let mut bus = PciBus::new(
            None,
            Arc::new(FailingReloc),
            Arc::new(Bus::new()),
            Arc::clone(&mmio_bus),
        );

        let dev1_cfg_bar = mmio_bar(0, 0x2000_0000);
        let dev1_restored_bar = mmio_bar(0, UNASSIGNED_BAR_ADDRESS);
        bus.add_device(
            1,
            Arc::new(Mutex::new(TestBarDevice::new(1, 0x10, &[dev1_cfg_bar]))),
            &[dev1_restored_bar],
        )
        .unwrap();

        assert!(matches!(
            bus.update_bar_mappings(),
            Err(PciRootError::MoveBar { bar: 0, .. })
        ));
    }

    #[test]
    fn add_and_remove_device_manage_bars() {
        let mmio_bus = Arc::new(Bus::new());
        let mut bus = PciBus::new(
            None,
            Arc::new(MockDeviceRelocation),
            Arc::new(Bus::new()),
            Arc::clone(&mmio_bus),
        );
        let mapped = |address| mmio_bus.read(address, &mut [0]).is_ok();

        let dev1: Arc<Mutex<dyn PciDevice>> = Arc::new(Mutex::new(PciRoot::new(None)));
        let bar0 = PciBarConfiguration::default()
            .set_index(0)
            .set_address(0x1000_0000)
            .set_size(0x1000)
            .set_region_type(PciBarRegionType::Memory32BitRegion);
        bus.add_device(1, Arc::clone(&dev1), &[bar0]).unwrap();
        assert!(mapped(0x1000_0000));

        // Adding a device whose BAR overlaps dev1 fails.
        let dev2: Arc<Mutex<dyn PciDevice>> = Arc::new(Mutex::new(PciRoot::new(None)));
        assert_matches!(
            bus.add_device(2, Arc::clone(&dev2), &[bar0]),
            Err(PciRootError::UpdateBarRange { bar: 0, .. })
        );
        assert!(mapped(0x1000_0000));

        bus.remove_by_device(&dev1).unwrap();
        assert!(!mapped(0x1000_0000));
    }
}
