// Copyright 2018 The Chromium OS Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE-BSD-3-Clause file.
//
// SPDX-License-Identifier: Apache-2.0 AND BSD-3-Clause

use std::any::Any;
use std::sync::{Arc, Barrier};
use std::{io, result};

use anyhow::anyhow;
use hypervisor::IoEventAddress;
use log::error;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use vm_allocator::{AddressAllocator, GuestRegion, GuestRegionError, SystemAllocator};
use vm_device::{BusDeviceSync, Resource};
use vm_memory::{Address, GuestAddress, GuestMemoryRegion, GuestUsize};
use vmm_sys_util::eventfd::EventFd;

use crate::configuration::{self, PciBarRegionType};
use crate::{PciBarConfiguration, PciBdf};

#[derive(Error, Debug)]
pub enum Error {
    /// Setup of the device capabilities failed.
    #[error("Setup of the device capabilities failed")]
    CapabilitiesSetup(#[source] configuration::Error),
    /// Allocating guest address space for a BAR failed.
    #[error("Failed to allocate BAR {bar} of size {size:#x}")]
    BarAllocationFailed { bar: usize, size: u64 },
    /// Registering an IO BAR failed.
    #[error("Registering an IO BAR at address {0:#x} failed")]
    IoRegistrationFailed(u64, #[source] configuration::Error),
    /// The resources to restore do not contain the BAR.
    #[error("Missing resource for BAR {0}")]
    MissingResource(usize),
    /// Invalid resource.
    #[error("Invalid resource: {0:?}")]
    InvalidResource(Resource),
}
pub(crate) type Result<T> = result::Result<T, Error>;

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub struct BarReprogrammingParams {
    #[serde(default)]
    pub bar_idx: Option<usize>,
    pub old_base: u64,
    pub new_base: u64,
    pub len: u64,
    pub region_type: PciBarRegionType,
}

pub trait PciDevice: Send {
    /// Allocates the needed PCI BARs space using the `allocate` function which takes a size and
    /// returns an address. Returns a Vec of (GuestAddress, GuestUsize) tuples.
    fn allocate_bars(
        &mut self,
        _allocator: &mut SystemAllocator,
        _mmio32_allocator: &mut AddressAllocator,
        _mmio64_allocator: &mut AddressAllocator,
        _resources: Option<Vec<Resource>>,
    ) -> Result<Vec<PciBarConfiguration>> {
        Ok(Vec::new())
    }

    /// Frees the PCI BARs previously allocated with a call to allocate_bars().
    fn free_bars(
        &mut self,
        _allocator: &mut SystemAllocator,
        _mmio32_allocator: &mut AddressAllocator,
        _mmio64_allocator: &mut AddressAllocator,
    ) -> Result<()> {
        Ok(())
    }

    /// Sets a register in the configuration space.
    /// * `reg_idx` - The index of the config register to modify.
    /// * `offset` - Offset into the register.
    fn write_config_register(
        &mut self,
        reg_idx: usize,
        offset: u64,
        data: &[u8],
    ) -> (Vec<BarReprogrammingParams>, Option<Arc<Barrier>>);
    /// Gets a register from the configuration space.
    /// * `reg_idx` - The index of the config register to read.
    fn read_config_register(&mut self, reg_idx: usize) -> u32;
    /// Reads from BAR `bar_idx` at `offset`.
    fn read_bar(&mut self, _bar_idx: usize, _offset: u64, _data: &mut [u8]) {}
    /// Writes to BAR `bar_idx` at `offset`.
    fn write_bar(&mut self, _bar_idx: usize, _offset: u64, _data: &[u8]) -> Option<Arc<Barrier>> {
        None
    }
    /// Returns the eventfds to signal for guest writes to BAR `bar_idx` when
    /// it is at `base`, with the address of each.
    fn ioeventfds(&self, _bar_idx: usize, _base: u64) -> Vec<(&EventFd, IoEventAddress)> {
        Vec::new()
    }
    /// Relocates the BAR to a different address in guest address space.
    fn move_bar(&mut self, _bar_idx: usize, _new_base: u64) -> result::Result<(), io::Error> {
        Ok(())
    }
    /// Restore BAR address in config space after a failed move_bar.
    /// This rolls back the address update made by detect_bar_reprogramming()
    /// so that the config register stays consistent with the MMIO bus mapping.
    fn restore_bar_addr(&mut self, _params: &BarReprogrammingParams) {}
    /// Provides a mutable reference to the Any trait. This is useful to let
    /// the caller have access to the underlying type behind the trait.
    fn as_any_mut(&mut self) -> &mut dyn Any;

    /// Optionally returns a unique identifier.
    fn id(&self) -> Option<String>;

    /// BDF of this device
    fn bdf(&self) -> PciBdf;

    /// Whether the device supports removal from the PCI bus.
    fn is_removable(&self) -> bool {
        false
    }
}

/// Base address value indicating an unassigned PCI BAR.
pub const UNASSIGNED_BAR_ADDRESS: u64 = 0;

pub trait DeviceRelocation: Send + Sync {
    /// [`UNASSIGNED_BAR_ADDRESS`] for `old_base` or `new_base` in `params`
    /// denotes an unassigned BAR.
    fn move_bar(
        &self,
        params: &BarReprogrammingParams,
        pci_dev: &mut dyn PciDevice,
        bar_bus_device: &Arc<dyn BusDeviceSync>,
    ) -> result::Result<(), io::Error>;
}

/// A host-mapped memory region backing all or part of a PCI BAR.
#[derive(Debug)]
pub struct PciBarRegion {
    region: GuestRegion,
    bar_offset: u64,
}

impl PciBarRegion {
    pub fn new(region: GuestRegion) -> Self {
        Self::with_bar_offset(region, 0)
    }

    pub fn with_bar_offset(region: GuestRegion, bar_offset: u64) -> Self {
        assert!(!region.is_registered());
        Self { region, bar_offset }
    }

    pub fn bar_offset(&self) -> u64 {
        self.bar_offset
    }

    pub fn guest_address(&self) -> Option<GuestAddress> {
        self.region
            .is_registered()
            .then(|| self.region.start_addr())
    }

    pub fn bar_address(&self) -> Option<GuestAddress> {
        self.guest_address()
            .map(|address| GuestAddress(address.raw_value() - self.bar_offset))
    }

    pub fn len(&self) -> GuestUsize {
        self.region.len()
    }

    pub fn is_empty(&self) -> bool {
        self.region.len() == 0
    }

    pub fn size(&self) -> usize {
        self.region.size()
    }

    pub fn as_ptr(&self) -> *mut u8 {
        self.region.as_ptr()
    }

    #[cfg(all(test, feature = "kvm"))]
    pub(crate) fn slot(&self) -> Option<u32> {
        self.region.slot()
    }

    /// Map the region at `bar_address + bar_offset`, restoring any previous
    /// mapping if moving or registering fails.
    pub fn assign(&mut self, bar_address: GuestAddress) -> result::Result<(), GuestRegionError> {
        if self.bar_address() == Some(bar_address) {
            return Err(GuestRegionError::AlreadyRegistered);
        }
        let new_guest_address = bar_address
            .checked_add(self.bar_offset)
            .filter(|address| address.raw_value().checked_add(self.region.len()).is_some())
            .ok_or(GuestRegionError::InvalidGuestAddress(
                bar_address.raw_value(),
            ))?;

        let old_guest_address = self.region.start_addr();
        let was_registered = self.region.is_registered();
        let moved = self
            .region
            .move_guest_address(new_guest_address)
            .and_then(|()| {
                if self.region.is_registered() {
                    Ok(())
                } else {
                    self.region.register()
                }
            });
        moved.inspect_err(|_| {
            let restored = self
                .region
                .move_guest_address(old_guest_address)
                .and_then(|()| {
                    if was_registered && !self.region.is_registered() {
                        self.region.register()
                    } else {
                        Ok(())
                    }
                });
            if let Err(restore_err) = restored {
                error!(
                    "Failed to restore BAR memory mapping: {:#}",
                    anyhow!(restore_err)
                );
            }
        })
    }

    /// Remove the region from guest address space while keeping its host
    /// mapping and reserved slot.
    pub fn unassign(&mut self) -> result::Result<(), GuestRegionError> {
        self.region.unregister()
    }
}

impl From<GuestRegion> for PciBarRegion {
    fn from(region: GuestRegion) -> Self {
        Self::new(region)
    }
}

#[cfg(all(test, feature = "kvm"))]
mod tests {
    use std::assert_matches;
    use std::sync::Mutex;
    use std::sync::atomic::AtomicU32;

    use vm_allocator::MemorySlotAllocator;
    use vm_allocator::page_size::get_page_size;

    use super::*;

    fn make_bar_region(
        vm: &Arc<dyn hypervisor::Vm>,
        slot_allocator: &Arc<MemorySlotAllocator>,
        bar_offset: u64,
    ) -> PciBarRegion {
        let page_size = get_page_size();
        let region = GuestRegion::from_mmap(
            vm_memory::MmapRegion::new(page_size as usize).unwrap(),
            GuestAddress(UNASSIGNED_BAR_ADDRESS),
            Arc::clone(vm),
            Arc::clone(slot_allocator),
            false,
            false,
            false,
            hypervisor::MemoryVisibility::Shared,
        )
        .unwrap();
        PciBarRegion::with_bar_offset(region, bar_offset)
    }

    #[test]
    fn bar_region_assign_move_and_unassign_preserves_backing() {
        let page_size = get_page_size();
        let vm = hypervisor::new()
            .unwrap()
            .create_vm(hypervisor::HypervisorVmConfig::default())
            .unwrap();
        let slot_allocator = Arc::new(MemorySlotAllocator::new(
            Arc::new(AtomicU32::new(0)),
            Arc::new(Mutex::new(Vec::new())),
        ));
        let mut region = make_bar_region(&vm, &slot_allocator, 2 * page_size);
        let host_ptr = region.as_ptr();
        let slot = region.slot();

        assert_eq!(region.bar_address(), None);
        assert_eq!(region.guest_address(), None);
        assert_matches!(region.unassign(), Err(GuestRegionError::NotRegistered));

        for base in [16 * page_size, 32 * page_size] {
            region.assign(GuestAddress(base)).unwrap();
            assert_matches!(
                region.assign(GuestAddress(base)),
                Err(GuestRegionError::AlreadyRegistered)
            );
            assert_eq!(region.bar_address(), Some(GuestAddress(base)));
            assert_eq!(
                region.guest_address(),
                Some(GuestAddress(base + 2 * page_size))
            );
            assert_eq!(region.as_ptr(), host_ptr);
            assert_eq!(region.slot(), slot);
        }

        region.unassign().unwrap();
        assert_matches!(region.unassign(), Err(GuestRegionError::NotRegistered));
        assert_eq!(region.bar_address(), None);
        assert_eq!(region.guest_address(), None);
        assert_eq!(region.as_ptr(), host_ptr);
        assert_eq!(region.slot(), slot);

        region.assign(GuestAddress(16 * page_size)).unwrap();
        assert_eq!(region.bar_address(), Some(GuestAddress(16 * page_size)));
        assert_eq!(region.guest_address(), Some(GuestAddress(18 * page_size)));
    }

    #[test]
    fn bar_region_rejects_overflow_without_changing_mapping() {
        let page_size = get_page_size();
        let vm = hypervisor::new()
            .unwrap()
            .create_vm(hypervisor::HypervisorVmConfig::default())
            .unwrap();
        let slot_allocator = Arc::new(MemorySlotAllocator::new(
            Arc::new(AtomicU32::new(0)),
            Arc::new(Mutex::new(Vec::new())),
        ));
        let mut region = make_bar_region(&vm, &slot_allocator, 2 * page_size);
        let host_ptr = region.as_ptr();

        // Overflow in bar_address + bar_offset and in guest_address + len while unassigned.
        assert!(region.assign(GuestAddress(u64::MAX)).is_err());
        assert!(
            region
                .assign(GuestAddress(u64::MAX - 3 * page_size + 2))
                .is_err()
        );
        assert_eq!(region.bar_address(), None);
        assert_eq!(region.as_ptr(), host_ptr);

        region.assign(GuestAddress(8 * page_size)).unwrap();
        assert!(region.assign(GuestAddress(u64::MAX)).is_err());
        assert_eq!(region.bar_address(), Some(GuestAddress(8 * page_size)));
        assert_eq!(region.guest_address(), Some(GuestAddress(10 * page_size)));
        assert_eq!(region.as_ptr(), host_ptr);
    }

    #[test]
    fn bar_region_restores_previous_mapping_after_failed_relocation() {
        let page_size = get_page_size();
        let vm = hypervisor::new()
            .unwrap()
            .create_vm(hypervisor::HypervisorVmConfig::default())
            .unwrap();
        let slot_allocator = Arc::new(MemorySlotAllocator::new(
            Arc::new(AtomicU32::new(0)),
            Arc::new(Mutex::new(Vec::new())),
        ));
        let mut first = make_bar_region(&vm, &slot_allocator, 0);
        let mut second = make_bar_region(&vm, &slot_allocator, 0);
        let mut unassigned = make_bar_region(&vm, &slot_allocator, 0);
        first.assign(GuestAddress(page_size)).unwrap();
        second.assign(GuestAddress(2 * page_size)).unwrap();
        let second_slot = second.slot();
        let second_ptr = second.as_ptr();
        let unassigned_slot = unassigned.slot();

        first.assign(GuestAddress(4 * page_size)).unwrap();

        // Colliding with `first` leaves `unassigned` unmapped and `second` at its old address.
        unassigned.assign(GuestAddress(4 * page_size)).unwrap_err();
        assert_eq!(unassigned.bar_address(), None);
        assert_eq!(unassigned.slot(), unassigned_slot);

        second.assign(GuestAddress(4 * page_size)).unwrap_err();
        assert_eq!(second.bar_address(), Some(GuestAddress(2 * page_size)));
        assert_eq!(second.slot(), second_slot);
        assert_eq!(second.as_ptr(), second_ptr);
    }
}
