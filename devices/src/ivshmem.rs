// Copyright © 2024 Tencent Corporation. All rights reserved.
//
// SPDX-License-Identifier: Apache-2.0
//

use std::any::Any;
use std::io;
use std::result;
use std::sync::Arc;
use std::sync::Barrier;
use std::sync::atomic::AtomicU32;
use std::sync::atomic::Ordering;

use log::debug;
use pci::PCI_CONFIGURATION_ID;
use pci::PciBarConfiguration;
use pci::PciBarPrefetchable;
use pci::PciBarRegion;
use pci::PciBarRegionType;
use pci::PciBdf;
use pci::PciClassCode;
use pci::PciConfiguration;
use pci::PciDevice;
use pci::PciDeviceError;
use pci::PciSubclass;
use pci::UNASSIGNED_BAR_ADDRESS;
use serde::Deserialize;
use serde::Serialize;
use thiserror::Error;
use vm_allocator::GuestRegion;
use vm_device::Resource;
use vm_memory::GuestAddress;
use vm_migration::ComponentError;
use vm_migration::Migratable;
use vm_migration::Pausable;
use vm_migration::Snapshot;
use vm_migration::Snapshottable;

const IVSHMEM_BAR0_IDX: usize = 0;
const IVSHMEM_BAR1_IDX: usize = 1;
const IVSHMEM_DATA_BAR_IDX: usize = 2;

const IVSHMEM_VENDOR_ID: u16 = 0x1af4;
const IVSHMEM_DEVICE_ID: u16 = 0x1110;
const IVSHMEM_SUBSYSTEM_VENDOR_ID: u16 = 0x1af4;
const IVSHMEM_SUBSYSTEM_ID: u16 = 0x1100;

const IVSHMEM_REG_BAR_SIZE: u64 = 0x100;

#[derive(Debug, Error)]
pub enum IvshmemError {
    #[error("Failed to retrieve PciConfigurationState")]
    RetrievePciConfigurationState(#[source] ComponentError),
    #[error("Failed to retrieve IvshmemDeviceState")]
    RetrieveIvshmemDeviceStateState(#[source] ComponentError),
}

#[derive(Copy, Clone)]
pub enum IvshmemSubclass {
    Other = 0x00,
}

impl PciSubclass for IvshmemSubclass {
    fn get_register_value(&self) -> u8 {
        *self as u8
    }
}

/// Inner-Vm Shared Memory Device (Ivshmem device)
///
/// This device can share memory between host and guest(ivshmem-plain)
/// and share memory between guests(ivshmem-doorbell).
/// But only ivshmem-plain support now, ivshmem-doorbell doesn't support yet.
pub struct IvshmemDevice {
    id: String,
    bdf: PciBdf,

    // ivshmem device registers
    // (only used for ivshmem-doorbell, ivshmem-doorbell don't support yet)
    _interrupt_mask: u32,
    _interrupt_status: Arc<AtomicU32>,
    _iv_position: u32,
    _doorbell: u32,

    // PCI configuration registers.
    configuration: PciConfiguration,

    region: PciBarRegion,
}

#[derive(Serialize, Deserialize, Default, Clone)]
pub struct IvshmemDeviceState {
    interrupt_mask: u32,
    interrupt_status: u32,
    iv_position: u32,
    doorbell: u32,
}

impl IvshmemDevice {
    pub fn new(
        id: String,
        bdf: PciBdf,
        region: GuestRegion,
        snapshot: Option<&Snapshot>,
    ) -> Result<Self, IvshmemError> {
        let region = PciBarRegion::new(region);
        let pci_configuration_state =
            vm_migration::state_from_id(snapshot, PCI_CONFIGURATION_ID)
                .map_err(IvshmemError::RetrievePciConfigurationState)?;

        let state: Option<IvshmemDeviceState> = snapshot
            .as_ref()
            .map(|s| s.to_state())
            .transpose()
            .map_err(IvshmemError::RetrieveIvshmemDeviceStateState)?;

        let configuration = PciConfiguration::new(
            IVSHMEM_VENDOR_ID,
            IVSHMEM_DEVICE_ID,
            0x1,
            PciClassCode::MemoryController,
            &IvshmemSubclass::Other,
            None,
            IVSHMEM_SUBSYSTEM_VENDOR_ID,
            IVSHMEM_SUBSYSTEM_ID,
            None,
            pci_configuration_state,
        );

        let device = if let Some(s) = state {
            IvshmemDevice {
                id,
                bdf,
                configuration,
                _interrupt_mask: s.interrupt_mask,
                _interrupt_status: Arc::new(AtomicU32::new(s.interrupt_status)),
                _iv_position: s.iv_position,
                _doorbell: s.doorbell,
                region,
            }
        } else {
            IvshmemDevice {
                id,
                bdf,
                configuration,
                _interrupt_mask: 0,
                _interrupt_status: Arc::new(AtomicU32::new(0)),
                _iv_position: 0,
                _doorbell: 0,
                region,
            }
        };
        Ok(device)
    }

    fn state(&self) -> IvshmemDeviceState {
        IvshmemDeviceState {
            interrupt_mask: self._interrupt_mask,
            interrupt_status: self._interrupt_status.load(Ordering::SeqCst),
            iv_position: self._iv_position,
            doorbell: self._doorbell,
        }
    }
}

impl PciDevice for IvshmemDevice {
    fn configure_bars(
        &mut self,
        resources: Option<Vec<Resource>>,
    ) -> result::Result<Vec<PciBarConfiguration>, PciDeviceError> {
        let mut bars = Vec::new();
        let mut bar0_address = None;
        let mut data_bar_address = None;

        let restoring = resources.is_some();
        if let Some(resources) = resources {
            for resource in resources {
                match resource {
                    Resource::PciBar { index, base, .. } => match index {
                        IVSHMEM_BAR0_IDX => {
                            bar0_address = Some(base);
                        }
                        IVSHMEM_BAR1_IDX => {}
                        IVSHMEM_DATA_BAR_IDX => {
                            data_bar_address = Some(base);
                        }
                        _ => {
                            return Err(PciDeviceError::InvalidResource(
                                resource,
                            ));
                        }
                    },
                    _ => return Err(PciDeviceError::InvalidResource(resource)),
                }
            }
            if bar0_address.is_none() {
                return Err(PciDeviceError::MissingResource(IVSHMEM_BAR0_IDX));
            }
            if data_bar_address.is_none() {
                return Err(PciDeviceError::MissingResource(
                    IVSHMEM_DATA_BAR_IDX,
                ));
            }
        }

        // BAR0 holds device registers (256 Byte MMIO)
        let bar0_address = bar0_address.unwrap_or(UNASSIGNED_BAR_ADDRESS);
        debug!("ivshmem bar0 address 0x{bar0_address:x}");

        let bar0 = PciBarConfiguration::default()
            .set_index(IVSHMEM_BAR0_IDX)
            .set_address(bar0_address)
            .set_size(IVSHMEM_REG_BAR_SIZE)
            .set_region_type(PciBarRegionType::Memory32BitRegion)
            .set_prefetchable(PciBarPrefetchable::NotPrefetchable);

        // BAR1 holds MSI-X table and PBA (only ivshmem-doorbell).

        // The data BAR maps the shared memory object
        let data_bar_address =
            data_bar_address.unwrap_or(UNASSIGNED_BAR_ADDRESS);
        debug!("ivshmem data BAR address 0x{data_bar_address:x}");

        let data_bar = PciBarConfiguration::default()
            .set_index(IVSHMEM_DATA_BAR_IDX)
            .set_address(data_bar_address)
            .set_size(self.region.len())
            .set_region_type(PciBarRegionType::Memory64BitRegion)
            .set_prefetchable(PciBarPrefetchable::Prefetchable);

        if !restoring {
            self.configuration.add_pci_bar(&bar0).map_err(|e| {
                PciDeviceError::IoRegistrationFailed(bar0_address, e)
            })?;
            self.configuration.add_pci_bar(&data_bar).map_err(|e| {
                PciDeviceError::IoRegistrationFailed(data_bar_address, e)
            })?;
        }

        bars.push(bar0);
        bars.push(data_bar);

        Ok(bars)
    }

    fn write_config_register(
        &mut self,
        reg_idx: usize,
        offset: u64,
        data: &[u8],
    ) -> Option<Arc<Barrier>> {
        self.configuration
            .write_config_register(reg_idx, offset, data);
        None
    }

    fn read_config_register(&mut self, reg_idx: usize) -> u32 {
        self.configuration.read_reg(reg_idx)
    }

    fn bar_address(&self, bar_idx: usize) -> Option<u64> {
        self.configuration.bar_address(bar_idx)
    }

    fn read_bar(&mut self, bar_idx: usize, offset: u64, _data: &mut [u8]) {
        debug!("read bar {bar_idx} offset {offset}");

        match bar_idx {
            // BAR0 reads as zero for ivshmem-plain.
            IVSHMEM_BAR0_IDX => {}
            IVSHMEM_DATA_BAR_IDX => {
                debug!("Unexpected read ivshmem memory idx: {offset}")
            }
            _ => debug!("Invalid bar_idx: {bar_idx}"),
        }
    }

    fn write_bar(
        &mut self,
        bar_idx: usize,
        offset: u64,
        _data: &[u8],
    ) -> Option<Arc<Barrier>> {
        debug!("write bar {bar_idx} offset {offset}");
        debug!("Unexpected write ivshmem memory idx: {offset}");
        None
    }

    fn move_bar(&mut self, bar_idx: usize, new_base: u64) -> io::Result<()> {
        if bar_idx == IVSHMEM_DATA_BAR_IDX {
            if new_base == UNASSIGNED_BAR_ADDRESS {
                self.region.unassign().map_err(io::Error::other)?;
            } else {
                self.region
                    .assign(GuestAddress(new_base))
                    .map_err(io::Error::other)?;
            }
        }

        Ok(())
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
}

impl Pausable for IvshmemDevice {}

impl Snapshottable for IvshmemDevice {
    fn id(&self) -> String {
        self.id.clone()
    }

    // The snapshot/restore (also live migration) support only work for
    // ivshmem-plain mode. Additional work is needed for supporting
    // ivshmem-doorbell.
    fn snapshot(&mut self) -> result::Result<Snapshot, ComponentError> {
        let mut snapshot = Snapshot::new_from_state(&self.state())?;

        // Snapshot PciConfiguration
        snapshot.add_snapshot(
            self.configuration.id(),
            self.configuration.snapshot()?,
        );

        Ok(snapshot)
    }
}

impl Migratable for IvshmemDevice {}
