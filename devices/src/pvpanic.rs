// Copyright © 2023 Tencent Corporation
//
// SPDX-License-Identifier: Apache-2.0
//

use std::any::Any;
use std::result;
use std::sync::Arc;
use std::sync::Barrier;

use event_monitor::event;
use log::debug;
use log::info;
use pci::PCI_CONFIGURATION_ID;
use pci::PciBarConfiguration;
use pci::PciBarPrefetchable;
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
use vm_device::Resource;
use vm_migration::ComponentError;
use vm_migration::Migratable;
use vm_migration::Pausable;
use vm_migration::Snapshot;
use vm_migration::Snapshottable;

const PVPANIC_VENDOR_ID: u16 = 0x1b36;
const PVPANIC_DEVICE_ID: u16 = 0x0011;
const PVPANIC_SUBSYSTEM_VENDOR_ID: u16 = 0x1af4;
const PVPANIC_SUBSYSTEM_ID: u16 = 0x1100;

const PCI_BAR_REGION_SIZE_MIN: u64 = 0x10;
pub const PVPANIC_DEVICE_MMIO_SIZE: u64 = 0x2;

const PVPANIC_PANICKED: u8 = 1 << 0;
const PVPANIC_CRASH_LOADED: u8 = 1 << 1;

#[derive(Debug, Error)]
pub enum PvPanicError {
    #[error("Failed creating PvPanicDevice")]
    CreatePvPanicDevice(#[source] ComponentError),
    #[error("Failed to retrieve PciConfigurationState")]
    RetrievePciConfigurationState(#[source] ComponentError),
}

#[derive(Copy, Clone)]
enum PvPanicSubclass {
    Other = 0x80,
}

impl PciSubclass for PvPanicSubclass {
    fn get_register_value(&self) -> u8 {
        *self as u8
    }
}

/// A device for handling guest panic event
pub struct PvPanicDevice {
    id: String,
    bdf: PciBdf,
    events: u8,

    // PCI configuration registers.
    configuration: PciConfiguration,
}

#[derive(Serialize, Deserialize)]
pub struct PvPanicDeviceState {
    events: u8,
}

impl PvPanicDevice {
    pub fn new(
        id: String,
        bdf: PciBdf,
        snapshot: Option<&Snapshot>,
    ) -> Result<Self, PvPanicError> {
        let pci_configuration_state =
            vm_migration::state_from_id(snapshot, PCI_CONFIGURATION_ID)
                .map_err(PvPanicError::RetrievePciConfigurationState)?;

        let configuration = PciConfiguration::new(
            PVPANIC_VENDOR_ID,
            PVPANIC_DEVICE_ID,
            0x1, // modern pci devices
            PciClassCode::BaseSystemPeripheral,
            &PvPanicSubclass::Other,
            None,
            PVPANIC_SUBSYSTEM_VENDOR_ID,
            PVPANIC_SUBSYSTEM_ID,
            None,
            pci_configuration_state,
        );

        let state: Option<PvPanicDeviceState> = snapshot
            .as_ref()
            .map(|s| s.to_state())
            .transpose()
            .map_err(PvPanicError::CreatePvPanicDevice)?;
        let events = if let Some(state) = state {
            state.events
        } else {
            PVPANIC_PANICKED | PVPANIC_CRASH_LOADED
        };

        let pvpanic_device = PvPanicDevice {
            id,
            bdf,
            events,
            configuration,
        };

        Ok(pvpanic_device)
    }

    pub fn event_to_string(&self, event: u8) -> String {
        if event & PVPANIC_PANICKED != 0 {
            "panic".to_string()
        } else if event & PVPANIC_CRASH_LOADED != 0 {
            "crash_loaded".to_string()
        } else {
            "unknown_event".to_string()
        }
    }

    fn state(&self) -> PvPanicDeviceState {
        PvPanicDeviceState {
            events: self.events,
        }
    }
}

impl PciDevice for PvPanicDevice {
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

    fn configure_bars(
        &mut self,
        resources: Option<Vec<Resource>>,
    ) -> result::Result<Vec<PciBarConfiguration>, PciDeviceError> {
        let mut bars = Vec::new();
        let region_type = PciBarRegionType::Memory32BitRegion;
        let bar_id = 0;
        let mut region_size =
            PVPANIC_DEVICE_MMIO_SIZE.max(PCI_BAR_REGION_SIZE_MIN);
        let restoring = resources.is_some();

        let mut bar_address = None;
        if let Some(resources) = resources {
            for resource in resources {
                if let Resource::PciBar {
                    index, base, size, ..
                } = resource
                    && index == bar_id as usize
                {
                    bar_address = Some(base);
                    region_size = size;
                    break;
                }
            }
            if bar_address.is_none() {
                return Err(PciDeviceError::MissingResource(bar_id as usize));
            }
        }

        let bar_address = bar_address.unwrap_or(UNASSIGNED_BAR_ADDRESS);
        let bar = PciBarConfiguration::default()
            .set_index(bar_id as usize)
            .set_address(bar_address)
            .set_size(region_size)
            .set_region_type(region_type)
            .set_prefetchable(PciBarPrefetchable::NotPrefetchable);

        debug!("pvpanic bar address 0x{bar_address:x}");
        if !restoring {
            self.configuration.add_pci_bar(&bar).map_err(|e| {
                PciDeviceError::IoRegistrationFailed(bar_address, e)
            })?;
        }

        bars.push(bar);

        Ok(bars)
    }

    fn read_bar(&mut self, _bar_idx: usize, _offset: u64, data: &mut [u8]) {
        if data.len() != 1 {
            debug!("Invalid sized read of pvpanic register: {}", data.len());
            return;
        }
        data[0] = self.events;
    }

    fn write_bar(
        &mut self,
        _bar_idx: usize,
        _offset: u64,
        data: &[u8],
    ) -> Option<Arc<Barrier>> {
        if data.len() != 1 {
            debug!("Invalid sized write of pvpanic register: {}", data.len());
            return None;
        }
        let event = self.event_to_string(data[0]);
        info!("pvpanic got guest event {event}");
        event!("guest", "panic", "event", &event);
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
}

impl Pausable for PvPanicDevice {}

impl Snapshottable for PvPanicDevice {
    fn id(&self) -> String {
        self.id.clone()
    }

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

impl Migratable for PvPanicDevice {}
