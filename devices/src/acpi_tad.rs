// Copyright 2026 The Cloud Hypervisor Authors. All rights reserved.
//
// SPDX-License-Identifier: Apache-2.0

use std::sync::{Arc, Barrier};
use std::time::{SystemTime, UNIX_EPOCH};

use acpi_tables::{Aml, AmlSink, aml};
use log::debug;
use serde::{Deserialize, Serialize};
use vm_device::BusDevice;
use vm_memory::GuestAddress;
use vm_migration::{Migratable, MigratableError, Pausable, Snapshot, Snapshottable, Transportable};
use zerocopy::{FromBytes, Immutable, IntoBytes};

use crate::time::{UtcTime, unix_seconds};

pub const ACPI_TAD_MMIO_SIZE: u64 = 20;
pub const ACPI_TAD_SNAPSHOT_ID: &str = "__acpi_tad";
const STATUS_OFFSET: u64 = 16;

#[repr(C)]
#[derive(Clone, Copy, Default, Deserialize, Serialize, FromBytes, Immutable, IntoBytes)]
struct AcpiTime {
    year: u16,
    month: u8,
    day: u8,
    hour: u8,
    minute: u8,
    second: u8,
    valid: u8,
    millisecond: u16,
    timezone: i16,
    daylight: u8,
    reserved: [u8; 3],
}

#[derive(Default, Deserialize, Serialize)]
pub struct AcpiTadState {
    offset_seconds: i64,
    time: AcpiTime,
    status: u32,
}

pub struct AcpiTadDevice {
    address: GuestAddress,
    state: AcpiTadState,
}

impl AcpiTadDevice {
    pub fn new(address: GuestAddress, state: Option<AcpiTadState>) -> Self {
        Self {
            address,
            state: state.unwrap_or_default(),
        }
    }
}

impl BusDevice for AcpiTadDevice {
    fn read(&mut self, _base: u64, offset: u64, data: &mut [u8]) {
        if data.len() != 4 || offset & 3 != 0 || offset > STATUS_OFFSET {
            debug!(
                "Invalid ACPI TAD read: offset {offset}, length {}",
                data.len()
            );
            return;
        }

        if offset == STATUS_OFFSET {
            data.copy_from_slice(&self.state.status.to_le_bytes());
            return;
        }

        if offset == 0 {
            let seconds = (SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs() as i64)
                .saturating_add(self.state.offset_seconds);
            let time = UtcTime::from_unix_seconds(seconds);
            // A year the structure cannot hold makes the time invalid.
            let year = u16::try_from(time.year);
            self.state.time = AcpiTime {
                year: year.unwrap_or_default(),
                month: time.month,
                day: time.day,
                hour: time.hour,
                minute: time.minute,
                second: time.second,
                valid: u8::from(year.is_ok()),
                timezone: 2047,
                ..Default::default()
            };
        }

        let index = offset as usize;
        data.copy_from_slice(&self.state.time.as_bytes()[index..index + 4]);
    }

    fn write(&mut self, _base: u64, offset: u64, data: &[u8]) -> Option<Arc<Barrier>> {
        if data.len() != 4 || offset & 3 != 0 || offset >= STATUS_OFFSET {
            debug!(
                "Invalid ACPI TAD write: offset {offset}, length {}",
                data.len()
            );
            return None;
        }

        let index = offset as usize;
        self.state.time.as_mut_bytes()[index..index + 4].copy_from_slice(data);
        if offset != STATUS_OFFSET - 4 {
            return None;
        }

        self.state.status = 1;
        let time = self.state.time;
        if !(1900..=9999).contains(&time.year)
            || !(1..=12).contains(&time.month)
            || !(1..=31).contains(&time.day)
            || time.hour > 23
            || time.minute > 59
            || time.second > 59
            || time.millisecond != 0
            || !matches!(time.timezone, 0 | 2047)
            || time.daylight != 0
        {
            return None;
        }

        // The day must exist in that month, e.g. no February 30.
        let seconds = unix_seconds(
            i64::from(time.year),
            time.month,
            time.day,
            time.hour,
            time.minute,
            time.second,
        )?;

        self.state.offset_seconds = seconds
            - SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs() as i64;
        self.state.status = 0;
        None
    }
}

impl Aml for AcpiTadDevice {
    fn to_aml_bytes(&self, sink: &mut dyn AmlSink) {
        aml::Device::new(
            "_SB_.RTC0".into(),
            vec![
                &aml::Name::new("_HID".into(), &"ACPI000E"),
                &aml::Name::new(
                    "_CRS".into(),
                    &aml::ResourceTemplate::new(vec![&aml::Memory32Fixed::new(
                        true,
                        self.address.0 as u32,
                        ACPI_TAD_MMIO_SIZE as u32,
                    )]),
                ),
                &aml::OpRegion::new(
                    "RTCR".into(),
                    aml::OpRegionSpace::SystemMemory,
                    &self.address.0,
                    &ACPI_TAD_MMIO_SIZE,
                ),
                &aml::Field::new(
                    "RTCR".into(),
                    aml::FieldAccessType::DWord,
                    aml::FieldLockRule::NoLock,
                    aml::FieldUpdateRule::WriteAsZeroes,
                    vec![
                        aml::FieldEntry::Named(*b"RTIM", 128),
                        aml::FieldEntry::Named(*b"RSTA", 32),
                    ],
                ),
                &aml::Mutex::new("RTLK".into(), 0),
                &aml::Method::new("_GCP".into(), 0, false, vec![&aml::Return::new(&4usize)]),
                &aml::Method::new(
                    "_GRT".into(),
                    0,
                    true,
                    vec![
                        &aml::Acquire::new("RTLK".into(), 0xffff),
                        &aml::Store::new(&aml::Local(0), &aml::Path::new("RTIM")),
                        &aml::Release::new("RTLK".into()),
                        &aml::Return::new(&aml::Local(0)),
                    ],
                ),
                &aml::Method::new(
                    "_SRT".into(),
                    1,
                    true,
                    vec![
                        &aml::Acquire::new("RTLK".into(), 0xffff),
                        &aml::Store::new(&aml::Path::new("RTIM"), &aml::Arg(0)),
                        &aml::Store::new(&aml::Local(0), &aml::Path::new("RSTA")),
                        &aml::Release::new("RTLK".into()),
                        &aml::Return::new(&aml::Local(0)),
                    ],
                ),
            ],
        )
        .to_aml_bytes(sink);
    }
}

impl Snapshottable for AcpiTadDevice {
    fn id(&self) -> String {
        ACPI_TAD_SNAPSHOT_ID.to_string()
    }

    fn snapshot(&mut self) -> Result<Snapshot, MigratableError> {
        Snapshot::new_from_state(&self.state)
    }
}

impl Pausable for AcpiTadDevice {}
impl Transportable for AcpiTadDevice {}
impl Migratable for AcpiTadDevice {}
