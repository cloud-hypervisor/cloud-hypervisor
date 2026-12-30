// Copyright 2026 The Cloud Hypervisor Authors. All rights reserved.
//
// SPDX-License-Identifier: Apache-2.0

use std::sync::Arc;
use std::sync::Barrier;

use acpi_tables::Aml;
use acpi_tables::AmlSink;
use acpi_tables::aml;
use jiff::Timestamp;
use jiff::civil::DateTime;
use jiff::tz::Offset;
use log::debug;
use serde::Deserialize;
use serde::Serialize;
use vm_device::BusDevice;
use vm_memory::GuestAddress;
use vm_migration::ComponentError;
use vm_migration::Migratable;
use vm_migration::Pausable;
use vm_migration::Snapshot;
use vm_migration::Snapshottable;
use zerocopy::FromBytes;
use zerocopy::Immutable;
use zerocopy::IntoBytes;

pub const ACPI_TAD_MMIO_SIZE: u64 = 20;
pub const ACPI_TAD_SNAPSHOT_ID: &str = "__acpi_tad";
const STATUS_OFFSET: u64 = 16;

#[repr(C)]
#[derive(
    Clone,
    Copy,
    Default,
    Deserialize,
    Serialize,
    FromBytes,
    Immutable,
    IntoBytes,
)]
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
    #[serde(default)]
    pub address: Option<u64>,
}

pub struct AcpiTadDevice {
    address: GuestAddress,
    state: AcpiTadState,
}

impl AcpiTadDevice {
    pub fn new(address: GuestAddress, state: Option<AcpiTadState>) -> Self {
        let mut state = state.unwrap_or_default();
        state.address = Some(address.0);
        Self { address, state }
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
            let seconds = Timestamp::now()
                .as_second()
                .saturating_add(self.state.offset_seconds);
            let time = Timestamp::from_second(seconds)
                .map(|ts| Offset::UTC.to_datetime(ts));
            self.state.time = match time {
                Ok(time) if time.year() >= 0 => AcpiTime {
                    year: time.year() as u16,
                    month: time.month() as u8,
                    day: time.day() as u8,
                    hour: time.hour() as u8,
                    minute: time.minute() as u8,
                    second: time.second() as u8,
                    valid: 1,
                    ..Default::default()
                },
                _ => AcpiTime::default(),
            };
            self.state.time.timezone = 2047;
        }

        let index = offset as usize;
        data.copy_from_slice(&self.state.time.as_bytes()[index..index + 4]);
    }

    fn write(
        &mut self,
        _base: u64,
        offset: u64,
        data: &[u8],
    ) -> Option<Arc<Barrier>> {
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
            || time.millisecond != 0
            || !matches!(time.timezone, 0 | 2047)
            || time.daylight != 0
        {
            return None;
        }

        let datetime = DateTime::new(
            time.year as i16,
            time.month.try_into().ok()?,
            time.day.try_into().ok()?,
            time.hour.try_into().ok()?,
            time.minute.try_into().ok()?,
            time.second.try_into().ok()?,
            0,
        )
        .ok()?;
        let timestamp = Offset::UTC.to_timestamp(datetime).ok()?;

        self.state.offset_seconds =
            timestamp.as_second() - Timestamp::now().as_second();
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
                    &aml::ResourceTemplate::new(vec![
                        &aml::AddressSpace::new_memory(
                            aml::AddressSpaceCacheable::NotCacheable,
                            true,
                            self.address.0,
                            self.address.0 + ACPI_TAD_MMIO_SIZE - 1,
                            None,
                        ),
                    ]),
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
                &aml::Method::new(
                    "_GCP".into(),
                    0,
                    false,
                    vec![&aml::Return::new(&4usize)],
                ),
                &aml::Method::new(
                    "_GRT".into(),
                    0,
                    true,
                    vec![
                        &aml::Acquire::new("RTLK".into(), 0xffff),
                        &aml::Store::new(
                            &aml::Local(0),
                            &aml::Path::new("RTIM"),
                        ),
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
                        &aml::Store::new(
                            &aml::Local(0),
                            &aml::Path::new("RSTA"),
                        ),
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

    fn snapshot(&mut self) -> Result<Snapshot, ComponentError> {
        Snapshot::new_from_state(&self.state)
    }
}

impl Pausable for AcpiTadDevice {}
impl Migratable for AcpiTadDevice {}
