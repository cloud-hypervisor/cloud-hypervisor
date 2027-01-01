// Copyright 2018 The Chromium OS Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE-BSD-3-Clause file.
//
// SPDX-License-Identifier: Apache-2.0 AND BSD-3-Clause

//! Implements pci devices and busses.

mod bus;
mod configuration;
mod device;
mod msi;
mod msix;
mod vfio;
mod vfio_user;

use std::fmt::Debug;
use std::fmt::Display;
use std::fmt::{self};
use std::num::ParseIntError;
use std::str::FromStr;

use serde::de::Visitor;
use serde::de::{self};

pub use self::bus::NUM_DEVICE_IDS;
pub use self::bus::PCI_CONFIG_IO_SNAPSHOT_ID;
pub use self::bus::PCI_ROOT_DEVICE_ID;
pub use self::bus::PciBus;
pub use self::bus::PciConfigIo;
pub use self::bus::PciConfigIoState;
pub use self::bus::PciConfigMmio;
pub use self::bus::PciRoot;
pub use self::bus::PciRootError;
pub use self::configuration::PCI_CONFIGURATION_ID;
pub use self::configuration::PasidCap;
pub use self::configuration::PciBarConfiguration;
pub use self::configuration::PciBarPrefetchable;
pub use self::configuration::PciBarRegionType;
pub use self::configuration::PciCapability;
pub use self::configuration::PciCapabilityId;
pub use self::configuration::PciClassCode;
pub use self::configuration::PciConfiguration;
pub use self::configuration::PciExpressCapability;
pub use self::configuration::PciExpressCapabilityId;
pub use self::configuration::PciMassStorageSubclass;
pub use self::configuration::PciNetworkControllerSubclass;
pub use self::configuration::PciProgrammingInterface;
pub use self::configuration::PciSerialBusSubClass;
pub use self::configuration::PciSubclass;
pub use self::device::DeviceRelocation;
pub use self::device::Error as PciDeviceError;
pub use self::device::PciBarRegion;
pub use self::device::PciDevice;
pub use self::device::UNASSIGNED_BAR_ADDRESS;
pub use self::msi::MsiCap;
pub use self::msi::MsiConfig;
pub use self::msi::msi_num_capable_vectors;
pub use self::msi::msi_num_enabled_vectors;
pub use self::msix::MSIX_CONFIG_ID;
pub use self::msix::MSIX_TABLE_ENTRY_SIZE;
pub use self::msix::MsixCap;
pub use self::msix::MsixConfig;
pub use self::msix::MsixTableEntry;
pub use self::vfio::VfioBar;
pub use self::vfio::VfioBars;
pub use self::vfio::VfioDmaMapping;
pub use self::vfio::VfioPciDevice;
pub use self::vfio::VfioPciError;
pub use self::vfio_user::VfioUserDmaMapping;
pub use self::vfio_user::VfioUserPciDevice;
pub use self::vfio_user::VfioUserPciDeviceError;

#[cfg(target_arch = "x86_64")]
pub const PCI_CONFIG_IO_PORT: u64 = 0xcf8;
#[cfg(target_arch = "x86_64")]
pub const PCI_CONFIG_IO_PORT_SIZE: u64 = 0x8;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct PciBdf(u32);

struct PciBdfVisitor;

impl Visitor<'_> for PciBdfVisitor {
    type Value = PciBdf;

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str("struct PciBdf")
    }

    fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(v.into())
    }
}

impl<'de> serde::Deserialize<'de> for PciBdf {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_str(PciBdfVisitor)
    }
}

impl serde::Serialize for PciBdf {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.collect_str(&self.to_string())
    }
}

impl PciBdf {
    pub fn segment(&self) -> u16 {
        ((self.0 >> 16) & 0xffff) as u16
    }

    pub fn bus(&self) -> u8 {
        ((self.0 >> 8) & 0xff) as u8
    }

    pub fn device(&self) -> u8 {
        ((self.0 >> 3) & 0x1f) as u8
    }

    pub fn function(&self) -> u8 {
        (self.0 & 0x7) as u8
    }

    pub fn new(segment: u16, bus: u8, device: u8, function: u8) -> Self {
        Self(
            ((segment as u32) << 16)
                | ((bus as u32) << 8)
                | (((device & 0x1f) as u32) << 3)
                | (function & 0x7) as u32,
        )
    }
}

impl From<u32> for PciBdf {
    fn from(bdf: u32) -> Self {
        Self(bdf)
    }
}

impl From<PciBdf> for u32 {
    fn from(bdf: PciBdf) -> Self {
        bdf.0
    }
}

impl From<&PciBdf> for u32 {
    fn from(bdf: &PciBdf) -> Self {
        bdf.0
    }
}

impl From<PciBdf> for u16 {
    fn from(bdf: PciBdf) -> Self {
        (bdf.0 & 0xffff) as u16
    }
}

impl From<&PciBdf> for u16 {
    fn from(bdf: &PciBdf) -> Self {
        (bdf.0 & 0xffff) as u16
    }
}

impl Debug for PciBdf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:04x}:{:02x}:{:02x}.{:01x}",
            self.segment(),
            self.bus(),
            self.device(),
            self.function()
        )
    }
}

impl Display for PciBdf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:04x}:{:02x}:{:02x}.{:01x}",
            self.segment(),
            self.bus(),
            self.device(),
            self.function()
        )
    }
}

impl FromStr for PciBdf {
    type Err = ParseIntError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let items: Vec<&str> = s.split('.').collect();
        assert_eq!(items.len(), 2);
        let function = u8::from_str_radix(items[1], 16)?;
        let items: Vec<&str> = items[0].split(':').collect();
        assert_eq!(items.len(), 3);
        let segment = u16::from_str_radix(items[0], 16)?;
        let bus = u8::from_str_radix(items[1], 16)?;
        let device = u8::from_str_radix(items[2], 16)?;
        Ok(PciBdf::new(segment, bus, device, function))
    }
}

impl From<&str> for PciBdf {
    fn from(bdf: &str) -> Self {
        Self::from_str(bdf).unwrap()
    }
}
