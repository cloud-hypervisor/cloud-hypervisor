// Copyright © 2024 Institute of Software, CAS. All rights reserved.
// Copyright 2020 Arm Limited (or its affiliates). All rights reserved.
// Copyright © 2020, Oracle and/or its affiliates.
//
// Copyright 2018 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//! Implements platform specific functionality.
//! Supported platforms: x86_64, aarch64, riscv64.

use std::collections::BTreeMap;
use std::fmt;
use std::result;
use std::str::FromStr;
use std::sync::Arc;

use serde::Deserialize;
use serde::Serialize;
use thiserror::Error;
use vm_allocator::GuestMemory;
use vm_allocator::GuestRegion;

/// Type for returning error code.
#[derive(Debug, Error)]
pub enum Error {
    #[cfg(target_arch = "x86_64")]
    #[error("Platform specific error (x86_64)")]
    PlatformSpecific(#[from] x86_64::Error),
    #[cfg(target_arch = "aarch64")]
    #[error("Platform specific error (aarch64)")]
    PlatformSpecific(#[from] aarch64::Error),
    #[cfg(target_arch = "riscv64")]
    #[error("Platform specific error (riscv64)")]
    PlatformSpecific(#[from] riscv64::Error),
    #[error("The memory map table extends past the end of guest memory")]
    MemmapTablePastRamEnd,
    #[error("Error writing memory map table to guest memory")]
    MemmapTableSetup(#[source] vm_memory::GuestMemoryError),
    #[error("Error generating memory map table")]
    MemmapTableGeneration,
    #[error(
        "Unexpected layout of the first RAM region from {start:#x} to {end:#x}"
    )]
    MemmapFirstRegionLayout { start: u64, end: u64 },
    #[error(
        "The hvm_start_info structure extends past the end of guest memory"
    )]
    StartInfoPastRamEnd,
    #[error("Error writing hvm_start_info to guest memory")]
    StartInfoSetup(#[source] vm_memory::GuestMemoryError),
    #[error("Initramfs of size {size:#x} does not fit into guest memory")]
    InitramfsAddress { size: usize },
    #[error("Error writing module entry to guest memory")]
    ModlistSetup(#[source] vm_memory::GuestMemoryError),
    #[error("RSDP extends past the end of guest memory")]
    RsdpPastRamEnd,
    #[error("Failed to setup Zero Page for bzImage")]
    ZeroPageSetup(#[source] vm_memory::GuestMemoryError),
    #[error("Zero Page for bzImage past RAM end")]
    ZeroPagePastRamEnd,
}

/// Type for returning public functions outcome.
pub type Result<T> = result::Result<T, Error>;

// On x86_64, CPU profile configuration is provided by the architecture module.
// Other architectures define it here with only the host profile available to
// keep CPU profile selection architecture agnostic.
#[cfg(not(target_arch = "x86_64"))]
#[derive(
    Debug,
    Default,
    Clone,
    Copy,
    PartialEq,
    Eq,
    serde::Serialize,
    serde::Deserialize,
)]
/// CPU profile selected in the VM configuration.
pub enum CpuProfileConfig {
    #[default]
    Host,
}

#[derive(Debug, Error)]
pub enum ParseCpuProfileError {
    #[error("Invalid CPU profile {0}, expected host or path:<file>")]
    InvalidValue(String),
    #[cfg(not(target_arch = "x86_64"))]
    #[error("File CPU profiles are only supported on x86_64")]
    UnsupportedArchitecture,
}

impl FromStr for CpuProfileConfig {
    type Err = ParseCpuProfileError;

    fn from_str(s: &str) -> result::Result<Self, Self::Err> {
        if s.to_lowercase() == "host" {
            return Ok(Self::Host);
        }

        match s.split_once(':') {
            Some((selector, path))
                if selector.to_lowercase() == "path" && !path.is_empty() =>
            {
                #[cfg(target_arch = "x86_64")]
                {
                    Ok(Self::File(path.into()))
                }
                #[cfg(not(target_arch = "x86_64"))]
                {
                    Err(ParseCpuProfileError::UnsupportedArchitecture)
                }
            }
            _ => Err(ParseCpuProfileError::InvalidValue(s.to_owned())),
        }
    }
}

/// Type for memory region types.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum RegionType {
    /// RAM type
    Ram,

    /// SubRegion memory region.
    /// A SubRegion is a memory region sub-region, allowing for a region
    /// to be split into sub regions managed separately.
    /// For example, the x86 32-bit memory hole is a SubRegion.
    SubRegion,

    /// Reserved type.
    /// A Reserved memory region is one that should not be used for memory
    /// allocation. This type can be used to prevent the VMM from allocating
    /// memory ranges in a specific address range.
    Reserved,
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub mod smbios;

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub use smbios::SmbiosChassisConfig;
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub use smbios::SmbiosConfig;
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub use smbios::SmbiosSystem;

/// Module for aarch64 related functionality.
#[cfg(target_arch = "aarch64")]
pub mod aarch64;

#[cfg(target_arch = "aarch64")]
pub use aarch64::_NSIG;
#[cfg(target_arch = "aarch64")]
pub use aarch64::EntryPoint;
#[cfg(target_arch = "aarch64")]
pub use aarch64::arch_memory_regions;
#[cfg(target_arch = "aarch64")]
pub use aarch64::configure_system;
#[cfg(target_arch = "aarch64")]
pub use aarch64::configure_vcpu;
#[cfg(target_arch = "aarch64")]
pub use aarch64::fdt::DeviceInfoForFdt;
#[cfg(target_arch = "aarch64")]
pub use aarch64::get_host_cpu_phys_bits;
#[cfg(target_arch = "aarch64")]
pub use aarch64::initramfs_load_addr;
#[cfg(target_arch = "aarch64")]
pub use aarch64::layout;
#[cfg(target_arch = "aarch64")]
pub use aarch64::layout::CMDLINE_MAX_SIZE;
#[cfg(target_arch = "aarch64")]
pub use aarch64::layout::IRQ_BASE;
#[cfg(target_arch = "aarch64")]
pub use aarch64::uefi;

/// Module for riscv64 related functionality.
#[cfg(target_arch = "riscv64")]
pub mod riscv64;

#[cfg(target_arch = "riscv64")]
pub use riscv64::_NSIG;
#[cfg(target_arch = "riscv64")]
pub use riscv64::EntryPoint;
#[cfg(target_arch = "riscv64")]
pub use riscv64::arch_memory_regions;
#[cfg(target_arch = "riscv64")]
pub use riscv64::configure_system;
#[cfg(target_arch = "riscv64")]
pub use riscv64::configure_vcpu;
#[cfg(target_arch = "riscv64")]
pub use riscv64::fdt::DeviceInfoForFdt;
#[cfg(target_arch = "riscv64")]
pub use riscv64::get_host_cpu_phys_bits;
#[cfg(target_arch = "riscv64")]
pub use riscv64::initramfs_load_addr;
#[cfg(target_arch = "riscv64")]
pub use riscv64::layout;
#[cfg(target_arch = "riscv64")]
pub use riscv64::layout::CMDLINE_MAX_SIZE;
#[cfg(target_arch = "riscv64")]
pub use riscv64::layout::IRQ_BASE;
#[cfg(target_arch = "riscv64")]
pub use riscv64::uefi;

#[cfg(target_arch = "x86_64")]
pub mod x86_64;

#[cfg(target_arch = "x86_64")]
pub use x86_64::_NSIG;
#[cfg(target_arch = "x86_64")]
pub use x86_64::CpuidConfig;
#[cfg(target_arch = "x86_64")]
pub use x86_64::CpuidFeatureEntry;
#[cfg(target_arch = "x86_64")]
pub use x86_64::CpuidOverride;
#[cfg(target_arch = "x86_64")]
pub use x86_64::EntryPoint;
#[cfg(target_arch = "x86_64")]
pub use x86_64::arch_memory_regions;
#[cfg(target_arch = "x86_64")]
pub use x86_64::configure_system;
#[cfg(target_arch = "x86_64")]
pub use x86_64::configure_vcpu;
#[cfg(target_arch = "x86_64")]
pub use x86_64::cpu_profile::CpuProfileConfig;
#[cfg(target_arch = "x86_64")]
pub use x86_64::generate_common_cpuid;
#[cfg(target_arch = "x86_64")]
pub use x86_64::generate_ram_ranges;
#[cfg(target_arch = "x86_64")]
pub use x86_64::get_host_cpu_phys_bits;
#[cfg(target_arch = "x86_64")]
pub use x86_64::initramfs_load_addr;
#[cfg(target_arch = "x86_64")]
pub use x86_64::layout;
#[cfg(target_arch = "x86_64")]
pub use x86_64::layout::CMDLINE_MAX_SIZE;
#[cfg(target_arch = "x86_64")]
pub use x86_64::layout::CMDLINE_START;
#[cfg(target_arch = "x86_64")]
pub use x86_64::regs;

/// Safe wrapper for `sysconf(_SC_PAGESIZE)`.
#[cfg(target_arch = "x86_64")]
#[inline(always)]
fn pagesize() -> usize {
    // SAFETY: Trivially safe
    unsafe { libc::sysconf(libc::_SC_PAGESIZE) as usize }
}

#[derive(Clone, Default)]
pub struct NumaNode {
    pub memory_regions: Vec<Arc<GuestRegion>>,
    pub hotplug_regions: Vec<Arc<GuestRegion>>,
    pub cpus: Vec<u32>,
    pub pci_segments: Vec<u16>,
    pub distances: BTreeMap<u32, u8>,
    pub memory_zones: Vec<String>,
    pub device_id: Option<String>,
}

pub type NumaNodes = BTreeMap<u32, NumaNode>;

/// Type for passing information about the initramfs in the guest memory.
pub struct InitramfsConfig {
    /// Load address of initramfs in guest memory
    pub address: vm_memory::GuestAddress,
    /// Size of initramfs in guest memory
    pub size: usize,
}

/// Types of devices that can get attached to this platform.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Copy)]
pub enum DeviceType {
    /// Device Type: Virtio.
    Virtio(u32),
    /// Device Type: Serial.
    #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
    Serial,
    /// Device Type: RTC.
    #[cfg(target_arch = "aarch64")]
    Rtc,
    /// Device Type: GPIO.
    #[cfg(target_arch = "aarch64")]
    Gpio,
    /// Device Type: fw_cfg.
    #[cfg(feature = "fw_cfg")]
    FwCfg,
}

/// Default (smallest) memory page size for the supported architectures.
pub const PAGE_SIZE: usize = 4096;

impl fmt::Display for DeviceType {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

/// Structure to describe MMIO device information
#[derive(Clone, Debug)]
#[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
pub struct MmioDeviceInfo {
    pub addr: u64,
    pub len: u64,
    pub irq: u32,
}

/// Structure to describe PCI space information
#[derive(Clone, Debug)]
#[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
pub struct PciSpaceInfo {
    pub pci_segment_id: u16,
    pub mmio_config_address: u64,
    pub pci_device_space_start: u64,
    pub pci_device_space_size: u64,
}

#[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
impl DeviceInfoForFdt for MmioDeviceInfo {
    fn addr(&self) -> u64 {
        self.addr
    }
    fn irq(&self) -> u32 {
        self.irq
    }
    fn length(&self) -> u64 {
        self.len
    }
}

#[cfg(test)]
mod tests {
    use std::assert_matches;

    use super::CpuProfileConfig;
    use super::ParseCpuProfileError;

    #[test]
    fn test_cpu_profile_parsing() {
        for host in ["host", "Host", "HOST"] {
            assert_eq!(
                host.parse::<CpuProfileConfig>().unwrap(),
                CpuProfileConfig::default()
            );
        }
        #[cfg(target_arch = "x86_64")]
        for path in ["cpu_profile.json", "/profiles/CPU:Profile.json"] {
            for selector in ["path", "Path", "PATH"] {
                assert_eq!(
                    format!("{selector}:{path}")
                        .parse::<CpuProfileConfig>()
                        .unwrap(),
                    CpuProfileConfig::File(path.into())
                );
            }
        }
        for invalid in [
            "",
            "File",
            "path:",
            "cpu_profile.json",
            "Host:profile",
            "internal:amd-milan",
            "internal:intel-skylake",
            "unknown:profile",
        ] {
            assert_matches!(
                invalid.parse::<CpuProfileConfig>(),
                Err(ParseCpuProfileError::InvalidValue(value)) if value == invalid
            );
        }

        #[cfg(not(target_arch = "x86_64"))]
        assert_matches!(
            "path:cpu_profile.json".parse::<CpuProfileConfig>(),
            Err(ParseCpuProfileError::UnsupportedArchitecture)
        );
    }
}
