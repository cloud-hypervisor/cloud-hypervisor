// Copyright © 2026 Cloud Hypervisor Contributors
//
// SPDX-License-Identifier: Apache-2.0

#[cfg(target_arch = "aarch64")]
pub mod iommufd;

use std::io;

#[cfg(target_arch = "aarch64")]
use pci::PciBdf;
use thiserror::Error;
#[cfg(target_arch = "aarch64")]
use vm_device::interrupt::{InterruptRemapping, MsiIrqSourceConfig};

#[derive(Debug, Error)]
pub enum Error {
    #[error("Hardware IOMMU backend operation failed")]
    Backend(#[source] io::Error),
}

/// Table entry type related to a specific IOMMU
pub enum TableEntry {
    #[cfg(target_arch = "aarch64")]
    Smmuv3Ste([u64; 8]),
}

/// Invalidation command type related to a specific IOMMU
pub enum Invalidation {
    #[cfg(target_arch = "aarch64")]
    Smmuv3Cmd([u64; 2]),
}

/// Information about a specific IOMMU, as reported by the host
pub enum HwInfo {
    #[cfg(target_arch = "aarch64")]
    Smmuv3 { idr: [u32; 6], ats_supported: bool },
}

/// A hardware queue of a physical IOMMU, freed when dropped
pub trait HwQueueGuard: Send {}

/// Abstraction of the common mechanisms shared across physical IOMMUs
pub trait PhysicalIommu: Send + Sync {
    fn hw_info(&self) -> Result<HwInfo, Error>;

    fn install_table_entry(&self, device_id: u32, entry: TableEntry) -> Result<(), Error>;

    fn set_passthrough(&self, device_id: u32) -> Result<(), Error>;

    fn set_blocking(&self, device_id: u32) -> Result<(), Error>;

    fn invalidate(&self, invalidation: Invalidation) -> Result<(), Error>;

    /// Allocates hardware queue `index` over `size` bytes of guest memory at `addr`
    fn allocate_hw_queue(
        &self,
        _index: u32,
        _addr: u64,
        _size: u64,
    ) -> Result<Box<dyn HwQueueGuard>, Error> {
        Err(Error::Backend(io::Error::from(io::ErrorKind::Unsupported)))
    }
}

#[cfg(target_arch = "aarch64")]
#[derive(Clone, Debug, Default)]
pub struct Smmuv3AcpiInfo {
    pub base: u64,
    pub event_gsiv: u32,
    pub gerror_gsiv: u32,
    pub pri_gsiv: u32,
    pub sync_gsiv: u32,
    pub deviceid_mapping_index_valid: bool,
    pub coherent: bool,
    pub ats_supported: bool,
    pub attached_bdfs: Vec<PciBdf>,
    pub iort_node_id: u32,
}

#[derive(Clone, Debug)]
pub enum IommuAcpiInfo {
    #[cfg(target_arch = "aarch64")]
    Smmuv3(Smmuv3AcpiInfo),
}

#[cfg(target_arch = "aarch64")]
pub struct Smmuv3MsiRemapping {
    pub doorbell: u64,
}

#[cfg(target_arch = "aarch64")]
impl InterruptRemapping for Smmuv3MsiRemapping {
    fn translate_msi(&self, _dev_id: u32, cfg: MsiIrqSourceConfig) -> Option<MsiIrqSourceConfig> {
        Some(MsiIrqSourceConfig {
            high_addr: (self.doorbell >> 32) as u32,
            low_addr: self.doorbell as u32,
            ..cfg
        })
    }
}
