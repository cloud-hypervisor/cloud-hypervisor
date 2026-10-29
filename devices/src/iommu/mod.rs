// Copyright © 2026 Cloud Hypervisor Contributors
//
// SPDX-License-Identifier: Apache-2.0

#[cfg(target_arch = "aarch64")]
pub mod iommufd;

use std::io;

#[cfg(target_arch = "aarch64")]
use acpi_tables::{Aml, AmlSink, aml};
#[cfg(target_arch = "aarch64")]
use pci::PciBdf;
use thiserror::Error;
#[cfg(target_arch = "aarch64")]
use vm_device::interrupt::{InterruptRemapping, MsiIrqSourceConfig};

#[cfg(target_arch = "aarch64")]
use crate::smmuv3::SMMU_V3_CMDQV_OFFSET;
#[cfg(target_arch = "aarch64")]
use crate::tegra241_cmdqv::TEGRA241_CMDQV_MMIO_SIZE;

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
    /// GSI of a Tegra241 CMDQV extending the SMMUv3, if any
    pub cmdqv_gsiv: Option<u32>,
}

// The SMMUv3 itself is in the IORT; its CMDQV is a DSDT device.
#[cfg(target_arch = "aarch64")]
impl Aml for Smmuv3AcpiInfo {
    fn to_aml_bytes(&self, sink: &mut dyn AmlSink) {
        let Some(gsiv) = self.cmdqv_gsiv else {
            return;
        };
        let base = self.base + SMMU_V3_CMDQV_OFFSET;

        aml::Device::new(
            // A name segment has four characters; the node identifiers are
            // SMMUv3 indices, one per host SMMUv3, so they stay below 256.
            format!("_SB_.CV{:02X}", self.iort_node_id).as_str().into(),
            vec![
                &aml::Name::new("_HID".into(), &"NVDA200C"),
                // Linux pairs the CMDQV with the SMMUv3 whose IORT identifier is _UID.
                &aml::Name::new("_UID".into(), &self.iort_node_id),
                &aml::Name::new("_CCA".into(), &aml::ONE),
                &aml::Name::new(
                    "_CRS".into(),
                    &aml::ResourceTemplate::new(vec![
                        &aml::AddressSpace::new_memory(
                            aml::AddressSpaceCacheable::NotCacheable,
                            true,
                            base,
                            base + TEGRA241_CMDQV_MMIO_SIZE - 1,
                            None,
                        ),
                        &aml::Interrupt::new(true, true, false, false, gsiv),
                    ]),
                ),
            ],
        )
        .to_aml_bytes(sink);
    }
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

#[cfg(all(test, target_arch = "aarch64"))]
mod tests {
    use super::*;

    #[test]
    fn test_cmdqv_aml_pairs_it_with_the_iort_node() {
        let mut info = Smmuv3AcpiInfo {
            base: 0x8_0000_0000,
            iort_node_id: 3,
            ..Default::default()
        };
        let mut bytes = Vec::new();
        info.to_aml_bytes(&mut bytes);
        assert!(bytes.is_empty());

        info.cmdqv_gsiv = Some(40);
        info.to_aml_bytes(&mut bytes);
        let mut uid = Vec::new();
        aml::Name::new("_UID".into(), &3u32).to_aml_bytes(&mut uid);
        assert!(bytes.windows(8).any(|w| w == b"NVDA200C"));
        assert!(bytes.windows(uid.len()).any(|w| w == uid));
        // The CMDQV registers follow the SMMUv3's.
        let base = (0x8_0000_0000 + SMMU_V3_CMDQV_OFFSET).to_le_bytes();
        assert!(bytes.windows(8).any(|w| w == base));
    }
}
