// Copyright © 2022 Intel Corporation
//
// SPDX-License-Identifier: Apache-2.0
//
use std::fmt;
use std::fs;
use std::io;
use std::net::IpAddr;
use std::net::SocketAddr;
use std::ops::Deref;
use std::ops::DerefMut;
use std::os::fd::AsRawFd;
use std::os::fd::OwnedFd;
use std::os::fd::RawFd;
use std::path::Path;
use std::path::PathBuf;
use std::result;
use std::str::FromStr;
use std::sync::Arc;

use arch::CpuProfileConfig;
#[cfg(target_arch = "x86_64")]
use arch::CpuidOverride;
use block::ImageType;
pub use block::fcntl::LockGranularityChoice;
#[cfg(target_arch = "x86_64")]
use devices::debug_console;
pub use hypervisor::VmType;
use landlock::AccessFs;
use log::warn;
use net_util::MacAddr;
use serde::Deserialize;
use serde::Deserializer;
use serde::Serialize;
use serde::de::Error as DeError;
use serde::de::Visitor;
use thiserror::Error;
use virtio_devices::RateLimiterConfig;
pub use virtio_devices::vsock::SocketType;

use crate::Landlock;
use crate::landlock::LandlockError;

pub type LandlockResult<T> = result::Result<T, LandlockError>;

/// Trait to apply Landlock on VmConfig elements
pub(crate) trait ApplyLandlock {
    /// Apply Landlock rules to file paths
    fn apply_landlock(&self, landlock: &mut Landlock) -> LandlockResult<()>;
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct CpuAffinity {
    pub vcpu: u32,
    pub host_cpus: Box<[usize]>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct CpuFeatures {
    #[cfg(target_arch = "x86_64")]
    #[serde(default)]
    pub amx: bool,
}

#[derive(
    Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize, Default,
)]
pub enum CoreScheduling {
    #[default]
    Vm, // All vCPUs have the same cookie so can share a core
    Vcpu, // Each vCPU has a unique cookie so can't share a core
    Off,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct CpuTopology {
    pub threads_per_core: u16,
    pub cores_per_die: u16,
    pub dies_per_package: u16,
    pub packages: u16,
}

// When booting with PVH boot the maximum physical addressable size
// is a 46 bit address space even when the host supports with 5-level
// paging.
pub const DEFAULT_MAX_PHYS_BITS: u8 = 46;

pub fn default_cpuconfig_max_phys_bits() -> u8 {
    DEFAULT_MAX_PHYS_BITS
}

#[serde_with::skip_serializing_none]
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct CpusConfig {
    pub boot_vcpus: u32,
    pub max_vcpus: u32,
    #[serde(default)]
    pub topology: Option<CpuTopology>,
    #[serde(default)]
    pub kvm_hyperv: bool,
    #[cfg(target_arch = "x86_64")]
    #[serde(default)]
    pub kvm_hint_realtime: bool,
    #[serde(default = "default_cpuconfig_max_phys_bits")]
    pub max_phys_bits: u8,
    #[serde(default, skip_serializing_if = "<[_]>::is_empty")]
    pub affinity: Box<[CpuAffinity]>,
    #[serde(default)]
    pub features: CpuFeatures,
    #[serde(default)]
    pub nested: bool,
    #[serde(default)]
    pub core_scheduling: CoreScheduling,
    // Defaults to "Host" if no profile is given.
    #[serde(default)]
    pub profile: CpuProfileConfig,
    #[cfg(target_arch = "x86_64")]
    #[serde(
        default,
        rename = "x-cpuid-overrides",
        skip_serializing_if = "<[_]>::is_empty"
    )]
    pub cpuid_overrides: Box<[CpuidOverride]>,
}

pub const DEFAULT_VCPUS: u32 = 1;

impl Default for CpusConfig {
    fn default() -> Self {
        CpusConfig {
            boot_vcpus: DEFAULT_VCPUS,
            max_vcpus: DEFAULT_VCPUS,
            topology: None,
            kvm_hyperv: false,
            #[cfg(target_arch = "x86_64")]
            kvm_hint_realtime: false,
            max_phys_bits: DEFAULT_MAX_PHYS_BITS,
            affinity: Box::new([]),
            features: CpuFeatures::default(),
            nested: false,
            core_scheduling: CoreScheduling::default(),
            profile: CpuProfileConfig::default(),
            #[cfg(target_arch = "x86_64")]
            cpuid_overrides: Box::new([]),
        }
    }
}

pub const DEFAULT_NUM_PCI_SEGMENTS: u16 = 1;
pub fn default_platformconfig_num_pci_segments() -> u16 {
    DEFAULT_NUM_PCI_SEGMENTS
}

pub const DEFAULT_IOMMU_ADDRESS_WIDTH_BITS: u8 = 64;
pub fn default_platformconfig_iommu_address_width_bits() -> u8 {
    DEFAULT_IOMMU_ADDRESS_WIDTH_BITS
}

fn default_platformconfig_iommufd() -> bool {
    true
}

pub fn default_platformconfig_vfio_p2p_dma() -> bool {
    true
}

#[serde_with::skip_serializing_none]
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct PlatformConfig {
    #[serde(default = "default_platformconfig_num_pci_segments")]
    pub num_pci_segments: u16,
    #[serde(default, skip_serializing_if = "<[_]>::is_empty")]
    pub iommu_segments: Box<[u16]>,
    #[serde(default = "default_platformconfig_iommu_address_width_bits")]
    pub iommu_address_width_bits: u8,
    #[serde(default)]
    pub system_serial_number: Option<String>,
    #[serde(default)]
    pub system_uuid: Option<String>,
    #[serde(default, skip_serializing_if = "<[_]>::is_empty")]
    pub oem_strings: Box<[String]>,
    #[serde(default)]
    pub system_manufacturer: Option<String>,
    #[serde(default)]
    pub system_product_name: Option<String>,
    #[serde(default)]
    pub system_version: Option<String>,
    #[serde(default)]
    pub system_family: Option<String>,
    #[serde(default)]
    pub system_sku_number: Option<String>,
    #[serde(default)]
    pub chassis_asset_tag: Option<String>,
    /// Deprecated. Select SEV-SNP with `vm_type` instead.
    #[cfg(feature = "sev_snp")]
    #[serde(default)]
    pub sev_snp: bool,
    #[serde(default = "default_platformconfig_iommufd")]
    pub iommufd: bool,
    // Deserialized FDs are discarded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iommufd_fd: ExternalFd,
    #[serde(default = "default_platformconfig_vfio_p2p_dma")]
    pub vfio_p2p_dma: bool,
    #[serde(default)]
    pub vm_type: VmType,
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
impl PlatformConfig {
    /// Returns `None` if no SMBIOS-relevant platform fields are set, otherwise
    /// `Some` with a [`SmbiosConfig`] built from the populated fields.
    pub fn smbios_config(&self) -> Option<arch::SmbiosConfig> {
        let has_system = [
            &self.system_serial_number,
            &self.system_uuid,
            &self.system_manufacturer,
            &self.system_product_name,
            &self.system_version,
            &self.system_family,
            &self.system_sku_number,
        ]
        .iter()
        .any(|v| v.is_some());

        let system = has_system.then_some(arch::SmbiosSystem {
            manufacturer: self.system_manufacturer.clone(),
            product_name: self.system_product_name.clone(),
            version: self.system_version.clone(),
            serial_number: self.system_serial_number.clone(),
            uuid: self.system_uuid.clone(),
            sku_number: self.system_sku_number.clone(),
            family: self.system_family.clone(),
        });

        let chassis = self.chassis_asset_tag.clone().map(|asset_tag| {
            arch::SmbiosChassisConfig {
                asset_tag: Some(asset_tag),
            }
        });

        let smbios = arch::SmbiosConfig {
            system,
            chassis,
            oem_strings: self.oem_strings.clone(),
        };

        (!smbios.is_empty()).then_some(smbios)
    }
}

pub const DEFAULT_PCI_SEGMENT_APERTURE_WEIGHT: u32 = 1;

fn default_pci_segment_aperture_weight() -> u32 {
    DEFAULT_PCI_SEGMENT_APERTURE_WEIGHT
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct PciSegmentConfig {
    #[serde(default)]
    pub pci_segment: u16,
    #[serde(default = "default_pci_segment_aperture_weight")]
    pub mmio32_aperture_weight: u32,
    #[serde(default = "default_pci_segment_aperture_weight")]
    pub mmio64_aperture_weight: u32,
}

#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize,
)]
pub enum MemoryZoneSnapshotPolicy {
    /// Prevent the memory zone from being snapshotted
    Skip,
    /// Automatically decide whether to include the memory zone in snapshots
    #[default]
    Auto,
}

#[derive(Debug, Error)]
pub enum ParseMemoryZoneSnapshotPolicyError {
    #[error("Invalid memory zone snapshot policy: {0}")]
    InvalidValue(String),
}

impl FromStr for MemoryZoneSnapshotPolicy {
    type Err = ParseMemoryZoneSnapshotPolicyError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.eq_ignore_ascii_case("skip") {
            return Ok(MemoryZoneSnapshotPolicy::Skip);
        }
        if s.eq_ignore_ascii_case("auto") {
            return Ok(MemoryZoneSnapshotPolicy::Auto);
        }
        Err(ParseMemoryZoneSnapshotPolicyError::InvalidValue(
            s.to_owned(),
        ))
    }
}

#[serde_with::skip_serializing_none]
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct MemoryZoneConfig {
    pub id: String,
    pub size: u64,
    #[serde(default)]
    pub file: Option<PathBuf>,
    #[serde(default)]
    pub shared: bool,
    #[serde(default)]
    pub hugepages: bool,
    #[serde(default)]
    pub hugepage_size: Option<u64>,
    #[serde(default)]
    pub host_numa_node: Option<u32>,
    #[serde(default)]
    pub hotplug_size: Option<u64>,
    #[serde(default)]
    pub hotplugged_size: Option<u64>,
    #[serde(default)]
    pub prefault: bool,
    #[serde(default)]
    pub reserve: Option<bool>,
    #[serde(default)]
    pub mergeable: bool,
    #[serde(default)]
    pub snapshot_policy: MemoryZoneSnapshotPolicy,
}

impl ApplyLandlock for MemoryZoneConfig {
    fn apply_landlock(&self, landlock: &mut Landlock) -> LandlockResult<()> {
        if let Some(file) = &self.file {
            landlock.add_rule_with_access(file, "rw")?;
        }
        if let Some(node) = self.host_numa_node {
            // Prefault workers read this to pin. Absent falls back to unpinned.
            let cpulist =
                format!("/sys/devices/system/node/node{node}/cpulist");
            if Path::new(&cpulist).exists() {
                landlock.add_rule_with_access(Path::new(&cpulist), "r")?;
            }
        }
        Ok(())
    }
}

#[derive(
    Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize, Default,
)]
pub enum HotplugMethod {
    Acpi,
    #[default]
    VirtioMem,
}

fn default_memoryconfig_thp() -> bool {
    true
}

#[serde_with::skip_serializing_none]
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct MemoryConfig {
    pub size: u64,
    #[serde(default)]
    pub mergeable: bool,
    #[serde(default)]
    pub hotplug_method: HotplugMethod,
    #[serde(default)]
    pub hotplug_size: Option<u64>,
    #[serde(default)]
    pub hotplugged_size: Option<u64>,
    #[serde(default)]
    pub shared: bool,
    #[serde(default)]
    pub hugepages: bool,
    #[serde(default)]
    pub hugepage_size: Option<u64>,
    #[serde(default)]
    pub prefault: bool,
    #[serde(default)]
    pub reserve: Option<bool>,
    #[serde(default, skip_serializing_if = "<[_]>::is_empty")]
    pub zones: Box<[MemoryZoneConfig]>,
    #[serde(default = "default_memoryconfig_thp")]
    pub thp: bool,
}

pub const DEFAULT_MEMORY_MB: u64 = 512;

impl Default for MemoryConfig {
    fn default() -> Self {
        MemoryConfig {
            size: DEFAULT_MEMORY_MB << 20,
            mergeable: false,
            hotplug_method: HotplugMethod::default(),
            hotplug_size: None,
            hotplugged_size: None,
            shared: false,
            hugepages: false,
            hugepage_size: None,
            prefault: false,
            reserve: None,
            zones: Box::new([]),
            thp: true,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize, Default)]
pub enum VhostMode {
    #[default]
    Client,
    Server,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct RateLimiterGroupConfig {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub rate_limiter_config: RateLimiterConfig,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct VirtQueueAffinity {
    pub queue_index: u16,
    pub host_cpus: Box<[usize]>,
}

/// Virtual IOMMU type
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub enum IommuType {
    #[default]
    Off,
    Virtio,
    Smmuv3,
    Smmuv3Cmdqv,
}

impl IommuType {
    pub fn attached(&self) -> bool {
        !self.is_off()
    }

    pub fn is_smmuv3(&self) -> bool {
        matches!(self, IommuType::Smmuv3 | IommuType::Smmuv3Cmdqv)
    }

    fn is_off(&self) -> bool {
        matches!(self, IommuType::Off)
    }
}

/// We need a custom deserializer for handling backward compatibility with the
/// iommu field being provided as a boolean rather than a IommuType enum
impl<'de> Deserialize<'de> for IommuType {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct IommuTypeVisitor;

        impl<'de> Visitor<'de> for IommuTypeVisitor {
            type Value = IommuType;

            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("Virtual IOMMU type, or a boolean")
            }

            fn visit_bool<E>(self, attached: bool) -> Result<Self::Value, E> {
                warn!(
                    "Boolean support is deprecated, use a virtual IOMMU type instead. It will be removed in a future release"
                );

                Ok(if attached {
                    IommuType::Virtio
                } else {
                    IommuType::Off
                })
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: DeError,
            {
                match value {
                    "Off" => Ok(IommuType::Off),
                    "Virtio" => Ok(IommuType::Virtio),
                    "Smmuv3" => Ok(IommuType::Smmuv3),
                    "Smmuv3Cmdqv" => Ok(IommuType::Smmuv3Cmdqv),
                    _ => Err(E::unknown_variant(
                        value,
                        &["Off", "Virtio", "Smmuv3", "Smmuv3Cmdqv"],
                    )),
                }
            }
        }

        deserializer.deserialize_any(IommuTypeVisitor)
    }
}

#[serde_with::skip_serializing_none]
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize, Default)]
pub struct PciDeviceCommonConfig {
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "IommuType::is_off")]
    pub iommu: IommuType,
    #[serde(default)]
    pub pci_segment: u16,
    #[serde(default)]
    pub pci_device_id: Option<u8>,
}

#[serde_with::skip_serializing_none]
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct DiskConfig {
    #[serde(flatten)]
    pub pci_common: PciDeviceCommonConfig,
    pub path: Option<PathBuf>,
    #[serde(default)]
    pub readonly: bool,
    #[serde(default)]
    pub direct: bool,
    #[serde(default = "default_diskconfig_num_queues")]
    pub num_queues: u16,
    #[serde(default = "default_diskconfig_queue_size")]
    pub queue_size: u16,
    #[serde(default)]
    pub vhost_user: bool,
    pub vhost_socket: Option<String>,
    #[serde(default)]
    pub rate_limit_group: Option<String>,
    #[serde(default)]
    pub rate_limiter_config: Option<RateLimiterConfig>,
    // For testing use only. Not exposed in API.
    #[serde(default)]
    pub disable_io_uring: bool,
    // For testing use only. Not exposed in API.
    #[serde(default)]
    pub disable_aio: bool,
    #[serde(default)]
    pub serial: Option<String>,
    #[serde(default, skip_serializing_if = "<[_]>::is_empty")]
    pub queue_affinity: Box<[VirtQueueAffinity]>,
    #[serde(default)]
    pub backing_files: bool,
    #[serde(default = "default_diskconfig_sparse")]
    pub sparse: bool,
    #[serde(default)]
    pub image_type: ImageType,
    #[serde(default)]
    pub lock_granularity: LockGranularityChoice,
    #[serde(default)]
    pub guest_block_size: Option<u32>,
}

impl ApplyLandlock for DiskConfig {
    fn apply_landlock(&self, landlock: &mut Landlock) -> LandlockResult<()> {
        if let Some(path) = &self.path {
            landlock.add_rule_with_access(
                path,
                if self.readonly { "r" } else { "rw" },
            )?;
        }
        Ok(())
    }
}

pub const DEFAULT_DISK_NUM_QUEUES: u16 = 1;

pub fn default_diskconfig_num_queues() -> u16 {
    DEFAULT_DISK_NUM_QUEUES
}

pub const DEFAULT_DISK_QUEUE_SIZE: u16 = 128;

pub fn default_diskconfig_queue_size() -> u16 {
    DEFAULT_DISK_QUEUE_SIZE
}

pub fn default_diskconfig_sparse() -> bool {
    true
}

/// A descriptor shared by config clones. Deserialization leaves it empty.
#[derive(Clone, Debug, Default)]
pub struct ExternalFd(Option<Arc<OwnedFd>>);

impl Deref for ExternalFd {
    type Target = Option<Arc<OwnedFd>>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for ExternalFd {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl PartialEq for ExternalFd {
    fn eq(&self, other: &Self) -> bool {
        self.0.as_ref().map(|fd| fd.as_raw_fd())
            == other.0.as_ref().map(|fd| fd.as_raw_fd())
    }
}

impl Eq for ExternalFd {}

impl Serialize for ExternalFd {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        self.0
            .as_ref()
            .map_or(-1, |fd| fd.as_raw_fd())
            .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for ExternalFd {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Self, D::Error> {
        let _ = Option::<RawFd>::deserialize(deserializer)?;
        Ok(Self::default())
    }
}

impl From<OwnedFd> for ExternalFd {
    fn from(fd: OwnedFd) -> Self {
        Self(Some(Arc::new(fd)))
    }
}

impl From<fs::File> for ExternalFd {
    fn from(file: fs::File) -> Self {
        Self::from(OwnedFd::from(file))
    }
}

#[serde_with::skip_serializing_none]
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct NetConfig {
    #[serde(flatten)]
    pub pci_common: PciDeviceCommonConfig,
    #[serde(default = "default_netconfig_tap")]
    pub tap: Option<String>,
    pub ip: Option<IpAddr>,
    pub mask: Option<IpAddr>,
    #[serde(default)]
    pub mac: Option<MacAddr>,
    #[serde(default)]
    pub host_mac: Option<MacAddr>,
    #[serde(default)]
    pub mtu: Option<u16>,
    #[serde(default = "default_netconfig_num_queues")]
    pub num_queues: u16,
    #[serde(default = "default_netconfig_queue_size")]
    pub queue_size: u16,
    #[serde(default)]
    pub vhost_user: bool,
    pub vhost_socket: Option<String>,
    #[serde(default)]
    pub vhost_mode: VhostMode,
    // Deserialization keeps the FD count for restore.
    #[serde(default, skip_serializing_if = "<[_]>::is_empty")]
    pub fds: Box<[ExternalFd]>,
    #[serde(default)]
    pub rate_limiter_config: Option<RateLimiterConfig>,
    #[serde(default)]
    pub offload_tso: bool,
    #[serde(default)]
    pub offload_ufo: bool,
    #[serde(default)]
    pub offload_csum: bool,
}

pub fn default_netconfig_tap() -> Option<String> {
    None
}

pub const DEFAULT_NET_NUM_QUEUES: u16 = 2;

pub fn default_netconfig_num_queues() -> u16 {
    DEFAULT_NET_NUM_QUEUES
}

pub const DEFAULT_NET_QUEUE_SIZE: u16 = 256;

pub fn default_netconfig_queue_size() -> u16 {
    DEFAULT_NET_QUEUE_SIZE
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct RngConfig {
    #[serde(flatten)]
    pub pci_common: PciDeviceCommonConfig,
    pub src: PathBuf,
}

impl RngConfig {
    pub const DEFAULT_RNG_SOURCE: &str = "/dev/urandom";
}

impl Default for RngConfig {
    fn default() -> Self {
        RngConfig {
            src: PathBuf::from(Self::DEFAULT_RNG_SOURCE),
            pci_common: PciDeviceCommonConfig::default(),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct RtcConfig {
    #[serde(flatten)]
    pub pci_common: PciDeviceCommonConfig,
}

impl ApplyLandlock for RngConfig {
    fn apply_landlock(&self, landlock: &mut Landlock) -> LandlockResult<()> {
        // Rng Path only need read access
        landlock.add_rule_with_access(&self.src, "r")?;
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct BalloonConfig {
    #[serde(flatten)]
    pub pci_common: PciDeviceCommonConfig,
    pub size: u64,
    /// Option to deflate the balloon in case the guest is out of memory.
    #[serde(default)]
    pub deflate_on_oom: bool,
    /// Option to enable free page reporting from the guest.
    #[serde(default)]
    pub free_page_reporting: bool,
}

#[cfg(feature = "pvmemcontrol")]
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize, Default)]
pub struct PvmemcontrolConfig {}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct FsConfig {
    #[serde(flatten)]
    pub pci_common: PciDeviceCommonConfig,
    pub tag: String,
    pub socket: PathBuf,
    #[serde(default = "default_fsconfig_num_queues")]
    pub num_queues: u16,
    #[serde(default = "default_fsconfig_queue_size")]
    pub queue_size: u16,
}

pub fn default_fsconfig_num_queues() -> u16 {
    1
}

pub fn default_fsconfig_queue_size() -> u16 {
    1024
}

impl ApplyLandlock for FsConfig {
    fn apply_landlock(&self, landlock: &mut Landlock) -> LandlockResult<()> {
        landlock.add_rule_with_access(&self.socket, "rw")?;
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct GenericVhostUserConfig {
    #[serde(flatten)]
    pub pci_common: PciDeviceCommonConfig,
    pub socket: PathBuf,
    pub queue_sizes: Box<[u16]>,
    pub device_type: u32,
}

impl ApplyLandlock for GenericVhostUserConfig {
    fn apply_landlock(&self, landlock: &mut Landlock) -> LandlockResult<()> {
        landlock.add_rule_with_access(&self.socket, "rw")?;
        Ok(())
    }
}

#[serde_with::skip_serializing_none]
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct PmemConfig {
    #[serde(flatten)]
    pub pci_common: PciDeviceCommonConfig,
    pub file: PathBuf,
    #[serde(default)]
    pub size: Option<u64>,
    #[serde(default)]
    pub discard_writes: bool,
    #[serde(default)]
    pub readonly: bool,
}

impl ApplyLandlock for PmemConfig {
    fn apply_landlock(&self, landlock: &mut Landlock) -> LandlockResult<()> {
        let access = if self.discard_writes || self.readonly {
            "r"
        } else {
            "rw"
        };
        landlock.add_rule_with_access(&self.file, access)?;
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TcpConsoleConfig {
    #[serde(deserialize_with = "deserialize_tcp_address")]
    pub address: SocketAddr,
    /// Client mode is not supported.
    #[serde(default = "TcpConsoleConfig::default_server")]
    pub server: bool,
}

pub(crate) fn parse_tcp_address(address: &str) -> io::Result<SocketAddr> {
    address
        .parse()
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))
}

fn deserialize_tcp_address<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<SocketAddr, D::Error> {
    let address = String::deserialize(deserializer)?;
    parse_tcp_address(&address).map_err(DeError::custom)
}

impl TcpConsoleConfig {
    fn default_server() -> bool {
        true
    }
}

/// Output of a serial or virtio console.
///
/// Serialized as a `mode` tag next to the fields of the variant. The HTTP API,
/// snapshots, and migration all rely on this flat JSON format.
#[serde_with::skip_serializing_none]
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "mode")]
pub enum ConsoleOutput {
    Off,
    Pty {
        /// Path of the PTY. Unknown until the device has been created.
        #[serde(default)]
        file: Option<PathBuf>,
    },
    Tty,
    File {
        file: PathBuf,
    },
    Socket {
        socket: PathBuf,
    },
    Tcp {
        tcp: TcpConsoleConfig,
    },
    Tee {
        /// Two console outputs: the first handles input and output, the second
        /// receives output only.
        tee: Box<[ConsoleOutput; 2]>,
    },
    Null,
}

impl ConsoleOutput {
    pub fn primary(&self) -> &Self {
        match self {
            Self::Tee { tee } => &tee[0],
            other => other,
        }
    }

    pub fn uses_tty(&self) -> bool {
        match self {
            Self::Tty => true,
            Self::Tee { tee } => tee.iter().any(Self::uses_tty),
            _ => false,
        }
    }
}

impl ApplyLandlock for ConsoleOutput {
    fn apply_landlock(&self, landlock: &mut Landlock) -> LandlockResult<()> {
        match self {
            ConsoleOutput::Pty { file } => {
                landlock.add_rule_with_access(Path::new("/dev/pts"), "rw")?;
                landlock.add_rule_with_access(Path::new("/dev/ptmx"), "rw")?;
                if let Some(file) = file {
                    landlock.add_rule_with_access(file, "rw")?;
                }
            }
            ConsoleOutput::File { file } => {
                landlock.add_rule_with_access(file, "rw")?
            }
            ConsoleOutput::Socket { socket } => {
                landlock.add_rule_with_access(socket, "rw")?
            }
            ConsoleOutput::Tee { tee } => {
                for output in tee.iter() {
                    output.apply_landlock(landlock)?;
                }
            }
            ConsoleOutput::Off
            | ConsoleOutput::Tty
            | ConsoleOutput::Tcp { .. }
            | ConsoleOutput::Null => {}
        }
        Ok(())
    }
}

/// Configuration for a legacy serial console device.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct SerialConfig {
    #[serde(flatten)]
    pub output: ConsoleOutput,
}

impl SerialConfig {
    pub const SYNTAX: &'static str = "Control serial port: \
        \"off|null|pty|tty|file=<path>|socket=<path>|tcp=<loopback_ip>:<port>,server=on|\
        tee=[<output>,file=<path>]\"";
}

impl Default for SerialConfig {
    fn default() -> Self {
        Self {
            output: ConsoleOutput::Null,
        }
    }
}

impl ApplyLandlock for SerialConfig {
    fn apply_landlock(&self, landlock: &mut Landlock) -> LandlockResult<()> {
        self.output.apply_landlock(landlock)
    }
}

/// Configuration for a virtio-console device.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct ConsoleConfig {
    #[serde(flatten)]
    pub output: ConsoleOutput,
    #[serde(default, flatten)]
    pub pci_common: PciDeviceCommonConfig,
}

impl ConsoleConfig {
    pub const SYNTAX: &'static str = "Control (virtio) console: \
        \"off|null|pty|tty|file=<path>|socket=<path>|tcp=<loopback_ip>:<port>,server=on|\
        tee=[<output>,file=<path>],\
        iommu=off|virtio,id=<device_id>,pci_segment=<segment_id>,pci_device_id=<pci_slot>\"";
}

impl Default for ConsoleConfig {
    fn default() -> Self {
        Self {
            output: ConsoleOutput::Tty,
            pci_common: PciDeviceCommonConfig::default(),
        }
    }
}

impl ApplyLandlock for ConsoleConfig {
    fn apply_landlock(&self, landlock: &mut Landlock) -> LandlockResult<()> {
        self.output.apply_landlock(landlock)
    }
}

#[cfg(target_arch = "x86_64")]
#[serde_with::skip_serializing_none]
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct DebugConsoleConfig {
    #[serde(flatten)]
    pub output: ConsoleOutput,
    /// Optionally dedicated I/O-port, if the default port should not be used.
    pub iobase: Option<u16>,
}

#[cfg(target_arch = "x86_64")]
impl Default for DebugConsoleConfig {
    fn default() -> Self {
        Self {
            output: ConsoleOutput::Off,
            iobase: Some(debug_console::DEFAULT_PORT as u16),
        }
    }
}
#[cfg(target_arch = "x86_64")]
impl ApplyLandlock for DebugConsoleConfig {
    fn apply_landlock(&self, landlock: &mut Landlock) -> LandlockResult<()> {
        self.output.apply_landlock(landlock)
    }
}

#[serde_with::skip_serializing_none]
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct DeviceConfig {
    #[serde(flatten)]
    pub pci_common: PciDeviceCommonConfig,
    #[serde(default)]
    pub path: Option<PathBuf>,
    // Deserialized FDs are discarded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fd: ExternalFd,
    #[serde(default)]
    pub x_nv_gpudirect_clique: Option<u8>,
    #[serde(default)]
    pub x_exclude_mmap_bars: Box<[u64]>,
    #[serde(skip)]
    pub iommufd_dev_id: Option<u32>,
}

impl ApplyLandlock for DeviceConfig {
    fn apply_landlock(&self, landlock: &mut Landlock) -> LandlockResult<()> {
        // When the device is supplied via an externally-opened FD, there is no
        // path to grant access to: the file is already open. Skip the rule.
        let Some(path) = self.path.as_deref() else {
            return Ok(());
        };
        let iommu_group_link = path.join("iommu_group");
        let iommu_group_path =
            fs::read_link(&iommu_group_link).map_err(|e| {
                LandlockError::ReadLink {
                    path: iommu_group_link,
                    source: e,
                }
            })?;
        let iommu_group_str = iommu_group_path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| {
                LandlockError::InvalidPath(iommu_group_path.clone())
            })?;

        let mut vfio_group_path = PathBuf::from("/dev/vfio");
        vfio_group_path.push(iommu_group_str);
        landlock.add_rule_with_access(&vfio_group_path, "rw")?;

        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct UserDeviceConfig {
    #[serde(flatten)]
    pub pci_common: PciDeviceCommonConfig,
    pub socket: PathBuf,
}

impl ApplyLandlock for UserDeviceConfig {
    fn apply_landlock(&self, landlock: &mut Landlock) -> LandlockResult<()> {
        landlock.add_rule_with_access(&self.socket, "rw")?;
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct VdpaConfig {
    #[serde(flatten)]
    pub pci_common: PciDeviceCommonConfig,
    pub path: PathBuf,
    #[serde(default = "default_vdpaconfig_num_queues")]
    pub num_queues: u16,
}

pub fn default_vdpaconfig_num_queues() -> u16 {
    1
}

impl ApplyLandlock for VdpaConfig {
    fn apply_landlock(&self, landlock: &mut Landlock) -> LandlockResult<()> {
        landlock.add_rule_with_access(&self.path, "rw")?;
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct VsockConfig {
    #[serde(flatten)]
    pub pci_common: PciDeviceCommonConfig,
    pub cid: u32,
    pub socket: PathBuf,
    #[serde(default)]
    pub socket_type: SocketType,
}

impl ApplyLandlock for VsockConfig {
    fn apply_landlock(&self, landlock: &mut Landlock) -> LandlockResult<()> {
        if let Some(parent) = self.socket.parent() {
            landlock
                .add_rule(parent, AccessFs::MakeSock | AccessFs::RemoveFile)?;
        }

        landlock.add_rule_with_access(&self.socket, "rw")?;

        Ok(())
    }
}

#[cfg(feature = "ivshmem")]
pub const DEFAULT_IVSHMEM_SIZE: usize = 128;

#[cfg(feature = "ivshmem")]
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct IvshmemConfig {
    #[serde(flatten)]
    pub pci_common: PciDeviceCommonConfig,
    pub path: PathBuf,
    pub size: usize,
}

#[cfg(feature = "ivshmem")]
impl Default for IvshmemConfig {
    fn default() -> Self {
        Self {
            pci_common: PciDeviceCommonConfig::default(),
            path: PathBuf::new(),
            size: DEFAULT_IVSHMEM_SIZE << 20,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct NumaDistance {
    #[serde(default)]
    pub destination: u32,
    #[serde(default)]
    pub distance: u8,
}

#[serde_with::skip_serializing_none]
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct NumaConfig {
    pub guest_numa_id: u32,
    #[serde(default, skip_serializing_if = "<[_]>::is_empty")]
    pub cpus: Box<[u32]>,
    #[serde(default, skip_serializing_if = "<[_]>::is_empty")]
    pub distances: Box<[NumaDistance]>,
    #[serde(default, skip_serializing_if = "<[_]>::is_empty")]
    pub memory_zones: Box<[String]>,
    #[serde(default, skip_serializing_if = "<[_]>::is_empty")]
    pub pci_segments: Box<[u16]>,
    #[serde(default)]
    pub device_id: Option<String>,
}

/// Errors describing a misconfigured payload, i.e., a configuration that
/// can't be booted by Cloud Hypervisor.
///
/// This typically is the case for invalid combinations of cmdline, kernel,
/// firmware, and initrd.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum PayloadConfigError {
    /// Specifying a kernel is not supported when a firmware is provided unless
    /// the kernel is delivered through fw_cfg.
    #[error(
        "Specifying both --firmware and --kernel requires --fw-cfg-config kernel=on"
    )]
    FirmwarePlusOtherPayloads,
    /// No bootitem provided: neither firmware nor kernel.
    #[error("No bootitem provided: neither firmware nor kernel")]
    MissingBootitem,
    #[cfg(feature = "igvm")]
    /// Specifying a kernel or firmware is not supported when an igvm is
    /// provided.
    #[error(
        "Specifying a kernel or firmware is not supported when an igvm is provided"
    )]
    IgvmPlusOtherPayloads,
    #[cfg(feature = "fw_cfg")]
    /// FwCfg missing kernel
    #[error("Error --fw-cfg-config: missing --kernel")]
    FwCfgMissingKernel,
    #[cfg(feature = "fw_cfg")]
    /// FwCfg missing cmdline
    #[error("Error --fw-cfg-config: missing --cmdline")]
    FwCfgMissingCmdline,
    #[cfg(feature = "fw_cfg")]
    /// FwCfg missing initramfs
    #[error("Error --fw-cfg-config: missing --initramfs")]
    FwCfgMissingInitramfs,
    #[cfg(feature = "fw_cfg")]
    /// Invalid fw_cfg item content
    #[error(
        "Error --fw-cfg-config: invalid item '{0}' (exactly one of 'file' or 'string' is required)"
    )]
    FwCfgInvalidItem(String),
}

#[serde_with::skip_serializing_none]
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PayloadConfig {
    #[serde(default)]
    pub firmware: Option<PathBuf>,
    #[serde(default)]
    pub kernel: Option<PathBuf>,
    #[serde(default)]
    pub cmdline: Option<String>,
    #[serde(default)]
    pub initramfs: Option<PathBuf>,
    #[cfg(feature = "igvm")]
    #[serde(default)]
    pub igvm: Option<PathBuf>,
    #[cfg(feature = "sev_snp")]
    #[serde(default)]
    pub host_data: Option<String>,
    #[cfg(feature = "fw_cfg")]
    pub fw_cfg_config: Option<FwCfgConfig>,
}

#[cfg(feature = "fw_cfg")]
#[serde_with::skip_serializing_none]
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default)]
pub struct FwCfgConfig {
    pub e820: bool,
    pub kernel: bool,
    pub cmdline: bool,
    pub initramfs: bool,
    pub acpi_tables: bool,
    #[serde(skip_serializing_if = "FwCfgItemList::is_empty")]
    pub items: FwCfgItemList,
}

#[cfg(feature = "fw_cfg")]
impl Default for FwCfgConfig {
    fn default() -> Self {
        FwCfgConfig {
            e820: cfg!(target_arch = "x86_64"),
            kernel: true,
            cmdline: true,
            initramfs: true,
            acpi_tables: true,
            items: FwCfgItemList::default(),
        }
    }
}

#[cfg(feature = "fw_cfg")]
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct FwCfgItemList {
    #[serde(default)]
    pub item_list: Box<[FwCfgItem]>,
}

#[cfg(feature = "fw_cfg")]
impl FwCfgItemList {
    fn is_empty(&self) -> bool {
        self.item_list.is_empty()
    }
}

#[cfg(feature = "fw_cfg")]
#[serde_with::skip_serializing_none]
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct FwCfgItem {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub file: Option<PathBuf>,
    #[serde(default)]
    pub string: Option<String>,
}

#[cfg(feature = "fw_cfg")]
#[derive(Debug, Error)]
pub enum FwCfgItemError {
    #[error("Invalid fw_cfg item list: {0}")]
    InvalidValue(String),
}

#[cfg(feature = "fw_cfg")]
impl FromStr for FwCfgItemList {
    type Err = FwCfgItemError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let body = s
            .trim()
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .ok_or_else(|| FwCfgItemError::InvalidValue(s.to_string()))?;

        let item_list = body
            .split(':')
            .map(|item| {
                FwCfgItem::parse(item)
                    .map_err(|_| FwCfgItemError::InvalidValue(item.to_string()))
            })
            .collect::<Result<_, _>>()?;
        Ok(FwCfgItemList { item_list })
    }
}

impl PayloadConfig {
    /// Validates the payload config.
    ///
    /// Succeeds if Cloud Hypervisor will be able to boot the configuration.
    /// Further, warns for some odd configurations.
    pub fn validate(&mut self) -> Result<(), PayloadConfigError> {
        #[cfg(feature = "igvm")]
        {
            if self.igvm.is_some() {
                if self.firmware.is_some() {
                    return Err(PayloadConfigError::IgvmPlusOtherPayloads);
                }
                return Ok(());
            }
        }
        match (&self.firmware, &self.kernel) {
            #[cfg(feature = "fw_cfg")]
            (Some(_firmware), Some(_kernel))
                if self
                    .fw_cfg_config
                    .as_ref()
                    .is_some_and(|config| config.kernel) =>
            {
                Ok(())
            }
            (Some(_firmware), Some(_kernel)) => {
                Err(PayloadConfigError::FirmwarePlusOtherPayloads)
            }
            (Some(_firmware), None) => {
                if self.cmdline.is_some() {
                    warn!(
                        "Ignoring cmdline parameter as firmware is provided as the payload"
                    );
                    self.cmdline = None;
                }
                if self.initramfs.is_some() {
                    warn!(
                        "Ignoring initramfs parameter as firmware is provided as the payload"
                    );
                    self.initramfs = None;
                }
                Ok(())
            }
            (None, Some(_kernel)) => Ok(()),
            (None, None) => Err(PayloadConfigError::MissingBootitem),
        }?;

        #[cfg(feature = "fw_cfg")]
        if let Some(fw_cfg_config) = &self.fw_cfg_config {
            fw_cfg_config.validate(self)?;
        }

        #[cfg(all(feature = "fw_cfg", target_arch = "aarch64"))]
        if let Some(fw_cfg_config) = &mut self.fw_cfg_config
            && fw_cfg_config.e820
        {
            warn!("Ignoring fw_cfg e820 on ARM64");
            fw_cfg_config.e820 = false;
        }

        Ok(())
    }
}

impl ApplyLandlock for PayloadConfig {
    fn apply_landlock(&self, landlock: &mut Landlock) -> LandlockResult<()> {
        // Payload only needs read access
        if let Some(firmware) = &self.firmware {
            landlock.add_rule_with_access(firmware, "r")?;
        }

        if let Some(kernel) = &self.kernel {
            landlock.add_rule_with_access(kernel, "r")?;
        }

        if let Some(initramfs) = &self.initramfs {
            landlock.add_rule_with_access(initramfs, "r")?;
        }

        #[cfg(feature = "igvm")]
        if let Some(igvm) = &self.igvm {
            landlock.add_rule_with_access(igvm, "r")?;
        }

        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct TpmConfig {
    pub socket: PathBuf,
}

impl ApplyLandlock for TpmConfig {
    fn apply_landlock(&self, landlock: &mut Landlock) -> LandlockResult<()> {
        landlock.add_rule_with_access(&self.socket, "rw")?;
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct LandlockConfig {
    pub path: PathBuf,
    pub access: String,
}

impl ApplyLandlock for LandlockConfig {
    fn apply_landlock(&self, landlock: &mut Landlock) -> LandlockResult<()> {
        landlock
            .add_rule_with_access(&self.path, self.access.clone().as_str())?;
        Ok(())
    }
}

#[serde_with::skip_serializing_none]
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct VmConfig {
    #[serde(default)]
    pub cpus: CpusConfig,
    #[serde(default)]
    pub memory: MemoryConfig,
    pub payload: Option<PayloadConfig>,
    #[serde(default, skip_serializing_if = "<[_]>::is_empty")]
    pub rate_limit_groups: Box<[RateLimiterGroupConfig]>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub disks: Vec<DiskConfig>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub net: Vec<NetConfig>,
    #[serde(default)]
    pub rng: RngConfig,
    pub balloon: Option<BalloonConfig>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub generic_vhost_user: Vec<GenericVhostUserConfig>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fs: Vec<FsConfig>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pmem: Vec<PmemConfig>,
    #[serde(default)]
    pub serial: SerialConfig,
    #[serde(default)]
    pub console: ConsoleConfig,
    #[cfg(target_arch = "x86_64")]
    #[serde(default)]
    pub debug_console: DebugConsoleConfig,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub devices: Vec<DeviceConfig>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub user_devices: Vec<UserDeviceConfig>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub vdpa: Vec<VdpaConfig>,
    pub vsock: Option<VsockConfig>,
    #[cfg(feature = "pvmemcontrol")]
    #[serde(default)]
    pub pvmemcontrol: Option<PvmemcontrolConfig>,
    #[serde(default)]
    pub pvpanic: bool,
    #[serde(skip)]
    pub iommu: bool,
    #[serde(default, skip_serializing_if = "<[_]>::is_empty")]
    pub numa: Box<[NumaConfig]>,
    #[serde(default)]
    pub watchdog: bool,
    #[serde(default)]
    pub rtc: Option<RtcConfig>,
    #[cfg(feature = "guest_debug")]
    #[serde(default)]
    pub gdb: bool,
    #[serde(default, skip_serializing_if = "<[_]>::is_empty")]
    pub pci_segments: Box<[PciSegmentConfig]>,
    #[serde(default)]
    pub platform: Option<PlatformConfig>,
    pub tpm: Option<TpmConfig>,
    #[serde(default)]
    pub landlock_enable: bool,
    #[serde(default, skip_serializing_if = "<[_]>::is_empty")]
    pub landlock_rules: Box<[LandlockConfig]>,
    #[cfg(feature = "ivshmem")]
    pub ivshmem: Option<IvshmemConfig>,
}

impl VmConfig {
    pub(crate) fn apply_landlock(&self) -> LandlockResult<()> {
        let mut landlock = Landlock::new()?;

        #[cfg(target_arch = "aarch64")]
        {
            landlock.add_rule_with_access(
                Path::new("/sys/devices/system/cpu/cpu0/cache"),
                "r",
            )?;
        }

        #[cfg(target_arch = "x86_64")]
        if let CpuProfileConfig::File(path) = &self.cpus.profile {
            landlock.add_rule_with_access(path, "r")?;
        }

        for zone in &self.memory.zones {
            zone.apply_landlock(&mut landlock)?;
        }

        for disk in &self.disks {
            disk.apply_landlock(&mut landlock)?;
        }

        self.rng.apply_landlock(&mut landlock)?;

        for fs_config in &self.fs {
            fs_config.apply_landlock(&mut landlock)?;
        }

        for generic_vhost_user_config in &self.generic_vhost_user {
            generic_vhost_user_config.apply_landlock(&mut landlock)?;
        }

        for pmem_config in &self.pmem {
            pmem_config.apply_landlock(&mut landlock)?;
        }

        self.console.apply_landlock(&mut landlock)?;
        self.serial.apply_landlock(&mut landlock)?;

        #[cfg(target_arch = "x86_64")]
        {
            self.debug_console.apply_landlock(&mut landlock)?;
        }

        if !self.devices.is_empty() {
            landlock.add_rule_with_access(Path::new("/dev/vfio/vfio"), "rw")?;

            for device in &self.devices {
                device.apply_landlock(&mut landlock)?;
            }
        }

        for user_device in &self.user_devices {
            user_device.apply_landlock(&mut landlock)?;
        }

        for vdpa_config in &self.vdpa {
            vdpa_config.apply_landlock(&mut landlock)?;
        }

        if let Some(vsock_config) = &self.vsock {
            vsock_config.apply_landlock(&mut landlock)?;
        }

        if let Some(payload) = &self.payload {
            payload.apply_landlock(&mut landlock)?;
        }

        #[cfg(feature = "sev_snp")]
        if self.is_sev_snp_enabled() {
            landlock.add_rule_with_access(Path::new("/dev/sev"), "rw")?;
        }

        if let Some(tpm_config) = &self.tpm {
            tpm_config.apply_landlock(&mut landlock)?;
        }

        if !self.net.is_empty() {
            landlock.add_rule_with_access(Path::new("/dev/net/tun"), "rw")?;
        }

        for landlock_rule in &self.landlock_rules {
            landlock_rule.apply_landlock(&mut landlock)?;
        }

        landlock.restrict_self()?;

        Ok(())
    }

    #[cfg(all(feature = "kvm", target_arch = "x86_64"))]
    pub(crate) fn max_apic_id(&self) -> u32 {
        if let Some(topology) = &self.cpus.topology {
            arch::x86_64::get_max_x2apic_id((
                topology.threads_per_core,
                topology.cores_per_die,
                topology.dies_per_package,
                topology.packages,
            ))
        } else {
            self.cpus.max_vcpus
        }
    }
}
