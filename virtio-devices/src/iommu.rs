// Copyright © 2019 Intel Corporation
//
// SPDX-License-Identifier: Apache-2.0 AND BSD-3-Clause

use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::collections::btree_map::Entry;
use std::io;
use std::iter;
use std::ops::Deref;
use std::os::unix::io::AsRawFd;
use std::process;
use std::result;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::RwLock;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;

use event_monitor::event;
use log::debug;
use log::error;
use log::info;
use log::warn;
use seccompiler::SeccompAction;
use serde::Deserialize;
use serde::Serialize;
use thiserror::Error;
use util::flatten_error_chain_to_string;
use virtio_queue::DescriptorChain;
use virtio_queue::Queue;
use virtio_queue::QueueT;
use vm_device::dma_mapping::DmaMappingPermissions;
use vm_device::dma_mapping::ExternalDmaMapping;
use vm_device::dma_mapping::ExternalDmaMappingError;
use vm_device::interrupt::InterruptRemapping;
use vm_device::interrupt::MsiIrqSourceConfig;
use vm_memory::Address;
use vm_memory::Bytes;
use vm_memory::GuestAddress;
use vm_memory::GuestAddressSpace;
use vm_memory::GuestMemoryBackend;
use vm_memory::GuestMemoryError;
use vm_memory::GuestMemoryRegion;
use vm_migration::ComponentError;
use vm_migration::Migratable;
use vm_migration::Pausable;
use vm_migration::Snapshot;
use vm_migration::Snapshottable;
use vm_virtio::AccessPlatform;
use vm_virtio::AccessType;
use vmm_sys_util::eventfd::EventFd;
use zerocopy::FromBytes;
use zerocopy::FromZeros;
use zerocopy::Immutable;
use zerocopy::IntoBytes;

use super::ActivateResult;
use super::EPOLL_HELPER_EVENT_LAST;
use super::EpollHelper;
use super::EpollHelperError;
use super::EpollHelperHandler;
use super::Error as DeviceError;
use super::FeatureResult;
use super::VIRTIO_F_ACCESS_PLATFORM;
use super::VIRTIO_F_VERSION_1;
use super::VirtioCommon;
use super::VirtioDevice;
use super::VirtioDeviceType;
use crate::DmaRemapping;
use crate::GuestMemory;
use crate::VirtioInterrupt;
use crate::VirtioInterruptType;
use crate::device::ActivationContext;
use crate::seccomp_filters::Thread;
use crate::thread_helper::PauseCommon;

type EndpointId = u32;
type DomainId = u32;

/// Queues sizes
const QUEUE_SIZE: u16 = 256;
const NUM_QUEUES: u16 = 2;
const QUEUE_SIZES: &[u16] = &[QUEUE_SIZE; NUM_QUEUES as usize];

/// New descriptors are pending on the request queue.
/// "requestq" is meant to be used anytime an action is required to be
/// performed on behalf of the guest driver.
const REQUEST_Q_EVENT: u16 = EPOLL_HELPER_EVENT_LAST + 1;
/// New descriptors are pending on the event queue.
/// "eventq" lets the device report any fault or other asynchronous event to
/// the guest driver.
const _EVENT_Q_EVENT: u16 = EPOLL_HELPER_EVENT_LAST + 2;

/// PROBE properties size.
/// This is the minimal size to provide at least one RESV_MEM property.
/// Because virtio-iommu expects one MSI reserved region, we must provide it,
/// otherwise the driver in the guest will define a predefined one between
/// 0x8000000 and 0x80FFFFF, which is only relevant for ARM architecture, but
/// will conflict with x86.
const PROBE_PROP_SIZE: u32 = (size_of::<VirtioIommuProbeProperty>()
    + size_of::<VirtioIommuProbeResvMem>()) as u32;

fn probe_size(reserved_regions: &[(u64, u64)]) -> u32 {
    PROBE_PROP_SIZE * (1 + reserved_regions.len() as u32)
}

// Virtio IOMMU features

const VIRTIO_IOMMU_F_INPUT_RANGE: u32 = 0;
#[expect(dead_code)]
const VIRTIO_IOMMU_F_DOMAIN_RANGE: u32 = 1;
const VIRTIO_IOMMU_F_MAP_UNMAP: u32 = 2;
#[expect(dead_code)]
const VIRTIO_IOMMU_F_BYPASS: u32 = 3;
const VIRTIO_IOMMU_F_PROBE: u32 = 4;
const VIRTIO_IOMMU_F_MMIO: u32 = 5;
const VIRTIO_IOMMU_F_BYPASS_CONFIG: u32 = 6;

// Support 2MiB and 4KiB page sizes.
const VIRTIO_IOMMU_PAGE_SIZE_MASK: u64 = (2 << 20) | (4 << 10);
const VIRTIO_IOMMU_PAGE_GRANULE: u64 =
    1u64 << VIRTIO_IOMMU_PAGE_SIZE_MASK.trailing_zeros();

// ~64 MiB at ~64 bytes/entry, well above any legitimate workload.
const MAX_MAPPINGS_PER_DOMAIN: usize = 1 << 20;

// Bound the per-device domain count so a guest cannot grow the
// domain map indefinitely with ATTACH-only requests.
const MAX_DOMAINS: usize = 1 << 16;

#[derive(Copy, Clone, Debug, Default, FromBytes, Immutable, IntoBytes)]
#[repr(C, packed)]
struct VirtioIommuRange32 {
    start: u32,
    end: u32,
}

#[derive(Copy, Clone, Debug, Default, FromBytes, Immutable, IntoBytes)]
#[repr(C, packed)]
struct VirtioIommuRange64 {
    start: u64,
    end: u64,
}

#[derive(Copy, Clone, Debug, Default, FromBytes, Immutable, IntoBytes)]
#[repr(C, packed)]
struct VirtioIommuConfig {
    page_size_mask: u64,
    input_range: VirtioIommuRange64,
    domain_range: VirtioIommuRange32,
    probe_size: u32,
    bypass: u8,
    _reserved: [u8; 3],
}

/// Virtio IOMMU request type
const VIRTIO_IOMMU_T_ATTACH: u8 = 1;
const VIRTIO_IOMMU_T_DETACH: u8 = 2;
const VIRTIO_IOMMU_T_MAP: u8 = 3;
const VIRTIO_IOMMU_T_UNMAP: u8 = 4;
const VIRTIO_IOMMU_T_PROBE: u8 = 5;

#[derive(Copy, Clone, Debug, Default, FromBytes, Immutable, IntoBytes)]
#[repr(C, packed)]
struct VirtioIommuReqHead {
    type_: u8,
    _reserved: [u8; 3],
}

/// Virtio IOMMU request status
const VIRTIO_IOMMU_S_OK: u8 = 0;
#[expect(dead_code)]
const VIRTIO_IOMMU_S_IOERR: u8 = 1;
const VIRTIO_IOMMU_S_UNSUPP: u8 = 2;
const VIRTIO_IOMMU_S_DEVERR: u8 = 3;
const VIRTIO_IOMMU_S_INVAL: u8 = 4;
const VIRTIO_IOMMU_S_RANGE: u8 = 5;
const VIRTIO_IOMMU_S_NOENT: u8 = 6;
#[expect(dead_code)]
const VIRTIO_IOMMU_S_FAULT: u8 = 7;
const VIRTIO_IOMMU_S_NOMEM: u8 = 8;

#[derive(Copy, Clone, Debug, Default, FromBytes, Immutable, IntoBytes)]
#[repr(C, packed)]
struct VirtioIommuReqTail {
    status: u8,
    _reserved: [u8; 3],
}

/// ATTACH request
#[derive(Copy, Clone, Debug, Default, FromBytes, Immutable, IntoBytes)]
#[repr(C, packed)]
struct VirtioIommuReqAttach {
    domain: DomainId,
    endpoint: EndpointId,
    flags: u32,
    reserved: [u8; 4],
}

const VIRTIO_IOMMU_ATTACH_F_BYPASS: u32 = 1;

/// DETACH request
#[derive(Copy, Clone, Debug, Default, FromBytes, Immutable, IntoBytes)]
#[repr(C, packed)]
struct VirtioIommuReqDetach {
    domain: DomainId,
    endpoint: EndpointId,
    _reserved: [u8; 8],
}

/// Virtio IOMMU request MAP flags
const VIRTIO_IOMMU_MAP_F_READ: u32 = 1;
const VIRTIO_IOMMU_MAP_F_WRITE: u32 = 1 << 1;
const VIRTIO_IOMMU_MAP_F_MMIO: u32 = 1 << 2;
const VIRTIO_IOMMU_MAP_F_MASK: u32 = VIRTIO_IOMMU_MAP_F_READ
    | VIRTIO_IOMMU_MAP_F_WRITE
    | VIRTIO_IOMMU_MAP_F_MMIO;

/// MAP request
#[derive(Copy, Clone, Debug, Default, FromBytes, Immutable, IntoBytes)]
#[repr(C, packed)]
struct VirtioIommuReqMap {
    domain: DomainId,
    virt_start: u64,
    virt_end: u64,
    phys_start: u64,
    flags: u32,
}

/// UNMAP request
#[derive(Copy, Clone, Debug, Default, FromBytes, Immutable, IntoBytes)]
#[repr(C, packed)]
struct VirtioIommuReqUnmap {
    domain: DomainId,
    virt_start: u64,
    virt_end: u64,
    _reserved: [u8; 4],
}

/// Virtio IOMMU request PROBE types
#[expect(dead_code)]
const VIRTIO_IOMMU_PROBE_T_NONE: u16 = 0;
const VIRTIO_IOMMU_PROBE_T_RESV_MEM: u16 = 1;
#[expect(dead_code)]
const VIRTIO_IOMMU_PROBE_T_MASK: u16 = 0xfff;

/// PROBE request
#[derive(Copy, Clone, Debug, Default, FromBytes, Immutable, IntoBytes)]
#[repr(C, packed)]
struct VirtioIommuReqProbe {
    endpoint: EndpointId,
    _reserved: [u64; 8],
}

#[derive(Copy, Clone, Debug, Default, FromBytes, Immutable, IntoBytes)]
#[repr(C, packed)]
struct VirtioIommuProbeProperty {
    type_: u16,
    length: u16,
}

/// Virtio IOMMU request PROBE property RESV_MEM subtypes
const VIRTIO_IOMMU_RESV_MEM_T_RESERVED: u8 = 0;
const VIRTIO_IOMMU_RESV_MEM_T_MSI: u8 = 1;

#[derive(Copy, Clone, Debug, Default, FromBytes, Immutable, IntoBytes)]
#[repr(C, packed)]
struct VirtioIommuProbeResvMem {
    subtype: u8,
    _reserved: [u8; 3],
    start: u64,
    end: u64,
}

/// Virtio IOMMU fault flags
#[expect(dead_code)]
const VIRTIO_IOMMU_FAULT_F_READ: u32 = 1;
#[expect(dead_code)]
const VIRTIO_IOMMU_FAULT_F_WRITE: u32 = 1 << 1;
#[expect(dead_code)]
const VIRTIO_IOMMU_FAULT_F_EXEC: u32 = 1 << 2;
#[expect(dead_code)]
const VIRTIO_IOMMU_FAULT_F_ADDRESS: u32 = 1 << 8;

/// Virtio IOMMU fault reasons
#[expect(dead_code)]
const VIRTIO_IOMMU_FAULT_R_UNKNOWN: u32 = 0;
#[expect(dead_code)]
const VIRTIO_IOMMU_FAULT_R_DOMAIN: u32 = 1;
#[expect(dead_code)]
const VIRTIO_IOMMU_FAULT_R_MAPPING: u32 = 2;

/// Fault reporting through eventq
#[expect(dead_code)]
#[derive(Copy, Clone, Debug, Default, FromBytes, Immutable, IntoBytes)]
#[repr(C, packed)]
struct VirtioIommuFault {
    reason: u8,
    reserved: [u8; 3],
    flags: u32,
    endpoint: EndpointId,
    reserved2: [u8; 4],
    address: u64,
}

#[derive(Error, Debug)]
pub enum Error {
    #[error("Guest gave us bad memory addresses")]
    GuestMemory(#[source] GuestMemoryError),
    #[error(
        "Guest gave us a write only descriptor that protocol says to read from"
    )]
    UnexpectedWriteOnlyDescriptor,
    #[error(
        "Guest gave us a read only descriptor that protocol says to write to"
    )]
    UnexpectedReadOnlyDescriptor,
    #[error("Guest gave us too few descriptors in a descriptor chain")]
    DescriptorChainTooShort,
    #[error("Guest gave us a buffer that was too short to use")]
    BufferLengthTooSmall,
    #[error("Guest sent us invalid request")]
    InvalidRequest,
    #[error("Guest sent us invalid ATTACH request")]
    InvalidAttachRequest,
    #[error("Guest sent us invalid DETACH request")]
    InvalidDetachRequest,
    #[error(
        "Invalid to detach because the endpoint is not attached to the domain"
    )]
    InvalidDetachRequestWrongDomain,
    #[error("Guest sent us invalid MAP request")]
    InvalidMapRequest,
    #[error("MAP_UNMAP feature was not negotiated")]
    MapUnmapNotNegotiated,
    #[error("Guest sent us MAP request with an invalid range")]
    InvalidMapRequestRange,
    #[error("Invalid to map because the domain is in bypass mode")]
    InvalidMapRequestBypassDomain,
    #[error("Invalid to map because the domain is missing")]
    InvalidMapRequestMissingDomain,
    #[error("Guest sent us invalid UNMAP request")]
    InvalidUnmapRequest,
    #[error("Guest sent us UNMAP request with an invalid range")]
    InvalidUnmapRequestRange,
    #[error("Invalid to unmap because the domain is in bypass mode")]
    InvalidUnmapRequestBypassDomain,
    #[error("Invalid to unmap because the domain is missing")]
    InvalidUnmapRequestMissingDomain,
    #[error("UNMAP range partially overlaps an existing mapping")]
    InvalidUnmapRequestPartialOverlap,
    #[error("Per-domain mapping count cap exceeded")]
    MappingCountExceeded,
    #[error(
        "Per-device domain count cap exceeded: current:{0}, max:{MAX_DOMAINS}"
    )]
    DomainCountExceeded(usize),
    #[error("Guest sent us invalid PROBE request")]
    InvalidProbeRequest,
    #[error("PROBE feature was not negotiated")]
    ProbeNotNegotiated,
    #[error("No such endpoint: {0}")]
    MissingEndpoint(EndpointId),
    #[error("Failed to perform external mapping")]
    ExternalMapping(#[source] ExternalDmaMappingError),
    #[error("DMA backend already registered for IOMMU endpoint {0}")]
    ExternalDmaMappingAlreadyRegistered(EndpointId),
    #[error("Failed adding used index")]
    QueueAddUsed(#[source] virtio_queue::Error),
    #[error("Failed to get queue event")]
    ReadQueueEvent(#[source] io::Error),
    #[error("Failed to signal used queue")]
    SignalUsedQueue(#[source] DeviceError),
}

impl Error {
    /// Returns the raw virtio-iommu error status, if available.
    /// See Virtio 1.2, section 5.13.6 (Device operations).
    fn status(&self) -> Option<u8> {
        match self {
            Self::InvalidAttachRequest
            | Self::InvalidDetachRequest
            | Self::InvalidDetachRequestWrongDomain
            | Self::InvalidMapRequest
            | Self::InvalidMapRequestBypassDomain
            | Self::InvalidUnmapRequest
            | Self::InvalidUnmapRequestBypassDomain
            | Self::InvalidProbeRequest => Some(VIRTIO_IOMMU_S_INVAL),
            Self::MapUnmapNotNegotiated | Self::ProbeNotNegotiated => {
                Some(VIRTIO_IOMMU_S_UNSUPP)
            }
            Self::InvalidMapRequestRange
            | Self::InvalidUnmapRequestRange
            | Self::InvalidUnmapRequestPartialOverlap => {
                Some(VIRTIO_IOMMU_S_RANGE)
            }
            Self::InvalidMapRequestMissingDomain
            | Self::InvalidUnmapRequestMissingDomain
            | Self::MissingEndpoint(_) => Some(VIRTIO_IOMMU_S_NOENT),
            Self::MappingCountExceeded | Self::DomainCountExceeded(_) => {
                Some(VIRTIO_IOMMU_S_NOMEM)
            }
            Self::ExternalMapping(_) => Some(VIRTIO_IOMMU_S_DEVERR),
            // Some errors do not produce a virtio-iommu error status
            Self::GuestMemory(_)
            | Self::UnexpectedWriteOnlyDescriptor
            | Self::UnexpectedReadOnlyDescriptor
            | Self::DescriptorChainTooShort
            | Self::BufferLengthTooSmall
            | Self::InvalidRequest
            | Self::ExternalDmaMappingAlreadyRegistered(_)
            | Self::QueueAddUsed(_)
            | Self::ReadQueueEvent(_)
            | Self::SignalUsedQueue(_) => None,
        }
    }
}

struct ExternalMapping {
    backend: Arc<dyn ExternalDmaMapping>,
}

impl ExternalMapping {
    fn new(backend: Arc<dyn ExternalDmaMapping>) -> Self {
        Self { backend }
    }

    fn map(
        &self,
        iova: u64,
        mapping: &Mapping,
    ) -> result::Result<(), ExternalDmaMappingError> {
        let permissions = mapping.permissions();
        if permissions == DmaMappingPermissions::None {
            return Ok(());
        }
        self.backend
            .map(iova, mapping.gpa, mapping.size, permissions)
    }

    fn unmap(&self, iova: u64, mapping: &Mapping) {
        if mapping.permissions() != DmaMappingPermissions::None
            && let Err(e) = self.backend.unmap(iova, mapping.size)
        {
            error!(
                "Failed to unmap external DMA: {}",
                flatten_error_chain_to_string(&e)
            );
            process::exit(1);
        }
    }

    fn map_ranges(
        &self,
        mappings: &BTreeMap<u64, Mapping>,
    ) -> result::Result<(), Error> {
        for (&iova, mapping) in mappings {
            if let Err(e) = self.map(iova, mapping) {
                self.unmap_ranges(mappings.range(..iova));
                return Err(Error::ExternalMapping(e));
            }
        }
        Ok(())
    }

    fn unmap_ranges<'a>(
        &self,
        mappings: impl IntoIterator<Item = (&'a u64, &'a Mapping)>,
    ) {
        for (&iova, mapping) in mappings {
            self.unmap(iova, mapping);
        }
    }
}

type ExternalMappings = BTreeMap<EndpointId, ExternalMapping>;

struct Request {}

impl Request {
    // Parse the available vring buffer. Based on the hashmap table of external
    // mappings required from various devices such as VFIO or vhost-user ones,
    // this function might update the hashmap table of external mappings per
    // domain.
    // Basically, the VMM knows about the endpoint_id <=> mapping relationship
    // before running the VM, but at runtime, a new domain <=> mapping hashmap
    // is created based on the information provided from the guest driver for
    // virtio-iommu (giving the link endpoint_id <=> domain).
    #[expect(clippy::too_many_arguments)]
    fn parse<M>(
        desc_chain: &mut DescriptorChain<M>,
        guest_memory: &GuestMemory,
        mapping: &Arc<IommuMapping>,
        ext_mapping: &ExternalMappings,
        msi_iova_space: (u64, u64),
        reserved_regions: &[(u64, u64)],
        input_range: Option<(u64, u64)>,
        acked_features: u64,
    ) -> result::Result<usize, Error>
    where
        M: Deref,
        M::Target: GuestMemoryBackend,
    {
        let desc = desc_chain.next().ok_or(Error::DescriptorChainTooShort)?;

        // The descriptor contains the request type which MUST be readable.
        if desc.is_write_only() {
            return Err(Error::UnexpectedWriteOnlyDescriptor);
        }

        if (desc.len() as usize) < size_of::<VirtioIommuReqHead>() {
            return Err(Error::InvalidRequest);
        }

        if !desc_chain
            .memory()
            .check_range(desc.addr(), desc.len() as usize)
        {
            return Err(Error::GuestMemory(
                GuestMemoryError::InvalidGuestAddress(desc.addr()),
            ));
        }

        let mut req_head = VirtioIommuReqHead::new_zeroed();
        desc_chain
            .memory()
            .read_slice(req_head.as_mut_bytes(), desc.addr())
            .map_err(Error::GuestMemory)?;
        let req_offset = size_of::<VirtioIommuReqHead>();
        let desc_size_left = (desc.len() as usize) - req_offset;
        let req_addr =
            if let Some(addr) = desc.addr().checked_add(req_offset as u64) {
                addr
            } else {
                return Err(Error::InvalidRequest);
            };

        // Create the reply
        let mut reply: Vec<u8> = Vec::new();

        // Unknown request types must leave the reply buffer untouched and
        // report a used length of zero.
        if !matches!(
            req_head.type_,
            VIRTIO_IOMMU_T_ATTACH
                | VIRTIO_IOMMU_T_DETACH
                | VIRTIO_IOMMU_T_MAP
                | VIRTIO_IOMMU_T_UNMAP
                | VIRTIO_IOMMU_T_PROBE
        ) {
            return Ok(0);
        }

        let result = (|| -> result::Result<(), Error> {
            match req_head.type_ {
                VIRTIO_IOMMU_T_ATTACH => {
                    if desc_size_left != size_of::<VirtioIommuReqAttach>() {
                        return Err(Error::InvalidAttachRequest);
                    }

                    let mut req = VirtioIommuReqAttach::new_zeroed();
                    desc_chain
                        .memory()
                        .read_slice(
                            req.as_mut_bytes(),
                            req_addr as GuestAddress,
                        )
                        .map_err(Error::GuestMemory)?;
                    debug!("Attach request 0x{req:x?}");

                    let bypass = req.flags & VIRTIO_IOMMU_ATTACH_F_BYPASS != 0;
                    if req.reserved.iter().any(|&b| b != 0)
                        || (req.flags & !VIRTIO_IOMMU_ATTACH_F_BYPASS) != 0
                        || (bypass
                            && acked_features
                                & (1 << VIRTIO_IOMMU_F_BYPASS_CONFIG)
                                == 0)
                    {
                        return Err(Error::InvalidAttachRequest);
                    }

                    // Copy the value to use it as a proper reference.
                    let domain_id = req.domain;
                    let endpoint_id = req.endpoint;

                    mapping.check_valid_endpoint(endpoint_id)?;

                    mapping.attach_endpoint(
                        endpoint_id,
                        domain_id,
                        bypass,
                        guest_memory,
                        ext_mapping,
                    )?;
                }
                VIRTIO_IOMMU_T_DETACH => {
                    if desc_size_left != size_of::<VirtioIommuReqDetach>() {
                        return Err(Error::InvalidDetachRequest);
                    }

                    let mut req = VirtioIommuReqDetach::new_zeroed();
                    desc_chain
                        .memory()
                        .read_slice(
                            req.as_mut_bytes(),
                            req_addr as GuestAddress,
                        )
                        .map_err(Error::GuestMemory)?;
                    debug!("Detach request 0x{req:x?}");

                    // Copy the value to use it as a proper reference.
                    let domain_id = req.domain;
                    let endpoint_id = req.endpoint;

                    mapping.check_valid_endpoint(endpoint_id)?;

                    // The endpoint must be attached to this very domain.
                    if mapping.endpoint_domain_id(endpoint_id)
                        != Some(domain_id)
                    {
                        return Err(Error::InvalidDetachRequestWrongDomain);
                    }

                    // Remove endpoint associated with specific domain
                    mapping.detach_endpoint(
                        endpoint_id,
                        domain_id,
                        ext_mapping,
                    );
                }
                VIRTIO_IOMMU_T_MAP => {
                    if acked_features & (1 << VIRTIO_IOMMU_F_MAP_UNMAP) == 0 {
                        return Err(Error::MapUnmapNotNegotiated);
                    }

                    if desc_size_left != size_of::<VirtioIommuReqMap>() {
                        return Err(Error::InvalidMapRequest);
                    }

                    let mut req = VirtioIommuReqMap::new_zeroed();
                    desc_chain
                        .memory()
                        .read_slice(
                            req.as_mut_bytes(),
                            req_addr as GuestAddress,
                        )
                        .map_err(Error::GuestMemory)?;
                    debug!("Map request 0x{req:x?}");

                    if req.flags & !VIRTIO_IOMMU_MAP_F_MASK != 0
                        || (req.flags & VIRTIO_IOMMU_MAP_F_MMIO != 0
                            && acked_features & (1 << VIRTIO_IOMMU_F_MMIO) == 0)
                    {
                        return Err(Error::InvalidMapRequest);
                    }

                    if let Some((lo, hi)) = input_range
                        && (req.virt_start < lo || req.virt_end > hi)
                    {
                        return Err(Error::InvalidMapRequestRange);
                    }

                    mapping.map_domain(&req, ext_mapping)?;
                }
                VIRTIO_IOMMU_T_UNMAP => {
                    if acked_features & (1 << VIRTIO_IOMMU_F_MAP_UNMAP) == 0 {
                        return Err(Error::MapUnmapNotNegotiated);
                    }

                    if desc_size_left != size_of::<VirtioIommuReqUnmap>() {
                        return Err(Error::InvalidUnmapRequest);
                    }

                    let mut req = VirtioIommuReqUnmap::new_zeroed();
                    desc_chain
                        .memory()
                        .read_slice(
                            req.as_mut_bytes(),
                            req_addr as GuestAddress,
                        )
                        .map_err(Error::GuestMemory)?;
                    debug!("Unmap request 0x{req:x?}");

                    if let Some((lo, hi)) = input_range
                        && (req.virt_start < lo || req.virt_end > hi)
                    {
                        return Err(Error::InvalidUnmapRequestRange);
                    }

                    mapping.unmap_domain(&req, ext_mapping)?;
                }
                VIRTIO_IOMMU_T_PROBE => {
                    // Even an error status follows the advertised properties
                    // area.
                    reply.resize(probe_size(reserved_regions) as usize, 0);

                    if acked_features & (1 << VIRTIO_IOMMU_F_PROBE) == 0 {
                        return Err(Error::ProbeNotNegotiated);
                    }

                    if desc_size_left != size_of::<VirtioIommuReqProbe>() {
                        return Err(Error::InvalidProbeRequest);
                    }

                    let mut req = VirtioIommuReqProbe::new_zeroed();
                    desc_chain
                        .memory()
                        .read_slice(
                            req.as_mut_bytes(),
                            req_addr as GuestAddress,
                        )
                        .map_err(Error::GuestMemory)?;
                    debug!("Probe request 0x{req:x?}");

                    mapping.check_valid_endpoint(req.endpoint)?;

                    let probe_prop = VirtioIommuProbeProperty {
                        type_: VIRTIO_IOMMU_PROBE_T_RESV_MEM,
                        length: size_of::<VirtioIommuProbeResvMem>() as u16,
                    };
                    let msi = (VIRTIO_IOMMU_RESV_MEM_T_MSI, msi_iova_space);
                    let reserved = reserved_regions.iter().map(|&range| {
                        (VIRTIO_IOMMU_RESV_MEM_T_RESERVED, range)
                    });
                    let (properties, _) =
                        reply.as_chunks_mut::<{ PROBE_PROP_SIZE as usize }>();
                    for (property, (subtype, (start, end))) in properties
                        .iter_mut()
                        .zip(iter::once(msi).chain(reserved))
                    {
                        let (header, payload) =
                            property.split_at_mut(probe_prop.as_bytes().len());
                        header.copy_from_slice(probe_prop.as_bytes());
                        let resv_mem = VirtioIommuProbeResvMem {
                            subtype,
                            start,
                            end,
                            ..Default::default()
                        };
                        payload.copy_from_slice(resv_mem.as_bytes());
                    }
                }
                _ => unreachable!(),
            }
            Ok(())
        })();

        let status = match result {
            Ok(()) => VIRTIO_IOMMU_S_OK,
            Err(e) => {
                let Some(status) = e.status() else {
                    return Err(e);
                };
                warn!("Failed to process virtio-iommu request: {e}");
                status
            }
        };

        let status_desc =
            desc_chain.next().ok_or(Error::DescriptorChainTooShort)?;

        // The status MUST always be writable
        if !status_desc.is_write_only() {
            return Err(Error::UnexpectedReadOnlyDescriptor);
        }

        reply.extend_from_slice(
            VirtioIommuReqTail {
                status,
                ..Default::default()
            }
            .as_bytes(),
        );
        let reply_len = reply.len();
        if (status_desc.len() as usize) < reply_len {
            return Err(Error::BufferLengthTooSmall);
        }

        if !desc_chain
            .memory()
            .check_range(status_desc.addr(), status_desc.len() as usize)
        {
            return Err(Error::GuestMemory(
                GuestMemoryError::InvalidGuestAddress(status_desc.addr()),
            ));
        }

        // Report the full reply length even when the request was rejected so
        // the driver copies back the status.
        desc_chain
            .memory()
            .write_slice(reply.as_slice(), status_desc.addr())
            .map_err(Error::GuestMemory)?;

        Ok(reply_len)
    }
}

struct IommuEpollHandler {
    mem: GuestMemory,
    request_queue: Queue,
    _event_queue: Queue,
    interrupt_cb: Arc<dyn VirtioInterrupt>,
    request_queue_evt: EventFd,
    _event_queue_evt: EventFd,
    kill_evt: EventFd,
    pause_evt: EventFd,
    mapping: Arc<IommuMapping>,
    ext_mapping: Arc<Mutex<ExternalMappings>>,
    msi_iova_space: (u64, u64),
    reserved_regions: Vec<(u64, u64)>,
    input_range: Option<(u64, u64)>,
    acked_features: u64,
}

impl IommuEpollHandler {
    fn request_queue(&mut self) -> Result<bool, Error> {
        let mut used_descs = false;
        while let Some(mut desc_chain) =
            self.request_queue.pop_descriptor_chain(self.mem.memory())
        {
            // If the request fails to parse, that's the guest's error. Notify
            // it with a 0 length response in the used queue.
            let head_index = desc_chain.head_index();
            let len = match Request::parse(
                &mut desc_chain,
                &self.mem,
                &self.mapping,
                &self.ext_mapping.lock().unwrap(),
                self.msi_iova_space,
                &self.reserved_regions,
                self.input_range,
                self.acked_features,
            ) {
                Ok(len) => len as u32,
                Err(e) => {
                    warn!("Failed to parse virtio-iommu request: {e}");
                    0
                }
            };

            self.request_queue
                .add_used(desc_chain.memory(), head_index, len)
                .map_err(Error::QueueAddUsed)?;

            used_descs = true;
        }

        Ok(used_descs)
    }

    fn signal_used_queue(
        &self,
        queue_index: u16,
    ) -> result::Result<(), DeviceError> {
        self.interrupt_cb
            .trigger(VirtioInterruptType::Queue(queue_index))
            .map_err(DeviceError::FailedSignalingUsedQueue)
    }

    fn run(
        &mut self,
        pause_common: &PauseCommon,
    ) -> result::Result<(), EpollHelperError> {
        let mut helper = EpollHelper::new(&self.kill_evt, &self.pause_evt)?;
        helper
            .add_event(self.request_queue_evt.as_raw_fd(), REQUEST_Q_EVENT)?;
        helper.run(pause_common, self)?;

        Ok(())
    }
}

impl EpollHelperHandler for IommuEpollHandler {
    fn handle_event(
        &mut self,
        _helper: &mut EpollHelper,
        event: &epoll::Event,
    ) -> result::Result<(), EpollHelperError> {
        let ev_type = event.data as u16;
        match ev_type {
            REQUEST_Q_EVENT => {
                self.request_queue_evt
                    .read()
                    .map_err(Error::ReadQueueEvent)
                    .map_err(|e| EpollHelperError::HandleEvent(e.into()))?;

                let needs_notification = self
                    .request_queue()
                    .map_err(|e| EpollHelperError::ProcessQueue(e.into()))?;
                if needs_notification {
                    self.signal_used_queue(0)
                        .map_err(Error::SignalUsedQueue)
                        .map_err(|e| EpollHelperError::HandleEvent(e.into()))?;
                }
            }
            _ => {
                return Err(EpollHelperError::UnexpectedEvent(ev_type));
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
struct Mapping {
    gpa: u64,
    size: u64,
    #[serde(default = "Mapping::unrestricted_flags")]
    flags: u32,
}

impl Mapping {
    fn unrestricted_flags() -> u32 {
        VIRTIO_IOMMU_MAP_F_READ | VIRTIO_IOMMU_MAP_F_WRITE
    }

    fn allows(&self, access_type: AccessType) -> bool {
        match access_type {
            AccessType::Read => self.flags & VIRTIO_IOMMU_MAP_F_READ != 0,
            AccessType::Write => self.flags & VIRTIO_IOMMU_MAP_F_WRITE != 0,
        }
    }

    fn permissions(&self) -> DmaMappingPermissions {
        match (
            self.allows(AccessType::Read),
            self.allows(AccessType::Write),
        ) {
            (true, false) => DmaMappingPermissions::Read,
            (false, true) => DmaMappingPermissions::Write,
            (true, true) => DmaMappingPermissions::ReadWrite,
            (false, false) => DmaMappingPermissions::None,
        }
    }
}

fn identity_mappings_from_guest_memory(
    guest_memory: &GuestMemory,
) -> BTreeMap<u64, Mapping> {
    guest_memory
        .memory()
        .iter()
        .map(|region| {
            let gpa = region.start_addr().raw_value();
            let mapping = Mapping {
                gpa,
                size: region.len(),
                flags: Mapping::unrestricted_flags(),
            };
            (gpa, mapping)
        })
        .collect()
}

#[derive(Clone, Debug)]
struct Domain {
    mappings: BTreeMap<u64, Mapping>,
    endpoint_ids: BTreeSet<EndpointId>,
    bypass: bool,
}

impl Domain {
    fn new(mappings: BTreeMap<u64, Mapping>, bypass: bool) -> Self {
        Self {
            mappings,
            endpoint_ids: BTreeSet::new(),
            bypass,
        }
    }

    fn map_backend(
        &self,
        backend: &ExternalMapping,
    ) -> result::Result<(), Error> {
        backend.map_ranges(&self.mappings)
    }

    fn overlapping_mappings(
        &self,
        virt_start: u64,
        virt_end: u64,
    ) -> impl DoubleEndedIterator<Item = (&u64, &Mapping)> {
        let preceding = self.mappings.range(..virt_start).next_back().filter(
            |&(&start, mapping)| {
                inclusive_end(start, mapping.size)
                    .is_some_and(|end| end >= virt_start)
            },
        );
        preceding
            .into_iter()
            .chain(self.mappings.range(virt_start..=virt_end))
    }

    fn validate_map(
        &self,
        virt_start: u64,
        virt_end: u64,
    ) -> result::Result<(), Error> {
        if self
            .overlapping_mappings(virt_start, virt_end)
            .next()
            .is_some()
        {
            return Err(Error::InvalidMapRequest);
        }
        if self.mappings.len() >= MAX_MAPPINGS_PER_DOMAIN {
            return Err(Error::MappingCountExceeded);
        }
        Ok(())
    }

    fn validate_unmap(
        &self,
        virt_start: u64,
        virt_end: u64,
    ) -> result::Result<(), Error> {
        let mut overlaps = self.overlapping_mappings(virt_start, virt_end);
        if let Some((&first, mapping)) = overlaps.next() {
            let (&last, mapping) =
                overlaps.next_back().unwrap_or((&first, mapping));
            if first < virt_start
                || inclusive_end(last, mapping.size)
                    .is_some_and(|end| end > virt_end)
            {
                return Err(Error::InvalidUnmapRequestPartialOverlap);
            }
        }
        Ok(())
    }

    fn remove_mappings(&mut self, virt_start: u64, virt_end: u64) {
        while let Some((&start, _)) =
            self.mappings.range(virt_start..=virt_end).next()
        {
            self.mappings.remove(&start);
        }
    }
}

#[derive(Debug)]
pub struct IommuMapping {
    // Domain related to an endpoint.
    endpoints: Arc<RwLock<BTreeMap<EndpointId, DomainId>>>,
    // Information related to each domain.
    domains: Arc<RwLock<BTreeMap<DomainId, Domain>>>,
    // List of PCI devices currently attached to the virtio-iommu device.
    valid_endpoints: RwLock<BTreeSet<EndpointId>>,
    // Global flag indicating if endpoints that are not attached to any domain
    // are in bypass mode.
    bypass: AtomicBool,
    msi_iova_space: (u64, u64),
}

impl IommuMapping {
    fn endpoint_domain_id(&self, endpoint_id: EndpointId) -> Option<DomainId> {
        self.endpoints.read().unwrap().get(&endpoint_id).copied()
    }

    pub fn register_valid_endpoint(&self, endpoint: EndpointId) {
        self.valid_endpoints.write().unwrap().insert(endpoint);
    }

    fn check_valid_endpoint(&self, endpoint: EndpointId) -> Result<(), Error> {
        self.valid_endpoints
            .read()
            .unwrap()
            .contains(&endpoint)
            .then_some(())
            .ok_or(Error::MissingEndpoint(endpoint))
    }

    fn attach_endpoint(
        &self,
        endpoint_id: EndpointId,
        domain_id: DomainId,
        bypass: bool,
        guest_memory: &GuestMemory,
        ext_mapping: &ExternalMappings,
    ) -> result::Result<(), Error> {
        {
            let domains = self.domains.read().unwrap();
            if let Some(d) = domains.get(&domain_id)
                && d.bypass != bypass
            {
                return Err(Error::InvalidAttachRequest);
            }

            // Refuse before mutating any state so a failed ATTACH
            // does not leave a phantom endpoint pointing at a
            // domain that was never created.
            if !domains.contains_key(&domain_id) && domains.len() >= MAX_DOMAINS
            {
                return Err(Error::DomainCountExceeded(domains.len()));
            }
        }

        if let Some(old_domain_id) = self.endpoint_domain_id(endpoint_id) {
            if old_domain_id == domain_id {
                return Ok(());
            }
            self.detach_endpoint(endpoint_id, old_domain_id, ext_mapping);
        }

        let backend = ext_mapping.get(&endpoint_id);
        let mut endpoints = self.endpoints.write().unwrap();
        let mut domains = self.domains.write().unwrap();
        let domain = match domains.entry(domain_id) {
            Entry::Occupied(entry) => {
                let domain = entry.into_mut();
                if let Some(backend) = backend {
                    domain.map_backend(backend)?;
                }
                domain
            }
            Entry::Vacant(entry) => {
                let mappings = if bypass {
                    identity_mappings_from_guest_memory(guest_memory)
                } else {
                    BTreeMap::new()
                };
                let domain = Domain::new(mappings, bypass);
                if let Some(backend) = backend {
                    domain.map_backend(backend)?;
                }
                entry.insert(domain)
            }
        };
        domain.endpoint_ids.insert(endpoint_id);
        endpoints.insert(endpoint_id, domain_id);
        Ok(())
    }

    fn detach_endpoint(
        &self,
        endpoint_id: EndpointId,
        domain_id: DomainId,
        ext_mapping: &ExternalMappings,
    ) {
        if let Some(backend) = ext_mapping.get(&endpoint_id)
            && let Some(domain) = self.domains.read().unwrap().get(&domain_id)
        {
            backend.unmap_ranges(&domain.mappings);
        }
        let mut endpoints = self.endpoints.write().unwrap();
        let mut domains = self.domains.write().unwrap();
        endpoints.remove(&endpoint_id);
        if let Some(domain) = domains.get_mut(&domain_id) {
            domain.endpoint_ids.remove(&endpoint_id);
            if domain.endpoint_ids.is_empty() {
                domains.remove(&domain_id);
            }
        }
    }

    fn map_domain(
        &self,
        req: &VirtioIommuReqMap,
        ext_mapping: &ExternalMappings,
    ) -> result::Result<(), Error> {
        let domain_id = req.domain;
        let (size, endpoint_ids) = {
            let domains = self.domains.read().unwrap();
            let domain = domains
                .get(&domain_id)
                .ok_or(Error::InvalidMapRequestMissingDomain)?;
            if domain.bypass {
                return Err(Error::InvalidMapRequestBypassDomain);
            }

            let size = req
                .virt_end
                .checked_sub(req.virt_start)
                .and_then(|delta| delta.checked_add(1))
                .ok_or(Error::InvalidMapRequestRange)?;

            if req.phys_start > u64::MAX - size
                || req.virt_start > u64::MAX - size
            {
                return Err(Error::InvalidMapRequestRange);
            }

            let mask = VIRTIO_IOMMU_PAGE_GRANULE - 1;
            if (req.virt_start & mask) != 0
                || (req.phys_start & mask) != 0
                || (size & mask) != 0
            {
                return Err(Error::InvalidMapRequestRange);
            }

            domain.validate_map(req.virt_start, req.virt_end)?;
            (
                size,
                domain.endpoint_ids.iter().copied().collect::<Vec<_>>(),
            )
        };

        let mapping = Mapping {
            gpa: req.phys_start,
            size,
            flags: req.flags,
        };
        let mut mapped: Vec<EndpointId> = Vec::new();
        let rollback = |mapped: &[EndpointId]| {
            for endpoint_id in mapped {
                ext_mapping[endpoint_id].unmap(req.virt_start, &mapping);
            }
        };
        // For viommu all endpoints receive their own VFIO container, as a
        // result Each endpoint within the domain needs to be separately
        // mapped, as the mapping is done on a per-container level, not
        // a per-domain level
        for endpoint_id in endpoint_ids {
            if let Some(ext_map) = ext_mapping.get(&endpoint_id) {
                if let Err(e) = ext_map.map(req.virt_start, &mapping) {
                    rollback(&mapped);
                    return Err(Error::ExternalMapping(e));
                }
                mapped.push(endpoint_id);
            }
        }

        let mut domains = self.domains.write().unwrap();
        let Some(domain) = domains.get_mut(&domain_id) else {
            rollback(&mapped);
            return Err(Error::InvalidMapRequestMissingDomain);
        };
        if domain.mappings.len() >= MAX_MAPPINGS_PER_DOMAIN {
            rollback(&mapped);
            return Err(Error::MappingCountExceeded);
        }
        domain.mappings.insert(req.virt_start, mapping);
        Ok(())
    }

    fn unmap_domain(
        &self,
        req: &VirtioIommuReqUnmap,
        ext_mapping: &ExternalMappings,
    ) -> result::Result<(), Error> {
        let domain_id = req.domain;
        let virt_start = req.virt_start;
        let virt_end = req.virt_end;
        {
            let domains = self.domains.read().unwrap();
            let domain = domains
                .get(&domain_id)
                .ok_or(Error::InvalidUnmapRequestMissingDomain)?;
            if domain.bypass {
                return Err(Error::InvalidUnmapRequestBypassDomain);
            }

            virt_end
                .checked_sub(virt_start)
                .and_then(|delta| delta.checked_add(1))
                .ok_or(Error::InvalidUnmapRequestRange)?;

            // An UNMAP that would split an existing mapping must be
            // rejected with VIRTIO_IOMMU_S_RANGE without removing
            // anything. Inspect bookkeeping before touching VFIO so
            // a rejection cannot leave VFIO out of sync.
            domain.validate_unmap(virt_start, virt_end)?;
            for endpoint_id in &domain.endpoint_ids {
                if let Some(backend) = ext_mapping.get(endpoint_id) {
                    backend.unmap_ranges(
                        domain.mappings.range(virt_start..=virt_end),
                    );
                }
            }
        }

        let mut domains = self.domains.write().unwrap();
        let domain = domains
            .get_mut(&domain_id)
            .ok_or(Error::InvalidUnmapRequestMissingDomain)?;
        domain.remove_mappings(virt_start, virt_end);
        Ok(())
    }
}

// Inclusive end of `[addr, addr+size)`. Returns None for zero size or
// overflow so range checks cannot be bypassed.
fn inclusive_end(addr: u64, size: u64) -> Option<u64> {
    if size == 0 {
        return None;
    }
    addr.checked_add(size - 1)
}

fn span_end(addr: u64, size: u64) -> io::Result<u64> {
    inclusive_end(addr, size).ok_or_else(|| {
        io::Error::other(format!(
            "translate span overflow or zero size: addr 0x{addr:x} size 0x{size:x}"
        ))
    })
}

/// Translate `[addr, end]` (inclusive end) into a physical address. The span
/// may cross more than one mapping as long as those mappings are adjacent in
/// IOVA space and contiguous in GPA space, so a buffer the guest mapped with
/// several mappings still resolves to a single physical range. Returns None
/// when `addr` is unmapped, a gap is hit before `end`, the covered range is
/// not physically contiguous, or a covering mapping doesn't allow
/// `access_type`.
fn translate_contiguous_range(
    mappings: &BTreeMap<u64, Mapping>,
    addr: u64,
    end: u64,
    access_type: AccessType,
) -> Option<u64> {
    // The mapping containing `addr` is the one with the greatest start <= addr.
    let (&start_key, start) = mappings.range(..=addr).next_back()?;
    if addr > inclusive_end(start_key, start.size)?
        || !start.allows(access_type)
    {
        return None;
    }
    let base_gpa = addr - start_key + start.gpa;

    let mut covered = start_key.checked_add(start.size)?;
    let mut next_gpa = start.gpa.checked_add(start.size)?;

    // Walk forward across adjacent mappings until `end` is covered.
    for (&key, value) in mappings.range(start_key.checked_add(1)?..) {
        if end < covered {
            break;
        }
        if key != covered || value.gpa != next_gpa || !value.allows(access_type)
        {
            return None;
        }
        covered = key.checked_add(value.size)?;
        next_gpa = value.gpa.checked_add(value.size)?;
    }

    (end < covered).then_some(base_gpa)
}

impl DmaRemapping for IommuMapping {
    fn translate_gva(
        &self,
        endpoint_id: EndpointId,
        addr: u64,
        size: u64,
        access_type: AccessType,
    ) -> io::Result<u64> {
        debug!(
            "Translate GVA addr 0x{addr:x} size 0x{size:x} access {access_type:?}"
        );
        let end = span_end(addr, size)?;
        if let Some(domain_id) =
            self.endpoints.read().unwrap().get(&endpoint_id)
        {
            if let Some(domain) = self.domains.read().unwrap().get(domain_id) {
                // Directly return identity mapping in case the domain is in
                // bypass mode.
                if domain.bypass {
                    return Ok(addr);
                }

                if let Some(new_addr) = translate_contiguous_range(
                    &domain.mappings,
                    addr,
                    end,
                    access_type,
                ) {
                    debug!("Into GPA addr 0x{new_addr:x}");
                    return Ok(new_addr);
                }
            }
        } else if self.bypass.load(Ordering::Acquire) {
            return Ok(addr);
        }

        Err(io::Error::other(format!(
            "failed to translate GVA addr 0x{addr:x} size 0x{size:x} access {access_type:?}"
        )))
    }

    fn translate_gpa(
        &self,
        endpoint_id: EndpointId,
        addr: u64,
        size: u64,
    ) -> io::Result<u64> {
        debug!("Translate GPA addr 0x{addr:x} size 0x{size:x}");
        let end = span_end(addr, size)?;
        if let Some(domain_id) =
            self.endpoints.read().unwrap().get(&endpoint_id)
        {
            if let Some(domain) = self.domains.read().unwrap().get(domain_id) {
                // Directly return identity mapping in case the domain is in
                // bypass mode.
                if domain.bypass {
                    return Ok(addr);
                }

                for (&key, &value) in domain.mappings.iter() {
                    if let Some(mapping_gpa_end) =
                        inclusive_end(value.gpa, value.size)
                        && addr >= value.gpa
                        && end <= mapping_gpa_end
                    {
                        let new_addr = addr - value.gpa + key;
                        debug!("Into GVA addr 0x{new_addr:x}");
                        return Ok(new_addr);
                    }
                }
            }
        } else if self.bypass.load(Ordering::Acquire) {
            return Ok(addr);
        }

        Err(io::Error::other(format!(
            "failed to translate GPA addr 0x{addr:x} size 0x{size:x}"
        )))
    }
}

impl InterruptRemapping for IommuMapping {
    fn translate_msi(
        &self,
        endpoint_id: EndpointId,
        cfg: MsiIrqSourceConfig,
    ) -> Option<MsiIrqSourceConfig> {
        let addr = (u64::from(cfg.high_addr) << 32) | u64::from(cfg.low_addr);
        let (start, end) = self.msi_iova_space;
        let gpa = if (start..=end).contains(&addr) {
            addr
        } else {
            // An MSI is a device write to the doorbell.
            self.translate_gva(
                endpoint_id,
                addr,
                size_of::<u32>() as u64,
                AccessType::Write,
            )
            .ok()?
        };

        Some(MsiIrqSourceConfig {
            high_addr: (gpa >> 32) as u32,
            low_addr: gpa as u32,
            ..cfg
        })
    }
}

#[derive(Debug)]
pub struct AccessPlatformMapping {
    endpoint_id: EndpointId,
    mapping: Arc<IommuMapping>,
}

impl AccessPlatformMapping {
    pub fn new(endpoint_id: EndpointId, mapping: Arc<IommuMapping>) -> Self {
        AccessPlatformMapping {
            endpoint_id,
            mapping,
        }
    }
}

impl AccessPlatform for AccessPlatformMapping {
    fn translate_gva(
        &self,
        base: u64,
        size: u64,
        access_type: AccessType,
    ) -> io::Result<u64> {
        self.mapping
            .translate_gva(self.endpoint_id, base, size, access_type)
    }
    fn translate_gpa(&self, base: u64, size: u64) -> io::Result<u64> {
        self.mapping.translate_gpa(self.endpoint_id, base, size)
    }
}

pub struct Iommu {
    common: VirtioCommon,
    id: String,
    config: VirtioIommuConfig,
    mapping: Arc<IommuMapping>,
    ext_mapping: Arc<Mutex<ExternalMappings>>,
    seccomp_action: SeccompAction,
    exit_evt: EventFd,
    msi_iova_space: (u64, u64),
    reserved_regions: Vec<(u64, u64)>,
    input_range: Option<(u64, u64)>,
}

type EndpointsState = Vec<(EndpointId, DomainId)>;
type DomainsState = Vec<(DomainId, (Vec<(u64, Mapping)>, bool))>;

#[derive(Serialize, Deserialize)]
pub struct IommuState {
    avail_features: u64,
    acked_features: u64,
    endpoints: EndpointsState,
    domains: DomainsState,
    #[serde(default)]
    probe_size: u32,
}

fn restore_domain_mappings(
    entries: Vec<(u64, Mapping)>,
) -> io::Result<BTreeMap<u64, Mapping>> {
    let mut mappings: BTreeMap<u64, Mapping> = BTreeMap::new();
    for (start, m) in entries {
        let end = inclusive_end(start, m.size).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "invalid restored IOMMU mapping: start 0x{start:x} size 0x{:x}",
                    m.size
                ),
            )
        })?;
        if mappings
            .range(..=end)
            .next_back()
            .and_then(|(&s, prev)| inclusive_end(s, prev.size))
            .is_some_and(|prev_end| prev_end >= start)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "overlapping restored IOMMU mapping: start 0x{start:x} size 0x{:x}",
                    m.size
                ),
            ));
        }
        mappings.insert(start, m);
    }
    Ok(mappings)
}

impl Iommu {
    #[expect(clippy::too_many_arguments)]
    pub fn new(
        id: String,
        seccomp_action: SeccompAction,
        exit_evt: EventFd,
        msi_iova_space: (u64, u64),
        reserved_regions: Vec<(u64, u64)>,
        address_width_bits: u8,
        access_platform_enabled: bool,
        state: Option<IommuState>,
    ) -> io::Result<(Self, Arc<IommuMapping>)> {
        let (
            mut avail_features,
            acked_features,
            endpoints,
            domains,
            paused,
            restored_probe_size,
        ) = if let Some(state) = state {
            info!("Restoring virtio-iommu {id}");
            (
                state.avail_features,
                state.acked_features,
                state.endpoints.into_iter().collect::<BTreeMap<_, _>>(),
                state
                    .domains
                    .into_iter()
                    .map(|(k, (entries, bypass))| {
                        Ok((
                            k,
                            Domain::new(
                                restore_domain_mappings(entries)?,
                                bypass,
                            ),
                        ))
                    })
                    .collect::<io::Result<BTreeMap<_, _>>>()?,
                true,
                Some(state.probe_size),
            )
        } else {
            let avail_features = (1u64 << VIRTIO_F_VERSION_1)
                | (1u64 << VIRTIO_IOMMU_F_MAP_UNMAP)
                | (1u64 << VIRTIO_IOMMU_F_MMIO)
                | (1u64 << VIRTIO_IOMMU_F_PROBE)
                | (1u64 << VIRTIO_IOMMU_F_BYPASS_CONFIG);

            (
                avail_features,
                0,
                BTreeMap::new(),
                BTreeMap::new(),
                false,
                None,
            )
        };

        let mut domains = domains;
        for (&endpoint_id, domain_id) in &endpoints {
            if let Some(domain) = domains.get_mut(domain_id) {
                domain.endpoint_ids.insert(endpoint_id);
            }
        }

        // A restored guest sized its PROBE buffers from the probe_size it read
        // before, so report no more reserved regions than that holds.
        let mut reserved_regions = reserved_regions;
        if let Some(probe_size) = restored_probe_size {
            reserved_regions.truncate(
                (probe_size / PROBE_PROP_SIZE).saturating_sub(1) as usize,
            );
        }

        let mut config = VirtioIommuConfig {
            page_size_mask: VIRTIO_IOMMU_PAGE_SIZE_MASK,
            probe_size: probe_size(&reserved_regions),
            ..Default::default()
        };

        let input_range = if address_width_bits < 64 {
            avail_features |= 1u64 << VIRTIO_IOMMU_F_INPUT_RANGE;
            let end = (1u64 << address_width_bits) - 1;
            config.input_range = VirtioIommuRange64 { start: 0, end };
            Some((0, end))
        } else {
            None
        };

        if access_platform_enabled {
            avail_features |= 1u64 << VIRTIO_F_ACCESS_PLATFORM;
        }

        let mapping = Arc::new(IommuMapping {
            endpoints: Arc::new(RwLock::new(endpoints)),
            domains: Arc::new(RwLock::new(domains)),
            valid_endpoints: RwLock::new(BTreeSet::new()),
            bypass: AtomicBool::new(true),
            msi_iova_space,
        });

        Ok((
            Iommu {
                id,
                common: VirtioCommon {
                    device_type: VirtioDeviceType::Iommu as u32,
                    queue_sizes: QUEUE_SIZES.to_vec(),
                    avail_features,
                    acked_features,
                    min_queues: NUM_QUEUES,
                    ..VirtioCommon::new(paused)?
                },
                config,
                mapping: Arc::clone(&mapping),
                ext_mapping: Arc::new(Mutex::new(BTreeMap::new())),
                seccomp_action,
                exit_evt,
                msi_iova_space,
                reserved_regions,
                input_range,
            },
            mapping,
        ))
    }

    fn state(&self) -> IommuState {
        let endpoints = self.mapping.endpoints.read().unwrap();
        let domains = self.mapping.domains.read().unwrap();
        IommuState {
            avail_features: self.common.avail_features,
            acked_features: self.common.acked_features,
            endpoints: endpoints
                .iter()
                .map(|(&endpoint_id, &domain_id)| (endpoint_id, domain_id))
                .collect(),
            domains: domains
                .iter()
                .map(|(&id, domain)| {
                    (
                        id,
                        (
                            domain
                                .mappings
                                .iter()
                                .map(|(&iova, &mapping)| (iova, mapping))
                                .collect(),
                            domain.bypass,
                        ),
                    )
                })
                .collect(),
            probe_size: self.config.probe_size,
        }
    }

    fn update_bypass(&mut self) {
        // Use bypass from config if VIRTIO_IOMMU_F_BYPASS_CONFIG has been
        // negotiated
        if !self
            .common
            .feature_acked(VIRTIO_IOMMU_F_BYPASS_CONFIG.into())
        {
            return;
        }

        let bypass = self.config.bypass == 1;
        info!("Updating bypass mode to {bypass}");
        self.mapping.bypass.store(bypass, Ordering::Release);
    }

    pub fn add_external_mapping(
        &mut self,
        endpoint_id: EndpointId,
        mapping: Arc<dyn ExternalDmaMapping>,
    ) -> result::Result<(), Error> {
        let mut mappings = self.ext_mapping.lock().unwrap();
        if mappings.contains_key(&endpoint_id) {
            return Err(Error::ExternalDmaMappingAlreadyRegistered(
                endpoint_id,
            ));
        }

        let backend = ExternalMapping::new(mapping);
        let domain_id = self.mapping.endpoint_domain_id(endpoint_id);
        let domains = self.mapping.domains.read().unwrap();
        if let Some(domain) = domain_id.and_then(|id| domains.get(&id)) {
            domain.map_backend(&backend)?;
        }
        mappings.insert(endpoint_id, backend);
        Ok(())
    }

    pub fn eject_endpoint(&mut self, endpoint_id: EndpointId) {
        let mut mappings = self.ext_mapping.lock().unwrap();
        if let Some(domain_id) = self.mapping.endpoint_domain_id(endpoint_id) {
            self.mapping
                .detach_endpoint(endpoint_id, domain_id, &mappings);
        }
        mappings.remove(&endpoint_id);
        self.mapping
            .valid_endpoints
            .write()
            .unwrap()
            .remove(&endpoint_id);
    }

    #[cfg(fuzzing)]
    pub fn wait_for_epoll_threads(&mut self) {
        self.common.wait_for_epoll_threads();
    }
}

impl VirtioDevice for Iommu {
    fn device_type(&self) -> u32 {
        self.common.device_type
    }

    fn queue_max_sizes(&self) -> &[u16] {
        &self.common.queue_sizes
    }

    fn features(&self) -> u64 {
        self.common.avail_features
    }

    fn ack_features(&mut self, value: u64) {
        self.common.ack_features(value);
    }

    fn check_features(&self) -> FeatureResult {
        self.common.check_features()
    }

    fn read_config(&self, offset: u64, data: &mut [u8]) {
        self.read_config_from_slice(self.config.as_bytes(), offset, data);
    }

    fn write_config(&mut self, offset: u64, data: &[u8]) {
        // The "bypass" field is the only mutable field
        let bypass_offset = (&raw const self.config.bypass as u64)
            - (&raw const self.config as u64);
        if offset != bypass_offset
            || data.len() != size_of_val(&self.config.bypass)
        {
            error!(
                "Attempt to write to read-only field: offset {:x} length {}",
                offset,
                data.len()
            );
            return;
        }

        // virtio spec says ignore bits 1-7 and that the device must
        // never present a value other than 0 or 1.
        self.config.bypass = data[0] & 1;

        self.update_bypass();
    }

    fn activate(&mut self, context: ActivationContext) -> ActivateResult {
        let ActivationContext {
            mem,
            interrupt_cb,
            mut queues,
            device_status,
            ..
        } = context;
        self.common.activate(&queues, Arc::clone(&interrupt_cb))?;
        let (kill_evt, pause_evt) = self.common.dup_eventfds()?;

        let (_, request_queue, request_queue_evt) = queues.remove(0);
        let (_, _event_queue, _event_queue_evt) = queues.remove(0);

        let mut handler = IommuEpollHandler {
            mem,
            request_queue,
            _event_queue,
            interrupt_cb: Arc::clone(&interrupt_cb),
            request_queue_evt,
            _event_queue_evt,
            kill_evt,
            pause_evt,
            mapping: Arc::clone(&self.mapping),
            ext_mapping: Arc::clone(&self.ext_mapping),
            msi_iova_space: self.msi_iova_space,
            reserved_regions: self.reserved_regions.clone(),
            input_range: self.input_range,
            acked_features: self.common.acked_features,
        };

        self.common.spawn_worker(
            &self.id,
            &self.seccomp_action,
            Thread::VirtioIommu,
            &self.exit_evt,
            Arc::clone(&device_status),
            Arc::clone(&interrupt_cb),
            move |pause_common| handler.run(pause_common),
        )?;

        event!("virtio-device", "activated", "id", &self.id);
        Ok(())
    }

    fn reset(&mut self) {
        self.common.reset();

        let backends = self.ext_mapping.lock().unwrap();
        let mut endpoints = self.mapping.endpoints.write().unwrap();
        let mut domains = self.mapping.domains.write().unwrap();
        for domain in domains.values() {
            for endpoint_id in &domain.endpoint_ids {
                if let Some(backend) = backends.get(endpoint_id) {
                    backend.unmap_ranges(&domain.mappings);
                }
            }
        }
        endpoints.clear();
        domains.clear();

        event!("virtio-device", "reset", "id", &self.id);
    }
}

impl Pausable for Iommu {
    fn pause(&mut self) -> result::Result<(), ComponentError> {
        self.common.pause()
    }

    fn resume(&mut self) -> result::Result<(), ComponentError> {
        self.common.resume()
    }
}

impl Snapshottable for Iommu {
    fn id(&self) -> String {
        self.id.clone()
    }

    fn snapshot(&mut self) -> result::Result<Snapshot, ComponentError> {
        Snapshot::new_from_state(&self.state())
    }
}
impl Migratable for Iommu {}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::collections::BTreeSet;
    use std::env;
    use std::io;
    use std::process::Command;
    use std::sync::Arc;
    use std::sync::Mutex;
    use std::sync::RwLock;
    use std::sync::Weak;
    use std::sync::atomic::AtomicBool;

    use seccompiler::SeccompAction;
    use virtio_bindings::virtio_ring::VRING_DESC_F_NEXT;
    use virtio_bindings::virtio_ring::VRING_DESC_F_WRITE;
    use virtio_queue::Queue;
    use virtio_queue::QueueT;
    use vm_device::dma_mapping::DmaMappingPermissions;
    use vm_device::dma_mapping::ExternalDmaMapping;
    use vm_device::dma_mapping::ExternalDmaMappingError;
    use vm_memory::Bytes;
    use vm_memory::GuestAddress;
    use vm_memory::GuestAddressSpace;
    use vm_virtio::AccessType;
    use vm_virtio::queue::testing::VirtQueue;
    use vmm_sys_util::eventfd::EFD_NONBLOCK;
    use vmm_sys_util::eventfd::EventFd;
    use zerocopy::FromBytes;
    use zerocopy::Immutable;
    use zerocopy::IntoBytes;

    use super::Domain;
    use super::DomainId;
    use super::EndpointId;
    use super::Error;
    use super::ExternalMapping;
    use super::ExternalMappings;
    use super::Iommu;
    use super::IommuEpollHandler;
    use super::IommuMapping;
    use super::Mapping;
    use super::Request;
    use super::VIRTIO_IOMMU_S_DEVERR;
    use super::VIRTIO_IOMMU_S_INVAL;
    use super::VIRTIO_IOMMU_S_NOENT;
    use super::VIRTIO_IOMMU_S_OK;
    use super::VIRTIO_IOMMU_S_RANGE;
    use super::VIRTIO_IOMMU_T_ATTACH;
    use super::VIRTIO_IOMMU_T_DETACH;
    use super::VIRTIO_IOMMU_T_MAP;
    use super::VIRTIO_IOMMU_T_PROBE;
    use super::VIRTIO_IOMMU_T_UNMAP;
    use super::VirtioIommuReqAttach;
    use super::VirtioIommuReqDetach;
    use super::VirtioIommuReqHead;
    use super::VirtioIommuReqMap;
    use super::VirtioIommuReqProbe;
    use super::VirtioIommuReqTail;
    use super::VirtioIommuReqUnmap;
    use crate::DmaRemapping;
    use crate::GuestMemory;
    use crate::VirtioDevice;
    use crate::VirtioInterrupt;
    use crate::VirtioInterruptType;
    use crate::seccomp_filters::Thread;
    use crate::seccomp_filters::get_seccomp_filter;

    /// Test stub for VfioDmaMapping.
    struct MockMapping;

    impl ExternalDmaMapping for MockMapping {
        fn map(
            &self,
            _iova: u64,
            _gpa: u64,
            _size: u64,
            _permissions: DmaMappingPermissions,
        ) -> Result<(), ExternalDmaMappingError> {
            Ok(())
        }

        fn unmap(
            &self,
            _iova: u64,
            _size: u64,
        ) -> Result<(), ExternalDmaMappingError> {
            Ok(())
        }
    }

    fn new_iommu() -> Iommu {
        let (iommu, _mapping) = Iommu::new(
            "test-iommu".to_string(),
            SeccompAction::Allow,
            EventFd::new(EFD_NONBLOCK).unwrap(),
            (0, 0),
            Vec::new(),
            64,
            false,
            None,
        )
        .unwrap();
        iommu
    }

    fn new_iommu_with_ranges(
        ranges: &[(GuestAddress, usize)],
    ) -> (Iommu, GuestMemory) {
        (new_iommu(), GuestMemory::from_ranges(ranges).unwrap())
    }

    /// Tests removing a mapping works and releases the ref.
    #[test]
    fn eject_endpoint() {
        let mut iommu = new_iommu();

        let mapping: Arc<dyn ExternalDmaMapping> = Arc::new(MockMapping);
        let weak: Weak<dyn ExternalDmaMapping> = Arc::downgrade(&mapping);

        iommu.add_external_mapping(0x100, mapping).unwrap();

        // Removing the mapping succeeds.
        iommu.eject_endpoint(0x100);

        assert!(
            weak.upgrade().is_none(),
            "iommu must not retain a reference after removal"
        );

        // Removing the same id again is a nop.
        iommu.eject_endpoint(0x100);

        // Removing a bogus ID doesn't crash.
        iommu.eject_endpoint(0x999);

        iommu.mapping = Arc::new(iommu_mapping(&[]));
        iommu.eject_endpoint(0);
        assert!(matches!(
            iommu.mapping.check_valid_endpoint(0),
            Err(Error::MissingEndpoint(0))
        ));
        assert_eq!(iommu.mapping.endpoint_domain_id(0), None);
        assert!(iommu.mapping.domains.read().unwrap().is_empty());
    }

    /// Build an IommuMapping with endpoint 0 attached to a single domain whose
    /// mappings are the given `(iova, gpa, size)` tuples.
    fn iommu_mapping(entries: &[(u64, u64, u64)]) -> IommuMapping {
        let mut mappings = BTreeMap::new();
        for &(iova, gpa, size) in entries {
            let flags = Mapping::unrestricted_flags();
            mappings.insert(iova, Mapping { gpa, size, flags });
        }
        let mut domain = Domain::new(mappings, false);
        domain.endpoint_ids.insert(0);
        let domains = BTreeMap::from([(0, domain)]);
        let mut endpoints = BTreeMap::new();
        endpoints.insert(0, 0);
        IommuMapping {
            endpoints: Arc::new(RwLock::new(endpoints)),
            domains: Arc::new(RwLock::new(domains)),
            valid_endpoints: RwLock::new(BTreeSet::from([0])),
            bypass: AtomicBool::new(false),
            msi_iova_space: (0, 0),
        }
    }

    fn attach_test_endpoint(
        mapping: &IommuMapping,
        endpoint_id: EndpointId,
        domain_id: DomainId,
    ) {
        mapping
            .endpoints
            .write()
            .unwrap()
            .insert(endpoint_id, domain_id);
        mapping
            .domains
            .write()
            .unwrap()
            .get_mut(&domain_id)
            .unwrap()
            .endpoint_ids
            .insert(endpoint_id);
    }

    #[test]
    fn translate_within_single_mapping() {
        let m = iommu_mapping(&[(0x1000, 0x4000, 0x1000)]);
        assert_eq!(
            m.translate_gva(0, 0x1200, 0x100, AccessType::Read).unwrap(),
            0x4200
        );
    }

    #[test]
    fn translate_spanning_contiguous_mappings() {
        // A buffer mapped with two adjacent mappings that resolve to a
        // contiguous physical range translates as one range.
        let m = iommu_mapping(&[
            (0x1000, 0x4000, 0x1000),
            (0x2000, 0x5000, 0x1000),
        ]);
        assert_eq!(
            m.translate_gva(0, 0x1000, 0x2000, AccessType::Read)
                .unwrap(),
            0x4000
        );
        // A sub-range that straddles the boundary also resolves.
        assert_eq!(
            m.translate_gva(0, 0x1f00, 0x200, AccessType::Read).unwrap(),
            0x4f00
        );
    }

    #[test]
    fn reject_spanning_noncontiguous_mappings() {
        // Adjacent in IOVA but disjoint in GPA cannot be one range.
        let m = iommu_mapping(&[
            (0x1000, 0x4000, 0x1000),
            (0x2000, 0x9000, 0x1000),
        ]);
        m.translate_gva(0, 0x1000, 0x2000, AccessType::Read)
            .unwrap_err();
    }

    #[test]
    fn reject_span_across_iova_gap() {
        // A hole between mappings leaves part of the span unmapped.
        let m = iommu_mapping(&[
            (0x1000, 0x4000, 0x1000),
            (0x3000, 0x6000, 0x1000),
        ]);
        m.translate_gva(0, 0x1000, 0x2000, AccessType::Read)
            .unwrap_err();
    }

    #[test]
    fn reject_unmapped_base() {
        let m = iommu_mapping(&[(0x1000, 0x4000, 0x1000)]);
        m.translate_gva(0, 0x2500, 0x10, AccessType::Read)
            .unwrap_err();
    }

    #[test]
    fn device_writes_require_map_write_flag() {
        let mut iommu = new_iommu();
        iommu.mapping = Arc::new(iommu_mapping(&[]));
        let backend = Arc::new(DmaRecorder::default());
        iommu
            .add_external_mapping(0, Arc::<DmaRecorder>::clone(&backend))
            .unwrap();
        for (virt_start, phys_start, flags) in [
            (
                0x1000,
                0x4000,
                super::VIRTIO_IOMMU_MAP_F_READ
                    | super::VIRTIO_IOMMU_MAP_F_WRITE,
            ),
            (0x2000, 0x5000, super::VIRTIO_IOMMU_MAP_F_READ),
            (0x3000, 0x6000, super::VIRTIO_IOMMU_MAP_F_WRITE),
            (0x4000, 0x7000, 0),
        ] {
            let request = VirtioIommuReqMap {
                domain: 0,
                virt_start,
                virt_end: virt_start + 0xfff,
                phys_start,
                flags,
            };
            let (_, status) = process_request(
                VIRTIO_IOMMU_T_MAP,
                request,
                &iommu.mapping,
                &iommu.ext_mapping.lock().unwrap(),
            );
            assert_eq!(status, VIRTIO_IOMMU_S_OK);
        }

        let mapping = &iommu.mapping;
        let write = |addr, size| {
            mapping.translate_gva(0, addr, size, AccessType::Write)
        };
        assert_eq!(write(0x1000, 0x100).unwrap(), 0x4000);
        write(0x2000, 0x100).unwrap_err();
        write(0x4000, 0x100).unwrap_err();
        // A write spanning both mappings needs both to allow writes.
        write(0x1f00, 0x200).unwrap_err();
        // Both mappings allow reads.
        assert_eq!(
            mapping
                .translate_gva(0, 0x1f00, 0x200, AccessType::Read)
                .unwrap(),
            0x4f00
        );

        attach_test_endpoint(mapping, 7, 0);
        let late_backend = Arc::new(DmaRecorder::default());
        iommu
            .add_external_mapping(7, Arc::<DmaRecorder>::clone(&late_backend))
            .unwrap();
        let mapping = &iommu.mapping;
        assert_eq!(remaining_iovas(mapping), [0x1000, 0x2000, 0x3000, 0x4000]);
        let (_, status) = run_unmap(
            0x4000,
            0x4fff,
            mapping,
            &iommu.ext_mapping.lock().unwrap(),
        );
        assert_eq!(status, VIRTIO_IOMMU_S_OK);
        assert_eq!(remaining_iovas(mapping), [0x1000, 0x2000, 0x3000]);
        for backend in [backend, late_backend] {
            assert!(backend.unmaps.lock().unwrap().is_empty());
            assert_eq!(
                *backend.permissions.lock().unwrap(),
                [
                    DmaMappingPermissions::ReadWrite,
                    DmaMappingPermissions::Read,
                    DmaMappingPermissions::Write,
                ]
            );
        }
    }

    const TAIL_LEN: usize = size_of::<VirtioIommuReqTail>();
    const INITIAL_STATUS: u8 = 0xa5;

    fn process_request<
        T: FromBytes + IntoBytes + Immutable + Copy + Send + Sync,
    >(
        type_: u8,
        body: T,
        mapping: &Arc<IommuMapping>,
        ext_mapping: &ExternalMappings,
    ) -> (Result<usize, Error>, u8) {
        let mut reply = [INITIAL_STATUS; TAIL_LEN];
        let result = process_request_with_memory(
            type_,
            body,
            mapping,
            ext_mapping,
            None,
            &[],
            &mut reply,
        );
        (result, reply[0])
    }

    fn process_request_with_memory<
        T: FromBytes + IntoBytes + Immutable + Copy + Send + Sync,
    >(
        type_: u8,
        body: T,
        mapping: &Arc<IommuMapping>,
        ext_mapping: &ExternalMappings,
        dma_memory: Option<&GuestMemory>,
        reserved_regions: &[(u64, u64)],
        reply: &mut [u8],
    ) -> Result<usize, Error> {
        let guest_memory =
            GuestMemory::from_ranges(&[(GuestAddress(0), 0x10000)]).unwrap();
        let (mut queue, reply_addr) =
            queue_request(&guest_memory, type_, &body, reply);
        let mut desc_chain =
            queue.pop_descriptor_chain(guest_memory.memory()).unwrap();
        let result = Request::parse(
            &mut desc_chain,
            dma_memory.unwrap_or(&guest_memory),
            mapping,
            ext_mapping,
            (0, 0),
            reserved_regions,
            None,
            (1 << super::VIRTIO_IOMMU_F_MAP_UNMAP)
                | (1 << super::VIRTIO_IOMMU_F_BYPASS_CONFIG)
                | (1 << super::VIRTIO_IOMMU_F_PROBE),
        );
        guest_memory.memory().read_slice(reply, reply_addr).unwrap();
        result
    }

    fn queue_request<T: IntoBytes + Immutable>(
        guest_memory: &GuestMemory,
        type_: u8,
        body: &T,
        reply: &[u8],
    ) -> (Queue, GuestAddress) {
        let mem = guest_memory.memory();
        let vq = VirtQueue::new(GuestAddress(0x1000), &*mem, 2);
        let req_addr = GuestAddress(0x2000);
        let reply_addr = GuestAddress(0x3000);
        let head = VirtioIommuReqHead {
            type_,
            ..Default::default()
        };
        mem.write_slice(head.as_bytes(), req_addr).unwrap();
        mem.write_slice(
            body.as_bytes(),
            GuestAddress(req_addr.0 + size_of::<VirtioIommuReqHead>() as u64),
        )
        .unwrap();
        mem.write_slice(reply, reply_addr).unwrap();
        let req_len = (size_of::<VirtioIommuReqHead>() + size_of::<T>()) as u32;
        vq.dtable[0].set(req_addr.0, req_len, VRING_DESC_F_NEXT as u16, 1);
        vq.dtable[1].set(
            reply_addr.0,
            reply.len() as u32,
            VRING_DESC_F_WRITE as u16,
            0,
        );
        vq.avail.ring[0].set(0);
        vq.avail.idx.set(1);

        (vq.create_queue(), reply_addr)
    }

    #[test]
    fn request_status_and_reply_length() {
        let mapping = Arc::new(iommu_mapping(&[]));
        let detach = VirtioIommuReqDetach {
            domain: 1,
            endpoint: 0,
            ..Default::default()
        };
        let (len, status) = process_request(
            VIRTIO_IOMMU_T_DETACH,
            detach,
            &mapping,
            &BTreeMap::new(),
        );
        assert_eq!(len.unwrap(), TAIL_LEN);
        assert_eq!(status, VIRTIO_IOMMU_S_INVAL);
        assert_eq!(mapping.endpoint_domain_id(0), Some(0));

        let valid_map = VirtioIommuReqMap {
            domain: 0,
            virt_start: 0x1000,
            virt_end: 0x1fff,
            phys_start: 0x4000,
            flags: super::VIRTIO_IOMMU_MAP_F_READ,
        };
        for (request, expected_status) in [
            (
                VirtioIommuReqMap {
                    flags: u32::MAX,
                    ..valid_map
                },
                VIRTIO_IOMMU_S_INVAL,
            ),
            (
                VirtioIommuReqMap {
                    virt_end: 0,
                    ..valid_map
                },
                VIRTIO_IOMMU_S_RANGE,
            ),
            (
                VirtioIommuReqMap {
                    domain: 1,
                    ..valid_map
                },
                VIRTIO_IOMMU_S_NOENT,
            ),
            (valid_map, VIRTIO_IOMMU_S_OK),
            (valid_map, VIRTIO_IOMMU_S_INVAL),
            (
                VirtioIommuReqMap {
                    virt_start: 0,
                    ..valid_map
                },
                VIRTIO_IOMMU_S_INVAL,
            ),
            (
                VirtioIommuReqMap {
                    virt_end: 0x2fff,
                    ..valid_map
                },
                VIRTIO_IOMMU_S_INVAL,
            ),
            (
                VirtioIommuReqMap {
                    virt_start: 0x2000,
                    virt_end: 0x2fff,
                    ..valid_map
                },
                VIRTIO_IOMMU_S_OK,
            ),
        ] {
            let (len, status) = process_request(
                VIRTIO_IOMMU_T_MAP,
                request,
                &mapping,
                &BTreeMap::new(),
            );
            assert_eq!(len.unwrap(), TAIL_LEN);
            assert_eq!(status, expected_status);
        }
    }

    #[test]
    fn unmap_rejections_report_invalid_or_range_status() {
        let mapping = Arc::new(iommu_mapping(&[(0x1000, 0x4000, 0x1000)]));
        let (len, status) = process_request(
            VIRTIO_IOMMU_T_UNMAP,
            0u8,
            &mapping,
            &BTreeMap::new(),
        );
        assert_eq!(len.unwrap(), TAIL_LEN);
        assert_eq!(status, VIRTIO_IOMMU_S_INVAL);

        for (virt_start, virt_end) in [(0x2000, 0x1000), (0x1000, 0x17ff)] {
            let request = VirtioIommuReqUnmap {
                domain: 0,
                virt_start,
                virt_end,
                ..Default::default()
            };
            let (len, status) = process_request(
                VIRTIO_IOMMU_T_UNMAP,
                request,
                &mapping,
                &BTreeMap::new(),
            );
            assert_eq!(len.unwrap(), TAIL_LEN);
            assert_eq!(status, VIRTIO_IOMMU_S_RANGE);
            assert_eq!(mapping.domains.read().unwrap()[&0].mappings.len(), 1);
        }
    }

    struct FailingMapping;

    impl ExternalDmaMapping for FailingMapping {
        fn map(
            &self,
            iova: u64,
            gpa: u64,
            size: u64,
            _permissions: DmaMappingPermissions,
        ) -> Result<(), ExternalDmaMappingError> {
            Err(ExternalDmaMappingError::Map {
                iova,
                gpa,
                size,
                source: io::Error::from_raw_os_error(libc::EIO).into(),
            })
        }

        fn unmap(
            &self,
            iova: u64,
            size: u64,
        ) -> Result<(), ExternalDmaMappingError> {
            Err(ExternalDmaMappingError::Unmap {
                iova,
                size,
                source: io::Error::from_raw_os_error(libc::EIO).into(),
            })
        }
    }

    #[test]
    fn external_map_failure_reports_device_error() {
        let ext_mapping = BTreeMap::from([(
            0,
            ExternalMapping::new(Arc::new(FailingMapping)),
        )]);
        let mapping = Arc::new(iommu_mapping(&[]));
        let request = VirtioIommuReqMap {
            domain: 0,
            virt_start: 0x1000,
            virt_end: 0x1fff,
            phys_start: 0x4000,
            flags: super::VIRTIO_IOMMU_MAP_F_READ,
        };
        let (len, status) = process_request(
            VIRTIO_IOMMU_T_MAP,
            request,
            &mapping,
            &ext_mapping,
        );
        assert_eq!(len.unwrap(), TAIL_LEN);
        assert_eq!(status, VIRTIO_IOMMU_S_DEVERR);
        assert!(mapping.domains.read().unwrap()[&0].mappings.is_empty());
    }

    #[test]
    fn external_attach_failure_reports_device_error() {
        let ext_mapping = BTreeMap::from([(
            7,
            ExternalMapping::new(Arc::new(FailingMapping)),
        )]);
        let mapping = Arc::new(iommu_mapping(&[(0x1000, 0x4000, 0x1000)]));
        mapping.register_valid_endpoint(7);
        let request = VirtioIommuReqAttach {
            endpoint: 7,
            ..Default::default()
        };
        let (len, status) = process_request(
            VIRTIO_IOMMU_T_ATTACH,
            request,
            &mapping,
            &ext_mapping,
        );
        assert_eq!(len.unwrap(), TAIL_LEN);
        assert_eq!(status, VIRTIO_IOMMU_S_DEVERR);
    }

    #[test]
    fn unknown_request_leaves_reply_untouched() {
        let mapping = Arc::new(iommu_mapping(&[]));
        let (len, status) = process_request(
            0xff,
            VirtioIommuReqDetach::default(),
            &mapping,
            &BTreeMap::new(),
        );
        assert_eq!(len.unwrap(), 0);
        assert_eq!(status, INITIAL_STATUS);
        assert_eq!(mapping.endpoint_domain_id(0), Some(0));
    }

    #[test]
    fn attach_and_detach_require_a_registered_endpoint() {
        let mapping = Arc::new(iommu_mapping(&[]));
        let ext_mapping = BTreeMap::new();

        let (len, status) = process_request(
            VIRTIO_IOMMU_T_ATTACH,
            VirtioIommuReqAttach {
                domain: 0,
                endpoint: 0xdead,
                ..Default::default()
            },
            &mapping,
            &ext_mapping,
        );
        assert_eq!(len.unwrap(), TAIL_LEN);
        assert_eq!(status, VIRTIO_IOMMU_S_NOENT);
        assert_eq!(mapping.endpoint_domain_id(0xdead), None);

        let (len, status) = process_request(
            VIRTIO_IOMMU_T_DETACH,
            VirtioIommuReqDetach {
                endpoint: 0xdead,
                ..Default::default()
            },
            &mapping,
            &ext_mapping,
        );
        assert_eq!(len.unwrap(), TAIL_LEN);
        assert_eq!(status, VIRTIO_IOMMU_S_NOENT);

        let (len, status) = process_request(
            VIRTIO_IOMMU_T_ATTACH,
            VirtioIommuReqAttach {
                domain: 1,
                endpoint: 0,
                ..Default::default()
            },
            &mapping,
            &ext_mapping,
        );
        assert_eq!(len.unwrap(), TAIL_LEN);
        assert_eq!(status, VIRTIO_IOMMU_S_OK);
        assert_eq!(mapping.endpoint_domain_id(0), Some(1));
    }

    fn probe_endpoint(
        mapping: &Arc<IommuMapping>,
        endpoint: EndpointId,
        reserved_regions: &[(u64, u64)],
    ) -> (usize, Vec<u8>) {
        let mut reply = vec![
            INITIAL_STATUS;
            super::probe_size(reserved_regions) as usize
                + TAIL_LEN
        ];
        let used = process_request_with_memory(
            VIRTIO_IOMMU_T_PROBE,
            VirtioIommuReqProbe {
                endpoint,
                ..Default::default()
            },
            mapping,
            &BTreeMap::new(),
            None,
            reserved_regions,
            &mut reply,
        )
        .unwrap();
        (used, reply)
    }

    fn assert_resv_mem_property(
        property: &[u8],
        subtype: u8,
        start: u64,
        end: u64,
    ) {
        let (header, payload) =
            property.split_at(size_of::<super::VirtioIommuProbeProperty>());
        let header =
            super::VirtioIommuProbeProperty::read_from_bytes(header).unwrap();
        let region =
            super::VirtioIommuProbeResvMem::read_from_bytes(payload).unwrap();
        assert_eq!(
            (header.type_, header.length as usize),
            (super::VIRTIO_IOMMU_PROBE_T_RESV_MEM, payload.len())
        );
        assert_eq!(
            (region.subtype, region.start, region.end),
            (subtype, start, end)
        );
    }

    #[test]
    fn probe_unknown_endpoint_returns_full_reply_with_noent() {
        let mapping = new_iommu().mapping;
        let (used, reply) = probe_endpoint(&mapping, 1, &[(0x1000, 0x1fff)]);
        let (properties, tail) =
            reply.split_at(2 * super::PROBE_PROP_SIZE as usize);

        // Linux copies the status back only when the full writable length is
        // used.
        assert_eq!(used, reply.len());
        assert!(properties.iter().all(|&b| b == 0));
        assert_eq!(tail, &[VIRTIO_IOMMU_S_NOENT, 0, 0, 0]);
    }

    #[test]
    fn probe_registered_endpoint_returns_reserved_regions() {
        let mapping = new_iommu().mapping;
        mapping.register_valid_endpoint(1);
        let (used, reply) = probe_endpoint(&mapping, 1, &[(0x1000, 0x1fff)]);
        let property_len = super::PROBE_PROP_SIZE as usize;
        let (properties, tail) = reply.split_at(2 * property_len);
        let (msi, reserved) = properties.split_at(property_len);

        assert_eq!(used, reply.len());
        assert_eq!(tail, &[VIRTIO_IOMMU_S_OK, 0, 0, 0]);
        assert_resv_mem_property(msi, super::VIRTIO_IOMMU_RESV_MEM_T_MSI, 0, 0);
        assert_resv_mem_property(
            reserved,
            super::VIRTIO_IOMMU_RESV_MEM_T_RESERVED,
            0x1000,
            0x1fff,
        );
    }

    #[test]
    fn restore_validates_domain_mappings() {
        let base_state = new_iommu().state();
        let entry = |iova, gpa, size| {
            (
                iova,
                Mapping {
                    gpa,
                    size,
                    flags: Mapping::unrestricted_flags(),
                },
            )
        };
        let restore_entries = |entries: Vec<(u64, Mapping)>| {
            let state = super::IommuState {
                avail_features: base_state.avail_features,
                acked_features: base_state.acked_features,
                endpoints: vec![(0, 0)],
                domains: vec![(0, (entries, false))],
                probe_size: base_state.probe_size,
            };
            Iommu::new(
                "test-iommu-restore".to_string(),
                SeccompAction::Allow,
                EventFd::new(EFD_NONBLOCK).unwrap(),
                (0, 0),
                Vec::new(),
                64,
                false,
                Some(state),
            )
        };

        // Disjoint mappings (even in unsorted order) restore cleanly.
        let (_, restored) = restore_entries(vec![
            entry(0x3000, 0x9000, 0x1000),
            entry(0x1000, 0x4000, 0x2000),
        ])
        .unwrap();
        assert_eq!(
            restored
                .translate_gva(0, 0x1000, 0x1000, AccessType::Read)
                .unwrap(),
            0x4000
        );
        assert_eq!(
            restored
                .translate_gva(0, 0x3000, 0x1000, AccessType::Read)
                .unwrap(),
            0x9000
        );

        // Zero size, u64 overflow, overlapping, and duplicate-start entries
        // fail.
        for bad_entries in [
            vec![entry(0x1000, 0x4000, 0)],
            vec![entry(u64::MAX - 0xfff, 0x4000, 0x2000)],
            vec![entry(0x1000, 0x4000, 0x3000), entry(0x2000, 0x8000, 0x1000)],
            vec![entry(0x2000, 0x8000, 0x1000), entry(0x1000, 0x4000, 0x1001)],
            vec![entry(0x1000, 0x4000, 0x1000), entry(0x1000, 0x8000, 0x1000)],
        ] {
            let err = restore_entries(bad_entries).err().unwrap();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        }
    }

    struct UnmapRecorder {
        unmaps: Arc<Mutex<Vec<(u32, u64, u64)>>>,
        endpoint_id: EndpointId,
    }

    impl ExternalDmaMapping for UnmapRecorder {
        fn map(
            &self,
            _iova: u64,
            _gpa: u64,
            _size: u64,
            _permissions: DmaMappingPermissions,
        ) -> Result<(), ExternalDmaMappingError> {
            Ok(())
        }

        fn unmap(
            &self,
            iova: u64,
            size: u64,
        ) -> Result<(), ExternalDmaMappingError> {
            self.unmaps
                .lock()
                .unwrap()
                .push((self.endpoint_id, iova, size));
            Ok(())
        }
    }

    #[derive(Default)]
    struct DmaRecorder {
        maps: Mutex<Vec<(u64, u64, u64)>>,
        permissions: Mutex<Vec<DmaMappingPermissions>>,
        unmaps: Mutex<Vec<(u64, u64)>>,
        fail_map_at: Option<u64>,
        fail_unmap: bool,
    }

    impl ExternalDmaMapping for DmaRecorder {
        fn map(
            &self,
            iova: u64,
            gpa: u64,
            size: u64,
            permissions: DmaMappingPermissions,
        ) -> Result<(), ExternalDmaMappingError> {
            if self.fail_map_at == Some(iova) {
                return FailingMapping.map(iova, gpa, size, permissions);
            }
            self.maps.lock().unwrap().push((iova, gpa, size));
            self.permissions.lock().unwrap().push(permissions);
            Ok(())
        }

        fn unmap(
            &self,
            iova: u64,
            size: u64,
        ) -> Result<(), ExternalDmaMappingError> {
            self.unmaps.lock().unwrap().push((iova, size));
            if self.fail_unmap {
                FailingMapping.unmap(iova, size)
            } else {
                Ok(())
            }
        }
    }

    #[test]
    fn failed_map_unwinds_only_new_mappings() {
        let mut iommu = new_iommu();
        iommu.mapping = Arc::new(iommu_mapping(&[(0x1000, 0x4000, 0x1000)]));
        attach_test_endpoint(&iommu.mapping, 7, 0);
        let first = Arc::new(DmaRecorder::default());
        let second = Arc::new(DmaRecorder {
            fail_map_at: Some(0x3000),
            ..Default::default()
        });
        iommu
            .add_external_mapping(0, Arc::<DmaRecorder>::clone(&first))
            .unwrap();
        iommu
            .add_external_mapping(7, Arc::<DmaRecorder>::clone(&second))
            .unwrap();

        let request = VirtioIommuReqMap {
            domain: 0,
            virt_start: 0x3000,
            virt_end: 0x3fff,
            phys_start: 0x5000,
            flags: Mapping::unrestricted_flags(),
        };
        let (len, status) = process_request(
            VIRTIO_IOMMU_T_MAP,
            request,
            &iommu.mapping,
            &iommu.ext_mapping.lock().unwrap(),
        );
        assert_eq!(len.unwrap(), TAIL_LEN);
        assert_eq!(status, VIRTIO_IOMMU_S_DEVERR);
        assert_eq!(remaining_iovas(&iommu.mapping), [0x1000]);
        assert_eq!(
            *first.maps.lock().unwrap(),
            [(0x1000, 0x4000, 0x1000), (0x3000, 0x5000, 0x1000)]
        );
        assert_eq!(*first.unmaps.lock().unwrap(), [(0x3000, 0x1000)]);
        assert!(second.unmaps.lock().unwrap().is_empty());
    }

    fn is_fatal_test_child(test: &str) -> bool {
        const CHILD: &str = "CH_IOMMU_FATAL_TEST_CHILD";
        if env::var_os(CHILD).is_some() {
            return true;
        }
        let output = Command::new(env::current_exe().unwrap())
            .args(["--exact", test])
            .env(CHILD, "1")
            .output()
            .unwrap();
        assert_eq!(
            output.status.code(),
            Some(1),
            "status: {}\nstdout: {}\nstderr: {}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        false
    }

    struct NoopInterrupt;

    impl VirtioInterrupt for NoopInterrupt {
        fn trigger(&self, _: VirtioInterruptType) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn failed_map_rollback_exits_vmm() {
        if !is_fatal_test_child("iommu::tests::failed_map_rollback_exits_vmm") {
            return;
        }
        let (mut iommu, mem) =
            new_iommu_with_ranges(&[(GuestAddress(0), 0x10000)]);
        iommu.mapping = Arc::new(iommu_mapping(&[]));
        attach_test_endpoint(&iommu.mapping, 7, 0);
        let first = Arc::new(DmaRecorder {
            fail_unmap: true,
            ..Default::default()
        });
        iommu.add_external_mapping(0, first).unwrap();
        iommu
            .add_external_mapping(7, Arc::new(FailingMapping))
            .unwrap();
        let request = VirtioIommuReqMap {
            domain: 0,
            virt_start: 0x1000,
            virt_end: 0x1fff,
            phys_start: 0x4000,
            flags: Mapping::unrestricted_flags(),
        };
        let (request_queue, _) = queue_request(
            &mem,
            VIRTIO_IOMMU_T_MAP,
            &request,
            &[INITIAL_STATUS; TAIL_LEN],
        );
        let event_fd = || EventFd::new(EFD_NONBLOCK).unwrap();
        let mut handler = IommuEpollHandler {
            mem,
            request_queue,
            _event_queue: Queue::new(2).unwrap(),
            interrupt_cb: Arc::new(NoopInterrupt),
            request_queue_evt: event_fd(),
            _event_queue_evt: event_fd(),
            kill_evt: event_fd(),
            pause_evt: event_fd(),
            mapping: Arc::clone(&iommu.mapping),
            ext_mapping: Arc::clone(&iommu.ext_mapping),
            msi_iova_space: (0, 0),
            reserved_regions: Vec::new(),
            input_range: None,
            acked_features: 1 << super::VIRTIO_IOMMU_F_MAP_UNMAP,
        };

        // Let coverage profiling fail without trapping before exit_group.
        let filter = get_seccomp_filter(
            &SeccompAction::Errno(libc::EPERM as u32),
            Thread::VirtioIommu,
        )
        .unwrap();
        // SAFETY: This runs in the test subprocess. The alarm terminates it
        // if the filter denies exit_group and libc exits only the test thread.
        unsafe { libc::alarm(30) };
        seccompiler::apply_filter(&filter).unwrap();
        panic!("expected fatal rollback, got {:?}", handler.request_queue());
    }

    #[test]
    fn failed_backend_registration_unwinds_partial_replay() {
        let mut iommu = new_iommu();
        iommu.mapping = Arc::new(iommu_mapping(&[
            (0x1000, 0x4000, 0x1000),
            (0x3000, 0x6000, 0x1000),
        ]));
        let failing = Arc::new(DmaRecorder {
            fail_map_at: Some(0x3000),
            ..Default::default()
        });
        assert!(matches!(
            iommu.add_external_mapping(0, Arc::<DmaRecorder>::clone(&failing)),
            Err(Error::ExternalMapping(_))
        ));
        assert_eq!(*failing.unmaps.lock().unwrap(), [(0x1000, 0x1000)]);
        assert!(iommu.ext_mapping.lock().unwrap().is_empty());
        assert_eq!(remaining_iovas(&iommu.mapping), [0x1000, 0x3000]);

        let backend = Arc::new(DmaRecorder::default());
        iommu
            .add_external_mapping(0, Arc::<DmaRecorder>::clone(&backend))
            .unwrap();
        assert_eq!(
            *backend.maps.lock().unwrap(),
            [(0x1000, 0x4000, 0x1000), (0x3000, 0x6000, 0x1000)]
        );
    }

    #[test]
    fn failed_backend_registration_cleanup_exits_vmm() {
        if !is_fatal_test_child(
            "iommu::tests::failed_backend_registration_cleanup_exits_vmm",
        ) {
            return;
        }
        let mut iommu = new_iommu();
        iommu.mapping = Arc::new(iommu_mapping(&[
            (0x1000, 0x4000, 0x1000),
            (0x3000, 0x6000, 0x1000),
        ]));
        let backend: Arc<dyn ExternalDmaMapping> = Arc::new(DmaRecorder {
            fail_map_at: Some(0x3000),
            fail_unmap: true,
            ..Default::default()
        });
        panic!(
            "expected fatal registration cleanup, got {:?}",
            iommu.add_external_mapping(0, backend)
        );
    }

    fn bypass_attach(iommu: &Iommu, memory: &GuestMemory) -> u8 {
        iommu.mapping.register_valid_endpoint(0);
        let mut reply = [INITIAL_STATUS; TAIL_LEN];
        let len = process_request_with_memory(
            VIRTIO_IOMMU_T_ATTACH,
            VirtioIommuReqAttach {
                flags: super::VIRTIO_IOMMU_ATTACH_F_BYPASS,
                ..Default::default()
            },
            &iommu.mapping,
            &iommu.ext_mapping.lock().unwrap(),
            Some(memory),
            &[],
            &mut reply,
        );
        assert_eq!(len.unwrap(), TAIL_LEN);
        reply[0]
    }

    #[test]
    fn bypass_attach_maps_all_ram_and_detach_unmaps_it() {
        let (mut iommu, memory) = new_iommu_with_ranges(&[
            (GuestAddress(0x1000), 0x1000),
            (GuestAddress(0x4000), 0x2000),
        ]);
        let dynamic_region = vm_memory::GuestRegionMmap::from_range(
            GuestAddress(0x8000),
            0x1000,
            None,
        )
        .unwrap();
        memory
            .add_region(&Arc::new(vm_allocator::GuestRegion::from(
                dynamic_region,
            )))
            .unwrap();
        let backend = Arc::new(DmaRecorder::default());
        iommu
            .add_external_mapping(0, Arc::<DmaRecorder>::clone(&backend))
            .unwrap();

        assert_eq!(bypass_attach(&iommu, &memory), VIRTIO_IOMMU_S_OK);
        assert_eq!(bypass_attach(&iommu, &memory), VIRTIO_IOMMU_S_OK);
        assert_eq!(
            *backend.maps.lock().unwrap(),
            [
                (0x1000, 0x1000, 0x1000),
                (0x4000, 0x4000, 0x2000),
                (0x8000, 0x8000, 0x1000)
            ]
        );

        let (len, status) = process_request(
            VIRTIO_IOMMU_T_DETACH,
            VirtioIommuReqDetach::default(),
            &iommu.mapping,
            &iommu.ext_mapping.lock().unwrap(),
        );
        len.unwrap();
        assert_eq!(status, VIRTIO_IOMMU_S_OK);
        assert_eq!(
            *backend.unmaps.lock().unwrap(),
            [(0x1000, 0x1000), (0x4000, 0x2000), (0x8000, 0x1000)]
        );
    }

    #[test]
    fn failed_bypass_attach_reports_device_error() {
        let (mut iommu, memory) = new_iommu_with_ranges(&[
            (GuestAddress(0x1000), 0x1000),
            (GuestAddress(0x4000), 0x2000),
        ]);
        let backend = Arc::new(DmaRecorder {
            fail_map_at: Some(0x4000),
            ..Default::default()
        });
        iommu
            .add_external_mapping(0, Arc::<DmaRecorder>::clone(&backend))
            .unwrap();

        assert_eq!(bypass_attach(&iommu, &memory), VIRTIO_IOMMU_S_DEVERR);
        assert!(iommu.mapping.endpoints.read().unwrap().is_empty());
        assert_eq!(*backend.maps.lock().unwrap(), [(0x1000, 0x1000, 0x1000)]);
        assert_eq!(*backend.unmaps.lock().unwrap(), [(0x1000, 0x1000)]);
    }

    #[test]
    fn backend_registration_maps_ram_for_an_attached_bypass_endpoint() {
        let (mut iommu, memory) =
            new_iommu_with_ranges(&[(GuestAddress(0x1000), 0x1000)]);
        assert_eq!(bypass_attach(&iommu, &memory), VIRTIO_IOMMU_S_OK);

        let backend = Arc::new(DmaRecorder::default());
        iommu
            .add_external_mapping(0, Arc::<DmaRecorder>::clone(&backend))
            .unwrap();
        assert_eq!(*backend.maps.lock().unwrap(), [(0x1000, 0x1000, 0x1000)]);
    }

    #[test]
    fn bypass_backends_use_the_domain_identity_ranges() {
        let (mut iommu, memory) =
            new_iommu_with_ranges(&[(GuestAddress(0x1000), 0x1000)]);
        assert_eq!(bypass_attach(&iommu, &memory), VIRTIO_IOMMU_S_OK);
        let region = vm_memory::GuestRegionMmap::from_range(
            GuestAddress(0x8000),
            0x1000,
            None,
        )
        .unwrap();
        memory
            .add_region(&Arc::new(vm_allocator::GuestRegion::from(region)))
            .unwrap();

        let first = Arc::new(DmaRecorder::default());
        let second = Arc::new(DmaRecorder::default());
        iommu
            .add_external_mapping(0, Arc::<DmaRecorder>::clone(&first))
            .unwrap();
        iommu
            .add_external_mapping(7, Arc::<DmaRecorder>::clone(&second))
            .unwrap();
        iommu.mapping.register_valid_endpoint(7);
        let mut reply = [INITIAL_STATUS; TAIL_LEN];
        let len = process_request_with_memory(
            VIRTIO_IOMMU_T_ATTACH,
            VirtioIommuReqAttach {
                endpoint: 7,
                flags: super::VIRTIO_IOMMU_ATTACH_F_BYPASS,
                ..Default::default()
            },
            &iommu.mapping,
            &iommu.ext_mapping.lock().unwrap(),
            Some(&memory),
            &[],
            &mut reply,
        );
        assert_eq!(len.unwrap(), TAIL_LEN);
        assert_eq!(reply[0], VIRTIO_IOMMU_S_OK);

        iommu.eject_endpoint(0);
        iommu.eject_endpoint(7);
        for backend in [first, second] {
            assert_eq!(
                *backend.maps.lock().unwrap(),
                [(0x1000, 0x1000, 0x1000)]
            );
            assert_eq!(*backend.unmaps.lock().unwrap(), [(0x1000, 0x1000)]);
        }
    }

    #[test]
    fn eject_unmaps_only_remaining_domain_mappings() {
        let mut iommu = new_iommu();
        iommu.mapping = Arc::new(iommu_mapping(&[]));
        attach_test_endpoint(&iommu.mapping, 7, 0);
        let calls = Arc::new(Mutex::new(Vec::new()));
        for endpoint_id in [0, 7] {
            iommu
                .add_external_mapping(
                    endpoint_id,
                    Arc::new(UnmapRecorder {
                        unmaps: Arc::clone(&calls),
                        endpoint_id,
                    }),
                )
                .unwrap();
        }

        {
            let backends = iommu.ext_mapping.lock().unwrap();
            for virt_start in [0x1000, 0x3000] {
                let request = VirtioIommuReqMap {
                    domain: 0,
                    virt_start,
                    virt_end: virt_start + 0xfff,
                    phys_start: virt_start + 0x4000,
                    flags: Mapping::unrestricted_flags(),
                };
                let (len, status) = process_request(
                    VIRTIO_IOMMU_T_MAP,
                    request,
                    &iommu.mapping,
                    &backends,
                );
                len.unwrap();
                assert_eq!(status, VIRTIO_IOMMU_S_OK);
            }
            let request = VirtioIommuReqUnmap {
                domain: 0,
                virt_start: 0x1000,
                virt_end: 0x1fff,
                ..Default::default()
            };
            let (len, status) = process_request(
                VIRTIO_IOMMU_T_UNMAP,
                request,
                &iommu.mapping,
                &backends,
            );
            len.unwrap();
            assert_eq!(status, VIRTIO_IOMMU_S_OK);
        }
        iommu.eject_endpoint(0);
        assert_eq!(
            *calls.lock().unwrap(),
            vec![
                (0, 0x1000, 0x1000),
                (7, 0x1000, 0x1000),
                (0, 0x3000, 0x1000)
            ]
        );
        assert_eq!(remaining_iovas(&iommu.mapping), vec![0x3000]);
    }

    #[test]
    fn reset_detaches_endpoints_and_allows_reattach() {
        let mut iommu = new_iommu();
        let backends = [0, 7].map(|endpoint_id| {
            iommu.mapping.register_valid_endpoint(endpoint_id);
            let backend = Arc::new(DmaRecorder::default());
            iommu
                .add_external_mapping(
                    endpoint_id,
                    Arc::<DmaRecorder>::clone(&backend),
                )
                .unwrap();
            backend
        });

        let attach_and_map = |iommu: &Iommu| {
            let mappings = iommu.ext_mapping.lock().unwrap();
            for endpoint in [0, 7] {
                let (len, status) = process_request(
                    VIRTIO_IOMMU_T_ATTACH,
                    VirtioIommuReqAttach {
                        endpoint,
                        ..Default::default()
                    },
                    &iommu.mapping,
                    &mappings,
                );
                assert_eq!(len.unwrap(), TAIL_LEN);
                assert_eq!(status, VIRTIO_IOMMU_S_OK);
            }
            let (len, status) = process_request(
                VIRTIO_IOMMU_T_MAP,
                VirtioIommuReqMap {
                    domain: 0,
                    virt_start: 0x1000,
                    virt_end: 0x1fff,
                    phys_start: 0x4000,
                    flags: Mapping::unrestricted_flags(),
                },
                &iommu.mapping,
                &mappings,
            );
            assert_eq!(len.unwrap(), TAIL_LEN);
            assert_eq!(status, VIRTIO_IOMMU_S_OK);
        };

        attach_and_map(&iommu);
        iommu.reset();
        assert!(iommu.mapping.endpoints.read().unwrap().is_empty());
        assert!(iommu.mapping.domains.read().unwrap().is_empty());
        for backend in &backends {
            assert_eq!(*backend.unmaps.lock().unwrap(), [(0x1000, 0x1000)]);
        }

        attach_and_map(&iommu);
        for backend in backends {
            assert_eq!(
                *backend.maps.lock().unwrap(),
                [(0x1000, 0x4000, 0x1000); 2]
            );
        }
    }

    #[test]
    fn failed_unmap_exits_vmm() {
        if !is_fatal_test_child("iommu::tests::failed_unmap_exits_vmm") {
            return;
        }
        let mapping = Arc::new(iommu_mapping(&[(0x1000, 0x4000, 0x1000)]));
        let backends = ExternalMappings::from([(
            0,
            ExternalMapping::new(Arc::new(FailingMapping)),
        )]);
        panic!(
            "expected fatal unmap, got {:?}",
            run_unmap(0x1000, 0x1fff, &mapping, &backends)
        );
    }

    #[test]
    fn failed_eject_exits_vmm() {
        if !is_fatal_test_child("iommu::tests::failed_eject_exits_vmm") {
            return;
        }
        let mut iommu = new_iommu();
        iommu.mapping = Arc::new(iommu_mapping(&[(0x1000, 0x4000, 0x1000)]));
        iommu
            .add_external_mapping(
                0,
                Arc::new(DmaRecorder {
                    fail_unmap: true,
                    ..Default::default()
                }),
            )
            .unwrap();
        iommu.eject_endpoint(0);
        panic!("expected fatal eject");
    }

    fn run_unmap(
        virt_start: u64,
        virt_end: u64,
        mapping: &Arc<IommuMapping>,
        ext_mapping: &ExternalMappings,
    ) -> (Result<usize, Error>, u8) {
        let request = VirtioIommuReqUnmap {
            domain: 0,
            virt_start,
            virt_end,
            ..Default::default()
        };
        process_request(VIRTIO_IOMMU_T_UNMAP, request, mapping, ext_mapping)
    }

    fn remaining_iovas(mapping: &IommuMapping) -> Vec<u64> {
        mapping.domains.read().unwrap()[&0]
            .mappings
            .keys()
            .copied()
            .collect()
    }

    #[test]
    fn unmap_exact_single_mapping() {
        let mapping = Arc::new(iommu_mapping(&[
            (0x1000, 0x4000, 0x1000),
            (0x2000, 0x5000, 0x2000),
            (0x5000, 0x8000, 0x1000),
        ]));
        attach_test_endpoint(&mapping, 7, 0);
        let calls = Arc::new(Mutex::new(Vec::new()));
        let ext = BTreeMap::from([0, 7].map(|endpoint_id| {
            (
                endpoint_id,
                ExternalMapping::new(Arc::new(UnmapRecorder {
                    unmaps: Arc::clone(&calls),
                    endpoint_id,
                })),
            )
        }));

        let (len, status) = run_unmap(0x2000, 0x3fff, &mapping, &ext);
        assert_eq!(len.unwrap(), TAIL_LEN);
        assert_eq!(status, VIRTIO_IOMMU_S_OK);
        assert_eq!(remaining_iovas(&mapping), vec![0x1000, 0x5000]);
        mapping
            .translate_gva(0, 0x2000, 0x1000, AccessType::Read)
            .unwrap_err();
        assert_eq!(
            mapping
                .translate_gva(0, 0x1000, 0x1000, AccessType::Read)
                .unwrap(),
            0x4000
        );
        assert_eq!(
            mapping
                .translate_gva(0, 0x5000, 0x1000, AccessType::Read)
                .unwrap(),
            0x8000
        );
        assert_eq!(
            *calls.lock().unwrap(),
            vec![(0, 0x2000, 0x2000), (7, 0x2000, 0x2000)]
        );
    }

    #[test]
    fn unmap_covering_multiple_mappings() {
        let mapping = Arc::new(iommu_mapping(&[
            (0x1000, 0x4000, 0x1000),
            (0x2000, 0x5000, 0x1000),
            (0x4000, 0x6000, 0x1000),
            (0x6000, 0x7000, 0x1000),
        ]));
        let calls = Arc::new(Mutex::new(Vec::new()));
        let ext = BTreeMap::from([(
            0,
            ExternalMapping::new(Arc::new(UnmapRecorder {
                unmaps: Arc::clone(&calls),
                endpoint_id: 0,
            })),
        )]);

        let (len, status) = run_unmap(0x2000, 0x4fff, &mapping, &ext);
        assert_eq!(len.unwrap(), TAIL_LEN);
        assert_eq!(status, VIRTIO_IOMMU_S_OK);
        assert_eq!(remaining_iovas(&mapping), vec![0x1000, 0x6000]);
        assert_eq!(
            *calls.lock().unwrap(),
            vec![(0, 0x2000, 0x1000), (0, 0x4000, 0x1000)]
        );
    }

    #[test]
    fn unmap_only_removes_mappings_from_requested_domain() {
        let mapping = Arc::new(iommu_mapping(&[(0x1000, 0x4000, 0x1000)]));
        let other_domain = Domain::new(
            BTreeMap::from([(
                0x1000,
                Mapping {
                    gpa: 0x4000,
                    size: 0x2000,
                    flags: Mapping::unrestricted_flags(),
                },
            )]),
            false,
        );
        mapping.domains.write().unwrap().insert(1, other_domain);
        attach_test_endpoint(&mapping, 7, 1);
        let calls = Arc::new(Mutex::new(Vec::new()));
        let mut backends = ExternalMappings::new();
        for endpoint_id in [0, 7] {
            backends.insert(
                endpoint_id,
                ExternalMapping::new(Arc::new(UnmapRecorder {
                    unmaps: Arc::clone(&calls),
                    endpoint_id,
                })),
            );
        }

        let (len, status) = run_unmap(0x1000, 0x1fff, &mapping, &backends);
        len.unwrap();
        assert_eq!(status, VIRTIO_IOMMU_S_OK);
        assert_eq!(*calls.lock().unwrap(), vec![(0, 0x1000, 0x1000)]);
        assert_eq!(
            mapping.domains.read().unwrap()[&1].mappings[&0x1000].size,
            0x2000
        );
    }

    #[test]
    fn unmap_rejects_partial_overlap_without_side_effects() {
        // Two disjoint mappings: [0x2000, 0x3fff] and [0x5000, 0x6fff].
        let mapping = Arc::new(iommu_mapping(&[
            (0x2000, 0x4000, 0x2000),
            (0x5000, 0x8000, 0x2000),
        ]));
        let calls = Arc::new(Mutex::new(Vec::new()));
        let ext = BTreeMap::from([(
            0,
            ExternalMapping::new(Arc::new(UnmapRecorder {
                unmaps: Arc::clone(&calls),
                endpoint_id: 0,
            })),
        )]);

        for (virt_start, virt_end) in [
            (0x2000, 0x2fff), // first half of [0x2000, 0x3fff]
            (0x3000, 0x3fff), // second half of [0x2000, 0x3fff]
            (0x2400, 0x2bff), // strictly inside [0x2000, 0x3fff]
            (0x1000, 0x2fff), // overlaps start of [0x2000, 0x3fff]
            (0x3000, 0x4fff), // overlaps end of [0x2000, 0x3fff]
            (0x3fff, 0x4fff), /* 1-byte overlap at inclusive end of [0x2000,
                               * 0x3fff] */
            (0x4000, 0x5000), // 1-byte overlap at start of [0x5000, 0x6fff]
            (0x3000, 0x6fff), /* splits [0x2000, 0x3fff] while fully
                               * covering [0x5000, 0x6fff] */
            (0x2000, 0x5fff), /* fully covers [0x2000, 0x3fff] while
                               * splitting [0x5000, 0x6fff] */
            (0x3000, 0x5fff), // splits both mappings
        ] {
            let (len, status) = run_unmap(virt_start, virt_end, &mapping, &ext);
            assert_eq!(
                len.unwrap(),
                TAIL_LEN,
                "expected reply tail for [{virt_start:#x}, {virt_end:#x}]"
            );
            assert_eq!(status, VIRTIO_IOMMU_S_RANGE);
            assert_eq!(remaining_iovas(&mapping), vec![0x2000, 0x5000]);
            assert!(calls.lock().unwrap().is_empty());
        }
    }

    #[test]
    fn unmap_range_with_no_mappings_is_noop() {
        let mapping = Arc::new(iommu_mapping(&[
            (0x2000, 0x4000, 0x1000),
            (0x5000, 0x8000, 0x1000),
        ]));
        let calls = Arc::new(Mutex::new(Vec::new()));
        let ext = BTreeMap::from([(
            0,
            ExternalMapping::new(Arc::new(UnmapRecorder {
                unmaps: Arc::clone(&calls),
                endpoint_id: 0,
            })),
        )]);

        for (virt_start, virt_end) in [
            (0x0, 0xfff),     // before all mappings
            (0x1000, 0x1fff), // adjacent before 0x2000
            (0x3000, 0x4fff), /* hole between 0x2000..=0x2fff and
                               * 0x5000..=0x5fff */
            (0x6000, 0x6fff), // adjacent after 0x5000..=0x5fff
            (0x9000, 0x9fff), // after all mappings
        ] {
            let (len, status) = run_unmap(virt_start, virt_end, &mapping, &ext);
            assert_eq!(len.unwrap(), TAIL_LEN);
            assert_eq!(status, VIRTIO_IOMMU_S_OK);
            assert_eq!(remaining_iovas(&mapping), vec![0x2000, 0x5000]);
        }
        assert!(calls.lock().unwrap().is_empty());

        let empty = Arc::new(iommu_mapping(&[]));
        let (len, status) = run_unmap(0x0, 0xfff, &empty, &ext);
        assert_eq!(len.unwrap(), TAIL_LEN);
        assert_eq!(status, VIRTIO_IOMMU_S_OK);
        assert!(remaining_iovas(&empty).is_empty());
    }

    #[test]
    fn unmap_boundary_cases_at_zero_and_u64_max() {
        let last_page = u64::MAX - 0xfff;
        let mapping = Arc::new(iommu_mapping(&[
            (0x0, 0x4000, 0x1000),
            (last_page, 0x8000, 0x1000),
        ]));
        let ext = BTreeMap::new();

        // Full 64-bit range [0, u64::MAX] overflows size calculation ->
        // S_RANGE.
        let (len, status) = run_unmap(0, u64::MAX, &mapping, &ext);
        assert_eq!(len.unwrap(), TAIL_LEN);
        assert_eq!(status, VIRTIO_IOMMU_S_RANGE);

        // Reversed range virt_start > virt_end -> S_RANGE.
        let (len, status) = run_unmap(0x2000, 0x1000, &mapping, &ext);
        assert_eq!(len.unwrap(), TAIL_LEN);
        assert_eq!(status, VIRTIO_IOMMU_S_RANGE);

        // Partial overlaps at 0 and u64::MAX -> S_RANGE.
        for (virt_start, virt_end) in [
            (0x0, 0x7ff),
            (0x800, 0xfff),
            (last_page, u64::MAX - 0x800),
            (u64::MAX - 0x7ff, u64::MAX),
        ] {
            let (len, status) = run_unmap(virt_start, virt_end, &mapping, &ext);
            assert_eq!(len.unwrap(), TAIL_LEN);
            assert_eq!(status, VIRTIO_IOMMU_S_RANGE);
            assert_eq!(remaining_iovas(&mapping), vec![0x0, last_page]);
        }

        // Exact unmap at 0 succeeds and leaves last_page.
        let (len, status) = run_unmap(0x0, 0xfff, &mapping, &ext);
        assert_eq!(len.unwrap(), TAIL_LEN);
        assert_eq!(status, VIRTIO_IOMMU_S_OK);
        assert_eq!(remaining_iovas(&mapping), vec![last_page]);

        // Exact unmap at u64::MAX succeeds and leaves domain empty.
        let (len, status) = run_unmap(last_page, u64::MAX, &mapping, &ext);
        assert_eq!(len.unwrap(), TAIL_LEN);
        assert_eq!(status, VIRTIO_IOMMU_S_OK);
        assert!(remaining_iovas(&mapping).is_empty());
    }
}
