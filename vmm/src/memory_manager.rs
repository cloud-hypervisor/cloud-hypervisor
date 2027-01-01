// Copyright © 2019 Intel Corporation
//
// SPDX-License-Identifier: Apache-2.0
//

use std::cmp;
#[cfg(all(target_arch = "x86_64", feature = "guest_debug"))]
use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::collections::HashMap;
use std::ffi;
use std::fs::File;
use std::fs::OpenOptions;
use std::io::Seek;
use std::io::SeekFrom;
use std::io::{self};
use std::mem::MaybeUninit;
use std::mem::zeroed;
use std::num::NonZeroU32;
use std::num::NonZeroUsize;
use std::ops::BitAnd;
use std::ops::Deref;
use std::ops::Not;
use std::ops::Range;
use std::ops::Sub;
use std::os::fd::AsFd;
use std::os::fd::BorrowedFd;
use std::os::fd::OwnedFd;
use std::os::unix::io::AsRawFd;
use std::os::unix::io::FromRawFd;
use std::os::unix::io::RawFd;
use std::panic;
use std::path::Path;
use std::path::PathBuf;
use std::process;
use std::result;
use std::sync::Arc;
use std::sync::Barrier;
use std::sync::Mutex;
use std::sync::atomic::AtomicU32;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;
use std::sync::mpsc::Receiver;
use std::sync::mpsc::SyncSender;
use std::sync::mpsc::{self};
use std::thread;

use acpi_tables::Aml;
use acpi_tables::aml;
use arch::RegionType;
use arch::layout;
#[cfg(target_arch = "x86_64")]
use devices::ioapic;
use log::debug;
use log::error;
use log::info;
use log::trace;
use log::warn;
use serde::Deserialize;
use serde::Serialize;
use thiserror::Error;
use tracer::trace_scoped;
use virtio_devices::BlocksState;
use virtio_devices::mem::Error as VirtioMemError;
use virtio_devices::mem::MemState;
use virtio_devices::mem::VIRTIO_MEM_ALIGNMENT;
use virtio_devices::vhost_user::PostcopyHandler;
use virtio_devices::vhost_user::PostcopyRegion;
use vm_allocator::AddressAllocator;
#[cfg(target_arch = "x86_64")]
use vm_allocator::GsiApic;
use vm_allocator::GuestRegionError;
use vm_allocator::MemorySlotAllocator;
use vm_allocator::SystemAllocator;
use vm_allocator::page_size::get_page_size;
use vm_device::BusDevice;
use vm_memory::Address;
use vm_memory::Bytes;
use vm_memory::GuestAddress;
use vm_memory::GuestAddressSpace;
use vm_memory::GuestMemoryBackend;
use vm_memory::GuestMemoryError;
use vm_memory::GuestMemoryRegion;
use vm_memory::GuestRegionCollection;
use vm_memory::GuestUsize;
use vm_memory::MmapRegion;
use vm_memory::bitmap::AtomicBitmap;
use vm_memory::guest_memory::FileOffset;
use vm_memory::mmap::MmapRegionError;
use vm_migration::ComponentError;
use vm_migration::Migratable;
use vm_migration::Pausable;
use vm_migration::Snapshot;
use vm_migration::SnapshotData;
use vm_migration::Snapshottable;
use vm_migration::UffdError;
use vm_migration::protocol::MemoryRange;
use vm_migration::protocol::MemoryRangeTable;
use vm_migration::state_from_id;
use vmm_sys_util::eventfd::EventFd;

use crate::GuestMemory;
use crate::GuestRegion;
use crate::MEMORY_MANAGER_SNAPSHOT_ID;
use crate::config::MemoryRestoreMode;
use crate::config::SnapshotMode;
#[cfg(all(target_arch = "x86_64", feature = "guest_debug"))]
use crate::coredump::CoredumpMemoryRegion;
#[cfg(all(target_arch = "x86_64", feature = "guest_debug"))]
use crate::coredump::CoredumpMemoryRegions;
#[cfg(all(target_arch = "x86_64", feature = "guest_debug"))]
use crate::coredump::DumpState;
#[cfg(all(target_arch = "x86_64", feature = "guest_debug"))]
use crate::coredump::GuestDebuggableError;
use crate::guest_memory_delta::DeltaError;
use crate::guest_memory_delta::apply_memory_delta;
use crate::guest_memory_delta::write_memory_delta;
use crate::migration::SnapshotError;
use crate::migration::transport::SocketStream;
use crate::migration::url_to_path;
use crate::pagemap::PageMap;
use crate::prefault;
use crate::sparse::clone_file_range;
use crate::sparse::next_data_extent;
use crate::sparse::write_region_sparse;
use crate::uffd::FileUffdMemorySource;
use crate::uffd::SocketUffdMemorySource;
use crate::uffd::Uffd;
use crate::uffd::UffdHole;
use crate::uffd::UffdMemorySource;
use crate::uffd::UffdPage;
use crate::uffd::UffdRange;
use crate::uffd::{self};
use crate::userfaultfd;
use crate::vm_config::HotplugMethod;
use crate::vm_config::MemoryConfig;
use crate::vm_config::MemoryZoneConfig;
use crate::vm_config::MemoryZoneSnapshotPolicy;

struct UffdWorker {
    result_rx: Receiver<Result<(), io::Error>>,
    handle: thread::JoinHandle<()>,
    fault_socket_fd: Option<OwnedFd>,
}

struct UffdHandler {
    workers: Box<[UffdWorker]>,
    uffd_registry: Arc<UffdRegistry>,
}

struct UffdPages {
    // Per-range bitmap tracking which pages have been populated by the
    // on-demand fault handler. Lets the prefault cursor skip them without
    // doing a wasted file read + UFFDIO_COPY.
    served: Box<[AtomicBitmap]>,
    loading: Mutex<BTreeSet<UffdPage>>,
    // Next page to prefault, flattened across ranges
    prefault_cursor: AtomicU64,
    // Pages not served yet
    remaining: AtomicU64,
}

impl UffdPages {
    fn new(ranges: &[UffdRange]) -> Self {
        let served = ranges
            .iter()
            .map(|r| {
                AtomicBitmap::new(
                    r.length as usize,
                    NonZeroUsize::new(r.page_size as usize).unwrap(),
                )
            })
            .collect();
        UffdPages {
            served,
            loading: Mutex::new(BTreeSet::new()),
            prefault_cursor: AtomicU64::new(0),
            remaining: AtomicU64::new(
                ranges.iter().map(UffdRange::num_pages).sum(),
            ),
        }
    }

    fn complete_loading(&self, key: UffdPage, resolved: bool) {
        let mut loading = self.loading.lock().unwrap();

        if resolved {
            self.served[key.range_idx].set_bit(key.page_idx as usize);
            self.remaining.fetch_sub(1, Ordering::Relaxed);
        }

        loading.remove(&key);
    }
}

/// Userfaultfds sent to a UFFD handler.
pub(crate) struct UffdRegistry {
    uffds: Mutex<Vec<(String /* device identifier */, Arc<Uffd>)>>,
    added_uffd_evt: EventFd,
    stopped: EventFd,
    ranges: Box<[UffdRange]>,
    uffd_requires_minor_mode: bool,
}

impl UffdRegistry {
    fn is_stopped(&self) -> bool {
        let mut pollfd = libc::pollfd {
            fd: self.stopped.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: `pollfd` is valid for the one descriptor polled.
        unsafe { libc::poll(&mut pollfd, 1, 0) == 1 }
    }

    fn stop(&self) -> Result<(), io::Error> {
        let uffds = self.uffds.lock().unwrap();
        self.stopped.write(1)?;
        // uffd handlers are shutting down, so any new faults should be handled
        // by the kernel.
        for (_, uffd) in uffds.iter() {
            for range in uffd.ranges() {
                match uffd::unregister(uffd.fd(), range.host_addr, range.length)
                {
                    // The process is gone, (eg. a vhost-user backend that died)
                    Err(e) if e.raw_os_error() == Some(libc::ENOMEM) => {}
                    result => result?,
                }
            }
            for hole in uffd.holes() {
                match uffd::unregister(uffd.fd(), hole.host_addr, hole.length) {
                    Err(e) if e.raw_os_error() == Some(libc::ENOMEM) => {}
                    result => result?,
                }
            }
        }
        Ok(())
    }
}

impl PostcopyHandler for UffdRegistry {
    // vhost-user backends get their memory regions through SET_MEM_TABLE and/or
    // ADD_MEM_REG requests. These requests send to the backends memory regions,
    // not the memory ranges. These two differs: we can have multiple memory
    // ranges in a single memory region. In practice, this doesn't really happen
    // and one region = one range (with the exception of virio-mem). However,
    // there is nothing that enforces this and we need this assumption to hold,
    // as we keep track of the served pages per uffd ranges. So, we take a
    // defensive approach and design against this by creating a copy of the
    // memory ranges for each backends (with an updated host_addr that reflects
    // the backend VMA).
    //
    // Ideally, we would unregister any memory that's not within a range, as to
    // have the kernel handle these pages. These pages should be 0s (eg. the
    // guest plugged a virtio-mem block). However, we can't unregister them
    // directly, as we have no guarantees that the vhost-user backends actually
    // have registered the region with userfaultfd. So, instead, keep track of
    // the holes, and when a fault happen on them, we can then unregister them.
    fn register_uffd_regions(
        &self,
        id: &str,
        fd: OwnedFd,
        regions: &[PostcopyRegion],
    ) -> Result<(), io::Error> {
        let mut uffds = self.uffds.lock().unwrap();
        if self.is_stopped() {
            return Ok(());
        }

        let mut ranges = Vec::new();
        for range in self.ranges.iter() {
            let Some(region) = regions.iter().find(|region| {
                range.host_addr >= region.host_addr
                    && range.host_addr + range.length
                        <= region.host_addr + region.memory_size
            }) else {
                return Err(io::Error::other(format!(
                    "no region maps host range {:#x}-{:#x}",
                    range.host_addr,
                    range.host_addr + range.length
                )));
            };

            // Faults on `fd` are at the addresses where its process maps
            // guest memory, so translate the handler ranges to those
            let host_addr =
                region.backend_addr + (range.host_addr - region.host_addr);

            // Normally, the vhost user protocol has a postcopy dance, where the
            // backends gives us their uffd (that's already done at this point),
            // then they register the regions themselves. However, there are two
            // problems with that:
            // - The specs doesn't specify exactly when the backend should
            //   register such region.
            // - The specs doesn't have a way to communicate to the backend
            //   which UFFD mode to register.
            //
            // However, we need to have the backends register MINOR fault when
            // our memory backing requires it. Fortunately, we have a trick to
            // make that happen: when registering a region with UFFD, if it has
            // already been registered, only new modes are added, else it's a
            // noop. This means we can register the regions ourselves with
            // MISSING|MINOR, regardless of when the backend registers MISSING
            // mode.
            uffd::register(
                fd.as_fd(),
                host_addr,
                range.length,
                self.uffd_requires_minor_mode,
            )?;
            ranges.push(UffdRange {
                host_addr,
                ..range.clone()
            });
        }

        let mut holes = Vec::new();
        for region in regions {
            let end = region.backend_addr + region.memory_size;
            let mut start = region.backend_addr;
            for range in &ranges {
                let in_region = range.host_addr >= region.backend_addr
                    && range.host_addr < end;
                if !in_region {
                    continue;
                }
                if range.host_addr > start {
                    holes.push(UffdHole {
                        host_addr: start,
                        length: range.host_addr - start,
                    });
                }
                start = range.host_addr + range.length;
            }
            if start < end {
                holes.push(UffdHole {
                    host_addr: start,
                    length: end - start,
                });
            }
        }

        let uffd = Arc::new(Uffd::new(fd, ranges.into(), holes.into())?);
        if let Some(idx) = uffds.iter().position(|(uffd_id, _)| uffd_id == id) {
            // Its process remapped guest memory, as on a device reset
            uffds[idx].1 = uffd;
        } else {
            uffds.push((id.to_string(), uffd));
        }
        self.added_uffd_evt.write(1)
    }

    fn postcopy_done_event(&self) -> &EventFd {
        &self.stopped
    }
}

pub const MEMORY_MANAGER_ACPI_SIZE: usize = 0x18;

const DEFAULT_MEMORY_ZONE: &str = "mem0";

/// No vhost-user device can have it: users can't pick ids starting with "__".
const VMM_UFFD_ID: &str = "__vmm";

/// Filename used to store guest RAM in snapshot directories.
pub const SNAPSHOT_FILENAME: &str = "memory-ranges";
/// Filename used to store the changed guest pages in delta snapshot
/// directories.
pub const SNAPSHOT_DELTA_FILENAME: &str = "memory-ranges-delta";
// Unchanged pages allowed between private pages merged into one range
const PRIVATE_PAGES_MERGE_GAP: u64 = 8;

#[cfg(target_arch = "x86_64")]
const X86_64_IRQ_BASE: u32 = 5;

const HOTPLUG_COUNT: usize = 8;
const HOTPLUG_RAM_ALIGN_SIZE: u64 = 128 << 20;
// Gap needed to ensure regions are not contiguous in guest physical address
// space
const HOTPLUG_RAM_GAP_SIZE: u64 = 256 << 20;

// Memory policy constants
const MPOL_BIND: u32 = 2;
const MPOL_MF_STRICT: u32 = 1;
const MPOL_MF_MOVE: u32 = 1 << 1;

// Reserve 1 GiB for platform MMIO devices (e.g. ACPI control devices) and
// the emulated SMMUv3s with their Tegra241 CMDQVs, aligned on its size.
const PLATFORM_DEVICE_AREA_SIZE: u64 = 1 << 30;

// Older releases had an unaligned 1 MiB area at the top.
const LEGACY_PLATFORM_DEVICE_AREA_SIZE: u64 = 1 << 20;

fn legacy_platform_device_area_size() -> u64 {
    LEGACY_PLATFORM_DEVICE_AREA_SIZE
}

#[derive(Clone, Default, Serialize, Deserialize)]
struct HotPlugState {
    base: u64,
    length: u64,
    active: bool,
    inserting: bool,
    removing: bool,
}

pub struct VirtioMemZone {
    region: Arc<GuestRegion>,
    virtio_device: Option<Arc<Mutex<virtio_devices::Mem>>>,
    hotplugged_size: u64,
    hugepages: bool,
    blocks_state: Arc<Mutex<BlocksState>>,
}

impl VirtioMemZone {
    pub fn region(&self) -> &Arc<GuestRegion> {
        &self.region
    }
    pub fn set_virtio_device(
        &mut self,
        virtio_device: Arc<Mutex<virtio_devices::Mem>>,
    ) {
        self.virtio_device = Some(virtio_device);
    }
    pub fn hotplugged_size(&self) -> u64 {
        self.hotplugged_size
    }
    pub fn hugepages(&self) -> bool {
        self.hugepages
    }
    pub fn blocks_state(&self) -> &Arc<Mutex<BlocksState>> {
        &self.blocks_state
    }
    pub fn plugged_ranges(&self) -> MemoryRangeTable {
        self.blocks_state
            .lock()
            .unwrap()
            .memory_ranges(self.region.start_addr().raw_value(), true)
    }
}

pub struct MemoryZone {
    regions: Vec<Arc<GuestRegion>>,
    virtio_mem_zone: Option<VirtioMemZone>,
    shared: bool,
    hugepages: bool,
    backing_page_size: u64,
    mergeable: bool,
    snapshot_policy: MemoryZoneSnapshotPolicy,
}

impl MemoryZone {
    fn new(
        shared: bool,
        hugepages: bool,
        backing_page_size: u64,
        mergeable: bool,
        snapshot_policy: MemoryZoneSnapshotPolicy,
    ) -> Self {
        Self {
            regions: Vec::new(),
            virtio_mem_zone: None,
            shared,
            hugepages,
            backing_page_size,
            mergeable,
            snapshot_policy,
        }
    }

    pub fn regions(&self) -> &Vec<Arc<GuestRegion>> {
        &self.regions
    }
    pub fn virtio_mem_zone(&self) -> &Option<VirtioMemZone> {
        &self.virtio_mem_zone
    }
    pub fn virtio_mem_zone_mut(&mut self) -> Option<&mut VirtioMemZone> {
        self.virtio_mem_zone.as_mut()
    }

    fn backing_page_size_for_gpa(&self, gpa: u64) -> Option<u64> {
        if self.regions.iter().any(|region| {
            let start = region.start_addr().raw_value();
            gpa >= start && gpa < start + region.len()
        }) {
            return Some(self.backing_page_size);
        }

        self.virtio_mem_zone.as_ref().and_then(|virtio_mem_zone| {
            let start = virtio_mem_zone.region.start_addr().raw_value();
            (gpa >= start && gpa < start + virtio_mem_zone.region.len())
                .then_some(self.backing_page_size)
        })
    }
}

pub type MemoryZones = HashMap<String, MemoryZone>;

struct GuestRamRegion {
    region: Arc<GuestRegion>,
    zone_id: String,
    virtio_mem: bool,
}

#[derive(Clone, Serialize, Deserialize)]
struct GuestRamRegionState {
    slot: u32,
    gpa: u64,
    size: u64,
    zone_id: String,
    virtio_mem: bool,
    file_offset: u64,
}

impl From<&GuestRamRegion> for GuestRamRegionState {
    fn from(guest_ram_region: &GuestRamRegion) -> Self {
        let region = &guest_ram_region.region;
        Self {
            slot: region.slot().unwrap(),
            gpa: region.start_addr().raw_value(),
            size: region.len(),
            file_offset: region.file_offset().map_or(0, |f| f.start()),
            zone_id: guest_ram_region.zone_id.clone(),
            virtio_mem: guest_ram_region.virtio_mem,
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct ArchMemRegion {
    base: u64,
    size: usize,
    r_type: RegionType,
}

// Reserved ranges as (base, end), ascending.
fn reserved_spans(regions: &[ArchMemRegion]) -> Vec<(u64, u64)> {
    let mut spans: Vec<(u64, u64)> = regions
        .iter()
        .filter(|r| r.r_type == RegionType::Reserved)
        .map(|r| (r.base, r.base + r.size as u64))
        .collect();
    spans.sort_unstable();
    spans
}

// Moves base above any reserved range that a span of size would cross.
fn base_clear_of_reserved(
    regions: &[ArchMemRegion],
    base: u64,
    size: u64,
) -> u64 {
    let mut base = base;
    for (r_base, r_end) in reserved_spans(regions) {
        if base < r_end && r_base < base + size {
            base = r_end;
        }
    }
    base
}

// A hotplugged RAM region that would overlap a reserved range is placed after
// it, so the window must extend size bytes past any reserved range it crosses.
fn size_clear_of_reserved(
    regions: &[ArchMemRegion],
    base: u64,
    size: u64,
) -> Result<u64, Error> {
    let mut end = base.checked_add(size).ok_or(Error::GuestAddressOverFlow)?;
    for (r_base, r_end) in reserved_spans(regions) {
        if base < r_end && r_base < end {
            end = r_end.checked_add(size).ok_or(Error::GuestAddressOverFlow)?;
        }
    }
    Ok(end - base)
}

// The snapshot memory file a copy-on-write restore mapped guest RAM from.
struct CowSource {
    file: File,
    ranges: MemoryRangeTable,
    pagemap: PageMap,
}

pub struct MemoryManager {
    boot_regions: Vec<Arc<GuestRegion>>,
    guest_memory: GuestMemory,
    next_memory_slot: Arc<AtomicU32>,
    memory_slot_allocator: Arc<MemorySlotAllocator>,
    start_of_device_area: GuestAddress,
    end_of_device_area: GuestAddress,
    platform_device_area_size: u64,
    end_of_ram_area: GuestAddress,
    pub vm: Arc<dyn hypervisor::Vm>,
    hotplug_slots: Vec<HotPlugState>,
    selected_slot: usize,
    mergeable: bool,
    allocator: Arc<Mutex<SystemAllocator>>,
    hotplug_method: HotplugMethod,
    boot_ram: u64,
    current_ram: u64,
    hotplug_size: u64,
    next_hotplug_slot: usize,
    shared: bool,
    hugepages: bool,
    hugepage_size: Option<u64>,
    prefault: bool,
    reserve: Option<bool>,
    thp: bool,
    user_provided_zones: bool,
    snapshot_memory_ranges: MemoryRangeTable,
    cow_source: Option<CowSource>,
    memory_zones: MemoryZones,
    log_dirty: bool, // Enable dirty logging for created RAM regions
    arch_mem_regions: Vec<ArchMemRegion>,
    ram_allocator: AddressAllocator,
    dynamic: bool,

    guest_ram_regions: Vec<GuestRamRegion>,
    uffd_handler: Option<UffdHandler>,

    pub acpi_address: Option<GuestAddress>,
    #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
    uefi_flash: Option<GuestRegion>,
}

#[derive(Error, Debug)]
pub enum MemoryConfigError {
    #[error("Memory zones require --memory size=0")]
    ZonesWithNonZeroSize,

    #[error(
        "The hotplugged_size {hotplugged_size:#x} exceeds the hotplug_size {hotplug_size:#x}"
    )]
    HotpluggedSizeExceedsHotplugSize {
        hotplugged_size: u64,
        hotplug_size: u64,
    },

    #[error("Setting hotplugged_size requires hotplug_size")]
    HotpluggedSizeWithoutHotplugSize,

    #[error(
        "Setting hotplugged_size requires --memory hotplug_method=virtio-mem"
    )]
    HotpluggedSizeWithAcpiHotplug,
}

#[derive(Error, Debug)]
pub enum Error {
    /// Failed to create shared file.
    #[error("Failed to create shared file")]
    SharedFileCreate(#[source] io::Error),

    /// Failed to open the user provided memory backing file.
    #[error("Failed to open memory backing file {path:?}")]
    OpenBackingFile {
        path: PathBuf,
        #[source]
        source: io::Error,
    },

    /// Failed to set shared file length.
    #[error("Failed to set shared file length")]
    SharedFileSetLen(#[source] io::Error),

    /// Failed to seal shared file.
    #[error("Failed to seal shared file")]
    SharedFileSeal(#[source] io::Error),

    /// Guest region collection error
    #[error("Guest region collection error")]
    GuestRegionCollection(#[source] vm_memory::GuestRegionCollectionError),

    /// Failed to allocate a memory range.
    #[error("Failed to allocate a memory range")]
    MemoryRangeAllocation,

    /// Error from region creation
    #[error("Error from region creation")]
    GuestMemoryRegion(#[source] MmapRegionError),

    #[error("Cannot hotplug RAM during on-demand restore")]
    HotplugDuringRestore,

    /// No ACPI slot available
    #[error("No ACPI slot available")]
    NoSlotAvailable,

    /// Not enough space in the hotplug RAM region
    #[error("Not enough space in the hotplug RAM region: {0} exceeds {1}")]
    InsufficientHotplugRam(u64, u64),

    /// The requested hotplug memory addition is not a valid size
    #[error("The requested hotplug memory addition is not a valid size")]
    InvalidSize,

    /// Failed to register a guest region.
    #[error("Failed to register a guest region")]
    RegisterGuestRegion(#[source] GuestRegionError),

    /// Failed to EventFd.
    #[error("Failed to EventFd")]
    EventFdFail(#[source] io::Error),

    /// Failed to virtio-mem resize
    #[error("Failed to virtio-mem resize")]
    VirtioMemResizeFail(#[source] VirtioMemError),

    /// Cannot restore VM
    #[error("Cannot restore VM")]
    Restore(#[source] ComponentError),

    /// On-demand restore of the guest memory failed
    #[error("On-demand restore failed")]
    OnDemandRestore(#[source] UffdError),

    /// Cannot restore VM because source URL is missing
    #[error("Cannot restore VM because source URL is missing")]
    RestoreMissingSourceUrl,

    /// Cannot create the system allocator
    #[error("Cannot create the system allocator")]
    CreateSystemAllocator,

    /// No memory zones found.
    #[error("No memory zones found")]
    MissingMemoryZones,

    /// Memory configuration is not valid.
    #[error("Invalid memory configuration")]
    InvalidMemoryParameters(#[source] MemoryConfigError),

    /// Memory zone configuration is not valid.
    #[error("Invalid memory zone {zone}")]
    InvalidMemoryZoneParameters {
        zone: String,
        #[source]
        source: MemoryConfigError,
    },

    /// Memory backing path is not valid UTF-8.
    #[error("Memory backing path {0:?} is not valid UTF-8")]
    NonUtf8MemoryPath(PathBuf),

    /// No boot memory region exists to place hotplugged memory after.
    #[error("No boot memory region found")]
    MissingBootRegion,

    /// Memory backing path contains an interior NUL byte.
    #[error("Memory backing path contains an interior NUL byte")]
    InvalidMemoryPath(#[source] ffi::NulError),

    /// Forbidden operation. Impossible to resize guest memory if it is
    /// backed by user defined memory regions.
    #[error(
        "Guest memory made of memory zones can only be resized per zone with resize-zone"
    )]
    InvalidResizeWithMemoryZones,

    /// Forbidden operation. Impossible to resize guest memory below the boot
    /// RAM as it is not removable with virtio-mem.
    #[error("Invalid resize request: desired_size = {0} below boot size = {1}")]
    InvalidResizeBelowBootSize(u64, u64),

    /// It's invalid to try applying a NUMA policy to a memory zone that is
    /// memory mapped with MAP_SHARED.
    #[error(
        "Invalid to try applying a NUMA policy to a memory zone that is memory mapped with MAP_SHARED"
    )]
    InvalidSharedMemoryZoneWithHostNuma,

    /// Failed applying NUMA memory policy.
    #[error("Failed applying NUMA memory policy for host node {node}")]
    ApplyNumaPolicy {
        node: u32,
        #[source]
        source: io::Error,
    },

    /// Memory zone identifier is not unique.
    #[error("Memory zone identifier {0} is not unique")]
    DuplicateZoneId(String),

    /// No virtio-mem resizing handler found.
    #[error("Memory zone {0} cannot be resized without hotplug_size")]
    MissingVirtioMemHandler(String),

    /// Unknown memory zone.
    #[error("Unknown memory zone {0}")]
    UnknownMemoryZone(String),

    /// Invalid size for resizing. Can be anything except 0.
    #[error("The hotplug_size of memory zone {0} must be greater than 0")]
    InvalidHotplugSize(String),

    /// Invalid hotplug method associated with memory zones resizing capability.
    #[error(
        "Memory zone {0} sets hotplug_size, which requires --memory hotplug_method=virtio-mem"
    )]
    InvalidHotplugMethodWithMemoryZones(String),

    /// Could not find specified memory zone identifier from hash map.
    #[error("Could not find specified memory zone identifier from hash map")]
    MissingZoneIdentifier,

    /// Resizing a memory zone failed because no zones are defined.
    #[error("No memory zones are defined")]
    ResizeZone,

    /// Guest address overflow
    #[error("Guest address overflow")]
    GuestAddressOverFlow,

    /// Error opening snapshot file
    #[error("Error opening snapshot file {path:?}")]
    SnapshotOpen {
        path: PathBuf,
        #[source]
        source: io::Error,
    },

    /// Error reading from snapshot file
    #[error("Error reading from snapshot file")]
    SnapshotRead(#[source] io::Error),

    /// Invalid memory delta file
    #[error("Invalid memory delta file")]
    InvalidSnapshotDeltaFile(#[source] DeltaError),

    /// Delta snapshot with on-demand restore
    #[error(
        "A delta snapshot cannot be restored with an on-demand memory_restore_mode"
    )]
    InvalidSnapshotDeltaRestoreMode,

    /// Missing base of a delta snapshot
    #[error(
        "Delta snapshot has no base: the caller must provide {0:?} before the restore"
    )]
    MissingSnapshotDeltaBase(PathBuf),

    // Error copying snapshot into region
    #[error("Error copying snapshot into region")]
    SnapshotCopy(#[source] GuestMemoryError),

    /// Error mapping snapshot file over guest RAM
    #[error("Error mapping snapshot file over guest RAM")]
    SnapshotMmap(#[source] io::Error),

    /// Failed to allocate MMIO address
    #[error("Failed to allocate MMIO address")]
    AllocateMmioAddress,

    #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
    /// Failed to create UEFI flash
    #[error("Failed to create UEFI flash")]
    CreateUefiFlash(#[source] GuestRegionError),

    /// Using a directory as a backing file for memory is not supported
    #[error(
        "Using directory {0:?} as a backing file for memory is not supported"
    )]
    DirectoryAsBackingFileForMemory(PathBuf),

    /// Failed to stat filesystem
    #[error("Failed to stat filesystem of {path:?}")]
    GetFileSystemBlockSize {
        path: PathBuf,
        #[source]
        source: io::Error,
    },

    /// Memory size is misaligned with default page size or its hugepage size
    #[error(
        "Size {size:#x} of memory zone {id} is not aligned to the page or hugepage size {alignment:#x}"
    )]
    MisalignedMemorySize {
        id: String,
        size: u64,
        alignment: u64,
    },

    /// Failed to prefault memory
    #[error("Failed to prefault memory")]
    PrefaultMemory(#[source] io::Error),

    #[error("The VM was not restored with memory_restore_mode=copyonwrite")]
    SnapshotDeltaWithoutCowRestore,

    #[error("The guest memory layout changed since the restore")]
    SnapshotDeltaLayoutChanged,

    #[error("Delta snapshot without a copy-on-write restore source")]
    SnapshotDeltaWithoutCowSource,

    #[error("Error creating memory snapshot file {path:?}")]
    SnapshotCreate {
        path: PathBuf,
        #[source]
        source: io::Error,
    },

    #[error("Error writing sparse memory snapshot region")]
    SnapshotWriteSparse(#[source] io::Error),

    #[error("Error seeking memory snapshot file")]
    SnapshotSeek(#[source] io::Error),

    #[error("Error writing memory snapshot region")]
    SnapshotWrite(#[source] GuestMemoryError),

    #[error("Error locating guest memory range")]
    LocateGuestRange(#[source] GuestMemoryError),

    #[error("Error reading the pagemap")]
    ReadPagemap(#[source] io::Error),

    #[error("Error writing memory delta file")]
    SnapshotWriteDelta(#[source] DeltaError),

    #[error("Error reading the memory manager snapshot data")]
    SnapshotData(#[source] ComponentError),

    #[error("Invalid restore source")]
    RestoreSource(#[source] SnapshotError),

    #[error("Error starting dirty log at {address:#x}")]
    StartDirtyLog {
        address: u64,
        #[source]
        source: hypervisor::HypervisorVmError,
    },

    #[error("Error stopping dirty log at {address:#x}")]
    StopDirtyLog {
        address: u64,
        #[source]
        source: hypervisor::HypervisorVmError,
    },

    #[error("Error getting VM dirty log")]
    GetDirtyLog(#[source] hypervisor::HypervisorVmError),
}

impl From<UffdError> for Error {
    fn from(e: UffdError) -> Self {
        Error::OnDemandRestore(e)
    }
}

const ENABLE_FLAG: usize = 0;
const INSERTING_FLAG: usize = 1;
const REMOVING_FLAG: usize = 2;
const EJECT_FLAG: usize = 3;

const BASE_OFFSET_LOW: u64 = 0;
const BASE_OFFSET_HIGH: u64 = 0x4;
const LENGTH_OFFSET_LOW: u64 = 0x8;
const LENGTH_OFFSET_HIGH: u64 = 0xC;
const STATUS_OFFSET: u64 = 0x14;
const SELECTION_OFFSET: u64 = 0;

// The MMIO address space size is subtracted with 64k. This is done for the
// following reasons:
//  - Reduce the addressable space size by at least 4k to workaround a Linux bug
//    when the VMM allocates devices at the end of the addressable space
//  - Windows requires the addressable space size to be 64k aligned
fn mmio_address_space_size(phys_bits: u8) -> u64 {
    (1 << phys_bits) - (1 << 16)
}

// The `statfs` function can get information of hugetlbfs, and the hugepage size
// is in the `f_bsize` field.
//
// See: https://github.com/torvalds/linux/blob/v6.3/fs/hugetlbfs/inode.c#L1169
fn statfs_get_bsize(path: &str) -> Result<u64, Error> {
    let c_path = ffi::CString::new(path).map_err(Error::InvalidMemoryPath)?;
    let mut buf = MaybeUninit::<libc::statfs>::uninit();

    // SAFETY: FFI call with a valid path and buffer
    let ret = unsafe { libc::statfs(c_path.as_ptr(), buf.as_mut_ptr()) };
    if ret != 0 {
        let source = io::Error::last_os_error();
        return Err(Error::GetFileSystemBlockSize {
            path: PathBuf::from(path),
            source,
        });
    }

    // SAFETY: `buf` is valid at this point
    // Because this value is always positive, just convert it directly.
    // Note that the `f_bsize` is `i64` in glibc and `u64` in musl, using `as
    // u64` will be warned by `clippy` on musl target.  To avoid the
    // warning, there should be `as _` instead of `as u64`.
    let bsize = unsafe { (*buf.as_ptr()).f_bsize } as _;
    Ok(bsize)
}

fn memory_zone_get_align_size(zone: &MemoryZoneConfig) -> Result<u64, Error> {
    let page_size = get_page_size();

    // There is no backend file and the `hugepages` is disabled, just use system
    // page size.
    if zone.file.is_none() && !zone.hugepages {
        return Ok(page_size);
    }

    // The `hugepages` is enabled and the `hugepage_size` is specified, just use
    // it directly.
    if let Some(hugepage_size) = zone.hugepage_size
        && zone.hugepages
    {
        return Ok(hugepage_size);
    }

    // There are two scenarios here:
    //  - `hugepages` is enabled but `hugepage_size` is not specified: Call
    //    `statfs` for `/dev/hugepages` for getting the default size of hugepage
    //  - The backing file is specified: Call `statfs` for the file and get its
    //    `f_bsize`.  If the value is larger than the page size of normal page,
    //    just use the `f_bsize` because the file is in a hugetlbfs.  If the
    //    value is less than or equal to the page size, just use the page size.
    let path = zone.file.as_ref().map_or(Ok("/dev/hugepages"), |pathbuf| {
        pathbuf
            .to_str()
            .ok_or_else(|| Error::NonUtf8MemoryPath(pathbuf.clone()))
    })?;

    let align_size = cmp::max(page_size, statfs_get_bsize(path)?);

    Ok(align_size)
}

#[inline]
fn align_down<T>(val: T, align: T) -> T
where
    T: BitAnd<Output = T> + Not<Output = T> + Sub<Output = T> + From<u8>,
{
    val & !(align - 1u8.into())
}

#[inline]
pub(crate) fn is_aligned<T>(val: T, align: T) -> bool
where
    T: BitAnd<Output = T> + Sub<Output = T> + From<u8> + PartialEq,
{
    (val & (align - 1u8.into())) == 0u8.into()
}

impl BusDevice for MemoryManager {
    fn read(&mut self, _base: u64, offset: u64, data: &mut [u8]) {
        if self.selected_slot < self.hotplug_slots.len() {
            let state = &self.hotplug_slots[self.selected_slot];
            if matches!(
                offset,
                BASE_OFFSET_LOW
                    | BASE_OFFSET_HIGH
                    | LENGTH_OFFSET_LOW
                    | LENGTH_OFFSET_HIGH
            ) && data.len() != 4
            {
                warn!(
                    "Invalid sized read ({}) of memory manager register {offset:#x}",
                    data.len()
                );
                return;
            }
            match offset {
                BASE_OFFSET_LOW => {
                    data.copy_from_slice(&state.base.to_le_bytes()[..4]);
                }
                BASE_OFFSET_HIGH => {
                    data.copy_from_slice(&state.base.to_le_bytes()[4..]);
                }
                LENGTH_OFFSET_LOW => {
                    data.copy_from_slice(&state.length.to_le_bytes()[..4]);
                }
                LENGTH_OFFSET_HIGH => {
                    data.copy_from_slice(&state.length.to_le_bytes()[4..]);
                }
                STATUS_OFFSET => {
                    if state.active {
                        data[0] |= 1 << ENABLE_FLAG;
                    }
                    if state.inserting {
                        data[0] |= 1 << INSERTING_FLAG;
                    }
                    if state.removing {
                        data[0] |= 1 << REMOVING_FLAG;
                    }
                }
                _ => {
                    debug!(
                        "Unexpected offset for accessing memory manager device: {offset:#x}"
                    );
                }
            }
        } else {
            warn!("Out of range memory slot: {}", self.selected_slot);
        }
    }

    fn write(
        &mut self,
        _base: u64,
        offset: u64,
        data: &[u8],
    ) -> Option<Arc<Barrier>> {
        match offset {
            SELECTION_OFFSET => {
                self.selected_slot = usize::from(data[0]);
            }
            STATUS_OFFSET => {
                if self.selected_slot < self.hotplug_slots.len() {
                    let state = &mut self.hotplug_slots[self.selected_slot];
                    // The ACPI code writes back a 1 to acknowledge the
                    // insertion
                    if (data[0] & (1 << INSERTING_FLAG) == 1 << INSERTING_FLAG)
                        && state.inserting
                    {
                        state.inserting = false;
                    }
                    // Ditto for removal
                    if (data[0] & (1 << REMOVING_FLAG) == 1 << REMOVING_FLAG)
                        && state.removing
                    {
                        state.removing = false;
                    }
                    // Trigger removal of "DIMM"
                    if data[0] & (1 << EJECT_FLAG) == 1 << EJECT_FLAG {
                        warn!("Ejection of memory not currently supported");
                    }
                } else {
                    warn!("Out of range memory slot: {}", self.selected_slot);
                }
            }
            _ => {
                debug!(
                    "Unexpected offset for accessing memory manager device: {offset:#x}"
                );
            }
        }
        None
    }
}

/// Memory range policy.
#[derive(Clone, Copy)]
pub enum MemoryRangePolicy {
    /// Send every region in full.
    Full,
    /// Send every region in full, except those already persisted through a
    /// shared, hardlinked backing file or configured with
    /// `MemoryZoneSnapshotPolicy::Skip`.
    SkipPersisted,
    /// Send only the populated ranges of each region, skipping holes.
    Sparse,
}

impl MemoryManager {
    /// Creates all memory regions based on the available RAM ranges defined
    /// by `ram_regions`, and based on the description of the memory zones.
    /// In practice, this function can perform multiple memory mappings of the
    /// same backing file if there's a hole in the address space between two
    /// RAM ranges.
    ///
    /// One example might be ram_regions containing 2 regions (0-3G and 4G-6G)
    /// and zones containing two zones (size 1G and size 4G).
    ///
    /// This function will create 3 resulting memory regions:
    /// - First one mapping entirely the first memory zone on 0-1G range
    /// - Second one mapping partially the second memory zone on 1G-3G range
    /// - Third one mapping partially the second memory zone on 4G-6G range
    ///
    /// Also, all memory regions are page-size aligned (e.g. their sizes must
    /// be multiple of page-size), which may leave an additional hole in the
    /// address space when hugepage is used.
    fn create_memory_regions_from_zones(
        ram_regions: &[(GuestAddress, usize)],
        zones: &[MemoryZoneConfig],
        thp: bool,
        vm: &Arc<dyn hypervisor::Vm>,
        slot_allocator: &Arc<MemorySlotAllocator>,
        log_dirty: bool,
    ) -> Result<(Vec<Arc<GuestRegion>>, MemoryZones), Error> {
        let mut zone_iter = zones.iter();
        let mut mem_regions = Vec::new();
        let mut zone = zone_iter.next().ok_or(Error::MissingMemoryZones)?;
        let mut zone_align_size = memory_zone_get_align_size(zone)?;
        let mut zone_offset = 0u64;
        let mut memory_zones = HashMap::new();

        if !is_aligned(zone.size, zone_align_size) {
            return Err(Error::MisalignedMemorySize {
                id: zone.id.clone(),
                size: zone.size,
                alignment: zone_align_size,
            });
        }

        // Add zone id to the list of memory zones.
        memory_zones.insert(
            zone.id.clone(),
            MemoryZone::new(
                zone.shared,
                zone.hugepages,
                zone_align_size,
                zone.mergeable,
                zone.snapshot_policy,
            ),
        );

        for ram_region in ram_regions.iter() {
            let mut ram_region_offset = 0;
            let mut exit = false;

            loop {
                let mut ram_region_consumed = false;
                let mut pull_next_zone = false;

                let ram_region_available_size = align_down(
                    ram_region.1 as u64 - ram_region_offset,
                    zone_align_size,
                );
                if ram_region_available_size == 0 {
                    break;
                }
                let zone_sub_size = zone.size - zone_offset;

                let file_offset = zone_offset;
                let region_start = ram_region
                    .0
                    .checked_add(ram_region_offset)
                    .ok_or(Error::GuestAddressOverFlow)?;
                let region_size = if zone_sub_size <= ram_region_available_size
                {
                    if zone_sub_size == ram_region_available_size {
                        ram_region_consumed = true;
                    }

                    ram_region_offset += zone_sub_size;
                    pull_next_zone = true;

                    zone_sub_size
                } else {
                    zone_offset += ram_region_available_size;
                    ram_region_consumed = true;

                    ram_region_available_size
                };

                info!(
                    "create ram region for zone {}, region_start: {:#x}, region_size: {:#x}",
                    zone.id,
                    region_start.raw_value(),
                    region_size
                );
                let region = MemoryManager::create_ram_region(
                    &zone.file,
                    file_offset,
                    region_start,
                    region_size as usize,
                    zone.reserve.unwrap_or(zone.hugepages),
                    zone.shared,
                    zone.hugepages,
                    zone.hugepage_size,
                    zone.host_numa_node,
                    None,
                    thp,
                    Arc::clone(vm),
                    Arc::clone(slot_allocator),
                    zone.mergeable,
                    log_dirty,
                    hypervisor::MemoryVisibility::Private,
                )?;

                // Add region to the list of regions associated with the
                // current memory zone.
                if let Some(memory_zone) = memory_zones.get_mut(&zone.id) {
                    memory_zone.regions.push(Arc::clone(&region));
                }

                mem_regions.push(region);

                if pull_next_zone {
                    // Get the next zone and reset the offset.
                    zone_offset = 0;
                    if let Some(z) = zone_iter.next() {
                        zone = z;
                    } else {
                        exit = true;
                        break;
                    }
                    zone_align_size = memory_zone_get_align_size(zone)?;
                    if !is_aligned(zone.size, zone_align_size) {
                        return Err(Error::MisalignedMemorySize {
                            id: zone.id.clone(),
                            size: zone.size,
                            alignment: zone_align_size,
                        });
                    }

                    // Check if zone id already exist. In case it does, throw
                    // an error as we need unique identifiers. Otherwise, add
                    // the new zone id to the list of memory zones.
                    if memory_zones.contains_key(&zone.id) {
                        return Err(Error::DuplicateZoneId(zone.id.clone()));
                    }
                    memory_zones.insert(
                        zone.id.clone(),
                        MemoryZone::new(
                            zone.shared,
                            zone.hugepages,
                            zone_align_size,
                            zone.mergeable,
                            zone.snapshot_policy,
                        ),
                    );
                }

                if ram_region_consumed {
                    break;
                }
            }

            if exit {
                break;
            }
        }

        Ok((mem_regions, memory_zones))
    }

    fn prefault_regions_from_zones(
        zones: &[MemoryZoneConfig],
        memory_zones: &MemoryZones,
        restore_prefault: Option<bool>,
        device_snapshot: Option<&Snapshot>,
    ) -> Result<Vec<prefault::PrefaultRegion>, Error> {
        let mut prefault_regions = Vec::new();
        for zone in zones {
            if !restore_prefault.unwrap_or(zone.prefault) {
                continue;
            }
            let Some(memory_zone) = memory_zones.get(&zone.id) else {
                continue;
            };

            let page_size = Self::get_prefault_align_size(
                &zone.file,
                zone.hugepages,
                zone.hugepage_size,
            )? as usize;
            for region in &memory_zone.regions {
                prefault_regions.push(prefault::PrefaultRegion {
                    addr: region.as_ptr() as usize,
                    size: region.len() as usize,
                    page_size,
                    host_numa_node: zone.host_numa_node,
                });
            }

            if let Some(virtio_mem_zone) = &memory_zone.virtio_mem_zone {
                let page_size = Self::get_prefault_align_size(
                    &None,
                    zone.hugepages,
                    zone.hugepage_size,
                )?;
                let region = &virtio_mem_zone.region;
                if restore_prefault.is_some() {
                    let Some(state) =
                        state_from_id::<MemState>(device_snapshot, &zone.id)
                            .map_err(Error::Restore)?
                    else {
                        continue;
                    };

                    // Multiple virtio-mem blocks can share a backing hugepage.
                    let region_end = align_down(region.len(), page_size);
                    let mut ranges: Vec<Range<u64>> = Vec::new();
                    for range in
                        state.blocks_state.memory_ranges(0, true).ranges()
                    {
                        let start = align_down(range.gpa, page_size);
                        let end = (range.gpa + range.length)
                            .next_multiple_of(page_size)
                            .min(region_end);
                        if start >= end {
                            continue;
                        }
                        if let Some(prev) = ranges.last_mut()
                            && start <= prev.end
                        {
                            prev.end = end;
                        } else {
                            ranges.push(start..end);
                        }
                    }
                    for range in ranges {
                        prefault_regions.push(prefault::PrefaultRegion {
                            addr: region.as_ptr() as usize
                                + range.start as usize,
                            size: (range.end - range.start) as usize,
                            page_size: page_size as usize,
                            host_numa_node: zone.host_numa_node,
                        });
                    }
                } else {
                    prefault_regions.push(prefault::PrefaultRegion {
                        addr: region.as_ptr() as usize,
                        size: region.len() as usize,
                        page_size: page_size as usize,
                        host_numa_node: zone.host_numa_node,
                    });
                }
            }
        }
        Ok(prefault_regions)
    }

    fn boot_regions(
        zones: &MemoryZones,
    ) -> Result<Vec<Arc<GuestRegion>>, Error> {
        let mut regions: Vec<_> = zones
            .values()
            .flat_map(|zone| &zone.regions)
            .cloned()
            .collect();
        if regions.is_empty() {
            return Err(Error::GuestRegionCollection(
                vm_memory::GuestRegionCollectionError::NoMemoryRegion,
            ));
        }
        regions.sort_unstable_by_key(|region| region.start_addr());
        Ok(regions)
    }

    // Restore both GuestMemoryBackend regions along with MemoryZone zones.
    fn restore_memory_regions_and_zones(
        guest_ram_region_states: &[GuestRamRegionState],
        zones_config: &[MemoryZoneConfig],
        mut existing_memory_files: HashMap<u32, File>,
        thp: bool,
        vm: &Arc<dyn hypervisor::Vm>,
        slot_allocator: &Arc<MemorySlotAllocator>,
        log_dirty: bool,
    ) -> Result<(Vec<Arc<GuestRegion>>, MemoryZones), Error> {
        let mut memory_regions = Vec::new();
        let mut memory_zones = HashMap::new();

        for zone_config in zones_config {
            let zone_page_size = memory_zone_get_align_size(zone_config)?;
            memory_zones.insert(
                zone_config.id.clone(),
                MemoryZone::new(
                    zone_config.shared,
                    zone_config.hugepages,
                    zone_page_size,
                    zone_config.mergeable,
                    zone_config.snapshot_policy,
                ),
            );
        }

        for state in guest_ram_region_states {
            for zone_config in zones_config {
                if state.zone_id == zone_config.id {
                    let region = MemoryManager::create_ram_region(
                        if state.virtio_mem {
                            &None
                        } else {
                            &zone_config.file
                        },
                        state.file_offset,
                        GuestAddress(state.gpa),
                        state.size as usize,
                        zone_config.reserve.unwrap_or(zone_config.hugepages),
                        zone_config.shared,
                        zone_config.hugepages,
                        zone_config.hugepage_size,
                        zone_config.host_numa_node,
                        existing_memory_files.remove(&state.slot),
                        thp,
                        Arc::clone(vm),
                        Arc::clone(slot_allocator),
                        zone_config.mergeable,
                        log_dirty,
                        hypervisor::MemoryVisibility::Private,
                    )?;
                    memory_regions.push(Arc::clone(&region));
                    if let Some(memory_zone) =
                        memory_zones.get_mut(&state.zone_id)
                    {
                        if state.virtio_mem {
                            let hotplugged_size =
                                zone_config.hotplugged_size.unwrap_or(0);
                            let region_size = region.len();
                            memory_zone.virtio_mem_zone = Some(VirtioMemZone {
                                region,
                                virtio_device: None,
                                hotplugged_size,
                                hugepages: zone_config.hugepages,
                                blocks_state: Arc::new(Mutex::new(
                                    BlocksState::new(region_size),
                                )),
                            });
                        } else {
                            memory_zone.regions.push(region);
                        }
                    }
                }
            }
        }

        memory_regions.sort_by_key(|x| x.start_addr());

        Ok((memory_regions, memory_zones))
    }

    fn fill_saved_regions(
        &mut self,
        file_path: PathBuf,
        saved_regions: &MemoryRangeTable,
    ) -> Result<(), Error> {
        // Open (read only) the snapshot file.
        let mut memory_file = OpenOptions::new()
            .read(true)
            .open(&file_path)
            .map_err(|e| Error::SnapshotOpen {
                path: file_path,
                source: e,
            })?;

        let guest_memory = self.guest_memory.memory();
        let mut file_cursor: u64 = 0;

        for range in saved_regions.ranges() {
            let end = file_cursor + range.length;

            // First call doubles as a SEEK_HOLE-support probe. On error,
            // take the dense path which seeks-and-streams sequentially.
            match next_data_extent(memory_file.as_fd(), file_cursor, end) {
                Ok(mut next) => {
                    while let Some((data_off, ext_len)) = next {
                        debug_assert!(data_off >= file_cursor);
                        let in_region = data_off
                            .checked_sub(file_cursor)
                            .expect("extent precedes file_cursor");
                        memory_file
                            .seek(SeekFrom::Start(data_off))
                            .map_err(Error::SnapshotRead)?;
                        let mut done: u64 = 0;
                        while done < ext_len {
                            let n = guest_memory
                                .read_volatile_from(
                                    GuestAddress(range.gpa + in_region + done),
                                    &mut memory_file,
                                    (ext_len - done) as usize,
                                )
                                .map_err(Error::SnapshotCopy)?;
                            if n == 0 {
                                return Err(Error::SnapshotRead(
                                    io::Error::new(
                                        io::ErrorKind::UnexpectedEof,
                                        "read_volatile_from returned 0 inside data extent",
                                    ),
                                ));
                            }
                            done += n as u64;
                        }
                        next = next_data_extent(
                            memory_file.as_fd(),
                            data_off + ext_len,
                            end,
                        )
                        .map_err(Error::SnapshotRead)?;
                    }
                }
                Err(_) => {
                    memory_file
                        .seek(SeekFrom::Start(file_cursor))
                        .map_err(Error::SnapshotRead)?;
                    let mut offset: u64 = 0;
                    // Manual partial-read loop preserves the workaround for
                    // https://github.com/rust-vmm/vm-memory/issues/174
                    loop {
                        let bytes_read = guest_memory
                            .read_volatile_from(
                                GuestAddress(range.gpa + offset),
                                &mut memory_file,
                                (range.length - offset) as usize,
                            )
                            .map_err(Error::SnapshotCopy)?;
                        if bytes_read == 0 {
                            return Err(Error::SnapshotRead(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "Memory snapshot file is shorter than the saved range",
                            )));
                        }
                        offset += bytes_read as u64;
                        if offset == range.length {
                            break;
                        }
                    }
                }
            }

            file_cursor = end;
        }

        Ok(())
    }

    // Restore guest memory by mapping the snapshot file copy-on-write over
    // the anonymous guest mappings — before any KVM memslot or device
    // consumes them, so overlay identity concerns do not apply. Falls back
    // to the eager copy whenever a range cannot be mapped safely. The
    // snapshot file must remain on disk for the VM lifetime.
    fn mmap_cow_saved_regions(
        &mut self,
        file_path: PathBuf,
        saved_regions: &MemoryRangeTable,
    ) -> Result<(), Error> {
        let guest_memory = self.guest_memory.memory();
        if !is_restore_cow_compatible(&*guest_memory, saved_regions) {
            info!(
                "Restore (mode=copyonwrite): guest RAM unsuitable, falling back to copy"
            );
            return self.fill_saved_regions(file_path, saved_regions);
        }
        let memory_file = OpenOptions::new()
            .read(true)
            .open(&file_path)
            .map_err(|e| Error::SnapshotOpen {
                path: file_path.clone(),
                source: e,
            })?;
        // A range mapped past EOF faults SIGBUS at run time, not restore time.
        let mapped_len: u64 =
            saved_regions.ranges().iter().map(|r| r.length).sum();
        let file_len = memory_file
            .metadata()
            .map_err(|e| Error::SnapshotOpen {
                path: file_path,
                source: e,
            })?
            .len();
        if file_len < mapped_len {
            return Err(Error::SnapshotMmap(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "snapshot memory file is shorter than the saved ranges",
            )));
        }
        do_mmap_cow_saved_regions(
            &*guest_memory,
            &memory_file,
            saved_regions,
            self.thp,
        )?;
        // Landlock applies after the restore, so the pagemap is opened here.
        self.cow_source = match PageMap::open() {
            Ok(pagemap) => Some(CowSource {
                file: memory_file,
                ranges: saved_regions.clone(),
                pagemap,
            }),
            Err(e) => {
                warn!(
                    "Restore (mode=copyonwrite): snapshots will write all guest memory: {e}"
                );
                None
            }
        };
        Ok(())
    }

    /// Restore guest memory using userfaultfd for lazy demand paging.
    ///
    /// Instead of reading the entire snapshot into guest RAM upfront (which
    /// blocks restore for hundreds of milliseconds at multi-GB sizes), this
    /// registers the guest memory regions with a userfaultfd. A background
    /// thread handles page faults by reading the corresponding page from the
    /// snapshot file and copying it into guest memory via `UFFDIO_COPY`.
    ///
    /// This preserves the original memory mapping type (anonymous or shared),
    /// making it compatible with VFIO device passthrough and shared-memory
    /// guest RAM.
    ///
    /// Fails the restore if UFFD setup cannot be completed successfully.
    ///
    /// The handler thread keeps the snapshot file open while lazy restore
    /// is active. The file must remain available until the VM is shut down or
    /// all faulted pages have been served.
    fn restore_by_uffd(
        &mut self,
        file_path: &Path,
        saved_regions: &MemoryRangeTable,
        background_fetch_pages: bool,
        num_uffd_handlers: NonZeroU32,
        exit_evt: &EventFd,
    ) -> Result<(), Error> {
        let mut file_offset: u64 = 0;

        let snapshot_file =
            File::open(file_path).map_err(|e| Error::SnapshotOpen {
                path: file_path.to_path_buf(),
                source: e,
            })?;
        let mut sources: Vec<(Box<dyn UffdMemorySource>, Option<OwnedFd>)> =
            Vec::new();
        for _ in 0..num_uffd_handlers.get() {
            let source: Box<dyn UffdMemorySource> = Box::new(
                FileUffdMemorySource::new(snapshot_file.try_clone().map_err(
                    |e| Error::SnapshotOpen {
                        path: file_path.to_path_buf(),
                        source: e,
                    },
                )?),
            );
            sources.push((source, None));
        }

        let Some(uffd) = self.prepare_uffd(
            saved_regions,
            |r| {
                let o = file_offset;
                file_offset += r.length;
                o
            },
            sources[0].0.requires_uffd_minor_mode(),
        )?
        else {
            return Ok(());
        };
        let pages = UffdPages::new(uffd.ranges());

        // For sparse files, we mark holes as served pages so we don't prefault
        // them.
        for (range, served) in uffd.ranges().iter().zip(&pages.served) {
            let end = range.source_offset + range.length;
            let mut file_cursor = range.source_offset;
            while let Ok(next) =
                next_data_extent(snapshot_file.as_fd(), file_cursor, end)
            {
                let (data_off, ext_len) = next.unwrap_or((end, 0));
                let hole_start = (file_cursor - range.source_offset)
                    .next_multiple_of(range.page_size);
                let hole_end =
                    align_down(data_off - range.source_offset, range.page_size);
                if hole_end > hole_start {
                    served.set_addr_range(
                        hole_start as usize,
                        (hole_end - hole_start) as usize,
                    );
                    pages.remaining.fetch_sub(
                        (hole_end - hole_start) / range.page_size,
                        Ordering::Relaxed,
                    );
                }
                if next.is_none() {
                    break;
                }
                file_cursor = data_off + ext_len;
            }
        }

        self.spawn_uffd_handlers(
            uffd,
            sources,
            pages,
            exit_evt,
            background_fetch_pages,
        )?;
        info!("UFFD restore: demand-paged restore enabled");
        Ok(())
    }

    /// Register UFFD and spawn one handler per socket to serve faults over
    /// it. No-op when there are no regions.
    pub(crate) fn start_postcopy_serving(
        &mut self,
        saved_regions: &MemoryRangeTable,
        shared_backing: bool,
        background_fetch_pages: bool,
        sockets: Vec<SocketStream>,
        exit_evt: &EventFd,
    ) -> Result<(), Error> {
        let mut sources: Vec<(Box<dyn UffdMemorySource>, Option<OwnedFd>)> =
            Vec::with_capacity(sockets.len());
        for socket in sockets {
            // Make every fault a small request/response round-trip.
            socket.set_nodelay(true).map_err(UffdError::SetSocket)?;
            let socket_fd = socket
                .as_fd()
                .try_clone_to_owned()
                .map_err(UffdError::SetSocket)?;
            let source: Box<dyn UffdMemorySource> =
                Box::new(SocketUffdMemorySource::new(socket, shared_backing));
            sources.push((source, Some(socket_fd)));
        }

        // PageFault uses the GPA as the page identifier on the wire.
        let Some(uffd) = self.prepare_uffd(
            saved_regions,
            |r| r.gpa,
            sources[0].0.requires_uffd_minor_mode(),
        )?
        else {
            return Ok(());
        };

        let pages = UffdPages::new(uffd.ranges());
        info!("UFFD: postcopy background prefault {background_fetch_pages}");
        self.spawn_uffd_handlers(
            uffd,
            sources,
            pages,
            exit_evt,
            background_fetch_pages,
        )
    }

    /// Create a UFFD fd and register every range.
    fn prepare_uffd<F>(
        &mut self,
        saved_regions: &MemoryRangeTable,
        mut source_offset_for: F,
        uffd_requires_minor_mode: bool,
    ) -> Result<Option<Uffd>, Error>
    where
        F: FnMut(&MemoryRange) -> u64,
    {
        if saved_regions.is_empty() {
            return Ok(None);
        }

        let guest_memory = self.guest_memory.memory();
        let required_uffd_features =
            self.required_uffd_features(uffd_requires_minor_mode);

        let base_page_size = get_page_size();

        info!(
            "UFFD: registering {} region(s) for demand paging",
            saved_regions.ranges().len()
        );

        if saved_regions.ranges().iter().any(|range| {
            !range.gpa.is_multiple_of(base_page_size)
                || !range.length.is_multiple_of(base_page_size)
        }) {
            return Err(UffdError::UnalignedRanges.into());
        }

        let uffd_fd =
            uffd::create(required_uffd_features).map_err(UffdError::Create)?;

        let mut handler_ranges: Vec<UffdRange> = Vec::new();

        for range in saved_regions.ranges() {
            // The range must not span across multiple guest RAM regions
            let host_addr = guest_memory
                .get_slice(GuestAddress(range.gpa), range.length as usize)
                .and_then(|_| {
                    guest_memory.get_host_address(GuestAddress(range.gpa))
                })
                .map_err(|e| UffdError::GpaTranslation {
                    gpa: range.gpa,
                    source: e,
                })? as u64;

            let ioctls = uffd::register(
                uffd_fd.as_fd(),
                host_addr,
                range.length,
                uffd_requires_minor_mode,
            )
            .map_err(|e| UffdError::Register {
                addr: host_addr,
                len: range.length,
                source: e,
            })?;

            let required_ioctls = if uffd_requires_minor_mode {
                userfaultfd::UFFD_API_RANGE_IOCTLS_MINOR
            } else {
                userfaultfd::UFFD_API_RANGE_IOCTLS_BASIC
            };

            if ioctls & required_ioctls != required_ioctls {
                return Err(UffdError::MissingIoctlSupport {
                    addr: host_addr,
                    len: range.length,
                }
                .into());
            }

            let range_page_size = self
                .memory_zones
                .values()
                .find_map(|zone| zone.backing_page_size_for_gpa(range.gpa))
                .unwrap_or(base_page_size);

            handler_ranges.push(UffdRange {
                host_addr,
                length: range.length,
                source_offset: source_offset_for(range),
                page_size: range_page_size,
            });
        }

        Ok(Some(
            Uffd::new(uffd_fd, handler_ranges.into(), Box::new([]))
                .map_err(UffdError::Create)?,
        ))
    }

    /// Spawn one UFFD handler thread per source, all prefaulting from a
    /// shared cursor if `background_fetch_pages` is set.
    fn spawn_uffd_handlers(
        &mut self,
        uffd: Uffd,
        sources: Vec<(Box<dyn UffdMemorySource>, Option<OwnedFd>)>,
        pages: UffdPages,
        exit_evt: &EventFd,
        background_fetch_pages: bool,
    ) -> Result<(), Error> {
        info!(
            "UFFD: spawning {} handlers for {} region(s)",
            sources.len(),
            uffd.ranges().len()
        );

        let ranges = Box::from(uffd.ranges());
        let uffd_requires_minor_mode = sources
            .iter()
            .any(|(source, _)| source.requires_uffd_minor_mode());
        let uffd_registry = Arc::new(UffdRegistry {
            uffds: Mutex::new(vec![(VMM_UFFD_ID.to_string(), Arc::new(uffd))]),
            added_uffd_evt: EventFd::new(libc::EFD_NONBLOCK)
                .map_err(Error::EventFdFail)?,
            stopped: EventFd::new(libc::EFD_NONBLOCK)
                .map_err(Error::EventFdFail)?,
            ranges,
            uffd_requires_minor_mode,
        });
        let pages = Arc::new(pages);

        let mut workers = Vec::with_capacity(sources.len());
        for (index, (source, fault_socket_fd)) in
            sources.into_iter().enumerate()
        {
            match Self::spawn_uffd_worker(
                index,
                &uffd_registry,
                &pages,
                source,
                fault_socket_fd,
                exit_evt,
                background_fetch_pages,
            ) {
                Ok(worker) => workers.push(worker),
                Err(e) => {
                    Self::stop_uffd_workers(&uffd_registry, workers.into());
                    return Err(e);
                }
            }
        }

        self.uffd_handler = Some(UffdHandler {
            workers: workers.into(),
            uffd_registry,
        });

        Ok(())
    }

    /// Spawn UFFD handler `index` and wait until it serves faults.
    fn spawn_uffd_worker(
        index: usize,
        uffd_registry: &Arc<UffdRegistry>,
        pages: &Arc<UffdPages>,
        source: Box<dyn UffdMemorySource>,
        fault_socket_fd: Option<OwnedFd>,
        exit_evt: &EventFd,
        background_fetch_pages: bool,
    ) -> Result<UffdWorker, Error> {
        let thread_exit_evt =
            exit_evt.try_clone().map_err(Error::EventFdFail)?;
        let panic_exit_evt =
            exit_evt.try_clone().map_err(Error::EventFdFail)?;
        let (ready_tx, ready_rx) = mpsc::sync_channel(1);
        let (result_tx, result_rx) = mpsc::sync_channel(1);
        let thread_uffd_registry = Arc::clone(uffd_registry);
        let thread_pages = Arc::clone(pages);
        let handle = thread::Builder::new()
            .name(format!("uffd-handler-{index}"))
            .spawn(move || {
                panic::catch_unwind(panic::AssertUnwindSafe(move || {
                    let mut result = Self::uffd_handler_loop(
                        &thread_uffd_registry,
                        &thread_exit_evt,
                        source,
                        &thread_pages,
                        &ready_tx,
                        background_fetch_pages,
                    );

                    if result.is_err() && thread_uffd_registry.is_stopped() {
                        // Error during shutdown is expected
                        result = Ok(());
                    }

                    if let Err(e) = &result {
                        error!("UFFD handler {index} exited with error: {e}");
                        thread_exit_evt.write(1).ok();
                    }

                    result_tx.send(result).ok();
                }))
                .map_err(|_| {
                    error!("uffd-handler-{index} thread panicked");
                    panic_exit_evt.write(1).ok();
                })
                .ok();
            })
            .map_err(UffdError::SpawnThread)?;

        if ready_rx.recv().is_err() {
            handle.join().ok();
            return Err(UffdError::HandlerStartup { index }.into());
        }

        if let Ok(Err(e)) = result_rx.try_recv() {
            handle.join().ok();
            return Err(UffdError::HandlerFailed(e).into());
        }

        Ok(UffdWorker {
            result_rx,
            handle,
            fault_socket_fd,
        })
    }

    fn required_uffd_features(&self, uffd_requires_minor_mode: bool) -> u64 {
        let mut features = 0u64;
        if self.memory_zones.values().any(|z| z.shared || !z.hugepages) {
            features |= userfaultfd::UFFD_FEATURE_MISSING_SHMEM;
            if uffd_requires_minor_mode {
                features |= userfaultfd::UFFD_FEATURE_MINOR_SHMEM;
            }
        }
        if self.memory_zones.values().any(|z| z.hugepages) {
            features |= userfaultfd::UFFD_FEATURE_MISSING_HUGETLBFS;
            if uffd_requires_minor_mode {
                features |= userfaultfd::UFFD_FEATURE_MINOR_HUGETLBFS;
            }
        }
        features
    }

    fn stop_uffd_workers(
        uffd_registry: &UffdRegistry,
        workers: Box<[UffdWorker]>,
    ) {
        if let Err(e) = uffd_registry.stop() {
            error!("UFFD registry stop failed: {e}");
        }
        for worker in &workers {
            if let Some(fd) = &worker.fault_socket_fd {
                // SAFETY: fd is a valid owned fd for the duration of this call.
                unsafe { libc::shutdown(fd.as_raw_fd(), libc::SHUT_RDWR) };
            }
        }

        for (index, worker) in workers.into_iter().enumerate() {
            worker.handle.join().ok();

            // The handler thread already logged an error it returned.
            if let Err(mpsc::TryRecvError::Disconnected) =
                worker.result_rx.try_recv()
            {
                warn!(
                    "UFFD handler {index} terminated unexpectedly (possible panic)"
                );
            }
        }
    }

    pub(crate) fn uffd_registry(&self) -> Option<Arc<UffdRegistry>> {
        let uffd_handler = self.uffd_handler.as_ref()?;
        Some(Arc::clone(&uffd_handler.uffd_registry))
    }

    /// True while an on-demand (UFFD) restore is still faulting in guest RAM.
    pub fn restoring(&self) -> bool {
        self.uffd_handler
            .as_ref()
            .is_some_and(|h| !h.uffd_registry.is_stopped())
    }

    /// Poison a page that can no longer be restored. Exits if that's not
    /// possible.
    fn uffd_poison_page(
        uffd_fd: BorrowedFd<'_>,
        range: &UffdRange,
        page_idx: u64,
    ) -> Result<(), io::Error> {
        let page_addr = range.page_addr(page_idx);
        match uffd::poison(uffd_fd, page_addr, range.page_size) {
            Ok(()) => Ok(()),
            // Already present or poisoned by an earlier fault on that page.
            // Wake any blocked threads.
            Err(e) if e.raw_os_error() == Some(libc::EEXIST) => {
                uffd::wake(uffd_fd, page_addr, range.page_size)
            }
            Err(e) => {
                error!(
                    "FATAL: UFFD handler cannot poison unrestored guest memory: {e}"
                );
                process::exit(1);
            }
        }
    }

    /// Serve UFFD faults via `source` from every userfaultfd in
    /// `uffd_registry`, re-synced on its `added_uffd_evt`. If
    /// `background_fetch_pages`, prefault one page from the shared cursor per
    /// idle iteration through the first userfaultfd, which `uffd_registry`
    /// must hold already. Once `source` fails, poison each faulted page
    /// instead.
    ///
    /// A userfaultfd received with the id of an earlier one replaces it. Once
    /// all pages are present, `uffd_registry.stopped` is written and every
    /// handler returns.
    fn uffd_handler_loop(
        uffd_registry: &UffdRegistry,
        exit_evt: &EventFd,
        mut source: Box<dyn UffdMemorySource>,
        pages: &UffdPages,
        ready_tx: &SyncSender<()>,
        background_fetch_pages: bool,
    ) -> Result<(), io::Error> {
        let mut uffds = uffd_registry.uffds.lock().unwrap().clone();
        assert!(!uffds.is_empty());
        let (_, vmm_uffd) = &uffds[0];
        let ranges = vmm_uffd.ranges();

        let zero_buf = uffd::allocate_zero_buffer(
            ranges.iter().map(|r| r.page_size).max().unwrap_or(0) as usize,
        );

        let mut prefault_active = background_fetch_pages && !ranges.is_empty();
        let mut source_failed = false;

        const EVENT_STOP: u64 = u64::MAX;
        const EVENT_ADDED_UFFD: u64 = u64::MAX - 1;

        let epoll_fd = epoll::create(true).map_err(io::Error::other)?;
        // SAFETY: epoll_fd is valid and owned by this scope.
        let _epoll_file = unsafe { File::from_raw_fd(epoll_fd) };

        epoll::ctl(
            epoll_fd,
            epoll::ControlOptions::EPOLL_CTL_ADD,
            uffd_registry.stopped.as_raw_fd(),
            epoll::Event::new(epoll::Events::EPOLLIN, EVENT_STOP),
        )
        .map_err(io::Error::other)?;

        epoll::ctl(
            epoll_fd,
            epoll::ControlOptions::EPOLL_CTL_ADD,
            uffd_registry.added_uffd_evt.as_raw_fd(),
            // Should never be read so that every handler see an event
            epoll::Event::new(
                epoll::Events::EPOLLIN | epoll::Events::EPOLLET,
                EVENT_ADDED_UFFD,
            ),
        )
        .map_err(io::Error::other)?;

        for (idx, (_, uffd)) in uffds.iter().enumerate() {
            epoll::ctl(
                epoll_fd,
                epoll::ControlOptions::EPOLL_CTL_ADD,
                uffd.fd().as_raw_fd(),
                epoll::Event::new(
                    epoll::Events::EPOLLIN | epoll::Events::EPOLLEXCLUSIVE,
                    idx as u64,
                ),
            )
            .map_err(io::Error::other)?;
        }

        ready_tx.send(()).ok();

        let mut events =
            vec![epoll::Event::new(epoll::Events::empty(), 0); uffds.len() + 2];
        loop {
            if pages.remaining.load(Ordering::Relaxed) == 0 {
                uffd_registry.stop()?;
                info!("UFFD handler: all pages served, exiting");
                return Ok(());
            }

            // Block only when prefault is done; otherwise poll non-blocking
            // so we can advance prefault between faults.
            let timeout = if prefault_active { 0 } else { -1 };
            let num_events = match epoll::wait(epoll_fd, timeout, &mut events) {
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            };

            // Check the entire batch before handling UFFD events so a pending
            // stop cannot be delayed by a blocking page resolution.
            if events
                .iter()
                .take(num_events)
                .any(|event| event.data == EVENT_STOP)
            {
                info!("UFFD handler: received stop event, exiting");
                return Ok(());
            }

            if events
                .iter()
                .take(num_events)
                .any(|event| event.data == EVENT_ADDED_UFFD)
            {
                let registered = uffd_registry.uffds.lock().unwrap();
                for (idx, entry) in registered.iter().enumerate() {
                    if let Some((_, uffd)) = uffds.get(idx) {
                        if Arc::ptr_eq(uffd, &entry.1) {
                            continue;
                        }
                        epoll::ctl(
                            epoll_fd,
                            epoll::ControlOptions::EPOLL_CTL_DEL,
                            uffd.fd().as_raw_fd(),
                            epoll::Event::new(epoll::Events::empty(), 0),
                        )
                        .map_err(io::Error::other)?;
                        uffds[idx] = entry.clone();
                    } else {
                        uffds.push(entry.clone());
                    }
                    epoll::ctl(
                        epoll_fd,
                        epoll::ControlOptions::EPOLL_CTL_ADD,
                        uffds[idx].1.fd().as_raw_fd(),
                        epoll::Event::new(
                            epoll::Events::EPOLLIN
                                | epoll::Events::EPOLLEXCLUSIVE,
                            idx as u64,
                        ),
                    )
                    .map_err(io::Error::other)?;
                }
                events.resize(
                    uffds.len() + 2,
                    epoll::Event::new(epoll::Events::empty(), 0),
                );
                continue;
            }

            let (_, vmm_uffd) = &uffds[0];
            let ranges = vmm_uffd.ranges();

            let mut ready_uffd = None;
            for event in events.iter().take(num_events) {
                let idx = event.data as usize;
                let evt_flags = event.events;

                if (evt_flags & epoll::Events::EPOLLIN.bits()) != 0 {
                    ready_uffd = Some(idx);
                    break;
                }
            }

            if let Some(idx) = ready_uffd {
                let (_, fault_uffd) = &uffds[idx];
                // SAFETY: UffdMsg is a plain repr(C) struct, safe to zero-init.
                let mut msg: uffd::UffdMsg = unsafe { zeroed() };
                // SAFETY: reading a uffd_msg-sized struct from the valid uffd
                // fd.
                let n = unsafe {
                    libc::read(
                        fault_uffd.fd().as_raw_fd(),
                        (&raw mut msg).cast(),
                        size_of::<uffd::UffdMsg>(),
                    )
                };
                if n < 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::WouldBlock {
                        continue;
                    }
                    return Err(err);
                }
                if n as usize != size_of::<uffd::UffdMsg>() {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "Short read from userfaultfd",
                    ));
                }

                if msg.event != userfaultfd::UFFD_EVENT_PAGEFAULT {
                    continue;
                }

                let fault_addr = msg.pf_address;
                let minor_fault =
                    msg.pf_flags & userfaultfd::UFFD_PAGEFAULT_FLAG_MINOR != 0;

                let key = match fault_uffd.locate(fault_addr) {
                    Some(located) => located,
                    None => {
                        if let Some(hole) = fault_uffd.locate_hole(fault_addr) {
                            uffd::unregister(
                                fault_uffd.fd(),
                                hole.host_addr,
                                hole.length,
                            )?;
                            continue;
                        }
                        return Err(io::Error::other(format!(
                            "UFFD handler: fault at {fault_addr:#x} does not belong to any registered range",
                        )));
                    }
                };
                let UffdPage {
                    range_idx,
                    page_idx,
                } = key;
                let range = &fault_uffd.ranges()[range_idx];

                if source_failed {
                    Self::uffd_poison_page(fault_uffd.fd(), range, page_idx)?;
                    continue;
                }

                // A missing fault on a served page is either a discard, or a
                // fault queued on another userfaultfd while the page was
                // being resolved. Only the latter leaves the page present.
                if !minor_fault
                    && pages.served[range_idx].is_bit_set(page_idx as usize)
                    && uffd::page_present(
                        ranges[range_idx].page_addr(page_idx),
                    )?
                {
                    uffd::wake(
                        fault_uffd.fd(),
                        range.page_addr(page_idx),
                        range.page_size,
                    )?;
                    continue;
                }

                let (served_minor, discarded) = {
                    let mut loading = pages.loading.lock().unwrap();
                    let served =
                        pages.served[range_idx].is_bit_set(page_idx as usize);

                    if served && minor_fault {
                        (true, false)
                    } else if served {
                        // The page has been discarded (ie. virtio-balloon)
                        (false, true)
                    } else if !loading.insert(key) {
                        // Another worker owns this page. The thread that's
                        // handling this page will call UFFDIO_COPY or
                        // UFFDIO_CONTINUE on the page range. The kernel
                        // guarantees us that it will wake all the threads
                        // waiting on this range in the userfaultfd it
                        // resolves through. This fault may come from another
                        // one, so wake it right away: it faults again until
                        // the page is resolved.
                        uffd::wake(
                            fault_uffd.fd(),
                            range.page_addr(page_idx),
                            range.page_size,
                        )?;
                        continue;
                    } else {
                        (false, false)
                    }
                };

                if served_minor {
                    // The backing page is already in the page cache. A
                    // minor fault only needs the page mapped into this VMA.
                    uffd::uffd_continue(
                        fault_uffd.fd(),
                        range.page_addr(page_idx),
                        range.page_size,
                    )
                    .or_else(|e| {
                        if e.raw_os_error() == Some(libc::EEXIST) {
                            Ok(())
                        } else {
                            Err(e)
                        }
                    })?;

                    // Do not fall through and resolve an already present page.
                    continue;
                }

                if discarded {
                    let page_addr = range.page_addr(page_idx);
                    match uffd::zeropage(
                        fault_uffd.fd(),
                        page_addr,
                        range.page_size,
                    ) {
                        // hugetlbfs does not support UFFDIO_ZEROPAGE.
                        Err(e) if e.raw_os_error() == Some(libc::EINVAL) => {
                            uffd::copy(
                                fault_uffd.fd(),
                                page_addr,
                                zero_buf.as_ptr(),
                                range.page_size,
                            )
                        }
                        result => result,
                    }
                    .or_else(|e| {
                        if e.raw_os_error() == Some(libc::EEXIST) {
                            uffd::wake(
                                fault_uffd.fd(),
                                page_addr,
                                range.page_size,
                            )
                        } else {
                            Err(e)
                        }
                    })?;

                    continue;
                }

                let result = source.resolve(fault_uffd.fd(), range, page_idx);
                pages.complete_loading(key, result.is_ok());

                match result {
                    Err(_) if uffd_registry.is_stopped() => {
                        warn!(
                            "UFFD handler: stop received after source error, exiting"
                        );
                        return Ok(());
                    }
                    Err(e) => {
                        error!(
                            "UFFD handler: source error at {:#x}, poisoning unrestored guest memory: {e}",
                            range.page_addr(page_idx)
                        );
                        exit_evt.write(1).ok();
                        prefault_active = false;
                        source_failed = true;
                        Self::uffd_poison_page(
                            fault_uffd.fd(),
                            range,
                            page_idx,
                        )?;
                        continue;
                    }
                    _ => {}
                }

                // preemptively fault that page in the guest, as it's very
                // likely it's going to access it soon, causing minor fault
                // if it's enabled.
                let is_backend_fault = idx != 0;
                if is_backend_fault && source.requires_uffd_minor_mode() {
                    uffd::uffd_continue(
                        vmm_uffd.fd(),
                        ranges[range_idx].page_addr(page_idx),
                        range.page_size,
                    )
                    .or_else(|e| {
                        if e.raw_os_error() == Some(libc::EEXIST) {
                            Ok(())
                        } else {
                            Err(e)
                        }
                    })?;
                }

                continue;
            }

            if !prefault_active {
                continue;
            }

            match Self::uffd_prefault(vmm_uffd.fd(), ranges, &mut source, pages)
            {
                Ok(prefaulted) => prefault_active = prefaulted,
                Err(e) => {
                    // Give up prefaulting but continue serving demand faults.
                    warn!(
                        "UFFD prefault: abandoning background prefault after error: {e}"
                    );
                    prefault_active = false;
                }
            }
        }
    }

    fn uffd_prefault(
        uffd_fd: BorrowedFd,
        ranges: &[UffdRange],
        source: &mut Box<dyn UffdMemorySource>,
        pages: &UffdPages,
    ) -> Result<bool, io::Error> {
        loop {
            let mut page_idx =
                pages.prefault_cursor.fetch_add(1, Ordering::Relaxed);
            let mut range_idx = 0;
            while range_idx < ranges.len()
                && page_idx >= ranges[range_idx].num_pages()
            {
                page_idx -= ranges[range_idx].num_pages();
                range_idx += 1;
            }
            if range_idx == ranges.len() {
                return Ok(false);
            }

            let range = &ranges[range_idx];
            let key = UffdPage {
                range_idx,
                page_idx,
            };
            let claimed = {
                let mut loading = pages.loading.lock().unwrap();

                if pages.served[range_idx].is_bit_set(page_idx as usize) {
                    continue;
                }

                loading.insert(key)
            };

            if !claimed {
                // Whoever loads a page also serves it.
                continue;
            }

            let result = source.resolve(uffd_fd, range, page_idx);
            pages.complete_loading(key, result.is_ok());

            match result {
                Ok(()) => return Ok(true),
                Err(e) => {
                    let page_addr = range.page_addr(page_idx);
                    warn!("UFFD prefault: source error at {page_addr:#x}: {e}");
                    return Err(e);
                }
            }
        }
    }

    fn validate_memory_config(
        config: &MemoryConfig,
        user_provided_zones: bool,
    ) -> Result<(u64, Box<[MemoryZoneConfig]>, bool), Error> {
        let mut allow_mem_hotplug = false;

        if user_provided_zones {
            let zones = config.zones.clone();
            if zones.is_empty() {
                return Err(Error::MissingMemoryZones);
            }

            let mut total_ram_size: u64 = 0;
            for zone in zones.iter() {
                total_ram_size += zone.size;

                if zone.shared
                    && zone.file.is_some()
                    && zone.host_numa_node.is_some()
                {
                    return Err(Error::InvalidSharedMemoryZoneWithHostNuma);
                }

                if zone.hotplug_size.is_some()
                    && config.hotplug_method == HotplugMethod::Acpi
                {
                    return Err(Error::InvalidHotplugMethodWithMemoryZones(
                        zone.id.clone(),
                    ));
                }

                if let Some(hotplugged_size) = zone.hotplugged_size {
                    if let Some(hotplug_size) = zone.hotplug_size {
                        if hotplugged_size > hotplug_size {
                            return Err(Error::InvalidMemoryZoneParameters {
                                zone: zone.id.clone(),
                                source: MemoryConfigError::HotpluggedSizeExceedsHotplugSize {
                                    hotplugged_size,
                                    hotplug_size,
                                },
                            });
                        }
                    } else {
                        return Err(Error::InvalidMemoryZoneParameters {
                            zone: zone.id.clone(),
                            source: MemoryConfigError::HotpluggedSizeWithoutHotplugSize,
                        });
                    }
                    if config.hotplug_method == HotplugMethod::Acpi {
                        return Err(Error::InvalidMemoryZoneParameters {
                            zone: zone.id.clone(),
                            source:
                                MemoryConfigError::HotpluggedSizeWithAcpiHotplug,
                        });
                    }
                }
            }

            Ok((total_ram_size, zones, allow_mem_hotplug))
        } else {
            if !config.zones.is_empty() {
                return Err(Error::InvalidMemoryParameters(
                    MemoryConfigError::ZonesWithNonZeroSize,
                ));
            }

            if config.hotplug_size.is_some() {
                allow_mem_hotplug = true;
                if config.hotplug_method == HotplugMethod::Acpi {
                    warn!(
                        "ACPI memory hotplug is deprecated and will be removed in a future release. \
                         Use --memory hotplug_method=virtio-mem instead."
                    );
                }
            }

            if let Some(hotplugged_size) = config.hotplugged_size {
                if let Some(hotplug_size) = config.hotplug_size {
                    if hotplugged_size > hotplug_size {
                        return Err(Error::InvalidMemoryParameters(
                            MemoryConfigError::HotpluggedSizeExceedsHotplugSize {
                                hotplugged_size,
                                hotplug_size,
                            },
                        ));
                    }
                } else {
                    return Err(Error::InvalidMemoryParameters(
                        MemoryConfigError::HotpluggedSizeWithoutHotplugSize,
                    ));
                }
                if config.hotplug_method == HotplugMethod::Acpi {
                    return Err(Error::InvalidMemoryParameters(
                        MemoryConfigError::HotpluggedSizeWithAcpiHotplug,
                    ));
                }
            }

            // Create a single zone from the global memory config. This lets
            // us reuse the codepath for user defined memory zones.
            let zones = Box::new([MemoryZoneConfig {
                id: String::from(DEFAULT_MEMORY_ZONE),
                size: config.size,
                file: None,
                shared: config.shared,
                hugepages: config.hugepages,
                hugepage_size: config.hugepage_size,
                host_numa_node: None,
                hotplug_size: config.hotplug_size,
                hotplugged_size: config.hotplugged_size,
                prefault: config.prefault,
                reserve: config.reserve,
                mergeable: config.mergeable,
                snapshot_policy: MemoryZoneSnapshotPolicy::Auto,
            }]);

            Ok((config.size, zones, allow_mem_hotplug))
        }
    }

    pub fn allocate_address_space(&mut self) -> Result<(), Error> {
        let mut list = Vec::new();

        for (zone_id, memory_zone) in self.memory_zones.iter() {
            let mut regions: Vec<(Arc<GuestRegion>, bool)> = memory_zone
                .regions()
                .iter()
                .map(|r| (Arc::clone(r), false))
                .collect();

            if let Some(virtio_mem_zone) = memory_zone.virtio_mem_zone() {
                regions.push((Arc::clone(virtio_mem_zone.region()), true));
            }

            list.push((zone_id.clone(), regions));
        }

        for (zone_id, regions) in list {
            for (region, virtio_mem) in regions {
                region.register().map_err(Error::RegisterGuestRegion)?;
                self.guest_ram_regions.push(GuestRamRegion {
                    region: Arc::clone(&region),
                    zone_id: zone_id.clone(),
                    virtio_mem,
                });
                self.ram_allocator
                    .allocate(Some(region.start_addr()), region.len(), None)
                    .ok_or(Error::MemoryRangeAllocation)?;
            }
        }

        // Allocate SubRegion and Reserved address ranges.
        for region in self.arch_mem_regions.iter() {
            if region.r_type == RegionType::Ram {
                // Ignore the RAM type since ranges have already been allocated
                // based on the GuestMemoryBackend regions.
                continue;
            }
            // The allocator stops at the device area, so claim only the part
            // of an entry that falls inside it.
            let last = cmp::min(
                region.base + region.size as u64 - 1,
                self.ram_allocator.end().raw_value(),
            );
            if region.base > last {
                continue;
            }
            self.ram_allocator
                .allocate(
                    Some(GuestAddress(region.base)),
                    last - region.base + 1,
                    None,
                )
                .ok_or(Error::MemoryRangeAllocation)?;
        }

        Ok(())
    }

    #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
    pub fn add_uefi_flash(&mut self) -> Result<(), Error> {
        // The UEFI binary requires a flash device at address 0.
        // 4 MiB memory is mapped to simulate the flash.
        let uefi_region = GuestRegion::from_mmap(
            MmapRegion::new(layout::UEFI_SIZE as usize).unwrap(),
            layout::UEFI_START,
            Arc::clone(&self.vm),
            Arc::clone(self.memory_slot_allocator()),
            false,
            false,
            false,
            hypervisor::MemoryVisibility::Private,
        )
        .map_err(Error::CreateUefiFlash)?;
        uefi_region.register().map_err(Error::CreateUefiFlash)?;
        self.uefi_flash = Some(uefi_region);

        Ok(())
    }

    #[cfg_attr(feature = "sev_snp", expect(clippy::too_many_arguments))]
    pub fn new(
        vm: Arc<dyn hypervisor::Vm>,
        config: &MemoryConfig,
        restore_prefault: Option<bool>,
        phys_bits: u8,
        #[cfg(feature = "sev_snp")] sev_snp_enabled: bool,
        restore_data: Option<&MemoryManagerSnapshotData>,
        device_snapshot: Option<&Snapshot>,
        existing_memory_files: HashMap<u32, File>,
    ) -> Result<Arc<Mutex<MemoryManager>>, Error> {
        trace_scoped!("MemoryManager::new");

        let user_provided_zones = config.size == 0;

        let mmio_address_space_size = mmio_address_space_size(phys_bits);
        debug_assert_eq!(
            (((mmio_address_space_size) >> 16) << 16),
            mmio_address_space_size
        );
        let platform_device_area_size = restore_data
            .map_or(PLATFORM_DEVICE_AREA_SIZE, |d| d.platform_device_area_size);
        let mut start_of_platform_device_area =
            mmio_address_space_size - platform_device_area_size;
        if platform_device_area_size != LEGACY_PLATFORM_DEVICE_AREA_SIZE {
            start_of_platform_device_area = align_down(
                start_of_platform_device_area,
                platform_device_area_size,
            );
        }
        let start_of_platform_device_area =
            GuestAddress(start_of_platform_device_area);
        let end_of_device_area = start_of_platform_device_area.unchecked_sub(1);

        let (ram_size, zones, allow_mem_hotplug) =
            Self::validate_memory_config(config, user_provided_zones)?;

        let next_memory_slot = Arc::new(AtomicU32::new(
            restore_data.map_or(0, |data| data.next_memory_slot),
        ));
        let memory_slot_allocator = Arc::new(MemorySlotAllocator::new(
            Arc::clone(&next_memory_slot),
            Arc::new(Mutex::new(Vec::new())),
        ));
        #[cfg(not(feature = "sev_snp"))]
        let dynamic = true;
        #[cfg(feature = "sev_snp")]
        let dynamic = !sev_snp_enabled;

        let (
            start_of_device_area,
            boot_ram,
            current_ram,
            arch_mem_regions,
            memory_zones,
            guest_memory,
            hotplug_slots,
            selected_slot,
            next_hotplug_slot,
        ) = if let Some(data) = restore_data {
            let (regions, memory_zones) =
                Self::restore_memory_regions_and_zones(
                    &data.guest_ram_region_states,
                    &zones,
                    existing_memory_files,
                    config.thp,
                    &vm,
                    &memory_slot_allocator,
                    dynamic,
                )?;
            let guest_memory = GuestMemory::from_arc_regions(regions)
                .map_err(Error::GuestRegionCollection)?;
            (
                GuestAddress(data.start_of_device_area),
                data.boot_ram,
                data.current_ram,
                data.arch_mem_regions.clone(),
                memory_zones,
                guest_memory,
                data.hotplug_slots.clone(),
                data.selected_slot,
                data.next_hotplug_slot,
            )
        } else {
            // Init guest memory
            let arch_mem_regions = arch::arch_memory_regions();

            let ram_regions: Vec<(GuestAddress, usize)> = arch_mem_regions
                .iter()
                .filter(|r| r.2 == RegionType::Ram)
                .map(|r| (r.0, r.1))
                .collect();

            let arch_mem_regions: Vec<ArchMemRegion> = arch_mem_regions
                .iter()
                .map(|(a, b, c)| ArchMemRegion {
                    base: a.0,
                    size: *b,
                    r_type: *c,
                })
                .collect();

            let (mem_regions, mut memory_zones) =
                Self::create_memory_regions_from_zones(
                    &ram_regions,
                    &zones,
                    config.thp,
                    &vm,
                    &memory_slot_allocator,
                    dynamic,
                )?;

            let guest_memory = GuestMemory::from_arc_regions(mem_regions)
                .map_err(Error::GuestRegionCollection)?;

            let mut start_of_device_area = MemoryManager::start_addr(
                guest_memory.memory().last_addr(),
                allow_mem_hotplug,
            )?;

            // Update list of memory zones for resize.
            for zone in zones.iter() {
                if let Some(memory_zone) = memory_zones.get_mut(&zone.id) {
                    if let Some(hotplug_size) = zone.hotplug_size {
                        if hotplug_size == 0 {
                            return Err(Error::InvalidHotplugSize(
                                zone.id.clone(),
                            ));
                        }

                        if !user_provided_zones
                            && config.hotplug_method == HotplugMethod::Acpi
                        {
                            let hotplug_address_space_size = hotplug_size
                                .checked_add(
                                    HOTPLUG_RAM_GAP_SIZE
                                        * (HOTPLUG_COUNT as u64 - 1),
                                )
                                .ok_or(Error::GuestAddressOverFlow)?;
                            let span = size_clear_of_reserved(
                                &arch_mem_regions,
                                start_of_device_area.0,
                                hotplug_address_space_size,
                            )?;
                            start_of_device_area = start_of_device_area
                                .checked_add(span)
                                .ok_or(Error::GuestAddressOverFlow)?;
                        } else {
                            let align = VIRTIO_MEM_ALIGNMENT;
                            if !hotplug_size.is_multiple_of(align) {
                                warn!(
                                    "Virtio-mem hotplug size for memory zone '{zone_id}' \
                                     should be a multiple of {alignment_mib} MiB.",
                                    zone_id = zone.id,
                                    alignment_mib = align / (1 << 20),
                                );
                            }

                            let start_addr =
                                start_of_device_area.0.div_ceil(align) * align;
                            // One contiguous region, so it goes wholly above a
                            // reserved range it would cross.
                            let start_addr = base_clear_of_reserved(
                                &arch_mem_regions,
                                start_addr,
                                hotplug_size,
                            );
                            let start_addr = GuestAddress(
                                start_addr.div_ceil(align) * align,
                            );

                            let region = MemoryManager::create_ram_region(
                                &None,
                                0,
                                start_addr,
                                hotplug_size as usize,
                                zone.reserve.unwrap_or(zone.hugepages),
                                zone.shared,
                                zone.hugepages,
                                zone.hugepage_size,
                                zone.host_numa_node,
                                None,
                                config.thp,
                                Arc::clone(&vm),
                                Arc::clone(&memory_slot_allocator),
                                zone.mergeable,
                                dynamic,
                                hypervisor::MemoryVisibility::Private,
                            )?;

                            guest_memory
                                .add_region(&region)
                                .map_err(Error::GuestRegionCollection)?;

                            let hotplugged_size =
                                zone.hotplugged_size.unwrap_or(0);
                            let region_size = region.len();
                            memory_zone.virtio_mem_zone = Some(VirtioMemZone {
                                region,
                                virtio_device: None,
                                hotplugged_size,
                                hugepages: zone.hugepages,
                                blocks_state: Arc::new(Mutex::new(
                                    BlocksState::new(region_size),
                                )),
                            });

                            start_of_device_area = start_addr
                                .checked_add(hotplug_size)
                                .ok_or(Error::GuestAddressOverFlow)?;
                        }
                    }
                } else {
                    return Err(Error::MissingZoneIdentifier);
                }
            }

            let mut hotplug_slots = Vec::with_capacity(HOTPLUG_COUNT);
            hotplug_slots.resize_with(HOTPLUG_COUNT, HotPlugState::default);

            (
                start_of_device_area,
                ram_size,
                ram_size,
                arch_mem_regions,
                memory_zones,
                guest_memory,
                hotplug_slots,
                0,
                0,
            )
        };

        let boot_regions = Self::boot_regions(&memory_zones)?;
        prefault::prefault_regions(&Self::prefault_regions_from_zones(
            &zones,
            &memory_zones,
            restore_prefault,
            device_snapshot,
        )?)?;

        let allocator = Arc::new(Mutex::new(
            SystemAllocator::new(
                GuestAddress(0),
                1 << 16,
                start_of_platform_device_area,
                platform_device_area_size,
                #[cfg(target_arch = "x86_64")]
                &[GsiApic::new(
                    X86_64_IRQ_BASE,
                    ioapic::NUM_IOAPIC_PINS as u32 - X86_64_IRQ_BASE,
                )],
                #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
                arch::IRQ_BASE,
            )
            .ok_or(Error::CreateSystemAllocator)?,
        ));

        let acpi_address = if dynamic
            && config.hotplug_method == HotplugMethod::Acpi
            && (config.hotplug_size.unwrap_or_default() > 0)
        {
            Some(
                allocator
                    .lock()
                    .unwrap()
                    .allocate_platform_mmio_addresses(
                        None,
                        MEMORY_MANAGER_ACPI_SIZE as u64,
                        None,
                    )
                    .ok_or(Error::AllocateMmioAddress)?,
            )
        } else {
            None
        };

        // The start of device area and RAM area are placed next to each other.
        let end_of_ram_area = start_of_device_area.unchecked_sub(1);
        let ram_allocator =
            AddressAllocator::new(GuestAddress(0), start_of_device_area.0)
                .unwrap();

        #[allow(unused_mut)]
        let mut memory_manager = MemoryManager {
            boot_regions,
            guest_memory,
            next_memory_slot,
            memory_slot_allocator,
            start_of_device_area,
            end_of_device_area,
            platform_device_area_size,
            end_of_ram_area,
            vm,
            hotplug_slots,
            selected_slot,
            mergeable: config.mergeable,
            allocator,
            hotplug_method: config.hotplug_method,
            boot_ram,
            current_ram,
            hotplug_size: config.hotplug_size.unwrap_or_default(),
            next_hotplug_slot,
            shared: config.shared,
            hugepages: config.hugepages,
            hugepage_size: config.hugepage_size,
            prefault: config.prefault,
            reserve: config.reserve,
            user_provided_zones,
            snapshot_memory_ranges: MemoryRangeTable::default(),
            cow_source: None,
            memory_zones,
            guest_ram_regions: Vec::new(),
            uffd_handler: None,
            acpi_address,
            log_dirty: dynamic, // Cannot log dirty pages on a CVM
            arch_mem_regions,
            ram_allocator,
            dynamic,
            #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
            uefi_flash: None,
            thp: config.thp,
        };

        Ok(Arc::new(Mutex::new(memory_manager)))
    }

    #[expect(clippy::too_many_arguments)]
    pub fn new_from_snapshot(
        snapshot: &Snapshot,
        device_snapshot: Option<&Snapshot>,
        vm: Arc<dyn hypervisor::Vm>,
        config: &MemoryConfig,
        source_url: Option<&str>,
        prefault: bool,
        memory_restore_mode: MemoryRestoreMode,
        num_ondemand_handlers: NonZeroU32,
        phys_bits: u8,
        exit_evt: &EventFd,
        #[cfg(feature = "sev_snp")] sev_snp_enabled: bool,
    ) -> Result<Arc<Mutex<MemoryManager>>, Error> {
        if let Some(source_url) = source_url {
            let dir = url_to_path(source_url).map_err(Error::RestoreSource)?;
            let memory_file_path = dir.join(SNAPSHOT_FILENAME);

            let mem_snapshot: MemoryManagerSnapshotData =
                snapshot.to_state().map_err(Error::Restore)?;

            if mem_snapshot.snapshot_mode == SnapshotMode::Delta {
                if matches!(
                    memory_restore_mode,
                    MemoryRestoreMode::OnDemand
                        | MemoryRestoreMode::OnDemandNoBackgroundFetchPages
                ) {
                    return Err(Error::InvalidSnapshotDeltaRestoreMode);
                }
                // The caller provides the base, a delta snapshot does not write
                // it
                if !memory_file_path.exists() {
                    return Err(Error::MissingSnapshotDeltaBase(
                        memory_file_path,
                    ));
                }
            }

            let mm = MemoryManager::new(
                vm,
                config,
                Some(prefault),
                phys_bits,
                #[cfg(feature = "sev_snp")]
                sev_snp_enabled,
                Some(&mem_snapshot),
                device_snapshot,
                Default::default(),
            )?;

            if !mem_snapshot.memory_ranges.is_empty() {
                match memory_restore_mode {
                    MemoryRestoreMode::OnDemand
                    | MemoryRestoreMode::OnDemandNoBackgroundFetchPages => {
                        let background_fetch_pages =
                            memory_restore_mode == MemoryRestoreMode::OnDemand;
                        mm.lock().unwrap().restore_by_uffd(
                            &memory_file_path,
                            &mem_snapshot.memory_ranges,
                            background_fetch_pages,
                            num_ondemand_handlers,
                            exit_evt,
                        )?;
                    }
                    MemoryRestoreMode::CopyOnWrite => {
                        mm.lock().unwrap().mmap_cow_saved_regions(
                            memory_file_path,
                            &mem_snapshot.memory_ranges,
                        )?
                    }
                    MemoryRestoreMode::Copy => {
                        mm.lock().unwrap().fill_saved_regions(
                            memory_file_path,
                            &mem_snapshot.memory_ranges,
                        )?
                    }
                }

                if mem_snapshot.snapshot_mode == SnapshotMode::Delta {
                    apply_memory_delta(
                        &*mm.lock().unwrap().guest_memory.memory(),
                        &dir.join(SNAPSHOT_DELTA_FILENAME),
                        &mem_snapshot.memory_ranges,
                    )?;
                }
            }

            Ok(mm)
        } else {
            Err(Error::RestoreMissingSourceUrl)
        }
    }

    fn memfd_create(name: &ffi::CStr, flags: u32) -> Result<RawFd, io::Error> {
        // SAFETY: FFI call with correct arguments
        let res = unsafe {
            libc::syscall(libc::SYS_memfd_create, name.as_ptr(), flags)
        };

        if res < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(res as RawFd)
        }
    }

    fn mbind(
        addr: *mut u8,
        len: u64,
        mode: u32,
        nodemask: &[u64],
        maxnode: u64,
        flags: u32,
    ) -> Result<(), io::Error> {
        // SAFETY: FFI call with correct arguments
        let res = unsafe {
            libc::syscall(
                libc::SYS_mbind,
                addr.cast::<libc::c_void>(),
                len,
                mode,
                nodemask.as_ptr(),
                maxnode,
                flags,
            )
        };

        if res < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    fn create_anonymous_file(
        size: usize,
        hugepages: bool,
        hugepage_size: Option<u64>,
    ) -> Result<FileOffset, Error> {
        let fd = Self::memfd_create(
            c"ch_ram",
            libc::MFD_CLOEXEC
                | libc::MFD_ALLOW_SEALING
                | if hugepages {
                    libc::MFD_HUGETLB
                        | if let Some(hugepage_size) = hugepage_size {
                            /*
                             * From the Linux kernel:
                             * Several system calls take a flag to request
                             * "hugetlb" huge pages.
                             * Without further specification, these system
                             * calls will use the
                             * system's default huge page size.  If a system
                             * supports multiple
                             * huge page sizes, the desired huge page size
                             * can be specified in
                             * bits [26:31] of the flag arguments.  The value
                             * in these 6 bits
                             * will encode the log2 of the huge page size.
                             */

                            hugepage_size.trailing_zeros() << 26
                        } else {
                            // Use the system default huge page size
                            0
                        }
                } else {
                    0
                },
        )
        .map_err(Error::SharedFileCreate)?;

        // SAFETY: fd is valid
        let f = unsafe { File::from_raw_fd(fd) };
        f.set_len(size as u64).map_err(Error::SharedFileSetLen)?;

        // Seal the FD to prevent truncate changing the size (and triggering
        // SIGBUS in the VMM) as it may be shared with an external process.
        //
        // SAFETY: `f` provides a valid file descriptor, and `F_ADD_SEALS` takes
        // no pointer arguments.
        let res = unsafe {
            libc::fcntl(
                f.as_raw_fd(),
                libc::F_ADD_SEALS,
                libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_SEAL,
            )
        };
        if res < 0 {
            return Err(Error::SharedFileSeal(io::Error::last_os_error()));
        }

        Ok(FileOffset::new(f, 0))
    }

    fn open_backing_file(
        backing_file: &PathBuf,
        file_offset: u64,
        shared: bool,
    ) -> Result<FileOffset, Error> {
        if backing_file.is_dir() {
            Err(Error::DirectoryAsBackingFileForMemory(backing_file.clone()))
        } else {
            let f = OpenOptions::new()
                .read(true)
                .write(shared)
                .open(backing_file)
                .map_err(|e| Error::OpenBackingFile {
                    path: backing_file.clone(),
                    source: e,
                })?;

            Ok(FileOffset::new(f, file_offset))
        }
    }

    #[expect(clippy::too_many_arguments)]
    pub fn create_ram_region_raw(
        backing_file: &Option<PathBuf>,
        file_offset: u64,
        size: usize,
        reserve: bool,
        shared: bool,
        hugepages: bool,
        hugepage_size: Option<u64>,
        host_numa_node: Option<u32>,
        existing_memory_file: Option<File>,
        thp: bool,
    ) -> Result<MmapRegion<AtomicBitmap>, Error> {
        let mut mmap_flags = if reserve { 0 } else { libc::MAP_NORESERVE };

        // The duplication of mmap_flags ORing here is unfortunate but it also
        // makes the complexity of the handling clear.
        let fo = if let Some(f) = existing_memory_file {
            // It must be MAP_SHARED as we wouldn't already have an FD
            mmap_flags |= libc::MAP_SHARED;
            Some(FileOffset::new(f, file_offset))
        } else if let Some(backing_file) = backing_file {
            if shared {
                mmap_flags |= libc::MAP_SHARED;
            } else {
                mmap_flags |= libc::MAP_PRIVATE;
            }
            Some(Self::open_backing_file(backing_file, file_offset, shared)?)
        } else if shared || hugepages {
            // For hugepages we must also MAP_SHARED otherwise we will trigger
            // #4805 because the MAP_PRIVATE will trigger CoW
            // against the backing file with the VFIO pinning
            mmap_flags |= libc::MAP_SHARED;
            Some(Self::create_anonymous_file(size, hugepages, hugepage_size)?)
        } else {
            mmap_flags |= libc::MAP_PRIVATE | libc::MAP_ANONYMOUS;
            None
        };

        let region = MmapRegion::build(
            fo,
            size,
            libc::PROT_READ | libc::PROT_WRITE,
            mmap_flags,
        )
        .map_err(Error::GuestMemoryRegion)?;

        // Apply NUMA policy if needed.
        if let Some(node) = host_numa_node {
            let addr = region.as_ptr();
            let len = region.size() as u64;
            let mode = MPOL_BIND;
            let mut nodemask: Vec<u64> = Vec::new();
            let flags = MPOL_MF_STRICT | MPOL_MF_MOVE;

            // Linux is kind of buggy in the way it interprets maxnode as it
            // will cut off the last node. That's why we have to add 1 to what
            // we would consider as the proper maxnode value.
            let maxnode = node as u64 + 1 + 1;

            // Allocate the right size for the vector.
            nodemask.resize((node as usize / 64) + 1, 0);

            // Fill the global bitmask through the nodemask vector.
            let idx = (node / 64) as usize;
            let shift = node % 64;
            nodemask[idx] |= 1u64 << shift;

            // Policies are enforced by using MPOL_MF_MOVE flag as it will
            // force the kernel to move all pages that might have been already
            // allocated to the proper set of NUMA nodes. MPOL_MF_STRICT is
            // used to throw an error if MPOL_MF_MOVE didn't succeed.
            // MPOL_BIND is the selected mode as it specifies a strict policy
            // that restricts memory allocation to the nodes specified in the
            // nodemask.
            Self::mbind(addr, len, mode, &nodemask, maxnode, flags)
                .map_err(|e| Error::ApplyNumaPolicy { node, source: e })?;
        }

        if thp && !hugepages {
            // SAFETY: FFI call with correct arguments
            let ret = unsafe {
                libc::madvise(region.as_ptr().cast(), size, libc::MADV_HUGEPAGE)
            };
            if ret != 0 {
                let e = io::Error::last_os_error();
                warn!("Failed to mark pages as THP eligible: {e}");
            } else {
                debug!("Successfully marked pages as THP eligible");
            }
        }

        info!(
            "RAM region mapping at 0x{:x} (size = 0x{:x})",
            region.as_ptr() as u64,
            size
        );

        Ok(region)
    }

    #[expect(clippy::too_many_arguments)]
    pub fn create_ram_region(
        backing_file: &Option<PathBuf>,
        file_offset: u64,
        start_addr: GuestAddress,
        size: usize,
        reserve: bool,
        shared: bool,
        hugepages: bool,
        hugepage_size: Option<u64>,
        host_numa_node: Option<u32>,
        existing_memory_file: Option<File>,
        thp: bool,
        vm: Arc<dyn hypervisor::Vm>,
        slot_allocator: Arc<MemorySlotAllocator>,
        mergeable: bool,
        log_dirty: bool,
        visibility: hypervisor::MemoryVisibility,
    ) -> Result<Arc<GuestRegion>, Error> {
        let r = Self::create_ram_region_raw(
            backing_file,
            file_offset,
            size,
            reserve,
            shared,
            hugepages,
            hugepage_size,
            host_numa_node,
            existing_memory_file,
            thp,
        )?;

        let region = GuestRegion::from_mmap(
            r,
            start_addr,
            vm,
            slot_allocator,
            mergeable,
            false,
            log_dirty,
            visibility,
        )
        .map_err(Error::RegisterGuestRegion)?;
        Ok(Arc::new(region))
    }

    // Duplicate of `memory_zone_get_align_size` that does not require a `zone`
    fn get_prefault_align_size(
        backing_file: &Option<PathBuf>,
        hugepages: bool,
        hugepage_size: Option<u64>,
    ) -> Result<u64, Error> {
        let page_size = get_page_size();
        match (hugepages, hugepage_size, backing_file) {
            (false, _, _) => Ok(page_size),
            (true, Some(hugepage_size), _) => Ok(hugepage_size),
            (true, None, _) => {
                // There are two scenarios here:
                //  - `hugepages` is enabled but `hugepage_size` is not
                //    specified: Call `statfs` for `/dev/hugepages` for getting
                //    the default size of hugepage
                //  - The backing file is specified: Call `statfs` for the file
                //    and get its `f_bsize`.  If the value is larger than the
                //    page size of normal page, just use the `f_bsize` because
                //    the file is in a hugetlbfs.  If the value is less than or
                //    equal to the page size, just use the page size.
                let path = backing_file.as_ref().map_or(
                    Ok("/dev/hugepages"),
                    |pathbuf| {
                        pathbuf.to_str().ok_or_else(|| {
                            Error::NonUtf8MemoryPath(pathbuf.clone())
                        })
                    },
                )?;
                let align_size = cmp::max(page_size, statfs_get_bsize(path)?);
                Ok(align_size)
            }
        }
    }

    //
    // Calculate the start address of an area next to RAM.
    //
    // If memory hotplug is allowed, the start address needs to be aligned
    // (rounded-up) to 128MiB boundary and separated from the previous RAM
    // region by a 256MiB gap. This prevents the guest from accessing memory
    // across two separate mappings with a single access.
    // If memory hotplug is not allowed, there is no alignment required.
    // And it must also start at the 64bit start.
    fn start_addr(
        mem_end: GuestAddress,
        allow_mem_hotplug: bool,
    ) -> Result<GuestAddress, Error> {
        let mut start_addr = if allow_mem_hotplug {
            GuestAddress(mem_end.0 | (HOTPLUG_RAM_ALIGN_SIZE - 1))
        } else {
            mem_end
        };

        start_addr = start_addr
            .checked_add(1)
            .ok_or(Error::GuestAddressOverFlow)?;

        #[cfg(not(target_arch = "riscv64"))]
        if mem_end < layout::MEM_32BIT_RESERVED_START {
            return Ok(layout::RAM_64BIT_START);
        }

        if allow_mem_hotplug {
            start_addr = start_addr
                .checked_add(HOTPLUG_RAM_GAP_SIZE)
                .ok_or(Error::GuestAddressOverFlow)?;
        }

        Ok(start_addr)
    }

    pub fn add_ram_region(
        &mut self,
        start_addr: GuestAddress,
        size: usize,
    ) -> Result<Arc<GuestRegion>, Error> {
        // Allocate memory for the region
        let region = MemoryManager::create_ram_region(
            &None,
            0,
            start_addr,
            size,
            self.reserve.unwrap_or(self.hugepages),
            self.shared,
            self.hugepages,
            self.hugepage_size,
            None,
            None,
            self.thp,
            Arc::clone(&self.vm),
            Arc::clone(self.memory_slot_allocator()),
            self.memory_zones
                .get(DEFAULT_MEMORY_ZONE)
                .map_or(self.mergeable, |z| z.mergeable),
            self.log_dirty,
            hypervisor::MemoryVisibility::Private,
        )?;

        if self.prefault {
            let page_size = Self::get_prefault_align_size(
                &None,
                self.hugepages,
                self.hugepage_size,
            )? as usize;
            prefault::prefault_regions(&[prefault::PrefaultRegion {
                addr: region.as_ptr() as usize,
                size,
                page_size,
                host_numa_node: None,
            }])?;
        }

        region.register().map_err(Error::RegisterGuestRegion)?;
        self.guest_memory
            .add_region(&region)
            .map_err(Error::GuestRegionCollection)?;

        self.guest_ram_regions.push(GuestRamRegion {
            region: Arc::clone(&region),
            zone_id: DEFAULT_MEMORY_ZONE.to_string(),
            virtio_mem: false,
        });

        Ok(region)
    }

    fn hotplug_ram_region(
        &mut self,
        size: usize,
    ) -> Result<Arc<GuestRegion>, Error> {
        info!("Hotplugging new RAM: {size}");
        if self.restoring() {
            return Err(Error::HotplugDuringRestore);
        }

        // Check that there is a free slot
        if self.next_hotplug_slot >= HOTPLUG_COUNT {
            return Err(Error::NoSlotAvailable);
        }

        // "Inserted" DIMM must have a size that is a multiple of 128MiB
        if !size.is_multiple_of(HOTPLUG_RAM_ALIGN_SIZE as usize) {
            return Err(Error::InvalidSize);
        }

        let total_hotplug_ram = self
            .hotplug_slots
            .iter()
            .filter(|slot| slot.active)
            .map(|slot| slot.length)
            .sum::<u64>()
            + size as u64;
        if total_hotplug_ram > self.hotplug_size {
            return Err(Error::InsufficientHotplugRam(
                total_hotplug_ram,
                self.hotplug_size,
            ));
        }

        let end = if let Some(slot) =
            self.hotplug_slots[..self.next_hotplug_slot].last()
        {
            GuestAddress(slot.base)
                .checked_add(
                    slot.length.checked_sub(1).ok_or(Error::InvalidSize)?,
                )
                .ok_or(Error::GuestAddressOverFlow)?
        } else {
            self.boot_regions
                .last()
                .ok_or(Error::MissingBootRegion)?
                .last_addr()
        };
        let start_addr = Self::start_addr(end, true)?;
        let start_addr = GuestAddress(base_clear_of_reserved(
            &self.arch_mem_regions,
            start_addr.0,
            size as u64,
        ));

        if start_addr
            .checked_add((size - 1).try_into().unwrap())
            .unwrap()
            > self.end_of_ram_area
        {
            return Err(Error::InsufficientHotplugRam(
                total_hotplug_ram,
                self.hotplug_size,
            ));
        }

        let region = self.add_ram_region(start_addr, size)?;

        // Add region to the list of regions associated with the default
        // memory zone.
        if let Some(memory_zone) =
            self.memory_zones.get_mut(DEFAULT_MEMORY_ZONE)
        {
            memory_zone.regions.push(Arc::clone(&region));
        }

        // Tell the allocator
        self.ram_allocator
            .allocate(Some(start_addr), size as GuestUsize, None)
            .ok_or(Error::MemoryRangeAllocation)?;

        // Update the slot so that it can be queried via the I/O port
        let slot = &mut self.hotplug_slots[self.next_hotplug_slot];
        slot.active = true;
        slot.inserting = true;
        slot.base = region.start_addr().0;
        slot.length = region.len();

        self.next_hotplug_slot += 1;

        Ok(region)
    }

    pub fn guest_memory(&self) -> GuestMemory {
        self.guest_memory.clone()
    }

    pub fn boot_guest_memory(&self) -> GuestRegionCollection<GuestRegion> {
        GuestRegionCollection::from_arc_regions(self.boot_regions.clone())
            .expect("Boot regions are a non-empty, sorted subset of the initial guest memory")
    }

    pub fn allocator(&self) -> Arc<Mutex<SystemAllocator>> {
        Arc::clone(&self.allocator)
    }

    pub fn reserved_ranges(&self) -> Vec<Range<u64>> {
        reserved_spans(&self.arch_mem_regions)
            .into_iter()
            .map(|(base, end)| base..end)
            .collect()
    }

    pub fn start_of_device_area(&self) -> GuestAddress {
        self.start_of_device_area
    }

    pub fn end_of_device_area(&self) -> GuestAddress {
        self.end_of_device_area
    }

    pub fn memory_slot_allocator(&self) -> &Arc<MemorySlotAllocator> {
        &self.memory_slot_allocator
    }

    pub fn virtio_mem_resize(
        &mut self,
        id: &str,
        size: u64,
    ) -> Result<(), Error> {
        if let Some(memory_zone) = self.memory_zones.get_mut(id) {
            if let Some(virtio_mem_zone) = &mut memory_zone.virtio_mem_zone {
                if let Some(virtio_mem_device) =
                    virtio_mem_zone.virtio_device.as_ref()
                {
                    virtio_mem_device
                        .lock()
                        .unwrap()
                        .resize(size)
                        .map_err(Error::VirtioMemResizeFail)?;
                }

                // Keep the hotplugged_size up to date.
                virtio_mem_zone.hotplugged_size = size;
            } else {
                return Err(Error::MissingVirtioMemHandler(id.to_string()));
            }

            return Ok(());
        }

        Err(Error::UnknownMemoryZone(id.to_string()))
    }

    /// In case this function resulted in adding a new memory region to the
    /// guest memory, the new region is returned to the caller. The virtio-mem
    /// use case never adds a new region as the whole hotpluggable memory has
    /// already been allocated at boot time.
    pub fn resize(
        &mut self,
        desired_ram: u64,
    ) -> Result<Option<Arc<GuestRegion>>, Error> {
        if self.user_provided_zones {
            return Err(Error::InvalidResizeWithMemoryZones);
        }

        let mut region: Option<Arc<GuestRegion>> = None;
        match self.hotplug_method {
            HotplugMethod::VirtioMem => {
                if desired_ram < self.boot_ram {
                    return Err(Error::InvalidResizeBelowBootSize(
                        desired_ram,
                        self.boot_ram,
                    ));
                }

                if !self.dynamic {
                    return Ok(region);
                }

                self.virtio_mem_resize(
                    DEFAULT_MEMORY_ZONE,
                    desired_ram - self.boot_ram,
                )?;
                self.current_ram = desired_ram;
            }
            HotplugMethod::Acpi => {
                if desired_ram > self.current_ram {
                    if !self.dynamic {
                        return Ok(region);
                    }

                    region = Some(self.hotplug_ram_region(
                        (desired_ram - self.current_ram) as usize,
                    )?);
                    self.current_ram = desired_ram;
                }
            }
        }
        Ok(region)
    }

    pub fn resize_zone(
        &mut self,
        zone: &MemoryZoneConfig,
        desired_ram: u64,
    ) -> Result<(), Error> {
        if !self.user_provided_zones {
            return Err(Error::ResizeZone);
        }

        if desired_ram < zone.size {
            return Err(Error::InvalidResizeBelowBootSize(
                desired_ram,
                zone.size,
            ));
        }

        self.virtio_mem_resize(&zone.id, desired_ram - zone.size)
    }

    pub fn is_hardlink(f: &File) -> bool {
        let mut stat = MaybeUninit::<libc::stat>::uninit();
        // SAFETY: FFI call with correct arguments
        let ret = unsafe { libc::fstat(f.as_raw_fd(), stat.as_mut_ptr()) };
        if ret != 0 {
            error!("Couldn't fstat the backing file");
            return false;
        }

        // SAFETY: stat is valid
        unsafe { (*stat.as_ptr()).st_nlink as usize > 0 }
    }

    pub fn virtio_mem_plugged_size(&self) -> u64 {
        self.memory_zones
            .values()
            .filter_map(|zone| {
                zone.virtio_mem_zone
                    .as_ref()?
                    .virtio_device
                    .as_ref()
                    .map(|dev| dev.lock().unwrap().plugged_size())
            })
            .sum()
    }

    pub fn memory_zones(&self) -> &MemoryZones {
        &self.memory_zones
    }

    pub fn min_backing_page_size(&self) -> u64 {
        self.memory_zones
            .values()
            .map(|zone| zone.backing_page_size)
            .min()
            .unwrap_or_else(get_page_size)
    }

    pub fn memory_zones_mut(&mut self) -> &mut MemoryZones {
        &mut self.memory_zones
    }

    pub fn memory_range_table(
        &self,
        mode: MemoryRangePolicy,
    ) -> MemoryRangeTable {
        Self::memory_range_table_from_zones(&self.memory_zones, mode)
    }

    fn memory_range_table_from_zones(
        memory_zones: &MemoryZones,
        mode: MemoryRangePolicy,
    ) -> MemoryRangeTable {
        let mut table = MemoryRangeTable::default();

        for memory_zone in memory_zones.values() {
            if matches!(mode, MemoryRangePolicy::SkipPersisted)
                && memory_zone.snapshot_policy == MemoryZoneSnapshotPolicy::Skip
            {
                // Skip generating ranges for memory zones excluded from
                // snapshots
                continue;
            }

            if let Some(virtio_mem_zone) = memory_zone.virtio_mem_zone() {
                table.extend(virtio_mem_zone.plugged_ranges());
            }

            for region in memory_zone.regions() {
                let gpa = region.start_addr().raw_value();
                let len = region.len();

                let shared_file_offset = region.file_offset().filter(|_| {
                    region.flags() & libc::MAP_SHARED == libc::MAP_SHARED
                });

                match mode {
                    MemoryRangePolicy::Full => {}
                    MemoryRangePolicy::SkipPersisted => {
                        // Content already persisted through the backing file.
                        if let Some(file_offset) = shared_file_offset
                            && Self::is_hardlink(file_offset.file())
                        {
                            continue;
                        }
                    }
                    MemoryRangePolicy::Sparse => {
                        if let Some(file_offset) = shared_file_offset
                            && let Some(ranges) =
                                Self::sparse_extents(file_offset, gpa, len)
                        {
                            for range in ranges {
                                table.push(range);
                            }
                            continue;
                        }
                    }
                }

                table.push(MemoryRange { gpa, length: len });
            }
        }

        // Memory zones iterate in hash order.
        table.sort();
        table
    }

    /// Return the populated extents of a memory range, or `None` if the
    /// caller should fall back onto sending the entire region.
    fn sparse_extents(
        file_offset: &FileOffset,
        gpa: u64,
        len: u64,
    ) -> Option<Vec<MemoryRange>> {
        let offset = file_offset.start();
        let end = offset + len;
        let mut cursor = offset;
        let mut ranges = Vec::new();
        loop {
            match next_data_extent(file_offset.file().as_fd(), cursor, end) {
                Ok(Some((data_offset, ext_len))) => {
                    let range_gpa = data_offset
                        .checked_sub(offset)
                        .and_then(|delta| gpa.checked_add(delta))?;
                    ranges.push(MemoryRange {
                        gpa: range_gpa,
                        length: ext_len,
                    });
                    cursor = data_offset + ext_len;
                }
                Ok(None) => break,
                Err(_) => return None,
            }
        }
        Some(ranges)
    }

    pub fn snapshot_data(&self) -> MemoryManagerSnapshotData {
        MemoryManagerSnapshotData {
            memory_ranges: self.snapshot_memory_ranges.clone(),
            guest_ram_region_states: self
                .guest_ram_regions
                .iter()
                .map(GuestRamRegionState::from)
                .collect(),
            start_of_device_area: self.start_of_device_area.0,
            boot_ram: self.boot_ram,
            current_ram: self.current_ram,
            arch_mem_regions: self.arch_mem_regions.clone(),
            hotplug_slots: self.hotplug_slots.clone(),
            next_memory_slot: self.next_memory_slot.load(Ordering::SeqCst),
            selected_slot: self.selected_slot,
            next_hotplug_slot: self.next_hotplug_slot,
            snapshot_mode: SnapshotMode::Full,
            platform_device_area_size: self.platform_device_area_size,
        }
    }

    /// Restore the final ACPI state after migration has populated guest memory.
    pub(crate) fn restore_state(
        &mut self,
        snapshot: &Snapshot,
    ) -> Result<(), ComponentError> {
        let state: MemoryManagerSnapshotData = snapshot.to_state()?;
        self.hotplug_slots = state.hotplug_slots;
        self.selected_slot = state.selected_slot;
        self.next_hotplug_slot = state.next_hotplug_slot;
        Ok(())
    }

    pub fn memory_slot_fds(&self) -> HashMap<u32, RawFd> {
        let mut memory_slot_fds = HashMap::new();
        for guest_ram_region in &self.guest_ram_regions {
            let slot = guest_ram_region.region.slot().unwrap();
            let file = guest_ram_region.region.file_offset().unwrap().file();
            memory_slot_fds.insert(slot, file.as_raw_fd());
        }
        memory_slot_fds
    }

    pub fn acpi_address(&self) -> Option<GuestAddress> {
        self.acpi_address
    }

    pub fn num_guest_ram_mappings(&self) -> u32 {
        self.guest_ram_regions.len() as u32
    }

    #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
    pub fn uefi_flash(&self) -> &GuestRegion {
        self.uefi_flash.as_ref().unwrap()
    }

    #[cfg(all(target_arch = "x86_64", feature = "guest_debug"))]
    pub fn coredump_memory_regions(
        &self,
        mem_offset: u64,
    ) -> CoredumpMemoryRegions {
        let mut regions: Vec<_> = self
            .guest_ram_regions
            .iter()
            .map(|guest_ram_region| &guest_ram_region.region)
            .collect();
        regions.sort_unstable_by_key(|region| region.start_addr());

        let mut mem_offset_in_elf = mem_offset;
        let mut ram_maps = BTreeMap::new();
        for region in regions {
            ram_maps.insert(
                region.start_addr().raw_value(),
                CoredumpMemoryRegion {
                    mem_offset_in_elf,
                    mem_size: region.len(),
                },
            );
            mem_offset_in_elf += region.len();
        }

        CoredumpMemoryRegions { ram_maps }
    }

    #[cfg(all(target_arch = "x86_64", feature = "guest_debug"))]
    pub fn coredump_iterate_save_mem(
        &mut self,
        dump_state: &DumpState,
    ) -> result::Result<(), GuestDebuggableError> {
        let snapshot_memory_ranges =
            self.memory_range_table(MemoryRangePolicy::Full);

        if snapshot_memory_ranges.is_empty() {
            return Ok(());
        }

        let coredump_file = dump_state.file.as_ref().unwrap();

        let guest_memory = self.guest_memory.memory();
        let mut total_bytes: u64 = 0;

        for range in snapshot_memory_ranges.ranges() {
            let mut offset: u64 = 0;
            loop {
                let bytes_written = guest_memory
                    .write_volatile_to(
                        GuestAddress(range.gpa + offset),
                        &mut coredump_file.as_fd(),
                        (range.length - offset) as usize,
                    )
                    .map_err(|e| GuestDebuggableError::WriteGuestMemory {
                        address: range.gpa + offset,
                        source: e,
                    })?;
                offset += bytes_written as u64;
                total_bytes += bytes_written as u64;

                if offset == range.length {
                    break;
                }
            }
        }

        debug!("coredump total bytes {total_bytes}");
        Ok(())
    }
}

struct MemoryNotify {
    slot_id: usize,
}

impl Aml for MemoryNotify {
    fn to_aml_bytes(&self, sink: &mut dyn acpi_tables::AmlSink) {
        let object = aml::Path::new(&format!("M{:03}", self.slot_id));
        aml::If::new(
            &aml::Equal::new(&aml::Arg(0), &self.slot_id),
            vec![&aml::Notify::new(&object, &aml::Arg(1))],
        )
        .to_aml_bytes(sink);
    }
}

struct MemorySlot {
    slot_id: usize,
}

impl Aml for MemorySlot {
    fn to_aml_bytes(&self, sink: &mut dyn acpi_tables::AmlSink) {
        aml::Device::new(
            format!("M{:03}", self.slot_id).as_str().into(),
            vec![
                &aml::Name::new("_HID".into(), &aml::EISAName::new("PNP0C80")),
                &aml::Name::new("_UID".into(), &self.slot_id),
                /*
                _STA return value:
                Bit [0] – Set if the device is present.
                Bit [1] – Set if the device is enabled and decoding its resources.
                Bit [2] – Set if the device should be shown in the UI.
                Bit [3] – Set if the device is functioning properly (cleared if device failed its diagnostics).
                Bit [4] – Set if the battery is present.
                Bits [31:5] – Reserved (must be cleared).
                */
                &aml::Method::new(
                    "_STA".into(),
                    0,
                    false,
                    // Call into MSTA method which will interrogate device
                    vec![&aml::Return::new(&aml::MethodCall::new(
                        "MSTA".into(),
                        vec![&self.slot_id],
                    ))],
                ),
                // Get details of memory
                &aml::Method::new(
                    "_CRS".into(),
                    0,
                    false,
                    // Call into MCRS which provides actual memory details
                    vec![&aml::Return::new(&aml::MethodCall::new(
                        "MCRS".into(),
                        vec![&self.slot_id],
                    ))],
                ),
            ],
        )
        .to_aml_bytes(sink);
    }
}

struct MemorySlots {
    slots: usize,
}

impl Aml for MemorySlots {
    fn to_aml_bytes(&self, sink: &mut dyn acpi_tables::AmlSink) {
        for slot_id in 0..self.slots {
            MemorySlot { slot_id }.to_aml_bytes(sink);
        }
    }
}

struct MemoryMethods {
    slots: usize,
}

impl Aml for MemoryMethods {
    fn to_aml_bytes(&self, sink: &mut dyn acpi_tables::AmlSink) {
        // Add "MTFY" notification method
        let mut memory_notifies = Vec::new();
        for slot_id in 0..self.slots {
            memory_notifies.push(MemoryNotify { slot_id });
        }

        let mut memory_notifies_refs: Vec<&dyn Aml> = Vec::new();
        for memory_notifier in memory_notifies.iter() {
            memory_notifies_refs.push(memory_notifier);
        }

        aml::Method::new("MTFY".into(), 2, true, memory_notifies_refs)
            .to_aml_bytes(sink);

        // MSCN method
        aml::Method::new(
            "MSCN".into(),
            0,
            true,
            vec![
                // Take lock defined above
                &aml::Acquire::new("MLCK".into(), 0xffff),
                &aml::Store::new(&aml::Local(0), &aml::ZERO),
                &aml::While::new(
                    &aml::LessThan::new(&aml::Local(0), &self.slots),
                    vec![
                        // Write slot number (in first argument) to I/O port
                        // via field
                        &aml::Store::new(
                            &aml::Path::new("\\_SB_.MHPC.MSEL"),
                            &aml::Local(0),
                        ),
                        // Check if MINS bit is set (inserting)
                        &aml::If::new(
                            &aml::Equal::new(
                                &aml::Path::new("\\_SB_.MHPC.MINS"),
                                &aml::ONE,
                            ),
                            // Notify device if it is
                            vec![
                                &aml::MethodCall::new(
                                    "MTFY".into(),
                                    vec![&aml::Local(0), &aml::ONE],
                                ),
                                // Reset MINS bit
                                &aml::Store::new(
                                    &aml::Path::new("\\_SB_.MHPC.MINS"),
                                    &aml::ONE,
                                ),
                            ],
                        ),
                        // Check if MRMV bit is set
                        &aml::If::new(
                            &aml::Equal::new(
                                &aml::Path::new("\\_SB_.MHPC.MRMV"),
                                &aml::ONE,
                            ),
                            // Notify device if it is (with the eject constant
                            // 0x3)
                            vec![
                                &aml::MethodCall::new(
                                    "MTFY".into(),
                                    vec![&aml::Local(0), &3u8],
                                ),
                                // Reset MRMV bit
                                &aml::Store::new(
                                    &aml::Path::new("\\_SB_.MHPC.MRMV"),
                                    &aml::ONE,
                                ),
                            ],
                        ),
                        &aml::Add::new(
                            &aml::Local(0),
                            &aml::Local(0),
                            &aml::ONE,
                        ),
                    ],
                ),
                // Release lock
                &aml::Release::new("MLCK".into()),
            ],
        )
        .to_aml_bytes(sink);

        // Memory status method
        aml::Method::new(
            "MSTA".into(),
            1,
            true,
            vec![
                // Take lock defined above
                &aml::Acquire::new("MLCK".into(), 0xffff),
                // Write slot number (in first argument) to I/O port via field
                &aml::Store::new(
                    &aml::Path::new("\\_SB_.MHPC.MSEL"),
                    &aml::Arg(0),
                ),
                &aml::Store::new(&aml::Local(0), &aml::ZERO),
                // Check if MEN_ bit is set, if so make the local variable 0xf
                // (see _STA for details of meaning)
                &aml::If::new(
                    &aml::Equal::new(
                        &aml::Path::new("\\_SB_.MHPC.MEN_"),
                        &aml::ONE,
                    ),
                    vec![&aml::Store::new(&aml::Local(0), &0xfu8)],
                ),
                // Release lock
                &aml::Release::new("MLCK".into()),
                // Return 0 or 0xf
                &aml::Return::new(&aml::Local(0)),
            ],
        )
        .to_aml_bytes(sink);

        // Memory range method
        aml::Method::new(
            "MCRS".into(),
            1,
            true,
            vec![
                // Take lock defined above
                &aml::Acquire::new("MLCK".into(), 0xffff),
                // Write slot number (in first argument) to I/O port via field
                &aml::Store::new(
                    &aml::Path::new("\\_SB_.MHPC.MSEL"),
                    &aml::Arg(0),
                ),
                &aml::Name::new(
                    "MR64".into(),
                    &aml::ResourceTemplate::new(vec![
                        &aml::AddressSpace::new_memory(
                            aml::AddressSpaceCacheable::Cacheable,
                            true,
                            0x0000_0000_0000_0000u64,
                            0xFFFF_FFFF_FFFF_FFFEu64,
                            None,
                        ),
                    ]),
                ),
                &aml::CreateQWordField::new(
                    &aml::Path::new("MINL"),
                    &aml::Path::new("MR64"),
                    &14usize,
                ),
                &aml::CreateDWordField::new(
                    &aml::Path::new("MINH"),
                    &aml::Path::new("MR64"),
                    &18usize,
                ),
                &aml::CreateQWordField::new(
                    &aml::Path::new("MAXL"),
                    &aml::Path::new("MR64"),
                    &22usize,
                ),
                &aml::CreateDWordField::new(
                    &aml::Path::new("MAXH"),
                    &aml::Path::new("MR64"),
                    &26usize,
                ),
                &aml::CreateQWordField::new(
                    &aml::Path::new("LENL"),
                    &aml::Path::new("MR64"),
                    &38usize,
                ),
                &aml::CreateDWordField::new(
                    &aml::Path::new("LENH"),
                    &aml::Path::new("MR64"),
                    &42usize,
                ),
                &aml::Store::new(
                    &aml::Path::new("MINL"),
                    &aml::Path::new("\\_SB_.MHPC.MHBL"),
                ),
                &aml::Store::new(
                    &aml::Path::new("MINH"),
                    &aml::Path::new("\\_SB_.MHPC.MHBH"),
                ),
                &aml::Store::new(
                    &aml::Path::new("LENL"),
                    &aml::Path::new("\\_SB_.MHPC.MHLL"),
                ),
                &aml::Store::new(
                    &aml::Path::new("LENH"),
                    &aml::Path::new("\\_SB_.MHPC.MHLH"),
                ),
                &aml::Add::new(
                    &aml::Path::new("MAXL"),
                    &aml::Path::new("MINL"),
                    &aml::Path::new("LENL"),
                ),
                &aml::Add::new(
                    &aml::Path::new("MAXH"),
                    &aml::Path::new("MINH"),
                    &aml::Path::new("LENH"),
                ),
                &aml::If::new(
                    &aml::LessThan::new(
                        &aml::Path::new("MAXL"),
                        &aml::Path::new("MINL"),
                    ),
                    vec![&aml::Add::new(
                        &aml::Path::new("MAXH"),
                        &aml::ONE,
                        &aml::Path::new("MAXH"),
                    )],
                ),
                &aml::Subtract::new(
                    &aml::Path::new("MAXL"),
                    &aml::Path::new("MAXL"),
                    &aml::ONE,
                ),
                // Release lock
                &aml::Release::new("MLCK".into()),
                &aml::Return::new(&aml::Path::new("MR64")),
            ],
        )
        .to_aml_bytes(sink);
    }
}

impl Aml for MemoryManager {
    fn to_aml_bytes(&self, sink: &mut dyn acpi_tables::AmlSink) {
        if let Some(acpi_address) = self.acpi_address {
            // Memory Hotplug Controller
            aml::Device::new(
                "_SB_.MHPC".into(),
                vec![
                    &aml::Name::new("_HID".into(), &aml::EISAName::new("PNP0A06")),
                    &aml::Name::new("_UID".into(), &"Memory Hotplug Controller"),
                    // Mutex to protect concurrent access as we write to choose slot and then read back status
                    &aml::Mutex::new("MLCK".into(), 0),
                    &aml::Name::new(
                        "_CRS".into(),
                        &aml::ResourceTemplate::new(vec![&aml::AddressSpace::new_memory(
                            aml::AddressSpaceCacheable::NotCacheable,
                            true,
                            acpi_address.0,
                            acpi_address.0 + MEMORY_MANAGER_ACPI_SIZE as u64 - 1,
                            None,
                        )]),
                    ),
                    // OpRegion and Fields map MMIO range into individual field values
                    &aml::OpRegion::new(
                        "MHPR".into(),
                        aml::OpRegionSpace::SystemMemory,
                        &(acpi_address.0 as usize),
                        &MEMORY_MANAGER_ACPI_SIZE,
                    ),
                    &aml::Field::new(
                        "MHPR".into(),
                        aml::FieldAccessType::DWord,
                        aml::FieldLockRule::NoLock,
                        aml::FieldUpdateRule::Preserve,
                        vec![
                            aml::FieldEntry::Named(*b"MHBL", 32), // Base (low 4 bytes)
                            aml::FieldEntry::Named(*b"MHBH", 32), // Base (high 4 bytes)
                            aml::FieldEntry::Named(*b"MHLL", 32), // Length (low 4 bytes)
                            aml::FieldEntry::Named(*b"MHLH", 32), // Length (high 4 bytes)
                        ],
                    ),
                    &aml::Field::new(
                        "MHPR".into(),
                        aml::FieldAccessType::DWord,
                        aml::FieldLockRule::NoLock,
                        aml::FieldUpdateRule::Preserve,
                        vec![
                            aml::FieldEntry::Reserved(128),
                            aml::FieldEntry::Named(*b"MHPX", 32), // PXM
                        ],
                    ),
                    &aml::Field::new(
                        "MHPR".into(),
                        aml::FieldAccessType::Byte,
                        aml::FieldLockRule::NoLock,
                        aml::FieldUpdateRule::WriteAsZeroes,
                        vec![
                            aml::FieldEntry::Reserved(160),
                            aml::FieldEntry::Named(*b"MEN_", 1), // Enabled
                            aml::FieldEntry::Named(*b"MINS", 1), // Inserting
                            aml::FieldEntry::Named(*b"MRMV", 1), // Removing
                            aml::FieldEntry::Named(*b"MEJ0", 1), // Ejecting
                        ],
                    ),
                    &aml::Field::new(
                        "MHPR".into(),
                        aml::FieldAccessType::DWord,
                        aml::FieldLockRule::NoLock,
                        aml::FieldUpdateRule::Preserve,
                        vec![
                            aml::FieldEntry::Named(*b"MSEL", 32), // Selector
                            aml::FieldEntry::Named(*b"MOEV", 32), // Event
                            aml::FieldEntry::Named(*b"MOSC", 32), // OSC
                        ],
                    ),
                    &MemoryMethods {
                        slots: self.hotplug_slots.len(),
                    },
                    &MemorySlots {
                        slots: self.hotplug_slots.len(),
                    },
                ],
            )
            .to_aml_bytes(sink);
        } else {
            aml::Device::new(
                "_SB_.MHPC".into(),
                vec![
                    &aml::Name::new(
                        "_HID".into(),
                        &aml::EISAName::new("PNP0A06"),
                    ),
                    &aml::Name::new(
                        "_UID".into(),
                        &"Memory Hotplug Controller",
                    ),
                    // Empty MSCN for GED
                    &aml::Method::new("MSCN".into(), 0, true, vec![]),
                ],
            )
            .to_aml_bytes(sink);
        }

        // The 32 bit PCI window holds no reserved ranges, but the 64 bit one
        // can span one, so only the ranges above 4 GiB need declaring.
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        {
            let reserved: Vec<_> = self
                .arch_mem_regions
                .iter()
                .filter(|r| {
                    r.r_type == RegionType::Reserved
                        && r.base >= layout::RAM_64BIT_START.raw_value()
                })
                .map(|r| {
                    aml::AddressSpace::new_memory(
                        aml::AddressSpaceCacheable::NotCacheable,
                        true,
                        r.base,
                        r.base + r.size as u64 - 1,
                        None,
                    )
                })
                .collect();

            if !reserved.is_empty() {
                let crs: Vec<&dyn Aml> =
                    reserved.iter().map(|r| r as &dyn Aml).collect();
                aml::Device::new(
                    "_SB_.MRSV".into(),
                    vec![
                        &aml::Name::new(
                            "_HID".into(),
                            &aml::EISAName::new("PNP0C02"),
                        ),
                        &aml::Name::new("_UID".into(), &"Reserved Memory"),
                        &aml::Name::new(
                            "_CRS".into(),
                            &aml::ResourceTemplate::new(crs),
                        ),
                    ],
                )
                .to_aml_bytes(sink);
            }
        }
    }
}

impl Pausable for MemoryManager {}

impl Drop for MemoryManager {
    fn drop(&mut self) {
        if let Some(uffd_handler) = self.uffd_handler.take() {
            Self::stop_uffd_workers(
                &uffd_handler.uffd_registry,
                uffd_handler.workers,
            );
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct MemoryManagerSnapshotData {
    memory_ranges: MemoryRangeTable,
    #[serde(alias = "guest_ram_mappings")]
    guest_ram_region_states: Vec<GuestRamRegionState>,
    start_of_device_area: u64,
    boot_ram: u64,
    current_ram: u64,
    arch_mem_regions: Vec<ArchMemRegion>,
    hotplug_slots: Vec<HotPlugState>,
    next_memory_slot: u32,
    selected_slot: usize,
    next_hotplug_slot: usize,
    #[serde(default)]
    snapshot_mode: SnapshotMode,
    // Missing in snapshots from releases with the 1 MiB area
    #[serde(default = "legacy_platform_device_area_size")]
    platform_device_area_size: u64,
}

impl MemoryManager {
    /// Takes a snapshot that writes guest memory in `mode`
    pub fn snapshot_with_mode(
        &mut self,
        mode: SnapshotMode,
    ) -> result::Result<Snapshot, ComponentError> {
        let memory_ranges =
            self.memory_range_table(MemoryRangePolicy::SkipPersisted);

        // A delta needs the copy-on-write restore source and its memory layout
        if mode == SnapshotMode::Delta {
            let Some(source) = &self.cow_source else {
                return Err(ComponentError::Snapshot(
                    Error::SnapshotDeltaWithoutCowRestore.into(),
                ));
            };
            if memory_ranges != source.ranges {
                return Err(ComponentError::Snapshot(
                    Error::SnapshotDeltaLayoutChanged.into(),
                ));
            }
        }

        // Store locally this list of ranges as it will be used through the
        // send() method. The point is to avoid the
        // duplication of code regarding the creation of the path for each
        // region. The 'snapshot' step creates the list of memory regions,
        // including information about the need to copy a memory region or
        // not. This saves the 'send' step having to go through the same
        // process, and instead it can directly proceed with storing the
        // memory range content for the ranges requiring it.
        self.snapshot_memory_ranges = memory_ranges;

        Ok(Snapshot::from_data(SnapshotData::new_from_state(
            &MemoryManagerSnapshotData {
                snapshot_mode: mode,
                ..self.snapshot_data()
            },
        )?))
    }
}

impl Snapshottable for MemoryManager {
    fn id(&self) -> String {
        MEMORY_MANAGER_SNAPSHOT_ID.to_string()
    }

    fn snapshot(&mut self) -> result::Result<Snapshot, ComponentError> {
        self.snapshot_with_mode(SnapshotMode::Full)
    }
}

impl MemoryManager {
    /// Writes the guest memory of the snapshot into the directory `dir`.
    pub(crate) fn send(
        &self,
        snapshot: &Snapshot,
        dir: &Path,
    ) -> result::Result<(), Error> {
        if self.snapshot_memory_ranges.is_empty() {
            return Ok(());
        }

        let state: MemoryManagerSnapshotData =
            snapshot.to_state().map_err(Error::SnapshotData)?;
        if state.snapshot_mode == SnapshotMode::Delta {
            let source = self
                .cow_source
                .as_ref()
                .ok_or(Error::SnapshotDeltaWithoutCowSource)?;
            let guest_memory = self.guest_memory.memory();
            // No merge gap, so a restore keeps the unchanged pages shared
            let entries = private_guest_ranges(&*guest_memory, source, 0)?
                .into_iter()
                .map(|(_, range)| range)
                .collect();
            let path = dir.join(SNAPSHOT_DELTA_FILENAME);
            return write_memory_delta(&*guest_memory, entries, &path);
        }

        let memory_file_path = dir.join(SNAPSHOT_FILENAME);

        let mut memory_file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&memory_file_path)
            .map_err(|source| Error::SnapshotCreate {
                path: memory_file_path.clone(),
                source,
            })?;

        let total_len: u64 = self
            .snapshot_memory_ranges
            .ranges()
            .iter()
            .map(|r| r.length)
            .sum();

        let guest_memory = self.guest_memory.memory();

        if let Some(source) = &self.cow_source
            && source.ranges == self.snapshot_memory_ranges
        {
            match clone_file_range(&source.file, &memory_file, total_len) {
                Ok(()) => {
                    return write_private_pages(
                        &*guest_memory,
                        source,
                        &mut memory_file,
                    );
                }
                Err(e) => {
                    warn!(
                        "Snapshot: restore source not cloned, writing all guest memory: {e}"
                    );
                }
            }
        }

        // Pre-size the file so per-region write_at lands at the dense-layout
        // offset. On filesystems that support sparse files unwritten bytes
        // become real holes; on others the kernel zero-fills the allocation,
        // which is still byte-correct. If extending the file is not
        // supported by the destination filesystem (some FUSE backends
        // reject ftruncate-extend with EOPNOTSUPP), fall back to the dense
        // write path which never writes past the growing EOF.
        let sparse_layout = memory_file.set_len(total_len).is_ok();

        let mut file_cursor: u64 = 0;

        for range in self.snapshot_memory_ranges.ranges() {
            let mut wrote_sparse = false;
            if sparse_layout
                && let Some(region) =
                    guest_memory.find_region(GuestAddress(range.gpa))
                && (region.flags() & libc::MAP_SHARED) == libc::MAP_SHARED
                && let Some(file_offset) = region.file_offset()
            {
                let region_base = region.start_addr().raw_value();
                let in_fd_off = file_offset.start()
                    + range
                        .gpa
                        .checked_sub(region_base)
                        .expect("range outside its region");
                wrote_sparse = write_region_sparse(
                    file_offset.file(),
                    in_fd_off,
                    &memory_file,
                    file_cursor,
                    range.length,
                )
                .map_err(Error::SnapshotWriteSparse)?;
            }

            if !wrote_sparse {
                // Dense fallback: anonymous mmap or hugetlbfs (no
                // SEEK_HOLE).
                write_guest_range(
                    &*guest_memory,
                    &mut memory_file,
                    file_cursor,
                    range.gpa,
                    range.length,
                )?;
            }

            file_cursor += range.length;
        }

        debug_assert_eq!(file_cursor, total_len);
        Ok(())
    }
}

impl Migratable for MemoryManager {
    // Track writes made while the bulk copy is in progress.
    fn start_dirty_log(&mut self) -> result::Result<(), ComponentError> {
        for guest_ram_region in &self.guest_ram_regions {
            let region = &guest_ram_region.region;
            region
                .start_dirty_log()
                .map_err(|source| Error::StartDirtyLog {
                    address: region.start_addr().raw_value(),
                    source,
                })
                .map_err(|e| ComponentError::StartDirtyLog(e.into()))?;
        }

        Ok(())
    }

    fn stop_dirty_log(&mut self) -> result::Result<(), ComponentError> {
        for guest_ram_region in &self.guest_ram_regions {
            let region = &guest_ram_region.region;
            region
                .stop_dirty_log()
                .map_err(|source| Error::StopDirtyLog {
                    address: region.start_addr().raw_value(),
                    source,
                })
                .map_err(|e| ComponentError::StopDirtyLog(e.into()))?;
        }

        Ok(())
    }

    // Generate a table for the pages that are dirty. The dirty pages are
    // collapsed together in the table if they are contiguous.
    fn dirty_log(
        &mut self,
    ) -> result::Result<MemoryRangeTable, ComponentError> {
        let page_size = get_page_size();
        let mut table = MemoryRangeTable::default();
        for guest_ram_region in &self.guest_ram_regions {
            let region: &GuestRegion = guest_ram_region.region.as_ref();
            let gpa = region.start_addr().raw_value();
            let slot = region.slot().unwrap();
            let vm_dirty_bitmap = self
                .vm
                .get_dirty_log(slot, gpa, region.len())
                .map_err(Error::GetDirtyLog)
                .map_err(|e| ComponentError::DirtyLog(e.into()))?;
            let vmm_dirty_bitmap = region.deref().bitmap().get_and_reset();

            let dirty_bitmap = vm_dirty_bitmap
                .iter()
                .zip(vmm_dirty_bitmap.iter())
                .map(|(x, y)| x | y);

            let ranges_before = table.ranges().len();
            table.extend_from_dirty_bitmap(dirty_bitmap, gpa, page_size);
            let slot_ranges = &table.ranges()[ranges_before..];

            trace!(
                "Dirty memory range table for slot {}: ranges = {} size = {} KiB",
                slot,
                slot_ranges.len(),
                slot_ranges.iter().map(|r| r.length).sum::<u64>() / 1024,
            );
        }
        Ok(table)
    }
}

// Streams guest memory `[gpa, gpa + length)` into `file` at `file_offset`.
pub(crate) fn write_guest_range<M: GuestMemoryBackend>(
    guest_memory: &M,
    file: &mut File,
    file_offset: u64,
    gpa: u64,
    length: u64,
) -> result::Result<(), Error> {
    file.seek(SeekFrom::Start(file_offset))
        .map_err(Error::SnapshotSeek)?;
    let mut offset: u64 = 0;
    // Manual partial-write loop preserves the workaround for
    // https://github.com/rust-vmm/vm-memory/issues/174
    while offset < length {
        let bytes_written = guest_memory
            .write_volatile_to(
                GuestAddress(gpa + offset),
                file,
                (length - offset) as usize,
            )
            .map_err(Error::SnapshotWrite)?;
        offset += bytes_written as u64;
    }
    Ok(())
}

// Returns the guest ranges that no longer read from the restore source,
// each with its offset in the memory file of that source. Runs of unchanged
// pages of `merge_gap` pages or less between them are joined in.
fn private_guest_ranges<M: GuestMemoryBackend>(
    guest_memory: &M,
    source: &CowSource,
    merge_gap: u64,
) -> result::Result<Vec<(u64, MemoryRange)>, Error> {
    let mut ranges = Vec::new();
    let mut file_offset: u64 = 0;
    for range in source.ranges.ranges() {
        let host_addr = guest_memory
            .get_host_address(GuestAddress(range.gpa))
            .map_err(Error::LocateGuestRange)?;
        let private_ranges = source
            .pagemap
            .private_ranges(host_addr as u64, range.length, merge_gap)
            .map_err(Error::ReadPagemap)?;
        for private in private_ranges {
            ranges.push((
                file_offset + private.start,
                MemoryRange {
                    gpa: range.gpa + private.start,
                    length: private.end - private.start,
                },
            ));
        }
        file_offset += range.length;
    }
    Ok(ranges)
}

// Writes the guest pages that no longer read from the restore source over
// the clone of that source in `file`.
fn write_private_pages<M: GuestMemoryBackend>(
    guest_memory: &M,
    source: &CowSource,
    file: &mut File,
) -> result::Result<(), Error> {
    for (file_offset, range) in
        private_guest_ranges(guest_memory, source, PRIVATE_PAGES_MERGE_GAP)?
    {
        write_guest_range(
            guest_memory,
            file,
            file_offset,
            range.gpa,
            range.length,
        )?;
    }
    Ok(())
}

// Reports whether every saved range is page-aligned and lies wholly inside a
// single plain private-anonymous guest region — the MAP_FIXED overlay
// preconditions. File-backed regions are rejected: their stale mapping
// metadata would misdirect a later snapshot or fd consumer.
fn is_restore_cow_compatible<M: GuestMemoryBackend>(
    guest_memory: &M,
    saved_regions: &MemoryRangeTable,
) -> bool {
    let page_size = get_page_size();
    let mut file_offset: u64 = 0;
    for range in saved_regions.ranges() {
        if !file_offset.is_multiple_of(page_size)
            || !range.gpa.is_multiple_of(page_size)
            || !range.length.is_multiple_of(page_size)
        {
            return false;
        }
        let Some(end) = range.gpa.checked_add(range.length) else {
            return false;
        };
        let ok = guest_memory
            .find_region(GuestAddress(range.gpa))
            .is_some_and(|r| {
                r.file_offset().is_none()
                    && end <= r.start_addr().raw_value() + r.len()
            });
        if !ok {
            return false;
        }
        let Some(next) = file_offset.checked_add(range.length) else {
            return false;
        };
        file_offset = next;
    }
    true
}

// Maps each saved range over its guest RAM window, re-applying the owning
// region's reserve policy and the THP policy. Ranges must have passed
// `is_restore_cow_compatible`.
fn do_mmap_cow_saved_regions<M: GuestMemoryBackend<R = GuestRegion>>(
    guest_memory: &M,
    memory_file: &File,
    saved_regions: &MemoryRangeTable,
    thp: bool,
) -> Result<(), Error> {
    let mut file_offset: u64 = 0;
    for range in saved_regions.ranges() {
        // Zones map with their own reserve setting, so take MAP_NORESERVE
        // from the region actually backing this range rather than from the
        // global memory config.
        let reserve_flag = guest_memory
            .find_region(GuestAddress(range.gpa))
            .map(|region| region.flags() & libc::MAP_NORESERVE)
            .ok_or_else(|| {
                Error::SnapshotMmap(io::Error::other(
                    "saved range outside guest memory",
                ))
            })?;
        let host_addr = guest_memory
            .get_host_address(GuestAddress(range.gpa))
            .map_err(|e| Error::SnapshotMmap(io::Error::other(e)))?;
        let length = range.length as usize;
        // SAFETY: the window is page-aligned, wholly inside a live private
        // anonymous region nothing consumes yet, so the MAP_FIXED replacement
        // cannot clobber foreign mappings. The fd stays valid for the call.
        let ret = unsafe {
            libc::mmap(
                host_addr.cast(),
                length,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_FIXED | reserve_flag,
                memory_file.as_raw_fd(),
                file_offset as libc::off_t,
            )
        };
        if ret == libc::MAP_FAILED {
            return Err(Error::SnapshotMmap(io::Error::last_os_error()));
        }
        if thp {
            // SAFETY: ret/length name the private mapping just installed above.
            let adv =
                unsafe { libc::madvise(ret, length, libc::MADV_HUGEPAGE) };
            if adv != 0 {
                warn!(
                    "Restore (mode=copyonwrite): MADV_HUGEPAGE failed: {}",
                    io::Error::last_os_error()
                );
            }
        }
        file_offset =
            file_offset.checked_add(range.length).ok_or_else(|| {
                Error::SnapshotMmap(io::Error::other(
                    "snapshot range file offset overflow",
                ))
            })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn guest_ram_stays_clear_of_reserved() {
        use arch::RegionType;

        use super::ArchMemRegion;
        use super::base_clear_of_reserved;
        use super::size_clear_of_reserved;

        const GIB: u64 = 1 << 30;
        let regions = vec![ArchMemRegion {
            base: 1012 * GIB,
            size: (12 * GIB) as usize,
            r_type: RegionType::Reserved,
        }];

        // An ACPI window crossing the range extends its full size past it.
        assert_eq!(
            size_clear_of_reserved(&regions, 1001 * GIB, 15 * GIB).unwrap(),
            38 * GIB
        );
        assert_eq!(
            size_clear_of_reserved(&regions, 8 * GIB, 8 * GIB).unwrap(),
            8 * GIB
        );

        // Overlapping hotplugged RAM or virtio-mem regions are placed after it.
        assert_eq!(
            base_clear_of_reserved(&regions, 1008 * GIB, 8 * GIB),
            1024 * GIB
        );
        assert_eq!(
            base_clear_of_reserved(&regions, 1001 * GIB, 64 * GIB),
            1024 * GIB
        );
        assert_eq!(base_clear_of_reserved(&regions, 8 * GIB, 8 * GIB), 8 * GIB);
    }

    use std::io::Read;
    use std::io::Seek;
    use std::io::SeekFrom;
    use std::io::Write;
    use std::os::unix::fs::FileExt;

    use vm_migration::protocol::MemoryRange;
    use vm_migration::protocol::MemoryRangeTable;

    use super::*;

    struct RecordingUffdMemorySource {
        attempts: Arc<Mutex<Vec<(u64, u64)>>>,
        fail_next: bool,
    }

    impl UffdMemorySource for RecordingUffdMemorySource {
        fn resolve(
            &mut self,
            _uffd_fd: BorrowedFd<'_>,
            range: &UffdRange,
            page_idx: u64,
        ) -> Result<(), io::Error> {
            self.attempts
                .lock()
                .unwrap()
                .push((range.host_addr, page_idx));

            if self.fail_next {
                self.fail_next = false;
                return Err(io::Error::other("test source failure"));
            }

            Ok(())
        }

        fn requires_uffd_minor_mode(&self) -> bool {
            false
        }
    }

    #[test]
    fn uffd_prefault_skips_served_and_loading_pages_across_ranges() {
        let page = get_page_size();
        let ranges = [
            UffdRange {
                host_addr: 0x10_0000,
                length: 2 * page,
                source_offset: 0,
                page_size: page,
            },
            UffdRange {
                host_addr: 0x20_0000,
                length: page,
                source_offset: 2 * page,
                page_size: page,
            },
        ];
        let pages = UffdPages::new(&ranges);
        pages.complete_loading(
            UffdPage {
                range_idx: 0,
                page_idx: 0,
            },
            true,
        );
        pages.loading.lock().unwrap().insert(UffdPage {
            range_idx: 0,
            page_idx: 1,
        });

        let attempts = Arc::new(Mutex::new(Vec::new()));
        let mut source: Box<dyn UffdMemorySource> =
            Box::new(RecordingUffdMemorySource {
                attempts: Arc::clone(&attempts),
                fail_next: false,
            });
        let uffd_file = tempfile::tempfile().unwrap();

        assert!(
            MemoryManager::uffd_prefault(
                uffd_file.as_fd(),
                &ranges,
                &mut source,
                &pages
            )
            .unwrap()
        );
        assert!(
            !MemoryManager::uffd_prefault(
                uffd_file.as_fd(),
                &ranges,
                &mut source,
                &pages
            )
            .unwrap()
        );
        assert_eq!(*attempts.lock().unwrap(), vec![(ranges[1].host_addr, 0)]);
        assert!(pages.served[1].is_bit_set(0));
        assert_eq!(pages.remaining.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn cow_restore_maps_data_and_reads_holes_as_zero() {
        let page = get_page_size();
        let gm =
            GuestMemory::from_ranges(&[(GuestAddress(0), (2 * page) as usize)])
                .unwrap()
                .memory();

        let mut file = tempfile::tempfile().unwrap();
        file.write_all(&vec![0xabu8; page as usize]).unwrap();
        file.set_len(2 * page).unwrap();
        file.seek(SeekFrom::Start(0)).unwrap();

        let mut table = MemoryRangeTable::default();
        table.push(MemoryRange {
            gpa: 0,
            length: 2 * page,
        });

        assert!(is_restore_cow_compatible(&*gm, &table));
        do_mmap_cow_saved_regions(&*gm, &file, &table, false).unwrap();

        assert_eq!(gm.read_obj::<u8>(GuestAddress(0)).unwrap(), 0xab);
        assert_eq!(gm.read_obj::<u8>(GuestAddress(page - 1)).unwrap(), 0xab);
        assert_eq!(gm.read_obj::<u8>(GuestAddress(page)).unwrap(), 0);
        assert_eq!(gm.read_obj::<u8>(GuestAddress(2 * page - 1)).unwrap(), 0);

        // Copy-on-write: guest writes must not reach the file.
        gm.write_obj::<u8>(0x5a, GuestAddress(0)).unwrap();
        let mut back = [0u8; 1];
        file.seek(SeekFrom::Start(0)).unwrap();
        file.read_exact(&mut back).unwrap();
        assert_eq!(back[0], 0xab);
    }

    #[test]
    fn cow_snapshot_writes_private_pages_over_the_source() {
        let page = get_page_size();
        let gm = GuestMemory::from_ranges(&[(
            GuestAddress(0),
            (16 * page) as usize,
        )])
        .unwrap()
        .memory();
        let mut file = tempfile::tempfile().unwrap();
        for i in 0..16u8 {
            file.write_all(&vec![i + 1; page as usize]).unwrap();
        }
        let mut ranges = MemoryRangeTable::default();
        ranges.push(MemoryRange {
            gpa: 0,
            length: 16 * page,
        });
        do_mmap_cow_saved_regions(&*gm, &file, &ranges, false).unwrap();
        let source = CowSource {
            file,
            ranges,
            pagemap: PageMap::open().unwrap(),
        };
        gm.write_obj::<u8>(0x55, GuestAddress(page)).unwrap();
        gm.write_obj::<u8>(0x77, GuestAddress(12 * page + 9))
            .unwrap();

        let mut snapshot = tempfile::tempfile().unwrap();
        let mut content = vec![0u8; (16 * page) as usize];
        source.file.read_exact_at(&mut content, 0).unwrap();
        snapshot.write_all(&content).unwrap();
        write_private_pages(&*gm, &source, &mut snapshot).unwrap();

        let mut got = vec![0u8; (16 * page) as usize];
        snapshot.read_exact_at(&mut got, 0).unwrap();
        let mut want = vec![0u8; (16 * page) as usize];
        gm.read_slice(&mut want, GuestAddress(0)).unwrap();
        assert!(got == want);
        assert_eq!(content[page as usize], 2);
        assert_eq!(got[page as usize], 0x55);
    }

    #[test]
    fn cow_restore_rejects_unaligned_or_out_of_region_ranges() {
        let page = get_page_size();
        let gm = GuestMemory::from_ranges(&[(GuestAddress(0), page as usize)])
            .unwrap()
            .memory();

        let mut unaligned = MemoryRangeTable::default();
        unaligned.push(MemoryRange {
            gpa: 1,
            length: page,
        });
        assert!(!is_restore_cow_compatible(&*gm, &unaligned));

        let mut spanning = MemoryRangeTable::default();
        spanning.push(MemoryRange {
            gpa: 0,
            length: 2 * page,
        });
        assert!(!is_restore_cow_compatible(&*gm, &spanning));
    }

    #[test]
    fn memory_delta_restores_private_pages_over_the_base() {
        let page = get_page_size();
        let mut file = tempfile::tempfile().unwrap();
        for i in 0..16u8 {
            file.write_all(&vec![i + 1; page as usize]).unwrap();
        }
        let mut ranges = MemoryRangeTable::default();
        ranges.push(MemoryRange {
            gpa: 0,
            length: 16 * page,
        });

        // The VM that is snapshotted
        let before = GuestMemory::from_ranges(&[(
            GuestAddress(0),
            (16 * page) as usize,
        )])
        .unwrap()
        .memory();
        do_mmap_cow_saved_regions(&*before, &file, &ranges, false).unwrap();
        let source = CowSource {
            file,
            ranges,
            pagemap: PageMap::open().unwrap(),
        };
        before.write_obj::<u8>(0x55, GuestAddress(page)).unwrap();
        before
            .write_slice(&vec![0; page as usize], GuestAddress(6 * page))
            .unwrap();
        before
            .write_obj::<u8>(0x77, GuestAddress(12 * page + 9))
            .unwrap();
        let entries = private_guest_ranges(&*before, &source, 0)
            .unwrap()
            .into_iter()
            .map(|(_, range)| range)
            .collect();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(SNAPSHOT_DELTA_FILENAME);
        write_memory_delta(&*before, entries, &path).unwrap();

        // The VM restored from the base and the delta
        let after = GuestMemory::from_ranges(&[(
            GuestAddress(0),
            (16 * page) as usize,
        )])
        .unwrap()
        .memory();
        do_mmap_cow_saved_regions(&*after, &source.file, &source.ranges, false)
            .unwrap();
        apply_memory_delta(&*after, &path, &source.ranges).unwrap();

        let mut want = vec![0u8; (16 * page) as usize];
        before.read_slice(&mut want, GuestAddress(0)).unwrap();
        let mut got = vec![0u8; (16 * page) as usize];
        after.read_slice(&mut got, GuestAddress(0)).unwrap();
        assert!(got == want);

        // Only the delta pages are private, the rest still read from the base
        let host_addr = after.get_host_address(GuestAddress(0)).unwrap() as u64;
        assert_eq!(
            source
                .pagemap
                .private_ranges(host_addr, 16 * page, 0)
                .unwrap(),
            vec![page..2 * page, 6 * page..7 * page, 12 * page..13 * page]
        );
    }

    #[test]
    fn cow_restore_rejects_file_backed_region() {
        let page = get_page_size();
        let backing = tempfile::tempfile().unwrap();
        backing.set_len(page).unwrap();
        let region = MmapRegion::build(
            Some(FileOffset::new(backing, 0)),
            page as usize,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED,
        )
        .unwrap();
        let gm = GuestMemory::from_regions(vec![
            vm_memory::GuestRegionMmap::new(region, GuestAddress(0))
                .unwrap()
                .into(),
        ])
        .unwrap()
        .memory();

        let mut table = MemoryRangeTable::default();
        table.push(MemoryRange {
            gpa: 0,
            length: page,
        });
        assert!(!is_restore_cow_compatible(&*gm, &table));
    }

    #[test]
    fn cow_restore_honors_region_reserve_and_thp() {
        let page = get_page_size();
        let mut file = tempfile::tempfile().unwrap();
        file.write_all(&vec![0xcdu8; page as usize]).unwrap();

        for extra_flags in [0, libc::MAP_NORESERVE] {
            let region = MmapRegion::build(
                None,
                page as usize,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | extra_flags,
            )
            .unwrap();
            let gm = GuestMemory::from_regions(vec![
                vm_memory::GuestRegionMmap::new(region, GuestAddress(0))
                    .unwrap()
                    .into(),
            ])
            .unwrap()
            .memory();

            let mut table = MemoryRangeTable::default();
            table.push(MemoryRange {
                gpa: 0,
                length: page,
            });
            do_mmap_cow_saved_regions(&*gm, &file, &table, true).unwrap();
            assert_eq!(gm.read_obj::<u8>(GuestAddress(0)).unwrap(), 0xcd);
        }
    }

    #[test]
    fn snapshot_state_without_mode_reads_as_full() {
        let data = MemoryManagerSnapshotData {
            memory_ranges: MemoryRangeTable::default(),
            guest_ram_region_states: Vec::new(),
            start_of_device_area: 0,
            boot_ram: 0,
            current_ram: 0,
            arch_mem_regions: Vec::new(),
            hotplug_slots: Vec::new(),
            next_memory_slot: 0,
            selected_slot: 0,
            next_hotplug_slot: 0,
            snapshot_mode: SnapshotMode::Delta,
            platform_device_area_size: PLATFORM_DEVICE_AREA_SIZE,
        };
        let mut json = serde_json::to_value(&data).unwrap();
        assert_eq!(json["snapshot_mode"], "Delta");

        // A snapshot from a release without the field
        json.as_object_mut().unwrap().remove("snapshot_mode");
        let old: MemoryManagerSnapshotData =
            serde_json::from_value(json).unwrap();
        assert_eq!(old.snapshot_mode, SnapshotMode::Full);
    }

    #[test]
    fn restore_prefault_uses_plugged_virtio_mem_blocks() {
        let block_size = 2 << 20;
        let hugepage_size = 4 * block_size;
        // The saved bitmap marks two nonadjacent blocks in the second
        // hugepage as plugged. Prefault should select that page exactly once.
        let bitmap = [false, false, false, false, false, true, false, true];
        let hotplug_size = bitmap.len() as u64 * block_size;
        let region: GuestRegion = vm_memory::GuestRegionMmap::from_range(
            GuestAddress(0),
            hotplug_size as usize,
            None,
        )
        .unwrap()
        .into();
        let region_addr = region.as_ptr() as usize;

        let config = MemoryZoneConfig {
            id: "mem0".to_string(),
            hugepages: true,
            hugepage_size: Some(hugepage_size),
            ..Default::default()
        };
        let mut zone = MemoryZone::new(
            false,
            true,
            hugepage_size,
            false,
            config.snapshot_policy,
        );
        zone.virtio_mem_zone = Some(VirtioMemZone {
            region: Arc::new(region),
            virtio_device: None,
            hotplugged_size: 2 * block_size,
            hugepages: true,
            // The live bitmap starts with all blocks unplugged, as it does
            // before the device restores its saved state.
            blocks_state: Arc::new(Mutex::new(BlocksState::new(hotplug_size))),
        });
        let zones = MemoryZones::from([(config.id.clone(), zone)]);

        let mem_state = MemState {
            avail_features: 0,
            acked_features: 0,
            config: Default::default(),
            blocks_state: serde_json::from_value(
                serde_json::json!({ "bitmap": bitmap }),
            )
            .unwrap(),
        };
        let mut devices = Snapshot::default();
        devices.add_snapshot(
            config.id.clone(),
            Snapshot::new_from_state(&mem_state).unwrap(),
        );

        let regions = MemoryManager::prefault_regions_from_zones(
            &[config],
            &zones,
            Some(true),
            Some(&devices),
        )
        .unwrap();
        let [range] = regions.as_slice() else {
            panic!("Expected one prefault range for the shared hugepage");
        };
        assert_eq!(range.addr, region_addr + hugepage_size as usize);
        assert_eq!(range.size, hugepage_size as usize);
        assert_eq!(range.page_size, hugepage_size as usize);
    }

    #[test]
    fn memory_range_table_respects_snapshot_policy() {
        let page = get_page_size();
        let make_region = |gpa: u64| {
            let region = MmapRegion::build(
                None,
                page as usize,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            )
            .unwrap();
            Arc::new(
                vm_memory::GuestRegionMmap::new(region, GuestAddress(gpa))
                    .unwrap()
                    .into(),
            )
        };

        let mut auto_zone = MemoryZone::new(
            false,
            false,
            page,
            false,
            MemoryZoneSnapshotPolicy::Auto,
        );
        auto_zone.regions.push(make_region(0));

        let mut skip_zone = MemoryZone::new(
            false,
            false,
            page,
            false,
            MemoryZoneSnapshotPolicy::Skip,
        );
        skip_zone.regions.push(make_region(page));

        let mut zones = MemoryZones::new();
        zones.insert("auto".to_string(), auto_zone);
        zones.insert("skip".to_string(), skip_zone);

        // Snapshots (SkipPersisted) omit zones with
        // MemoryZoneSnapshotPolicy::Skip
        let snapshot_table = MemoryManager::memory_range_table_from_zones(
            &zones,
            MemoryRangePolicy::SkipPersisted,
        );
        assert_eq!(
            snapshot_table.ranges(),
            &[MemoryRange {
                gpa: 0,
                length: page
            }]
        );

        // Full (coredump, postcopy) and Sparse (precopy) include all zones
        for mode in [MemoryRangePolicy::Full, MemoryRangePolicy::Sparse] {
            let table =
                MemoryManager::memory_range_table_from_zones(&zones, mode);
            assert_eq!(
                table.ranges(),
                &[
                    MemoryRange {
                        gpa: 0,
                        length: page
                    },
                    MemoryRange {
                        gpa: page,
                        length: page
                    },
                ]
            );
        }
    }
}
