// Copyright © 2026 Cloud Hypervisor Authors
//
// SPDX-License-Identifier: Apache-2.0
//

use std::borrow::Borrow;
use std::fmt;
use std::io;
use std::mem;
use std::ops::Deref;
use std::os::fd::AsFd;
use std::process;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::Weak;

use log::error;
use log::info;
use log::warn;
use thiserror::Error;
use util::flatten_error_chain_to_string;
use vm_memory::Address;
use vm_memory::FileOffset;
use vm_memory::GuestAddress;
use vm_memory::GuestAddressSpace;
use vm_memory::GuestMemoryAtomic;
use vm_memory::GuestMemoryError;
use vm_memory::GuestMemoryLoadGuard;
use vm_memory::GuestMemoryRegion;
use vm_memory::GuestMemoryRegionBytes;
use vm_memory::GuestRegionCollection;
use vm_memory::GuestRegionCollectionError;
use vm_memory::GuestRegionMmap;
use vm_memory::GuestUsize;
use vm_memory::MemoryRegionAddress;
use vm_memory::MmapRegion;
use vm_memory::VolatileSlice;
use vm_memory::bitmap::AtomicBitmap;
use vm_memory::bitmap::BS;
use vm_memory::bitmap::NewBitmap;
use vm_memory::mmap::FromRangesError;
use vm_memory::mmap::MmapRegionBuilder;
use vm_memory::mmap::MmapRegionError;

use crate::MemorySlotAllocator;
use crate::aligned_mapping::AlignedMapping;

/// Errors registering guest memory with the hypervisor.
#[derive(Error, Debug)]
pub enum Error {
    /// The region is already registered.
    #[error("Guest region is already registered")]
    AlreadyRegistered,
    /// The region is not registered.
    #[error("Guest region is not registered")]
    NotRegistered,
    /// The region was constructed without a VM.
    #[error("Guest region has no VM")]
    MissingVm,
    /// The hypervisor rejected the memory region.
    #[error("Failed to create the user memory region")]
    CreateRegion(#[source] hypervisor::HypervisorVmError),
    /// The hypervisor could not remove the old registration.
    #[error("Failed to remove the user memory region")]
    RemoveRegion(#[source] hypervisor::HypervisorVmError),
    /// The guest address range overflows.
    #[error("Guest memory range overflows at {0:#x}")]
    InvalidGuestAddress(u64),
    /// Private memory cannot be recreated without preserving its guest_memfd.
    #[error("Cannot move a private memory region")]
    MovePrivateRegion,
    /// The aligned file mapping could not be allocated.
    #[error("Failed to map the backing file")]
    FileMapping(#[source] io::Error),
    /// The raw mapping could not be wrapped.
    #[error("Failed to create the mmap region")]
    MmapRegion(#[source] MmapRegionError),
}

/// A region of guest memory backed by an mmap allocation.
pub struct GuestRegion {
    region: GuestRegionMmap<AtomicBitmap>,
    // Owns the allocation because a MmapRegion built from a raw pointer does
    // not unmap it on drop. Must follow `region` so the backing is freed last.
    aligned_mapping: Option<AlignedMapping>,
    vm: Option<Arc<dyn hypervisor::Vm>>,
    slot_allocator: Option<Arc<MemorySlotAllocator>>,
    slot: Option<u32>,
    registered: Mutex<bool>,
    mergeable: bool,
    readonly: bool,
    log_dirty_pages: bool,
    visibility: hypervisor::MemoryVisibility,
}

impl fmt::Debug for GuestRegion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GuestRegion")
            .field("region", &self.region)
            .field("slot", &self.slot)
            .field("mergeable", &self.mergeable)
            .finish_non_exhaustive()
    }
}

impl GuestRegion {
    /// Wrap a mapping and reserve a slot without registering it with the VM.
    #[expect(clippy::too_many_arguments)]
    pub fn from_mmap(
        mapping: MmapRegion<AtomicBitmap>,
        guest_addr: GuestAddress,
        vm: Arc<dyn hypervisor::Vm>,
        slot_allocator: Arc<MemorySlotAllocator>,
        mergeable: bool,
        readonly: bool,
        log_dirty_pages: bool,
        visibility: hypervisor::MemoryVisibility,
    ) -> Result<Self, Error> {
        let region = GuestRegionMmap::new(mapping, guest_addr)
            .ok_or(Error::InvalidGuestAddress(guest_addr.raw_value()))?;
        let slot = slot_allocator.next_memory_slot();
        Ok(Self {
            region,
            aligned_mapping: None,
            vm: Some(vm),
            slot_allocator: Some(slot_allocator),
            slot: Some(slot),
            registered: Mutex::new(false),
            mergeable,
            readonly,
            log_dirty_pages,
            visibility,
        })
    }

    /// Create a shared file mapping with the requested host address alignment.
    /// The returned region owns the allocation but is not registered yet.
    pub fn from_file(
        file_offset: FileOffset,
        size: usize,
        alignment: usize,
        guest_addr: GuestAddress,
        prot: i32,
        vm: Arc<dyn hypervisor::Vm>,
        slot_allocator: Arc<MemorySlotAllocator>,
    ) -> Result<Self, Error> {
        guest_addr
            .checked_add(size as u64)
            .ok_or(Error::InvalidGuestAddress(guest_addr.raw_value()))?;
        let backing = AlignedMapping::mmap(
            size as u64,
            alignment,
            prot,
            file_offset.file().as_fd(),
            file_offset.start(),
            0,
        )
        .map_err(Error::FileMapping)?;
        // SAFETY: backing owns the allocation and is retained until this region
        // is dropped. The non-owning mmap Arc cannot escape GuestRegion.
        let mapping = unsafe {
            MmapRegionBuilder::new_with_bitmap(
                size,
                AtomicBitmap::with_len(size),
            )
            .with_raw_mmap_pointer(backing.addr())
            .with_file_offset(file_offset)
            .with_mmap_prot(prot)
            .with_mmap_flags(libc::MAP_SHARED)
            .build()
        }
        .map_err(Error::MmapRegion)?;
        let mut region = Self::from_mmap(
            mapping,
            guest_addr,
            vm,
            slot_allocator,
            false,
            false,
            false,
            hypervisor::MemoryVisibility::Shared,
        )?;
        region.aligned_mapping = Some(backing);
        Ok(region)
    }

    /// Register the region with the hypervisor.
    pub fn register(&self) -> Result<(), Error> {
        let vm = self.vm.as_ref().ok_or(Error::MissingVm)?;
        let guest_phys_addr = self.region.start_addr().raw_value();
        let memory_size = self.region.size();
        let userspace_addr = self.region.as_ptr();
        {
            let mut registered = self.registered.lock().unwrap();
            if *registered {
                return Err(Error::AlreadyRegistered);
            }
            // SAFETY: the region keeps its mapping alive until after slot
            // removal.
            unsafe {
                vm.create_user_memory_region(
                    self.slot.unwrap(),
                    guest_phys_addr,
                    memory_size,
                    userspace_addr,
                    self.readonly,
                    self.log_dirty_pages,
                    self.visibility,
                )
            }
            .map_err(Error::CreateRegion)?;
            *registered = true;
        }

        // SAFETY: the address and size are valid since the
        // mmap succeeded.
        let ret = unsafe {
            libc::madvise(
                userspace_addr.cast::<libc::c_void>(),
                memory_size as libc::size_t,
                libc::MADV_DONTDUMP,
            )
        };
        if ret != 0 {
            let e = io::Error::last_os_error();
            warn!("Failed to mark memory as MADV_DONTDUMP: {e}");
        }

        // Mark the pages as mergeable if explicitly asked for.
        if self.mergeable {
            // SAFETY: the address and size are valid since the
            // mmap succeeded.
            let ret = unsafe {
                libc::madvise(
                    userspace_addr.cast::<libc::c_void>(),
                    memory_size as libc::size_t,
                    libc::MADV_MERGEABLE,
                )
            };
            if ret != 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINVAL) {
                    warn!(
                        "Failed to mark memory as mergeable: Kernel not configured with CONFIG_KSM"
                    );
                } else {
                    warn!("Failed to mark memory as mergeable: {err}");
                }
            }
        }

        info!(
            "Created userspace mapping: {:#x} -> {:#x} {:#x}",
            guest_phys_addr, userspace_addr as usize, memory_size
        );

        Ok(())
    }

    /// Start hypervisor tracking and clear the bitmap of VMM writes.
    pub fn start_dirty_log(&self) -> Result<(), hypervisor::HypervisorVmError> {
        if self.log_dirty_pages && *self.registered.lock().unwrap() {
            // SAFETY: This region owns the slot and its backing mapping.
            unsafe {
                self.vm.as_ref().unwrap().start_dirty_log_region(
                    self.slot.unwrap(),
                    self.start_addr().raw_value(),
                    self.len(),
                    self.region.as_ptr(),
                )?;
            }
        }
        self.region.deref().bitmap().reset();
        Ok(())
    }

    /// Stop hypervisor dirty logging without discarding the bitmap of VMM
    /// writes.
    pub fn stop_dirty_log(&self) -> Result<(), hypervisor::HypervisorVmError> {
        if self.log_dirty_pages && *self.registered.lock().unwrap() {
            // SAFETY: This region owns the slot and its backing mapping.
            unsafe {
                self.vm.as_ref().unwrap().stop_dirty_log_region(
                    self.slot.unwrap(),
                    self.start_addr().raw_value(),
                    self.len(),
                    self.region.as_ptr(),
                )?;
            }
        }
        Ok(())
    }

    /// The reserved slot, including before registration.
    pub fn slot(&self) -> Option<u32> {
        self.slot
    }

    /// Unregister the region without releasing its slot.
    pub fn unregister(&self) -> Result<(), Error> {
        let mut registered = self.registered.lock().unwrap();
        if !*registered {
            return Err(Error::NotRegistered);
        }
        let vm = self.vm.as_ref().unwrap();
        let guest_phys_addr = self.region.start_addr().raw_value();
        let memory_size = self.region.size();
        let userspace_addr = self.region.as_ptr();
        // SAFETY: the region keeps its mapping alive until after slot removal.
        unsafe {
            vm.remove_user_memory_region(
                self.slot.unwrap(),
                guest_phys_addr,
                memory_size,
                userspace_addr,
                self.readonly,
            )
        }
        .map_err(Error::RemoveRegion)?;
        *registered = false;

        info!(
            "Removed userspace mapping: {:#x} -> {:#x} {:#x}",
            guest_phys_addr, userspace_addr as usize, memory_size
        );

        Ok(())
    }

    /// Whether registration with the hypervisor has succeeded.
    pub fn is_registered(&self) -> bool {
        *self.registered.lock().unwrap()
    }

    /// Move a region to a new guest address without replacing its mapping.
    /// Unregistered regions remain unregistered. If removing a registered
    /// region fails, its old registration remains. If replacement fails,
    /// the slot stays reserved so the caller can restore the registration.
    pub fn move_guest_address(
        &mut self,
        guest_addr: GuestAddress,
    ) -> Result<(), Error> {
        let region =
            GuestRegionMmap::with_arc(self.region.get_mmap(), guest_addr)
                .ok_or(Error::InvalidGuestAddress(guest_addr.raw_value()))?;
        if !*self.registered.get_mut().unwrap() {
            self.region = region;
            return Ok(());
        }
        if self.visibility != hypervisor::MemoryVisibility::Shared {
            return Err(Error::MovePrivateRegion);
        }
        if self.region.start_addr() == guest_addr {
            return Ok(());
        }
        self.unregister()?;
        let old = mem::replace(&mut self.region, region);
        if let Err(e) = self.register() {
            self.region = old;
            return Err(e);
        }
        Ok(())
    }
}

impl Deref for GuestRegion {
    type Target = MmapRegion<AtomicBitmap>;

    fn deref(&self) -> &Self::Target {
        &self.region
    }
}

impl GuestMemoryRegion for GuestRegion {
    type B = AtomicBitmap;

    fn len(&self) -> GuestUsize {
        self.region.len()
    }

    fn start_addr(&self) -> GuestAddress {
        self.region.start_addr()
    }

    fn bitmap(&self) -> BS<'_, Self::B> {
        self.region.bitmap()
    }

    fn get_host_address(
        &self,
        addr: MemoryRegionAddress,
    ) -> Result<*mut u8, GuestMemoryError> {
        self.region.get_host_address(addr)
    }

    fn file_offset(&self) -> Option<&FileOffset> {
        self.region.file_offset()
    }

    fn get_slice(
        &self,
        offset: MemoryRegionAddress,
        count: usize,
    ) -> Result<VolatileSlice<'_, BS<'_, Self::B>>, GuestMemoryError> {
        self.region.get_slice(offset, count)
    }

    #[cfg(target_os = "linux")]
    fn is_hugetlbfs(&self) -> Option<bool> {
        self.region.is_hugetlbfs()
    }
}

impl GuestMemoryRegionBytes for GuestRegion {}

impl From<GuestRegionMmap<AtomicBitmap>> for GuestRegion {
    fn from(region: GuestRegionMmap<AtomicBitmap>) -> Self {
        Self {
            region,
            aligned_mapping: None,
            vm: None,
            slot_allocator: None,
            slot: None,
            registered: Mutex::new(false),
            mergeable: false,
            readonly: false,
            log_dirty_pages: false,
            visibility: hypervisor::MemoryVisibility::Shared,
        }
    }
}

impl Drop for GuestRegion {
    fn drop(&mut self) {
        let memory_size = self.region.size();
        let userspace_addr = self.region.as_ptr();
        if *self.registered.get_mut().unwrap()
            && let Err(e) = self.unregister()
        {
            error!(
                "FATAL: Error releasing memory region: {}",
                flatten_error_chain_to_string(&e)
            );
            process::exit(1);
        }
        if self.mergeable {
            // SAFETY: the address and size are valid as the region was
            // previously advised.
            let ret = unsafe {
                libc::madvise(
                    userspace_addr.cast::<libc::c_void>(),
                    memory_size as libc::size_t,
                    libc::MADV_UNMERGEABLE,
                )
            };

            if ret != 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINVAL) {
                    warn!(
                        "Failed to mark memory as unmergeable: Kernel not configured with CONFIG_KSM"
                    );
                } else {
                    warn!("Failed to mark memory as unmergeable: {err}");
                }
            }
        }
        if let Some(slot) = self.slot {
            self.slot_allocator.as_ref().unwrap().free_memory_slot(slot);
        }
    }
}

/// Receives changes to guest memory regions. Callbacks may read the address
/// space but must not change it or register another notifier on it.
pub trait GuestMemoryNotification: Send + Sync {
    /// Called after a region is added.
    fn region_added(&self, region: &GuestRegion);

    /// Called after a region is removed.
    fn region_removed(&self, region: &GuestRegion);
}

/// A wrapper for mutable set of guest memory ranges
#[derive(Clone, Debug)]
pub struct GuestMemory {
    regions: GuestMemoryAtomic<GuestRegionCollection<GuestRegion>>,
    // Weak: notifiers may hold a clone of this GuestMemory, so a strong ref
    // would form a cycle. Dropped notifiers are pruned lazily.
    notifiers: Arc<Mutex<Vec<Weak<dyn GuestMemoryNotification>>>>,
}

impl GuestMemory {
    /// Creates an address space with the given initial regions.
    fn new(regions: GuestRegionCollection<GuestRegion>) -> Self {
        Self {
            regions: GuestMemoryAtomic::new(regions),
            notifiers: Arc::default(),
        }
    }

    /// Registers a notifier for future region changes.
    pub fn add_notifier(&self, notifier: Weak<dyn GuestMemoryNotification>) {
        let mut notifiers = self.notifiers.lock().unwrap();
        notifiers.retain(|weak| weak.strong_count() != 0);
        notifiers.push(notifier);
    }

    /// Adds a region and notifies all observers. Overlapping regions will be
    /// rejected.
    pub fn add_region(
        &self,
        region: &Arc<GuestRegion>,
    ) -> Result<(), GuestRegionCollectionError> {
        let active: Vec<_>;
        {
            let mut notifiers = self.notifiers.lock().unwrap();
            self.regions
                .lock()
                .unwrap()
                .replace(self.memory().insert_region(Arc::clone(region))?);
            notifiers.retain(|weak| weak.strong_count() != 0);
            active = notifiers.iter().filter_map(Weak::upgrade).collect();
            for notifier in &active {
                notifier.region_added(region);
            }
        }
        Ok(())
    }

    /// Removes a region and notifies all observers. Returns the region matching
    /// the exact base and size.
    pub fn remove_region(
        &self,
        base: GuestAddress,
        size: GuestUsize,
    ) -> Result<Arc<GuestRegion>, GuestRegionCollectionError> {
        let active: Vec<_>;
        let region = {
            let mut notifiers = self.notifiers.lock().unwrap();
            let guard = self.regions.lock().unwrap();
            let (regions, region) = self.memory().remove_region(base, size)?;
            guard.replace(regions);
            notifiers.retain(|weak| weak.strong_count() != 0);
            active = notifiers.iter().filter_map(Weak::upgrade).collect();
            for notifier in &active {
                notifier.region_removed(&region);
            }
            region
        };
        Ok(region)
    }

    /// Creates guest memory from non-overlapping regions sorted by guest
    /// address.
    pub fn from_regions(
        regions: Vec<GuestRegion>,
    ) -> Result<Self, GuestRegionCollectionError> {
        GuestRegionCollection::from_regions(regions).map(Self::new)
    }

    /// Creates guest memory from shared, non-overlapping regions sorted by
    /// guest address.
    pub fn from_arc_regions(
        regions: Vec<Arc<GuestRegion>>,
    ) -> Result<Self, GuestRegionCollectionError> {
        GuestRegionCollection::from_arc_regions(regions).map(Self::new)
    }

    /// Allocates anonymous regions from non-overlapping ranges sorted by guest
    /// address.
    pub fn from_ranges(
        ranges: &[(GuestAddress, usize)],
    ) -> Result<Self, FromRangesError> {
        Self::from_ranges_with_files(
            ranges.iter().map(|&(addr, size)| (addr, size, None)),
        )
    }

    /// Allocates regions from sorted, non-overlapping ranges with optional
    /// backing files.
    pub fn from_ranges_with_files<A, T>(
        ranges: T,
    ) -> Result<Self, FromRangesError>
    where
        A: Borrow<(GuestAddress, usize, Option<FileOffset>)>,
        T: IntoIterator<Item = A>,
    {
        let regions = ranges
            .into_iter()
            .map(|range| {
                let (addr, size, file) = range.borrow();
                GuestRegionMmap::from_range(*addr, *size, file.clone())
                    .map(GuestRegion::from)
            })
            .collect::<Result<Vec<_>, _>>()?;
        Self::from_regions(regions).map_err(Into::into)
    }
}

impl GuestAddressSpace for GuestMemory {
    type M = GuestRegionCollection<GuestRegion>;
    type T = GuestMemoryLoadGuard<Self::M>;

    fn memory(&self) -> Self::T {
        self.regions.memory()
    }
}
