// Copyright 2018 The Chromium OS Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE-BSD-3-Clause file.
//
// Copyright © 2019 Intel Corporation
//
// SPDX-License-Identifier: Apache-2.0 AND BSD-3-Clause

use std::collections::HashMap;
use std::fs::File;
use std::io::Write;
use std::num::Wrapping;
use std::os::fd::BorrowedFd;
use std::sync::atomic::AtomicU8;
use std::sync::{Arc, Mutex};
use std::{cmp, io, result, thread};

use hypervisor::MemoryVisibility;
use libc::EFD_NONBLOCK;
use log::{error, info, warn};
use pci::{PciBarRegion, UNASSIGNED_BAR_ADDRESS};
use seccompiler::SeccompAction;
use virtio_bindings::virtio_config::VIRTIO_F_ACCESS_PLATFORM;
use virtio_queue::Queue;
use vm_allocator::page_size::is_page_size_aligned;
use vm_allocator::{
    FileMappingError, GuestRegionError, MemorySlotAllocator, RangeMap, RangeMapError,
    RangeMapInsertError, validate_page_aligned_file_mapping,
};
use vm_memory::mmap::MmapRegionError;
use vm_memory::{Address, FileOffset, GuestAddress};
use vm_migration::{MigratableError, Pausable};
use vm_virtio::{AccessPlatform, AccessType, VirtioDeviceType};
use vmm_sys_util::eventfd::EventFd;

use crate::epoll_helper::EpollHelperError;
use crate::seccomp_filters::Thread;
use crate::thread_helper::spawn_virtio_thread;
use crate::{
    ActivateError, ActivateResult, Error, FeatureError, FeatureResult, GuestMemory, GuestRegion,
    MmapRegion, PauseCommon, VIRTIO_F_RING_INDIRECT_DESC,
};

#[derive(Debug)]
pub enum VirtioInterruptType {
    Config,
    Queue(u16),
}

pub trait VirtioInterrupt: Send + Sync {
    fn trigger(&self, int_type: VirtioInterruptType) -> io::Result<()>;
    fn notifier(&self, _int_type: VirtioInterruptType) -> io::Result<Option<EventFd>> {
        Ok(None)
    }
}

#[derive(thiserror::Error, Debug)]
pub enum SharedMemoryError {
    #[error("Shared memory BAR length must be non-zero")]
    ZeroBarLength,
    #[error("Shared memory BAR base address must be non-zero")]
    UnassignedBarBase,
    #[error("Shared memory BAR base {base:#x} is not page-aligned")]
    UnalignedBarBase { base: u64 },
    #[error("Shared memory BAR length {len:#x} is not page-aligned")]
    UnalignedBarLength { len: u64 },
    #[error("Shared memory BAR range [{base:#x}, +{len:#x}) overflows u64")]
    BarRangeOverflow { base: u64, len: u64 },
    #[error("Too many shared memory regions: {count} exceeds maximum {}", usize::from(u8::MAX) + 1)]
    TooManyRegions { count: usize },
    #[error("Shared memory region {shmid} offset {offset:#x} is not page-aligned")]
    UnalignedRegionOffset { shmid: usize, offset: u64 },
    #[error("Shared memory region {shmid} length {len:#x} is not page-aligned")]
    UnalignedRegionLength { shmid: usize, len: u64 },
    #[error(
        "Shared memory region {shmid} range [{offset:#x}, +{len:#x}) exceeds BAR length {bar_len:#x}"
    )]
    RegionOutOfBounds {
        shmid: usize,
        offset: u64,
        len: u64,
        bar_len: u64,
    },
    #[error("Shared memory region {shmid} overlaps another region")]
    RegionOverlap { shmid: usize },
    #[error("Shared memory BAR is backed by a static mapping")]
    StaticMapping,
    #[error("Shared memory mapping length must be non-zero")]
    ZeroMappingLength,
    #[error("Shared memory sub-range [{offset:#x}, +{len:#x}) overflows u64")]
    SubrangeOverflow { offset: u64, len: u64 },
    #[error("Invalid or empty shared memory region id {shmid}")]
    InvalidShmid { shmid: u8 },
    #[error(
        "Shared memory sub-range [{offset:#x}, +{len:#x}) exceeds region {shmid} length {region_len:#x}"
    )]
    SubrangeOutOfBounds {
        shmid: u8,
        offset: u64,
        len: u64,
        region_len: u64,
    },
    #[error("Shared memory BAR offset {offset:#x} is not page-aligned")]
    UnalignedShmOffset { offset: u64 },
    #[error("Invalid file mapping bounds: {0}")]
    InvalidFileMapping(#[from] FileMappingError),
    #[error("Mapped guest address [{base:#x} + {offset:#x}, +{len:#x}) overflows u64")]
    GuestAddressOverflow { base: u64, offset: u64, len: u64 },
    #[error(
        "Shared memory mapping at BAR offset {offset:#x} length {len:#x} overlaps an existing mapping"
    )]
    MappingOverlap { offset: u64, len: u64 },
    #[error("No shared memory mapping exists at BAR offset {offset:#x} with length {len:#x}")]
    MappingNotFound { offset: u64, len: u64 },
    #[error("Failed to duplicate backing file descriptor")]
    DupFd(#[source] io::Error),
    #[error("Failed to mmap backing file")]
    Mmap(#[source] MmapRegionError),
    #[error("Failed to manage guest memory region")]
    GuestRegion(#[source] GuestRegionError),
}

impl From<SharedMemoryError> for io::Error {
    fn from(err: SharedMemoryError) -> Self {
        match err {
            SharedMemoryError::DupFd(err) => err,
            SharedMemoryError::Mmap(MmapRegionError::Mmap(err)) => err,
            SharedMemoryError::Mmap(err) => io::Error::other(err),
            SharedMemoryError::GuestRegion(err) => io::Error::other(err),
            SharedMemoryError::StaticMapping => io::Error::new(io::ErrorKind::Unsupported, err),
            other => io::Error::new(io::ErrorKind::InvalidInput, other),
        }
    }
}

#[derive(Clone)]
pub struct VirtioSharedMemory {
    pub offset: u64,
    pub len: u64,
}

/// Validated non-empty sub-range `[offset, offset + len)` within a shared
/// memory BAR.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct BarRange {
    offset: u64,
    len: u64,
}

const RESTORE_BAR_PANIC: &str = "FATAL: Failed to restore shared memory BAR mapping";

fn validate_bar_descriptor(
    len: u64,
    region_list: &[VirtioSharedMemory],
) -> Result<(), SharedMemoryError> {
    if len == 0 {
        return Err(SharedMemoryError::ZeroBarLength);
    }
    if !is_page_size_aligned(len) {
        return Err(SharedMemoryError::UnalignedBarLength { len });
    }
    if region_list.len() > usize::from(u8::MAX) + 1 {
        return Err(SharedMemoryError::TooManyRegions {
            count: region_list.len(),
        });
    }

    // Every non-zero region must lie inside `[0, len)` and be pairwise
    // disjoint from all other regions. Pairwise disjoint intervals inside
    // `[0, len)` cannot cover more than `len` bytes in total, guaranteeing
    // that all regions fit within the BAR window without colliding across
    // shmids.
    let mut windows = RangeMap::new();
    for (shmid, shm) in region_list.iter().enumerate() {
        if shm.len == 0 {
            continue;
        }
        if !is_page_size_aligned(shm.offset) {
            return Err(SharedMemoryError::UnalignedRegionOffset {
                shmid,
                offset: shm.offset,
            });
        }
        if !is_page_size_aligned(shm.len) {
            return Err(SharedMemoryError::UnalignedRegionLength {
                shmid,
                len: shm.len,
            });
        }
        if shm.offset.checked_add(shm.len).is_none_or(|end| end > len) {
            return Err(SharedMemoryError::RegionOutOfBounds {
                shmid,
                offset: shm.offset,
                len: shm.len,
                bar_len: len,
            });
        }
        if let Err(err) = windows.insert(shm.offset, shm.len, ()) {
            assert_eq!(err, RangeMapError::Overlap);
            return Err(SharedMemoryError::RegionOverlap { shmid });
        }
    }

    Ok(())
}

/// Validates untrusted mapping alignment and backing-file bounds, returning
/// the validated mapping length as `usize`.
///
/// Alignment is checked before calling `mmap()` because Linux silently rounds
/// unaligned lengths up to a page boundary (exposing trailing bytes) and
/// hypervisors reject unaligned memory slot sizes and guest physical addresses.
fn validate_map_request(range: BarRange, fd_offset: u64) -> Result<usize, SharedMemoryError> {
    if !is_page_size_aligned(range.offset) {
        return Err(SharedMemoryError::UnalignedShmOffset {
            offset: range.offset,
        });
    }
    let (_fd_off, len_usize) = validate_page_aligned_file_mapping(fd_offset, range.len)?;
    Ok(len_usize)
}

struct SharedMemoryBarState {
    bar_base: Option<GuestAddress>,
    mappings: RangeMap<GuestRegion>,
}

struct SharedMemoryBar {
    len: u64,
    region_list: Vec<VirtioSharedMemory>,
    vm: Arc<dyn hypervisor::Vm>,
    slot_allocator: Arc<MemorySlotAllocator>,
    state: Mutex<SharedMemoryBarState>,
}

impl SharedMemoryBar {
    fn resolve_bar_range(
        &self,
        shmid: u8,
        shm_offset: u64,
        len: u64,
    ) -> Result<BarRange, SharedMemoryError> {
        if len == 0 {
            return Err(SharedMemoryError::ZeroMappingLength);
        }
        let shm_end = shm_offset
            .checked_add(len)
            .ok_or(SharedMemoryError::SubrangeOverflow {
                offset: shm_offset,
                len,
            })?;
        let region = self
            .region_list
            .get(usize::from(shmid))
            .filter(|r| r.len > 0)
            .ok_or(SharedMemoryError::InvalidShmid { shmid })?;
        if shm_end > region.len {
            return Err(SharedMemoryError::SubrangeOutOfBounds {
                shmid,
                offset: shm_offset,
                len,
                region_len: region.len,
            });
        }

        // `VirtioSharedMemoryList::new` already verified that every non-zero
        // region satisfies `region.offset + region.len <= self.len`. Since
        // `shm_offset + len <= region.len`, adding `region.offset` cannot
        // overflow or exceed `self.len`.
        let bar_end = region
            .offset
            .checked_add(shm_end)
            .expect("validated region offset + shm_end overflowed");
        assert!(
            bar_end <= self.len,
            "validated BAR range end {bar_end:#x} exceeds BAR length {:#x}",
            self.len
        );
        Ok(BarRange {
            offset: region.offset + shm_offset,
            len,
        })
    }

    fn map_region(
        &self,
        shmid: u8,
        shm_offset: u64,
        len: u64,
        fd: BorrowedFd<'_>,
        fd_offset: u64,
        writable: bool,
    ) -> Result<(), SharedMemoryError> {
        let range = self.resolve_bar_range(shmid, shm_offset, len)?;
        let len_usize = validate_map_request(range, fd_offset)?;

        let mut state = self.state.lock().unwrap();
        let (guest_addr, should_register) = match state.bar_base {
            Some(base) => {
                let guest_addr = base
                    .raw_value()
                    .checked_add(range.offset)
                    .filter(|&addr| addr.checked_add(range.len).is_some())
                    .map(GuestAddress)
                    .ok_or(SharedMemoryError::GuestAddressOverflow {
                        base: base.raw_value(),
                        offset: range.offset,
                        len: range.len,
                    })?;
                assert!(
                    is_page_size_aligned(guest_addr.raw_value()),
                    "validated guest address {:#x} is not page-aligned",
                    guest_addr.raw_value()
                );
                (guest_addr, true)
            }
            None => (GuestAddress(UNASSIGNED_BAR_ADDRESS), false),
        };

        let prot = libc::PROT_READ | if writable { libc::PROT_WRITE } else { 0 };
        state
            .mappings
            .try_insert_with(range.offset, range.len, || {
                let file = File::from(fd.try_clone_to_owned().map_err(SharedMemoryError::DupFd)?);
                // Keep `MAP_SHARED` even for read-only mappings: Linux `dma-buf`
                // rejects `MAP_PRIVATE` with `EINVAL`, and POSIX leaves host
                // write visibility unspecified under `MAP_PRIVATE`.
                let mmap_region = MmapRegion::build(
                    Some(FileOffset::new(file, fd_offset)),
                    len_usize,
                    prot,
                    libc::MAP_SHARED,
                )
                .map_err(SharedMemoryError::Mmap)?;

                let region = GuestRegion::from_mmap(
                    mmap_region,
                    guest_addr,
                    Arc::clone(&self.vm),
                    Arc::clone(&self.slot_allocator),
                    false,
                    !writable,
                    false,
                    MemoryVisibility::Shared,
                )
                .map_err(SharedMemoryError::GuestRegion)?;
                if should_register {
                    region.register().map_err(SharedMemoryError::GuestRegion)?;
                }
                Ok(region)
            })
            .map_err(|err| match err {
                RangeMapInsertError::Map(RangeMapError::Overlap) => {
                    SharedMemoryError::MappingOverlap {
                        offset: range.offset,
                        len: range.len,
                    }
                }
                RangeMapInsertError::Map(other) => {
                    unreachable!("validated BarRange failed RangeMap validation: {other}")
                }
                RangeMapInsertError::Build(err) => err,
            })
    }

    fn unmap_region(&self, shmid: u8, shm_offset: u64, len: u64) -> Result<(), SharedMemoryError> {
        let range = self.resolve_bar_range(shmid, shm_offset, len)?;
        let mut state = self.state.lock().unwrap();
        let region = state.mappings.remove_exact(range.offset, range.len).ok_or(
            SharedMemoryError::MappingNotFound {
                offset: range.offset,
                len: range.len,
            },
        )?;
        // Drop under the mutex so the hypervisor slot is removed before any
        // subsequent map_region, assign, or unassign touches the same range.
        drop(region);
        Ok(())
    }

    fn assign_from_unassigned(
        entries: &mut [(u64, &mut GuestRegion)],
        new_base: GuestAddress,
    ) -> Result<(), SharedMemoryError> {
        let mut failed = None;
        for (idx, (offset, region)) in entries.iter_mut().enumerate() {
            assert!(
                !region.is_registered(),
                "unassigned shared memory BAR contains a registered region at offset {offset:#x}"
            );
            assert!(
                is_page_size_aligned(*offset),
                "stored BAR mapping offset {offset:#x} is not page-aligned"
            );
            let new_gpa = GuestAddress(new_base.raw_value() + *offset);
            if let Err(err) = region
                .move_guest_address(new_gpa)
                .and_then(|()| region.register())
            {
                region
                    .move_guest_address(GuestAddress(UNASSIGNED_BAR_ADDRESS))
                    .expect(RESTORE_BAR_PANIC);
                failed = Some((idx, err));
                break;
            }
        }
        if let Some((failed_idx, err)) = failed {
            for (_, prev_region) in entries[..failed_idx].iter_mut().rev() {
                prev_region.unregister().expect(RESTORE_BAR_PANIC);
                prev_region
                    .move_guest_address(GuestAddress(UNASSIGNED_BAR_ADDRESS))
                    .expect(RESTORE_BAR_PANIC);
            }
            return Err(SharedMemoryError::GuestRegion(err));
        }
        Ok(())
    }

    fn relocate_assigned(
        entries: &mut [(u64, &mut GuestRegion)],
        old_base: GuestAddress,
        new_base: GuestAddress,
    ) -> Result<(), SharedMemoryError> {
        // `RangeMap::iter_mut` yields entries in strictly ascending BAR-offset
        // order. Reversing when moving to a higher base guarantees each
        // relocated slot moves into addresses already vacated by the preceding
        // move (or outside the old BAR), preventing transient slot overlaps.
        if new_base > old_base {
            entries.reverse();
        }
        let mut failed = None;
        for (idx, (offset, region)) in entries.iter_mut().enumerate() {
            assert!(
                region.is_registered(),
                "assigned shared memory BAR contains an unregistered region at offset {offset:#x}"
            );
            assert!(
                is_page_size_aligned(*offset),
                "stored BAR mapping offset {offset:#x} is not page-aligned"
            );
            let new_gpa = GuestAddress(new_base.raw_value() + *offset);
            if let Err(err) = region.move_guest_address(new_gpa) {
                // `GuestRegion::move_guest_address` restores the prior guest
                // address when re-registration fails, leaving the slot removed.
                if !region.is_registered() {
                    region.register().expect(RESTORE_BAR_PANIC);
                }
                failed = Some((idx, err));
                break;
            }
        }
        if let Some((failed_idx, err)) = failed {
            // Unwind previously moved entries in exact reverse order to avoid
            // transient slot overlaps with entries still at their old base.
            for (prev_offset, prev_region) in entries[..failed_idx].iter_mut().rev() {
                let old_gpa = GuestAddress(old_base.raw_value() + *prev_offset);
                prev_region
                    .move_guest_address(old_gpa)
                    .expect(RESTORE_BAR_PANIC);
            }
            return Err(SharedMemoryError::GuestRegion(err));
        }
        Ok(())
    }

    fn assign(&self, new_base: GuestAddress) -> Result<(), SharedMemoryError> {
        let mut state = self.state.lock().unwrap();
        let old_base = state.bar_base;
        if old_base == Some(new_base) {
            return Err(SharedMemoryError::GuestRegion(
                GuestRegionError::AlreadyRegistered,
            ));
        }
        if new_base.raw_value() == UNASSIGNED_BAR_ADDRESS {
            return Err(SharedMemoryError::UnassignedBarBase);
        }
        // Every mapping is page-aligned and satisfies `offset + len <= self.len`,
        // so validating `new_base` alignment and `new_base + self.len` overflow
        // once guarantees every slot lands at a valid, page-aligned GPA.
        if !is_page_size_aligned(new_base.raw_value()) {
            return Err(SharedMemoryError::UnalignedBarBase {
                base: new_base.raw_value(),
            });
        }
        if new_base.raw_value().checked_add(self.len).is_none() {
            return Err(SharedMemoryError::BarRangeOverflow {
                base: new_base.raw_value(),
                len: self.len,
            });
        }

        let mut entries: Vec<(u64, &mut GuestRegion)> = state
            .mappings
            .iter_mut()
            .map(|(offset, _len, region)| (offset, region))
            .collect();
        match old_base {
            Some(old_base) => Self::relocate_assigned(&mut entries, old_base, new_base)?,
            None => Self::assign_from_unassigned(&mut entries, new_base)?,
        }

        state.bar_base = Some(new_base);
        Ok(())
    }

    fn unassign(&self) -> Result<(), SharedMemoryError> {
        let mut state = self.state.lock().unwrap();
        if state.bar_base.is_none() {
            return Err(SharedMemoryError::GuestRegion(
                GuestRegionError::NotRegistered,
            ));
        }

        let mut entries: Vec<&mut GuestRegion> = state
            .mappings
            .iter_mut()
            .map(|(_offset, _len, region)| region)
            .collect();
        let mut failed = None;
        for (idx, region) in entries.iter_mut().enumerate() {
            assert!(
                region.is_registered(),
                "assigned shared memory BAR contains an unregistered region"
            );
            if let Err(err) = region.unregister() {
                failed = Some((idx, err));
                break;
            }
        }
        if let Some((failed_idx, err)) = failed {
            for prev_region in entries[..failed_idx].iter_mut().rev() {
                prev_region.register().expect(RESTORE_BAR_PANIC);
            }
            return Err(SharedMemoryError::GuestRegion(err));
        }
        for region in entries {
            region
                .move_guest_address(GuestAddress(UNASSIGNED_BAR_ADDRESS))
                .expect(RESTORE_BAR_PANIC);
        }

        state.bar_base = None;
        Ok(())
    }
}

#[derive(Clone)]
enum SharedMemoryBacking {
    Static {
        mapping: Arc<Mutex<PciBarRegion>>,
        region_list: Vec<VirtioSharedMemory>,
    },
    Dynamic(Arc<SharedMemoryBar>),
}

/// Shared handle to a virtio shared memory PCI BAR backed either by a single
/// static [`PciBarRegion`] (such as virtio-pmem) or by per-submapping
/// [`GuestRegion`]s managed dynamically in a [`RangeMap`].
///
/// Dynamic sub-mappings each own an independent `mmap` allocation and reserved
/// hypervisor memory slot (`MAP_FIXED` is never used). A single mutex protects
/// the optional assigned BAR guest address and all tracked sub-mappings,
/// serializing `map_region`, `unmap_region`, `clear_mappings`, `assign`, and
/// `unassign`.
#[derive(Clone)]
pub struct VirtioSharedMemoryList {
    backing: SharedMemoryBacking,
}

impl VirtioSharedMemoryList {
    /// Wraps a single statically allocated [`PciBarRegion`].
    pub fn from_static(
        mapping: Arc<Mutex<PciBarRegion>>,
        region_list: Vec<VirtioSharedMemory>,
    ) -> Self {
        Self {
            backing: SharedMemoryBacking::Static {
                mapping,
                region_list,
            },
        }
    }

    /// Creates an unassigned dynamic shared memory BAR spanning `len` bytes.
    ///
    /// Sub-regions mapped before the first [`Self::assign`] retain their host
    /// mapping and reserved slot and are registered once a BAR address is
    /// assigned.
    pub fn new(
        len: u64,
        region_list: Vec<VirtioSharedMemory>,
        vm: Arc<dyn hypervisor::Vm>,
        slot_allocator: Arc<MemorySlotAllocator>,
    ) -> Result<Self, SharedMemoryError> {
        validate_bar_descriptor(len, &region_list)?;

        Ok(Self {
            backing: SharedMemoryBacking::Dynamic(Arc::new(SharedMemoryBar {
                len,
                region_list,
                vm,
                slot_allocator,
                state: Mutex::new(SharedMemoryBarState {
                    bar_base: None,
                    mappings: RangeMap::new(),
                }),
            })),
        })
    }

    /// Returns the currently assigned BAR base address, if any.
    pub fn bar_address(&self) -> Option<GuestAddress> {
        match &self.backing {
            SharedMemoryBacking::Static { mapping, .. } => mapping.lock().unwrap().bar_address(),
            SharedMemoryBacking::Dynamic(bar) => bar.state.lock().unwrap().bar_base,
        }
    }

    pub fn len(&self) -> u64 {
        match &self.backing {
            SharedMemoryBacking::Static { mapping, .. } => mapping.lock().unwrap().len(),
            SharedMemoryBacking::Dynamic(bar) => bar.len,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn region_list(&self) -> &[VirtioSharedMemory] {
        match &self.backing {
            SharedMemoryBacking::Static { region_list, .. } => region_list,
            SharedMemoryBacking::Dynamic(bar) => &bar.region_list,
        }
    }

    #[cfg(test)]
    pub(crate) fn mapped_count(&self) -> usize {
        match &self.backing {
            SharedMemoryBacking::Static { mapping, .. } => {
                usize::from(mapping.lock().unwrap().bar_address().is_some())
            }
            SharedMemoryBacking::Dynamic(bar) => bar.state.lock().unwrap().mappings.len(),
        }
    }

    /// Maps a file-backed sub-region into a dynamic shared memory BAR as its
    /// own independent `MmapRegion` and hypervisor memory slot. If the BAR is
    /// currently unassigned, hypervisor registration is deferred until
    /// [`Self::assign`].
    pub fn map_region(
        &self,
        shmid: u8,
        shm_offset: u64,
        len: u64,
        fd: BorrowedFd<'_>,
        fd_offset: u64,
        writable: bool,
    ) -> Result<(), SharedMemoryError> {
        match &self.backing {
            SharedMemoryBacking::Static { .. } => Err(SharedMemoryError::StaticMapping),
            SharedMemoryBacking::Dynamic(bar) => {
                bar.map_region(shmid, shm_offset, len, fd, fd_offset, writable)
            }
        }
    }

    /// Unmaps the exact sub-region previously mapped at `(shmid, shm_offset, len)`.
    pub fn unmap_region(
        &self,
        shmid: u8,
        shm_offset: u64,
        len: u64,
    ) -> Result<(), SharedMemoryError> {
        match &self.backing {
            SharedMemoryBacking::Static { .. } => Err(SharedMemoryError::StaticMapping),
            SharedMemoryBacking::Dynamic(bar) => bar.unmap_region(shmid, shm_offset, len),
        }
    }

    /// Unmaps and unregisters all dynamically mapped sub-regions in this BAR.
    pub fn clear_mappings(&self) {
        if let SharedMemoryBacking::Dynamic(bar) = &self.backing {
            bar.state.lock().unwrap().mappings.clear();
        }
    }

    /// Assigns or relocates the BAR base address to `new_base`.
    ///
    /// Matches [`PciBarRegion::assign`] by returning
    /// [`GuestRegionError::AlreadyRegistered`] when already assigned at
    /// `new_base`. Dynamic relocations are ordered so active hypervisor slots
    /// never transiently overlap, rolling back in reverse order and panicking
    /// if rollback fails.
    pub fn assign(&self, new_base: GuestAddress) -> Result<(), SharedMemoryError> {
        match &self.backing {
            SharedMemoryBacking::Static { mapping, .. } => mapping
                .lock()
                .unwrap()
                .assign(new_base)
                .map_err(SharedMemoryError::GuestRegion),
            SharedMemoryBacking::Dynamic(bar) => bar.assign(new_base),
        }
    }

    /// Unregisters all hypervisor slots for this BAR while retaining host
    /// mappings and reserved slots.
    ///
    /// Matches [`PciBarRegion::unassign`] by returning
    /// [`GuestRegionError::NotRegistered`] when already unassigned. On failure,
    /// already-unregistered dynamic slots are re-registered in reverse order,
    /// panicking if rollback fails.
    pub fn unassign(&self) -> Result<(), SharedMemoryError> {
        match &self.backing {
            SharedMemoryBacking::Static { mapping, .. } => mapping
                .lock()
                .unwrap()
                .unassign()
                .map_err(SharedMemoryError::GuestRegion),
            SharedMemoryBacking::Dynamic(bar) => bar.unassign(),
        }
    }
}

pub struct ActivationContext {
    pub mem: GuestMemory,
    pub interrupt_cb: Arc<dyn VirtioInterrupt>,
    pub queues: Vec<(u16, Queue, EventFd)>,
    pub device_status: Arc<AtomicU8>,
    pub restoring: bool,
}

/// Trait for virtio devices to be driven by a virtio transport.
///
/// The lifecycle of a virtio device is to be moved to a virtio transport, which will then query the
/// device. Once the guest driver has configured the device, `VirtioDevice::activate` will be called
/// and all the events, memory, and queues for device operation will be moved into the device.
/// Optionally, a virtio device can implement device reset in which it returns said resources and
/// resets its internal.
pub trait VirtioDevice: Send {
    /// The virtio device type.
    fn device_type(&self) -> u32;

    /// The maximum size of each queue that this device supports.
    fn queue_max_sizes(&self) -> &[u16];

    /// The set of feature bits that this device supports.
    fn features(&self) -> u64 {
        0
    }

    /// Acknowledges that this set of features should be enabled.
    fn ack_features(&mut self, value: u64) {
        let _ = value;
    }

    /// Checks the acknowledged feature set before `FEATURES_OK` is accepted
    /// by the transport (Virtio 1.x section 3.1.1).
    ///
    /// Returning `Err` instructs the transport to clear `FEATURES_OK`.
    fn check_features(&self) -> FeatureResult {
        Ok(())
    }

    fn config_size(&self) -> Option<u64> {
        None
    }

    /// Reads this device configuration space at `offset`.
    fn read_config(&self, _offset: u64, _data: &mut [u8]) {
        warn!(
            "No readable configuration fields for {}",
            VirtioDeviceType::from(self.device_type())
        );
    }

    /// Writes to this device configuration space at `offset`.
    fn write_config(&mut self, _offset: u64, _data: &[u8]) {
        warn!(
            "No writable configuration fields for {}",
            VirtioDeviceType::from(self.device_type())
        );
    }

    /// Activates this device for real usage.
    fn activate(&mut self, context: ActivationContext) -> ActivateResult;

    /// Optionally deactivates this device.
    fn reset(&mut self) {}

    /// Returns the list of shared memory regions required by the device.
    fn get_shm_regions(&self) -> Option<VirtioSharedMemoryList> {
        None
    }

    /// Updates the list of shared memory regions required by the device.
    fn set_shm_regions(
        &mut self,
        _shm_regions: VirtioSharedMemoryList,
    ) -> result::Result<(), Error> {
        std::unimplemented!()
    }

    /// Some devices may need to do some explicit shutdown work. This method
    /// may be implemented to do this. The VMM should call shutdown() on
    /// every device as part of shutting down the VM. Acting on the device
    /// after a shutdown() can lead to unpredictable results.
    fn shutdown(&mut self) {}

    /// Return the counters that this device exposes
    fn counters(&self) -> Option<HashMap<&'static str, Wrapping<u64>>> {
        None
    }

    /// Helper to allow common implementation of read_config
    fn read_config_from_slice(&self, config: &[u8], offset: u64, mut data: &mut [u8]) {
        let config_len = config.len() as u64;
        let data_len = data.len() as u64;
        if offset + data_len > config_len {
            error!(
                "Out-of-bound access to configuration: config_len = {} offset = {:x} length = {} for {}",
                config_len,
                offset,
                data_len,
                self.device_type()
            );
            return;
        }
        if let Some(end) = offset.checked_add(data.len() as u64) {
            data.write_all(&config[offset as usize..cmp::min(end, config_len) as usize])
                .unwrap();
        }
    }

    /// Set the access platform trait to let the device perform address
    /// translations if needed.
    fn set_access_platform(&mut self, _access_platform: Arc<dyn AccessPlatform>) {}

    /// Returns the access platform only if VIRTIO_F_ACCESS_PLATFORM was
    /// negotiated with the guest.
    fn access_platform(&self) -> Option<Arc<dyn AccessPlatform>> {
        None
    }

    /// Whether the device supports removal from its transport.
    fn is_removable(&self) -> bool {
        false
    }
}

/// Trait to define address translation for devices managed by virtio-iommu
///
/// Trait providing address translation the same way a physical DMA remapping
/// table would provide translation between an IOVA and a physical address.
/// The goal of this trait is to be used by virtio devices to perform the
/// address translation before they try to read from the guest physical address.
/// On the other side, the implementation itself should be provided by the code
/// emulating the IOMMU for the guest.
pub trait DmaRemapping {
    /// Provide a way to translate GVA address ranges into GPAs. The
    /// implementation must reject translations whose [addr, addr+size)
    /// span isn't entirely covered by a single mapping.
    fn translate_gva(
        &self,
        id: u32,
        addr: u64,
        size: u64,
        access_type: AccessType,
    ) -> io::Result<u64>;
    /// Provide a way to translate GPA address ranges into GVAs. Same
    /// span requirement as `translate_gva`.
    fn translate_gpa(&self, id: u32, addr: u64, size: u64) -> io::Result<u64>;
}

/// Owns a device's worker threads plus the kill event that stops them.
pub struct WorkerThreads {
    /// shared kill event, a single write wakes all of them.
    kill_evt: EventFd,
    pause_common: Arc<PauseCommon>,
    // The running worker thread's handles.
    threads: Vec<thread::JoinHandle<()>>,
}

impl WorkerThreads {
    fn new(kill_evt: EventFd, pause_common: Arc<PauseCommon>) -> Self {
        WorkerThreads {
            kill_evt,
            pause_common,
            threads: Vec::new(),
        }
    }

    /// Borrow access to the kill eventfd
    fn kill_evt(&self) -> &EventFd {
        &self.kill_evt
    }

    /// Signal the workers to exit without joining; they are joined later when
    /// this is dropped.
    pub(crate) fn signal_exit(&self) -> io::Result<()> {
        let result = self.kill_evt.write(1);
        self.pause_common.resume();
        result
    }
}

impl Drop for WorkerThreads {
    fn drop(&mut self) {
        let _ = self.signal_exit();
        for t in self.threads.drain(..) {
            if let Err(e) = t.join() {
                error!("Error joining thread: {e:?}");
            }
        }
    }
}

/// Structure to handle device state common to all devices
pub struct VirtioCommon {
    pub avail_features: u64,
    pub acked_features: u64,
    pub interrupt_cb: Option<Arc<dyn VirtioInterrupt>>,
    pub pause_common: Arc<PauseCommon>,
    pub workers: Option<WorkerThreads>,
    pub queue_sizes: Vec<u16>,
    pub queue_evts: Vec<(u16, EventFd)>,
    pub device_type: u32,
    pub min_queues: u16,
    pub access_platform: Option<Arc<dyn AccessPlatform>>,
}

impl VirtioCommon {
    pub fn new(pause_requested: bool) -> io::Result<Self> {
        Ok(Self {
            avail_features: 0,
            acked_features: 0,
            interrupt_cb: None,
            pause_common: Arc::new(PauseCommon::new(pause_requested)?),
            workers: None,
            queue_sizes: Vec::new(),
            queue_evts: Vec::new(),
            device_type: 0,
            min_queues: 0,
            access_platform: None,
        })
    }

    pub fn feature_acked(&self, feature: u64) -> bool {
        self.acked_features & (1 << feature) == 1 << feature
    }

    pub fn ack_features(&mut self, value: u64) {
        let mut v = value;
        // Check if the guest is ACK'ing a feature that we didn't claim to have.
        let unrequested_features = v & !self.avail_features;
        if unrequested_features != 0 {
            warn!("Received acknowledge request for unknown feature.");

            // Don't count these features as acked.
            v &= !unrequested_features;
        }
        self.acked_features = v;
    }

    pub fn check_features(&self) -> FeatureResult {
        let access_platform = 1u64 << VIRTIO_F_ACCESS_PLATFORM;
        if self.avail_features & access_platform != 0 && self.acked_features & access_platform == 0
        {
            return Err(FeatureError::AccessPlatformNotAcknowledged);
        }
        Ok(())
    }

    pub(crate) fn check_access_platform(&self) -> ActivateResult {
        self.check_features()
            .map_err(|_| ActivateError::AccessPlatformNotAcknowledged)
    }

    pub fn activate(
        &mut self,
        queues: &[(u16, Queue, EventFd)],
        interrupt_cb: Arc<dyn VirtioInterrupt>,
    ) -> ActivateResult {
        self.check_access_platform()?;

        if queues.len() < self.min_queues.into() {
            return Err(ActivateError::TooFewQueues {
                min: self.min_queues,
                actual: queues.len(),
            });
        }

        self.queue_evts = queues
            .iter()
            .map(|(queue_index, _, queue_evt)| {
                queue_evt
                    .try_clone()
                    .map(|queue_evt| (*queue_index, queue_evt))
                    .map_err(ActivateError::CloneEventFd)
            })
            .collect::<Result<Vec<_>, _>>()?;

        let kill_evt = EventFd::new(EFD_NONBLOCK).map_err(ActivateError::CreateEventFd)?;
        // Create the worker collection up front so it owns the kill event;
        // handlers clone it via dup_eventfds() before any worker is spawned.
        self.workers = Some(WorkerThreads::new(kill_evt, Arc::clone(&self.pause_common)));

        // Save the interrupt EventFD as we need to return it on reset
        // but clone it to pass into the thread.
        self.interrupt_cb = Some(interrupt_cb);

        Ok(())
    }

    pub fn reset(&mut self) {
        self.queue_evts.clear();
        self.workers = None;
        self.pause_common.reset();

        // Drop the interrupt callback clone
        self.interrupt_cb = None;
    }

    /// Spawn a worker; on failure, reset the device to join prior workers.
    #[expect(clippy::too_many_arguments)]
    pub fn spawn_worker<F>(
        &mut self,
        name: &str,
        seccomp_action: &SeccompAction,
        thread_type: Thread,
        exit_evt: &EventFd,
        device_status: Arc<AtomicU8>,
        interrupt_cb: Arc<dyn VirtioInterrupt>,
        f: F,
    ) -> Result<(), ActivateError>
    where
        F: FnOnce(&PauseCommon) -> Result<(), EpollHelperError> + Send + 'static,
    {
        // Scope the borrow of `workers` so it ends before the reset() below.
        let res = {
            let Some(workers) = self.workers.as_mut() else {
                error!("spawn_worker called before activate()");
                return Err(ActivateError::BadActivate);
            };
            spawn_virtio_thread(
                name,
                seccomp_action,
                thread_type,
                &mut workers.threads,
                exit_evt,
                device_status,
                interrupt_cb,
                Arc::clone(&self.pause_common),
                f,
            )
        };
        if let Err(e) = res {
            self.reset();
            return Err(e);
        }
        Ok(())
    }

    pub fn trigger_interrupt(&self, int_type: VirtioInterruptType) -> io::Result<()> {
        if let Some(interrupt_cb) = &self.interrupt_cb {
            interrupt_cb.trigger(int_type)
        } else {
            Ok(())
        }
    }

    pub fn wait_for_epoll_threads(&mut self) {
        self.workers = None;
    }

    pub fn dup_eventfds(&self) -> Result<(EventFd, EventFd), ActivateError> {
        let kill_evt = self
            .workers
            .as_ref()
            .ok_or(ActivateError::BadActivate)?
            .kill_evt()
            .try_clone()
            .map_err(ActivateError::CloneEventFd)?;
        let pause_evt = self
            .pause_common
            .pause_evt()
            .try_clone()
            .map_err(ActivateError::CloneEventFd)?;
        Ok((kill_evt, pause_evt))
    }

    pub fn set_access_platform(&mut self, access_platform: Arc<dyn AccessPlatform>) {
        self.access_platform = Some(access_platform);
        // Indirect descriptors feature is not supported when the device
        // requires the addresses held by the descriptors to be translated.
        self.avail_features &= !(1 << VIRTIO_F_RING_INDIRECT_DESC);
    }

    /// Returns the access platform only if the feature has been acked.
    pub fn access_platform(&self) -> Option<Arc<dyn AccessPlatform>> {
        if self.feature_acked(VIRTIO_F_ACCESS_PLATFORM as u64) {
            self.access_platform.clone()
        } else {
            None
        }
    }
}

impl Pausable for VirtioCommon {
    fn pause(&mut self) -> result::Result<(), MigratableError> {
        info!(
            "Pausing virtio-{}",
            VirtioDeviceType::from(self.device_type)
        );

        self.pause_common
            .pause()
            .map_err(|e| MigratableError::Pause(e.into()))
    }

    fn resume(&mut self) -> result::Result<(), MigratableError> {
        info!(
            "Resuming virtio-{}",
            VirtioDeviceType::from(self.device_type)
        );
        self.pause_common.resume();

        // Signal each activated queue eventfd so workers process restored queues
        // that may already contain pending requests.
        for (_, queue_evt) in &self.queue_evts {
            queue_evt
                .write(1)
                .map_err(Error::NotifyRestoredWorker)
                .map_err(|e| MigratableError::Resume(e.into()))?;
        }

        // Also trigger interrupts into the guest to wake up the driver to avoid a "livelock"
        for (queue_index, _) in &self.queue_evts {
            self.trigger_interrupt(crate::VirtioInterruptType::Queue(*queue_index))
                .ok();
        }

        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::any::Any;
    use std::collections::{HashMap, VecDeque};
    use std::fs::File;
    use std::os::fd::{AsFd, AsRawFd};
    use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
    use std::sync::{Mutex, mpsc};
    use std::time::Duration;
    use std::{assert_matches, mem};

    #[cfg(target_arch = "x86_64")]
    use hypervisor::ClockData;
    #[cfg(target_arch = "aarch64")]
    use hypervisor::VcpuInit;
    #[cfg(target_arch = "aarch64")]
    use hypervisor::arch::aarch64::gic::{Vgic, VgicConfig};
    #[cfg(target_arch = "riscv64")]
    use hypervisor::arch::riscv64::aia::{Vaia, VaiaConfig};
    #[cfg(target_arch = "x86_64")]
    use hypervisor::arch::x86::VcpuMsrConfigUpdate;
    use hypervisor::{
        DataMatch, HypervisorVmError, InterruptSourceConfig, IoEventAddress, IrqRoutingEntry, Vcpu,
        Vm, VmOps,
    };
    #[cfg(feature = "sev_snp")]
    use igvm_defs::SnpPolicy;
    use vfio_ioctls::VfioDeviceFd;
    use virtio_queue::QueueT;
    use vm_allocator::page_size::get_page_size;
    use vmm_sys_util::eventfd::EFD_NONBLOCK;
    use vmm_sys_util::tempdir::TempDir;

    use super::*;
    use crate::epoll_helper::EPOLL_HELPER_EVENT_PAUSE;
    use crate::{EPOLL_HELPER_EVENT_LAST, EpollHelper, EpollHelperHandler};

    #[derive(Clone, Debug, Eq, PartialEq)]
    pub(crate) struct RecordedSlot {
        pub(crate) gpa: u64,
        pub(crate) size: usize,
        pub(crate) userspace_addr: usize,
        pub(crate) readonly: bool,
    }

    #[derive(Clone, Debug, Eq, PartialEq)]
    pub(crate) enum VmMemoryOp {
        Create {
            slot: u32,
            gpa: u64,
            size: usize,
            readonly: bool,
        },
        Remove {
            slot: u32,
            gpa: u64,
            size: usize,
            readonly: bool,
        },
    }

    #[derive(Default)]
    struct MockVmState {
        slots: HashMap<u32, RecordedSlot>,
        gpa_ranges: RangeMap<u32>,
        ops: Vec<VmMemoryOp>,
        fail_create_at: VecDeque<u64>,
        fail_remove_at: VecDeque<u64>,
    }

    #[derive(Default)]
    pub(crate) struct MockVm {
        state: Mutex<MockVmState>,
    }

    impl MockVm {
        pub(crate) fn new() -> Arc<Self> {
            Arc::new(Self::default())
        }

        pub(crate) fn active_slots(&self) -> Vec<(u32, RecordedSlot)> {
            let state = self.state.lock().unwrap();
            let mut entries: Vec<_> = state
                .slots
                .iter()
                .map(|(&slot, r)| (slot, r.clone()))
                .collect();
            entries.sort_by_key(|(_, r)| r.gpa);
            entries
        }

        pub(crate) fn active_slot_count(&self) -> usize {
            self.state.lock().unwrap().slots.len()
        }

        pub(crate) fn take_ops(&self) -> Vec<VmMemoryOp> {
            mem::take(&mut self.state.lock().unwrap().ops)
        }

        pub(crate) fn fail_next_create_at(&self, gpa: u64) {
            self.state.lock().unwrap().fail_create_at.push_back(gpa);
        }

        pub(crate) fn fail_next_remove_at(&self, gpa: u64) {
            self.state.lock().unwrap().fail_remove_at.push_back(gpa);
        }
    }

    impl Vm for MockVm {
        #[cfg(target_arch = "x86_64")]
        fn set_identity_map_address(&self, _address: u64) -> result::Result<(), HypervisorVmError> {
            unimplemented!()
        }

        #[cfg(target_arch = "x86_64")]
        fn set_tss_address(&self, _offset: usize) -> result::Result<(), HypervisorVmError> {
            unimplemented!()
        }

        #[cfg(not(target_arch = "riscv64"))]
        fn create_irq_chip(&self) -> result::Result<(), HypervisorVmError> {
            unimplemented!()
        }

        fn register_irqfd(
            &self,
            _fd: &EventFd,
            _gsi: u32,
        ) -> result::Result<(), HypervisorVmError> {
            unimplemented!()
        }

        fn unregister_irqfd(
            &self,
            _fd: &EventFd,
            _gsi: u32,
        ) -> result::Result<(), HypervisorVmError> {
            unimplemented!()
        }

        fn create_vcpu(
            &self,
            _id: u32,
            _vm_ops: Option<Arc<dyn VmOps>>,
            #[cfg(target_arch = "x86_64")] _msr_config_update: Option<VcpuMsrConfigUpdate>,
        ) -> result::Result<Box<dyn Vcpu>, HypervisorVmError> {
            unimplemented!()
        }

        #[cfg(target_arch = "aarch64")]
        fn create_vgic(
            &self,
            _config: &VgicConfig,
        ) -> result::Result<Arc<Mutex<dyn Vgic>>, HypervisorVmError> {
            unimplemented!()
        }

        #[cfg(target_arch = "riscv64")]
        fn create_vaia(
            &self,
            _config: &VaiaConfig,
        ) -> result::Result<Arc<Mutex<dyn Vaia>>, HypervisorVmError> {
            unimplemented!()
        }

        fn register_ioevent(
            &self,
            _fd: &EventFd,
            _addr: &IoEventAddress,
            _datamatch: Option<DataMatch>,
        ) -> result::Result<(), HypervisorVmError> {
            unimplemented!()
        }

        fn unregister_ioevent(
            &self,
            _fd: &EventFd,
            _addr: &IoEventAddress,
        ) -> result::Result<(), HypervisorVmError> {
            unimplemented!()
        }

        fn make_routing_entry(
            &self,
            _gsi: u32,
            _config: &InterruptSourceConfig,
        ) -> IrqRoutingEntry {
            unimplemented!()
        }

        fn set_gsi_routing(
            &self,
            _entries: &[IrqRoutingEntry],
        ) -> result::Result<(), HypervisorVmError> {
            unimplemented!()
        }

        unsafe fn create_user_memory_region(
            &self,
            slot: u32,
            guest_phys_addr: u64,
            memory_size: usize,
            userspace_addr: *mut u8,
            readonly: bool,
            log_dirty_pages: bool,
            visibility: MemoryVisibility,
        ) -> result::Result<(), HypervisorVmError> {
            assert!(!userspace_addr.is_null());
            assert!(!log_dirty_pages);
            assert_eq!(visibility, MemoryVisibility::Shared);
            let mut state = self.state.lock().unwrap();
            let create_err = |msg: String| HypervisorVmError::CreateUserMemory {
                slot,
                guest_phys_addr,
                size: memory_size as u64,
                source: msg.into(),
            };
            if state.fail_create_at.front() == Some(&guest_phys_addr) {
                state.fail_create_at.pop_front();
                return Err(create_err(format!(
                    "injected create failure at {guest_phys_addr:#x}"
                )));
            }
            if state.slots.contains_key(&slot) {
                return Err(create_err(format!("duplicate slot {slot}")));
            }
            if state
                .gpa_ranges
                .insert(guest_phys_addr, memory_size as u64, slot)
                .is_err()
            {
                return Err(create_err(format!(
                    "overlapping guest memory slot at {guest_phys_addr:#x} size {memory_size:#x}"
                )));
            }
            state.slots.insert(
                slot,
                RecordedSlot {
                    gpa: guest_phys_addr,
                    size: memory_size,
                    userspace_addr: userspace_addr as usize,
                    readonly,
                },
            );
            state.ops.push(VmMemoryOp::Create {
                slot,
                gpa: guest_phys_addr,
                size: memory_size,
                readonly,
            });
            Ok(())
        }

        unsafe fn remove_user_memory_region(
            &self,
            slot: u32,
            guest_phys_addr: u64,
            memory_size: usize,
            userspace_addr: *mut u8,
            readonly: bool,
        ) -> result::Result<(), HypervisorVmError> {
            let mut state = self.state.lock().unwrap();
            let remove_err = |msg: String| HypervisorVmError::RemoveUserMemory {
                slot,
                guest_phys_addr,
                size: memory_size as u64,
                source: msg.into(),
            };
            if state.fail_remove_at.front() == Some(&guest_phys_addr) {
                state.fail_remove_at.pop_front();
                return Err(remove_err(format!(
                    "injected remove failure at {guest_phys_addr:#x}"
                )));
            }
            let Some(existing) = state.slots.remove(&slot) else {
                return Err(remove_err(format!("missing slot {slot}")));
            };
            assert_eq!(existing.gpa, guest_phys_addr);
            assert_eq!(existing.size, memory_size);
            assert_eq!(existing.userspace_addr, userspace_addr as usize);
            assert_eq!(existing.readonly, readonly);
            assert_eq!(
                state
                    .gpa_ranges
                    .remove_exact(guest_phys_addr, memory_size as u64),
                Some(slot)
            );
            state.ops.push(VmMemoryOp::Remove {
                slot,
                gpa: guest_phys_addr,
                size: memory_size,
                readonly,
            });
            Ok(())
        }

        #[cfg(target_arch = "aarch64")]
        fn get_preferred_target(
            &self,
            _kvi: &mut VcpuInit,
        ) -> result::Result<(), HypervisorVmError> {
            unimplemented!()
        }

        #[cfg(target_arch = "x86_64")]
        fn enable_split_irq(&self) -> result::Result<(), HypervisorVmError> {
            unimplemented!()
        }

        #[cfg(target_arch = "x86_64")]
        fn get_clock(&self) -> result::Result<ClockData, HypervisorVmError> {
            unimplemented!()
        }

        #[cfg(target_arch = "x86_64")]
        fn set_clock(&self, _data: &ClockData) -> result::Result<(), HypervisorVmError> {
            unimplemented!()
        }

        fn create_passthrough_device(&self) -> result::Result<VfioDeviceFd, HypervisorVmError> {
            unimplemented!()
        }

        unsafe fn start_dirty_log_region(
            &self,
            _slot: u32,
            _base_gpa: u64,
            _memory_size: u64,
            _userspace_addr: *mut u8,
        ) -> result::Result<(), HypervisorVmError> {
            unimplemented!()
        }

        unsafe fn stop_dirty_log_region(
            &self,
            _slot: u32,
            _base_gpa: u64,
            _memory_size: u64,
            _userspace_addr: *mut u8,
        ) -> result::Result<(), HypervisorVmError> {
            unimplemented!()
        }

        fn get_dirty_log(
            &self,
            _slot: u32,
            _base_gpa: u64,
            _memory_size: u64,
        ) -> result::Result<Vec<u64>, HypervisorVmError> {
            unimplemented!()
        }

        #[cfg(feature = "sev_snp")]
        fn sev_snp_init(&self, _guest_policy: SnpPolicy) -> result::Result<(), HypervisorVmError> {
            unimplemented!()
        }

        fn as_any(&self) -> &dyn Any {
            self
        }
    }

    pub(crate) fn new_test_slot_allocator() -> Arc<MemorySlotAllocator> {
        Arc::new(MemorySlotAllocator::new(
            Arc::new(AtomicU32::new(0)),
            Arc::new(Mutex::new(Vec::new())),
        ))
    }

    #[derive(Default)]
    struct RecordingInterrupt {
        queue_indices: Mutex<Vec<u16>>,
    }

    impl VirtioInterrupt for RecordingInterrupt {
        fn trigger(&self, int_type: VirtioInterruptType) -> io::Result<()> {
            if let VirtioInterruptType::Queue(queue_index) = int_type {
                self.queue_indices.lock().unwrap().push(queue_index);
            }
            Ok(())
        }
    }

    struct NoopInterrupt;
    impl VirtioInterrupt for NoopInterrupt {
        fn trigger(&self, _: VirtioInterruptType) -> io::Result<()> {
            Ok(())
        }
    }

    struct QueueEventHandler {
        queue_evt: EventFd,
        entered: mpsc::Sender<()>,
        ready: mpsc::Receiver<()>,
        processed: mpsc::Sender<u64>,
    }

    impl QueueEventHandler {
        fn run(
            &mut self,
            kill_evt: &EventFd,
            pause_evt: &EventFd,
            pause_common: &PauseCommon,
        ) -> Result<(), EpollHelperError> {
            self.entered.send(()).unwrap();
            self.ready.recv().unwrap();
            let mut helper = EpollHelper::new(kill_evt, pause_evt)?;
            helper.add_event(self.queue_evt.as_raw_fd(), EPOLL_HELPER_EVENT_LAST + 1)?;
            helper.run(pause_common, self)
        }
    }

    impl EpollHelperHandler for QueueEventHandler {
        fn handle_event(
            &mut self,
            _: &mut EpollHelper,
            _: &epoll::Event,
        ) -> Result<(), EpollHelperError> {
            self.processed.send(self.queue_evt.read().unwrap()).unwrap();
            Ok(())
        }
    }

    struct PauseTestDevice {
        exit_evt: EventFd,
        status: Arc<AtomicU8>,
        entering: mpsc::Receiver<()>,
        requests: mpsc::Receiver<u64>,
        releases: Vec<mpsc::Sender<()>>,
        queue_evts: Vec<EventFd>,
        common: VirtioCommon,
    }

    impl PauseTestDevice {
        const TIMEOUT: Duration = Duration::from_secs(5);

        fn new() -> Self {
            let exit_evt = EventFd::new(EFD_NONBLOCK).unwrap();
            let status = Arc::new(AtomicU8::new(0));
            let mut common = VirtioCommon {
                device_type: VirtioDeviceType::Block as u32,
                ..VirtioCommon::new(true).unwrap()
            };
            common.activate(&[], Arc::new(NoopInterrupt)).unwrap();
            let (entered, entering) = mpsc::channel();
            let (processed, requests) = mpsc::channel();
            let mut releases = Vec::new();
            let mut queue_evts = Vec::new();

            for index in 0..2 {
                let queue_evt = EventFd::new(EFD_NONBLOCK).unwrap();
                queue_evts.push(queue_evt.try_clone().unwrap());
                let (release, ready) = mpsc::channel();
                releases.push(release);
                let mut handler = QueueEventHandler {
                    queue_evt,
                    entered: entered.clone(),
                    ready,
                    processed: processed.clone(),
                };
                let (kill_evt, pause_evt) = common.dup_eventfds().unwrap();
                common
                    .spawn_worker(
                        &format!("pause_test_{index}"),
                        &SeccompAction::Allow,
                        Thread::VirtioBlock,
                        &exit_evt,
                        Arc::clone(&status),
                        Arc::new(NoopInterrupt),
                        move |pause_common| handler.run(&kill_evt, &pause_evt, pause_common),
                    )
                    .unwrap();
            }

            Self {
                exit_evt,
                status,
                entering,
                requests,
                releases,
                queue_evts,
                common,
            }
        }

        fn pause_during_startup(mut self) -> Self {
            self.common.resume().unwrap();
            for _ in &self.queue_evts {
                self.entering
                    .recv_timeout(Self::TIMEOUT)
                    .expect("Thread did not enter handler startup");
            }
            let pause_common = Arc::clone(&self.common.pause_common);
            let pause_evt = self.common.pause_common.pause_evt();
            let pause_monitor = EpollHelper::new(&self.exit_evt, pause_evt).unwrap();
            let (paused, completed) = mpsc::channel();
            let pausing = thread::spawn(move || {
                self.common.pause().unwrap();
                paused.send(self.common).unwrap();
            });
            let mut events = [epoll::Event::new(epoll::Events::empty(), 0)];
            assert_eq!(
                epoll::wait(
                    pause_monitor.as_raw_fd(),
                    Self::TIMEOUT.as_millis() as i32,
                    &mut events,
                )
                .unwrap(),
                1
            );
            let event_id = events[0].data;
            assert_eq!(event_id, u64::from(EPOLL_HELPER_EVENT_PAUSE));
            assert!(pause_common.pause_requested());
            for release in self.releases.drain(..) {
                release.send(()).unwrap();
            }
            self.common = completed
                .recv_timeout(Self::TIMEOUT)
                .expect("Late threads did not acknowledge pause");
            pausing.join().unwrap();
            self
        }

        fn resume_and_pause(mut self) -> Self {
            let (paused, completed) = mpsc::channel();
            let pausing = thread::spawn(move || {
                self.common.resume().unwrap();
                self.common.pause().unwrap();
                paused.send(self.common).unwrap();
            });
            self.common = completed
                .recv_timeout(Self::TIMEOUT)
                .expect("Pause after immediate resume did not complete");
            pausing.join().unwrap();
            self
        }
    }

    /// VirtioCommon with its worker collection created (as activate() does)
    /// and a kill_evt clone for the spawned worker to watch.
    fn make_common_with_workers() -> (VirtioCommon, EventFd) {
        let kill_evt = EventFd::new(EFD_NONBLOCK).unwrap();
        let kill_evt_clone = kill_evt.try_clone().unwrap();
        let common = VirtioCommon::new(false).unwrap();
        let workers = WorkerThreads::new(kill_evt, Arc::clone(&common.pause_common));
        let common = VirtioCommon {
            workers: Some(workers),
            ..common
        };
        (common, kill_evt_clone)
    }

    #[test]
    fn activate_requires_acknowledgment_only_when_access_platform_is_offered() {
        let access_platform = 1u64 << VIRTIO_F_ACCESS_PLATFORM;

        for (offered, acknowledged, should_activate) in [
            (false, false, true),
            (false, true, true),
            (true, false, false),
            (true, true, true),
        ] {
            let mut common = VirtioCommon {
                avail_features: if offered { access_platform } else { 0 },
                ..VirtioCommon::new(false).unwrap()
            };
            if acknowledged {
                common.ack_features(access_platform);
            }
            let check = common.check_features();
            let result = common.activate(&[], Arc::new(NoopInterrupt));

            if should_activate {
                assert_eq!(check, Ok(()));
                assert!(
                    result.is_ok(),
                    "offered={offered}, acknowledged={acknowledged}"
                );
            } else {
                assert_eq!(check, Err(FeatureError::AccessPlatformNotAcknowledged));
                assert_matches!(result, Err(ActivateError::AccessPlatformNotAcknowledged));
                assert!(common.workers.is_none());
            }
        }
    }

    #[test]
    fn spawn_worker_appends_to_workers() {
        let (mut common, kill_evt_clone) = make_common_with_workers();
        let started = Arc::new(AtomicUsize::new(0));
        let started_clone = Arc::clone(&started);

        let exit_evt = EventFd::new(EFD_NONBLOCK).unwrap();
        let status = Arc::new(AtomicU8::new(0));

        common
            .spawn_worker(
                "test",
                &SeccompAction::Allow,
                Thread::VirtioBlock,
                &exit_evt,
                status,
                Arc::new(NoopInterrupt),
                move |_| {
                    started_clone.fetch_add(1, Ordering::SeqCst);
                    let _ = kill_evt_clone.read();
                    Ok(())
                },
            )
            .unwrap();

        let workers = common.workers.as_ref().expect("workers set");
        assert_eq!(workers.threads.len(), 1);

        // reset() drops the WorkerThreads and joins the worker, exercising
        // the spawn-failure cleanup path on a real running thread.
        common.reset();
        assert!(common.workers.is_none());
        assert_eq!(started.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn dropping_common_joins_workers() {
        let (mut common, kill_evt_clone) = make_common_with_workers();
        let started = Arc::new(AtomicUsize::new(0));
        let started_clone = Arc::clone(&started);

        let exit_evt = EventFd::new(EFD_NONBLOCK).unwrap();
        let status = Arc::new(AtomicU8::new(0));

        common
            .spawn_worker(
                "test",
                &SeccompAction::Allow,
                Thread::VirtioBlock,
                &exit_evt,
                status,
                Arc::new(NoopInterrupt),
                move |_| {
                    started_clone.fetch_add(1, Ordering::SeqCst);
                    let _ = kill_evt_clone.read();
                    Ok(())
                },
            )
            .unwrap();

        // Dropping `common` alone must join the worker via WorkerThreads' Drop.
        drop(common);
        assert_eq!(started.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn resume_preserves_sparse_queue_indices() {
        let interrupt = Arc::new(RecordingInterrupt::default());
        let queues = vec![
            (
                1,
                Queue::new(256).unwrap(),
                EventFd::new(EFD_NONBLOCK).unwrap(),
            ),
            (
                3,
                Queue::new(256).unwrap(),
                EventFd::new(EFD_NONBLOCK).unwrap(),
            ),
        ];
        let mut common = VirtioCommon::new(false).unwrap();
        let interrupt_cb = Arc::clone(&interrupt) as Arc<dyn VirtioInterrupt>;

        common.activate(&queues, interrupt_cb).unwrap();
        common.resume().unwrap();

        assert_eq!(queues[0].2.read().unwrap(), 1);
        assert_eq!(queues[1].2.read().unwrap(), 1);
        assert_eq!(*interrupt.queue_indices.lock().unwrap(), vec![1, 3]);
    }

    #[test]
    fn reset_clears_paused_without_workers() {
        // reset() before any worker was spawned must still clear paused, or
        // the next activation's workers would park immediately and never run.
        let mut common = VirtioCommon::new(false).unwrap();
        common.pause_common.pause().unwrap();
        assert!(common.workers.is_none());

        common.reset();

        assert!(!common.pause_common.pause_requested());
    }

    #[test]
    fn pause_handles_late_threads_and_immediate_resume() {
        let mut device = PauseTestDevice::new();

        // Late threads must acknowledge pause before processing queued work.
        device = device.pause_during_startup();
        for (index, queue_evt) in device.queue_evts.iter().enumerate() {
            queue_evt.write(index as u64 + 1).unwrap();
        }
        assert_matches!(
            device.requests.recv_timeout(Duration::from_millis(20)),
            Err(mpsc::RecvTimeoutError::Timeout)
        );

        // A brief resume must not prevent the following pause from completing.
        device = device.resume_and_pause();
        device.common.resume().unwrap();
        let timeout = PauseTestDevice::TIMEOUT;
        let mut values = vec![
            device.requests.recv_timeout(timeout).unwrap(),
            device.requests.recv_timeout(timeout).unwrap(),
        ];
        values.sort_unstable();
        assert_eq!(values, vec![1, 2]);
        device.common.reset();
        assert_eq!(device.status.load(Ordering::SeqCst), 0);
    }

    fn create_test_backing_file(size: u64) -> (TempDir, File) {
        let temp_dir = TempDir::new_with_prefix("/tmp/virtio-shm-bar-").unwrap();
        let file = File::options()
            .read(true)
            .write(true)
            .create_new(true)
            .open(temp_dir.as_path().join("blob"))
            .unwrap();
        file.set_len(size).unwrap();
        (temp_dir, file)
    }

    fn new_dynamic_shm(
        len: u64,
        regions: &[(u64, u64)],
        vm: &Arc<MockVm>,
    ) -> Result<VirtioSharedMemoryList, SharedMemoryError> {
        let region_list = regions
            .iter()
            .map(|&(offset, len)| VirtioSharedMemory { offset, len })
            .collect();
        VirtioSharedMemoryList::new(
            len,
            region_list,
            Arc::clone(vm) as Arc<dyn Vm>,
            new_test_slot_allocator(),
        )
    }

    #[test]
    fn shm_list_rejects_invalid_descriptors() {
        let page = get_page_size();
        let vm = MockVm::new();
        let too_many = vec![(0, 0); 257];
        type DescriptorCase<'a> = (u64, &'a [(u64, u64)], fn(&SharedMemoryError) -> bool);
        let cases: &[DescriptorCase<'_>] = &[
            (0, &[], |e| matches!(e, SharedMemoryError::ZeroBarLength)),
            (page + 1, &[], |e| {
                matches!(e, SharedMemoryError::UnalignedBarLength { .. })
            }),
            (2 * page, &[(1, page)], |e| {
                matches!(e, SharedMemoryError::UnalignedRegionOffset { shmid: 0, .. })
            }),
            (2 * page, &[(0, page + 1)], |e| {
                matches!(e, SharedMemoryError::UnalignedRegionLength { shmid: 0, .. })
            }),
            (2 * page, &[(page, 2 * page)], |e| {
                matches!(e, SharedMemoryError::RegionOutOfBounds { shmid: 0, .. })
            }),
            (4 * page, &[(0, 2 * page), (page, 2 * page)], |e| {
                matches!(e, SharedMemoryError::RegionOverlap { shmid: 1 })
            }),
            (page, &too_many, |e| {
                matches!(e, SharedMemoryError::TooManyRegions { count: 257 })
            }),
        ];
        for &(len, regions, matches_err) in cases {
            let err = new_dynamic_shm(len, regions, &vm).err().unwrap();
            assert!(matches_err(&err), "unexpected error: {err:?}");
        }
    }

    #[test]
    fn shm_list_unassigned_lifecycle_rollback_and_static_backing() {
        let page = get_page_size();
        let (_dir, file) = create_test_backing_file(2 * page);
        let vm = MockVm::new();
        let shm_list = new_dynamic_shm(2 * page, &[(0, 2 * page)], &vm).unwrap();

        assert_eq!(shm_list.bar_address(), None);
        assert_matches!(
            shm_list.unassign(),
            Err(SharedMemoryError::GuestRegion(
                GuestRegionError::NotRegistered
            ))
        );
        assert_matches!(
            shm_list.assign(GuestAddress(UNASSIGNED_BAR_ADDRESS)),
            Err(SharedMemoryError::UnassignedBarBase)
        );

        // Mapping and unmapping while unassigned skips hypervisor registration.
        shm_list
            .map_region(0, 0, page, file.as_fd(), 0, true)
            .unwrap();
        shm_list.unmap_region(0, 0, page).unwrap();
        shm_list
            .map_region(0, 0, page, file.as_fd(), 0, true)
            .unwrap();
        shm_list
            .map_region(0, page, page, file.as_fd(), page, false)
            .unwrap();
        assert_eq!(shm_list.mapped_count(), 2);
        assert!(vm.take_ops().is_empty());

        // Partial assign failure from unassigned rolls back already-registered slots.
        let base = 0x10 * page;
        vm.fail_next_create_at(base + page);
        assert_matches!(
            shm_list.assign(GuestAddress(base)),
            Err(SharedMemoryError::GuestRegion(_))
        );
        assert_eq!(shm_list.bar_address(), None);
        assert_eq!(shm_list.mapped_count(), 2);
        assert_eq!(vm.active_slot_count(), 0);

        // First assign registers deferred mappings with matching readonly flags.
        shm_list.assign(GuestAddress(base)).unwrap();
        assert_eq!(shm_list.bar_address(), Some(GuestAddress(base)));
        let active = vm.active_slots();
        assert_eq!(active.len(), 2);
        assert_eq!((active[0].1.gpa, active[0].1.readonly), (base, false));
        assert_eq!((active[1].1.gpa, active[1].1.readonly), (base + page, true));
        assert_matches!(
            shm_list.assign(GuestAddress(base)),
            Err(SharedMemoryError::GuestRegion(
                GuestRegionError::AlreadyRegistered
            ))
        );

        // Partial unassign failure re-registers already-unregistered slots.
        vm.fail_next_remove_at(base + page);
        assert_matches!(shm_list.unassign(), Err(SharedMemoryError::GuestRegion(_)));
        assert_eq!(shm_list.bar_address(), Some(GuestAddress(base)));
        assert_eq!(vm.active_slots(), active);

        // Unassign retains tracked mappings and re-assign installs them at the new base.
        let new_base = 0x20 * page;
        shm_list.unassign().unwrap();
        assert_eq!(shm_list.bar_address(), None);
        assert_eq!(shm_list.mapped_count(), 2);
        assert_eq!(vm.active_slot_count(), 0);

        shm_list.assign(GuestAddress(new_base)).unwrap();
        assert_eq!(shm_list.bar_address(), Some(GuestAddress(new_base)));
        let relocated = vm.active_slots();
        assert_eq!(relocated[0].1.gpa, new_base);
        assert_eq!(relocated[1].1.gpa, new_base + page);

        // Static backing delegates lifecycle operations and rejects dynamic mutations.
        let region = GuestRegion::from_mmap(
            MmapRegion::new(page as usize).unwrap(),
            GuestAddress(UNASSIGNED_BAR_ADDRESS),
            MockVm::new() as Arc<dyn Vm>,
            new_test_slot_allocator(),
            false,
            false,
            false,
            MemoryVisibility::Shared,
        )
        .unwrap();
        let static_list = VirtioSharedMemoryList::from_static(
            Arc::new(Mutex::new(PciBarRegion::new(region))),
            vec![VirtioSharedMemory {
                offset: 0,
                len: page,
            }],
        );
        assert_eq!(static_list.bar_address(), None);
        assert_eq!(static_list.len(), page);
        assert_matches!(
            static_list.map_region(0, 0, page, file.as_fd(), 0, false),
            Err(SharedMemoryError::StaticMapping)
        );
        assert_matches!(
            static_list.unmap_region(0, 0, page),
            Err(SharedMemoryError::StaticMapping)
        );
        static_list.assign(GuestAddress(0x30 * page)).unwrap();
        assert_eq!(static_list.bar_address(), Some(GuestAddress(0x30 * page)));
        static_list.unassign().unwrap();
        assert_eq!(static_list.bar_address(), None);
    }

    #[test]
    fn shm_list_assign_relocation_ordering_and_rollback() {
        let page = get_page_size();
        let (_dir, file) = create_test_backing_file(4 * page);
        let vm = MockVm::new();
        let initial_base = 0x10 * page;
        let shm_list =
            new_dynamic_shm(8 * page, &[(0, 4 * page), (4 * page, 4 * page)], &vm).unwrap();
        shm_list.assign(GuestAddress(initial_base)).unwrap();

        // Map three contiguous pages, including a read-only entry.
        shm_list
            .map_region(0, 0, page, file.as_fd(), 0, true)
            .unwrap();
        shm_list
            .map_region(0, page, page, file.as_fd(), page, false)
            .unwrap();
        shm_list
            .map_region(0, 2 * page, page, file.as_fd(), 2 * page, true)
            .unwrap();
        let _ = vm.take_ops();

        // Move up by 1 page (overlapping): descending order avoids transient slot overlap.
        let up_base = initial_base + page;
        shm_list.assign(GuestAddress(up_base)).unwrap();
        assert_eq!(shm_list.bar_address(), Some(GuestAddress(up_base)));
        let created = |ops: Vec<VmMemoryOp>| -> Vec<u64> {
            ops.into_iter()
                .filter_map(|op| match op {
                    VmMemoryOp::Create { gpa, .. } => Some(gpa),
                    VmMemoryOp::Remove { .. } => None,
                })
                .collect()
        };
        assert_eq!(
            created(vm.take_ops()),
            vec![up_base + 2 * page, up_base + page, up_base]
        );

        // Move down by 1 page (overlapping): ascending order avoids transient slot overlap.
        shm_list.assign(GuestAddress(initial_base)).unwrap();
        assert_eq!(shm_list.bar_address(), Some(GuestAddress(initial_base)));
        assert_eq!(
            created(vm.take_ops()),
            vec![initial_base, initial_base + page, initial_base + 2 * page]
        );

        // Roll back on CreateRegion failure moving up and RemoveRegion failure moving down.
        let before_slots = vm.active_slots();
        vm.fail_next_create_at(up_base + page);
        assert_matches!(
            shm_list.assign(GuestAddress(up_base)),
            Err(SharedMemoryError::GuestRegion(_))
        );
        assert_eq!(shm_list.bar_address(), Some(GuestAddress(initial_base)));
        assert_eq!(vm.active_slots(), before_slots);

        let down_base = initial_base - page;
        vm.fail_next_remove_at(initial_base + page);
        assert_matches!(
            shm_list.assign(GuestAddress(down_base)),
            Err(SharedMemoryError::GuestRegion(_))
        );
        assert_eq!(shm_list.bar_address(), Some(GuestAddress(initial_base)));
        assert_eq!(vm.active_slots(), before_slots);

        // Reject overflowing or unaligned destination without touching slots.
        let _ = vm.take_ops();
        assert_matches!(
            shm_list.assign(GuestAddress(u64::MAX - page + 1)),
            Err(SharedMemoryError::BarRangeOverflow { .. })
        );
        assert_matches!(
            shm_list.assign(GuestAddress(initial_base + 1)),
            Err(SharedMemoryError::UnalignedBarBase { .. })
        );
        assert!(vm.take_ops().is_empty());

        shm_list.clear_mappings();
        assert_eq!(shm_list.mapped_count(), 0);
        assert_eq!(vm.active_slot_count(), 0);
    }

    #[test]
    #[should_panic(expected = "FATAL: Failed to restore shared memory BAR mapping")]
    fn shm_list_assign_panics_on_unrecoverable_rollback_failure() {
        let page = get_page_size();
        let (_dir, file) = create_test_backing_file(2 * page);
        let vm = MockVm::new();
        let initial_base = 0x10 * page;
        let shm_list = new_dynamic_shm(4 * page, &[(0, 2 * page)], &vm).unwrap();
        shm_list.assign(GuestAddress(initial_base)).unwrap();
        shm_list
            .map_region(0, 0, page, file.as_fd(), 0, true)
            .unwrap();
        let up_base = initial_base + page;
        vm.fail_next_create_at(up_base);
        vm.fail_next_create_at(initial_base);
        let _ = shm_list.assign(GuestAddress(up_base));
    }

    #[test]
    fn shm_list_register_failure_cleans_up_and_recycles_slot() {
        let page = get_page_size();
        let (dir, file) = create_test_backing_file(2 * page);
        let vm = MockVm::new();
        let base = 0x10 * page;
        let shm_list = new_dynamic_shm(2 * page, &[(0, 2 * page)], &vm).unwrap();
        shm_list.assign(GuestAddress(base)).unwrap();

        shm_list
            .map_region(0, 0, page, file.as_fd(), 0, true)
            .unwrap();

        vm.fail_next_create_at(base + page);
        assert_matches!(
            shm_list.map_region(0, page, page, file.as_fd(), page, false),
            Err(SharedMemoryError::GuestRegion(_))
        );
        assert_eq!(shm_list.mapped_count(), 1);
        assert_eq!(vm.active_slot_count(), 1);

        // Retry reuses recycled slot 1 with readonly=true.
        shm_list
            .map_region(0, page, page, file.as_fd(), page, false)
            .unwrap();
        let slots = vm.active_slots();
        assert_eq!(slots[0].0, 0);
        assert!(!slots[0].1.readonly);
        assert_eq!(slots[1].0, 1);
        assert!(slots[1].1.readonly);

        // Read-only fd rejects writable mapping with EACCES and allows read-only mapping.
        let ro_file = File::open(dir.as_path().join("blob")).unwrap();
        shm_list.unmap_region(0, page, page).unwrap();
        let err = io::Error::from(
            shm_list
                .map_region(0, page, page, ro_file.as_fd(), page, true)
                .unwrap_err(),
        );
        assert_eq!(err.raw_os_error(), Some(libc::EACCES));
        shm_list
            .map_region(0, page, page, ro_file.as_fd(), page, false)
            .unwrap();
        assert_eq!(vm.active_slots()[1].0, 1);
        assert!(vm.active_slots()[1].1.readonly);
    }
}
