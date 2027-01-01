// Copyright (c) 2020 Ant Financial
//
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use std::cmp;
use std::collections::HashMap;
use std::io::Write;
use std::io::{self};
use std::mem;
use std::num::Wrapping;
use std::ops::Deref;
use std::ops::Range;
use std::os::unix::io::AsRawFd;
use std::result;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;
use std::sync::mpsc::Receiver;
use std::sync::mpsc::Sender;
use std::sync::mpsc::{self};
use std::time::SystemTime;
use std::time::UNIX_EPOCH;

use event_monitor::event;
use log::error;
use log::info;
use log::warn;
use seccompiler::SeccompAction;
use serde::Deserialize;
use serde::Serialize;
use smallvec::SmallVec;
use thiserror::Error;
use virtio_queue::Queue;
use virtio_queue::QueueT;
use vm_allocator::page_size::get_page_size;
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
use vm_virtio::checked_descriptor::CheckedDescriptorChain;
use vm_virtio::checked_descriptor::CheckedDescriptorError;
use vm_virtio::checked_descriptor::QueueExt;
use vmm_sys_util::eventfd::EFD_NONBLOCK;
use vmm_sys_util::eventfd::EventFd;
use zerocopy::FromBytes;
use zerocopy::Immutable;
use zerocopy::IntoBytes;
use zerocopy::KnownLayout;
use zerocopy::little_endian::U16 as Le16;
use zerocopy::little_endian::U64 as Le64;

use crate::ActivateResult;
use crate::EPOLL_HELPER_EVENT_LAST;
use crate::EpollHelper;
use crate::EpollHelperError;
use crate::EpollHelperHandler;
use crate::FeatureResult;
use crate::GuestMemory;
use crate::GuestRegion;
use crate::VIRTIO_F_ACCESS_PLATFORM;
use crate::VIRTIO_F_VERSION_1;
use crate::VirtioCommon;
use crate::VirtioDevice;
use crate::VirtioDeviceType;
use crate::VirtioInterrupt;
use crate::VirtioInterruptType;
use crate::device::ActivationContext;
use crate::seccomp_filters::Thread;
use crate::thread_helper::PauseCommon;

const QUEUE_SIZE: u16 = 128;
const REPORTING_QUEUE_SIZE: u16 = 32;
const STATS_QUEUE_SIZE: u16 = 32;
const MIN_NUM_QUEUES: u16 = 2;
const INFLATE_QUEUE: u16 = 0;
const DEFLATE_QUEUE: u16 = 1;
const STATS_QUEUE: u16 = 2;

// Inflate virtio queue event.
const INFLATE_QUEUE_EVENT: u16 = EPOLL_HELPER_EVENT_LAST + 1;
// Deflate virtio queue event.
const DEFLATE_QUEUE_EVENT: u16 = EPOLL_HELPER_EVENT_LAST + 2;
// Reporting virtio queue event.
const REPORTING_QUEUE_EVENT: u16 = EPOLL_HELPER_EVENT_LAST + 3;
// Statistics virtio queue event.
const STATS_QUEUE_EVENT: u16 = EPOLL_HELPER_EVENT_LAST + 4;
// Statistics request event.
const STATS_REQUEST_EVENT: u16 = EPOLL_HELPER_EVENT_LAST + 5;

// Size of a PFN in the balloon interface.
const VIRTIO_BALLOON_PFN_SHIFT: u64 = 12;
const VIRTIO_BALLOON_PAGE_SIZE: usize = 1 << VIRTIO_BALLOON_PFN_SHIFT;

// Bound the sorting buffer, not the size of a coalesced release.
const VIRTIO_BALLOON_PFNS_PER_BATCH: usize = 256;

// Enable statistics virtqueue.
const VIRTIO_BALLOON_F_STATS_VQ: u64 = 1;
// Deflate balloon on OOM
const VIRTIO_BALLOON_F_DEFLATE_ON_OOM: u64 = 2;
// Enable an additional virtqueue to let the guest notify the host about free
// pages.
const VIRTIO_BALLOON_F_REPORTING: u64 = 5;

const VIRTIO_BALLOON_S_SWAP_IN: u16 = 0;
const VIRTIO_BALLOON_S_SWAP_OUT: u16 = 1;
const VIRTIO_BALLOON_S_MAJFLT: u16 = 2;
const VIRTIO_BALLOON_S_MINFLT: u16 = 3;
const VIRTIO_BALLOON_S_MEMFREE: u16 = 4;
const VIRTIO_BALLOON_S_MEMTOT: u16 = 5;
const VIRTIO_BALLOON_S_AVAIL: u16 = 6;
const VIRTIO_BALLOON_S_CACHES: u16 = 7;
const VIRTIO_BALLOON_S_HTLB_PGALLOC: u16 = 8;
const VIRTIO_BALLOON_S_HTLB_PGFAIL: u16 = 9;
// Linux extensions that are not part of virtio 1.4.
const VIRTIO_BALLOON_S_OOM_KILL: u16 = 10;
const VIRTIO_BALLOON_S_ALLOC_STALL: u16 = 11;
const VIRTIO_BALLOON_S_ASYNC_SCAN: u16 = 12;
const VIRTIO_BALLOON_S_DIRECT_SCAN: u16 = 13;
const VIRTIO_BALLOON_S_ASYNC_RECLAIM: u16 = 14;
const VIRTIO_BALLOON_S_DIRECT_RECLAIM: u16 = 15;

// Bound allocations from untrusted descriptor chains. This accommodates far
// more than the 16 statistics currently defined by Linux.
const VIRTIO_BALLOON_MAX_STATS_BYTES: usize = 4096;

#[derive(Copy, Clone, FromBytes, Immutable, IntoBytes, KnownLayout)]
#[repr(C, packed)]
struct BalloonStat {
    tag: Le16,
    val: Le64,
}

#[serde_with::skip_serializing_none]
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct BalloonStats {
    pub swap_in: Option<u64>,
    pub swap_out: Option<u64>,
    pub major_faults: Option<u64>,
    pub minor_faults: Option<u64>,
    pub free_memory: Option<u64>,
    pub total_memory: Option<u64>,
    pub available_memory: Option<u64>,
    pub disk_caches: Option<u64>,
    pub hugetlb_allocations: Option<u64>,
    pub hugetlb_failures: Option<u64>,
    pub oom_kills: Option<u64>,
    pub alloc_stalls: Option<u64>,
    pub async_scans: Option<u64>,
    pub direct_scans: Option<u64>,
    pub async_reclaims: Option<u64>,
    pub direct_reclaims: Option<u64>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct BalloonStatsSnapshot {
    pub stats: BalloonStats,
    pub last_update: u64,
}

#[derive(Error, Debug)]
pub enum BalloonStatsError {
    #[error("Invalid balloon statistics descriptor")]
    InvalidDescriptor(#[source] CheckedDescriptorError),
    #[error("Balloon statistics buffer is too large: {0} bytes")]
    BufferTooLarge(usize),
    #[error("Invalid balloon statistics buffer length: {0} bytes")]
    InvalidBufferLength(usize),
    #[error("Failed to read balloon statistics")]
    GuestMemory(#[source] GuestMemoryError),
}

type BalloonStatsResult = result::Result<BalloonStats, BalloonStatsError>;
type BalloonStatsCache = Arc<Mutex<Option<BalloonStatsSnapshot>>>;

fn parse_balloon_stats(data: &[u8]) -> BalloonStatsResult {
    let entries = <[BalloonStat]>::ref_from_bytes(data)
        .map_err(|_| BalloonStatsError::InvalidBufferLength(data.len()))?;

    let mut stats = BalloonStats::default();
    for entry in entries {
        let field = match entry.tag.get() {
            VIRTIO_BALLOON_S_SWAP_IN => &mut stats.swap_in,
            VIRTIO_BALLOON_S_SWAP_OUT => &mut stats.swap_out,
            VIRTIO_BALLOON_S_MAJFLT => &mut stats.major_faults,
            VIRTIO_BALLOON_S_MINFLT => &mut stats.minor_faults,
            VIRTIO_BALLOON_S_MEMFREE => &mut stats.free_memory,
            VIRTIO_BALLOON_S_MEMTOT => &mut stats.total_memory,
            VIRTIO_BALLOON_S_AVAIL => &mut stats.available_memory,
            VIRTIO_BALLOON_S_CACHES => &mut stats.disk_caches,
            VIRTIO_BALLOON_S_HTLB_PGALLOC => &mut stats.hugetlb_allocations,
            VIRTIO_BALLOON_S_HTLB_PGFAIL => &mut stats.hugetlb_failures,
            VIRTIO_BALLOON_S_OOM_KILL => &mut stats.oom_kills,
            VIRTIO_BALLOON_S_ALLOC_STALL => &mut stats.alloc_stalls,
            VIRTIO_BALLOON_S_ASYNC_SCAN => &mut stats.async_scans,
            VIRTIO_BALLOON_S_DIRECT_SCAN => &mut stats.direct_scans,
            VIRTIO_BALLOON_S_ASYNC_RECLAIM => &mut stats.async_reclaims,
            VIRTIO_BALLOON_S_DIRECT_RECLAIM => &mut stats.direct_reclaims,
            _ => continue,
        };
        *field = Some(entry.val.get());
    }

    Ok(stats)
}

#[derive(Error, Debug)]
pub enum Error {
    #[error("Guest gave us bad memory addresses.")]
    GuestMemory(#[source] GuestMemoryError),
    #[error("Fallocate failed at guest address {gpa:#x} with size {size:#x}")]
    FallocateFail {
        gpa: u64,
        size: u64,
        #[source]
        source: io::Error,
    },
    #[error("Madvise failed at guest address {gpa:#x} with size {size:#x}")]
    MadviseFail {
        gpa: u64,
        size: u64,
        #[source]
        source: io::Error,
    },
    #[error("Invalid queue index: {0}")]
    InvalidQueueIndex(u16),
    #[error("Failed to signal")]
    FailedSignal(#[source] io::Error),
    #[error("Failed adding used index")]
    QueueAddUsed(#[source] virtio_queue::Error),
    #[error("Balloon statistics feature was not negotiated")]
    StatsNotNegotiated,
    #[error("Balloon statistics worker is unavailable")]
    StatsWorkerUnavailable,
    #[error("Failed to signal balloon statistics request")]
    StatsRequestSignal(#[source] io::Error),
    #[error("Failed to get inflate queue event")]
    ReadInflateQueueEvent(#[source] io::Error),
    #[error("Failed to get deflate queue event")]
    ReadDeflateQueueEvent(#[source] io::Error),
    #[error("Failed to get stats queue event")]
    ReadStatsQueueEvent(#[source] io::Error),
    #[error("Failed to get stats request event")]
    ReadStatsRequestEvent(#[source] io::Error),
    #[error("Failed to get reporting queue event")]
    ReadReportingQueueEvent(#[source] io::Error),
    #[error("Invalid stats queue event as no eventfd registered")]
    UnregisteredStatsQueueEvent,
    #[error("Invalid stats request event as no eventfd registered")]
    UnregisteredStatsRequestEvent,
    #[error("Invalid reporting queue event as no eventfd registered")]
    UnregisteredReportingQueueEvent,
}

// Got from include/uapi/linux/virtio_balloon.h
#[repr(C)]
#[derive(
    Copy,
    Clone,
    Debug,
    Default,
    Serialize,
    Deserialize,
    FromBytes,
    Immutable,
    IntoBytes,
)]
pub struct VirtioBalloonConfig {
    // Number of pages host wants Guest to give up.
    num_pages: u32,
    // Number of pages we've actually got in balloon.
    actual: u32,
}

const CONFIG_ACTUAL_OFFSET: u64 = 4;
const CONFIG_ACTUAL_SIZE: usize = 4;

#[derive(Default, Clone)]
struct BalloonCounters {
    /// Bytes released by balloon inflation.
    inflate_bytes: Arc<AtomicU64>,
    /// Release operations from balloon inflation.
    inflate_ops: Arc<AtomicU64>,
    /// Release errors from balloon inflation.
    inflate_release_errors: Arc<AtomicU64>,
    /// Bytes the guest took back from the balloon.
    deflate_bytes: Arc<AtomicU64>,
    /// Bytes released by free page reporting.
    free_page_reporting_bytes: Arc<AtomicU64>,
    /// Release operations from free page reporting.
    free_page_reporting_ops: Arc<AtomicU64>,
    /// Release errors from free page reporting.
    free_page_reporting_release_errors: Arc<AtomicU64>,
}

impl BalloonCounters {
    fn counters(&self) -> HashMap<&'static str, Wrapping<u64>> {
        [
            ("inflate_bytes", &self.inflate_bytes),
            ("inflate_ops", &self.inflate_ops),
            ("inflate_release_errors", &self.inflate_release_errors),
            ("deflate_bytes", &self.deflate_bytes),
            ("free_page_reporting_bytes", &self.free_page_reporting_bytes),
            ("free_page_reporting_ops", &self.free_page_reporting_ops),
            (
                "free_page_reporting_release_errors",
                &self.free_page_reporting_release_errors,
            ),
        ]
        .into_iter()
        .map(|(name, counter)| {
            (name, Wrapping(counter.load(Ordering::Relaxed)))
        })
        .collect()
    }
}

#[derive(Debug)]
enum BalloonStatsState {
    WaitingForInitialDescriptor,
    Idle { descriptor_index: u16 },
    Pending,
}

struct BalloonStatsHandler {
    queue_evt: EventFd,
    queue_index: usize,
    request_evt: EventFd,
    request_receiver: Receiver<()>,
    stats_cache: BalloonStatsCache,
    state: BalloonStatsState,
}

struct BalloonEpollHandler {
    mem: GuestMemory,
    queues: Vec<Queue>,
    interrupt_cb: Arc<dyn VirtioInterrupt>,
    inflate_queue_evt: EventFd,
    deflate_queue_evt: EventFd,
    stats_handler: Option<BalloonStatsHandler>,
    reporting_queue_evt: Option<EventFd>,
    // Position in queues and the queue index used for interrupts
    reporting_queue_index: Option<(usize, u16)>,
    kill_evt: EventFd,
    pause_evt: EventFd,
    access_platform: Option<Arc<dyn AccessPlatform>>,
    counters: BalloonCounters,
}

impl BalloonEpollHandler {
    fn signal(
        &self,
        int_type: VirtioInterruptType,
    ) -> result::Result<(), Error> {
        self.interrupt_cb
            .trigger(int_type)
            .map_err(Error::FailedSignal)
    }

    fn advise_memory_range<M: GuestMemoryBackend>(
        memory: &M,
        range_base: GuestAddress,
        range_len: usize,
        advice: libc::c_int,
    ) -> result::Result<(), Error> {
        let slice = memory
            .get_slice(range_base, range_len)
            .map_err(Error::GuestMemory)?;
        assert!(slice.len() >= range_len);
        let res =
            // SAFETY: FFI call with valid arguments, guaranteed by VolatileSlice
            unsafe {
                libc::madvise(slice.ptr_guard_mut().as_ptr().cast(),
                range_len as libc::size_t, advice) };
        if res != 0 {
            return Err(Error::MadviseFail {
                gpa: range_base.raw_value(),
                size: range_len as u64,
                source: io::Error::last_os_error(),
            });
        }
        Ok(())
    }

    /// Returns the number of bytes released.
    fn release_memory_range<M: GuestMemoryBackend<R = GuestRegion>>(
        memory: &M,
        range_base: GuestAddress,
        range_len: usize,
    ) -> result::Result<u64, Error> {
        let region =
            memory.find_region(range_base).ok_or(Error::GuestMemory(
                GuestMemoryError::InvalidGuestAddress(range_base),
            ))?;

        // No underflow possible because range_base was found in the region by
        // `find_region`.
        let offset = range_base.0 - region.start_addr().0;
        let region_limit = region.len() - offset;
        let len = cmp::min(range_len as u64, region_limit);
        if len < range_len as u64 {
            warn!(
                "Clamping reported range at GPA 0x{:x} from {} to {} bytes \
                 to fit inside its memory region",
                range_base.0, range_len, len
            );
        }
        if len == 0 {
            return Ok(0);
        }

        // Only punch holes for MAP_SHARED file-backed memory regions. For
        // anonymous or MAP_PRIVATE memory, MADV_DONTNEED discards pages without
        // modifying the backing file.
        if region.flags() & libc::MAP_SHARED == libc::MAP_SHARED
            && let Some(f_off) = region.file_offset()
        {
            // SAFETY: FFI call with valid arguments
            let res = unsafe {
                libc::fallocate64(
                    f_off.file().as_raw_fd(),
                    libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE,
                    (offset + f_off.start()) as libc::off64_t,
                    len as libc::off64_t,
                )
            };

            if res != 0 {
                Err(Error::FallocateFail {
                    gpa: range_base.raw_value(),
                    size: len,
                    source: io::Error::last_os_error(),
                })
            } else {
                Ok(len)
            }
        } else {
            Self::advise_memory_range(
                memory,
                range_base,
                len as usize,
                libc::MADV_DONTNEED,
            )?;
            Ok(len)
        }
    }

    fn process_inflate_addresses<M: GuestMemoryBackend>(
        memory: &M,
        addresses: &mut SmallVec<[GuestAddress; VIRTIO_BALLOON_PFNS_PER_BATCH]>,
        page_size: u64,
        pending: &mut Option<Range<u64>>,
        mut release: impl FnMut(Range<u64>),
    ) {
        let page_mask = !(page_size - 1);
        // The last host page in input order may be completed by the next batch.
        let mut partial_page = addresses.last().map(|addr| addr.0 & page_mask);
        // Linux lists pages in reverse allocation order, but emits the PFNs
        // within each guest page in ascending order.
        addresses.sort_unstable();
        addresses.dedup();

        // A later run in this batch may adjoin the previous batch's pending
        // range, even if the first run does not.
        let mut next_pending = None;
        let mut remaining = addresses.as_slice();
        while let Some(&first) = remaining.first() {
            let Some(region) = memory.find_region(first) else {
                warn!("Invalid balloon page address {:#x}", first.0);
                let count = remaining
                    .iter()
                    .take_while(|addr| !memory.address_in_range(**addr))
                    .count();
                remaining = &remaining[count..];
                continue;
            };
            let last_addr = region.last_addr();
            let count = remaining.partition_point(|addr| *addr <= last_addr);
            let (pages, rest) = remaining.split_at(count);
            remaining = rest;
            for run in pages
                .chunk_by(|a, b| a.0 + VIRTIO_BALLOON_PAGE_SIZE as u64 == b.0)
            {
                // Only discard host pages entirely covered by this run and
                // region.
                let start = run[0].0.next_multiple_of(page_size);
                let end = (run.last().unwrap().0
                    + VIRTIO_BALLOON_PAGE_SIZE as u64)
                    .min(last_addr.0.saturating_add(1))
                    & page_mask;
                if start >= end {
                    continue;
                }
                if partial_page.is_some_and(|page| (start..end).contains(&page))
                {
                    partial_page = None;
                }
                if let Some(prev) = pending
                    && start <= prev.end
                    && prev.start <= end
                    && region.to_region_addr(GuestAddress(prev.start)).is_some()
                {
                    prev.start = prev.start.min(start);
                    prev.end = prev.end.max(end);
                } else if let Some(prev) = next_pending.replace(start..end) {
                    release(prev);
                }
            }
        }

        if let Some(next) = next_pending
            && let Some(prev) = pending.replace(next)
        {
            release(prev);
        }

        if let Some(page) = partial_page {
            addresses.retain(|addr| addr.0 & page_mask == page);
        } else {
            addresses.clear();
        }
    }

    fn process_queue(&mut self, queue_index: u16) -> result::Result<(), Error> {
        let mut used_descs = false;
        let page_size = get_page_size();
        let memory = &*self.mem.memory();
        let counters = &self.counters;
        while let Some(mut desc_chain) = self.queues[queue_index as usize]
            .pop_checked_chain(
                memory,
                self.access_platform.as_deref(),
                AccessType::Read,
            )
        {
            let data_chunk_size = size_of::<u32>();
            let mut inflate_addresses = SmallVec::new();
            let mut pending = None;
            let mut deflated_bytes = 0;
            let release = |range: Range<u64>| {
                let len = (range.end - range.start) as usize;
                match Self::release_memory_range(
                    memory,
                    GuestAddress(range.start),
                    len,
                ) {
                    Ok(0) => {}
                    Ok(released) => {
                        counters
                            .inflate_bytes
                            .fetch_add(released, Ordering::Relaxed);
                        counters.inflate_ops.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(e) => {
                        counters
                            .inflate_release_errors
                            .fetch_add(1, Ordering::Relaxed);
                        warn!("Failed to release ballooned memory range: {e}");
                    }
                }
            };
            while let Some(Ok(desc)) = desc_chain.next() {
                if !(desc.len() as usize).is_multiple_of(data_chunk_size) {
                    warn!(
                        "Skipping descriptor with length {} not a multiple of {data_chunk_size}",
                        desc.len()
                    );
                    continue;
                }

                let mut offset = 0u64;
                while offset < desc.len() as u64 {
                    let Some(addr) = desc.addr().checked_add(offset) else {
                        warn!("Address overflow in balloon descriptor");
                        break;
                    };
                    let pfn: u32 = match memory.read_obj(addr) {
                        Ok(v) => v,
                        Err(e) => {
                            warn!("Failed to read PFN from descriptor: {e}");
                            break;
                        }
                    };
                    offset += data_chunk_size as u64;
                    let page = GuestAddress(
                        u64::from(pfn) << VIRTIO_BALLOON_PFN_SHIFT,
                    );

                    match queue_index {
                        INFLATE_QUEUE => {
                            if inflate_addresses.len()
                                >= VIRTIO_BALLOON_PFNS_PER_BATCH
                            {
                                Self::process_inflate_addresses(
                                    memory,
                                    &mut inflate_addresses,
                                    page_size,
                                    &mut pending,
                                    release,
                                );
                            }
                            inflate_addresses.push(page);
                        }
                        // The pages are faulted back in when the guest uses
                        // them.
                        DEFLATE_QUEUE => {
                            if memory.address_in_range(page) {
                                deflated_bytes +=
                                    VIRTIO_BALLOON_PAGE_SIZE as u64;
                            }
                        }
                        _ => return Err(Error::InvalidQueueIndex(queue_index)),
                    }
                }
            }

            if queue_index == INFLATE_QUEUE {
                Self::process_inflate_addresses(
                    memory,
                    &mut inflate_addresses,
                    page_size,
                    &mut pending,
                    release,
                );
                if let Some(range) = pending {
                    release(range);
                }
            } else {
                counters
                    .deflate_bytes
                    .fetch_add(deflated_bytes, Ordering::Relaxed);
            }
            self.queues[queue_index as usize]
                .add_used(memory, desc_chain.head_index(), 0)
                .map_err(Error::QueueAddUsed)?;
            used_descs = true;
        }

        if used_descs {
            self.signal(VirtioInterruptType::Queue(queue_index))
        } else {
            Ok(())
        }
    }

    fn parse_stats_descriptor<M>(
        desc_chain: &mut CheckedDescriptorChain<'_, M>,
    ) -> BalloonStatsResult
    where
        M: Deref,
        M::Target: GuestMemoryBackend,
    {
        let mut data = Vec::new();

        while let Some(result) = desc_chain.next() {
            let desc = result.map_err(BalloonStatsError::InvalidDescriptor)?;

            let old_len = data.len();
            let new_len = data
                .len()
                .checked_add(desc.len() as usize)
                .ok_or(BalloonStatsError::BufferTooLarge(usize::MAX))?;
            if new_len > VIRTIO_BALLOON_MAX_STATS_BYTES {
                return Err(BalloonStatsError::BufferTooLarge(new_len));
            }
            data.resize(new_len, 0);
            desc_chain
                .memory()
                .read_slice(&mut data[old_len..], desc.addr())
                .map_err(BalloonStatsError::GuestMemory)?;
        }

        parse_balloon_stats(&data)
    }

    fn process_stats_queue(&mut self) -> result::Result<(), Error> {
        let queue_index = {
            let stats_handler = self.stats_handler.as_ref().unwrap();
            if matches!(stats_handler.state, BalloonStatsState::Idle { .. }) {
                return Ok(());
            }
            stats_handler.queue_index
        };
        let Some(mut desc_chain) = self.queues[queue_index].pop_checked_chain(
            self.mem.memory(),
            self.access_platform.as_deref(),
            AccessType::Read,
        ) else {
            return Ok(());
        };
        let descriptor_index = desc_chain.head_index();
        let stats = Self::parse_stats_descriptor(&mut desc_chain);

        let stats_handler = self.stats_handler.as_mut().unwrap();
        match stats {
            Ok(stats) => {
                let last_update = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_or(0, |duration| {
                        u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
                    });
                *stats_handler.stats_cache.lock().unwrap() =
                    Some(BalloonStatsSnapshot { stats, last_update });
            }
            Err(error) => warn!("Ignoring invalid balloon statistics: {error}"),
        }

        match mem::replace(
            &mut stats_handler.state,
            BalloonStatsState::Idle { descriptor_index },
        ) {
            BalloonStatsState::WaitingForInitialDescriptor
            | BalloonStatsState::Pending => {}
            BalloonStatsState::Idle { .. } => unreachable!(),
        }
        Ok(())
    }

    fn process_stats_request(&mut self) -> result::Result<(), Error> {
        let (queue_index, descriptor_index) = {
            let stats_handler = self.stats_handler.as_mut().unwrap();
            match &mut stats_handler.state {
                BalloonStatsState::WaitingForInitialDescriptor => return Ok(()),
                BalloonStatsState::Idle { descriptor_index } => {
                    (stats_handler.queue_index, *descriptor_index)
                }
                BalloonStatsState::Pending => return Ok(()),
            }
        };

        self.queues[queue_index]
            .add_used(self.mem.memory().deref(), descriptor_index, 0)
            .map_err(Error::QueueAddUsed)?;
        self.stats_handler.as_mut().unwrap().state = BalloonStatsState::Pending;
        self.signal(VirtioInterruptType::Queue(queue_index as u16))?;

        Ok(())
    }

    fn process_reporting_queue(
        &mut self,
        queue_index: usize,
        interrupt_index: u16,
    ) -> result::Result<(), Error> {
        let page_size = get_page_size();
        let mut used_descs = false;
        while let Some(mut desc_chain) = self.queues[queue_index]
            .pop_checked_chain(
                self.mem.memory(),
                self.access_platform.as_deref(),
                AccessType::Write,
            )
        {
            while let Some(Ok(desc)) = desc_chain.next() {
                if !desc.addr().raw_value().is_multiple_of(page_size)
                    || !u64::from(desc.len()).is_multiple_of(page_size)
                {
                    warn!(
                        "Skipping unaligned reported range at {:#x}",
                        desc.addr().raw_value()
                    );
                    continue;
                }
                match Self::release_memory_range(
                    desc_chain.memory(),
                    desc.addr(),
                    desc.len() as usize,
                ) {
                    Ok(0) => {}
                    Ok(released) => {
                        self.counters
                            .free_page_reporting_bytes
                            .fetch_add(released, Ordering::Relaxed);
                        self.counters
                            .free_page_reporting_ops
                            .fetch_add(1, Ordering::Relaxed);
                    }
                    Err(e) => {
                        self.counters
                            .free_page_reporting_release_errors
                            .fetch_add(1, Ordering::Relaxed);
                        warn!("Failed to release reported memory range: {e}");
                    }
                }
            }

            self.queues[queue_index]
                .add_used(desc_chain.memory(), desc_chain.head_index(), 0)
                .map_err(Error::QueueAddUsed)?;
            used_descs = true;
        }

        if used_descs {
            self.signal(VirtioInterruptType::Queue(interrupt_index))
        } else {
            Ok(())
        }
    }

    fn run(
        &mut self,
        pause_common: &PauseCommon,
    ) -> result::Result<(), EpollHelperError> {
        let mut helper = EpollHelper::new(&self.kill_evt, &self.pause_evt)?;
        helper.add_event(
            self.inflate_queue_evt.as_raw_fd(),
            INFLATE_QUEUE_EVENT,
        )?;
        helper.add_event(
            self.deflate_queue_evt.as_raw_fd(),
            DEFLATE_QUEUE_EVENT,
        )?;
        if let Some(stats_handler) = &self.stats_handler {
            helper.add_event(
                stats_handler.queue_evt.as_raw_fd(),
                STATS_QUEUE_EVENT,
            )?;
            helper.add_event(
                stats_handler.request_evt.as_raw_fd(),
                STATS_REQUEST_EVENT,
            )?;
        }
        if let Some(reporting_queue_evt) = self.reporting_queue_evt.as_ref() {
            helper.add_event(
                reporting_queue_evt.as_raw_fd(),
                REPORTING_QUEUE_EVENT,
            )?;
        }

        // A descriptor retained by the source is available again after restore,
        // but its original queue kick is not. Recover it before waiting on
        // epoll.
        if self.stats_handler.is_some() {
            self.process_stats_queue()
                .map_err(|e| EpollHelperError::ProcessQueue(e.into()))?;
        }
        helper.run(pause_common, self)?;

        Ok(())
    }
}

impl EpollHelperHandler for BalloonEpollHandler {
    fn handle_event(
        &mut self,
        _helper: &mut EpollHelper,
        event: &epoll::Event,
    ) -> result::Result<(), EpollHelperError> {
        let ev_type = event.data as u16;
        match ev_type {
            INFLATE_QUEUE_EVENT => {
                self.inflate_queue_evt
                    .read()
                    .map_err(Error::ReadInflateQueueEvent)
                    .map_err(|e| EpollHelperError::HandleEvent(e.into()))?;
                self.process_queue(INFLATE_QUEUE)
                    .map_err(|e| EpollHelperError::ProcessQueue(e.into()))?;
            }
            DEFLATE_QUEUE_EVENT => {
                self.deflate_queue_evt
                    .read()
                    .map_err(Error::ReadDeflateQueueEvent)
                    .map_err(|e| EpollHelperError::HandleEvent(e.into()))?;
                self.process_queue(DEFLATE_QUEUE)
                    .map_err(|e| EpollHelperError::ProcessQueue(e.into()))?;
            }
            STATS_QUEUE_EVENT => {
                let stats_handler =
                    self.stats_handler.as_ref().ok_or_else(|| {
                        EpollHelperError::HandleEvent(
                            Error::UnregisteredStatsQueueEvent.into(),
                        )
                    })?;
                stats_handler
                    .queue_evt
                    .read()
                    .map_err(Error::ReadStatsQueueEvent)
                    .map_err(|e| EpollHelperError::HandleEvent(e.into()))?;
                self.process_stats_queue()
                    .map_err(|e| EpollHelperError::ProcessQueue(e.into()))?;
            }
            STATS_REQUEST_EVENT => {
                let stats_handler =
                    self.stats_handler.as_ref().ok_or_else(|| {
                        EpollHelperError::HandleEvent(
                            Error::UnregisteredStatsRequestEvent.into(),
                        )
                    })?;
                stats_handler
                    .request_evt
                    .read()
                    .map_err(Error::ReadStatsRequestEvent)
                    .map_err(|e| EpollHelperError::HandleEvent(e.into()))?;

                while self
                    .stats_handler
                    .as_mut()
                    .unwrap()
                    .request_receiver
                    .try_recv()
                    .is_ok()
                {}
                self.process_stats_request()
                    .map_err(|e| EpollHelperError::ProcessQueue(e.into()))?;
            }
            REPORTING_QUEUE_EVENT => {
                if let Some(reporting_queue_evt) =
                    self.reporting_queue_evt.as_ref()
                {
                    reporting_queue_evt
                        .read()
                        .map_err(Error::ReadReportingQueueEvent)
                        .map_err(|e| EpollHelperError::HandleEvent(e.into()))?;
                    let (qi, interrupt_index) =
                        self.reporting_queue_index.unwrap();
                    self.process_reporting_queue(qi, interrupt_index).map_err(
                        |e| EpollHelperError::ProcessQueue(e.into()),
                    )?;
                } else {
                    return Err(EpollHelperError::HandleEvent(
                        Error::UnregisteredReportingQueueEvent.into(),
                    ));
                }
            }
            _ => {
                return Err(EpollHelperError::UnexpectedEvent(ev_type));
            }
        }

        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
pub struct BalloonState {
    pub avail_features: u64,
    pub acked_features: u64,
    pub config: VirtioBalloonConfig,
}

// Virtio device for managing guest memory through a balloon.
pub struct Balloon {
    common: VirtioCommon,
    id: String,
    config: VirtioBalloonConfig,
    seccomp_action: SeccompAction,
    exit_evt: EventFd,
    stats_request_evt: EventFd,
    stats_request_sender: Option<Sender<()>>,
    stats_cache: BalloonStatsCache,
    counters: BalloonCounters,
}

impl Balloon {
    // Create a new virtio-balloon.
    #[expect(clippy::too_many_arguments)]
    pub fn new(
        id: String,
        size: u64,
        deflate_on_oom: bool,
        free_page_reporting: bool,
        access_platform_enabled: bool,
        seccomp_action: SeccompAction,
        exit_evt: EventFd,
        state: Option<BalloonState>,
    ) -> io::Result<Self> {
        let mut queue_sizes = vec![QUEUE_SIZE; MIN_NUM_QUEUES as usize];

        let (avail_features, acked_features, config, paused) =
            if let Some(state) = state {
                info!("Restoring virtio-balloon {id}");
                (
                    state.avail_features,
                    state.acked_features,
                    state.config,
                    true,
                )
            } else {
                let mut avail_features = 1u64 << VIRTIO_F_VERSION_1
                    | 1u64 << VIRTIO_BALLOON_F_STATS_VQ;
                if deflate_on_oom {
                    avail_features |= 1u64 << VIRTIO_BALLOON_F_DEFLATE_ON_OOM;
                }
                if free_page_reporting {
                    avail_features |= 1u64 << VIRTIO_BALLOON_F_REPORTING;
                }
                if access_platform_enabled {
                    avail_features |= 1u64 << VIRTIO_F_ACCESS_PLATFORM;
                }

                let config = VirtioBalloonConfig {
                    num_pages: (size >> VIRTIO_BALLOON_PFN_SHIFT) as u32,
                    ..Default::default()
                };

                (avail_features, 0, config, false)
            };

        // Stats queue must come before reporting queue to match virtio spec
        // queue index ordering (the guest transport compresses out disabled
        // queues).
        if avail_features & (1u64 << VIRTIO_BALLOON_F_STATS_VQ) != 0 {
            queue_sizes.push(STATS_QUEUE_SIZE);
        }
        if avail_features & (1u64 << VIRTIO_BALLOON_F_REPORTING) != 0 {
            queue_sizes.push(REPORTING_QUEUE_SIZE);
        }

        let stats_request_evt = EventFd::new(EFD_NONBLOCK)?;

        Ok(Balloon {
            common: VirtioCommon {
                device_type: VirtioDeviceType::Balloon as u32,
                avail_features,
                acked_features,
                queue_sizes,
                min_queues: MIN_NUM_QUEUES,
                ..VirtioCommon::new(paused)?
            },
            id,
            config,
            seccomp_action,
            exit_evt,
            stats_request_evt,
            stats_request_sender: None,
            stats_cache: Arc::new(Mutex::new(None)),
            counters: BalloonCounters::default(),
        })
    }

    pub fn resize(&mut self, size: u64) -> Result<(), Error> {
        self.config.num_pages = (size >> VIRTIO_BALLOON_PFN_SHIFT) as u32;

        self.common
            .trigger_interrupt(VirtioInterruptType::Config)
            .map_err(Error::FailedSignal)
    }

    // Get the actual size of the virtio-balloon.
    pub fn get_actual(&self) -> u64 {
        (self.config.actual as u64) << VIRTIO_BALLOON_PFN_SHIFT
    }

    fn request_stats_refresh(&self) -> Result<(), Error> {
        let request_sender = self
            .stats_request_sender
            .as_ref()
            .ok_or(Error::StatsWorkerUnavailable)?;
        request_sender
            .send(())
            .map_err(|_| Error::StatsWorkerUnavailable)?;
        self.stats_request_evt
            .write(1)
            .map_err(Error::StatsRequestSignal)
    }

    // Return the latest statistics and request an asynchronous refresh.
    pub fn stats(&self) -> Result<BalloonStatsSnapshot, Error> {
        if !self.common.feature_acked(VIRTIO_BALLOON_F_STATS_VQ) {
            return Err(Error::StatsNotNegotiated);
        }
        let stats = self.stats_cache.lock().unwrap().clone();

        if let Err(error) = self.request_stats_refresh() {
            if stats.is_none() {
                return Err(error);
            }
            warn!("Failed to refresh balloon statistics: {error}");
        }

        Ok(stats.unwrap_or_default())
    }

    fn state(&self) -> BalloonState {
        BalloonState {
            avail_features: self.common.avail_features,
            acked_features: self.common.acked_features,
            config: self.config,
        }
    }

    #[cfg(fuzzing)]
    pub fn wait_for_epoll_threads(&mut self) {
        self.common.wait_for_epoll_threads();
    }
}

fn take_queue(
    queues: &mut Vec<(u16, Queue, EventFd)>,
    index: u16,
) -> Option<(Queue, EventFd)> {
    let position = queues.iter().position(|(i, _, _)| *i == index)?;
    let (_, queue, queue_evt) = queues.remove(position);
    Some((queue, queue_evt))
}

impl VirtioDevice for Balloon {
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
        // The "actual" field is the only mutable field
        if offset != CONFIG_ACTUAL_OFFSET || data.len() != CONFIG_ACTUAL_SIZE {
            error!(
                "Attempt to write to read-only field: offset {:x} length {}",
                offset,
                data.len()
            );
            return;
        }

        let config = self.config.as_mut_bytes();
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

        if let Some(end) = offset.checked_add(config.len() as u64) {
            let mut offset_config = &mut config
                [offset as usize..cmp::min(end, config_len) as usize];
            offset_config.write_all(data).unwrap();
        }
    }

    fn activate(&mut self, context: ActivationContext) -> ActivateResult {
        let ActivationContext {
            mem,
            interrupt_cb,
            mut queues,
            device_status,
            ..
        } = context;
        if [INFLATE_QUEUE, DEFLATE_QUEUE]
            .iter()
            .any(|index| !queues.iter().any(|(i, _, _)| i == index))
        {
            return Err(crate::ActivateError::MissingBalloonQueues);
        }
        self.common.activate(&queues, Arc::clone(&interrupt_cb))?;
        *self.stats_cache.lock().unwrap() = None;
        let (kill_evt, pause_evt) = self.common.dup_eventfds()?;

        let mut virtqueues = Vec::new();
        let (queue, inflate_queue_evt) =
            take_queue(&mut queues, INFLATE_QUEUE).unwrap();
        virtqueues.push(queue);
        let (queue, deflate_queue_evt) =
            take_queue(&mut queues, DEFLATE_QUEUE).unwrap();
        virtqueues.push(queue);

        let stats_acked = self.common.feature_acked(VIRTIO_BALLOON_F_STATS_VQ);
        let stats_queue = if stats_acked {
            take_queue(&mut queues, STATS_QUEUE)
        } else {
            None
        };
        let stats_handler = if let Some((queue, queue_evt)) = stats_queue {
            let qi = virtqueues.len();
            virtqueues.push(queue);

            let _ = self.stats_request_evt.read();
            let (request_sender, request_receiver) = mpsc::channel();
            self.stats_request_sender = Some(request_sender);
            let request_evt = self
                .stats_request_evt
                .try_clone()
                .map_err(crate::ActivateError::CloneEventFd)?;

            Some(BalloonStatsHandler {
                queue_evt,
                queue_index: qi,
                request_evt,
                request_receiver,
                stats_cache: Arc::clone(&self.stats_cache),
                state: BalloonStatsState::WaitingForInitialDescriptor,
            })
        } else {
            self.stats_request_sender = None;
            None
        };

        // The stats queue is omitted from the queue numbering if not
        // negotiated.
        let reporting_queue =
            if self.common.feature_acked(VIRTIO_BALLOON_F_REPORTING) {
                let index = STATS_QUEUE + u16::from(stats_acked);
                take_queue(&mut queues, index).map(|queue| (index, queue))
            } else {
                None
            };
        let (reporting_queue_evt, reporting_queue_index) =
            if let Some((index, (queue, queue_evt))) = reporting_queue {
                let qi = virtqueues.len();
                virtqueues.push(queue);
                (Some(queue_evt), Some((qi, index)))
            } else {
                (None, None)
            };

        let mut handler = BalloonEpollHandler {
            mem,
            queues: virtqueues,
            interrupt_cb: Arc::clone(&interrupt_cb),
            inflate_queue_evt,
            deflate_queue_evt,
            stats_handler,
            reporting_queue_evt,
            reporting_queue_index,
            kill_evt,
            pause_evt,
            access_platform: self.common.access_platform(),
            counters: self.counters.clone(),
        };

        if let Err(e) = self.common.spawn_worker(
            &self.id,
            &self.seccomp_action,
            Thread::VirtioBalloon,
            &self.exit_evt,
            Arc::clone(&device_status),
            Arc::clone(&interrupt_cb),
            move |pause_common| handler.run(pause_common),
        ) {
            self.stats_request_sender = None;
            return Err(e);
        }

        event!("virtio-device", "activated", "id", &self.id);
        Ok(())
    }

    fn set_access_platform(
        &mut self,
        access_platform: Arc<dyn AccessPlatform>,
    ) {
        self.common.set_access_platform(access_platform);
    }

    fn access_platform(&self) -> Option<Arc<dyn AccessPlatform>> {
        self.common.access_platform()
    }

    fn reset(&mut self) {
        self.stats_request_sender = None;
        self.common.reset();
        *self.stats_cache.lock().unwrap() = None;
        event!("virtio-device", "reset", "id", &self.id);
    }

    fn counters(&self) -> Option<HashMap<&'static str, Wrapping<u64>>> {
        Some(self.counters.counters())
    }
}

impl Pausable for Balloon {
    fn pause(&mut self) -> result::Result<(), ComponentError> {
        self.common.pause()
    }

    fn resume(&mut self) -> result::Result<(), ComponentError> {
        self.common.resume()
    }
}

impl Snapshottable for Balloon {
    fn id(&self) -> String {
        self.id.clone()
    }

    fn snapshot(&mut self) -> result::Result<Snapshot, ComponentError> {
        Snapshot::new_from_state(&self.state())
    }
}
impl Migratable for Balloon {}

#[cfg(test)]
mod tests {
    use std::assert_matches;
    use std::sync::atomic::AtomicU8;
    use std::time::Duration;

    use virtio_bindings::virtio_ring::VRING_DESC_F_WRITE;
    use vm_virtio::queue::testing::VirtQueue;

    use super::*;

    struct NoopInterrupt;

    impl VirtioInterrupt for NoopInterrupt {
        fn trigger(&self, _int_type: VirtioInterruptType) -> io::Result<()> {
            Ok(())
        }
    }

    fn create_stats_handler(
        memory: &GuestMemory,
        queue: Queue,
        state: BalloonStatsState,
    ) -> BalloonEpollHandler {
        let (_, request_receiver) = mpsc::channel();

        BalloonEpollHandler {
            mem: memory.clone(),
            queues: vec![queue],
            interrupt_cb: Arc::new(NoopInterrupt),
            inflate_queue_evt: EventFd::new(EFD_NONBLOCK).unwrap(),
            deflate_queue_evt: EventFd::new(EFD_NONBLOCK).unwrap(),
            stats_handler: Some(BalloonStatsHandler {
                queue_evt: EventFd::new(EFD_NONBLOCK).unwrap(),
                queue_index: 0,
                request_evt: EventFd::new(EFD_NONBLOCK).unwrap(),
                request_receiver,
                stats_cache: Arc::new(Mutex::new(None)),
                state,
            }),
            reporting_queue_evt: None,
            reporting_queue_index: None,
            kill_evt: EventFd::new(EFD_NONBLOCK).unwrap(),
            pause_evt: EventFd::new(EFD_NONBLOCK).unwrap(),
            access_platform: None,
            counters: BalloonCounters::default(),
        }
    }

    fn create_balloon() -> Balloon {
        Balloon::new(
            "balloon0".to_string(),
            0,
            false,
            true,
            false,
            SeccompAction::Allow,
            EventFd::new(EFD_NONBLOCK).unwrap(),
            None,
        )
        .unwrap()
    }

    /// Counters missing from `non_zero` are expected to be zero.
    fn assert_counters(balloon: &Balloon, non_zero: &[(&'static str, u64)]) {
        let mut expected: HashMap<_, _> = [
            "inflate_bytes",
            "inflate_ops",
            "inflate_release_errors",
            "deflate_bytes",
            "free_page_reporting_bytes",
            "free_page_reporting_ops",
            "free_page_reporting_release_errors",
        ]
        .map(|name| (name, Wrapping(0)))
        .into();
        expected.extend(
            non_zero
                .iter()
                .map(|&(name, value)| (name, Wrapping(value))),
        );
        assert_eq!(balloon.counters(), Some(expected));
    }

    fn stat(tag: u16, value: u64) -> Vec<u8> {
        BalloonStat {
            tag: Le16::new(tag),
            val: Le64::new(value),
        }
        .as_bytes()
        .to_vec()
    }

    fn test_release_private_page(read_only: bool) {
        use std::fs::OpenOptions;
        use std::fs::{self};
        use std::io::Write;

        use vm_memory::FileOffset;
        use vm_memory::GuestAddress;
        use vm_memory::MmapRegion;
        use vmm_sys_util::tempfile::TempFile;

        let backing_file = TempFile::new().unwrap();
        backing_file.as_file().write_all(&[0x5a; 4096]).unwrap();
        let original = fs::read(backing_file.as_path()).unwrap();

        let file = OpenOptions::new()
            .read(true)
            .write(!read_only)
            .open(backing_file.as_path())
            .unwrap();
        let mmap = MmapRegion::build(
            Some(FileOffset::new(file, 0)),
            4096,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE,
        )
        .unwrap();
        let region = vm_memory::GuestRegionMmap::new(mmap, GuestAddress(0))
            .unwrap()
            .into();
        let guest_memory = GuestMemory::from_regions(vec![region]).unwrap();
        let memory = guest_memory.memory();
        memory.write_slice(&[0xa5], GuestAddress(0)).unwrap();
        assert_eq!(memory.read_obj::<u8>(GuestAddress(0)).unwrap(), 0xa5);

        let res = BalloonEpollHandler::release_memory_range(
            &*memory,
            GuestAddress(0),
            4096,
        );
        assert!(res.is_ok(), "release_memory_range failed: {res:?}");
        assert_eq!(memory.read_obj::<u8>(GuestAddress(0)).unwrap(), 0x5a);
        assert_eq!(fs::read(backing_file.as_path()).unwrap(), original);
    }

    #[test]
    fn release_private_page_with_read_only_backing_file() {
        // Match open_backing_file() when shared=false.
        test_release_private_page(true);
    }

    #[test]
    fn release_private_page_does_not_modify_writable_backing_file() {
        // A writable descriptor does not make a MAP_PRIVATE mapping punchable.
        test_release_private_page(false);
    }

    #[test]
    fn process_inflate_addresses_coalesces_linux_pfn_order() {
        let guest_memory =
            GuestMemory::from_ranges(&[(GuestAddress(0), 1 << 20)]).unwrap();
        let memory = guest_memory.memory();
        for host_page_size in [4096, 65536] {
            for pfns_per_guest_page in [1, 16] {
                // fill_balloon() lists guest pages in reverse allocation order,
                // but emits ascending PFNs within each page.
                let mut addresses = (0..256)
                    .step_by(pfns_per_guest_page)
                    .rev()
                    .flat_map(|start| start..start + pfns_per_guest_page)
                    .map(|pfn| {
                        GuestAddress((pfn as u64) << VIRTIO_BALLOON_PFN_SHIFT)
                    })
                    .collect();
                let mut pending = None;
                let mut released = Vec::new();
                BalloonEpollHandler::process_inflate_addresses(
                    &*memory,
                    &mut addresses,
                    host_page_size,
                    &mut pending,
                    |r| released.push(r),
                );
                released.extend(pending);
                assert_eq!(released.len(), 1);
                assert_eq!(released[0], 0..(1 << 20));
            }
        }
    }

    #[test]
    fn process_inflate_addresses_releases_only_complete_host_pages() {
        let page_size = 65536;
        let guest_memory = GuestMemory::from_ranges(&[
            (GuestAddress(0), 2 * page_size),
            (GuestAddress(2 * page_size as u64), 3 * page_size),
        ])
        .unwrap();
        let memory = guest_memory.memory();
        // A 4 KiB guest returns all but PFN 63 in one inflate request.
        // Its fourth 64 KiB host page must not be discarded.
        let mut addresses = (0..63u64)
            .chain(64..80)
            .rev()
            .map(|pfn| GuestAddress(pfn << VIRTIO_BALLOON_PFN_SHIFT))
            .collect();
        let mut pending = None;
        let mut released = Vec::new();
        BalloonEpollHandler::process_inflate_addresses(
            &*memory,
            &mut addresses,
            page_size as u64,
            &mut pending,
            |r| released.push(r),
        );
        released.extend(pending);
        released.sort_unstable_by_key(|r| r.start);
        let p = page_size as u64;
        assert_eq!(released, [0..2 * p, 2 * p..3 * p, 4 * p..5 * p]);
    }

    #[test]
    fn process_inflate_queue_accepts_large_pfn_buffers() {
        const QUEUE_ADDRESS: GuestAddress = GuestAddress(0x1_0000);
        const PFNS_ADDRESS: GuestAddress = GuestAddress(0x2_0000);
        const PAGES_ADDRESS: GuestAddress = GuestAddress(0x10_0000);

        let page_size = get_page_size() as usize;
        let pfns_per_page = page_size / VIRTIO_BALLOON_PAGE_SIZE;
        // Exercise full batches and a trailing partial batch, while covering
        // whole host pages on hosts with pages larger than 4 KiB.
        for num_pfns in [512, 512 + pfns_per_page, 1024] {
            let balloon_size = num_pfns * VIRTIO_BALLOON_PAGE_SIZE;
            let guest_memory = GuestMemory::from_ranges(&[
                (GuestAddress(0), PAGES_ADDRESS.0 as usize),
                (PAGES_ADDRESS, balloon_size + page_size),
            ])
            .unwrap();
            let memory = guest_memory.memory();
            memory
                .write_slice(
                    &vec![0xa5; balloon_size + page_size],
                    PAGES_ADDRESS,
                )
                .unwrap();
            for index in 0..num_pfns {
                let pfn = (PAGES_ADDRESS.0 >> VIRTIO_BALLOON_PFN_SHIFT) as u32
                    + index as u32;
                memory
                    .write_slice(
                        pfn.as_bytes(),
                        PFNS_ADDRESS
                            .unchecked_add((index * size_of::<u32>()) as u64),
                    )
                    .unwrap();
            }
            let guest_queue = VirtQueue::new(QUEUE_ADDRESS, &*memory, 16);
            guest_queue.dtable[0].set(
                PFNS_ADDRESS.0,
                (num_pfns * size_of::<u32>()) as u32,
                0,
                0,
            );
            guest_queue.avail.ring[0].set(0);
            guest_queue.avail.idx.set(1);
            let mut handler = create_stats_handler(
                &guest_memory,
                guest_queue.create_queue(),
                BalloonStatsState::WaitingForInitialDescriptor,
            );
            let balloon = create_balloon();
            handler.counters = balloon.counters.clone();

            handler.process_queue(INFLATE_QUEUE).unwrap();

            assert_eq!(guest_queue.used.idx.get(), 1);
            let mut data = vec![0xff; balloon_size + page_size];
            memory.read_slice(&mut data, PAGES_ADDRESS).unwrap();
            assert!(data[..balloon_size].iter().all(|byte| *byte == 0));
            assert!(data[balloon_size..].iter().all(|byte| *byte == 0xa5));
            assert_counters(
                &balloon,
                &[("inflate_bytes", balloon_size as u64), ("inflate_ops", 1)],
            );
        }
    }

    #[test]
    fn process_deflate_queue_counts_valid_pages() {
        const PFNS_ADDRESS: GuestAddress = GuestAddress(0x2_0000);

        let guest_memory =
            GuestMemory::from_ranges(&[(GuestAddress(0), 0x20_0000)]).unwrap();
        let memory = guest_memory.memory();
        // The last PFN is outside guest memory.
        let pfns = [0x100u32, 0x180, u32::MAX];
        memory.write_slice(pfns.as_bytes(), PFNS_ADDRESS).unwrap();
        let guest_queue = VirtQueue::new(GuestAddress(0x1_0000), &*memory, 16);
        guest_queue.dtable[0].set(
            PFNS_ADDRESS.0,
            size_of_val(&pfns) as u32,
            0,
            0,
        );
        guest_queue.avail.ring[0].set(0);
        guest_queue.avail.idx.set(1);
        let mut handler = create_stats_handler(
            &guest_memory,
            guest_queue.create_queue(),
            BalloonStatsState::WaitingForInitialDescriptor,
        );
        handler.queues.push(guest_queue.create_queue());
        let balloon = create_balloon();
        handler.counters = balloon.counters.clone();

        handler.process_queue(DEFLATE_QUEUE).unwrap();

        assert_counters(
            &balloon,
            &[("deflate_bytes", 2 * VIRTIO_BALLOON_PAGE_SIZE as u64)],
        );
    }

    #[test]
    fn process_inflate_queue_does_not_merge_partial_pages_across_buffers() {
        const QUEUE_ADDRESS: GuestAddress = GuestAddress(0x1_0000);
        const PFNS_ADDRESS: GuestAddress = GuestAddress(0x2_0000);
        const PAGES_ADDRESS: GuestAddress = GuestAddress(0x10_0000);

        let page_size = get_page_size() as usize;
        if page_size == VIRTIO_BALLOON_PAGE_SIZE {
            return;
        }

        let pfns_per_page = page_size / VIRTIO_BALLOON_PAGE_SIZE;
        let guest_memory = GuestMemory::from_ranges(&[
            (GuestAddress(0), PAGES_ADDRESS.0 as usize),
            (PAGES_ADDRESS, page_size),
        ])
        .unwrap();
        let memory = guest_memory.memory();
        memory
            .write_slice(&vec![0xa5; page_size], PAGES_ADDRESS)
            .unwrap();
        for index in 0..pfns_per_page {
            let pfn = (PAGES_ADDRESS.0 >> VIRTIO_BALLOON_PFN_SHIFT) as u32
                + index as u32;
            memory
                .write_slice(
                    pfn.as_bytes(),
                    PFNS_ADDRESS
                        .unchecked_add((index * size_of::<u32>()) as u64),
                )
                .unwrap();
        }

        // Cover each half of the host page from a separate buffer.
        let half_len = (pfns_per_page / 2 * size_of::<u32>()) as u32;
        let guest_queue = VirtQueue::new(QUEUE_ADDRESS, &*memory, 16);
        guest_queue.dtable[0].set(PFNS_ADDRESS.0, half_len, 0, 0);
        guest_queue.dtable[1].set(
            PFNS_ADDRESS.0 + u64::from(half_len),
            half_len,
            0,
            0,
        );
        guest_queue.avail.ring[0].set(0);
        guest_queue.avail.ring[1].set(1);
        guest_queue.avail.idx.set(2);
        let mut handler = create_stats_handler(
            &guest_memory,
            guest_queue.create_queue(),
            BalloonStatsState::WaitingForInitialDescriptor,
        );

        handler.process_queue(INFLATE_QUEUE).unwrap();

        assert_eq!(guest_queue.used.idx.get(), 2);
        let mut data = vec![0; page_size];
        memory.read_slice(&mut data, PAGES_ADDRESS).unwrap();
        assert!(data.iter().all(|byte| *byte == 0xa5));
    }

    struct QueueInterruptSender(Mutex<mpsc::Sender<u16>>);

    impl VirtioInterrupt for QueueInterruptSender {
        fn trigger(&self, int_type: VirtioInterruptType) -> io::Result<()> {
            if let VirtioInterruptType::Queue(queue_index) = int_type {
                self.0.lock().unwrap().send(queue_index).unwrap();
            }
            Ok(())
        }
    }

    #[test]
    fn reporting_queue_uses_its_own_index() {
        const PAGES_ADDRESS: GuestAddress = GuestAddress(0x10_0000);

        // Negotiate statistics but only enable the inflate, deflate and
        // reporting queues.
        let page_size = get_page_size() as usize;
        let mut balloon = create_balloon();
        balloon.common.acked_features = 1u64 << VIRTIO_BALLOON_F_STATS_VQ
            | 1u64 << VIRTIO_BALLOON_F_REPORTING;
        let guest_memory = GuestMemory::from_ranges(&[
            (GuestAddress(0), PAGES_ADDRESS.0 as usize),
            (PAGES_ADDRESS, page_size),
        ])
        .unwrap();
        let memory = guest_memory.memory();
        let inflate_queue =
            VirtQueue::new(GuestAddress(0x1_0000), &*memory, 16);
        let deflate_queue =
            VirtQueue::new(GuestAddress(0x2_0000), &*memory, 16);
        let reporting_queue =
            VirtQueue::new(GuestAddress(0x3_0000), &*memory, 16);
        reporting_queue.dtable[0].set(
            PAGES_ADDRESS.0,
            page_size as u32,
            VRING_DESC_F_WRITE as u16,
            0,
        );
        reporting_queue.avail.ring[0].set(0);
        reporting_queue.avail.idx.set(1);
        let reporting_queue_evt = EventFd::new(EFD_NONBLOCK).unwrap();
        let (tx, rx) = mpsc::channel();

        balloon
            .activate(ActivationContext {
                mem: guest_memory,
                interrupt_cb: Arc::new(QueueInterruptSender(Mutex::new(tx))),
                queues: vec![
                    (
                        INFLATE_QUEUE,
                        inflate_queue.create_queue(),
                        EventFd::new(EFD_NONBLOCK).unwrap(),
                    ),
                    (
                        DEFLATE_QUEUE,
                        deflate_queue.create_queue(),
                        EventFd::new(EFD_NONBLOCK).unwrap(),
                    ),
                    (
                        3,
                        reporting_queue.create_queue(),
                        reporting_queue_evt.try_clone().unwrap(),
                    ),
                ],
                device_status: Arc::new(AtomicU8::new(0)),
                restoring: false,
            })
            .unwrap();
        reporting_queue_evt.write(1).unwrap();

        let queue_index = rx.recv_timeout(Duration::from_secs(10)).unwrap();
        balloon.reset();
        assert_eq!(queue_index, 3);
        assert_eq!(reporting_queue.used.idx.get(), 1);
        assert_counters(
            &balloon,
            &[
                ("free_page_reporting_bytes", page_size as u64),
                ("free_page_reporting_ops", 1),
            ],
        );
    }

    #[test]
    fn parse_standard_and_linux_stats() {
        let mut data = Vec::new();
        for (tag, value) in (0u16..=15).zip(100u64..) {
            data.extend(stat(tag, value));
        }

        let stats = parse_balloon_stats(&data).unwrap();
        assert_eq!(stats.swap_in, Some(100));
        assert_eq!(stats.swap_out, Some(101));
        assert_eq!(stats.major_faults, Some(102));
        assert_eq!(stats.minor_faults, Some(103));
        assert_eq!(stats.free_memory, Some(104));
        assert_eq!(stats.total_memory, Some(105));
        assert_eq!(stats.available_memory, Some(106));
        assert_eq!(stats.disk_caches, Some(107));
        assert_eq!(stats.hugetlb_allocations, Some(108));
        assert_eq!(stats.hugetlb_failures, Some(109));
        assert_eq!(stats.oom_kills, Some(110));
        assert_eq!(stats.alloc_stalls, Some(111));
        assert_eq!(stats.async_scans, Some(112));
        assert_eq!(stats.direct_scans, Some(113));
        assert_eq!(stats.async_reclaims, Some(114));
        assert_eq!(stats.direct_reclaims, Some(115));
    }

    #[test]
    fn parse_stats_accepts_arbitrary_order_and_unknown_tags() {
        let data = [
            stat(VIRTIO_BALLOON_S_MEMTOT, 4096),
            stat(u16::MAX, 123),
            stat(VIRTIO_BALLOON_S_SWAP_IN, 10),
        ]
        .concat();

        let stats = parse_balloon_stats(&data).unwrap();
        assert_eq!(stats.total_memory, Some(4096));
        assert_eq!(stats.swap_in, Some(10));
        assert_eq!(stats.swap_out, None);
    }

    #[test]
    fn parse_stats_rejects_partial_entry() {
        let mut data = stat(VIRTIO_BALLOON_S_MEMFREE, 1024);
        data.push(0);

        assert_matches!(
            parse_balloon_stats(&data),
            Err(BalloonStatsError::InvalidBufferLength(11))
        );
    }

    #[test]
    fn stats_require_negotiated_feature() {
        let balloon = Balloon::new(
            "balloon0".to_string(),
            0,
            false,
            false,
            false,
            SeccompAction::Allow,
            EventFd::new(EFD_NONBLOCK).unwrap(),
            None,
        )
        .unwrap();

        assert_matches!(balloon.stats(), Err(Error::StatsNotNegotiated));
    }

    #[test]
    fn stats_request_refresh_before_initial_sample() {
        let mut balloon = Balloon::new(
            "balloon0".to_string(),
            0,
            false,
            false,
            false,
            SeccompAction::Allow,
            EventFd::new(EFD_NONBLOCK).unwrap(),
            None,
        )
        .unwrap();
        balloon.common.acked_features = 1u64 << VIRTIO_BALLOON_F_STATS_VQ;
        let (request_sender, request_receiver) = mpsc::channel();
        balloon.stats_request_sender = Some(request_sender);

        assert_eq!(balloon.stats().unwrap(), BalloonStatsSnapshot::default());
        assert_eq!(request_receiver.try_recv(), Ok(()));
    }

    #[test]
    fn stats_return_cached_sample_while_requesting_refresh() {
        let mut balloon = Balloon::new(
            "balloon0".to_string(),
            0,
            false,
            false,
            false,
            SeccompAction::Allow,
            EventFd::new(EFD_NONBLOCK).unwrap(),
            None,
        )
        .unwrap();
        balloon.common.acked_features = 1u64 << VIRTIO_BALLOON_F_STATS_VQ;
        let (request_sender, request_receiver) = mpsc::channel();
        balloon.stats_request_sender = Some(request_sender);
        let cached = BalloonStatsSnapshot {
            stats: BalloonStats {
                free_memory: Some(100),
                ..Default::default()
            },
            last_update: 1,
        };
        *balloon.stats_cache.lock().unwrap() = Some(cached.clone());

        assert_eq!(balloon.stats().unwrap(), cached);
        assert_eq!(request_receiver.try_recv(), Ok(()));

        assert_eq!(balloon.stats().unwrap(), cached);
        assert_eq!(request_receiver.try_recv(), Ok(()));
    }

    #[test]
    fn stats_return_cached_sample_if_refresh_worker_is_unavailable() {
        let mut balloon = Balloon::new(
            "balloon0".to_string(),
            0,
            false,
            false,
            false,
            SeccompAction::Allow,
            EventFd::new(EFD_NONBLOCK).unwrap(),
            None,
        )
        .unwrap();
        balloon.common.acked_features = 1u64 << VIRTIO_BALLOON_F_STATS_VQ;
        let (request_sender, request_receiver) = mpsc::channel();
        drop(request_receiver);
        balloon.stats_request_sender = Some(request_sender);
        let cached = BalloonStatsSnapshot {
            stats: BalloonStats {
                free_memory: Some(100),
                ..Default::default()
            },
            last_update: 1,
        };
        *balloon.stats_cache.lock().unwrap() = Some(cached.clone());

        assert_eq!(balloon.stats().unwrap(), cached);
    }

    #[test]
    fn stats_queue_caches_initial_and_refreshed_descriptors() {
        const QUEUE_ADDRESS: GuestAddress = GuestAddress(0x1_0000);
        const STATS_ADDRESS: GuestAddress = GuestAddress(0x1_000);

        let guest_memory =
            GuestMemory::from_ranges(&[(GuestAddress(0), 0x2_0000)]).unwrap();
        let memory = guest_memory.memory();
        let guest_queue = VirtQueue::new(QUEUE_ADDRESS, &*memory, 16);
        let initial = stat(VIRTIO_BALLOON_S_MEMFREE, 100);
        memory.write_slice(&initial, STATS_ADDRESS).unwrap();
        guest_queue.dtable[0].set(
            STATS_ADDRESS.raw_value(),
            initial.len() as u32,
            0,
            0,
        );
        guest_queue.avail.ring[0].set(0);
        guest_queue.avail.idx.set(1);

        let mut handler = create_stats_handler(
            &guest_memory,
            guest_queue.create_queue(),
            BalloonStatsState::WaitingForInitialDescriptor,
        );
        let before = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis();
        handler.process_stats_queue().unwrap();
        let after = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis();
        let initial_snapshot = handler
            .stats_handler
            .as_ref()
            .unwrap()
            .stats_cache
            .lock()
            .unwrap()
            .clone()
            .unwrap();
        assert_eq!(initial_snapshot.stats.free_memory, Some(100));
        assert!(
            (before..=after)
                .contains(&u128::from(initial_snapshot.last_update))
        );
        assert_matches!(
            &handler.stats_handler.as_ref().unwrap().state,
            BalloonStatsState::Idle {
                descriptor_index: 0
            }
        );

        handler.process_stats_request().unwrap();
        assert_matches!(
            &handler.stats_handler.as_ref().unwrap().state,
            BalloonStatsState::Pending
        );

        let refreshed = stat(VIRTIO_BALLOON_S_MEMFREE, 200);
        memory.write_slice(&refreshed, STATS_ADDRESS).unwrap();
        guest_queue.avail.ring[1].set(0);
        guest_queue.avail.idx.set(2);
        handler.process_stats_queue().unwrap();

        let refreshed_snapshot = handler
            .stats_handler
            .as_ref()
            .unwrap()
            .stats_cache
            .lock()
            .unwrap()
            .clone()
            .unwrap();
        assert_eq!(refreshed_snapshot.stats.free_memory, Some(200));
        assert!(refreshed_snapshot.last_update >= initial_snapshot.last_update);
        assert_matches!(
            &handler.stats_handler.as_ref().unwrap().state,
            BalloonStatsState::Idle {
                descriptor_index: 0
            }
        );
    }

    #[test]
    fn stats_queue_does_not_consume_descriptor_while_idle() {
        const QUEUE_ADDRESS: GuestAddress = GuestAddress(0x1_0000);
        const STATS_ADDRESS: GuestAddress = GuestAddress(0x1_000);

        let guest_memory =
            GuestMemory::from_ranges(&[(GuestAddress(0), 0x2_0000)]).unwrap();
        let memory = guest_memory.memory();
        let guest_queue = VirtQueue::new(QUEUE_ADDRESS, &*memory, 16);
        guest_queue.dtable[0].set(STATS_ADDRESS.raw_value(), 10, 0, 0);
        guest_queue.avail.ring[0].set(0);
        guest_queue.avail.idx.set(1);
        let mut handler = create_stats_handler(
            &guest_memory,
            guest_queue.create_queue(),
            BalloonStatsState::Idle {
                descriptor_index: 1,
            },
        );

        handler.process_stats_queue().unwrap();

        assert_eq!(handler.queues[0].next_avail(), 0);
        assert_matches!(
            &handler.stats_handler.as_ref().unwrap().state,
            BalloonStatsState::Idle {
                descriptor_index: 1
            }
        );
    }

    #[test]
    fn stats_request_is_ignored_while_refresh_is_pending() {
        const QUEUE_ADDRESS: GuestAddress = GuestAddress(0x1_0000);

        let guest_memory =
            GuestMemory::from_ranges(&[(GuestAddress(0), 0x2_0000)]).unwrap();
        let memory = guest_memory.memory();
        let guest_queue = VirtQueue::new(QUEUE_ADDRESS, &*memory, 16);
        let mut handler = create_stats_handler(
            &guest_memory,
            guest_queue.create_queue(),
            BalloonStatsState::Pending,
        );

        handler.process_stats_request().unwrap();

        assert_matches!(
            &handler.stats_handler.as_ref().unwrap().state,
            BalloonStatsState::Pending
        );
    }

    #[test]
    fn stats_request_before_initial_descriptor_is_ignored() {
        const QUEUE_ADDRESS: GuestAddress = GuestAddress(0x1_0000);
        const STATS_ADDRESS: GuestAddress = GuestAddress(0x1_000);

        let guest_memory =
            GuestMemory::from_ranges(&[(GuestAddress(0), 0x2_0000)]).unwrap();
        let memory = guest_memory.memory();
        let guest_queue = VirtQueue::new(QUEUE_ADDRESS, &*memory, 16);
        let mut handler = create_stats_handler(
            &guest_memory,
            guest_queue.create_queue(),
            BalloonStatsState::WaitingForInitialDescriptor,
        );

        handler.process_stats_request().unwrap();
        assert_matches!(
            &handler.stats_handler.as_ref().unwrap().state,
            BalloonStatsState::WaitingForInitialDescriptor
        );

        let initial = stat(VIRTIO_BALLOON_S_MEMFREE, 100);
        memory.write_slice(&initial, STATS_ADDRESS).unwrap();
        guest_queue.dtable[0].set(
            STATS_ADDRESS.raw_value(),
            initial.len() as u32,
            0,
            0,
        );
        guest_queue.avail.ring[0].set(0);
        guest_queue.avail.idx.set(1);
        handler.process_stats_queue().unwrap();
        assert_matches!(
            &handler.stats_handler.as_ref().unwrap().state,
            BalloonStatsState::Idle {
                descriptor_index: 0
            }
        );
        assert_eq!(
            handler
                .stats_handler
                .as_ref()
                .unwrap()
                .stats_cache
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .stats
                .free_memory,
            Some(100)
        );
    }

    #[test]
    fn stats_request_propagates_queue_error() {
        const QUEUE_ADDRESS: GuestAddress = GuestAddress(0x1_0000);

        let guest_memory =
            GuestMemory::from_ranges(&[(GuestAddress(0), 0x2_0000)]).unwrap();
        let memory = guest_memory.memory();
        let guest_queue = VirtQueue::new(QUEUE_ADDRESS, &*memory, 16);
        let mut handler = create_stats_handler(
            &guest_memory,
            guest_queue.create_queue(),
            BalloonStatsState::Idle {
                descriptor_index: 16,
            },
        );
        assert_matches!(
            handler.process_stats_request(),
            Err(Error::QueueAddUsed(_))
        );
    }

    #[test]
    fn invalid_stats_do_not_replace_cached_sample() {
        const QUEUE_ADDRESS: GuestAddress = GuestAddress(0x1_0000);
        const INVALID_STATS_ADDRESS: GuestAddress = GuestAddress(0x3_0000);

        let guest_memory =
            GuestMemory::from_ranges(&[(GuestAddress(0), 0x2_0000)]).unwrap();
        let memory = guest_memory.memory();
        let guest_queue = VirtQueue::new(QUEUE_ADDRESS, &*memory, 16);
        guest_queue.dtable[0].set(INVALID_STATS_ADDRESS.raw_value(), 10, 0, 0);
        guest_queue.avail.ring[0].set(0);
        guest_queue.avail.idx.set(1);
        let mut handler = create_stats_handler(
            &guest_memory,
            guest_queue.create_queue(),
            BalloonStatsState::Pending,
        );
        let cached = BalloonStatsSnapshot {
            stats: BalloonStats {
                free_memory: Some(100),
                ..Default::default()
            },
            last_update: 1,
        };
        *handler
            .stats_handler
            .as_ref()
            .unwrap()
            .stats_cache
            .lock()
            .unwrap() = Some(cached.clone());

        handler.process_stats_queue().unwrap();
        assert_eq!(
            *handler
                .stats_handler
                .as_ref()
                .unwrap()
                .stats_cache
                .lock()
                .unwrap(),
            Some(cached)
        );
    }
}
