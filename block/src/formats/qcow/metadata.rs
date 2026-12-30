// Copyright 2018 The Chromium OS Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE-BSD-3-Clause file.
//
// Copyright 2026 The Cloud Hypervisor Authors. All rights reserved.
//
// SPDX-License-Identifier: Apache-2.0 AND BSD-3-Clause

//! QCOW2 metadata with lock based synchronization.
//!
//! QcowMetadata wraps the in memory QCOW2 metadata tables behind a single
//! coarse RwLock. This allows data reads to proceed without holding the
//! metadata lock, while writes hold the write lock across the host write
//! so a concurrent discard and flush cannot reuse the cluster before the
//! write lands.
//!
//! On L2 cache hit, map_clusters_for_read only needs a read lock with
//! pure shared reference access on the cache. Cache misses and all write
//! operations take the write lock.

use std::cmp::min;
use std::collections::BTreeMap;
use std::io;
use std::mem;
use std::os::unix::fs::FileExt;
use std::sync::Arc;
use std::sync::RwLock;

use libc::EINVAL;
use libc::EIO;
use vmm_sys_util::write_zeroes::WriteZeroesAt;

use super::QcowHeader;
use super::decoder::Decoder;
use super::header::MAX_QCOW_FILE_SIZE;
use super::header::MAX_RAM_POINTER_TABLE_SIZE;
use super::qcow_raw_file::QcowRawFile;
use super::refcount;
use super::refcount::RefCount;
use super::util::cluster_addr_is_valid;
use super::util::compressed_cluster_range_is_valid;
use super::util::l1_entry_make;
use super::util::l2_entry_compressed_cluster_layout;
use super::util::l2_entry_is_compressed;
use super::util::l2_entry_is_empty;
use super::util::l2_entry_is_zero;
use super::util::l2_entry_make_std;
use super::util::l2_entry_make_zero;
use super::util::l2_entry_make_zero_plain;
use super::util::l2_entry_std_cluster_addr;
use super::vec_cache::CacheMap;
use super::vec_cache::Cacheable;
use super::vec_cache::VecCache;

/// Counts references to metadata clusters, including duplicate pointers.
/// Ordered offsets keep overlap checks independent of the table length.
#[derive(Clone, Debug, Default)]
pub(super) struct ClusterOffsets(BTreeMap<u64, usize>);

impl ClusterOffsets {
    pub(super) fn new(entries: &[u64]) -> Self {
        let mut offsets = Self::default();
        for &addr in entries {
            offsets.replace(0, addr);
        }
        offsets
    }

    pub(super) fn replace(&mut self, old: u64, new: u64) {
        if old == new {
            return;
        }
        if old != 0 {
            let count =
                self.0.get_mut(&old).expect("Metadata offset is indexed");
            *count -= 1;
            if *count == 0 {
                self.0.remove(&old);
            }
        }
        if new != 0 {
            *self.0.entry(new).or_default() += 1;
        }
    }

    pub(super) fn is_shared(&self, addr: u64) -> bool {
        self.0.get(&addr).is_some_and(|&count| count > 1)
    }

    /// Excludes the caller's own metadata cluster, including shared references.
    pub(super) fn overlaps(
        &self,
        addr: u64,
        size: u64,
        cluster_size: u64,
        exclude: Option<u64>,
    ) -> bool {
        let Some(end) = addr.checked_add(size) else {
            return true;
        };
        if size == 0 {
            return false;
        }
        self.0
            .range(addr.saturating_sub(cluster_size - 1)..end)
            .any(|(&offset, _)| exclude != Some(offset))
    }
}

#[derive(Clone, Copy)]
pub(super) struct MetadataLayout<'a> {
    header: &'a QcowHeader,
    l2_offsets: &'a ClusterOffsets,
}

impl<'a> MetadataLayout<'a> {
    pub(super) fn new(
        header: &'a QcowHeader,
        l2_offsets: &'a ClusterOffsets,
    ) -> Self {
        Self { header, l2_offsets }
    }

    pub(super) fn overlaps(
        &self,
        addr: u64,
        size: u64,
        exclude_l2: Option<u64>,
    ) -> bool {
        let cluster_size = 1u64 << self.header.cluster_bits;
        let l1_clusters =
            (u64::from(self.header.l1_size) * 8).div_ceil(cluster_size);
        addr < cluster_size
            || ranges_overlap(
                addr,
                size,
                self.header.l1_table_offset,
                l1_clusters * cluster_size,
            )
            || ranges_overlap(
                addr,
                size,
                self.header.refcount_table_offset,
                u64::from(self.header.refcount_table_clusters) * cluster_size,
            )
            || self
                .l2_offsets
                .overlaps(addr, size, cluster_size, exclude_l2)
    }

    fn overlaps_metadata(
        &self,
        addr: u64,
        size: u64,
        exclude_l2: Option<u64>,
        refcounts: &RefCount,
    ) -> bool {
        self.overlaps(addr, size, exclude_l2)
            || refcounts.overlaps_blocks(addr, size)
    }
}

pub(super) fn metadata_tables_are_disjoint(header: &QcowHeader) -> bool {
    let cluster_size = 1u64 << header.cluster_bits;
    let l1_size =
        (u64::from(header.l1_size) * 8).div_ceil(cluster_size) * cluster_size;
    let refcount_size =
        u64::from(header.refcount_table_clusters) * cluster_size;
    (l1_size == 0 || header.l1_table_offset >= cluster_size)
        && header.refcount_table_offset >= cluster_size
        && header.l1_table_offset.checked_add(l1_size).is_some()
        && header
            .refcount_table_offset
            .checked_add(refcount_size)
            .is_some()
        && !ranges_overlap(
            header.l1_table_offset,
            l1_size,
            header.refcount_table_offset,
            refcount_size,
        )
}

fn ranges_overlap(addr: u64, size: u64, other: u64, other_size: u64) -> bool {
    if size == 0 || other_size == 0 {
        return false;
    }
    match (addr.checked_add(size), other.checked_add(other_size)) {
        (Some(end), Some(other_end)) => addr < other_end && other < end,
        _ => true,
    }
}

fn l2_cluster_addr_is_valid(
    addr: u64,
    cluster_size: u64,
    max_valid: u64,
    layout: MetadataLayout<'_>,
    refcounts: &RefCount,
) -> bool {
    cluster_addr_is_valid(addr, cluster_size, max_valid)
        && !layout.overlaps_metadata(addr, cluster_size, Some(addr), refcounts)
}

fn write_l2_table(
    raw_file: &mut QcowRawFile,
    header: &mut QcowHeader,
    l2_offsets: &ClusterOffsets,
    refcounts: &RefCount,
    addr: u64,
    table: &VecCache<u64>,
) -> io::Result<()> {
    if l2_offsets.is_shared(addr)
        || !l2_cluster_addr_is_valid(
            addr,
            raw_file.cluster_size(),
            refcounts.max_valid_cluster_offset(),
            MetadataLayout::new(header, l2_offsets),
            refcounts,
        )
    {
        if let Err(e) = header.set_corrupt_bit(raw_file.file_mut()) {
            log::warn!("Failed to persist corrupt bit: {e}");
        }
        return Err(io::Error::from_raw_os_error(EIO));
    }
    raw_file.write_pointer_table_direct(addr, table.iter())
}

/// Describes how to satisfy a guest read for a single cluster region.
///
/// Returned by QcowMetadata::map_clusters_for_read. The caller performs
/// the actual data I/O using its own per queue file descriptor without
/// holding the metadata lock.
#[derive(Debug)]
pub(super) enum ClusterReadMapping {
    /// The cluster is not allocated and the guest should see zeros.
    /// This covers both truly unallocated clusters where the L1 or L2
    /// entry is zero and clusters with the ZERO flag set.
    Zero { length: u64 },

    /// The cluster is allocated at the given host file offset.
    /// The offset is the exact byte position combining cluster base and
    /// intra cluster offset. The length is the number of bytes to read,
    /// bounded by cluster boundary and guest request.
    Allocated { offset: u64, length: u64 },

    /// The cluster is compressed. The host file offset and compressed byte
    /// count are extracted from the L2 entry under the read lock. The caller
    /// reads the compressed data with pread on its own fd, decompresses
    /// into a cluster sized buffer, then slices the requested range.
    Compressed {
        host_offset: u64,
        compressed_size: usize,
        cluster_offset: usize,
        length: usize,
    },

    /// The cluster is not allocated in this layer but may exist in a backing
    /// file. The caller should delegate to the backing file at the given
    /// guest offset for the specified length in bytes.
    Backing { offset: u64, length: u64 },
}

/// Describes how to satisfy a guest write for a single cluster region.
#[derive(Debug)]
enum ClusterWriteMapping {
    /// The write target is at the given host file offset.
    /// This covers both already allocated clusters and freshly allocated ones.
    /// The offset is the exact byte position combining cluster base and
    /// intra cluster offset.
    Allocated { offset: u64 },
}

/// The L2 entry that a guest write goes through.
///
/// Returned by QcowState::lookup_write and consumed by
/// QcowState::map_write_entry under the same metadata write lock.
#[derive(Clone, Copy, Debug)]
struct WriteLookup {
    l1_index: usize,
    l2_index: usize,
    l2_entry: u64,
}

/// Trait for reading from a backing file in a thread safe manner.
///
/// Used by QcowMetadata::deallocate_bytes so it can read COW data
/// from the backing file without knowing the concrete backing type.
pub(crate) trait BackingRead: Send + Sync {
    fn read_at(&self, address: u64, buf: &mut [u8]) -> io::Result<()>;
}

/// Action that the caller must perform after deallocate_bytes.
#[derive(Debug)]
pub(super) enum DeallocAction {
    /// Punch a hole at the given host file offset for a full cluster.
    PunchHole { host_offset: u64, length: u64 },
}

/// Shared QCOW2 metadata protected by a coarse RwLock.
///
/// Holds the L1 table, L2 cache and refcount state in memory. L2 table
/// entries and refcount blocks are read from disk on cache miss and
/// written back on eviction or when dirty.
///
/// One instance is shared via Arc across all virtio blk queues. Each
/// queue holds its own QcowRawFile clone for data I/O.
///
/// Cached reads only need an L1 to L2 lookup under a shared read lock and
/// perform data I/O after releasing it. Writes hold the exclusive write
/// lock across host data I/O so another queue cannot deallocate and reuse
/// a cluster while a write to it is in flight.
pub(super) struct QcowMetadata {
    inner: RwLock<QcowState>,
    decoder: Arc<dyn Decoder>,
}

/// The actual metadata state, accessible only through the RwLock.
pub(crate) struct QcowState {
    pub(crate) header: QcowHeader,
    pub(super) l1_table: VecCache<u64>,
    pub(super) l2_offsets: ClusterOffsets,
    pub(crate) l2_entries: u64,
    pub(crate) l2_cache: CacheMap<VecCache<u64>>,
    pub(crate) refcounts: RefCount,
    pub(crate) avail_clusters: Vec<u64>,
    pub(crate) unref_clusters: Vec<u64>,
    /// Dedicated file descriptor for metadata I/O covering L2 table reads,
    /// refcount block reads and dirty eviction writes. This is a dup clone
    /// of the original fd, separate from the per queue data I/O fds.
    pub(crate) raw_file: QcowRawFile,
}

impl QcowMetadata {
    pub(crate) fn new(inner: QcowState) -> Self {
        QcowMetadata {
            decoder: Arc::from(inner.header.get_decoder()),
            inner: RwLock::new(inner),
        }
    }

    /// Maps a multicluster guest read range to a list of read mappings.
    ///
    /// This walks the range in cluster sized steps under a single lock
    /// acquisition, reducing lock roundtrips for large reads. The returned
    /// mappings are ordered by guest address and ready for io_uring
    /// submission. The caller can coalesce adjacent allocated entries into
    /// fewer submissions.
    ///
    /// On the read lock fast path, if all L2 tables are cached, the lookup
    /// is pure memory access with no I/O and concurrent readers are allowed.
    ///
    /// On the write lock slow path, if an L2 cache miss occurs, the L2
    /// table is read from disk via the metadata fd, the cache is populated
    /// and the mapping is returned.
    ///
    /// The has_backing_file flag indicates whether a backing file exists,
    /// needed to distinguish zero versus backing for unallocated clusters.
    pub(super) fn map_clusters_for_read(
        &self,
        address: u64,
        total_length: usize,
        has_backing_file: bool,
    ) -> io::Result<Vec<ClusterReadMapping>> {
        let inner = self.inner.read().unwrap();
        let cluster_size = inner.raw_file.cluster_size();
        let mut mappings = Vec::new();
        let mut mapped = 0usize;
        let mut need_write_lock = false;

        // Fast path, try all chunks under read lock
        while mapped < total_length {
            let curr_addr = address + mapped as u64;
            let offset_in_cluster =
                inner.raw_file.cluster_offset(curr_addr) as usize;
            let count = min(
                total_length - mapped,
                cluster_size as usize - offset_in_cluster,
            );

            match inner.try_map_read(curr_addr, count, has_backing_file)? {
                Some(mapping) => mappings.push(mapping),
                None => {
                    need_write_lock = true;
                    break;
                }
            }
            mapped += count;
        }

        if !need_write_lock {
            return Ok(mappings);
        }

        // Slow path, drop read lock, take write lock, redo from where we
        // stopped
        drop(inner);
        let mut inner = self.inner.write().unwrap();

        // Remap everything under write lock for consistency since the L2 cache
        // may have been evicted between the read to write lock transition.
        mappings.clear();
        mapped = 0;

        while mapped < total_length {
            let curr_addr = address + mapped as u64;
            let offset_in_cluster =
                inner.raw_file.cluster_offset(curr_addr) as usize;
            let count = min(
                total_length - mapped,
                cluster_size as usize - offset_in_cluster,
            );

            mappings.push(inner.map_read_with_populate(
                curr_addr,
                count,
                has_backing_file,
            )?);
            mapped += count;
        }

        Ok(mappings)
    }

    /// Maps a guest write address and writes `data` while holding the metadata
    /// write lock so the cluster cannot be freed and reused before the write
    /// lands.
    ///
    /// The backing_file parameter is the COW source. A cluster that is still
    /// unallocated is filled from it before the write. The backing file is
    /// read without the metadata lock, and the L2 entry is looked up again
    /// afterwards, so the data is dropped if another queue allocated or
    /// zeroed the cluster meanwhile. If None, a new cluster is zeroed.
    pub(super) fn write_cluster(
        &self,
        address: u64,
        backing_file: Option<&dyn BackingRead>,
        data: &[u8],
    ) -> io::Result<()> {
        let mut backing_data = None;
        if let Some(backing) = backing_file {
            let (cluster_begin, cluster_size) = {
                let mut inner = self.inner.write().unwrap();
                let lookup = inner.lookup_write(address)?;
                // Only the mapping of an unallocated cluster takes backing
                // data.
                if !l2_entry_is_empty(lookup.l2_entry) {
                    let ClusterWriteMapping::Allocated { offset } =
                        inner.map_write_entry(address, lookup, None)?;
                    return inner.raw_file.file().write_all_at(data, offset);
                }
                let cluster_begin =
                    address - inner.raw_file.cluster_offset(address);
                (cluster_begin, inner.raw_file.cluster_size() as usize)
            };
            let mut cluster = vec![0u8; cluster_size];
            backing.read_at(cluster_begin, &mut cluster)?;
            backing_data = Some(cluster);
        }
        let mut inner = self.inner.write().unwrap();
        let ClusterWriteMapping::Allocated { offset } =
            inner.map_write(address, backing_data)?;
        inner.raw_file.file().write_all_at(data, offset)
    }

    /// Whether the metadata lock is held.
    #[cfg(test)]
    pub(super) fn is_locked(&self) -> bool {
        self.inner.try_write().is_err()
    }

    pub(super) fn flush(&self) -> io::Result<()> {
        let mut inner = self.inner.write().unwrap();
        inner.sync_caches()?;
        let mut unref = mem::take(&mut inner.unref_clusters);
        inner.avail_clusters.append(&mut unref);
        Ok(())
    }

    /// Flushes dirty metadata caches and clears the dirty bit for
    /// clean shutdown.
    pub(super) fn shutdown(&self) {
        let mut inner = self.inner.write().unwrap();
        if let Err(e) = inner.sync_caches() {
            log::warn!("Failed to flush QCOW2 metadata on shutdown: {e}");
            return;
        }
        let QcowState {
            ref mut header,
            ref mut raw_file,
            ..
        } = *inner;
        if raw_file.file().is_writable() {
            let _ = header.set_dirty_bit(raw_file.file_mut(), false);
        }
    }

    /// Resizes the QCOW2 image to the given new size. Only grow is
    /// supported, shrink would require walking all L2 tables to reclaim
    /// clusters beyond the new size and risks data loss.
    ///
    /// Returns an error if the new size is smaller than the current size.
    pub(super) fn resize(&self, new_size: u64) -> io::Result<()> {
        let mut inner = self.inner.write().unwrap();
        inner.resize(new_size)
    }

    /// Deallocates a range of bytes. Full clusters are deallocated via metadata
    /// and returned as punch-hole actions for the caller. If `zero_marker` is
    /// true, full-cluster deallocation records a logical zero instead of an
    /// empty entry where backing data could otherwise be exposed. Partial
    /// clusters (and v2 clusters that cannot use a zero flag) are zeroed
    /// directly while holding the metadata write lock.
    pub(crate) fn deallocate_bytes(
        &self,
        address: u64,
        length: usize,
        sparse: bool,
        zero_marker: bool,
        backing_file: Option<&dyn BackingRead>,
    ) -> io::Result<Vec<DeallocAction>> {
        if address.checked_add(length as u64).is_none() {
            return Ok(Vec::new());
        }
        let mut inner = self.inner.write().unwrap();
        let mut actions = Vec::new();

        let file_end = inner.header.size;
        let cluster_size = inner.raw_file.cluster_size();
        let remaining_in_file = file_end.saturating_sub(address);
        let write_count = min(length as u64, remaining_in_file) as usize;

        let mut nwritten = 0usize;
        while nwritten < write_count {
            let curr_addr = address + nwritten as u64;
            let offset_in_cluster =
                inner.raw_file.cluster_offset(curr_addr) as usize;
            let count = min(
                write_count - nwritten,
                cluster_size as usize - offset_in_cluster,
            );

            if count == cluster_size as usize
                && (inner.header.version >= 3
                    || (sparse && (!zero_marker || backing_file.is_none())))
            {
                let punch_offset = inner.deallocate_cluster(
                    curr_addr,
                    sparse,
                    zero_marker && backing_file.is_some(),
                )?;
                if let Some(host_offset) = punch_offset {
                    actions.push(DeallocAction::PunchHole {
                        host_offset,
                        length: cluster_size,
                    });
                }
            } else {
                // Use explicit zeroes for partial ranges and v2 images.
                if inner.header.version == 2
                    && backing_file.is_none()
                    && matches!(
                        inner
                            .map_read_with_populate(curr_addr, count, false)?,
                        ClusterReadMapping::Zero { .. }
                    )
                {
                    nwritten += count;
                    continue;
                }
                // Copy backing data to preserve bytes outside the range.
                let backing_data = if let Some(backing) = backing_file
                    && count != cluster_size as usize
                {
                    let cluster_begin = curr_addr - offset_in_cluster as u64;
                    let mut data = vec![0u8; cluster_size as usize];
                    backing.read_at(cluster_begin, &mut data)?;
                    Some(data)
                } else {
                    None
                };
                let mapping = inner.map_write(curr_addr, backing_data)?;
                let ClusterWriteMapping::Allocated { offset } = mapping;
                inner.raw_file.file_mut().write_zeroes_at(offset, count)?;
            }

            nwritten += count;
        }
        Ok(actions)
    }

    /// Makes a fully deallocated data cluster eligible for reuse after the
    /// caller has successfully completed the corresponding host punch-hole.
    ///
    /// The cluster is deliberately kept out of both free lists while the
    /// destructive host operation is pending. Publishing it to
    /// `unref_clusters` (rather than directly to `avail_clusters`) preserves
    /// the existing rule that metadata must be flushed before a freed cluster
    /// can be allocated again.
    pub(super) fn complete_punch_hole(&self, host_offset: u64) {
        self.inner.write().unwrap().unref_clusters.push(host_offset);
    }

    pub(super) fn virtual_size(&self) -> u64 {
        self.inner.read().unwrap().header.size
    }

    pub(super) fn cluster_size(&self) -> u64 {
        self.inner.read().unwrap().raw_file.cluster_size()
    }

    /// Returns the shared decoder matching the image compression type.
    pub(super) fn decoder(&self) -> Arc<dyn Decoder> {
        Arc::clone(&self.decoder)
    }

    #[cfg(test)]
    pub(super) fn header(&self) -> QcowHeader {
        self.inner.read().unwrap().header.clone()
    }

    #[cfg(test)]
    pub(super) fn free_list_len(&self) -> usize {
        let inner = self.inner.read().unwrap();
        inner.avail_clusters.len() + inner.unref_clusters.len()
    }

    #[cfg(test)]
    pub(super) fn cluster_refcount(&self, address: u64) -> io::Result<u64> {
        self.inner.write().unwrap().cluster_refcount(address)
    }
}

impl Drop for QcowMetadata {
    fn drop(&mut self) {
        self.shutdown();
    }
}

impl QcowState {
    /// Map a read without I/O. Returns None on a cache miss or when invalid
    /// metadata needs to be marked corrupt under the write lock.
    fn try_map_read(
        &self,
        address: u64,
        count: usize,
        has_backing_file: bool,
    ) -> io::Result<Option<ClusterReadMapping>> {
        if address >= self.header.size {
            return Err(io::Error::from_raw_os_error(EINVAL));
        }

        let l1_index = self.l1_table_index(address) as usize;
        let l2_addr_disk = match self.l1_table.get(l1_index) {
            Some(&addr) => addr,
            None => return Err(io::Error::from_raw_os_error(EINVAL)),
        };

        if l2_addr_disk == 0 {
            return Ok(Some(self.unallocated_read_mapping(
                address,
                count,
                has_backing_file,
            )));
        }

        let l2_table = match self.l2_cache.get(l1_index) {
            Some(table) => table,
            None => return Ok(None), // cache miss, need write lock
        };

        let l2_index = self.l2_table_index(address) as usize;
        let l2_entry = l2_table[l2_index];

        // Compressed entries: extract layout from L2 entry under read lock.
        // The caller reads and decompresses on its own fd without holding
        // the metadata lock.
        if l2_entry_is_compressed(l2_entry) {
            let (host_offset, compressed_size) =
                l2_entry_compressed_cluster_layout(
                    l2_entry,
                    self.header.cluster_bits,
                );
            if !self.is_valid_compressed_range(host_offset, compressed_size) {
                // Fall through to write lock path which sets the corrupt bit
                return Ok(None);
            }
            let cluster_offset = self.raw_file.cluster_offset(address) as usize;
            return Ok(Some(ClusterReadMapping::Compressed {
                host_offset,
                compressed_size,
                cluster_offset,
                length: count,
            }));
        }

        if l2_entry_is_empty(l2_entry) {
            Ok(Some(self.unallocated_read_mapping(
                address,
                count,
                has_backing_file,
            )))
        } else if l2_entry_is_zero(l2_entry) {
            Ok(Some(ClusterReadMapping::Zero {
                length: count as u64,
            }))
        } else {
            let cluster_addr = l2_entry_std_cluster_addr(l2_entry);
            if !self.is_valid_data_cluster_offset(cluster_addr) {
                // Fall through to write lock path which sets the corrupt bit
                return Ok(None);
            }
            let intra_offset = self.raw_file.cluster_offset(address);
            Ok(Some(ClusterReadMapping::Allocated {
                offset: cluster_addr + intra_offset,
                length: count as u64,
            }))
        }
    }

    /// Slow path read mapping. Requires exclusive access to populate cache.
    fn map_read_with_populate(
        &mut self,
        address: u64,
        count: usize,
        has_backing_file: bool,
    ) -> io::Result<ClusterReadMapping> {
        if address >= self.header.size {
            return Err(io::Error::from_raw_os_error(EINVAL));
        }

        let l1_index = self.l1_table_index(address) as usize;
        let l2_addr_disk = match self.l1_table.get(l1_index) {
            Some(&addr) => addr,
            None => return Err(io::Error::from_raw_os_error(EINVAL)),
        };

        if l2_addr_disk == 0 {
            return Ok(self.unallocated_read_mapping(
                address,
                count,
                has_backing_file,
            ));
        }

        // Populate cache if needed as this does I/O via the metadata raw file
        self.cache_l2_cluster(l1_index, l2_addr_disk)?;

        self.try_map_read(address, count, has_backing_file)?
            .ok_or_else(|| {
                self.set_corrupt_bit_best_effort();
                io::Error::from_raw_os_error(EIO)
            })
    }

    fn unallocated_read_mapping(
        &self,
        address: u64,
        count: usize,
        has_backing_file: bool,
    ) -> ClusterReadMapping {
        if has_backing_file {
            ClusterReadMapping::Backing {
                offset: address,
                length: count as u64,
            }
        } else {
            ClusterReadMapping::Zero {
                length: count as u64,
            }
        }
    }

    /// Write path mapping. Always called under write lock.
    fn map_write(
        &mut self,
        address: u64,
        backing_data: Option<Vec<u8>>,
    ) -> io::Result<ClusterWriteMapping> {
        let lookup = self.lookup_write(address)?;
        self.map_write_entry(address, lookup, backing_data)
    }

    /// Looks up the L2 entry that a write to `address` goes through. Always
    /// called under write lock. Populates the L2 cache and may allocate a
    /// new L2 table.
    fn lookup_write(&mut self, address: u64) -> io::Result<WriteLookup> {
        if address >= self.header.size {
            return Err(io::Error::from_raw_os_error(EINVAL));
        }

        let l1_index = self.l1_table_index(address) as usize;
        let l2_addr_disk = match self.l1_table.get(l1_index) {
            Some(&addr) => addr,
            None => return Err(io::Error::from_raw_os_error(EINVAL)),
        };
        let l2_index = self.l2_table_index(address) as usize;

        self.reject_shared_l2_table_offset(l2_addr_disk)?;
        self.cache_l2_cluster_alloc(l1_index, l2_addr_disk)?;

        let l2_entry = self.l2_cache.get(l1_index).unwrap()[l2_index];
        Ok(WriteLookup {
            l1_index,
            l2_index,
            l2_entry,
        })
    }

    /// Maps a write through the L2 entry found by lookup_write. The entry
    /// must come from a lookup made under the write lock that is still held.
    /// Only an unallocated cluster takes the backing data.
    fn map_write_entry(
        &mut self,
        address: u64,
        lookup: WriteLookup,
        backing_data: Option<Vec<u8>>,
    ) -> io::Result<ClusterWriteMapping> {
        let WriteLookup {
            l1_index,
            l2_index,
            l2_entry,
        } = lookup;
        let cluster_addr = if l2_entry_is_compressed(l2_entry) {
            // Compressed cluster: decompress into a new cluster, then free the
            // old data

            let decompressed_cluster = self.decompress_l2_cluster(l2_entry)?;
            let cluster_addr = self.append_data_cluster(None)?;
            let nwritten = match self
                .raw_file
                .file_mut()
                .write_at(&decompressed_cluster, cluster_addr)
            {
                Ok(nwritten) => nwritten,
                Err(e) => {
                    self.release_unreferenced_cluster(cluster_addr);
                    return Err(e);
                }
            };
            if nwritten != decompressed_cluster.len() {
                self.set_corrupt_bit_best_effort();
                self.release_unreferenced_cluster(cluster_addr);
                return Err(io::Error::from_raw_os_error(EIO));
            }
            self.update_cluster_addr(l1_index, l2_index, cluster_addr)?;
            self.deallocate_compressed_cluster(l2_entry)?;
            cluster_addr
        } else if l2_entry_is_zero(l2_entry)
            && l2_entry_std_cluster_addr(l2_entry) != 0
        {
            // Preallocated zero cluster: zero and reuse it if this entry is its
            // only reference, otherwise write into a new cluster

            let old_addr = l2_entry_std_cluster_addr(l2_entry);
            self.reject_invalid_data_cluster_offset(old_addr)?;
            match self.cluster_refcount(old_addr)? {
                1 => {
                    self.raw_file.zero_cluster(old_addr)?;
                    self.l2_cache.get_mut(l1_index).unwrap()[l2_index] =
                        l2_entry_make_std(old_addr);
                    old_addr
                }
                refcount => {
                    // Shared (e.g. with a snapshot) or not accounted for at
                    // all: write into a new cluster and drop this reference.
                    let cluster_addr = self.append_zeroed_data_cluster()?;
                    self.update_cluster_addr(l1_index, l2_index, cluster_addr)?;
                    if refcount > 1 {
                        self.set_cluster_refcount_track_freed(
                            old_addr,
                            refcount - 1,
                        )?;
                    }
                    cluster_addr
                }
            }
        } else if l2_entry_is_empty(l2_entry) || l2_entry_is_zero(l2_entry) {
            // Unallocated or plain zero cluster: allocate a new one

            let cluster_addr = if l2_entry_is_zero(l2_entry) {
                self.append_zeroed_data_cluster()?
            } else {
                self.append_data_cluster(backing_data)?
            };
            self.update_cluster_addr(l1_index, l2_index, cluster_addr)?;
            cluster_addr
        } else {
            // Data clusters can need COW even without snapshots.

            let cluster_addr = l2_entry_std_cluster_addr(l2_entry);
            self.reject_invalid_data_cluster_offset(cluster_addr)?;
            match self.cluster_refcount(cluster_addr)? {
                0 => {
                    self.set_corrupt_bit_best_effort();
                    return Err(io::Error::from_raw_os_error(EIO));
                }
                1 => cluster_addr,
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "Writes to shared data clusters are not supported",
                    ));
                }
            }
        };

        let intra_offset = self.raw_file.cluster_offset(address);
        Ok(ClusterWriteMapping::Allocated {
            offset: cluster_addr + intra_offset,
        })
    }

    // -- Address computation helpers --

    fn set_l2_table_addr(&mut self, index: usize, addr: u64) {
        self.l2_offsets.replace(self.l1_table[index], addr);
        self.l1_table[index] = addr;
    }

    fn l1_table_index(&self, address: u64) -> u64 {
        (address / self.raw_file.cluster_size()) / self.l2_entries
    }

    fn l2_table_index(&self, address: u64) -> u64 {
        (address / self.raw_file.cluster_size()) % self.l2_entries
    }

    fn is_valid_data_cluster_offset(&self, cluster_addr: u64) -> bool {
        cluster_addr_is_valid(
            cluster_addr,
            self.raw_file.cluster_size(),
            self.refcounts.max_valid_cluster_offset(),
        ) && !MetadataLayout::new(&self.header, &self.l2_offsets)
            .overlaps_metadata(
                cluster_addr,
                self.raw_file.cluster_size(),
                None,
                &self.refcounts,
            )
    }

    fn is_valid_compressed_range(&self, addr: u64, size: usize) -> bool {
        compressed_cluster_range_is_valid(
            addr,
            size,
            self.raw_file.cluster_size(),
            self.refcounts.max_valid_cluster_offset(),
        ) && !MetadataLayout::new(&self.header, &self.l2_offsets)
            .overlaps_metadata(addr, size as u64, None, &self.refcounts)
    }

    fn reject_invalid_compressed_range(
        &mut self,
        addr: u64,
        size: usize,
    ) -> io::Result<()> {
        if self.is_valid_compressed_range(addr, size) {
            Ok(())
        } else {
            self.set_corrupt_bit_best_effort();
            Err(io::Error::from_raw_os_error(EIO))
        }
    }

    fn reject_invalid_data_cluster_offset(
        &mut self,
        cluster_addr: u64,
    ) -> io::Result<()> {
        if self.is_valid_data_cluster_offset(cluster_addr) {
            Ok(())
        } else {
            self.set_corrupt_bit_best_effort();
            Err(io::Error::from_raw_os_error(EIO))
        }
    }

    fn reject_invalid_l2_table_offset(&mut self, addr: u64) -> io::Result<()> {
        if l2_cluster_addr_is_valid(
            addr,
            self.raw_file.cluster_size(),
            self.refcounts.max_valid_cluster_offset(),
            MetadataLayout::new(&self.header, &self.l2_offsets),
            &self.refcounts,
        ) {
            Ok(())
        } else {
            self.set_corrupt_bit_best_effort();
            Err(io::Error::from_raw_os_error(EIO))
        }
    }

    // -- Cache and allocation operations requiring exclusive access --

    fn reject_shared_l2_table_offset(&self, addr: u64) -> io::Result<()> {
        if self.l2_offsets.is_shared(addr) {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Writes to shared L2 tables are not supported",
            ))
        } else {
            Ok(())
        }
    }

    /// Populates the L2 cache for read operations without allocation.
    fn cache_l2_cluster(
        &mut self,
        l1_index: usize,
        l2_addr_disk: u64,
    ) -> io::Result<()> {
        if !self.l2_cache.contains_key(l1_index) {
            self.reject_invalid_l2_table_offset(l2_addr_disk)?;
            let l2_table = VecCache::from_vec(
                self.raw_file.read_pointer_cluster(l2_addr_disk, None)?,
            );
            self.insert_l2_table(l1_index, l2_table)?;
        }
        Ok(())
    }

    /// Populates the L2 cache for write operations and may allocate a new
    /// L2 table, establishing its refcount ownership before L1 can reference
    /// it.
    fn cache_l2_cluster_alloc(
        &mut self,
        l1_index: usize,
        l2_addr_disk: u64,
    ) -> io::Result<()> {
        if !self.l2_cache.contains_key(l1_index) {
            let (l2_table, new_addr) = if l2_addr_disk == 0 {
                // Set the new L2 table's refcount to 1 before the L1 entry
                // points at it.
                let new_addr = self.append_data_cluster(None)?;
                (VecCache::new(self.l2_entries as usize), Some(new_addr))
            } else {
                self.reject_invalid_l2_table_offset(l2_addr_disk)?;
                (
                    VecCache::from_vec(
                        self.raw_file
                            .read_pointer_cluster(l2_addr_disk, None)?,
                    ),
                    None,
                )
            };
            if let Err(err) = self.insert_l2_table(l1_index, l2_table) {
                if let Some(addr) = new_addr {
                    self.release_unreferenced_cluster(addr);
                }
                return Err(err);
            }
            if let Some(addr) = new_addr {
                self.set_l2_table_addr(l1_index, addr);
            }
        }
        Ok(())
    }

    fn insert_l2_table(
        &mut self,
        index: usize,
        table: VecCache<u64>,
    ) -> io::Result<()> {
        let Self {
            raw_file,
            header,
            l1_table,
            l2_offsets,
            refcounts,
            l2_cache,
            ..
        } = self;
        l2_cache.insert(index, table, |index, evicted| {
            write_l2_table(
                raw_file,
                header,
                l2_offsets,
                refcounts,
                l1_table[index],
                evicted,
            )
        })
    }

    /// Allocates a new cluster from the free list or by extending the file.
    fn get_new_cluster(
        &mut self,
        initial_data: Option<Vec<u8>>,
    ) -> io::Result<u64> {
        if let Some(free_cluster) = self.avail_clusters.pop() {
            self.reject_invalid_data_cluster_offset(free_cluster)?;
            if let Some(initial_data) = initial_data {
                self.raw_file.write_cluster(free_cluster, &initial_data)?;
            } else {
                self.raw_file.zero_cluster(free_cluster)?;
            }
            return Ok(free_cluster);
        }

        let max_valid = self.refcounts.max_valid_cluster_offset();
        if let Some(new_cluster) = self.raw_file.add_cluster_end(max_valid)? {
            self.reject_invalid_data_cluster_offset(new_cluster)?;
            if let Some(initial_data) = initial_data {
                self.raw_file.write_cluster(new_cluster, &initial_data)?;
            }
            Ok(new_cluster)
        } else {
            log::error!("No free clusters in get_new_cluster()");
            Err(io::Error::from_raw_os_error(libc::ENOSPC))
        }
    }

    /// Hands a cluster allocated for an operation that then failed back to the
    /// allocator. The refcount is cleared first because a failed
    /// set_cluster_refcount() may still have raised it: the target refcount is
    /// written before the refcount blocks it needed are accounted for, and that
    /// second step is what returns ENOSPC. A cluster whose refcount cannot be
    /// cleared stays allocated rather than being handed out twice.
    fn release_unreferenced_cluster(&mut self, cluster_addr: u64) {
        if self
            .set_cluster_refcount_track_freed(cluster_addr, 0)
            .is_ok()
        {
            self.unref_clusters.push(cluster_addr);
        }
    }

    /// Allocates a cluster and sets its refcount to 1. A cluster this fails
    /// to claim goes back to the allocator.
    fn append_data_cluster(
        &mut self,
        initial_data: Option<Vec<u8>>,
    ) -> io::Result<u64> {
        let new_addr = self.get_new_cluster(initial_data)?;
        if let Err(e) = self.set_cluster_refcount_track_freed(new_addr, 1) {
            self.release_unreferenced_cluster(new_addr);
            return Err(e);
        }
        Ok(new_addr)
    }

    /// Allocates a data cluster and zeroes it without building a cluster-sized
    /// buffer.
    fn append_zeroed_data_cluster(&mut self) -> io::Result<u64> {
        let new_addr = self.get_new_cluster(None)?;
        let cluster_size = self.raw_file.cluster_size() as usize;
        let claimed = self
            .raw_file
            .file_mut()
            .write_zeroes_at(new_addr, cluster_size)
            .and_then(|_| self.set_cluster_refcount_track_freed(new_addr, 1));
        if let Err(e) = claimed {
            self.release_unreferenced_cluster(new_addr);
            return Err(e);
        }
        Ok(new_addr)
    }

    /// Updates the L1 and L2 tables to point to a new cluster address.
    // Publishes cluster_addr in the L2 table, relocating the table first when
    // it is not already dirty. A failure before the entry is published returns
    // cluster_addr to the allocator; after publication the entry owns it and
    // only the old table is left allocated.
    fn update_cluster_addr(
        &mut self,
        l1_index: usize,
        l2_index: usize,
        cluster_addr: u64,
    ) -> io::Result<()> {
        let relocation = if self.l2_cache.get(l1_index).unwrap().dirty() {
            None
        } else {
            // Allocate the new cluster for the relocated L2 table before
            // releasing the old one: if this allocation fails (ENOSPC at
            // allocator exhaustion) the old table must stay off the free
            // lists, or a later allocation would hand it out and overwrite a
            // live L2 table (issue #8606). The cluster will be written when
            // the cache is flushed.
            let new_addr = match self.append_data_cluster(None) {
                Ok(new_addr) => new_addr,
                Err(e) => {
                    self.release_unreferenced_cluster(cluster_addr);
                    return Err(e);
                }
            };
            Some((self.l1_table[l1_index], new_addr))
        };

        // Prepare the replacement L2 contents before switching L1. If the
        // old-table refcount drop then fails, sync_caches() can still write a
        // complete replacement table rather than publishing an empty cluster.
        self.l2_cache.get_mut(l1_index).unwrap()[l2_index] =
            l2_entry_make_std(cluster_addr);

        if let Some((old_l2, new_addr)) = relocation {
            self.set_l2_table_addr(l1_index, new_addr);
            if old_l2 != 0 {
                self.set_cluster_refcount_track_freed(old_l2, 0)?;
                self.unref_clusters.push(old_l2);
            }
        }
        Ok(())
    }

    /// Resizes the image to the given new size. Only grow is supported,
    /// shrink would require walking all L2 tables to reclaim clusters
    /// beyond the new size and risks data loss.
    fn resize(&mut self, new_size: u64) -> io::Result<()> {
        let current_size = self.header.size;

        if new_size == current_size {
            return Ok(());
        }

        if new_size < current_size {
            return Err(io::Error::other(
                "shrinking QCOW2 images is not supported",
            ));
        }

        if new_size > MAX_QCOW_FILE_SIZE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                super::Error::FileTooBig(new_size),
            ));
        }

        let cluster_size = self.raw_file.cluster_size();
        let entries_per_cluster = cluster_size / size_of::<u64>() as u64;
        let new_clusters = new_size.div_ceil(cluster_size);
        let needed_l1_entries = new_clusters.div_ceil(entries_per_cluster);
        if needed_l1_entries > MAX_RAM_POINTER_TABLE_SIZE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                super::Error::TooManyL1Entries(needed_l1_entries),
            ));
        }
        let needed_l1_entries = needed_l1_entries as u32;
        self.header
            .validate_table_geometry(
                new_size,
                self.header.l1_size.max(needed_l1_entries),
            )
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;

        if needed_l1_entries > self.header.l1_size {
            self.grow_l1_table(needed_l1_entries)?;
        }

        self.header.size = new_size;

        self.header.update(self.raw_file.file_mut()).map_err(|e| {
            io::Error::other(format!(
                "failed to write header during resize: {e}"
            ))
        })?;

        self.raw_file.file_mut().sync_all()?;

        Ok(())
    }

    /// Grows the L1 table to accommodate at least the requested number of
    /// entries.
    fn grow_l1_table(&mut self, new_l1_size: u32) -> io::Result<()> {
        // Make relocated L2 tables durable before the new L1 points at them.
        self.sync_caches()?;

        let old_l1_size = self.header.l1_size;
        let old_l1_offset = self.header.l1_table_offset;
        let cluster_size = self.raw_file.cluster_size();

        let new_l1_bytes = new_l1_size as u64 * size_of::<u64>() as u64;
        let new_l1_clusters = new_l1_bytes.div_ceil(cluster_size);

        // Allocate contiguous clusters at file end for new L1 table
        let file_size = self.raw_file.physical_size()?;
        let new_l1_offset = self.raw_file.cluster_address(
            file_size
                .checked_add(cluster_size - 1)
                .ok_or_else(|| io::Error::from_raw_os_error(EINVAL))?,
        );
        let new_l1_size_bytes = new_l1_clusters * cluster_size;
        if MetadataLayout::new(&self.header, &self.l2_offsets)
            .overlaps_metadata(
                new_l1_offset,
                new_l1_size_bytes,
                None,
                &self.refcounts,
            )
        {
            self.set_corrupt_bit_best_effort();
            return Err(io::Error::from_raw_os_error(EIO));
        }
        let new_file_end = new_l1_offset
            .checked_add(new_l1_size_bytes)
            .ok_or_else(|| io::Error::from_raw_os_error(EINVAL))?;
        if new_file_end - cluster_size
            > self.refcounts.max_valid_cluster_offset()
        {
            return Err(io::Error::from_raw_os_error(libc::ENOSPC));
        }
        self.raw_file.file_mut().set_len(new_file_end)?;

        // Set refcounts for the contiguous range
        for i in 0..new_l1_clusters {
            self.set_cluster_refcount_track_freed(
                new_l1_offset + i * cluster_size,
                1,
            )?;
        }

        let mut new_l1_data = vec![0u64; new_l1_size as usize];
        let old_entries = self.l1_table.get_values();
        new_l1_data[..old_entries.len()].copy_from_slice(old_entries);

        for l2_addr in new_l1_data.iter_mut() {
            if *l2_addr != 0 {
                let refcount = self
                    .refcounts
                    .get_cluster_refcount(
                        &mut self.raw_file,
                        *l2_addr,
                        MetadataLayout::new(&self.header, &self.l2_offsets),
                    )
                    .map_err(|e| {
                        io::Error::other(format!(
                            "failed to get refcount during resize: {e}"
                        ))
                    })?;
                *l2_addr = l1_entry_make(*l2_addr, refcount == 1);
            }
        }

        // Write the new L1 table to disk
        self.raw_file
            .write_pointer_table_direct(new_l1_offset, new_l1_data.iter())?;

        self.raw_file.file_mut().sync_all()?;

        self.header.l1_size = new_l1_size;
        self.header.l1_table_offset = new_l1_offset;

        self.header.update(self.raw_file.file_mut()).map_err(|e| {
            io::Error::other(format!(
                "failed to write header during resize: {e}"
            ))
        })?;

        self.raw_file.file_mut().sync_all()?;

        // Free old L1 table clusters
        let old_l1_bytes = old_l1_size as u64 * size_of::<u64>() as u64;
        let old_l1_clusters = old_l1_bytes.div_ceil(cluster_size);
        for i in 0..old_l1_clusters {
            let cluster_addr = old_l1_offset + i * cluster_size;
            // Best effort: the old L1 clusters are no longer reachable,
            // so a refcount update failure just leaks space.
            self.release_unreferenced_cluster(cluster_addr);
        }

        // Update L1 table cache
        self.l1_table.extend(new_l1_size as usize);

        Ok(())
    }

    /// Deallocates a cluster at the given guest address.
    ///
    /// If sparse is true, fully deallocates and returns the host offset if
    /// the underlying storage should be punched after the refcount dropped
    /// to zero. If sparse is false, uses the zero flag optimization when
    /// possible. If `zero_marker` is true, empty entries are replaced with
    /// logical-zero entries so reads do not fall through to backing data.
    ///
    /// Returns None if no host punch_hole is needed.
    fn deallocate_cluster(
        &mut self,
        address: u64,
        sparse: bool,
        zero_marker: bool,
    ) -> io::Result<Option<u64>> {
        if address >= self.header.size {
            return Err(io::Error::from_raw_os_error(EINVAL));
        }

        let l1_index = self.l1_table_index(address) as usize;
        let l2_addr_disk = match self.l1_table.get(l1_index) {
            Some(&addr) => addr,
            None => return Err(io::Error::from_raw_os_error(EINVAL)),
        };
        let l2_index = self.l2_table_index(address) as usize;
        self.reject_shared_l2_table_offset(l2_addr_disk)?;
        let dealloc_entry = if zero_marker {
            l2_entry_make_zero_plain()
        } else {
            0
        };

        if l2_addr_disk == 0 {
            if zero_marker {
                self.cache_l2_cluster_alloc(l1_index, l2_addr_disk)?;
                self.l2_cache.get_mut(l1_index).unwrap()[l2_index] =
                    dealloc_entry;
            }
            return Ok(None);
        }

        self.cache_l2_cluster(l1_index, l2_addr_disk)?;

        let l2_entry = self.l2_cache.get(l1_index).unwrap()[l2_index];
        if l2_entry_is_empty(l2_entry) {
            if zero_marker {
                self.l2_cache.get_mut(l1_index).unwrap()[l2_index] =
                    dealloc_entry;
            }
            return Ok(None);
        }
        // Compressed entries may use bit 0 as part of their layout, so they
        // must be classified before zero-flagged standard entries.
        if l2_entry_is_compressed(l2_entry) {
            self.deallocate_compressed_cluster(l2_entry)?;
            self.l2_cache.get_mut(l1_index).unwrap()[l2_index] = dealloc_entry;
            return Ok(None);
        }
        if l2_entry_is_zero(l2_entry) {
            return Ok(None);
        }

        let cluster_addr = l2_entry_std_cluster_addr(l2_entry);
        self.reject_invalid_data_cluster_offset(cluster_addr)?;
        let refcount = self.cluster_refcount(cluster_addr)?;
        if refcount == 0 {
            return Err(io::Error::from_raw_os_error(EINVAL));
        }

        if sparse {
            let new_refcount = refcount - 1;
            self.set_cluster_refcount_track_freed(cluster_addr, new_refcount)?;
            self.l2_cache.get_mut(l1_index).unwrap()[l2_index] = dealloc_entry;
            if new_refcount == 0 {
                // The caller still has to punch this range in the host file.
                // Do not publish it to either free list until that destructive
                // operation has completed, otherwise another queue can reuse
                // the cluster before the delayed punch runs.
                return Ok(Some(cluster_addr));
            }
        } else if refcount == 1 {
            self.l2_cache.get_mut(l1_index).unwrap()[l2_index] =
                l2_entry_make_zero(cluster_addr);
        } else {
            self.set_cluster_refcount_track_freed(cluster_addr, refcount - 1)?;
            self.l2_cache.get_mut(l1_index).unwrap()[l2_index] = dealloc_entry;
        }
        Ok(None)
    }

    fn cluster_refcount(&mut self, cluster_addr: u64) -> io::Result<u64> {
        self.refcounts
            .get_cluster_refcount(
                &mut self.raw_file,
                cluster_addr,
                MetadataLayout::new(&self.header, &self.l2_offsets),
            )
            .map_err(|e| {
                if matches!(
                    e,
                    refcount::Error::RefblockUnaligned(_)
                        | refcount::Error::InvalidRefblockOffset(_)
                ) {
                    self.set_corrupt_bit_best_effort();
                }
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("failed to get cluster refcount: {e}"),
                )
            })
    }

    /// Sets refcount for a cluster, tracking any newly freed clusters.
    fn set_cluster_refcount_track_freed(
        &mut self,
        address: u64,
        refcount: u64,
    ) -> io::Result<()> {
        let mut newly_unref = self.set_cluster_refcount(address, refcount)?;
        self.unref_clusters.append(&mut newly_unref);
        Ok(())
    }

    /// Sets the refcount for a cluster. Returns freed cluster addresses.
    fn set_cluster_refcount(
        &mut self,
        address: u64,
        refcount: u64,
    ) -> io::Result<Vec<u64>> {
        let mut unref_clusters = Vec::new();
        // A refcount block that moves needs two more updates, one for the
        // cluster it leaves and one for the cluster it moves to. Those can
        // move further blocks, as many as the image has, so the updates are
        // kept on a stack of their own. The last one added is applied first.
        let mut pending = vec![(address, refcount)];

        while let Some((address, refcount)) = pending.pop() {
            let mut refcount_set = false;
            let mut new_cluster = None;

            while !refcount_set {
                match self.refcounts.set_cluster_refcount(
                    &mut self.raw_file,
                    address,
                    refcount,
                    new_cluster.take(),
                    MetadataLayout::new(&self.header, &self.l2_offsets),
                ) {
                    Ok(None) => {
                        refcount_set = true;
                    }
                    Ok(Some(freed_cluster)) => {
                        unref_clusters.push(freed_cluster);
                        pending.push((freed_cluster, 0));
                        refcount_set = true;
                    }
                    Err(refcount::Error::EvictingRefCounts(e)) => {
                        return Err(e);
                    }
                    Err(refcount::Error::InvalidIndex) => {
                        self.set_corrupt_bit_best_effort();
                        return Err(io::Error::from_raw_os_error(EINVAL));
                    }
                    Err(refcount::Error::NeedCluster(addr)) => {
                        new_cluster = Some((
                            addr,
                            VecCache::from_vec(
                                self.raw_file.read_refcount_block(addr)?,
                            ),
                        ));
                    }
                    Err(refcount::Error::NeedNewCluster) => {
                        let addr = self.get_new_cluster(None)?;
                        pending.push((addr, 1));
                        new_cluster = Some((
                            addr,
                            VecCache::new(
                                self.refcounts.refcounts_per_block() as usize
                            ),
                        ));
                    }
                    Err(refcount::Error::ReadingRefCounts(e)) => {
                        return Err(e);
                    }
                    Err(refcount::Error::RefcountOverflow { .. }) => {
                        return Err(io::Error::from_raw_os_error(EINVAL));
                    }
                    Err(
                        refcount::Error::RefblockUnaligned(_)
                        | refcount::Error::InvalidRefblockOffset(_),
                    ) => {
                        self.set_corrupt_bit_best_effort();
                        return Err(io::Error::from_raw_os_error(EIO));
                    }
                }
            }
        }
        Ok(unref_clusters)
    }

    /// Flushes all dirty metadata to disk.
    fn sync_caches(&mut self) -> io::Result<()> {
        for (l1_index, l2_table) in
            self.l2_cache.iter_mut().filter(|(_k, v)| v.dirty())
        {
            write_l2_table(
                &mut self.raw_file,
                &mut self.header,
                &self.l2_offsets,
                &self.refcounts,
                self.l1_table[*l1_index],
                l2_table,
            )?;
            l2_table.mark_clean();
        }
        let layout = MetadataLayout::new(&self.header, &self.l2_offsets);
        // Write the modified refcount blocks.
        self.refcounts.flush_blocks(&mut self.raw_file, layout)?;
        // Sync metadata and data clusters.
        self.raw_file.file_mut().sync_all()?;

        // Push L1 table and refcount table last.
        let mut sync_required = if self.l1_table.dirty() {
            let refcounts = &mut self.refcounts;
            self.raw_file.write_pointer_table(
                self.header.l1_table_offset,
                self.l1_table.iter(),
                |raw_file, l2_addr| {
                    if l2_addr == 0 {
                        Ok(0)
                    } else {
                        let refcount = refcounts
                            .get_cluster_refcount(raw_file, l2_addr, layout)
                            .map_err(|e| {
                                io::Error::other(super::Error::GettingRefcount(
                                    e,
                                ))
                            })?;
                        Ok(l1_entry_make(l2_addr, refcount == 1))
                    }
                },
            )?;
            self.l1_table.mark_clean();
            true
        } else {
            false
        };
        sync_required |= self.refcounts.flush_table(&mut self.raw_file)?;
        if sync_required {
            self.raw_file.file_mut().sync_data()?;
        }

        Ok(())
    }

    /// Decompresses a compressed cluster, returning the raw decompressed bytes.
    fn decompress_l2_cluster(&mut self, l2_entry: u64) -> io::Result<Vec<u8>> {
        let (compressed_addr, compressed_size) =
            l2_entry_compressed_cluster_layout(
                l2_entry,
                self.header.cluster_bits,
            );
        self.reject_invalid_compressed_range(compressed_addr, compressed_size)?;
        let mut compressed = vec![0u8; compressed_size];
        self.raw_file
            .file_mut()
            .read_exact_at(&mut compressed, compressed_addr)?;
        let decoder = self.header.get_decoder();
        let cluster_size = self.raw_file.cluster_size() as usize;
        let mut decompressed = vec![0u8; cluster_size];
        let decompressed_size = decoder
            .decode(&compressed, &mut decompressed)
            .map_err(|_| {
                self.set_corrupt_bit_best_effort();
                io::Error::from_raw_os_error(EIO)
            })?;
        if decompressed_size as u64 != self.raw_file.cluster_size() {
            self.set_corrupt_bit_best_effort();
            return Err(io::Error::from_raw_os_error(EIO));
        }
        Ok(decompressed)
    }

    /// Deallocates the clusters spanned by a compressed L2 entry.
    fn deallocate_compressed_cluster(
        &mut self,
        l2_entry: u64,
    ) -> io::Result<()> {
        let (compressed_addr, compressed_size) =
            l2_entry_compressed_cluster_layout(
                l2_entry,
                self.header.cluster_bits,
            );
        self.reject_invalid_compressed_range(compressed_addr, compressed_size)?;
        let cluster_size = self.raw_file.cluster_size();

        // Calculate the end of the compressed data region
        let compressed_clusters_end = self.raw_file.cluster_address(
            compressed_addr                // Start of compressed data
            + compressed_size as u64       // Add size to get end address
            + cluster_size
                - 1, // Catch possibly partially used last cluster
        );

        // Decrement refcount for each cluster spanned by the compressed data
        let mut addr = self.raw_file.cluster_address(compressed_addr);
        while addr < compressed_clusters_end {
            let refcount = self.cluster_refcount(addr)?;
            if refcount > 0 {
                self.set_cluster_refcount_track_freed(addr, refcount - 1)?;
            }
            addr += cluster_size;
        }
        Ok(())
    }

    /// Best effort attempt to mark the image corrupt.
    fn set_corrupt_bit_best_effort(&mut self) {
        if let Err(e) = self.header.set_corrupt_bit(self.raw_file.file_mut()) {
            log::warn!("Failed to persist corrupt bit: {e}");
        }
    }
}

#[cfg(test)]
mod tests {
    use std::assert_matches;

    use super::super::test_util::TestImage;
    use super::super::test_util::WritebackPath;
    use super::super::test_util::compressed_l2_entry;
    use super::super::test_util::dirty_table_cache;
    use super::super::test_util::header_field;
    use super::super::test_util::read_u64_at;
    use super::Cacheable;
    use super::ClusterOffsets;
    use super::MetadataLayout;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum MetadataTarget {
        Header,
        HeaderEnd,
        UnalignedHeader,
        UnalignedCluster,
        OutOfRange,
        L1,
        RefcountTable,
        L2,
        RefcountBlock,
        L2Boundary,
        SharedL2,
    }

    impl MetadataTarget {
        fn offset(self, state: &super::QcowState) -> u64 {
            match self {
                Self::Header => 0,
                Self::HeaderEnd => state.raw_file.cluster_size() - 1,
                Self::UnalignedHeader => 1,
                Self::UnalignedCluster => state.raw_file.cluster_size() + 1,
                Self::OutOfRange => 1 << 50,
                Self::L1 => state.header.l1_table_offset,
                Self::RefcountTable => state.header.refcount_table_offset,
                Self::L2 => state.l1_table[0],
                Self::RefcountBlock => read_u64_at(
                    state.raw_file.file().file(),
                    state.header.refcount_table_offset,
                ),
                Self::L2Boundary => state.l1_table[0] - 1,
                Self::SharedL2 => state.l1_table[1],
            }
        }
    }

    struct MetadataFixture {
        image: TestImage,
        state: super::QcowState,
    }

    impl MetadataFixture {
        fn new(virtual_size: u64) -> Self {
            let image = TestImage::new(virtual_size);
            let state = open_state(&image);
            Self { image, state }
        }

        fn with_flushed_cluster(virtual_size: u64) -> Self {
            let mut fixture = Self::new(virtual_size);
            fixture.state.map_write(0, None).unwrap();
            fixture.state.sync_caches().unwrap();
            fixture
        }
    }

    // Return the raw state so dropping it can model an unclean close.
    fn open_state(image: &TestImage) -> super::QcowState {
        super::super::parser::parse_qcow(image.aligned_file(), 0, true)
            .unwrap()
            .0
    }

    // Restrict allocation without changing the free lists or flushing caches.
    fn limit_growth(
        state: &mut super::QcowState,
        additional_clusters: u64,
    ) -> u64 {
        let cluster_size = state.raw_file.cluster_size();
        let file_clusters = state
            .raw_file
            .physical_size()
            .unwrap()
            .div_ceil(cluster_size);
        state.refcounts = super::super::refcount::RefCount::new(
            &mut state.raw_file,
            state.header.refcount_table_offset,
            1,
            file_clusters + additional_clusters,
            cluster_size,
            1 << state.header.refcount_order,
        )
        .unwrap();
        file_clusters
    }

    #[test]
    fn metadata_layout_checks_partial_cluster_overlap() {
        let header = super::QcowHeader::create_for_size_path_and_cluster_bits(
            3, 512, None, 9,
        )
        .unwrap();
        let offsets = ClusterOffsets::new(&[2048]);
        let layout = MetadataLayout::new(&header, &offsets);
        assert!(!layout.overlaps(2047, 1, None));
        assert!(layout.overlaps(2047, 2, None));
        assert!(!layout.overlaps(2560, 512, None));
        assert!(!layout.overlaps(2048, 512, Some(2048)));
    }

    #[test]
    fn metadata_offsets_track_relocation_and_duplicate_references() {
        let mut offsets = ClusterOffsets::new(&[512, 512, 1024]);
        assert!(offsets.is_shared(512));
        assert!(!offsets.overlaps(512, 512, 512, Some(512)));
        offsets.replace(512, 1536);
        assert!(!offsets.is_shared(512));
        assert!(!offsets.overlaps(512, 512, 512, Some(512)));
        assert!(offsets.overlaps(511, 2, 512, None));
        assert!(!offsets.overlaps(0, 512, 512, None));
        offsets.replace(512, 0);
        assert!(!offsets.overlaps(512, 512, 512, None));
        assert!(offsets.overlaps(1536, 512, 512, None));
        assert!(offsets.overlaps(u64::MAX, 1, 512, None));
    }

    #[test]
    fn l1_growth_preserves_flushed_data_after_unclean_close() {
        use std::os::unix::fs::FileExt;

        let MetadataFixture {
            image: temp,
            mut state,
        } = MetadataFixture::with_flushed_cluster(64 << 16);
        let cluster_size = state.raw_file.cluster_size();
        let data_addr =
            super::l2_entry_std_cluster_addr(state.l2_cache.get(0).unwrap()[0]);
        temp.as_file()
            .write_all_at(&[0xa5; 512], data_addr)
            .unwrap();
        state.sync_caches().unwrap();

        // Relocate L2 in memory, then grow L1 before that relocation is
        // flushed.
        let old_l2 = state.l1_table[0];
        state.map_write(cluster_size, None).unwrap();
        assert_ne!(state.l1_table[0], old_l2);
        state
            .resize(cluster_size * (cluster_size / 8) + cluster_size)
            .unwrap();
        drop(state); // Skip shutdown and its metadata flush.

        let mut state = open_state(&temp);
        let super::ClusterReadMapping::Allocated { offset, .. } =
            state.map_read_with_populate(0, 512, false).unwrap()
        else {
            panic!("Previously flushed data was lost during L1 growth");
        };
        let mut data = [0; 512];
        temp.as_file().read_exact_at(&mut data, offset).unwrap();
        assert_eq!(data, [0xa5; 512]);
    }

    #[test]
    fn oversized_resize_does_not_modify_the_image() {
        use std::io::ErrorKind;

        let cluster_size = 512;
        let temp = TestImage::with_cluster_bits(8 * cluster_size, 9);
        let mut state = open_state(&temp);
        let before = temp.snapshot();
        let old_size = state.header.size;
        for new_size in [
            super::MAX_QCOW_FILE_SIZE + 512,
            1 << 47, // Requires 2^32 L1 entries with 512-byte clusters.
            (super::MAX_RAM_POINTER_TABLE_SIZE + 1)
                * cluster_size
                * (cluster_size / 8),
        ] {
            assert_eq!(
                state.resize(new_size).unwrap_err().kind(),
                ErrorKind::InvalidInput
            );
            assert_eq!(state.header.size, old_size);
            before.assert_unchanged(&temp);
        }
    }

    #[test]
    fn resize_respects_combined_table_limit() {
        use std::io::ErrorKind;

        use super::super::test_util::write_u64_at;

        let cluster_size = 512;
        let mut header =
            super::QcowHeader::create_for_size_path_and_cluster_bits(
                3,
                8 * cluster_size,
                None,
                9,
            )
            .unwrap();
        header.refcount_order = 6;
        let image = TestImage::from_header(&header);
        write_u64_at(
            image.as_file(),
            header.refcount_table_offset,
            3 * cluster_size,
        );
        let mut counts = vec![0; (cluster_size / 8) as usize];
        counts[..4].fill(1);
        image
            .qcow_raw(cluster_size, 64)
            .write_refcount_block(3 * cluster_size, &counts)
            .unwrap();
        let mut state = open_state(&image);
        let before = image.snapshot();

        // L1 alone fits, but 64-bit refcounts push the combined tables over the
        // limit.
        let err = state.resize(1_126_400_000_000).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert_matches!(
            err.get_ref().unwrap().downcast_ref::<super::super::Error>(),
            Some(super::super::Error::TooManyRefcounts(_))
        );
        assert_eq!(state.header.size, header.size);
        before.assert_unchanged(&image);
    }

    #[test]
    fn failed_shutdown_keeps_dirty_bit() {
        let MetadataFixture {
            image: temp,
            mut state,
        } = MetadataFixture::with_flushed_cluster(64 << 16);
        state
            .map_write(state.raw_file.cluster_size(), None)
            .unwrap();
        // Force writeback to fail by pointing L2 at the L1 table.
        state.l1_table[0] = state.header.l1_table_offset;
        super::QcowMetadata::new(state).shutdown();

        let raw = temp.aligned_file();
        let header = super::QcowHeader::new(&raw).unwrap();
        assert_ne!(
            header.incompatible_features
                & super::super::IncompatFeatures::DIRTY.bits(),
            0
        );
    }

    #[test]
    fn v2_zeroing_unallocated_clusters_does_not_allocate() {
        let cluster_size = 1 << 16;
        for cached_l2 in [false, true] {
            for length in [512, cluster_size as usize] {
                let header = super::QcowHeader::create_for_size_and_path(
                    2,
                    2 * cluster_size,
                    None,
                )
                .unwrap();
                let image = TestImage::from_header(&header);
                let mut state = open_state(&image);
                if cached_l2 {
                    state.map_write(0, None).unwrap();
                    state.sync_caches().unwrap();
                }
                let before = image.snapshot();
                let metadata = super::QcowMetadata::new(state);

                let actions = metadata
                    .deallocate_bytes(cluster_size, length, false, true, None)
                    .unwrap();
                assert!(actions.is_empty());
                before.assert_unchanged(&image);
            }
        }
    }

    #[test]
    fn v2_full_cluster_zeroing_does_not_read_backing() {
        use std::io;

        struct UnreadableBacking;

        impl super::BackingRead for UnreadableBacking {
            fn read_at(
                &self,
                _address: u64,
                _buf: &mut [u8],
            ) -> io::Result<()> {
                Err(io::Error::other("Unexpected backing read"))
            }
        }

        let cluster_size = 1 << 16;
        for sparse in [false, true] {
            let header = super::QcowHeader::create_for_size_and_path(
                2,
                cluster_size,
                None,
            )
            .unwrap();
            let image = TestImage::from_header(&header);
            let metadata = super::QcowMetadata::new(open_state(&image));
            let actions = metadata
                .deallocate_bytes(
                    0,
                    cluster_size as usize,
                    sparse,
                    true,
                    Some(&UnreadableBacking),
                )
                .unwrap();
            assert!(actions.is_empty());
            let mappings = metadata
                .map_clusters_for_read(0, cluster_size as usize, true)
                .unwrap();
            assert_matches!(
                mappings.as_slice(),
                [super::ClusterReadMapping::Allocated { length, .. }] if *length == cluster_size
            );
        }
    }

    #[test]
    fn shared_data_clusters_allow_reads_but_reject_writes() {
        use std::io::ErrorKind;

        let MetadataFixture {
            image: _image,
            mut state,
        } = MetadataFixture::with_flushed_cluster(64 << 16);
        let cluster_size = state.raw_file.cluster_size();
        let data_addr =
            super::l2_entry_std_cluster_addr(state.l2_cache.get(0).unwrap()[0]);
        // Two active L2 entries share a data cluster without any snapshots.
        state.l2_cache.get_mut(0).unwrap()[0] = data_addr;
        state.l2_cache.get_mut(0).unwrap()[1] = data_addr;
        state.set_cluster_refcount(data_addr, 2).unwrap();
        state.sync_caches().unwrap();

        for address in [0, cluster_size] {
            let super::ClusterReadMapping::Allocated { offset, .. } =
                state.map_read_with_populate(address, 512, false).unwrap()
            else {
                panic!("Shared data cluster did not map for reading");
            };
            assert_eq!(offset, data_addr);
            assert_eq!(
                state.map_write(address, None).unwrap_err().kind(),
                ErrorKind::Unsupported
            );
        }
        assert_eq!(state.cluster_refcount(data_addr).unwrap(), 2);
        for index in 0..2 {
            assert_eq!(state.l2_cache.get(0).unwrap()[index], data_addr);
        }
        assert!(!state.header.is_corrupt());
    }

    #[test]
    fn writes_reject_data_clusters_with_zero_refcounts() {
        let MetadataFixture {
            image: _image,
            mut state,
        } = MetadataFixture::with_flushed_cluster(64 << 16);
        let data_addr =
            super::l2_entry_std_cluster_addr(state.l2_cache.get(0).unwrap()[0]);
        // Leave the L2 entry pointing at a cluster with no reference count.
        state.set_cluster_refcount(data_addr, 0).unwrap();

        let err = state.map_write(0, None).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::EIO));
        assert!(state.header.is_corrupt());
    }

    #[test]
    fn shared_l2_tables_allow_reads_but_reject_mutations() {
        use std::fs::OpenOptions;
        use std::io::ErrorKind;
        use std::os::unix::fs::FileExt;

        let cluster_size = 1 << 16;
        let l2_coverage = cluster_size * cluster_size / 8;
        for shared_index in [1usize, 2] {
            for writable in [false, true] {
                let temp = TestImage::new(2 * l2_coverage);
                // Include an alias beyond virtual coverage in the declared L1
                // table.
                temp.write_header_u32(
                    header_field::L1_SIZE,
                    (shared_index + 1) as u32,
                );
                let mut state = open_state(&temp);
                let super::ClusterWriteMapping::Allocated { offset: data_addr } =
                    state.map_write(0, None).unwrap();
                temp.as_file()
                    .write_all_at(&[0xa5; 512], data_addr)
                    .unwrap();
                state.set_cluster_refcount(data_addr, 2).unwrap();
                let l2_addr = state.l1_table[0];
                state.set_cluster_refcount(l2_addr, 2).unwrap();
                // Clear the copied flag on the shared data entry.
                state.l2_cache.get_mut(0).unwrap()[0] = data_addr;
                // Flush the contents before making the table shared on disk.
                state.sync_caches().unwrap();
                state.set_l2_table_addr(shared_index, l2_addr);
                state.sync_caches().unwrap();
                state
                    .header
                    .set_dirty_bit(state.raw_file.file_mut(), false)
                    .unwrap();
                drop(state);

                let file = OpenOptions::new()
                    .read(true)
                    .write(writable)
                    .open(temp.as_path())
                    .unwrap();
                let raw = crate::AlignedFile::new(file, false);
                let (mut state, _, _) =
                    super::super::parser::parse_qcow(raw, 0, true).unwrap();
                state.l2_cache = super::super::vec_cache::CacheMap::new(1);
                let before = temp.snapshot();
                for address in [0, l2_coverage * shared_index as u64] {
                    if address >= state.header.size {
                        continue;
                    }
                    let super::ClusterReadMapping::Allocated { offset, .. } =
                        state
                            .map_read_with_populate(address, 512, false)
                            .unwrap()
                    else {
                        panic!("Shared L2 table did not map the data cluster");
                    };
                    assert_eq!(offset, data_addr);
                    let mut data = [0; 512];
                    temp.as_file().read_exact_at(&mut data, offset).unwrap();
                    assert_eq!(data, [0xa5; 512]);
                    assert_eq!(
                        state.map_write(address, None).unwrap_err().kind(),
                        ErrorKind::Unsupported
                    );
                    for (sparse, zero_marker) in
                        [(false, false), (true, false), (true, true)]
                    {
                        assert_eq!(
                            state
                                .deallocate_cluster(
                                    address,
                                    sparse,
                                    zero_marker
                                )
                                .unwrap_err()
                                .kind(),
                            ErrorKind::Unsupported,
                        );
                    }
                }
                assert!(!state.header.is_corrupt());
                assert_eq!(state.cluster_refcount(l2_addr).unwrap(), 2);
                assert_eq!(state.cluster_refcount(data_addr).unwrap(), 2);
                before.assert_unchanged(&temp);
            }
        }
    }

    #[test]
    fn invalid_compressed_ranges_are_rejected_before_io() {
        for target in [
            MetadataTarget::Header,
            MetadataTarget::HeaderEnd,
            MetadataTarget::OutOfRange,
            MetadataTarget::L1,
            MetadataTarget::RefcountTable,
            MetadataTarget::L2,
            MetadataTarget::RefcountBlock,
            MetadataTarget::L2Boundary,
        ] {
            let MetadataFixture {
                image: _image,
                state: mut inner,
            } = MetadataFixture::with_flushed_cluster(64 << 16);

            let addr = target.offset(&inner);
            let free = inner.avail_clusters.clone();
            let unref = inner.unref_clusters.clone();
            // Two sectors make the last case cross into the L2 table.
            let compressed_len = if target == MetadataTarget::L2Boundary {
                2
            } else {
                1
            };
            let entry = compressed_l2_entry(
                addr,
                compressed_len,
                inner.header.cluster_bits,
            );
            inner.l2_cache.get_mut(0).unwrap()[0] = entry;

            assert!(inner.try_map_read(0, 1, false).unwrap().is_none());
            assert_eq!(
                inner
                    .map_read_with_populate(0, 1, false)
                    .unwrap_err()
                    .raw_os_error(),
                Some(libc::EIO),
            );
            assert!(inner.header.is_corrupt());
            assert_eq!(
                inner
                    .decompress_l2_cluster(entry)
                    .unwrap_err()
                    .raw_os_error(),
                Some(libc::EIO),
            );
            assert_eq!(
                inner
                    .deallocate_compressed_cluster(entry)
                    .unwrap_err()
                    .raw_os_error(),
                Some(libc::EIO),
            );
            assert_eq!(inner.avail_clusters, free);
            assert_eq!(inner.unref_clusters, unref);
        }
    }

    #[test]
    fn invalid_l1_writeback_targets_are_rejected() {
        for target in [
            MetadataTarget::Header,
            MetadataTarget::UnalignedHeader,
            MetadataTarget::UnalignedCluster,
            MetadataTarget::OutOfRange,
            MetadataTarget::L1,
            MetadataTarget::RefcountTable,
            MetadataTarget::RefcountBlock,
            MetadataTarget::SharedL2,
        ] {
            for path in WritebackPath::ALL {
                let MetadataFixture {
                    image: temp,
                    state: mut inner,
                } = MetadataFixture::with_flushed_cluster(64 << 16);
                let l2_addr = inner.append_data_cluster(None).unwrap();
                inner.l1_table.extend(2);
                inner.set_l2_table_addr(1, l2_addr);
                inner.sync_caches().unwrap();

                let addr = target.offset(&inner);
                // A single dirty entry makes eviction deterministic.
                inner.l2_cache =
                    dirty_table_cache(0, inner.l2_entries as usize);
                inner.set_l2_table_addr(0, addr);
                let before = temp.snapshot_range(
                    0..u64::from(super::super::header::V2_BARE_HEADER_SIZE),
                );

                let err = match path {
                    WritebackPath::Flush => inner.sync_caches(),
                    WritebackPath::ReadEviction => {
                        inner.cache_l2_cluster(1, l2_addr)
                    }
                    WritebackPath::WriteEviction => {
                        inner.cache_l2_cluster_alloc(1, l2_addr)
                    }
                }
                .unwrap_err();
                assert_eq!(
                    err.raw_os_error(),
                    Some(libc::EIO),
                    "{target:?}, {path:?}"
                );
                assert!(inner.header.is_corrupt());
                before.assert_unchanged(&temp);
            }
        }
    }

    #[test]
    fn data_mappings_and_allocation_reject_metadata_clusters() {
        use super::super::util::l2_entry_make_std;

        for target in [
            MetadataTarget::L1,
            MetadataTarget::RefcountTable,
            MetadataTarget::L2,
        ] {
            let MetadataFixture {
                image: _image,
                state: mut inner,
            } = MetadataFixture::with_flushed_cluster(64 << 16);
            let addr = target.offset(&inner);
            inner.l2_cache.get_mut(0).unwrap()[0] = l2_entry_make_std(addr);
            assert!(inner.try_map_read(0, 1, false).unwrap().is_none());
            assert_eq!(
                inner
                    .map_read_with_populate(0, 1, false)
                    .unwrap_err()
                    .raw_os_error(),
                Some(libc::EIO)
            );
            assert_eq!(
                inner.map_write(0, None).unwrap_err().raw_os_error(),
                Some(libc::EIO)
            );
            assert_eq!(
                inner
                    .deallocate_cluster(0, true, false)
                    .unwrap_err()
                    .raw_os_error(),
                Some(libc::EIO)
            );
            inner.avail_clusters.push(addr);
            assert_eq!(
                inner.get_new_cluster(None).unwrap_err().raw_os_error(),
                Some(libc::EIO)
            );
        }
    }

    #[test]
    fn l1_growth_rejects_metadata_overlap_before_extending_the_file() {
        let MetadataFixture {
            image: _image,
            mut state,
        } = MetadataFixture::with_flushed_cluster(64 << 16);
        let file_len = state.raw_file.physical_size().unwrap();
        let cluster_size = state.raw_file.cluster_size();
        state.header.refcount_table_clusters =
            (file_len / cluster_size + 1) as u32;
        let err = state.grow_l1_table(state.header.l1_size + 1).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::EIO));
        assert_eq!(state.raw_file.physical_size().unwrap(), file_len);
    }

    #[test]
    fn l1_growth_respects_refcount_coverage() {
        let cluster_size = 1 << 16;
        let entries_per_cluster = cluster_size / 8;
        for (extra_clusters, l1_entries) in
            [(0, 2), (1, entries_per_cluster + 1)]
        {
            let MetadataFixture { image, mut state } =
                MetadataFixture::with_flushed_cluster(64 * cluster_size);
            limit_growth(&mut state, extra_clusters);
            let before = image.snapshot();
            let old_size = state.header.size;

            let err = state
                .resize(l1_entries * entries_per_cluster * cluster_size)
                .unwrap_err();
            assert_eq!(err.raw_os_error(), Some(libc::ENOSPC));
            assert_eq!(state.header.size, old_size);
            assert!(!state.header.is_corrupt());
            before.assert_unchanged(&image);
        }
    }

    #[test]
    fn failed_l2_cache_insert_does_not_publish_new_table() {
        let cluster_size = 1 << 16;
        let l2_coverage = cluster_size * (cluster_size / 8);
        let MetadataFixture {
            image: _image,
            mut state,
        } = MetadataFixture::with_flushed_cluster(2 * l2_coverage);
        state.l2_cache = dirty_table_cache(0, state.l2_entries as usize);
        state.set_l2_table_addr(0, state.header.l1_table_offset);

        let err = state.cache_l2_cluster_alloc(1, 0).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::EIO));
        assert_eq!(state.l1_table[1], 0);
        assert!(state.l2_cache.get(0).unwrap().dirty());
        assert!(!state.l2_cache.contains_key(1));
    }

    // Regression for the ENOSPC unwind on the relocate-on-write path: when
    // the allocation for the relocated table fails, the still-referenced old
    // L2 table must not be left on the free lists (issue #8606).
    #[test]
    fn failed_l2_relocate_keeps_live_table_off_free_lists() {
        let cluster_size: u64 = 1 << 16;
        let MetadataFixture {
            image: _image,
            state: mut inner,
        } = MetadataFixture::new(64 * cluster_size);

        // Materialize an L2 table plus one data cluster, then flush so the
        // next write to the region takes the relocate-on-write path.
        let super::ClusterWriteMapping::Allocated {
            offset: data_cluster,
        } = inner.map_write(0, None).expect("initial write");
        inner.sync_caches().expect("flush");
        let live_l2 = inner.l1_table[0];
        assert_ne!(live_l2, 0);

        // Exhaust the allocator down to two reusable clusters: shrink the
        // refcount horizon so the file cannot grow, and leave exactly enough
        // for the data cluster of the next write plus the refcount-block
        // relocation it triggers, but nothing for relocating its L2 table.
        limit_growth(&mut inner, 0);
        let freed = super::mem::take(&mut inner.unref_clusters);
        assert!(
            !freed.is_empty(),
            "the first write must have relocated the refcount block, freeing its old cluster"
        );
        inner.avail_clusters.clear();
        inner.avail_clusters.push(data_cluster);
        inner.avail_clusters.extend(freed);

        let err = inner
            .map_write(cluster_size, None)
            .expect_err("relocation must fail with the allocator exhausted");
        assert_eq!(err.raw_os_error(), Some(libc::ENOSPC));
        assert!(
            inner.avail_clusters.is_empty(),
            "the failure must land on the L2 relocation, with every candidate consumed"
        );

        assert_eq!(
            inner.l1_table[0], live_l2,
            "L1 must still reference the old table after the failed write"
        );
        assert!(
            !inner.unref_clusters.contains(&live_l2)
                && !inner.avail_clusters.contains(&live_l2),
            "a still-referenced L2 table must never enter the free lists"
        );
    }

    // An L1 entry left pointing at a refcount-zero table is handed to the next
    // writer by the free list scan on open.
    #[test]
    fn failed_data_alloc_leaves_no_unaccounted_l2_table() {
        let cluster_size: u64 = 1 << 16;
        // One L2 table's guest span, so the second write needs a new table.
        let l2_span = cluster_size * (cluster_size / 8);
        let MetadataFixture {
            image: _image,
            state: mut inner,
        } = MetadataFixture::with_flushed_cluster(2 * l2_span);

        // One reusable cluster: enough for the L2 table, none for the data
        // cluster the same write needs right after.
        limit_growth(&mut inner, 1);
        let mut freed = super::mem::take(&mut inner.unref_clusters);
        freed.retain(|&c| c != 0);
        assert!(
            !freed.is_empty(),
            "the first write must have relocated the refcount block, freeing its old cluster"
        );
        // The L2 table must be allocatable so the write reaches the data
        // cluster and fails there; a single cluster stops it one step earlier.
        inner.avail_clusters.clear();
        inner.avail_clusters.push(freed[0]);
        inner.avail_clusters.extend(freed.iter().skip(1).copied());

        let err = inner
            .map_write(l2_span, None)
            .expect_err("the write must fail with the allocator exhausted");
        assert_eq!(err.raw_os_error(), Some(libc::ENOSPC));

        // Without this the loop below can pass on the first write's entry
        // alone, never reaching the slot the failed write had to
        // allocate.
        let target_l1 =
            (l2_span / (cluster_size * (cluster_size / 8))) as usize;
        assert_ne!(
            inner.l1_table[target_l1], 0,
            "the failed write must have published its L2 table in L1[{target_l1}]"
        );

        let published: Vec<(usize, u64)> = inner
            .l1_table
            .iter()
            .copied()
            .enumerate()
            .filter(|&(_, addr)| addr != 0)
            .collect();
        for (index, addr) in published {
            let refcount = inner.cluster_refcount(addr).unwrap();
            assert_ne!(
                refcount, 0,
                "L1[{index}] points at cluster {addr:#x} that the free list scan reclaims"
            );
        }
    }

    // A write that fails at the L2 relocation must not keep the data cluster
    // it already allocated.
    #[test]
    fn failed_l2_relocate_returns_the_data_cluster() {
        let cluster_size: u64 = 1 << 16;
        let MetadataFixture {
            image: _image,
            state: mut inner,
        } = MetadataFixture::with_flushed_cluster(64 * cluster_size);

        // Let the file grow by exactly two clusters: the data cluster of the
        // next write and the refcount block its accounting relocates. The L2
        // relocation that same write needs then hits the wall.
        let file_clusters = limit_growth(&mut inner, 2);
        inner.avail_clusters.clear();
        inner.unref_clusters.clear();

        // add_cluster_end() appends at the aligned end of the file.
        let data_cluster = file_clusters * cluster_size;

        let err = inner.map_write(cluster_size, None).expect_err(
            "the L2 relocation must fail with the allocator exhausted",
        );
        assert_eq!(err.raw_os_error(), Some(libc::ENOSPC));

        let refcount = inner.cluster_refcount(data_cluster).unwrap();
        assert_eq!(
            refcount, 0,
            "the data cluster of a failed write must not stay allocated"
        );
        assert!(
            inner.unref_clusters.contains(&data_cluster)
                || inner.avail_clusters.contains(&data_cluster),
            "the data cluster of a failed write must return to the allocator"
        );
    }

    // The same defect is reached constantly by images holding compressed
    // clusters: writing to a compressed cluster always takes the
    // decompress -> append_data_cluster -> update_cluster_addr path, so every
    // such write relocates its L2 table.
    #[test]
    fn failed_l2_relocate_after_compressed_write_keeps_live_table() {
        use std::os::unix::fs::FileExt;

        const COMPRESSED_FLAG: u64 = 1 << 62;
        let cluster_size: u64 = 1 << 16;
        let temp = TestImage::new(64 * cluster_size);

        // Seed an L2 table plus a data cluster, flush, then compress that data
        // cluster in place so re-writing it takes the compressed path.
        {
            let mut inner = open_state(&temp);
            inner
                .map_write(0, Some(vec![0xab; cluster_size as usize]))
                .expect("seed write");
            inner.sync_caches().expect("flush");
        }
        super::super::test_util::compress_allocated_clusters(
            &mut temp.as_file().try_clone().unwrap(),
        );

        // Re-open so the L2 cache reflects the on-disk compressed entry.
        let mut inner = open_state(&temp);
        let live_l2 = inner.l1_table[0];
        assert_ne!(live_l2, 0);

        // An already allocated plain cluster would be written in place with no
        // relocation, so confirm the seed really is compressed.
        let mut entry = [0u8; 8];
        temp.as_file().read_exact_at(&mut entry, live_l2).unwrap();
        assert_ne!(
            u64::from_be_bytes(entry) & COMPRESSED_FLAG,
            0,
            "the seed cluster must be compressed to trigger the relocation"
        );

        // Cap file growth at the current horizon and leave exactly two free
        // clusters: enough for the write's data cluster and the refcount block
        // relocation it triggers, but nothing for relocating the L2 table.
        limit_growth(&mut inner, 0);
        let mut free = super::mem::take(&mut inner.avail_clusters);
        free.retain(|&c| c != live_l2 && c != 0);
        assert!(free.len() >= 2, "need two free clusters for the budget");
        inner.avail_clusters.clear();
        inner.avail_clusters.push(free[0]);
        inner.avail_clusters.push(free[1]);

        let err = inner.map_write(0, None).expect_err(
            "the L2 relocation must fail with the allocator exhausted",
        );
        assert_eq!(err.raw_os_error(), Some(libc::ENOSPC));

        assert_eq!(
            inner.l1_table[0], live_l2,
            "L1 must still reference the old table after the failed write"
        );
        assert!(
            !inner.unref_clusters.contains(&live_l2)
                && !inner.avail_clusters.contains(&live_l2),
            "a still-referenced L2 table must never enter the free lists"
        );
    }

    // An L2 entry with only the copied flag set maps a guest cluster onto host
    // cluster 0. Writes through it would overwrite the image header.
    #[test]
    fn l2_entry_pointing_at_header_is_rejected() {
        use std::os::unix::fs::FileExt;

        const CLUSTER_USED_FLAG: u64 = 1 << 63;
        let cluster_size: u64 = 1 << 16;
        let MetadataFixture {
            image: temp,
            state: mut inner,
        } = MetadataFixture::new(64 * cluster_size);
        inner.map_write(0, None).expect("seed write");
        let l2_table = inner.l1_table[0];
        super::QcowMetadata::new(inner).shutdown();
        temp.as_file()
            .write_all_at(&CLUSTER_USED_FLAG.to_be_bytes(), l2_table)
            .unwrap();

        let mut inner = open_state(&temp);
        let err = inner
            .map_read_with_populate(0, 512, false)
            .expect_err("read mapped onto the header");
        assert_eq!(err.raw_os_error(), Some(libc::EIO));
        let err = inner
            .map_write(0, None)
            .expect_err("write mapped onto the header");
        assert_eq!(err.raw_os_error(), Some(libc::EIO));
    }

    #[test]
    fn fresh_l2_enospc_reopen_does_not_reuse_live_table() {
        let cluster_size: u64 = 1 << 16;
        let temp = TestImage::new(4 * cluster_size);

        let live_l2 = {
            let mut inner = open_state(&temp);
            assert_eq!(inner.l1_table[0], 0);

            // Add exactly two addressable clusters and cap file growth there.
            // On baseline the fresh L2 consumes the higher cluster,
            // the data/refcount path consumes the lower one, and
            // ENOSPC drops the deferred L2 owner.
            // With ownership-before-publication the lower cluster can instead
            // be consumed by refcount-block relocation before data
            // allocation fails.
            let file_size = inner.raw_file.file_mut().metadata().unwrap().len();
            assert_eq!(file_size % cluster_size, 0);
            inner
                .raw_file
                .file_mut()
                .set_len(file_size + 2 * cluster_size)
                .unwrap();
            limit_growth(&mut inner, 0);
            inner.avail_clusters.clear();
            inner.unref_clusters.clear();
            inner.avail_clusters.push(file_size);
            inner.avail_clusters.push(file_size + cluster_size);

            let err = inner
                .map_write(0, None)
                .expect_err("allocator exhaustion must fail the first write");
            assert_eq!(err.raw_os_error(), Some(libc::ENOSPC));

            let live_l2 = inner.l1_table[0];
            assert_ne!(
                live_l2, 0,
                "the failed write must have wired a fresh L2"
            );

            let _metadata = super::QcowMetadata::new(inner);
            live_l2
        };

        let mut reopened = open_state(&temp);
        assert_eq!(reopened.l1_table[0], live_l2);

        let live_refcount = reopened.cluster_refcount(live_l2).unwrap();
        let live_marked_free = reopened.avail_clusters.contains(&live_l2);
        let next_allocation = reopened
            .get_new_cluster(None)
            .expect("allocator should return a cluster other than live_l2");

        assert_ne!(
            next_allocation, live_l2,
            "clean reopen allocator must not return a still-referenced L2 cluster"
        );
        assert!(
            !live_marked_free,
            "clean reopen must keep a referenced fresh L2 out of the free list"
        );
        assert_eq!(
            live_refcount, 1,
            "clean reopen must retain ownership for the referenced fresh L2"
        );
    }

    #[test]
    fn successful_l2_relocation_releases_old_table() {
        let cluster_size: u64 = 1 << 16;
        let MetadataFixture {
            image: _image,
            state: mut inner,
        } = MetadataFixture::with_flushed_cluster(64 * cluster_size);
        let old_l2 = inner.l1_table[0];
        assert_ne!(old_l2, 0);

        inner
            .map_write(cluster_size, None)
            .expect("relocate clean L2");
        let relocated_l2 = inner.l1_table[0];
        assert_ne!(relocated_l2, 0);
        assert_ne!(relocated_l2, old_l2);

        let old_refcount = inner.cluster_refcount(old_l2).unwrap();
        let relocated_refcount = inner.cluster_refcount(relocated_l2).unwrap();
        assert_eq!(
            old_refcount, 0,
            "successful relocation must release the old L2 refcount"
        );
        assert_eq!(
            relocated_refcount, 1,
            "successful relocation must retain ownership for the replacement L2"
        );
        assert!(
            inner.unref_clusters.contains(&old_l2),
            "the released old L2 must wait for metadata flush before reuse"
        );
        assert!(
            !inner.avail_clusters.contains(&old_l2),
            "the old L2 must not be reusable before metadata flush"
        );
        assert!(
            !inner.unref_clusters.contains(&relocated_l2)
                && !inner.avail_clusters.contains(&relocated_l2),
            "the replacement L2 must stay off the free lists"
        );

        let metadata = super::QcowMetadata::new(inner);
        metadata.flush().expect("publish the released old L2");
        let inner = metadata.inner.read().unwrap();
        assert!(
            inner.avail_clusters.contains(&old_l2),
            "metadata flush must make the released old L2 reusable"
        );
        assert!(
            !inner.avail_clusters.contains(&relocated_l2),
            "metadata flush must keep the replacement L2 allocated"
        );
    }

    #[test]
    fn zero_marker_fresh_l2_keeps_refcount_owner() {
        let cluster_size: u64 = 1 << 16;
        let MetadataFixture {
            image: _image,
            state: mut inner,
        } = MetadataFixture::new(4 * cluster_size);
        assert_eq!(inner.l1_table[0], 0);

        inner.deallocate_cluster(0, true, true).expect(
            "zero-marker deallocation must allocate its metadata table",
        );
        let live_l2 = inner.l1_table[0];
        assert_ne!(live_l2, 0);
        let refcount = inner.cluster_refcount(live_l2).unwrap();
        assert_eq!(refcount, 1);
    }

    // A non-sparse deallocation keeps the host cluster in a zero entry. The
    // next write may reuse that cluster only if the entry is its only
    // reference.
    #[test]
    fn write_to_preallocated_zero_cluster_respects_refcount() {
        use std::os::unix::fs::FileExt;

        let cluster_size: u64 = 1 << 16;
        // (refcount of the old cluster, reused in place, its refcount after the
        // write)
        for (refcount, reused, old_refcount) in
            [(0, false, 0), (1, true, 1), (2, false, 1)]
        {
            // Boring setup: a zero entry that keeps its old host cluster, which
            // gets the refcount under test.
            let MetadataFixture {
                image: temp,
                state: mut inner,
            } = MetadataFixture::new(4 * cluster_size);
            let read_cluster = |addr| {
                let mut buf = vec![0; cluster_size as usize];
                temp.as_file().read_exact_at(&mut buf, addr).unwrap();
                buf
            };
            let super::ClusterWriteMapping::Allocated { offset: old } =
                inner.map_write(0, None).unwrap();
            temp.as_file()
                .write_all_at(&vec![0xa5; cluster_size as usize], old)
                .unwrap();
            // Without sparse, the zero entry keeps the host cluster
            inner.deallocate_cluster(0, false, false).unwrap();
            inner.set_cluster_refcount(old, refcount).unwrap();

            // The interesting part: rewrite the zeroed guest cluster.
            let super::ClusterWriteMapping::Allocated { offset } =
                inner.map_write(0, None).unwrap();
            // Only the sole owner may write in place
            assert_eq!(offset == old, reused, "refcount {refcount}");
            // A shared cluster loses this reference, an uncounted one stays 0
            assert_eq!(inner.cluster_refcount(old).unwrap(), old_refcount);
            // The guest must read zeroes, not the old data
            assert!(read_cluster(offset).iter().all(|&b| b == 0));
            if !reused {
                assert_eq!(inner.cluster_refcount(offset).unwrap(), 1);
                // The other owner of the old cluster keeps its data
                assert!(read_cluster(old).iter().all(|&b| b == 0xa5));
            }
        }
    }

    // Allocate past the refcount limit of the virtual size, then reopen after
    // a clean and an unclean close.
    #[test]
    fn allocates_past_the_virtual_size_refcount_limit() {
        use std::os::unix::fs::FileExt;

        let cluster_size: u64 = 1 << 16;
        let temp = TestImage::new(64 * cluster_size);
        let read_back = |inner: &mut super::QcowState| match inner
            .map_read_with_populate(0, 16, false)
            .unwrap()
        {
            super::ClusterReadMapping::Allocated { offset, .. } => {
                let mut buf = [0u8; 16];
                temp.as_file().read_exact_at(&mut buf, offset).unwrap();
                buf
            }
            _ => panic!("guest cluster 0 is not allocated after reopen"),
        };

        let mut inner = open_state(&temp);
        // Limit for a 4 MiB image: two refcount blocks of 2 GiB each.
        let blocks_end = 2 * (cluster_size * 8 / 16) * cluster_size;
        inner.raw_file.file_mut().set_len(blocks_end).unwrap();
        inner.avail_clusters.clear();
        inner.unref_clusters.clear();

        let super::ClusterWriteMapping::Allocated { offset } = inner
            .map_write(0, None)
            .expect("allocation past the refcount blocks for the virtual size");
        assert!(
            offset >= blocks_end,
            "cluster {offset:#x} is not from the file end"
        );
        temp.as_file().write_all_at(&[0xa5; 16], offset).unwrap();
        super::QcowMetadata::new(inner).shutdown();

        assert_eq!(read_back(&mut open_state(&temp)), [0xa5; 16]);

        // Drop without shutdown() so the next open rebuilds the refcounts.
        drop(open_state(&temp));
        let mut inner = open_state(&temp);
        assert_eq!(read_back(&mut inner), [0xa5; 16]);
        let data_cluster = offset & !(cluster_size - 1);
        assert_eq!(inner.cluster_refcount(data_cluster).unwrap(), 1);
    }

    // A one-cluster refcount table of 512-byte clusters covers 8 MiB of the
    // 64 MiB disk, and the L1 table follows it.
    #[test]
    fn allocations_stay_within_the_declared_refcount_table() {
        use std::os::unix::fs::FileExt;

        let cluster_size: u64 = 512;
        let size: u64 = 64 << 20;
        let mut header =
            super::QcowHeader::create_for_size_and_path(3, size, None).unwrap();
        header.cluster_bits = 9;
        header.l1_size = size.div_ceil(cluster_size * cluster_size / 8) as u32;
        header.refcount_table_offset = cluster_size;
        header.refcount_table_clusters = 1;
        header.l1_table_offset = 2 * cluster_size;
        let l1_clusters =
            (u64::from(header.l1_size) * 8).div_ceil(cluster_size);

        let temp = TestImage::from_header(&header);
        let file = temp.as_file();
        file.set_len((2 + l1_clusters) * cluster_size).unwrap();

        let capacity = 64 * (cluster_size * 8 / 16) * cluster_size;
        let mut inner = open_state(&temp);
        let mut guest = 0;
        let err = loop {
            match inner.map_write(guest, None) {
                Ok(super::ClusterWriteMapping::Allocated { offset }) => {
                    assert!(
                        offset < capacity,
                        "cluster {offset:#x} is past the declared refcount table"
                    );
                    temp.as_file()
                        .write_all_at(&guest.to_be_bytes(), offset)
                        .unwrap();
                }
                Err(e) => break e,
            }
            guest += cluster_size;
            assert!(guest < size, "allocated the whole disk without ENOSPC");
        };
        assert_eq!(err.raw_os_error(), Some(libc::ENOSPC));
        super::QcowMetadata::new(inner).shutdown();

        let mut inner = open_state(&temp);
        let super::ClusterReadMapping::Allocated { offset, .. } = inner
            .map_read_with_populate(cluster_size, 8, false)
            .unwrap()
        else {
            panic!("guest cluster 1 is not allocated after reopen");
        };
        let mut buf = [0u8; 8];
        temp.as_file().read_exact_at(&mut buf, offset).unwrap();
        assert_eq!(buf, cluster_size.to_be_bytes());
    }

    #[test]
    fn nested_refcount_updates_do_not_recurse() {
        use std::thread;

        let cluster_size: u64 = 512;
        let block_size = (cluster_size * 8 / 16) * cluster_size;
        let blocks = 2048;
        let image = TestImage::with_cluster_bits((blocks + 2) * block_size, 9);
        let mut state = open_state(&image);
        // One free cluster in the range of each refcount block that does not
        // exist yet. The block created for a cluster takes the next free
        // cluster, which needs a block of its own, down to the first range.
        state.avail_clusters =
            (1..=blocks).map(|block| block * block_size).collect();

        // One stack frame per nested update would overflow this stack.
        thread::Builder::new()
            .stack_size(128 << 10)
            .spawn(move || {
                state
                    .set_cluster_refcount((blocks + 1) * block_size, 1)
                    .unwrap();
                assert!(state.avail_clusters.is_empty());
                for block in 1..=blocks + 1 {
                    assert_eq!(
                        state.cluster_refcount(block * block_size).unwrap(),
                        1
                    );
                }
            })
            .unwrap()
            .join()
            .unwrap();
    }
}
