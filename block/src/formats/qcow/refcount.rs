// Copyright 2018 The Chromium OS Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE-BSD-3-Clause file.
//
// SPDX-License-Identifier: Apache-2.0 AND BSD-3-Clause

use std::collections::HashSet;
use std::io;
use std::result;

use libc::EINVAL;
use thiserror::Error;

use super::metadata::ClusterOffsets;
use super::metadata::MetadataLayout;
use super::qcow_raw_file::QcowRawFile;
use super::util::cluster_addr_is_valid;
use super::vec_cache::CacheMap;
use super::vec_cache::Cacheable;
use super::vec_cache::VecCache;

fn refblock_addr_is_valid(
    addr: u64,
    cluster_size: u64,
    max_valid: u64,
    offsets: &ClusterOffsets,
    layout: MetadataLayout<'_>,
    exclude: Option<u64>,
) -> bool {
    cluster_addr_is_valid(addr, cluster_size, max_valid)
        && !layout.overlaps(addr, cluster_size, None)
        && !offsets.is_shared(addr)
        && !offsets.overlaps(addr, cluster_size, cluster_size, exclude)
}

fn write_refcount_block(
    raw_file: &mut QcowRawFile,
    addr: u64,
    block: &VecCache<u64>,
    max_valid: u64,
    offsets: &ClusterOffsets,
    layout: MetadataLayout<'_>,
) -> io::Result<()> {
    if !refblock_addr_is_valid(
        addr,
        raw_file.cluster_size(),
        max_valid,
        offsets,
        layout,
        Some(addr),
    ) {
        return Err(io::Error::from_raw_os_error(EINVAL));
    }
    raw_file.write_refcount_block(addr, block.get_values())
}

#[derive(Debug, Error)]
pub enum Error {
    /// `EvictingCache` - Error writing a refblock from the cache to disk.
    #[error("Failed to write a refblock from the cache to disk")]
    EvictingRefCounts(#[source] io::Error),
    /// `InvalidIndex` - Address requested isn't within the range of the disk.
    #[error("Address requested is not within the range of the disk")]
    InvalidIndex,
    /// `RefblockUnaligned` - Refcount block offset is not cluster aligned.
    #[error("Refcount block offset {0:#x} is not cluster aligned")]
    RefblockUnaligned(u64),
    #[error("Invalid refcount block offset {0:#x}")]
    InvalidRefblockOffset(u64),
    /// `NeedCluster` - Handle this error by reading the cluster and calling the
    /// function again.
    #[error("Cluster with addr={0} needs to be read")]
    NeedCluster(u64),
    /// `NeedNewCluster` - Handle this error by allocating a cluster and calling
    /// the function again.
    #[error("New cluster needs to be allocated for refcounts")]
    NeedNewCluster,
    /// `ReadingRefCounts` - Error reading the file into the refcount cache.
    #[error("Failed to read the file into the refcount cache")]
    ReadingRefCounts(#[source] io::Error),
    /// `RefcountOverflow` - Refcount value exceeds maximum for the refcount
    /// width.
    #[error("Refcount value {value} exceeds {refcount_bits}-bit max ({max})")]
    RefcountOverflow {
        value: u64,
        max: u64,
        refcount_bits: u64,
    },
}

pub(super) type Result<T> = result::Result<T, Error>;

/// Represents the refcount entries for an open qcow file.
#[derive(Clone, Debug)]
pub(super) struct RefCount {
    ref_table: VecCache<u64>,
    block_offsets: ClusterOffsets,
    // Indexes of the table entries that changed since the table was last
    // written. The table on disk does not point to their blocks.
    unflushed_entries: HashSet<usize>,
    refcount_table_offset: u64,
    refblock_cache: CacheMap<VecCache<u64>>,
    refcount_block_entries: u64, // number of refcounts in a cluster.
    cluster_size: u64,
    max_valid_cluster_offset: u64,
    max_refcount: u64, /* maximum refcount value for this image's
                        * refcount_order */
    refcount_bits: u64, // number of bits per refcount entry
}

impl RefCount {
    /// Creates a `RefCount` from `file`, reading the refcount table from
    /// `refcount_table_offset`. `refcount_table_entries` specifies the
    /// number of refcount blocks used by this image.
    /// `refcount_block_entries` indicates the number of refcounts in each
    /// refcount block. `refcount_bits` is the number of bits per refcount
    /// (1, 2, 4, 8, 16, 32, or 64). Each refcount table entry points to a
    /// refcount block.
    pub(super) fn new(
        raw_file: &mut QcowRawFile,
        refcount_table_offset: u64,
        refcount_table_entries: u64,
        refcount_block_entries: u64,
        cluster_size: u64,
        refcount_bits: u64,
    ) -> io::Result<RefCount> {
        let ref_table = VecCache::from_vec(raw_file.read_pointer_table(
            refcount_table_offset,
            refcount_table_entries,
            None,
        )?);
        // All three factors come from the untrusted image, so reject
        // geometries whose product overflows a u64.
        let max_valid_cluster_offset = (ref_table.len() as u64)
            .checked_mul(refcount_block_entries)
            .and_then(|clusters| clusters.checked_sub(1))
            .and_then(|max_index| max_index.checked_mul(cluster_size))
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "QCOW2 refcount table addresses more clusters than fit a 64-bit offset",
                )
            })?;
        let max_refcount = if refcount_bits >= 64 {
            u64::MAX
        } else {
            (1u64 << refcount_bits) - 1
        };
        Ok(RefCount {
            block_offsets: ClusterOffsets::new(ref_table.get_values()),
            ref_table,
            unflushed_entries: HashSet::new(),
            refcount_table_offset,
            refblock_cache: CacheMap::new(50),
            refcount_block_entries,
            cluster_size,
            max_valid_cluster_offset,
            max_refcount,
            refcount_bits,
        })
    }

    /// Returns the number of refcounts per block.
    pub(super) fn refcounts_per_block(&self) -> u64 {
        self.refcount_block_entries
    }

    /// Returns the maximum valid cluster offset in the raw file for this
    /// refcount table.
    pub(super) fn max_valid_cluster_offset(&self) -> u64 {
        self.max_valid_cluster_offset
    }

    pub(super) fn overlaps_blocks(&self, addr: u64, size: u64) -> bool {
        self.block_offsets
            .overlaps(addr, size, self.cluster_size, None)
    }

    fn set_block_addr(&mut self, index: usize, addr: u64) {
        if self.ref_table[index] != addr {
            self.unflushed_entries.insert(index);
        }
        self.block_offsets.replace(self.ref_table[index], addr);
        self.ref_table[index] = addr;
    }

    /// Returns `NeedNewCluster` if a new cluster needs to be allocated for
    /// refcounts. If an existing cluster needs to be read,
    /// `NeedCluster(addr)` is returned. The Caller should allocate a
    /// cluster or read the required one and call this function again with the
    /// cluster. On success, an optional address of a dropped cluster is
    /// returned. The dropped cluster can be reused for other purposes.
    pub(super) fn set_cluster_refcount(
        &mut self,
        raw_file: &mut QcowRawFile,
        cluster_address: u64,
        refcount: u64,
        mut new_cluster: Option<(u64, VecCache<u64>)>,
        layout: MetadataLayout<'_>,
    ) -> Result<Option<u64>> {
        if refcount > self.max_refcount {
            return Err(Error::RefcountOverflow {
                value: refcount,
                max: self.max_refcount,
                refcount_bits: self.refcount_bits,
            });
        }

        let (table_index, block_index) =
            self.get_refcount_index(cluster_address);

        let block_addr_disk =
            *self.ref_table.get(table_index).ok_or(Error::InvalidIndex)?;
        if block_addr_disk != 0
            && !refblock_addr_is_valid(
                block_addr_disk,
                self.cluster_size,
                self.max_valid_cluster_offset,
                &self.block_offsets,
                layout,
                Some(block_addr_disk),
            )
        {
            return Err(Error::InvalidRefblockOffset(block_addr_disk));
        }
        if let Some((addr, _)) = &new_cluster
            && !refblock_addr_is_valid(
                *addr,
                self.cluster_size,
                self.max_valid_cluster_offset,
                &self.block_offsets,
                layout,
                (*addr == block_addr_disk).then_some(*addr),
            )
        {
            return Err(Error::InvalidRefblockOffset(*addr));
        }

        // Fill the cache if this block isn't yet there.
        if !self.refblock_cache.contains_key(table_index) {
            // Need a new cluster
            if let Some((addr, table)) = new_cluster.take() {
                let ref_table = &self.ref_table;
                let max_valid = self.max_valid_cluster_offset;
                let offsets = &self.block_offsets;
                self.refblock_cache
                    .insert(table_index, table, |index, evicted| {
                        let addr = ref_table[index];
                        write_refcount_block(
                            raw_file, addr, evicted, max_valid, offsets, layout,
                        )
                    })
                    .map_err(Error::EvictingRefCounts)?;
                self.set_block_addr(table_index, addr);
            } else {
                if block_addr_disk == 0 {
                    return Err(Error::NeedNewCluster);
                }
                return Err(Error::NeedCluster(block_addr_disk));
            }
        }

        // A block the table on disk does not point to is modified in place,
        // also when it was evicted and read back clean.
        // Unwrap is safe here as the entry was filled directly above.
        let dropped_cluster =
            if self.refblock_cache.get(table_index).unwrap().dirty()
                || self.unflushed_entries.contains(&table_index)
            {
                None
            } else {
                // Free the previously used block and use a new one. Writing
                // modified counts to new blocks keeps the
                // on-disk state consistent even if it's out of date.
                if let Some((addr, _)) = new_cluster.take() {
                    self.set_block_addr(table_index, addr);
                    Some(block_addr_disk)
                } else {
                    return Err(Error::NeedNewCluster);
                }
            };

        self.refblock_cache.get_mut(table_index).unwrap()[block_index] =
            refcount;
        Ok(dropped_cluster)
    }

    /// Flush the dirty refcount blocks. This must be done before flushing the
    /// table that points to the blocks.
    pub(super) fn flush_blocks(
        &mut self,
        raw_file: &mut QcowRawFile,
        layout: MetadataLayout<'_>,
    ) -> io::Result<()> {
        for (table_index, block) in
            self.refblock_cache.iter_mut().filter(|(_k, v)| v.dirty())
        {
            write_refcount_block(
                raw_file,
                self.ref_table[*table_index],
                block,
                self.max_valid_cluster_offset,
                &self.block_offsets,
                layout,
            )?;
            block.mark_clean();
        }
        Ok(())
    }

    /// Flush the refcount table that keeps the address of the refcounts blocks.
    /// Returns true if the table changed since the previous `flush_table()`
    /// call.
    pub(super) fn flush_table(
        &mut self,
        raw_file: &mut QcowRawFile,
    ) -> io::Result<bool> {
        if self.ref_table.dirty() {
            // A write that fails may already have put some of the entries on
            // disk.
            self.unflushed_entries.clear();
            raw_file.write_pointer_table_direct(
                self.refcount_table_offset,
                self.ref_table.iter(),
            )?;
            self.ref_table.mark_clean();
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Gets the refcount for a cluster with the given address.
    pub(super) fn get_cluster_refcount(
        &mut self,
        raw_file: &mut QcowRawFile,
        address: u64,
        layout: MetadataLayout<'_>,
    ) -> Result<u64> {
        let (table_index, block_index) = self.get_refcount_index(address);
        let block_addr_disk =
            *self.ref_table.get(table_index).ok_or(Error::InvalidIndex)?;
        if block_addr_disk == 0 {
            return Ok(0);
        }
        if block_addr_disk & (self.cluster_size - 1) != 0 {
            return Err(Error::RefblockUnaligned(block_addr_disk));
        }
        if !refblock_addr_is_valid(
            block_addr_disk,
            self.cluster_size,
            self.max_valid_cluster_offset,
            &self.block_offsets,
            layout,
            Some(block_addr_disk),
        ) {
            return Err(Error::InvalidRefblockOffset(block_addr_disk));
        }
        if !self.refblock_cache.contains_key(table_index) {
            let table = VecCache::from_vec(
                raw_file
                    .read_refcount_block(block_addr_disk)
                    .map_err(Error::ReadingRefCounts)?,
            );
            let ref_table = &self.ref_table;
            let max_valid = self.max_valid_cluster_offset;
            let offsets = &self.block_offsets;
            self.refblock_cache
                .insert(table_index, table, |index, evicted| {
                    let addr = ref_table[index];
                    write_refcount_block(
                        raw_file, addr, evicted, max_valid, offsets, layout,
                    )
                })
                .map_err(Error::EvictingRefCounts)?;
        }
        Ok(self.refblock_cache.get(table_index).unwrap()[block_index])
    }

    // Gets the address of the refcount block and the index into the block for
    // the given address.
    fn get_refcount_index(&self, address: u64) -> (usize, usize) {
        let block_index =
            (address / self.cluster_size) % self.refcount_block_entries;
        let refcount_table_index =
            (address / self.cluster_size) / self.refcount_block_entries;
        (refcount_table_index as usize, block_index as usize)
    }
}

#[cfg(test)]
mod tests {
    use std::assert_matches;
    use std::io;

    use super::super::qcow_raw_file::QcowRawFile;
    use super::super::test_util::TestImage;
    use super::super::test_util::WritebackPath;
    use super::super::test_util::dirty_table_cache;
    use super::Cacheable;
    use super::RefCount;

    struct RefcountFixture {
        image: TestImage,
        raw_file: QcowRawFile,
        refs: RefCount,
        header: super::super::QcowHeader,
    }

    impl RefcountFixture {
        fn new() -> Self {
            let cluster_size = 512;
            let image = TestImage::from_bytes(&[0xa5; 512], 8 * cluster_size);
            let mut raw_file = image.qcow_raw(cluster_size, 16);
            let refs = RefCount::new(
                &mut raw_file,
                cluster_size,
                3,
                cluster_size * 8 / 16,
                cluster_size,
                16,
            )
            .unwrap();

            let mut header =
                super::super::QcowHeader::create_for_size_path_and_cluster_bits(3, 512, None, 9)
                    .unwrap();
            header.l1_table_offset = 4 * cluster_size;
            header.l1_size = 1;
            header.refcount_table_offset = cluster_size;
            header.refcount_table_clusters = 1;

            Self {
                image,
                raw_file,
                refs,
                header,
            }
        }
    }

    #[test]
    fn invalid_refcount_writeback_targets_are_rejected() {
        use super::super::metadata::ClusterOffsets;
        use super::super::metadata::MetadataLayout;
        use super::super::vec_cache::VecCache;

        let cluster_size = 512;
        let block_entries = cluster_size * 8 / 16;
        let l2_offsets = ClusterOffsets::new(&[5 * cluster_size]);
        for (target, addr) in [
            ("header", 0),
            ("unaligned header", 1),
            ("unaligned cluster", cluster_size + 1),
            ("out of range", 3 * block_entries * cluster_size),
            ("refcount table", cluster_size),
            ("L1 table", 4 * cluster_size),
            ("L2 table", 5 * cluster_size),
            ("shared refcount block", 6 * cluster_size),
        ] {
            for path in WritebackPath::ALL {
                let RefcountFixture {
                    image: temp,
                    mut raw_file,
                    mut refs,
                    header,
                } = RefcountFixture::new();
                let layout = MetadataLayout::new(&header, &l2_offsets);
                refs.set_block_addr(0, addr);
                refs.set_block_addr(1, 3 * cluster_size);
                refs.set_block_addr(2, 6 * cluster_size);
                refs.refblock_cache =
                    dirty_table_cache(0, block_entries as usize);
                let before = temp.snapshot();

                let err = match path {
                    WritebackPath::Flush => {
                        refs.flush_blocks(&mut raw_file, layout).unwrap_err()
                    }
                    WritebackPath::ReadEviction => match refs
                        .get_cluster_refcount(
                            &mut raw_file,
                            block_entries * cluster_size,
                            layout,
                        ) {
                        Err(super::Error::EvictingRefCounts(err)) => err,
                        result => {
                            panic!("expected eviction error, got {result:?}")
                        }
                    },
                    WritebackPath::WriteEviction => match refs
                        .set_cluster_refcount(
                            &mut raw_file,
                            block_entries * cluster_size,
                            1,
                            Some((
                                7 * cluster_size,
                                VecCache::new(block_entries as usize),
                            )),
                            layout,
                        ) {
                        Err(super::Error::EvictingRefCounts(err)) => err,
                        result => {
                            panic!("expected eviction error, got {result:?}")
                        }
                    },
                };
                assert_eq!(
                    err.raw_os_error(),
                    Some(libc::EINVAL),
                    "{target}, {path:?}"
                );
                assert_eq!(refs.ref_table[1], 3 * cluster_size);
                assert!(refs.refblock_cache.get(0).unwrap().dirty());
                assert!(!refs.refblock_cache.contains_key(1));
                before.assert_unchanged(&temp);
            }
        }
    }

    #[test]
    fn invalid_refcount_blocks_are_rejected_before_loading_or_relocation() {
        use super::super::metadata::ClusterOffsets;
        use super::super::metadata::MetadataLayout;
        use super::super::vec_cache::VecCache;

        let cluster_size = 512;
        let block_entries = cluster_size * 8 / 16;
        let l2_offsets = ClusterOffsets::new(&[5 * cluster_size]);
        for (target, addr) in [
            ("refcount table", cluster_size),
            ("L1 table", 4 * cluster_size),
            ("L2 table", 5 * cluster_size),
        ] {
            let RefcountFixture {
                image: _temp,
                raw_file: mut raw,
                mut refs,
                header,
            } = RefcountFixture::new();
            let layout = MetadataLayout::new(&header, &l2_offsets);
            refs.set_block_addr(0, addr);
            let result = refs.get_cluster_refcount(&mut raw, 0, layout);
            assert_matches!(
                result,
                Err(super::Error::InvalidRefblockOffset(a)) if a == addr,
                "{target}: {result:?}"
            );
            let result =
                refs.set_cluster_refcount(&mut raw, 0, 1, None, layout);
            assert_matches!(
                result,
                Err(super::Error::InvalidRefblockOffset(a)) if a == addr,
                "{target}: {result:?}"
            );
            refs.set_block_addr(0, 0);
            let result = refs.set_cluster_refcount(
                &mut raw,
                0,
                1,
                Some((addr, VecCache::new(block_entries as usize))),
                layout,
            );
            assert_matches!(
                result,
                Err(super::Error::InvalidRefblockOffset(a)) if a == addr,
                "{target}: {result:?}"
            );
            assert_eq!(refs.ref_table[0], 0);
            assert!(!refs.refblock_cache.contains_key(0));
        }
    }

    #[test]
    fn evicted_refcount_block_moves_once_per_table_flush() {
        use super::super::metadata::ClusterOffsets;
        use super::super::metadata::MetadataLayout;
        use super::super::vec_cache::CacheMap;
        use super::super::vec_cache::VecCache;

        let cluster_size = 512;
        let block_entries = cluster_size * 8 / 16;
        let l2_offsets = ClusterOffsets::new(&[5 * cluster_size]);
        let RefcountFixture {
            image: _image,
            mut raw_file,
            mut refs,
            header,
        } = RefcountFixture::new();
        let layout = MetadataLayout::new(&header, &l2_offsets);
        refs.set_block_addr(0, 2 * cluster_size);
        refs.set_block_addr(1, 3 * cluster_size);
        refs.flush_table(&mut raw_file).unwrap();
        // With one slot, updating either block evicts the other.
        refs.refblock_cache = CacheMap::new(1);

        // Sets a refcount in `block` and returns whether the block moved to
        // `spare`.
        let update = |refs: &mut RefCount,
                      raw_file: &mut QcowRawFile,
                      block: u64,
                      spare: u64| {
            let mut new_cluster = None;
            let mut moved = false;
            loop {
                match refs.set_cluster_refcount(
                    raw_file,
                    block * block_entries * cluster_size,
                    1,
                    new_cluster.take(),
                    layout,
                ) {
                    Ok(_) => return moved,
                    Err(super::Error::NeedCluster(addr)) => {
                        let counts =
                            raw_file.read_refcount_block(addr).unwrap();
                        new_cluster = Some((addr, VecCache::from_vec(counts)));
                    }
                    Err(super::Error::NeedNewCluster) => {
                        moved = true;
                        new_cluster = Some((
                            spare,
                            VecCache::new(block_entries as usize),
                        ));
                    }
                    Err(e) => panic!("{e}"),
                }
            }
        };

        assert!(update(&mut refs, &mut raw_file, 0, 6 * cluster_size));
        assert!(update(&mut refs, &mut raw_file, 1, 7 * cluster_size));
        // Block 0 is read back clean from the cluster it moved to.
        assert!(!update(&mut refs, &mut raw_file, 0, 2 * cluster_size));

        refs.flush_blocks(&mut raw_file, layout).unwrap();
        refs.flush_table(&mut raw_file).unwrap();
        // After the flush the table on disk points to that cluster.
        assert!(update(&mut refs, &mut raw_file, 0, 2 * cluster_size));
    }

    // A refcount table whose entry count, refcounts-per-block and cluster size
    // all come from the image can describe more clusters than a 64-bit byte
    // offset can address. With `cluster_bits = 21` (`cluster_size = 2^21`),
    // `refcount_order = 0` (`refcount_bits = 1`, so `refcount_block_entries =
    // 2^24`) and a 2^20-entry table, the offset bound computed in
    // `RefCount::new` overflows a u64. It must be rejected rather than wrap.
    #[test]
    fn new_rejects_refcount_geometry_that_overflows_a_64_bit_offset() {
        let cluster_size: u64 = 1 << 21;
        let refcount_bits: u64 = 1;
        let refcount_block_entries = cluster_size * 8 / refcount_bits;
        let refcount_table_entries: u64 = 1 << 20;

        let image = TestImage::from_bytes(
            &[],
            refcount_table_entries * size_of::<u64>() as u64 + cluster_size,
        );
        let mut raw_file = image.qcow_raw(cluster_size, refcount_bits);

        let err = RefCount::new(
            &mut raw_file,
            0,
            refcount_table_entries,
            refcount_block_entries,
            cluster_size,
            refcount_bits,
        )
        .expect_err("an overflowing refcount geometry must be rejected");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }
}
