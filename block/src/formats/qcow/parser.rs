// Copyright 2018 The Chromium OS Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE-BSD-3-Clause file.
//
// SPDX-License-Identifier: Apache-2.0 AND BSD-3-Clause

use std::cmp::max;
use std::cmp::min;
use std::fmt::Debug;
use std::fmt::Formatter;
use std::fmt::Result as FmtResult;
use std::fs::OpenOptions;
use std::fs::read_link;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::result;
use std::str;

use log::warn;
use thiserror::Error;

pub use super::header::BackingFileConfig;
pub use super::header::CompressionType;
pub use super::header::ImageType;
pub use super::header::IncompatFeatures;
use super::header::MAX_CLUSTER_BITS;
use super::header::MAX_QCOW_FILE_SIZE;
use super::header::MAX_RAM_POINTER_TABLE_SIZE;
use super::header::MIN_CLUSTER_BITS;
pub use super::header::MissingFeatureError;
use super::header::QCOW_MAGIC;
pub use super::header::QcowHeader;
use super::header::offset_is_cluster_boundary;
use super::metadata;
use super::qcow_raw_file::QcowRawFile;
use super::refcount;
use super::refcount::RefCount;
use super::util::L1_TABLE_OFFSET_MASK;
pub(crate) use super::util::MAX_NESTING_DEPTH;
use super::util::compressed_cluster_range_is_valid;
use super::util::l2_entry_compressed_cluster_layout;
use super::util::l2_entry_is_compressed;
use super::util::l2_entry_std_cluster_addr;
use super::vec_cache::CacheMap;
use super::vec_cache::VecCache;
use crate::aligned_file::AlignedFile;
use crate::error::BlockError;
use crate::error::BlockErrorKind;
use crate::error::BlockResult;
use crate::query_device_size;

#[derive(Debug, Error)]
pub enum Error {
    #[error("Backing file I/O error: {0}")]
    BackingFileIo(String /* path */, #[source] io::Error),
    #[error("Backing file offset {0:#x} with zero size")]
    BackingFileOffsetWithoutSize(u64),
    #[error("Backing file open error: {0}")]
    BackingFileOpen(String /* path */, #[source] Box<Error>),
    #[error(
        "Backing file name at offset {0:#x} length {1:#x} lies outside first cluster of {2:#x}"
    )]
    BackingFileOutsideFirstCluster(u64, u32, u64),
    #[error(
        "Backing file name at offset {0:#x} length {1:#x} overlaps header of size {2:#x}"
    )]
    BackingFileOverlapsHeader(u64, u32, u32),
    #[error("Backing file size {0:#x} with zero offset")]
    BackingFileSizeWithoutOffset(u32),
    #[error("Backing file name is too long: {0} bytes over")]
    BackingFileTooLong(usize),
    #[error("Image has a backing file, which requires --disk backing_files=on")]
    BackingFilesDisabled,
    #[error("Failed to clone backing file")]
    CloneBackingFile(#[source] io::Error),
    #[error(
        "Image is marked corrupt and can only be opened with --disk readonly=on"
    )]
    CorruptImage,
    #[error("File larger than max of {MAX_QCOW_FILE_SIZE}: {0}")]
    FileTooBig(u64),
    #[error("Failed to get file size")]
    GettingFileSize(#[source] io::Error),
    #[error("Failed to get refcount")]
    GettingRefcount(#[source] refcount::Error),
    #[error(
        "Header extension at {0:#x} declares {1} bytes, past the extension area ending at {2:#x}"
    )]
    HeaderExtensionTooLong(u64, u32, u64),
    #[error("Failed to parse filename")]
    InvalidBackingFileName(#[source] str::Utf8Error),
    #[error("Invalid cluster index")]
    InvalidClusterIndex,
    #[error(
        "Unsupported cluster size: cluster_bits is {0} but must be between {MIN_CLUSTER_BITS} (512 bytes) and {MAX_CLUSTER_BITS} (2 MiB)"
    )]
    InvalidClusterSize(u32),
    #[error("Compression type and incompatible feature bit do not match")]
    InvalidCompressionFeature,
    #[error("Invalid header length: {0}")]
    InvalidHeaderLength(u32),
    #[error("Invalid index")]
    InvalidIndex,
    #[error("Invalid L1 table size: {0}")]
    InvalidL1TableSize(u32),
    #[error("Image is not in QCOW2 format (magic {0:#x})")]
    InvalidMagic(u32),
    #[error("Invalid offset: {0}")]
    InvalidOffset(u64),
    #[error("Invalid refcount table size: {0}")]
    InvalidRefcountTableSize(u64),
    #[error("Maximum disk nesting depth exceeded")]
    MaxNestingDepthExceeded,
    #[error("No refcount clusters")]
    NoRefcountClusters,
    #[error("Not enough space for refcounts")]
    NotEnoughSpaceForRefcounts,
    #[error("Metadata tables overlap or overflow")]
    OverlappingMetadata,
    #[error("Failed to read header")]
    ReadingHeader(#[source] io::Error),
    #[error("Failed to read pointers")]
    ReadingPointers(#[source] io::Error),
    #[error("Failed to read ref counts")]
    ReadingRefCounts(#[source] io::Error),
    #[error("Refcount overflow")]
    RefcountOverflow(#[source] refcount::Error),
    #[error(
        "Refcount table at {offset:#x} starts beyond the end of the image at {end:#x}, the image may be truncated"
    )]
    RefcountTableOffEnd { offset: u64, end: u64 },
    #[error(
        "Refcount table has {clusters} clusters, more than the {max} expected for the image size"
    )]
    RefcountTableTooLarge { clusters: u32, max: u64 },
    #[error("Failed to sync header")]
    SyncingHeader(#[source] io::Error),
    #[error("L1 entry table too large: {0}")]
    TooManyL1Entries(u64),
    #[error("Ref count table too large: {0}")]
    TooManyRefcounts(u64),
    #[error("Unsupported backing file format: {0}")]
    UnsupportedBackingFileFormat(String),
    #[error("Unsupported compression type {0}")]
    UnsupportedCompressionType(u64),
    #[error("Unsupported encryption method: {0}")]
    UnsupportedCryptMethod(u32),
    #[error("Unsupported qcow2 feature(s)")]
    UnsupportedFeature(#[source] MissingFeatureError),
    #[error(
        "Unsupported refcount order {0}, the maximum is 6 (64-bit refcounts)"
    )]
    UnsupportedRefcountOrder(u32),
    #[error(
        "Images with internal snapshots can only be opened with --disk readonly=on"
    )]
    UnsupportedSnapshots,
    #[error("Unsupported version: {0}")]
    UnsupportedVersion(u32),
    #[error("Failed to write header")]
    WritingHeader(#[source] io::Error),
}

pub(super) type Result<T> = result::Result<T, Error>;

/// Concrete backing file variants.
pub(crate) enum BackingKind {
    /// Raw backing file.
    Raw(AlignedFile),
    /// QCOW2 backing parsed into metadata and raw file.
    Qcow {
        inner: Box<metadata::QcowState>,
        backing: Option<Box<BackingFile>>,
    },
}
/// Backing file wrapper
pub(crate) struct BackingFile {
    kind: BackingKind,
    virtual_size: u64,
}

impl BackingFile {
    fn new(
        backing_file_config: Option<&BackingFileConfig>,
        direct_io: bool,
        max_nesting_depth: u32,
        sparse: bool,
    ) -> BlockResult<Option<Self>> {
        let Some(config) = backing_file_config else {
            return Ok(None);
        };

        // Check nesting depth - applies to any backing file
        if max_nesting_depth == 0 {
            return Err(BlockError::new(
                BlockErrorKind::Overflow,
                Error::MaxNestingDepthExceeded,
            ));
        }

        let mut options = OpenOptions::new();
        options.read(true);
        if direct_io {
            options.custom_flags(libc::O_DIRECT);
        }
        let backing_raw_file = options.open(&config.path).map_err(|e| {
            BlockError::new(
                BlockErrorKind::Io,
                Error::BackingFileIo(config.path.clone(), e),
            )
        })?;

        let mut raw_file = AlignedFile::new(backing_raw_file, direct_io);

        // Determine backing file format from header extension or auto-detect
        let backing_format = match config.format {
            Some(format) => format,
            None => detect_image_type(&mut raw_file)?,
        };

        let (kind, virtual_size) = match backing_format {
            ImageType::Raw => {
                let size = query_device_size(raw_file.file())
                    .map_err(|e| {
                        BlockError::new(
                            BlockErrorKind::Io,
                            Error::BackingFileIo(config.path.clone(), e),
                        )
                    })?
                    .0;
                (BackingKind::Raw(raw_file), size)
            }
            ImageType::Qcow2 => {
                let (inner, nested_backing, _sparse) =
                    parse_qcow(raw_file, max_nesting_depth - 1, sparse)
                        .map_err(|e| {
                            let kind = e.kind();
                            let source = e
                                .into_source()
                                .and_then(|s| s.downcast::<Error>().ok())
                                .map(|qcow_err| {
                                    Error::BackingFileOpen(
                                        config.path.clone(),
                                        qcow_err,
                                    )
                                });
                            match source {
                                Some(err) => BlockError::new(kind, err),
                                None => BlockError::from_kind(kind),
                            }
                        })?;
                let size = inner.header.size;
                (
                    BackingKind::Qcow {
                        inner: Box::new(inner),
                        backing: nested_backing.map(Box::new),
                    },
                    size,
                )
            }
        };

        Ok(Some(Self { kind, virtual_size }))
    }

    /// Consume and return the kind and virtual size.
    pub(crate) fn into_kind(self) -> (BackingKind, u64) {
        (self.kind, self.virtual_size)
    }
}

impl Debug for BackingFile {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        f.debug_struct("BackingFile").finish()
    }
}

/// Parses and validates a QCOW2 image file, returning the metadata, backing
/// file and sparse flag.
///
/// Used by [`crate::formats::qcow::QcowDisk`] when opening an image.
pub(crate) fn parse_qcow(
    file: AlignedFile,
    max_nesting_depth: u32,
    sparse: bool,
) -> BlockResult<(metadata::QcowState, Option<BackingFile>, bool)> {
    let mut header = QcowHeader::new(&file).map_err(|e| {
        let kind = match &e {
            Error::InvalidMagic(_)
            | Error::BackingFileTooLong(_)
            | Error::InvalidBackingFileName(_)
            | Error::InvalidCompressionFeature => BlockErrorKind::InvalidFormat,
            Error::UnsupportedFeature(_)
            | Error::UnsupportedCompressionType(_)
            | Error::UnsupportedSnapshots => BlockErrorKind::UnsupportedFeature,
            _ => BlockErrorKind::Io,
        };
        BlockError::new(kind, e)
    })?;

    // Only v2 and v3 files are supported.
    if header.version != 2 && header.version != 3 {
        return Err(BlockError::new(
            BlockErrorKind::UnsupportedFeature,
            Error::UnsupportedVersion(header.version),
        ));
    }

    // Make sure that the L1 table fits in RAM.
    if u64::from(header.l1_size) > MAX_RAM_POINTER_TABLE_SIZE {
        return Err(BlockError::new(
            BlockErrorKind::InvalidFormat,
            Error::InvalidL1TableSize(header.l1_size),
        ));
    }

    let cluster_bits: u32 = header.cluster_bits;
    if !(MIN_CLUSTER_BITS..=MAX_CLUSTER_BITS).contains(&cluster_bits) {
        return Err(BlockError::new(
            BlockErrorKind::InvalidFormat,
            Error::InvalidClusterSize(cluster_bits),
        ));
    }
    let cluster_size = 0x01u64 << cluster_bits;

    // Limit the total size of the disk.
    if header.size > MAX_QCOW_FILE_SIZE {
        return Err(BlockError::new(
            BlockErrorKind::InvalidFormat,
            Error::FileTooBig(header.size),
        ));
    }

    let entries_per_cluster = cluster_size / size_of::<u64>() as u64;
    let num_clusters = header.size.div_ceil(cluster_size);
    let num_l2_clusters = num_clusters.div_ceil(entries_per_cluster);
    if u64::from(header.l1_size) < num_l2_clusters {
        return Err(BlockError::new(
            BlockErrorKind::CorruptImage,
            Error::InvalidL1TableSize(header.l1_size),
        ));
    }

    let direct_io = file.is_direct();
    // QCOW2 relative backing paths are resolved from the image that stores
    // them. Resolve only the config passed to BackingFile::new(), leaving the
    // header copy unchanged so the original backing filename is preserved.
    let backing_file_config = header.backing_file.as_ref().map(|config| {
        let mut config = config.clone();
        if !Path::new(&config.path).is_absolute()
            && let Ok(disk_path) =
                read_link(format!("/proc/self/fd/{}", file.as_raw_fd()))
            && disk_path.exists()
            && let Some(parent) = disk_path.parent()
        {
            config.path =
                parent.join(&config.path).to_string_lossy().into_owned();
        }
        config
    });

    let backing_file = BackingFile::new(
        backing_file_config.as_ref(),
        direct_io,
        max_nesting_depth,
        sparse,
    )?;

    // Validate refcount order to be 0..6
    let refcount_bits: u64 =
        0x01u64.checked_shl(header.refcount_order).ok_or_else(|| {
            BlockError::new(
                BlockErrorKind::UnsupportedFeature,
                Error::UnsupportedRefcountOrder(header.refcount_order),
            )
        })?;
    if refcount_bits > 64 {
        return Err(BlockError::new(
            BlockErrorKind::UnsupportedFeature,
            Error::UnsupportedRefcountOrder(header.refcount_order),
        ));
    }

    // Need at least one refcount cluster
    if header.refcount_table_clusters == 0 {
        return Err(BlockError::new(
            BlockErrorKind::InvalidFormat,
            Error::NoRefcountClusters,
        ));
    }
    offset_is_cluster_boundary(header.l1_table_offset, header.cluster_bits)
        .map_err(|e| BlockError::new(BlockErrorKind::CorruptImage, e))?;
    offset_is_cluster_boundary(header.snapshots_offset, header.cluster_bits)
        .map_err(|e| BlockError::new(BlockErrorKind::CorruptImage, e))?;
    // refcount table must be a cluster boundary, and within the file's virtual
    // or actual size.
    offset_is_cluster_boundary(
        header.refcount_table_offset,
        header.cluster_bits,
    )
    .map_err(|e| BlockError::new(BlockErrorKind::CorruptImage, e))?;
    if !super::metadata::metadata_tables_are_disjoint(&header) {
        return Err(BlockError::new(
            BlockErrorKind::CorruptImage,
            Error::OverlappingMetadata,
        ));
    }
    let (l1_clusters, refcount_clusters) = header
        .validate_table_geometry(header.size, header.l1_size)
        .map_err(|e| BlockError::new(BlockErrorKind::InvalidFormat, e))?;
    // Check that the given header doesn't have a suspiciously sized refcount
    // table.
    if u64::from(header.refcount_table_clusters) > 2 * refcount_clusters {
        return Err(BlockError::new(
            BlockErrorKind::CorruptImage,
            Error::RefcountTableTooLarge {
                clusters: header.refcount_table_clusters,
                max: 2 * refcount_clusters,
            },
        ));
    }
    let declared_table_entries = u64::from(header.refcount_table_clusters)
        * cluster_size
        / size_of::<u64>() as u64;
    let refcount_table_entries = min(
        declared_table_entries,
        MAX_RAM_POINTER_TABLE_SIZE - l1_clusters,
    );

    let file_size = file
        .metadata()
        .map_err(|e| {
            BlockError::new(BlockErrorKind::Io, Error::GettingFileSize(e))
        })?
        .len();
    let end = max(file_size, header.size);
    if header.refcount_table_offset > end {
        return Err(BlockError::new(
            BlockErrorKind::CorruptImage,
            Error::RefcountTableOffEnd {
                offset: header.refcount_table_offset,
                end,
            },
        ));
    }

    // The first cluster should always have a non-zero refcount, so if it is 0,
    // this is an old file with broken refcounts, which requires a rebuild.
    let mut refcount_rebuild_required = true;
    let mut first_refblock_bytes = [0u8; 8];
    file.read_exact_at(&mut first_refblock_bytes, header.refcount_table_offset)
        .map_err(|e| {
            BlockError::new(BlockErrorKind::Io, Error::ReadingHeader(e))
        })?;
    let first_refblock_addr = u64::from_be_bytes(first_refblock_bytes);
    let mut raw_file = QcowRawFile::from(file, cluster_size, refcount_bits)
        .ok_or_else(|| {
            BlockError::new(
                BlockErrorKind::InvalidFormat,
                Error::InvalidClusterSize(cluster_bits),
            )
        })?;
    if first_refblock_addr != 0 {
        let first_cluster_refcount = raw_file
            .read_refcounts(first_refblock_addr, 1)
            .map_err(|e| {
                BlockError::new(BlockErrorKind::Io, Error::ReadingHeader(e))
            })?[0];
        if first_cluster_refcount != 0 {
            refcount_rebuild_required = false;
        }
    }

    let is_writable = raw_file.file().is_writable();

    if is_writable && header.nb_snapshots != 0 {
        return Err(BlockError::new(
            BlockErrorKind::UnsupportedFeature,
            Error::UnsupportedSnapshots,
        ));
    }

    if header.is_corrupt() {
        if is_writable {
            return Err(BlockError::new(
                BlockErrorKind::CorruptImage,
                Error::CorruptImage,
            ));
        }
        let path =
            read_link(format!("/proc/self/fd/{}", raw_file.file().as_raw_fd()))
                .map_or_else(
                    |_| "<unknown>".to_string(),
                    |p| p.display().to_string(),
                );
        warn!("QCOW2 image is marked corrupt, opening read-only: {path}");
    }

    // Image already has dirty bit set. Refcounts may be invalid.
    if IncompatFeatures::from_bits_truncate(header.incompatible_features)
        .contains(IncompatFeatures::DIRTY)
    {
        log::warn!("QCOW2 image not cleanly closed, rebuilding refcounts");
        refcount_rebuild_required = true;
    }

    if is_writable {
        header
            .clear_autoclear_features(raw_file.file_mut())
            .map_err(|e| BlockError::new(BlockErrorKind::Io, e))?;
    }

    // Skip refcount rebuilding for readonly files.
    if refcount_rebuild_required && is_writable {
        rebuild_refcounts(&mut raw_file, header.clone())?;
    }

    let l1_table = VecCache::from_vec(
        raw_file
            .read_pointer_table(
                header.l1_table_offset,
                u64::from(header.l1_size),
                Some(L1_TABLE_OFFSET_MASK),
            )
            .map_err(|e| {
                BlockError::new(BlockErrorKind::Io, Error::ReadingHeader(e))
            })?,
    );

    let refcount_block_entries = cluster_size * 8 / refcount_bits;
    let mut refcounts = RefCount::new(
        &mut raw_file,
        header.refcount_table_offset,
        refcount_table_entries,
        refcount_block_entries,
        cluster_size,
        refcount_bits,
    )
    .map_err(|e| {
        BlockError::new(BlockErrorKind::Io, Error::ReadingRefCounts(e))
    })?;

    let l2_entries = cluster_size / size_of::<u64>() as u64;

    // Find available (refcount == 0) clusters for the free list.
    let file_size = raw_file
        .file_mut()
        .metadata()
        .map_err(|e| {
            BlockError::new(BlockErrorKind::Io, Error::GettingFileSize(e))
        })?
        .len();
    let mut avail_clusters = Vec::new();
    let l2_offsets =
        super::metadata::ClusterOffsets::new(l1_table.get_values());
    let layout = super::metadata::MetadataLayout::new(&header, &l2_offsets);
    for i in (0..file_size).step_by(cluster_size as usize) {
        let refcount = refcounts
            .get_cluster_refcount(&mut raw_file, i, layout)
            .map_err(|e| {
                let kind = if matches!(
                    e,
                    refcount::Error::InvalidRefblockOffset(_)
                        | refcount::Error::RefblockUnaligned(_)
                ) {
                    BlockErrorKind::CorruptImage
                } else {
                    BlockErrorKind::Io
                };
                BlockError::new(kind, Error::GettingRefcount(e))
            })?;
        if refcount == 0 {
            avail_clusters.push(i);
        }
    }

    if is_writable
        && !IncompatFeatures::from_bits_truncate(header.incompatible_features)
            .contains(IncompatFeatures::DIRTY)
    {
        header.set_dirty_bit(raw_file.file_mut(), true)?;
    }

    let inner = metadata::QcowState {
        raw_file,
        header,
        l1_table,
        l2_offsets,
        l2_entries,
        l2_cache: CacheMap::new(100),
        refcounts,
        avail_clusters,
        unref_clusters: Vec::new(),
    };

    Ok((inner, backing_file, sparse))
}

fn rebuild_refcounts(
    raw_file: &mut QcowRawFile,
    mut header: QcowHeader,
) -> BlockResult<()> {
    fn classify_error(err: Error) -> BlockError {
        let kind = match err {
            Error::InvalidOffset(_) | Error::InvalidClusterIndex => {
                BlockErrorKind::CorruptImage
            }
            _ => BlockErrorKind::Io,
        };
        BlockError::new(kind, err)
    }

    fn add_ref(
        refcounts: &mut [u64],
        cluster_size: u64,
        cluster_address: u64,
        max_refcount: u64,
        refcount_bits: u64,
    ) -> Result<()> {
        let idx = (cluster_address / cluster_size) as usize;
        if idx >= refcounts.len() {
            return Err(Error::InvalidClusterIndex);
        }
        if refcounts[idx] >= max_refcount {
            return Err(Error::RefcountOverflow(
                refcount::Error::RefcountOverflow {
                    value: refcounts[idx] + 1,
                    max: max_refcount,
                    refcount_bits,
                },
            ));
        }
        refcounts[idx] += 1;
        Ok(())
    }

    // Add a reference to the first cluster (header plus extensions).
    fn set_header_refcount(
        refcounts: &mut [u64],
        cluster_size: u64,
        max_refcount: u64,
        refcount_bits: u64,
    ) -> Result<()> {
        add_ref(refcounts, cluster_size, 0, max_refcount, refcount_bits)
    }

    // Add references to the L1 table clusters.
    fn set_l1_refcounts(
        refcounts: &mut [u64],
        header: &QcowHeader,
        cluster_size: u64,
        max_refcount: u64,
        refcount_bits: u64,
    ) -> Result<()> {
        let entries_per_cluster = cluster_size / size_of::<u64>() as u64;
        let l1_clusters =
            u64::from(header.l1_size).div_ceil(entries_per_cluster);
        let l1_table_offset = header.l1_table_offset;
        for i in 0..l1_clusters {
            add_ref(
                refcounts,
                cluster_size,
                l1_table_offset + i * cluster_size,
                max_refcount,
                refcount_bits,
            )?;
        }
        Ok(())
    }

    // Traverse the L1 and L2 tables to find all reachable data clusters.
    fn set_data_refcounts(
        refcounts: &mut [u64],
        header: &QcowHeader,
        cluster_size: u64,
        raw_file: &mut QcowRawFile,
        max_refcount: u64,
        refcount_bits: u64,
    ) -> Result<()> {
        let l1_table = raw_file
            .read_pointer_table(
                header.l1_table_offset,
                u64::from(header.l1_size),
                Some(L1_TABLE_OFFSET_MASK),
            )
            .map_err(Error::ReadingPointers)?;
        for l1_index in 0..header.l1_size as usize {
            let l2_addr_disk =
                *l1_table.get(l1_index).ok_or(Error::InvalidIndex)?;
            if l2_addr_disk != 0 {
                // Add a reference to the L2 table cluster itself.
                add_ref(
                    refcounts,
                    cluster_size,
                    l2_addr_disk,
                    max_refcount,
                    refcount_bits,
                )?;

                // Read the L2 table and find all referenced data clusters.
                let l2_table = raw_file
                    .read_pointer_table(
                        l2_addr_disk,
                        cluster_size / size_of::<u64>() as u64,
                        None,
                    )
                    .map_err(Error::ReadingPointers)?;
                for entry in l2_table {
                    let (first, last) = if l2_entry_is_compressed(entry) {
                        let (addr, size) = l2_entry_compressed_cluster_layout(
                            entry,
                            header.cluster_bits,
                        );
                        let max_valid =
                            (refcounts.len() as u64 - 1) * cluster_size;
                        if !compressed_cluster_range_is_valid(
                            addr,
                            size,
                            cluster_size,
                            max_valid,
                        ) {
                            return Err(Error::InvalidOffset(addr));
                        }
                        (
                            raw_file.cluster_address(addr),
                            raw_file.cluster_address(addr + size as u64 - 1),
                        )
                    } else {
                        let addr = l2_entry_std_cluster_addr(entry);
                        if addr == 0 {
                            continue;
                        }
                        (addr, addr)
                    };
                    for addr in (first..=last).step_by(cluster_size as usize) {
                        add_ref(
                            refcounts,
                            cluster_size,
                            addr,
                            max_refcount,
                            refcount_bits,
                        )?;
                    }
                }
            }
        }

        Ok(())
    }

    // Add references to the top-level refcount table clusters.
    fn set_refcount_table_refcounts(
        refcounts: &mut [u64],
        header: &QcowHeader,
        cluster_size: u64,
        max_refcount: u64,
        refcount_bits: u64,
    ) -> Result<()> {
        let refcount_table_offset = header.refcount_table_offset;
        for i in 0..u64::from(header.refcount_table_clusters) {
            add_ref(
                refcounts,
                cluster_size,
                refcount_table_offset + i * cluster_size,
                max_refcount,
                refcount_bits,
            )?;
        }
        Ok(())
    }

    // Allocate clusters for refblocks.
    // This needs to be done last so that we have the correct refcounts for all
    // other clusters.
    fn alloc_refblocks(
        refcounts: &mut [u64],
        cluster_size: u64,
        refblock_clusters: u64,
        declared_table_entries: u64,
        max_refcount: u64,
        refcount_bits: u64,
    ) -> Result<Vec<u64>> {
        let mut ref_table = vec![0; refblock_clusters as usize];
        let mut first_free_cluster: u64 = 0;
        let mut index = 0;
        while index < ref_table.len() {
            loop {
                if first_free_cluster >= refcounts.len() as u64 {
                    return Err(Error::NotEnoughSpaceForRefcounts);
                }
                if refcounts[first_free_cluster as usize] == 0 {
                    break;
                }
                first_free_cluster += 1;
            }

            // A new refblock may need another refblock to cover it.
            let needed_blocks =
                first_free_cluster / (cluster_size * 8 / refcount_bits) + 1;
            if needed_blocks > declared_table_entries {
                return Err(Error::NotEnoughSpaceForRefcounts);
            }
            ref_table.resize(ref_table.len().max(needed_blocks as usize), 0);
            let refblock_addr = first_free_cluster * cluster_size;
            ref_table[index] = refblock_addr;
            add_ref(
                refcounts,
                cluster_size,
                refblock_addr,
                max_refcount,
                refcount_bits,
            )?;

            first_free_cluster += 1;
            index += 1;
        }

        Ok(ref_table)
    }

    // Write the updated reference count blocks and reftable.
    // `declared_table_entries` is how many entries the refcount table the
    // header describes can hold, which is what has to be left valid on disk;
    // `ref_table` covers only the refblocks this rebuild produced.
    fn write_refblocks(
        refcounts: &[u64],
        header: &QcowHeader,
        ref_table: &[u64],
        declared_table_entries: u64,
        raw_file: &mut QcowRawFile,
        refcount_block_entries: u64,
    ) -> Result<()> {
        for (i, refblock_addr) in ref_table.iter().enumerate() {
            // Write a block of refcounts to the location indicated by
            // refblock_addr.
            let refblock_start = i * (refcount_block_entries as usize);
            let refblock_end = min(
                refcounts.len(),
                refblock_start + refcount_block_entries as usize,
            );
            let mut refblock = refcounts[refblock_start..refblock_end].to_vec();
            refblock.resize(refcount_block_entries as usize, 0);
            raw_file
                .write_refcount_block(*refblock_addr, &refblock)
                .map_err(Error::WritingHeader)?;
        }

        // Rewrite the top-level refcount table. The entries past the
        // refblocks that were rebuilt have to be zeroed to remove
        // stale entries. The declared table size is image controlled, so
        // the write is chunked and the tail is punched out rather than
        // built in memory first.
        raw_file
            .write_pointer_table_padded(
                header.refcount_table_offset,
                ref_table,
                declared_table_entries,
            )
            .map_err(Error::WritingHeader)?;

        Ok(())
    }

    let cluster_size = raw_file.cluster_size();

    let file_size = raw_file
        .file_mut()
        .metadata()
        .map_err(|e| {
            BlockError::new(BlockErrorKind::Io, Error::GettingFileSize(e))
        })?
        .len();

    let refcount_bits = 1u64 << header.refcount_order;
    let max_refcount = if refcount_bits == 64 {
        u64::MAX
    } else {
        (1u64 << refcount_bits) - 1
    };
    let refcount_block_entries = cluster_size * 8 / refcount_bits;
    let pointers_per_cluster = cluster_size / size_of::<u64>() as u64;
    let data_clusters = header.size.div_ceil(cluster_size);
    let l2_clusters = data_clusters.div_ceil(pointers_per_cluster);
    let l1_clusters = l2_clusters.div_ceil(pointers_per_cluster);
    let header_clusters =
        (size_of::<QcowHeader>() as u64).div_ceil(cluster_size);
    let max_clusters =
        data_clusters + l2_clusters + l1_clusters + header_clusters;
    // The file can end past what the virtual size needs.
    let mut max_valid_cluster_index =
        max(max_clusters, file_size.div_ceil(cluster_size));
    let refblock_clusters =
        max_valid_cluster_index.div_ceil(refcount_block_entries);
    let reftable_clusters = refblock_clusters.div_ceil(pointers_per_cluster);
    // Account for refblocks and the ref table size needed to address them.
    let refblocks_for_refs = (refblock_clusters + reftable_clusters)
        .div_ceil(refcount_block_entries);
    let reftable_clusters_for_refs =
        refblocks_for_refs.div_ceil(refcount_block_entries);
    max_valid_cluster_index += refblock_clusters + reftable_clusters;
    max_valid_cluster_index += refblocks_for_refs + reftable_clusters_for_refs;

    if max_valid_cluster_index > MAX_RAM_POINTER_TABLE_SIZE {
        return Err(BlockError::new(
            BlockErrorKind::CorruptImage,
            Error::InvalidRefcountTableSize(max_valid_cluster_index),
        ));
    }

    let max_valid_cluster_offset = max_valid_cluster_index * cluster_size;
    if max_valid_cluster_offset < file_size - cluster_size {
        return Err(BlockError::new(
            BlockErrorKind::CorruptImage,
            Error::InvalidRefcountTableSize(max_valid_cluster_offset),
        ));
    }

    // Rebuilding only the refblocks that cover the file keeps the work
    // proportional to the image
    let file_clusters = file_size.div_ceil(cluster_size);
    let used_refblocks = file_clusters
        .div_ceil(refcount_block_entries)
        .min(refblock_clusters);

    // The rebuilt table is written in place and has to fit the declared one.
    let declared_table_entries = u64::from(header.refcount_table_clusters)
        * cluster_size
        / size_of::<u64>() as u64;
    if used_refblocks > declared_table_entries {
        return Err(BlockError::new(
            BlockErrorKind::CorruptImage,
            Error::InvalidRefcountTableSize(used_refblocks),
        ));
    }

    let mut refcounts = vec![0; max_valid_cluster_index as usize];

    // Find all references clusters and rebuild refcounts.
    set_header_refcount(
        &mut refcounts,
        cluster_size,
        max_refcount,
        refcount_bits,
    )
    .map_err(classify_error)?;
    set_l1_refcounts(
        &mut refcounts,
        &header,
        cluster_size,
        max_refcount,
        refcount_bits,
    )
    .map_err(classify_error)?;
    set_data_refcounts(
        &mut refcounts,
        &header,
        cluster_size,
        raw_file,
        max_refcount,
        refcount_bits,
    )
    .map_err(classify_error)?;
    set_refcount_table_refcounts(
        &mut refcounts,
        &header,
        cluster_size,
        max_refcount,
        refcount_bits,
    )
    .map_err(classify_error)?;

    // Allocate clusters to store the new reference count blocks.
    let ref_table = alloc_refblocks(
        &mut refcounts,
        cluster_size,
        used_refblocks,
        declared_table_entries,
        max_refcount,
        refcount_bits,
    )
    .map_err(classify_error)?;

    // Persist DIRTY before writing the rebuilt tables.
    header.set_dirty_bit(raw_file.file_mut(), true)?;
    write_refblocks(
        &refcounts,
        &header,
        &ref_table,
        declared_table_entries,
        raw_file,
        refcount_block_entries,
    )
    .map_err(|e| BlockError::new(BlockErrorKind::Io, e))
}

/// Detect the type of an image file by checking for a valid qcow2 header.
fn detect_image_type(file: &mut AlignedFile) -> BlockResult<ImageType> {
    let mut magic_bytes = [0u8; 4];
    file.read_exact_at(&mut magic_bytes, 0).map_err(|e| {
        BlockError::new(BlockErrorKind::Io, Error::ReadingHeader(e))
    })?;
    let magic = u32::from_be_bytes(magic_bytes);
    let image_type = if magic == QCOW_MAGIC {
        ImageType::Qcow2
    } else {
        ImageType::Raw
    };
    Ok(image_type)
}
#[cfg(test)]
mod tests {
    use std::assert_matches;
    use std::error::Error as StdError;
    use std::fs::File;
    use std::fs::OpenOptions;
    use std::io::Write;
    use std::os::unix::fs::FileExt;
    use std::path::Path;

    use vmm_sys_util::tempdir::TempDir;
    use vmm_sys_util::tempfile::TempFile;

    use super::super::header::DEFAULT_CLUSTER_BITS;
    use super::super::header::DEFAULT_REFCOUNT_ORDER;
    use super::super::header::HEADER_EXT_BACKING_FORMAT;
    use super::super::header::HEADER_EXT_END;
    use super::super::header::MAX_CLUSTER_BITS;
    use super::super::header::MIN_CLUSTER_BITS;
    use super::super::header::V2_BARE_HEADER_SIZE;
    use super::super::header::V3_BARE_HEADER_SIZE;
    use super::super::test_util::DiskOptions;
    use super::super::test_util::TestImage;
    use super::super::test_util::check_corrupt_flag;
    use super::super::test_util::compressed_l2_entry;
    use super::super::test_util::header_field;
    use super::super::test_util::patch_u32;
    use super::super::test_util::patch_u64;
    use super::super::test_util::read_u64_at;
    use super::super::test_util::set_corrupt_flag;
    use super::super::test_util::write_u64_at;
    use super::super::util::ZERO_FLAG;
    use super::super::util::{self};
    use super::*;
    use crate::formats::qcow::QcowDisk;
    use crate::formats::qcow::QcowTempDisk;
    use crate::test_util::require_direct_io;

    fn valid_header_v3() -> Vec<u8> {
        vec![
            0x51u8, 0x46, 0x49, 0xfb, // magic
            0x00, 0x00, 0x00, 0x03, // version
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, // backing file offset
            0x00, 0x00, 0x00, 0x00, // backing file size
            0x00, 0x00, 0x00, 0x10, // cluster_bits
            0x00, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, // size
            0x00, 0x00, 0x00, 0x00, // crypt method
            0x00, 0x00, 0x01, 0x00, // L1 size
            0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00,
            0x00, // L1 table offset
            0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00,
            0x00, // refcount table offset
            0x00, 0x00, 0x00, 0x03, // refcount table clusters
            0x00, 0x00, 0x00, 0x00, // nb snapshots
            0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00,
            0x00, // snapshots offset
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, // incompatible_features
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, // compatible_features
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, // autoclear_features
            0x00, 0x00, 0x00, 0x04, // refcount_order
            0x00, 0x00, 0x00, 0x68, // header_length
        ]
    }

    fn valid_header_v2() -> Vec<u8> {
        vec![
            0x51u8, 0x46, 0x49, 0xfb, // magic
            0x00, 0x00, 0x00, 0x02, // version
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, // backing file offset
            0x00, 0x00, 0x00, 0x00, // backing file size
            0x00, 0x00, 0x00, 0x10, // cluster_bits
            0x00, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, // size
            0x00, 0x00, 0x00, 0x00, // crypt method
            0x00, 0x00, 0x01, 0x00, // L1 size
            0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00,
            0x00, // L1 table offset
            0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00,
            0x00, // refcount table offset
            0x00, 0x00, 0x00, 0x03, // refcount table clusters
            0x00, 0x00, 0x00, 0x00, // nb snapshots
            0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00,
            0x00, // snapshots offset
        ]
    }

    // Test case found by clusterfuzz to allocate excessive memory.
    fn test_huge_header() -> Vec<u8> {
        vec![
            0x51, 0x46, 0x49, 0xfb, // magic
            0x00, 0x00, 0x00, 0x03, // version
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, // backing file offset
            0x00, 0x00, 0x00, 0x00, // backing file size
            0x00, 0x00, 0x00, 0x09, // cluster_bits
            0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, // size
            0x00, 0x00, 0x00, 0x00, // crypt method
            0x00, 0x00, 0x01, 0x00, // L1 size
            0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00,
            0x00, // L1 table offset
            0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00,
            0x00, // refcount table offset
            0x00, 0x00, 0x00, 0x03, // refcount table clusters
            0x00, 0x00, 0x00, 0x00, // nb snapshots
            0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00,
            0x00, // snapshots offset
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, // incompatible_features
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, // compatible_features
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, // autoclear_features
            0x00, 0x00, 0x00, 0x04, // refcount_order
            0x00, 0x00, 0x00, 0x68, // header_length
        ]
    }

    fn basic_file(header: &[u8]) -> AlignedFile {
        TestImage::from_bytes(header, 1 << 32).aligned_file()
    }

    fn image_with_header(header: &[u8]) -> TestImage {
        let image = TestImage::from_bytes(header, 1 << 32);
        image.as_file().sync_all().unwrap();
        image
    }

    fn try_open_header(header: &[u8]) -> BlockResult<QcowDisk> {
        image_with_header(header).open()
    }

    fn try_open_qcow_header(
        header: &QcowHeader,
        backing_files: bool,
    ) -> BlockResult<QcowDisk> {
        TestImage::from_header(header).open_with(DiskOptions {
            backing_files,
            ..Default::default()
        })
    }

    #[test]
    fn header_creation_preserves_large_cluster_counts() {
        for size in [1u64 << 44, u64::from(u32::MAX) * 4096] {
            let header = QcowHeader::create_for_size_path_and_cluster_bits(
                3, size, None, 12,
            )
            .unwrap();
            assert_eq!(header.l1_size, 1 << 23);
            assert_eq!(header.refcount_table_offset, (1 << 26) + 4096);
            assert_eq!(header.refcount_table_clusters, 4107);
        }
        assert_matches!(
            QcowHeader::create_for_size_path_and_cluster_bits(
                3,
                u64::MAX,
                None,
                9
            ),
            Err(Error::TooManyL1Entries(_))
        );
    }

    #[test]
    fn undersized_l1_table_is_rejected_before_rebuilding() {
        let size = 2 * ((1u64 << 16) * (1u64 << 16) / 8);
        for l1_size in [0u32, 1] {
            let temp = TestImage::new(size);
            temp.write_header_u32(header_field::L1_SIZE, l1_size);
            // Force a rebuild if header validation does not reject the image.
            temp.write_header_u64(
                header_field::INCOMPATIBLE_FEATURES,
                IncompatFeatures::DIRTY.bits(),
            );
            let before = temp.snapshot();
            let err = temp.open().unwrap_err();
            assert_eq!(err.kind(), BlockErrorKind::CorruptImage);
            assert_matches!(
                StdError::source(&err).and_then(|source| source.downcast_ref::<Error>()),
                Some(Error::InvalidL1TableSize(value)) if *value == l1_size
            );
            before.assert_unchanged(&temp);
        }
    }

    #[test]
    fn refcount_geometry_is_rejected_before_header_updates() {
        let cluster_size = 1 << 16;
        for features in [0, IncompatFeatures::DIRTY.bits()] {
            let mut header =
                QcowHeader::create_for_size_and_path(3, cluster_size, None)
                    .unwrap();
            header.refcount_table_offset = cluster_size;
            header.refcount_table_clusters = 5;
            header.l1_table_offset = 6 * cluster_size;
            header.incompatible_features = features;
            header.autoclear_features = 1 << 42;
            let image = TestImage::from_header(&header);
            image.as_file().set_len(8 * cluster_size).unwrap();
            write_u64_at(
                image.as_file(),
                header.refcount_table_offset,
                7 * cluster_size,
            );
            let mut counts = vec![0; (cluster_size / 2) as usize];
            counts[..8].fill(1);
            image
                .qcow_raw(cluster_size, 16)
                .write_refcount_block(7 * cluster_size, &counts)
                .unwrap();
            let before = image.snapshot();

            let err = image.open().unwrap_err();
            assert_eq!(err.kind(), BlockErrorKind::CorruptImage);
            assert_matches!(
                StdError::source(&err)
                    .and_then(|source| source.downcast_ref::<Error>()),
                Some(Error::RefcountTableTooLarge { .. })
            );
            before.assert_unchanged(&image);
        }
    }

    #[test]
    fn invalid_refcount_offsets_are_corrupt_images() {
        for addr in [1u64, 1 << 16, 2 << 16] {
            let temp = TestImage::new(1 << 16);
            let table_offset = read_u64_at(
                temp.as_file(),
                header_field::REFCOUNT_TABLE_OFFSET as u64,
            );
            write_u64_at(temp.as_file(), table_offset, addr);
            let err = temp
                .open_with(DiskOptions {
                    read_only: true,
                    ..Default::default()
                })
                .unwrap_err();
            assert_eq!(err.kind(), BlockErrorKind::CorruptImage, "{err}");
        }
    }

    #[test]
    fn metadata_tables_must_be_disjoint_before_rebuilding() {
        use std::error::Error as StdError;

        for (field, offset) in [
            (header_field::L1_TABLE_OFFSET, 0u64),
            (header_field::REFCOUNT_TABLE_OFFSET, 0),
            (header_field::L1_TABLE_OFFSET, 1 << 16),
            (header_field::REFCOUNT_TABLE_OFFSET, 4 << 16),
            (header_field::L1_TABLE_OFFSET, !0xffffu64),
        ] {
            let mut header = valid_header_v3();
            patch_u64(&mut header, field, offset);
            let temp = image_with_header(&header);
            let before = temp.snapshot_range(0..header.len() as u64);
            let err = temp.open().expect_err(
                "overlapping or overflowing metadata must be rejected",
            );
            assert_matches!(
                StdError::source(&err)
                    .and_then(|source| source.downcast_ref::<Error>()),
                Some(Error::OverlappingMetadata)
            );
            before.assert_unchanged(&temp);
        }
    }

    #[test]
    fn detect_image_type_recognizes_qcow2_magic() {
        let mut file = basic_file(&valid_header_v3());
        assert_eq!(detect_image_type(&mut file).unwrap(), ImageType::Qcow2);
    }

    #[test]
    fn detect_image_type_treats_other_magic_as_raw() {
        let mut file = basic_file(&[0u8; 16]);
        assert_eq!(detect_image_type(&mut file).unwrap(), ImageType::Raw);
    }

    #[test]
    fn default_header_v2() {
        let header = QcowHeader::create_for_size_and_path(2, 0x10_0000, None)
            .expect("Failed to create header.");
        try_open_qcow_header(&header, false)
            .expect("Failed to create QcowDisk from default header");
    }

    #[test]
    fn default_header_v3() {
        let header = QcowHeader::create_for_size_and_path(3, 0x10_0000, None)
            .expect("Failed to create header.");
        try_open_qcow_header(&header, false)
            .expect("Failed to create QcowDisk from default header");
    }

    #[test]
    fn header_with_unsupported_crypt_method_is_rejected() {
        for mut header in [valid_header_v2(), valid_header_v3()] {
            patch_u32(&mut header, header_field::CRYPT_METHOD, 1);
            let err = QcowHeader::new(&basic_file(&header)).unwrap_err();
            assert_matches!(err, Error::UnsupportedCryptMethod(1), "{err:?}");
        }
    }

    #[test]
    fn header_with_invalid_v3_length_is_rejected() {
        for bad in [V2_BARE_HEADER_SIZE, 105, 111, 0xffff_ffff] {
            let mut header = valid_header_v3();
            patch_u32(&mut header, header_field::HEADER_LENGTH, bad);
            let err = QcowHeader::new(&basic_file(&header)).unwrap_err();
            assert_matches!(err, Error::InvalidHeaderLength(_), "{err:?}");
        }
    }

    #[test]
    fn compression_type_requires_matching_feature_bit() {
        for (length, features, compression, valid) in [
            (104u32, 0u64, 0u8, true),
            (104, IncompatFeatures::COMPRESSION.bits(), 0, false),
            (112, 0, 0, true),
            (112, IncompatFeatures::COMPRESSION.bits(), 0, false),
            (112, 0, 1, false),
            (112, IncompatFeatures::COMPRESSION.bits(), 1, true),
        ] {
            let mut header = valid_header_v3();
            patch_u64(
                &mut header,
                header_field::INCOMPATIBLE_FEATURES,
                features,
            );
            patch_u32(&mut header, header_field::HEADER_LENGTH, length);
            header.resize(112, 0);
            header[104] = compression;
            let result = QcowHeader::new(&basic_file(&header));
            if valid {
                result.unwrap();
            } else {
                assert_matches!(result, Err(Error::InvalidCompressionFeature));
            }
        }
    }

    #[test]
    fn header_read() {
        for (bytes, version, header_size) in [
            (valid_header_v2(), 2, V2_BARE_HEADER_SIZE),
            (valid_header_v3(), 3, V3_BARE_HEADER_SIZE),
        ] {
            let header = QcowHeader::new(&basic_file(&bytes)).unwrap();
            assert_eq!(header.version, version);
            assert_eq!(header.refcount_order, DEFAULT_REFCOUNT_ORDER);
            assert_eq!(header.header_size, header_size);
        }
    }

    #[test]
    fn header_write_matches_qcow2_layout() {
        for expected in [valid_header_v2(), valid_header_v3()] {
            let header = QcowHeader::new(&basic_file(&expected))
                .expect("Failed to read header.");
            let disk_file: AlignedFile =
                AlignedFile::new(TempFile::new().unwrap().into_file(), false);

            header
                .write_to(&disk_file)
                .expect("Failed to write header.");

            let mut actual = vec![0; expected.len()];
            disk_file.read_exact_at(&mut actual, 0).unwrap();
            assert_eq!(actual, expected);
        }

        let mut expected = valid_header_v3();
        patch_u64(
            &mut expected,
            header_field::INCOMPATIBLE_FEATURES,
            IncompatFeatures::COMPRESSION.bits(),
        );
        patch_u32(
            &mut expected,
            header_field::HEADER_LENGTH,
            V3_BARE_HEADER_SIZE + 8,
        );
        expected.extend_from_slice(&(1u64 << (64 - 8)).to_be_bytes());
        expected.extend_from_slice(&HEADER_EXT_END.to_be_bytes());
        expected.extend_from_slice(&0u32.to_be_bytes());

        let header = QcowHeader::new(&basic_file(&expected))
            .expect("Failed to read zstd header.");
        let disk_file: AlignedFile =
            AlignedFile::new(TempFile::new().unwrap().into_file(), false);
        header
            .write_to(&disk_file)
            .expect("Failed to write header.");

        let mut actual = vec![0; expected.len()];
        disk_file.read_exact_at(&mut actual, 0).unwrap();
        assert_eq!(actual, expected);
    }

    #[test]
    fn header_update_preserves_extensions_and_tables() {
        for version in [2, 3] {
            let mut header = QcowHeader::create_for_size_path_and_cluster_bits(
                version, 512, None, 9,
            )
            .unwrap();
            let image = TestImage::from_bytes(&[0xa5; 1536], 1536);
            let file = image.aligned_file();
            header.size = 1024;
            header.update(&file).unwrap();
            let mut bytes = [0; 1536];
            file.read_exact_at(&mut bytes, 0).unwrap();
            let bare_size = if version == 2 {
                V2_BARE_HEADER_SIZE
            } else {
                V3_BARE_HEADER_SIZE
            } as usize;
            assert_eq!(&bytes[24..32], &1024u64.to_be_bytes());
            assert!(bytes[bare_size..].iter().all(|&byte| byte == 0xa5));
        }
    }

    #[test]
    fn header_v2_with_backing() {
        let header = QcowHeader::create_for_size_and_path(
            2,
            0x10_0000,
            Some("/my/path/to/a/file"),
        )
        .expect("Failed to create header.");
        let disk_file: AlignedFile =
            AlignedFile::new(TempFile::new().unwrap().into_file(), false);
        header
            .write_to(&disk_file)
            .expect("Failed to write header to shm.");
        let read_header =
            QcowHeader::new(&disk_file).expect("Failed to create header.");
        assert_eq!(
            header.backing_file.as_ref().map(|bf| bf.path.clone()),
            Some(String::from("/my/path/to/a/file"))
        );
        assert_eq!(
            read_header.backing_file.as_ref().map(|bf| &bf.path),
            header.backing_file.as_ref().map(|bf| &bf.path)
        );
    }

    #[test]
    fn header_v3_with_backing() {
        let header = QcowHeader::create_for_size_and_path(
            3,
            0x10_0000,
            Some("/my/path/to/a/file"),
        )
        .expect("Failed to create header.");
        let disk_file: AlignedFile =
            AlignedFile::new(TempFile::new().unwrap().into_file(), false);
        header
            .write_to(&disk_file)
            .expect("Failed to write header to shm.");
        let read_header =
            QcowHeader::new(&disk_file).expect("Failed to create header.");
        assert_eq!(
            header.backing_file.as_ref().map(|bf| bf.path.clone()),
            Some(String::from("/my/path/to/a/file"))
        );
        assert_eq!(
            read_header.backing_file.as_ref().map(|bf| &bf.path),
            header.backing_file.as_ref().map(|bf| &bf.path)
        );
    }

    #[test]
    fn backing_format_extension_follows_each_header_layout() {
        for (version, header_size) in [(2, 72), (3, 104), (3, 112)] {
            let mut header = QcowHeader::create_for_size_and_path(
                version,
                65536,
                Some("backing"),
            )
            .unwrap();
            header.header_size = header_size;
            header.backing_file_offset = 256;
            let image = TestImage::from_header(&header);
            let file = image.aligned_file();
            let mut extension = [0; 24];
            extension[..4]
                .copy_from_slice(&HEADER_EXT_BACKING_FORMAT.to_be_bytes());
            extension[4..8].copy_from_slice(&3u32.to_be_bytes());
            extension[8..11].copy_from_slice(b"raw");
            file.write_all_at(&extension, u64::from(header_size))
                .unwrap();

            let parsed = QcowHeader::new(&file).unwrap();
            assert_eq!(
                parsed.backing_file.unwrap().format,
                Some(ImageType::Raw)
            );
        }
    }

    /// Write a header to a fresh file with backing_file_offset and
    /// backing_file_size patched. Panics on setup failures, returns
    /// the parse result of the patched header.
    fn read_header_with_patched_backing(
        offset: u64,
        size: u32,
    ) -> Result<QcowHeader> {
        let mut header =
            QcowHeader::create_for_size_and_path(3, 0x10_0000, None)
                .expect("Failed to create header.");
        header.backing_file_offset = offset;
        header.backing_file_size = size;
        let disk_file: AlignedFile = AlignedFile::new(
            TempFile::new()
                .expect("Failed to create temp file.")
                .into_file(),
            false,
        );
        header
            .write_to(&disk_file)
            .expect("Failed to write header.");
        QcowHeader::new(&disk_file)
    }

    #[test]
    fn backing_file_offset_at_cluster_boundary() {
        let cluster_size = 1u64 << DEFAULT_CLUSTER_BITS;
        let err =
            read_header_with_patched_backing(cluster_size, 1).unwrap_err();
        assert_matches!(err, Error::BackingFileOutsideFirstCluster(_, _, _));
    }

    #[test]
    fn backing_file_offset_past_cluster() {
        let cluster_size = 1u64 << DEFAULT_CLUSTER_BITS;
        let err = read_header_with_patched_backing(cluster_size + 4096, 16)
            .unwrap_err();
        assert_matches!(err, Error::BackingFileOutsideFirstCluster(_, _, _));
    }

    #[test]
    fn backing_file_end_past_cluster() {
        let cluster_size = 1u64 << DEFAULT_CLUSTER_BITS;
        let err =
            read_header_with_patched_backing(cluster_size - 4, 16).unwrap_err();
        assert_matches!(err, Error::BackingFileOutsideFirstCluster(_, _, _));
    }

    #[test]
    fn backing_file_offset_inside_header() {
        let err = read_header_with_patched_backing(64, 16).unwrap_err();
        assert_matches!(err, Error::BackingFileOverlapsHeader(_, _, _));
    }

    #[test]
    fn backing_file_size_without_offset() {
        let err = read_header_with_patched_backing(0, 16).unwrap_err();
        assert_matches!(err, Error::BackingFileSizeWithoutOffset(16));
    }

    #[test]
    fn backing_file_offset_without_size() {
        let err = read_header_with_patched_backing(1024, 0).unwrap_err();
        assert_matches!(err, Error::BackingFileOffsetWithoutSize(1024));
    }

    #[test]
    fn backing_file_fits_at_cluster_end() {
        let cluster_size = 1u64 << DEFAULT_CLUSTER_BITS;
        let header = read_header_with_patched_backing(cluster_size - 16, 16)
            .expect("Header should parse.");
        assert_eq!(header.backing_file_offset, cluster_size - 16);
        assert_eq!(header.backing_file_size, 16);
    }

    #[test]
    fn raw_backing_file_uses_direct_io() {
        require_direct_io!();
        let tmp = TempFile::new().unwrap();
        tmp.as_file().write_all(&[0u8; 4096]).unwrap();
        let config = BackingFileConfig {
            path: tmp.as_path().to_string_lossy().into_owned(),
            format: Some(ImageType::Raw),
        };

        let backing = BackingFile::new(Some(&config), true, 1, false)
            .unwrap()
            .unwrap();
        let (kind, _) = backing.into_kind();
        let BackingKind::Raw(file) = kind else {
            panic!("Expected raw backing file");
        };

        // SAFETY: file owns a valid descriptor for the duration of this call.
        let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
        assert!(flags >= 0);
        assert_ne!(flags & libc::O_DIRECT, 0);
    }

    /// Helper to create a test file with header extensions
    fn create_header_with_extension(
        ext_type: u32,
        ext_data: &[u8],
    ) -> (AlignedFile, QcowHeader) {
        let header = QcowHeader::create_for_size_and_path(3, 0x10_0000, None)
            .expect("Failed to create header.");

        let disk_file: AlignedFile =
            AlignedFile::new(TempFile::new().unwrap().into_file(), false);
        header.write_to(&disk_file).unwrap();

        // Build the extension area and write it positionally after the header.
        let mut ext = Vec::new();
        ext.extend_from_slice(&ext_type.to_be_bytes());
        ext.extend_from_slice(&(ext_data.len() as u32).to_be_bytes());
        ext.extend_from_slice(ext_data);
        // Pad to the next 8 byte boundary.
        let padding = (8 - (ext_data.len() % 8)) % 8;
        ext.resize(ext.len() + padding, 0);
        ext.extend_from_slice(&HEADER_EXT_END.to_be_bytes());
        disk_file
            .write_all_at(&ext, header.header_size as u64)
            .unwrap();

        (disk_file, header)
    }

    // The cluster size bounds the backing file name and the header extension
    // area, so a value outside the format's limits has to be refused while the
    // header is parsed rather than later: a shift that merely fits in a u64
    // still yields a cluster size no image can honour.
    #[test]
    fn header_rejects_a_cluster_size_outside_the_format_limits() {
        for cluster_bits in [MIN_CLUSTER_BITS - 1, MAX_CLUSTER_BITS + 1, 40] {
            let header =
                QcowHeader::create_for_size_and_path(3, 0x10_0000, None)
                    .unwrap();
            let disk_file: AlignedFile =
                AlignedFile::new(TempFile::new().unwrap().into_file(), false);
            header.write_to(&disk_file).unwrap();
            disk_file
                .write_all_at(
                    &cluster_bits.to_be_bytes(),
                    header_field::CLUSTER_BITS as u64,
                )
                .unwrap();

            let err = QcowHeader::new(&disk_file).expect_err(
                "a cluster size outside the limits must be rejected",
            );
            assert_matches!(
                err,
                Error::InvalidClusterSize(bits) if bits == cluster_bits,
                "cluster_bits {cluster_bits}: unexpected error {err:?}"
            );
        }
    }

    // A header extension states its own length, and that length sizes the
    // buffer read for it. The code should reject value that is not bounded
    // correctly.
    #[test]
    fn read_header_extensions_rejects_a_length_past_the_extension_area() {
        let mut header =
            QcowHeader::create_for_size_and_path(3, 0x10_0000, None).unwrap();
        let temp = TempFile::new().unwrap();
        temp.as_file().set_len(2 << 30).unwrap();
        let disk_file: AlignedFile = AlignedFile::new(temp.into_file(), false);
        header.write_to(&disk_file).unwrap();

        let cluster_size = 1u64 << header.cluster_bits;
        let claim: u32 = 1 << 30;
        let file_len = disk_file.metadata().unwrap().len();
        assert!(
            u64::from(claim) < file_len,
            "the claim has to fit in the file for this to prove anything"
        );
        assert!(
            u64::from(claim) > cluster_size,
            "the claim has to exceed the extension area"
        );

        let mut ext = Vec::new();
        ext.extend_from_slice(&HEADER_EXT_BACKING_FORMAT.to_be_bytes());
        ext.extend_from_slice(&claim.to_be_bytes());
        disk_file
            .write_all_at(&ext, header.header_size as u64)
            .unwrap();

        let err =
            QcowHeader::read_header_extensions(&disk_file, &mut header, None)
                .expect_err(
                    "an extension past the extension area must be rejected",
                );
        assert_matches!(
            err,
            Error::HeaderExtensionTooLong(..),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn read_header_extensions_unknown_extension() {
        let (disk_file, mut header) = create_header_with_extension(
            0x12345678, // unknown type
            "test".as_bytes(),
        );

        // Extension parsing needs a backing file to set format on
        header.backing_file = Some(BackingFileConfig {
            path: "/test/backing".to_string(),
            format: None,
        });

        QcowHeader::read_header_extensions(&disk_file, &mut header, None)
            .unwrap();
        assert_eq!(header.backing_file.as_ref().and_then(|bf| bf.format), None);
    }

    #[test]
    fn read_header_extensions_raw_format() {
        let (disk_file, mut header) = create_header_with_extension(
            HEADER_EXT_BACKING_FORMAT,
            "raw".as_bytes(),
        );

        header.backing_file = Some(BackingFileConfig {
            path: "/test/backing".to_string(),
            format: None,
        });

        QcowHeader::read_header_extensions(&disk_file, &mut header, None)
            .unwrap();
        assert_eq!(
            header.backing_file.as_ref().and_then(|bf| bf.format),
            Some(ImageType::Raw)
        );
    }

    #[test]
    fn read_header_extensions_qcow2_format() {
        let (disk_file, mut header) = create_header_with_extension(
            HEADER_EXT_BACKING_FORMAT,
            "qcow2".as_bytes(),
        );

        header.backing_file = Some(BackingFileConfig {
            path: "/test/backing".to_string(),
            format: None,
        });

        QcowHeader::read_header_extensions(&disk_file, &mut header, None)
            .unwrap();
        assert_eq!(
            header.backing_file.as_ref().and_then(|bf| bf.format),
            Some(ImageType::Qcow2)
        );
    }

    #[test]
    fn read_header_extensions_invalid_format() {
        let (disk_file, mut header) = create_header_with_extension(
            HEADER_EXT_BACKING_FORMAT,
            "vmdk".as_bytes(),
        );

        header.backing_file = Some(BackingFileConfig {
            path: "/test/backing".to_string(),
            format: None,
        });

        let result =
            QcowHeader::read_header_extensions(&disk_file, &mut header, None);
        assert_matches!(
            result.unwrap_err(),
            Error::UnsupportedBackingFileFormat(_)
        );
    }

    #[test]
    fn read_header_extensions_invalid_utf8() {
        let (disk_file, mut header) = create_header_with_extension(
            HEADER_EXT_BACKING_FORMAT,
            &[0xFF, 0xFE, 0xFD], // invalid UTF-8
        );

        let result =
            QcowHeader::read_header_extensions(&disk_file, &mut header, None);
        // Should fail with InvalidBackingFileName error
        assert_matches!(result.unwrap_err(), Error::InvalidBackingFileName(_));
    }

    #[test]
    fn disable_backing_file() {
        // Backing file is declared but backing_files=false disables it.
        // QcowDisk maps Overflow -> BackingFilesDisabled when backing
        // files are disabled.
        let header = QcowHeader::create_for_size_and_path(
            3,
            0x10_0000,
            Some("/path/to/backing/file"),
        )
        .expect("Failed to create header.");
        let err = try_open_qcow_header(&header, false).unwrap_err();
        assert_matches!(err.kind(), BlockErrorKind::UnsupportedFeature);
        let source = StdError::source(&err).unwrap();
        let qcow_err = source.downcast_ref::<Error>().unwrap();
        assert_matches!(qcow_err, Error::BackingFilesDisabled);
    }

    /// Create a qcow2 file with itself as its backing file.
    ///
    /// Without configuration `max_nesting_depth`, this will cause infinite
    /// recursion when loading the file until stack overflow.
    fn new_self_referential_qcow(path: &Path) -> Result<()> {
        let header =
            QcowHeader::create_for_size_and_path(3, 0x10_0000, path.to_str())?;
        let disk_file = AlignedFile::new(
            File::create(path).expect("Failed to create image file."),
            false,
        );
        header.write_to(&disk_file)?;
        Ok(())
    }

    #[test]
    fn max_nesting_backing() {
        let test_dir = TempDir::new_with_prefix("/tmp/ch").unwrap();
        let img_path = test_dir.as_path().join("test.img");

        new_self_referential_qcow(img_path.as_path()).unwrap();

        let err = QcowDisk::new(
            File::open(img_path.as_path())
                .expect("Failed to open qcow image file"),
            false,
            true,
            true,
            false,
        )
        .expect_err(
            "Opening qcow file with itself as backing file should fail.",
        );

        // This type of error is complex. For comparing easily, we can check if
        // it contains the type name after formatting.
        assert!(
            format!("{err:?}")
                .contains(&format!("{:?}", Error::MaxNestingDepthExceeded))
        );
        // This should recursively call the function MAX_NESTING_DEPTH times
        // before throwing the error, so `BackingFileOpen` should appear
        // that many times.
        assert_eq!(
            format!("{err:?}")
                .matches("BackingFileOpen")
                .collect::<Vec<_>>()
                .len() as u32,
            MAX_NESTING_DEPTH,
        );
    }

    #[test]
    fn invalid_magic() {
        let invalid_header = vec![0x51u8, 0x46, 0x4a, 0xfb];
        try_open_header(&invalid_header).expect_err("Invalid header worked.");
    }

    #[test]
    fn invalid_refcount_order() {
        let mut header = valid_header_v3();
        patch_u32(&mut header, header_field::REFCOUNT_ORDER, 7);
        try_open_header(&header).expect_err("Invalid refcount order worked.");
    }

    #[test]
    fn invalid_cluster_bits() {
        let mut header = valid_header_v3();
        patch_u32(&mut header, header_field::CLUSTER_BITS, 3);
        try_open_header(&header).expect_err("Failed to create file.");
    }

    #[test]
    fn test_header_huge_file() {
        let header = test_huge_header();
        try_open_header(&header).expect_err("Failed to create file.");
    }

    #[test]
    fn test_header_crazy_file_size_rejected() {
        let mut header = valid_header_v3();
        patch_u64(&mut header, header_field::SIZE, 0xffff_ffff_ffff_ff1e);
        try_open_header(&header).expect_err("Failed to create file.");
    }

    #[test]
    fn test_huge_l1_table() {
        let mut header = valid_header_v3();
        patch_u32(&mut header, header_field::L1_SIZE, 0x1200_0100);
        try_open_header(&header).expect_err("Failed to create file.");
    }

    #[test]
    fn test_header_1_tb_file_min_cluster() {
        let mut header = test_huge_header();
        patch_u64(&mut header, header_field::SIZE, 1 << 40);
        // 1 TB with the min cluster size makes the arrays too big, it should
        // fail.
        try_open_header(&header).expect_err("Failed to create file.");
    }

    #[test]
    fn test_header_1_tb_file() {
        let mut header = test_huge_header();
        // reset to 1 TB size.
        patch_u64(&mut header, header_field::SIZE, 1 << 40);
        // set cluster_bits
        patch_u32(&mut header, header_field::CLUSTER_BITS, 16);
        patch_u32(&mut header, header_field::L1_SIZE, 2048);
        let disk = try_open_header(&header).expect("Failed to create file.");
        // Write a sentinel value near the end of the virtual disk.
        let value = 0x0000_0040_3f00_ffffu64;
        disk.write_all_at(0x100_0000_0000 - 8, &value.to_le_bytes());
    }

    #[test]
    fn test_header_huge_num_refcounts() {
        let mut header = valid_header_v3();
        patch_u32(
            &mut header,
            header_field::REFCOUNT_TABLE_CLUSTERS,
            0x200_e8ff,
        );
        try_open_header(&header)
            .expect_err("Created disk with crazy refcount clusters");
    }

    #[test]
    fn test_header_huge_refcount_offset() {
        let mut header = valid_header_v3();
        patch_u64(
            &mut header,
            header_field::REFCOUNT_TABLE_OFFSET,
            0x900_0000_0200,
        );
        try_open_header(&header)
            .expect_err("Created disk with crazy refcount offset");
    }

    #[test]
    fn test_l2_entry_zero_flag() {
        let empty_entry: u64 = 0;
        let standard_entry: u64 = 0x1000;
        let zero_flag_entry: u64 = 0x1000 | ZERO_FLAG;
        let compressed_entry: u64 = util::COMPRESSED_FLAG;
        let compressed_entry_with_low_bit: u64 =
            util::COMPRESSED_FLAG | ZERO_FLAG;

        assert!(util::l2_entry_is_empty(empty_entry));
        assert!(!util::l2_entry_is_empty(standard_entry));

        assert!(!util::l2_entry_is_compressed(standard_entry));
        assert!(util::l2_entry_is_compressed(compressed_entry));
        assert!(util::l2_entry_is_compressed(compressed_entry_with_low_bit));

        assert!(!util::l2_entry_is_zero(standard_entry));
        assert!(util::l2_entry_is_zero(zero_flag_entry));
        assert!(util::l2_entry_is_zero(compressed_entry_with_low_bit));

        // Note: l2_entry_is_zero() only checks bit 0, so compressed entries
        // must be checked before interpreting bit 0 as a zero flag.
    }

    #[test]
    fn rebuild_refcounts() {
        // A v3 header where the first refblock pointer is zero forces the
        // refcount rebuild path inside parse_qcow.
        let header = valid_header_v3();
        let disk = try_open_header(&header)
            .expect("Failed to open and rebuild refcounts");
        // After rebuild the first cluster (header) must have refcount > 0.
        let refcount = disk.metadata().cluster_refcount(0).unwrap();
        assert!(refcount > 0, "header cluster refcount should be set");
    }

    #[test]
    fn rebuild_refcounts_sets_dirty_and_preserves_compatible_features() {
        let cluster_size = 1u64 << 16;
        let mut header =
            QcowHeader::create_for_size_and_path(3, cluster_size, None)
                .unwrap();
        // Lazy refcounts and an unknown compatible feature.
        header.compatible_features = 1 | (1 << 42);
        let image = TestImage::from_header(&header);
        let mut raw = image.qcow_raw(cluster_size, 16);
        super::rebuild_refcounts(&mut raw, header.clone()).unwrap();
        let updated = QcowHeader::new(raw.file()).unwrap();
        assert_eq!(updated.compatible_features, header.compatible_features);
        assert_eq!(
            updated.incompatible_features,
            IncompatFeatures::DIRTY.bits()
        );
    }

    #[test]
    fn rebuild_refcounts_covers_new_refblocks() {
        let cluster_size = 512;
        // Header, L1 table and refcount table occupy exactly 256 clusters.
        // The first refblock is therefore outside its own coverage.
        let temp = QcowTempDisk::new_with_cluster_bits(
            829000 * cluster_size,
            None,
            false,
            true,
            false,
            9,
        )
        .unwrap();
        let header = temp.disk().metadata().header();
        let file = AlignedFile::new(temp.as_file().try_clone().unwrap(), false);
        let mut raw = QcowRawFile::from(file, cluster_size, 16).unwrap();
        let refblocks = raw
            .read_pointer_table(header.refcount_table_offset, 2, None)
            .unwrap();
        assert_eq!(refblocks, [256 * cluster_size, 257 * cluster_size]);
        for addr in refblocks {
            assert_eq!(
                temp.disk().metadata().cluster_refcount(addr).unwrap(),
                1
            );
        }
    }

    #[test]
    fn rebuild_refcounts_can_use_the_full_declared_table() {
        let cluster_size = 512;
        let header = QcowHeader::create_for_size_path_and_cluster_bits(
            3,
            cluster_size,
            None,
            9,
        )
        .unwrap();
        assert_eq!(header.refcount_table_clusters, 1);
        let image = TestImage::from_header(&header);
        // All 64 refblocks fit in holes within the existing coverage.
        image.as_file().set_len(64 * 256 * cluster_size).unwrap();
        let mut raw = image.qcow_raw(cluster_size, 16);
        super::rebuild_refcounts(&mut raw, header.clone()).unwrap();
        let refblocks = raw
            .read_pointer_table(header.refcount_table_offset, 64, None)
            .unwrap();
        assert!(refblocks.iter().all(|&addr| addr != 0));
    }

    #[test]
    fn rebuild_refcounts_for_compressed_clusters() {
        let cluster_size = 1u64 << 16;
        let header =
            QcowHeader::create_for_size_and_path(3, 2 * cluster_size, None)
                .unwrap();
        let image = TestImage::from_header(&header);
        image.as_file().set_len(8 * cluster_size).unwrap();
        let mut raw = image.qcow_raw(cluster_size, 16);
        raw.write_pointer_table_direct(
            header.l1_table_offset,
            [4 * cluster_size].iter(),
        )
        .unwrap();
        // One unaligned extent and one spanning two host clusters.
        let entries = [
            compressed_l2_entry(5 * cluster_size + 1, 512, header.cluster_bits),
            compressed_l2_entry(
                7 * cluster_size - 512,
                5 * 512,
                header.cluster_bits,
            ),
        ];
        raw.write_pointer_table_direct(4 * cluster_size, entries.iter())
            .unwrap();
        let refcount_table_offset = header.refcount_table_offset;
        super::rebuild_refcounts(&mut raw, header).unwrap();
        let refblock = raw
            .read_pointer_table(refcount_table_offset, 1, None)
            .unwrap()[0];
        let counts = raw.read_refcount_block(refblock).unwrap();
        assert_eq!(&counts[..8], &[1; 8]);
        assert!(counts[8..].iter().all(|&count| count == 0));
    }

    #[test]
    fn rebuild_rejects_invalid_cluster_references() {
        let cluster_size = 1u64 << 16;
        let header =
            QcowHeader::create_for_size_and_path(3, cluster_size, None)
                .unwrap();
        for entry in [
            compressed_l2_entry(512, 512, header.cluster_bits),
            util::l2_entry_make_std(100 * cluster_size),
        ] {
            let image = TestImage::from_header(&header);
            image.as_file().set_len(8 * cluster_size).unwrap();
            let mut raw = image.qcow_raw(cluster_size, 16);
            raw.write_pointer_table_direct(
                header.l1_table_offset,
                [4 * cluster_size].iter(),
            )
            .unwrap();
            raw.write_pointer_table_direct(4 * cluster_size, [entry].iter())
                .unwrap();
            let before = image.snapshot();

            let err =
                super::rebuild_refcounts(&mut raw, header.clone()).unwrap_err();
            assert_eq!(err.kind(), BlockErrorKind::CorruptImage);
            assert_matches!(
                err.source().unwrap().downcast_ref::<Error>(),
                Some(Error::InvalidOffset(_) | Error::InvalidClusterIndex)
            );
            before.assert_unchanged(&image);
        }
    }

    #[test]
    fn rebuild_refcounts_preserves_packed_tail() {
        let cluster_size = 512u64;
        for order in 0..=2 {
            let mut header = QcowHeader::create_for_size_path_and_cluster_bits(
                3,
                4 * cluster_size,
                None,
                9,
            )
            .unwrap();
            header.refcount_order = order;
            let image = TestImage::from_header(&header);
            image.as_file().set_len(9 * cluster_size).unwrap();
            let mut raw = image.qcow_raw(cluster_size, 1 << order);
            raw.write_pointer_table_direct(
                header.l1_table_offset,
                [4 * cluster_size].iter(),
            )
            .unwrap();
            let entries = [5, 6, 7, 8]
                .map(|index| util::l2_entry_make_std(index * cluster_size));
            raw.write_pointer_table_direct(4 * cluster_size, entries.iter())
                .unwrap();
            let refcount_table_offset = header.refcount_table_offset;
            super::rebuild_refcounts(&mut raw, header).unwrap();
            let refblock = raw
                .read_pointer_table(refcount_table_offset, 1, None)
                .unwrap()[0];
            let counts = raw.read_refcount_block(refblock).unwrap();
            assert_eq!(&counts[..9], &[1; 9], "order={order}");
            assert!(counts[9..].iter().all(|&count| count == 0));
        }
    }

    #[test]
    fn clean_images_do_not_rebuild_refcounts() {
        let cluster_size = 512u64;
        for (order, compatible_features) in [
            (0, 0),
            (1, 0),
            (2, 0),
            (3, 0),
            (4, 0),
            (5, 0),
            (6, 0),
            (4, 1), // Clean image with lazy refcounts.
        ] {
            let mut header = QcowHeader::create_for_size_path_and_cluster_bits(
                3,
                cluster_size,
                None,
                9,
            )
            .unwrap();
            header.refcount_order = order;
            header.compatible_features = compatible_features;
            let temp = TestImage::from_header(&header);
            write_u64_at(
                temp.as_file(),
                header.refcount_table_offset,
                4 * cluster_size,
            );
            let refcount_bits = 1 << order;
            let mut raw = temp.qcow_raw(cluster_size, refcount_bits);
            let mut counts =
                vec![0; (cluster_size * 8 / refcount_bits) as usize];
            for index in [0, 1, 2, 4] {
                counts[index] = 1;
            }
            raw.write_refcount_block(4 * cluster_size, &counts).unwrap();

            let _disk = temp.open().unwrap();
            // A needless rebuild would move the refblock into free cluster 3.
            assert_eq!(
                raw.read_pointer_table(header.refcount_table_offset, 1, None)
                    .unwrap()[0],
                4 * cluster_size,
                "order={order}, compatible_features={compatible_features}"
            );
        }
    }

    /// Test all valid refcount orders (0-6) can be opened.
    #[test]
    fn refcount_all_orders() {
        for order in 0..=6u8 {
            let mut header = valid_header_v3();
            patch_u32(
                &mut header,
                header_field::REFCOUNT_ORDER,
                u32::from(order),
            );
            try_open_header(&header).expect("refcount order should work");
        }
    }

    /// Test write/read roundtrip for all refcount orders.
    #[test]
    fn refcount_all_orders_write_read() {
        for order in 0..=6u8 {
            let mut header = valid_header_v3();
            patch_u32(
                &mut header,
                header_field::REFCOUNT_ORDER,
                u32::from(order),
            );
            let disk = try_open_header(&header).unwrap();
            let test_data = b"test data for refcount";

            disk.write_all_at(0, test_data);
            assert_eq!(&disk.read_all_at(0, test_data.len()), test_data);

            // Write to another cluster
            disk.write_all_at(0x10000, test_data);
            assert_eq!(&disk.read_all_at(0x10000, test_data.len()), test_data);
        }
    }

    /// Test overwrite and multi-cluster allocation for all refcount orders.
    #[test]
    fn refcount_all_orders_overwrite() {
        for order in 0..=6u8 {
            let mut header = valid_header_v3();
            patch_u32(
                &mut header,
                header_field::REFCOUNT_ORDER,
                u32::from(order),
            );
            let disk = try_open_header(&header).unwrap();

            // Write then overwrite at offset 0.
            disk.write_all_at(0, b"initial data here!!!");
            let new_data = b"overwritten data!!!!";
            disk.write_all_at(0, new_data);
            assert_eq!(&disk.read_all_at(0, new_data.len()), new_data);

            // Allocate multiple clusters
            let cluster_size = 0x10000u64;
            for i in 1..4u64 {
                disk.write_all_at(i * cluster_size, b"cluster data");
            }
            for i in 1..4u64 {
                assert_eq!(
                    &disk.read_all_at(i * cluster_size, 12),
                    b"cluster data"
                );
            }
        }
    }

    /// Test L2 cache eviction for all refcount orders.
    #[test]
    fn refcount_all_orders_l2_eviction() {
        for order in 0..=6u8 {
            let mut header = valid_header_v3();
            patch_u32(
                &mut header,
                header_field::REFCOUNT_ORDER,
                u32::from(order),
            );
            let disk = try_open_header(&header).unwrap();

            // L2 cache has 100 entries. Write to >100 regions to force
            // eviction.
            let cluster_size = 0x10000u64;
            let l2_coverage = cluster_size * (cluster_size / 8);

            for i in 0..110u64 {
                disk.write_all_at(i * l2_coverage, b"eviction test");
            }

            // Verify evicted regions can be re-read
            for i in [0u64, 1, 50, 100, 109] {
                assert_eq!(
                    &disk.read_all_at(i * l2_coverage, 13),
                    b"eviction test"
                );
            }
        }
    }

    /// Test sub-byte refcount read/write roundtrip with max values.
    #[test]
    fn refcount_subbyte_max_values() {
        for (bits, max_val) in [(1u64, 1u64), (2, 3), (4, 15)] {
            let cluster_size = 0x10000u64;
            let image = TestImage::from_bytes(&[], cluster_size * 2);
            let mut qcow_raw = image.qcow_raw(cluster_size, bits);

            let entries = (cluster_size * 8 / bits) as usize;
            let mut table: Vec<u64> =
                (0..entries as u64).map(|i| i % (max_val + 1)).collect();
            table[0] = max_val;
            table[entries - 1] = max_val;

            qcow_raw.write_refcount_block(cluster_size, &table).unwrap();
            let read_table =
                qcow_raw.read_refcount_block(cluster_size).unwrap();

            assert_eq!(read_table.len(), entries);
            for (i, (&written, &read)) in
                table.iter().zip(read_table.iter()).enumerate()
            {
                assert_eq!(
                    read,
                    written & max_val,
                    "{bits}-bit entry {i} mismatch"
                );
            }
        }
    }

    /// Test byte-aligned refcounts with max values.
    #[test]
    fn refcount_byte_aligned_large_values() {
        for (bits, test_val) in [
            (8u64, 0xFFu64),
            (16, 0xFFFFu64),
            (32, 0xFFFF_FFFFu64),
            (64, u64::MAX),
        ] {
            let cluster_size = 0x10000u64;
            let image = TestImage::from_bytes(&[], cluster_size * 2);
            let mut qcow_raw = image.qcow_raw(cluster_size, bits);

            let entries = (cluster_size * 8 / bits) as usize;
            let mut table: Vec<u64> = vec![0; entries];
            table[0] = test_val;
            table[1] = 1;
            table[entries - 1] = test_val;

            qcow_raw.write_refcount_block(cluster_size, &table).unwrap();
            let read_table =
                qcow_raw.read_refcount_block(cluster_size).unwrap();

            assert_eq!(read_table[0], test_val);
            assert_eq!(read_table[1], 1);
            assert_eq!(read_table[entries - 1], test_val);
        }
    }

    /// Test RefcountOverflow error when exceeding max refcount value.
    #[test]
    fn refcount_overflow_returns_error() {
        use super::metadata::ClusterOffsets;
        use super::metadata::MetadataLayout;
        use super::refcount::Error as RefcountError;

        let header = QcowHeader::create_for_size_and_path(3, 0, None).unwrap();
        let l2_offsets = ClusterOffsets::default();
        let layout = MetadataLayout::new(&header, &l2_offsets);

        for (refcount_bits, max_val) in [(1u64, 1u64), (2, 3), (4, 15)] {
            let cluster_size = 0x10000u64;
            let refcount_block_entries = cluster_size * 8 / refcount_bits;
            let image = TestImage::from_bytes(&[], cluster_size * 3);
            let mut qcow_raw = image.qcow_raw(cluster_size, refcount_bits);

            // Set up refcount table pointing to refcount block
            let refcount_table_offset = cluster_size;
            qcow_raw
                .file_mut()
                .write_all_at(
                    &(cluster_size * 2).to_be_bytes(),
                    refcount_table_offset,
                )
                .unwrap();

            let zeros = vec![0u64; refcount_block_entries as usize];
            qcow_raw
                .write_refcount_block(cluster_size * 2, &zeros)
                .unwrap();

            let mut refcount = RefCount::new(
                &mut qcow_raw,
                refcount_table_offset,
                1,
                refcount_block_entries,
                cluster_size,
                refcount_bits,
            )
            .unwrap();

            // Overflow should fail
            let result = refcount.set_cluster_refcount(
                &mut qcow_raw,
                0,
                max_val + 1,
                None,
                layout,
            );
            assert_matches!(
                result,
                Err(RefcountError::RefcountOverflow { .. }),
                "{refcount_bits}-bit: expected overflow error"
            );

            // Max value should not overflow
            let result = refcount.set_cluster_refcount(
                &mut qcow_raw,
                0,
                max_val,
                None,
                layout,
            );
            assert!(
                !matches!(result, Err(RefcountError::RefcountOverflow { .. })),
                "{refcount_bits}-bit: max value should not overflow"
            );
        }
    }

    // Helper to create a v3 header with specific incompatible feature bits set
    fn header_v3_with_incompat_features(features: u64) -> Vec<u8> {
        let mut header = valid_header_v3();
        patch_u64(&mut header, header_field::INCOMPATIBLE_FEATURES, features);
        header
    }

    // Helper to create a v3 header with specific autoclear feature bits set
    fn header_v3_with_autoclear_features(features: u64) -> Vec<u8> {
        let mut header = valid_header_v3();
        patch_u64(&mut header, header_field::AUTOCLEAR_FEATURES, features);
        header
    }

    #[test]
    fn accept_incompat_dirty_bit() {
        let header = header_v3_with_incompat_features(1 << 0);
        let result = try_open_header(&header);
        assert!(
            result.is_ok(),
            "Expected dirty bit to be accepted, got: {result:?}"
        );
    }

    fn image_with_internal_snapshots(nb_snapshots: u32) -> TestImage {
        let tf = TestImage::new(0x1_0000);
        tf.as_file()
            .write_all_at(
                &nb_snapshots.to_be_bytes(),
                header_field::NB_SNAPSHOTS as u64,
            )
            .unwrap();
        tf
    }

    #[test]
    fn internal_snapshots_rejected_for_writable_open() {
        let tf = image_with_internal_snapshots(1);
        let err = tf.open().unwrap_err();
        assert_eq!(err.kind(), BlockErrorKind::UnsupportedFeature, "{err}");
    }

    #[test]
    fn internal_snapshots_allowed_readonly() {
        let tf = image_with_internal_snapshots(1);
        tf.open_with(DiskOptions {
            read_only: true,
            ..Default::default()
        })
        .unwrap();
    }

    #[test]
    fn no_snapshots_still_open_writable() {
        let tf = image_with_internal_snapshots(0);
        tf.open().unwrap();
    }

    #[test]
    fn reject_unsupported_incompat_external_data_bit() {
        // Bit 2: external data file
        let header = header_v3_with_incompat_features(1 << 2);
        let err = try_open_header(&header).unwrap_err();
        assert_matches!(err.kind(), BlockErrorKind::UnsupportedFeature);
        let source = StdError::source(&err).unwrap();
        let qcow_err = source.downcast_ref::<Error>().unwrap();
        assert_matches!(
            qcow_err,
            Error::UnsupportedFeature(v) if v.to_string().contains("external"),
            "Expected UnsupportedFeature error mentioning external, got: {err:?}"
        );
    }

    #[test]
    fn reject_unsupported_incompat_extended_l2_bit() {
        // Bit 4: extended L2 entries
        let header = header_v3_with_incompat_features(1 << 4);
        let err = try_open_header(&header).unwrap_err();
        assert_matches!(err.kind(), BlockErrorKind::UnsupportedFeature);
        let source = StdError::source(&err).unwrap();
        let qcow_err = source.downcast_ref::<Error>().unwrap();
        assert_matches!(
            qcow_err,
            Error::UnsupportedFeature(v) if v.to_string().contains("extended"),
            "Expected UnsupportedFeature error mentioning extended, got: {err:?}"
        );
    }

    #[test]
    fn reject_multiple_unsupported_incompat_bits() {
        // Multiple unsupported bits: external data (2) + extended L2 (4)
        let header = header_v3_with_incompat_features((1 << 2) | (1 << 4));
        let err = try_open_header(&header).unwrap_err();
        assert_matches!(err.kind(), BlockErrorKind::UnsupportedFeature);
    }

    #[test]
    fn reject_unknown_incompat_bit() {
        // Unknown bit 5 (not defined in spec)
        let header = header_v3_with_incompat_features(1 << 5);
        let err = try_open_header(&header).unwrap_err();
        assert_matches!(err.kind(), BlockErrorKind::UnsupportedFeature);
        let source = StdError::source(&err).unwrap();
        let qcow_err = source.downcast_ref::<Error>().unwrap();
        assert_matches!(
            qcow_err,
            Error::UnsupportedFeature(v) if v.to_string().contains("unknown"),
            "Expected UnsupportedFeature error mentioning unknown, got: {err:?}"
        );
    }

    /// Reads the incompatible_features u64 at its v3 offset from a file.
    fn read_incompat_features(path: &Path) -> u64 {
        let file = OpenOptions::new().read(true).open(path).unwrap();
        let mut buf = [0u8; 8];
        file.read_exact_at(&mut buf, V2_BARE_HEADER_SIZE as u64)
            .unwrap();
        u64::from_be_bytes(buf)
    }

    /// Reads the autoclear_features u64 at its v3 offset from a file.
    fn read_autoclear_features(path: &Path) -> u64 {
        let file = OpenOptions::new().read(true).open(path).unwrap();
        let mut buf = [0u8; 8];
        file.read_exact_at(&mut buf, header_field::AUTOCLEAR_FEATURES as u64)
            .unwrap();
        u64::from_be_bytes(buf)
    }

    #[test]
    fn dirty_bit_set_on_open_cleared_on_close_v3() {
        // Test that the dirty bit is set when a v3 image is opened and cleared
        // when it's closed
        let temp = image_with_header(&valid_header_v3());
        let path = temp.as_path().to_owned();

        assert_eq!(
            read_incompat_features(&path) & IncompatFeatures::DIRTY.bits(),
            0,
            "Dirty bit should not be set initially"
        );

        let disk = temp.open().unwrap();

        assert_ne!(
            read_incompat_features(&path) & IncompatFeatures::DIRTY.bits(),
            0,
            "Dirty bit should be set while file is open"
        );

        drop(disk);

        assert_eq!(
            read_incompat_features(&path) & IncompatFeatures::DIRTY.bits(),
            0,
            "Dirty bit should be cleared after close"
        );
    }

    #[test]
    fn dirty_bit_not_set_for_readonly_v3() {
        // Test that read-only v3 files don't set the dirty bit (e.g., backing
        // files)
        let temp = image_with_header(&valid_header_v3());
        let temp_path = temp.as_path().to_owned();

        // Opening as a QcowDisk should not set the dirty bit for read-only
        // files.
        let _disk = temp
            .open_with(DiskOptions {
                read_only: true,
                ..Default::default()
            })
            .unwrap();

        assert_eq!(
            read_incompat_features(&temp_path) & IncompatFeatures::DIRTY.bits(),
            0,
            "Dirty bit should not be written for read-only files"
        );
    }

    #[test]
    fn autoclear_features_cleared_on_open() {
        let temp = image_with_header(&header_v3_with_autoclear_features(
            0xFFFF_FFFF_FFFF_FFFF,
        ));
        let path = temp.as_path().to_owned();

        assert_eq!(
            read_autoclear_features(&path),
            0xFFFF_FFFF_FFFF_FFFF,
            "Autoclear features should be set initially"
        );

        {
            let _disk = temp.open().unwrap();
        }

        assert_eq!(
            read_autoclear_features(&path),
            0,
            "Autoclear features should be cleared after open for write"
        );
    }

    #[test]
    fn autoclear_features_not_cleared_for_readonly() {
        let temp = image_with_header(&header_v3_with_autoclear_features(
            0xFFFF_FFFF_FFFF_FFFF,
        ));
        let path = temp.as_path().to_owned();

        let _disk = temp
            .open_with(DiskOptions {
                read_only: true,
                ..Default::default()
            })
            .unwrap();
        drop(_disk);

        assert_eq!(
            read_autoclear_features(&path),
            0xFFFF_FFFF_FFFF_FFFF,
            "Autoclear features should NOT be cleared for read-only files"
        );
    }

    #[test]
    fn autoclear_features_v2_ignored() {
        let temp = image_with_header(&valid_header_v2());
        let disk = temp.open().unwrap();
        let header = disk.metadata().header();
        assert_eq!(header.version, 2);
        assert_eq!(header.autoclear_features, 0);
    }

    #[test]
    fn corrupt_image_rejected_for_write() {
        let image = image_with_header(&valid_header_v3());
        assert!(!check_corrupt_flag(image.as_file()));
        set_corrupt_flag(image.as_file(), true);
        assert!(check_corrupt_flag(image.as_file()));

        let err = image.open().unwrap_err();
        assert_matches!(
            err.kind(),
            BlockErrorKind::CorruptImage,
            "Expected CorruptImage error, got: {err:?}"
        );
    }

    #[test]
    fn corrupt_image_allowed_readonly() {
        let image = image_with_header(&valid_header_v3());
        set_corrupt_flag(image.as_file(), true);
        assert!(check_corrupt_flag(image.as_file()));

        let disk = image
            .open_with(DiskOptions {
                read_only: true,
                ..Default::default()
            })
            .expect("Corrupt image should be openable read-only");

        assert!(
            disk.metadata().header().is_corrupt(),
            "Corrupt bit should be set"
        );
        drop(disk);
        assert!(check_corrupt_flag(image.as_file()));
    }

    #[test]
    fn rebuild_refcounts_is_bounded_by_the_file() {
        use std::fs;
        use std::os::unix::fs::FileExt;

        let temp =
            QcowTempDisk::new(1 << 40, None, false, true, false).unwrap();
        let path = temp.path().to_owned();
        let file = temp.into_tempfile();
        let header = QcowHeader::new(&AlignedFile::new(
            file.as_file().try_clone().unwrap(),
            false,
        ))
        .unwrap();

        // Clearing the first refcount table entry forces the rebuild on open.
        file.as_file()
            .write_all_at(&[0u8; 8], header.refcount_table_offset)
            .unwrap();
        drop(
            QcowDisk::new(
                file.as_file().try_clone().unwrap(),
                false,
                false,
                true,
                false,
            )
            .unwrap(),
        );

        let len = fs::metadata(&path).unwrap().len();
        assert!(
            len < 8 << 20,
            "a one terabyte claim over a small file produced a {len} byte image"
        );
    }

    // Peak resident set size of this process, in bytes.
    fn peak_rss() -> u64 {
        use std::fs::read_to_string;

        let status = read_to_string("/proc/self/status").unwrap();
        let line = status
            .lines()
            .find(|l| l.starts_with("VmHWM:"))
            .expect("VmHWM");
        let kb: u64 = line
            .split_whitespace()
            .nth(1)
            .and_then(|v| v.parse().ok())
            .expect("VmHWM value");
        kb * 1024
    }

    #[test]
    fn rebuild_refcounts_does_not_materialise_the_declared_table() {
        use std::os::unix::fs::FileExt;
        use std::time::Instant;

        let temp =
            QcowTempDisk::new(1 << 40, None, false, true, false).unwrap();
        let file = temp.into_tempfile();
        let header = QcowHeader::new(&AlignedFile::new(
            file.as_file().try_clone().unwrap(),
            false,
        ))
        .unwrap();

        // Declare a refcount table of 0xffffff clusters: 1 TiB of table
        // entries, none of which the file holds. Building that table in
        // memory before writing it is a 1 TiB allocation.
        file.as_file()
            .write_all_at(
                &0x00ff_ffffu32.to_be_bytes(),
                header_field::REFCOUNT_TABLE_CLUSTERS as u64,
            )
            .unwrap();
        // Clearing the first refcount table entry forces the rebuild on open.
        file.as_file()
            .write_all_at(&[0u8; 8], header.refcount_table_offset)
            .unwrap();

        let rss_before = peak_rss();
        let start = Instant::now();
        // The image is rejected for the oversized table once the rebuild is
        // done; what matters is that getting there is cheap.
        let _ = QcowDisk::new(
            file.as_file().try_clone().unwrap(),
            false,
            false,
            true,
            false,
        );
        let elapsed = start.elapsed();
        let growth = peak_rss().saturating_sub(rss_before);

        assert!(
            growth < 512 << 20,
            "opening an image declaring a 1 TiB refcount table grew the peak RSS by {growth} bytes"
        );
        assert!(
            elapsed.as_secs() < 10,
            "opening an image declaring a 1 TiB refcount table took {elapsed:?}"
        );
    }

    // A one-cluster refcount table of 512-byte clusters covers 8 MiB and the
    // file is 16 MiB. L1 entry 0 points past the end of the file, so reading
    // the L1 table first fails with an I/O error.
    #[test]
    fn rebuild_refcounts_rejects_a_file_the_declared_table_cannot_cover() {
        use std::os::unix::fs::FileExt;

        let mut header = valid_header_v3();
        patch_u32(&mut header, header_field::CLUSTER_BITS, 9);
        patch_u64(&mut header, header_field::SIZE, 64 << 20);
        patch_u32(&mut header, header_field::L1_SIZE, 2048);
        patch_u64(&mut header, header_field::L1_TABLE_OFFSET, 0x400);
        patch_u64(&mut header, header_field::REFCOUNT_TABLE_OFFSET, 0x200);
        patch_u32(&mut header, header_field::REFCOUNT_TABLE_CLUSTERS, 1);
        let temp = TempFile::new().unwrap();
        let file = temp.as_file();
        file.write_all_at(&header, 0).unwrap();
        file.write_all_at(&(1u64 << 40).to_be_bytes(), 0x400)
            .unwrap();
        file.set_len(16 << 20).unwrap();

        let err = QcowDisk::new(
            file.try_clone().unwrap(),
            false,
            false,
            true,
            false,
        )
        .expect_err(
            "a file larger than the refcount table covers must be rejected",
        );
        assert_matches!(err.kind(), BlockErrorKind::CorruptImage, "{err:?}");
    }

    #[test]
    fn rebuild_refcounts_zeroes_the_declared_table_tail() {
        use std::os::unix::fs::FileExt;

        let temp =
            QcowTempDisk::new(64 << 30, None, false, true, false).unwrap();
        let file = temp.into_tempfile();
        let header = QcowHeader::new(&AlignedFile::new(
            file.as_file().try_clone().unwrap(),
            false,
        ))
        .unwrap();
        let cluster_size = 1u64 << header.cluster_bits;
        let table_entries = u64::from(header.refcount_table_clusters)
            * cluster_size
            / size_of::<u64>() as u64;
        assert!(table_entries > 128, "table too small to have a tail");

        // Seed stale pointers well past anything the rebuild will produce,
        // then clear the first entry to force the rebuild on open.
        for i in 64..128u64 {
            let stale = 0xdead_beef_0000u64 + i * 512;
            file.as_file()
                .write_all_at(
                    &stale.to_be_bytes(),
                    header.refcount_table_offset + i * size_of::<u64>() as u64,
                )
                .unwrap();
        }
        file.as_file()
            .write_all_at(&[0u8; 8], header.refcount_table_offset)
            .unwrap();

        drop(
            QcowDisk::new(
                file.as_file().try_clone().unwrap(),
                false,
                false,
                true,
                false,
            )
            .unwrap(),
        );

        let mut table =
            vec![0u8; (table_entries * size_of::<u64>() as u64) as usize];
        file.as_file()
            .read_exact_at(&mut table, header.refcount_table_offset)
            .unwrap();
        let entries: Vec<u64> = table
            .as_chunks::<{ size_of::<u64>() }>()
            .0
            .iter()
            .map(|c| u64::from_be_bytes(*c))
            .collect();
        assert_ne!(entries[0], 0, "the rebuild left no refblock at entry 0");
        for (i, entry) in entries.iter().enumerate().skip(1) {
            assert_eq!(
                *entry, 0,
                "declared refcount table entry {i} survived the rebuild as {entry:#x}"
            );
        }
    }

    #[test]
    fn resize_grow_within_l1() {
        use crate::disk_file::DiskSize;
        use crate::disk_file::Resizable;

        let temp =
            QcowTempDisk::new(0x10_0000, None, false, true, false).unwrap();
        let mut disk = QcowDisk::new(
            temp.as_file().try_clone().unwrap(),
            false,
            false,
            true,
            false,
        )
        .unwrap();

        let original_size = disk.logical_size().unwrap();
        assert_eq!(original_size, 0x10_0000);

        disk.resize(original_size)
            .expect("Resize to same size should succeed");
        assert_eq!(disk.logical_size().unwrap(), original_size);
    }

    #[test]
    fn resize_grow_with_l1_growth() {
        use crate::disk_file::DiskSize;
        use crate::disk_file::Resizable;

        let initial_size = 1024 * 1024; // 1 MB
        let new_size = 600 * 1024 * 1024; // 600 MB

        let temp =
            QcowTempDisk::new(initial_size, None, false, true, false).unwrap();
        let mut disk = QcowDisk::new(
            temp.as_file().try_clone().unwrap(),
            false,
            false,
            true,
            false,
        )
        .unwrap();

        let original_l1_size = disk.metadata().header().l1_size;
        assert_eq!(disk.logical_size().unwrap(), initial_size);

        let test_data = b"Hello, QCOW resize test!";
        disk.write_all_at(0, test_data);

        disk.resize(new_size).expect("Resize should succeed");
        assert_eq!(disk.logical_size().unwrap(), new_size);

        let new_l1_size = disk.metadata().header().l1_size;
        assert!(new_l1_size > original_l1_size);

        // Verify original data is still intact
        assert_eq!(&disk.read_all_at(0, test_data.len()), test_data);

        let new_offset = new_size - 0x10000; // 64KB before end
        let new_data = b"Data at new end!";
        disk.write_all_at(new_offset, new_data);
        assert_eq!(&disk.read_all_at(new_offset, new_data.len()), new_data);
    }

    #[test]
    fn resize_shrink_fails() {
        use crate::async_io::DiskFileError;
        use crate::disk_file::DiskSize;
        use crate::disk_file::Resizable;

        let temp =
            QcowTempDisk::new(0x10_0000, None, false, true, false).unwrap();
        let mut disk = QcowDisk::new(
            temp.as_file().try_clone().unwrap(),
            false,
            false,
            true,
            false,
        )
        .unwrap();

        let original_size = disk.logical_size().unwrap();
        let smaller_size = original_size / 2;

        let err = disk.resize(smaller_size).unwrap_err();
        let inner = err
            .source_ref()
            .and_then(|s| s.downcast_ref::<DiskFileError>())
            .expect("expected DiskFileError source");
        assert_matches!(
            inner,
            DiskFileError::ResizeError(io_err) if io_err.to_string().contains("shrinking"),
            "expected ResizeError describing shrink, got {inner:?}"
        );
        assert_eq!(disk.logical_size().unwrap(), original_size);
    }

    #[test]
    fn resize_with_backing_file_fails() {
        use crate::disk_file::DiskSize;
        use crate::disk_file::Resizable;

        let backing_size = 1024 * 1024;
        let backing =
            QcowTempDisk::new(backing_size, None, false, true, false).unwrap();
        let backing_path = backing.path().to_str().unwrap().to_string();

        let backing_config = BackingFileConfig {
            path: backing_path,
            format: Some(ImageType::Qcow2),
        };
        let overlay = QcowTempDisk::new(
            backing_size,
            Some(&backing_config),
            false,
            true,
            false,
        )
        .unwrap()
        .into_tempfile();

        let mut disk = QcowDisk::new(
            overlay.as_file().try_clone().unwrap(),
            false,
            true,
            true,
            false,
        )
        .unwrap();

        assert_eq!(disk.logical_size().unwrap(), backing_size);

        let err = disk.resize(backing_size * 2).unwrap_err();
        assert_matches!(err.kind(), BlockErrorKind::UnsupportedFeature);
        assert_eq!(disk.logical_size().unwrap(), backing_size);
    }
}
