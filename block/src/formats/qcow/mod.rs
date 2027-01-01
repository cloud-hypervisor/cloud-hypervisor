// Copyright 2026 The Cloud Hypervisor Authors. All rights reserved.
//
// SPDX-License-Identifier: Apache-2.0

//! QCOW2 disk image format.
//!
//! Provides [`QcowDisk`], the `DiskFile` wrapper for QCOW2 images
//! with backing file and compression support.

mod backing;
mod common;
mod decoder;
mod engine_sync;
#[cfg(feature = "io_uring")]
mod engine_uring;
mod header;
mod metadata;
mod parser;
mod qcow_raw_file;
mod refcount;
#[cfg(test)]
mod test_util;
mod util;
mod vec_cache;

use std::fs::File;
use std::os::unix::io::AsRawFd;
#[cfg(any(test, feature = "test-utils"))]
use std::path::Path;
use std::sync::Arc;
use std::{fmt, io};

pub use parser::{
    BackingFileConfig, CompressionType, Error, ImageType, IncompatFeatures, MissingFeatureError,
    QcowHeader,
};
#[cfg(any(test, feature = "test-utils"))]
use vm_memory::{Bytes, GuestAddress, GuestMemoryMmap};
#[cfg(any(test, feature = "test-utils"))]
use vmm_sys_util::tempfile::TempFile;

use self::backing::shared_backing_from;
use self::engine_sync::QcowSync;
#[cfg(feature = "io_uring")]
use self::engine_uring::QcowAsync;
use self::metadata::{BackingRead, QcowMetadata};
use self::parser::{MAX_NESTING_DEPTH, parse_qcow};
use self::qcow_raw_file::QcowRawFile;
use crate::aligned_file::AlignedFile;
#[cfg(any(test, feature = "test-utils"))]
use crate::async_io::GuestMemoryTarget;
use crate::async_io::{AsyncIo, BorrowedDiskFd, DiskFileError};
use crate::disk_file;
#[cfg(any(test, feature = "test-utils"))]
use crate::disk_file::AsyncDiskFile;
use crate::error::{BlockError, BlockErrorKind, BlockResult, ErrorOp};

/// Unified DiskFile wrapper for QCOW2 disk images.
///
/// Holds the in memory QCOW2 metadata, the data file, and an optional
/// backing file. The metadata is wrapped in an `Arc` because
/// [`QcowSync`] and [`QcowAsync`] I/O workers receive a clone when
/// they are created via [`create_async_io`](DiskFile::create_async_io).
/// The backing file is likewise shared with workers through an `Arc`.
///
/// The `sparse` flag controls whether the image advertises discard
/// support to the guest. The `use_io_uring` flag selects between the
/// [`QcowSync`] and [`QcowAsync`] I/O backends. Both are recorded at
/// construction time and propagated through [`try_clone`](DiskFile::try_clone).
pub struct QcowDisk {
    metadata: Arc<QcowMetadata>,
    backing_file: Option<Arc<dyn BackingRead>>,
    sparse: bool,
    data_raw_file: QcowRawFile,
    use_io_uring: bool,
}

impl fmt::Debug for QcowDisk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QcowDisk")
            .field("sparse", &self.sparse)
            .field("has_backing", &self.backing_file.is_some())
            .field("use_io_uring", &self.use_io_uring)
            .finish_non_exhaustive()
    }
}

impl QcowDisk {
    pub fn new(
        file: File,
        direct_io: bool,
        backing_files: bool,
        sparse: bool,
        use_io_uring: bool,
    ) -> BlockResult<Self> {
        #[cfg(not(feature = "io_uring"))]
        if use_io_uring {
            return Err(BlockError::new(
                BlockErrorKind::UnsupportedFeature,
                DiskFileError::NewAsyncIo(io::Error::other(
                    "io_uring requested but feature is not enabled",
                )),
            ));
        }

        let max_nesting_depth = if backing_files { MAX_NESTING_DEPTH } else { 0 };
        let raw_file = AlignedFile::new(file, direct_io);
        let (inner, backing_file, sparse) = parse_qcow(raw_file, max_nesting_depth, sparse)
            .map_err(|e| {
                // Without backing files, the nesting depth is 0 and any
                // backing file of the image overflows it.
                let e = if !backing_files && matches!(e.kind(), BlockErrorKind::Overflow) {
                    BlockError::new(
                        BlockErrorKind::UnsupportedFeature,
                        Error::BackingFilesDisabled,
                    )
                } else {
                    e
                };
                e.with_op(ErrorOp::Open)
            })?;
        let data_raw_file = inner.raw_file.clone();
        Ok(QcowDisk {
            metadata: Arc::new(QcowMetadata::new(inner)),
            backing_file: backing_file.map(shared_backing_from).transpose()?,
            sparse,
            data_raw_file,
            use_io_uring,
        })
    }

    /// Synchronous write convenience for tests and benchmarks.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn write_all_at(&self, offset: u64, data: &[u8]) {
        let mut async_io = self.create_async_io(1).unwrap();
        let mem =
            Arc::new(GuestMemoryMmap::<()>::from_ranges(&[(GuestAddress(0), data.len())]).unwrap());
        mem.write_slice(data, GuestAddress(0)).unwrap();
        let range = [(GuestAddress(0), data.len() as u32)];
        let target = GuestMemoryTarget::new(Arc::clone(&mem), &range).unwrap();
        async_io
            .write_from_memory(offset as libc::off_t, target, 0)
            .unwrap();
        while async_io.next_completed_request().is_some() {}
    }

    /// Synchronous read convenience for tests and benchmarks.
    #[cfg(test)]
    pub fn read_all_at(&self, offset: u64, len: usize) -> Vec<u8> {
        let mut async_io = self.create_async_io(1).unwrap();
        let mem = Arc::new(GuestMemoryMmap::<()>::from_ranges(&[(GuestAddress(0), len)]).unwrap());
        let range = [(GuestAddress(0), len as u32)];
        let target = GuestMemoryTarget::new(Arc::clone(&mem), &range).unwrap();
        async_io
            .read_to_memory(offset as libc::off_t, target, 0)
            .unwrap();
        while async_io.next_completed_request().is_some() {}
        let mut buf = vec![0u8; len];
        mem.read_slice(&mut buf, GuestAddress(0)).unwrap();
        buf
    }

    #[cfg(test)]
    fn metadata(&self) -> &QcowMetadata {
        &self.metadata
    }
}

/// Writes a fresh qcow2 layout into `file`
#[cfg(test)]
pub(crate) fn create_image(
    file: &File,
    virtual_size: u64,
    backing_config: Option<&BackingFileConfig>,
) -> BlockResult<()> {
    create_image_with_cluster_bits(
        file,
        virtual_size,
        backing_config,
        header::DEFAULT_CLUSTER_BITS,
    )
}

/// Writes a fresh qcow2 layout with an explicit cluster size into `file`
#[cfg(any(test, feature = "test-utils"))]
pub(crate) fn create_image_with_cluster_bits(
    file: &File,
    virtual_size: u64,
    backing_config: Option<&BackingFileConfig>,
    cluster_bits: u32,
) -> BlockResult<()> {
    let path = backing_config.map(|cfg| cfg.path.as_str());
    let mut header =
        QcowHeader::create_for_size_path_and_cluster_bits(3, virtual_size, path, cluster_bits)
            .map_err(|e| BlockError::new(BlockErrorKind::Io, e))?;
    if let Some(cfg) = backing_config
        && let Some(backing_file) = &mut header.backing_file
    {
        backing_file.format = cfg.format;
    }
    let raw = AlignedFile::new(
        file.try_clone()
            .map_err(|e| BlockError::new(BlockErrorKind::Io, DiskFileError::Clone(e)))?,
        false,
    );
    header
        .write_to(&raw)
        .map_err(|e| BlockError::new(BlockErrorKind::Io, e))?;
    let (inner, _backing, _sparse) = parse_qcow(raw, MAX_NESTING_DEPTH, true)?;
    // Flush dirty caches and clear the dirty bit
    QcowMetadata::new(inner).shutdown();
    Ok(())
}

/// Helper struct to create a new qcow2 image in a temporary file.
#[cfg(any(test, feature = "test-utils"))]
pub struct QcowTempDisk {
    tmp: TempFile,
    disk: QcowDisk,
}

#[cfg(any(test, feature = "test-utils"))]
impl QcowTempDisk {
    /// Creates a new qcow2 image in a temporary file with optional
    /// backing file. Flags are passed to QcowDisk::new.
    pub fn new(
        virtual_size: u64,
        backing_config: Option<&BackingFileConfig>,
        direct_io: bool,
        sparse: bool,
        use_io_uring: bool,
    ) -> BlockResult<Self> {
        Self::new_with_cluster_bits(
            virtual_size,
            backing_config,
            direct_io,
            sparse,
            use_io_uring,
            header::DEFAULT_CLUSTER_BITS,
        )
    }

    /// Creates a new qcow2 image with an explicit cluster size.
    pub fn new_with_cluster_bits(
        virtual_size: u64,
        backing_config: Option<&BackingFileConfig>,
        direct_io: bool,
        sparse: bool,
        use_io_uring: bool,
        cluster_bits: u32,
    ) -> BlockResult<Self> {
        let tmp = TempFile::new().map_err(io::Error::from)?;
        create_image_with_cluster_bits(tmp.as_file(), virtual_size, backing_config, cluster_bits)?;
        let file = tmp
            .as_file()
            .try_clone()
            .map_err(|e| BlockError::new(BlockErrorKind::Io, DiskFileError::Clone(e)))?;
        let disk = QcowDisk::new(
            file,
            direct_io,
            backing_config.is_some(),
            sparse,
            use_io_uring,
        )?;
        Ok(Self { tmp, disk })
    }

    pub fn path(&self) -> &Path {
        self.tmp.as_path()
    }

    pub fn as_file(&self) -> &File {
        self.tmp.as_file()
    }

    pub fn disk(&self) -> &QcowDisk {
        &self.disk
    }

    /// Drops the disk handle and returns the underlying TempFile.
    pub fn into_tempfile(self) -> TempFile {
        self.tmp
    }
}

impl disk_file::DiskSize for QcowDisk {
    fn logical_size(&self) -> BlockResult<u64> {
        Ok(self.metadata.virtual_size())
    }
}

impl disk_file::PhysicalSize for QcowDisk {
    fn physical_size(&self) -> BlockResult<u64> {
        Ok(self.data_raw_file.physical_size()?)
    }
}

impl disk_file::DiskFd for QcowDisk {
    fn fd(&self) -> BorrowedDiskFd<'_> {
        BorrowedDiskFd::new(self.data_raw_file.as_raw_fd())
    }
}

impl disk_file::Geometry for QcowDisk {}

impl disk_file::SparseCapable for QcowDisk {
    fn supports_sparse_operations(&self) -> bool {
        true
    }

    fn punch_hole_zeroes_data(&self) -> bool {
        true
    }
}

impl disk_file::Resizable for QcowDisk {
    fn resize(&mut self, size: u64) -> BlockResult<()> {
        if self.backing_file.is_some() {
            return Err(BlockError::new(
                BlockErrorKind::UnsupportedFeature,
                DiskFileError::ResizeError(io::Error::other(
                    "resize not supported with backing files",
                )),
            )
            .with_op(ErrorOp::Resize));
        }
        self.metadata.resize(size).map_err(|e| {
            BlockError::new(BlockErrorKind::Io, DiskFileError::ResizeError(e))
                .with_op(ErrorOp::Resize)
        })
    }
}

impl disk_file::MetadataSync for QcowDisk {
    fn sync_metadata(&self) -> BlockResult<()> {
        self.metadata
            .flush()
            .map_err(|e| BlockError::new(BlockErrorKind::Io, DiskFileError::SyncMetadata(e)))
    }
}

impl disk_file::DiskFile for QcowDisk {}

impl disk_file::AsyncDiskFile for QcowDisk {
    fn try_clone(&self) -> BlockResult<Box<dyn disk_file::AsyncDiskFile>> {
        Ok(Box::new(QcowDisk {
            metadata: Arc::clone(&self.metadata),
            backing_file: self.backing_file.as_ref().map(Arc::clone),
            sparse: self.sparse,
            data_raw_file: self.data_raw_file.clone(),
            use_io_uring: self.use_io_uring,
        }))
    }

    fn create_async_io(&self, ring_depth: u32) -> BlockResult<Box<dyn AsyncIo>> {
        if self.use_io_uring {
            #[cfg(feature = "io_uring")]
            {
                return Ok(Box::new(
                    QcowAsync::new(
                        Arc::clone(&self.metadata),
                        self.data_raw_file.clone(),
                        self.backing_file.as_ref().map(Arc::clone),
                        self.sparse,
                        ring_depth,
                    )
                    .map_err(|e| {
                        BlockError::new(BlockErrorKind::Io, DiskFileError::NewAsyncIo(e))
                    })?,
                ));
            }

            #[cfg(not(feature = "io_uring"))]
            unreachable!("use_io_uring is set but io_uring feature is not enabled");
        }

        let _ = ring_depth;
        Ok(Box::new(QcowSync::new(
            Arc::clone(&self.metadata),
            self.data_raw_file.clone(),
            self.backing_file.as_ref().map(Arc::clone),
            self.sparse,
        )))
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::mem::forget;
    use std::os::unix::fs::FileExt;

    use virtio_bindings::virtio_blk::{VIRTIO_BLK_T_FLUSH, VIRTIO_BLK_T_OUT};
    use vmm_sys_util::tempdir::TempDir;

    use super::header::DEFAULT_CLUSTER_BITS;
    use super::test_util::read_u64_at;
    use super::util::{L1_TABLE_OFFSET_MASK, l2_entry_is_compressed};
    use super::*;
    use crate::ImageType as DiskImageType;
    use crate::async_io::AsyncIo;
    use crate::disk_file::{AsyncDiskFile, DiskSize, PhysicalSize};
    use crate::factory::{DiskOpenOptions, open_disk};
    use crate::test_util::shared::QemuImgCommand;
    use crate::test_util::{
        IoMode, check_aligned_io_4k, check_direct_io_4k, execute_virtio_blk_request,
        read_disk_data, read_disk_range, run_test_subprocess, test_subprocess_arg,
    };

    const TEST_SIZE: u64 = 0x5566_7788;
    const CLUSTER_SIZE: usize = 1 << DEFAULT_CLUSTER_BITS;
    const DISK_SIZE: usize = 3 * CLUSTER_SIZE;

    #[test]
    fn direct_io_4k_qcow2() {
        check_direct_io_4k(DiskImageType::Qcow2, "qcow2", "");
    }

    #[test]
    fn buffered_io_4k_qcow2() {
        check_aligned_io_4k(DiskImageType::Qcow2, "qcow2", "", IoMode::Buffered);
    }

    #[test]
    fn qcow2_resize_preserves_data() {
        const MIB: u64 = 1024 * 1024;
        const DATA_ADDRESS: GuestAddress = GuestAddress(0x10000);
        const WRITE_SIZE: usize = 4096;

        let dir = TempDir::new().unwrap();
        let image = dir.as_path().join("resize.qcow2");
        let image_path = image.to_str().unwrap();
        QemuImgCommand::new()
            .create("qcow2", "compat=1.1,cluster_size=4096")
            .args(&[image_path, "16M"])
            .run("Failed to create QCOW2 resize fixture");
        let file = File::open(&image).unwrap();
        assert!(!dirty_bit_is_set(&file));

        let options = DiskOpenOptions {
            path: &image,
            readonly: false,
            direct: false,
            sparse: true,
            backing_files: false,
            disable_io_uring: false,
            disable_aio: false,
        };
        let mem_size = DATA_ADDRESS.0 as usize + WRITE_SIZE;
        let mem =
            Arc::new(GuestMemoryMmap::<()>::from_ranges(&[(GuestAddress(0), mem_size)]).unwrap());
        let mut disk = open_disk(&options, DiskImageType::Qcow2).unwrap();
        assert_eq!(disk.logical_size().unwrap(), 16 * MIB);
        assert!(dirty_bit_is_set(&file));
        let mut io = disk.create_async_io(1).unwrap();
        let writes = [(16 * MIB, 0x11), (32 * MIB, 0x22), (64 * MIB, 0x33)];
        for (size, pattern) in writes {
            if size > 16 * MIB {
                disk.resize(size).unwrap();
                assert_eq!(disk.logical_size().unwrap(), size);
            }
            mem.write_slice(&[pattern; WRITE_SIZE], DATA_ADDRESS)
                .unwrap();
            execute_virtio_blk_request(
                io.as_mut(),
                &mem,
                VIRTIO_BLK_T_OUT,
                size - WRITE_SIZE as u64,
                (DATA_ADDRESS, WRITE_SIZE),
                size,
                1,
            );
        }
        execute_virtio_blk_request(
            io.as_mut(),
            &mem,
            VIRTIO_BLK_T_FLUSH,
            0,
            (DATA_ADDRESS, 0),
            64 * MIB,
            2,
        );
        drop(io);
        drop(disk);
        assert!(!dirty_bit_is_set(&file));

        let disk = open_disk(&options, DiskImageType::Qcow2).unwrap();
        assert_eq!(disk.logical_size().unwrap(), 64 * MIB);
        let mut io = disk.create_async_io(1).unwrap();
        for (size, pattern) in writes {
            let actual = read_disk_range(
                io.as_mut(),
                &mem,
                DATA_ADDRESS,
                size - WRITE_SIZE as u64,
                WRITE_SIZE,
                64 * MIB,
            );
            assert_eq!(actual, [pattern; WRITE_SIZE]);
        }
        drop(io);
        drop(disk);
        QemuImgCommand::new()
            .check(image_path)
            .run("QCOW2 resize fixture failed its consistency check");
    }

    fn assert_compression_round_trip(compression: &str) {
        let dir = TempDir::new().unwrap();
        let raw = dir.as_path().join("source.raw");
        let image = dir.as_path().join("disk.qcow2");
        let expected = round_trip_data();
        fs::write(&raw, &expected).unwrap();
        QemuImgCommand::new()
            .convert(
                "raw",
                "qcow2",
                &format!("cluster_size={CLUSTER_SIZE},compression_type={compression}"),
            )
            .args(&["-c", raw.to_str().unwrap(), image.to_str().unwrap()])
            .run("Failed to create compressed QCOW2 fixture");
        assert_compressed_clusters(&image);
        assert_qcow2_round_trip(&image, expected, false);
    }

    fn round_trip_data() -> Vec<u8> {
        (0..DISK_SIZE).map(|offset| (offset % 251) as u8).collect()
    }

    fn assert_compressed_clusters(image: &Path) {
        let fixture = File::open(image).unwrap();
        let header =
            QcowHeader::new(&AlignedFile::new(fixture.try_clone().unwrap(), false)).unwrap();
        let l2_offset = read_u64_at(&fixture, header.l1_table_offset) & L1_TABLE_OFFSET_MASK;
        for cluster in 0..DISK_SIZE / CLUSTER_SIZE {
            let entry = read_u64_at(&fixture, l2_offset + (cluster * size_of::<u64>()) as u64);
            assert!(
                l2_entry_is_compressed(entry),
                "Cluster {cluster} is not compressed"
            );
        }
    }

    fn assert_qcow2_round_trip(image: &Path, mut expected: Vec<u8>, backing_files: bool) {
        const DATA_ADDRESS: GuestAddress = GuestAddress(0x10000);
        const WRITE_SIZE: usize = 8192;
        const WRITE_OFFSET: usize = CLUSTER_SIZE - WRITE_SIZE / 2;

        let options = DiskOpenOptions {
            path: image,
            readonly: false,
            direct: false,
            sparse: true,
            backing_files,
            disable_io_uring: false,
            disable_aio: false,
        };
        let mem_size = DATA_ADDRESS.0 as usize + DISK_SIZE;
        let mem =
            Arc::new(GuestMemoryMmap::<()>::from_ranges(&[(GuestAddress(0), mem_size)]).unwrap());
        let disk = open_disk(&options, DiskImageType::Qcow2).unwrap();
        assert_eq!(disk.logical_size().unwrap(), DISK_SIZE as u64);
        let mut io = disk.create_async_io(1).unwrap();
        assert_eq!(
            read_disk_data(io.as_mut(), &mem, DATA_ADDRESS, DISK_SIZE),
            expected
        );

        let payload = &mut expected[WRITE_OFFSET..WRITE_OFFSET + WRITE_SIZE];
        payload.fill(0xa5);
        mem.write_slice(payload, DATA_ADDRESS).unwrap();
        execute_virtio_blk_request(
            io.as_mut(),
            &mem,
            VIRTIO_BLK_T_OUT,
            WRITE_OFFSET as u64,
            (DATA_ADDRESS, WRITE_SIZE),
            DISK_SIZE as u64,
            2,
        );
        execute_virtio_blk_request(
            io.as_mut(),
            &mem,
            VIRTIO_BLK_T_FLUSH,
            0,
            (DATA_ADDRESS, 0),
            DISK_SIZE as u64,
            3,
        );
        drop(io);
        drop(disk);

        let disk = open_disk(&options, DiskImageType::Qcow2).unwrap();
        let mut io = disk.create_async_io(1).unwrap();
        assert_eq!(
            read_disk_data(io.as_mut(), &mem, DATA_ADDRESS, DISK_SIZE),
            expected
        );
        drop(io);
        drop(disk);

        assert!(!dirty_bit_is_set(&File::open(image).unwrap()));
        let image_path = image.to_str().unwrap();
        QemuImgCommand::new()
            .check(image_path)
            .run("QCOW2 fixture failed its consistency check");
        let readback = image.with_file_name("readback.raw");
        QemuImgCommand::new()
            .convert("qcow2", "raw", "")
            .args(&[image_path, readback.to_str().unwrap()])
            .run("Failed to read QCOW2 fixture with qemu-img");
        assert_eq!(fs::read(readback).unwrap(), expected);
    }

    #[test]
    fn qcow2_zlib_compression_round_trip() {
        assert_compression_round_trip("zlib");
    }

    #[test]
    fn qcow2_zstd_compression_round_trip() {
        assert_compression_round_trip("zstd");
    }

    fn assert_backing_round_trip(format: &str, compressed: bool) {
        let dir = TempDir::new().unwrap();
        let raw = dir.as_path().join("source.raw");
        let expected = round_trip_data();
        fs::write(&raw, &expected).unwrap();
        let backing = if format == "raw" {
            raw
        } else {
            let backing = dir.as_path().join("backing.qcow2");
            let mut options = format!("cluster_size={CLUSTER_SIZE}");
            if compressed {
                options.push_str(",compression_type=zstd");
            }
            let mut command = QemuImgCommand::new();
            command.convert("raw", format, &options);
            if compressed {
                command.args(&["-c"]);
            }
            command
                .args(&[raw.to_str().unwrap(), backing.to_str().unwrap()])
                .run("Failed to create QCOW2 backing fixture");
            if compressed {
                assert_compressed_clusters(&backing);
            }
            backing
        };
        let original = fs::read(&backing).unwrap();
        let image = dir.as_path().join("overlay.qcow2");
        QemuImgCommand::new()
            .create("qcow2", &format!("cluster_size={CLUSTER_SIZE}"))
            .args(&[
                "-b",
                backing.to_str().unwrap(),
                "-F",
                format,
                image.to_str().unwrap(),
            ])
            .run("Failed to create QCOW2 overlay fixture");
        assert_qcow2_round_trip(&image, expected, true);
        if format == "qcow2" {
            QemuImgCommand::new()
                .check(backing.to_str().unwrap())
                .run("QCOW2 backing fixture failed its consistency check");
        }
        assert_eq!(fs::read(backing).unwrap(), original);
    }

    #[test]
    fn qcow2_raw_backing_round_trip() {
        assert_backing_round_trip("raw", false);
    }

    #[test]
    fn qcow2_uncompressed_backing_round_trip() {
        assert_backing_round_trip("qcow2", false);
    }

    #[test]
    fn qcow2_zstd_backing_round_trip() {
        assert_backing_round_trip("qcow2", true);
    }

    fn make_qcow_file() -> File {
        QcowTempDisk::new(TEST_SIZE, None, false, true, false)
            .unwrap()
            .into_tempfile()
            .into_file()
    }

    fn dirty_bit_is_set(file: &File) -> bool {
        let mut buf = [0u8; 8];
        file.read_exact_at(&mut buf, header::V2_BARE_HEADER_SIZE as u64)
            .unwrap();
        u64::from_be_bytes(buf) & IncompatFeatures::DIRTY.bits() != 0
    }

    #[test]
    fn dirty_bit_survives_abrupt_exit() {
        if let Some(path) = test_subprocess_arg() {
            let file = File::options().read(true).write(true).open(path).unwrap();
            let disk = QcowDisk::new(file, false, false, true, false).unwrap();
            forget(disk);
            return;
        }

        let image = QcowTempDisk::new(TEST_SIZE, None, false, true, false)
            .unwrap()
            .into_tempfile();
        assert!(!dirty_bit_is_set(image.as_file()));
        run_test_subprocess(
            concat!(module_path!(), "::dirty_bit_survives_abrupt_exit"),
            image.as_path(),
        );
        assert!(dirty_bit_is_set(image.as_file()));
    }

    #[test]
    fn new_sync_returns_correct_size() {
        let file = make_qcow_file();
        let disk = QcowDisk::new(file, false, false, true, false).unwrap();
        assert_eq!(disk.logical_size().unwrap(), TEST_SIZE);
    }

    fn assert_async_io_from_dyn(disk: &dyn AsyncDiskFile, expect_batch: bool) {
        let io: Box<dyn AsyncIo> = disk.create_async_io(128).unwrap();
        assert_eq!(io.batch_requests_enabled(), expect_batch);
    }

    fn assert_async_io(disk: &QcowDisk, expect_batch: bool) {
        assert_async_io_from_dyn(disk, expect_batch);
    }

    #[test]
    fn sync_backend_disables_batch_requests() {
        let file = make_qcow_file();
        let disk = QcowDisk::new(file, false, false, true, false).unwrap();
        assert_async_io(&disk, false);
    }

    #[cfg(feature = "io_uring")]
    #[test]
    fn io_uring_backend_enables_batch_requests() {
        let file = make_qcow_file();
        let disk = QcowDisk::new(file, false, false, true, true).unwrap();
        assert_async_io(&disk, true);
    }

    #[test]
    fn try_clone_preserves_sync_dispatch() {
        let file = make_qcow_file();
        let disk = QcowDisk::new(file, false, false, true, false).unwrap();
        let cloned = disk.try_clone().unwrap();
        assert_async_io_from_dyn(cloned.as_ref(), false);
    }

    #[test]
    fn dropping_clone_does_not_clear_dirty_bit() {
        let file = make_qcow_file();
        let disk = QcowDisk::new(file, false, false, true, false).unwrap();
        let cloned = disk.try_clone().unwrap();

        drop(cloned);

        assert_ne!(
            disk.metadata().header().incompatible_features & IncompatFeatures::DIRTY.bits(),
            0
        );
    }

    #[test]
    fn async_io_clears_dirty_bit_when_last_metadata_owner_drops() {
        let file = make_qcow_file();
        let inspect = file.try_clone().unwrap();
        let disk = QcowDisk::new(file, false, false, true, false).unwrap();
        let async_io = disk.create_async_io(1).unwrap();

        drop(disk);
        assert!(dirty_bit_is_set(&inspect));

        drop(async_io);
        assert!(!dirty_bit_is_set(&inspect));
    }

    #[cfg(feature = "io_uring")]
    #[test]
    fn try_clone_preserves_io_uring_dispatch() {
        let file = make_qcow_file();
        let disk = QcowDisk::new(file, false, false, true, true).unwrap();
        let cloned = disk.try_clone().unwrap();
        assert_async_io_from_dyn(cloned.as_ref(), true);
    }

    #[test]
    fn physical_size_less_than_logical() {
        // make_qcow_file() writes no guest data, so the file on disk
        // only contains QCOW2 headers and metadata tables.
        let file = make_qcow_file();
        let disk = QcowDisk::new(file, false, false, true, false).unwrap();
        assert!(disk.physical_size().unwrap() < disk.logical_size().unwrap());
    }
}
