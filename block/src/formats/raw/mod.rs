// Copyright 2026 The Cloud Hypervisor Authors. All rights reserved.
//
// SPDX-License-Identifier: Apache-2.0 AND BSD-3-Clause

//! Raw disk image format.
//!
//! Provides [`RawDisk`], the `DiskFile` wrapper for flat disk images
//! with no metadata or copy on write layer.

use std::fs::File;
use std::io;
use std::os::unix::fs::FileTypeExt;
use std::os::unix::io::AsRawFd;

use log::warn;

use self::engine_aio::RawAio;
use self::engine_sync::RawSync;
#[cfg(feature = "io_uring")]
use self::engine_uring::RawAsync;
use crate::AlignedFile;
use crate::DiskTopology;
use crate::async_io::AsyncIo;
use crate::async_io::BorrowedDiskFd;
use crate::async_io::DiskFileError;
use crate::disk_file;
use crate::error::BlockError;
use crate::error::BlockErrorKind;
use crate::error::BlockResult;
use crate::probe_sparse_support;
use crate::query_device_size;

mod engine_aio;
pub(crate) mod engine_sync;
#[cfg(feature = "io_uring")]
pub(crate) mod engine_uring;
#[cfg(test)]
mod test_helpers;

/// Selects which async I/O backend a `RawDisk` uses.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum RawBackend {
    /// Blocking I/O where the caller waits for completion.
    Sync,
    /// Modern asynchronous I/O using shared submission and completion
    /// rings for lower overhead operation dispatch and completion handling.
    #[cfg(feature = "io_uring")]
    IoUring,
    /// Legacy asynchronous I/O where requests are handed to the kernel
    /// and completions are collected later.
    Aio,
}

/// Unified DiskFile wrapper for raw disk images.
///
/// Owns the underlying file and delegates async I/O creation to the
/// backend selected at construction time via [`RawBackend`].
#[derive(Debug)]
pub struct RawDisk {
    file: File,
    backend: RawBackend,
    direct: bool,
}

impl RawDisk {
    pub fn new(file: File, backend: RawBackend, direct: bool) -> Self {
        Self {
            file,
            backend,
            direct,
        }
    }
}

impl disk_file::DiskSize for RawDisk {
    fn logical_size(&self) -> BlockResult<u64> {
        query_device_size(&self.file)
            .map(|(logical_size, _)| logical_size)
            .map_err(|e| {
                BlockError::new(BlockErrorKind::Io, DiskFileError::Size(e))
            })
    }
}

impl disk_file::PhysicalSize for RawDisk {
    fn physical_size(&self) -> BlockResult<u64> {
        query_device_size(&self.file)
            .map(|(_, physical_size)| physical_size)
            .map_err(|e| {
                BlockError::new(BlockErrorKind::Io, DiskFileError::Size(e))
            })
    }
}

impl disk_file::DiskFd for RawDisk {
    fn fd(&self) -> BorrowedDiskFd<'_> {
        BorrowedDiskFd::new(self.file.as_raw_fd())
    }
}

impl disk_file::Geometry for RawDisk {
    fn topology(&self) -> DiskTopology {
        DiskTopology::probe(&self.file).unwrap_or_else(|_| {
            warn!("Unable to get device topology. Using default topology");
            DiskTopology::default()
        })
    }
}

impl disk_file::SparseCapable for RawDisk {
    fn supports_sparse_operations(&self) -> bool {
        probe_sparse_support(&self.file)
    }

    fn punch_hole_zeroes_data(&self) -> bool {
        // On a regular file, punch_hole() creates a hole that reads back as
        // zeroes. On a block device, punch_hole() issues BLKDISCARD,
        // which can leave old data readable.
        self.file
            .metadata()
            .is_ok_and(|metadata| metadata.is_file())
    }
}

impl disk_file::Resizable for RawDisk {
    fn resize(&mut self, size: u64) -> BlockResult<()> {
        let fd_metadata = self.file.metadata().map_err(|e| {
            BlockError::new(BlockErrorKind::Io, DiskFileError::ResizeError(e))
        })?;

        if fd_metadata.file_type().is_block_device() {
            // Block devices cannot be resized via ftruncate; they are resized
            // externally (LVM, losetup, etc.). Verify the size matches.
            let (actual_size, _) =
                query_device_size(&self.file).map_err(|e| {
                    BlockError::new(
                        BlockErrorKind::Io,
                        DiskFileError::ResizeError(e),
                    )
                })?;
            if actual_size != size {
                return Err(BlockError::new(
                    BlockErrorKind::Io,
                    DiskFileError::ResizeError(io::Error::other(format!(
                        "Block device size {actual_size} does not match requested size {size}"
                    ))),
                ));
            }
            Ok(())
        } else {
            self.file.set_len(size).map_err(|e| {
                BlockError::new(
                    BlockErrorKind::Io,
                    DiskFileError::ResizeError(e),
                )
            })
        }
    }
}

impl disk_file::MetadataSync for RawDisk {}

impl disk_file::DiskFile for RawDisk {}

impl disk_file::AsyncDiskFile for RawDisk {
    fn try_clone(&self) -> BlockResult<Box<dyn disk_file::AsyncDiskFile>> {
        let file = self.file.try_clone().map_err(|e| {
            BlockError::new(BlockErrorKind::Io, DiskFileError::Clone(e))
        })?;
        Ok(Box::new(RawDisk {
            file,
            backend: self.backend,
            direct: self.direct,
        }))
    }

    fn create_async_io(
        &self,
        ring_depth: u32,
    ) -> BlockResult<Box<dyn AsyncIo>> {
        let file = self.file.try_clone().map_err(|e| {
            BlockError::new(BlockErrorKind::Io, DiskFileError::Clone(e))
        })?;
        match self.backend {
            RawBackend::Sync => {
                Ok(Box::new(RawSync::new(AlignedFile::new(file, self.direct))))
            }
            #[cfg(feature = "io_uring")]
            RawBackend::IoUring => {
                Ok(Box::new(RawAsync::new(file, self.direct, ring_depth)?))
            }
            RawBackend::Aio => {
                Ok(Box::new(RawAio::new(file, self.direct, ring_depth)?))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs::File;
    use std::os::unix::fs::FileExt;
    use std::os::unix::fs::MetadataExt;
    use std::sync::Arc;

    use virtio_bindings::virtio_blk::VIRTIO_BLK_T_DISCARD;
    use virtio_bindings::virtio_blk::VIRTIO_BLK_T_WRITE_ZEROES;
    use virtio_bindings::virtio_blk::VIRTIO_BLK_WRITE_ZEROES_FLAG_UNMAP;
    use vm_memory::Bytes;
    use vm_memory::GuestAddress;
    use vm_memory::GuestMemoryMmap;
    use vmm_sys_util::tempfile::TempFile;

    use super::*;
    use crate::ImageType;
    use crate::SECTOR_SIZE;
    use crate::async_io::AsyncIo;
    use crate::disk_file::AsyncDiskFile;
    use crate::disk_file::DiskSize;
    use crate::disk_file::PhysicalSize;
    use crate::disk_file::Resizable;
    use crate::factory::DiskOpenOptions;
    use crate::factory::open_disk;
    use crate::test_util::IoMode;
    use crate::test_util::check_aligned_io_4k;
    use crate::test_util::check_direct_io_4k;
    use crate::test_util::execute_virtio_blk_request;

    const TEST_SIZE: u64 = 0x1122_3344;

    #[test]
    fn direct_io_4k_raw() {
        check_direct_io_4k(ImageType::Raw, "raw", "");
    }

    #[test]
    fn buffered_io_4k_raw() {
        check_aligned_io_4k(ImageType::Raw, "raw", "", IoMode::Buffered);
    }

    #[test]
    fn raw_sparse_off_preallocates_disk() {
        const SIZE: u64 = 1 << 20;
        const STAT_BLOCK_BYTES: u64 = 512;

        let tmp = TempFile::new().unwrap();
        let file = tmp.as_file();
        file.set_len(SIZE).unwrap();
        let initial_blocks = file.metadata().unwrap().blocks();
        assert!(initial_blocks * STAT_BLOCK_BYTES < SIZE);

        let mut options = DiskOpenOptions {
            path: tmp.as_path(),
            readonly: false,
            direct: false,
            sparse: true,
            backing_files: false,
            disable_io_uring: true,
            disable_aio: true,
        };
        drop(open_disk(&options, ImageType::Raw).unwrap());
        assert_eq!(file.metadata().unwrap().blocks(), initial_blocks);

        options.sparse = false;
        let disk = open_disk(&options, ImageType::Raw).unwrap();
        assert_eq!(disk.logical_size().unwrap(), SIZE);

        let metadata = file.metadata().unwrap();
        assert_eq!(metadata.len(), SIZE);
        let allocated = metadata.blocks() * STAT_BLOCK_BYTES;
        let block_size = metadata.blksize();
        let max_allocated =
            SIZE.div_ceil(block_size) * block_size + 16 * block_size;
        assert!(
            (SIZE..=max_allocated).contains(&allocated),
            "Expected {SIZE} to {max_allocated} allocated bytes, got {allocated}"
        );
    }

    fn assert_virtio_range_requests(backend: RawBackend) {
        const REGION: usize = 64 * 1024;
        let file = TempFile::new().unwrap();
        file.as_file()
            .write_all_at(&vec![0xA5; 4 * REGION], 0)
            .unwrap();
        file.as_file().sync_all().unwrap();
        let disk =
            RawDisk::new(file.as_file().try_clone().unwrap(), backend, false);
        let mut io = disk.create_async_io(4).unwrap();
        let mem = Arc::new(
            GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x10000)])
                .unwrap(),
        );
        let payload = GuestAddress(0xa000);

        for (index, (request_type, flags)) in [
            (VIRTIO_BLK_T_DISCARD, 0),
            (
                VIRTIO_BLK_T_WRITE_ZEROES,
                VIRTIO_BLK_WRITE_ZEROES_FLAG_UNMAP,
            ),
        ]
        .into_iter()
        .enumerate()
        {
            let offset = (index + 1) * REGION;
            let blocks_before = file.as_file().metadata().unwrap().blocks();
            mem.write_obj((offset as u64 / SECTOR_SIZE).to_le(), payload)
                .unwrap();
            mem.write_obj(
                ((REGION as u64 / SECTOR_SIZE) as u32).to_le(),
                GuestAddress(payload.0 + 8),
            )
            .unwrap();
            mem.write_obj(flags.to_le(), GuestAddress(payload.0 + 12))
                .unwrap();
            execute_virtio_blk_request(
                io.as_mut(),
                &mem,
                request_type,
                0,
                (payload, 16),
                (4 * REGION) as u64,
                index as u64,
            );
            assert!(
                file.as_file().metadata().unwrap().blocks() < blocks_before
            );
        }

        let mut data = vec![0; 4 * REGION];
        file.as_file().read_exact_at(&mut data, 0).unwrap();
        assert!(data[..REGION].iter().all(|&byte| byte == 0xA5));
        assert!(data[REGION..3 * REGION].iter().all(|&byte| byte == 0));
        assert!(data[3 * REGION..].iter().all(|&byte| byte == 0xA5));
    }

    #[test]
    fn virtio_range_requests_sync() {
        assert_virtio_range_requests(RawBackend::Sync);
    }

    #[test]
    fn virtio_range_requests_aio() {
        assert_virtio_range_requests(RawBackend::Aio);
    }

    #[cfg(feature = "io_uring")]
    #[test]
    fn virtio_range_requests_async() {
        assert_virtio_range_requests(RawBackend::IoUring);
    }

    fn make_raw_file() -> File {
        let file: File = TempFile::new().unwrap().into_file();
        file.set_len(TEST_SIZE).unwrap();
        file
    }

    #[test]
    fn new_sync_returns_correct_size() {
        let file = make_raw_file();
        let disk = RawDisk::new(file, RawBackend::Sync, false);
        assert_eq!(disk.logical_size().unwrap(), TEST_SIZE);
    }

    fn assert_async_io_from_dyn(
        disk: &dyn AsyncDiskFile,
        expect_backend: RawBackend,
    ) {
        let io: Box<dyn AsyncIo> = disk.create_async_io(128).unwrap();
        let expected_batch_requests = expect_backend != RawBackend::Sync;
        assert_eq!(io.batch_requests_enabled(), expected_batch_requests);
    }

    fn assert_sync_backend(disk: &RawDisk) {
        assert_eq!(disk.backend, RawBackend::Sync);
        assert_async_io_from_dyn(disk, RawBackend::Sync);
    }

    fn assert_aio_backend(disk: &RawDisk) {
        assert_eq!(disk.backend, RawBackend::Aio);
        assert_async_io_from_dyn(disk, RawBackend::Aio);
    }

    #[cfg(feature = "io_uring")]
    fn assert_io_uring_backend(disk: &RawDisk) {
        assert_eq!(disk.backend, RawBackend::IoUring);
        assert_async_io_from_dyn(disk, RawBackend::IoUring);
    }

    #[test]
    fn sync_backend_disables_batch_requests() {
        let file = make_raw_file();
        let disk = RawDisk::new(file, RawBackend::Sync, false);
        assert_sync_backend(&disk);
    }

    #[test]
    fn aio_backend_enables_batch_requests() {
        let file = make_raw_file();
        let disk = RawDisk::new(file, RawBackend::Aio, false);
        assert_aio_backend(&disk);
    }

    #[cfg(feature = "io_uring")]
    #[test]
    fn io_uring_backend_enables_batch_requests() {
        let file = make_raw_file();
        let disk = RawDisk::new(file, RawBackend::IoUring, false);
        assert_io_uring_backend(&disk);
    }

    fn assert_try_clone(disk: &RawDisk, expect_backend: RawBackend) {
        let cloned = disk.try_clone().unwrap();
        assert_async_io_from_dyn(cloned.as_ref(), expect_backend);
    }

    #[test]
    fn try_clone_preserves_sync_backend() {
        let file = make_raw_file();
        let disk = RawDisk::new(file, RawBackend::Sync, false);
        assert_try_clone(&disk, RawBackend::Sync);
    }

    #[test]
    fn try_clone_preserves_aio_backend() {
        let file = make_raw_file();
        let disk = RawDisk::new(file, RawBackend::Aio, false);
        assert_try_clone(&disk, RawBackend::Aio);
    }

    #[cfg(feature = "io_uring")]
    #[test]
    fn try_clone_preserves_io_uring_backend() {
        let file = make_raw_file();
        let disk = RawDisk::new(file, RawBackend::IoUring, false);
        assert_try_clone(&disk, RawBackend::IoUring);
    }

    #[test]
    fn resize_changes_file_size() {
        let file = make_raw_file();
        let mut disk = RawDisk::new(file, RawBackend::Aio, false);
        let new_size = TEST_SIZE * 2;
        disk.resize(new_size).unwrap();
        assert_eq!(disk.logical_size().unwrap(), new_size);
    }

    #[test]
    fn physical_size_reports_allocated_blocks() {
        let file = make_raw_file();
        let disk = RawDisk::new(file, RawBackend::Aio, false);
        // Sparse file: physical size is less than logical size.
        assert!(disk.physical_size().unwrap() < disk.logical_size().unwrap());
    }
}
