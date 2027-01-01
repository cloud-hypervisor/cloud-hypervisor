// Copyright 2026 The Cloud Hypervisor Authors. All rights reserved.
//
// SPDX-License-Identifier: Apache-2.0

//! Disk image factory.
//!
//! [`open_disk`] is the single entry point for opening a disk image.
//! It opens the file, validates the image type, probes async I/O
//! support, and constructs the appropriate backend. Callers receive
//! a trait object that is ready for use by virtio queue workers.

use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::OnceLock;
use std::{fs, io};

use log::{info, warn};

#[cfg(feature = "io_uring")]
use crate::block_io_uring_is_supported;
use crate::disk_file::AsyncFullDiskFile;
use crate::error::{BlockError, BlockErrorKind, BlockResult, ErrorOp};
use crate::fcntl::{LockError, LockGranularity, LockType, try_acquire_lock};
use crate::formats::qcow::QcowDisk;
use crate::formats::raw::{RawBackend, RawDisk};
use crate::formats::vhd::VhdDisk;
use crate::formats::vhdx::VhdxDisk;
use crate::formats::vmdk::VmdkDisk;
use crate::{
    ImageType, block_aio_is_supported, open_disk_image, preallocate_disk, validate_image_type,
};

/// Options for opening a disk image via [`open_disk`].
pub struct DiskOpenOptions<'a> {
    pub path: &'a Path,
    pub readonly: bool,
    pub direct: bool,
    pub sparse: bool,
    pub backing_files: bool,
    pub disable_io_uring: bool,
    pub disable_aio: bool,
    /// Lock the image before its backend is constructed.
    pub lock: bool,
}

/// Returns true when io_uring is supported on the running kernel.
///
/// The result is cached so the probe runs at most once per process.
#[cfg(feature = "io_uring")]
fn io_uring_supported() -> bool {
    static SUPPORTED: OnceLock<bool> = OnceLock::new();
    *SUPPORTED.get_or_init(block_io_uring_is_supported)
}

/// Returns true when Linux AIO is supported on the running kernel.
///
/// The result is cached so the probe runs at most once per process.
fn aio_supported() -> bool {
    static SUPPORTED: OnceLock<bool> = OnceLock::new();
    *SUPPORTED.get_or_init(block_aio_is_supported)
}

/// Takes the advisory image lock before a backend is constructed, because
/// constructing one can already write to the image.
///
/// Only the first byte is locked. Every lock that is placed on a disk image
/// covers it, so this conflicts with each of them, and it is released
/// together with the final lock on the same open file description.
fn lock_image(file: &fs::File, readonly: bool) -> BlockResult<()> {
    let lock_type = if readonly {
        LockType::Read
    } else {
        LockType::Write
    };
    try_acquire_lock(file, lock_type, LockGranularity::ByteRange(0, 1)).map_err(|e| {
        let kind = match e {
            LockError::AlreadyLocked => BlockErrorKind::ImageLocked,
            LockError::Io(_) => BlockErrorKind::Io,
        };
        BlockError::new(kind, e).with_op(ErrorOp::Open)
    })
}

/// Open a disk image and construct the appropriate async backend.
///
/// - Opens the file with the requested access mode and flags.
/// - Checks specified format against detected format.
/// - Locks the image if requested, so that an image in use is refused
///   unmodified.
/// - Probes io_uring and Linux AIO support on the running kernel.
/// - Constructs the most capable backend available for the format,
///   preferring io_uring over AIO over synchronous fallback.
pub fn open_disk(
    options: &DiskOpenOptions<'_>,
    image_type: ImageType,
) -> BlockResult<Box<dyn AsyncFullDiskFile>> {
    let mut fs_options = fs::OpenOptions::new();
    fs_options.read(true);
    fs_options.write(!options.readonly);
    if options.direct {
        fs_options.custom_flags(libc::O_DIRECT);
    }

    let mut file = open_disk_image(options.path, &fs_options)?;
    if !validate_image_type(&mut file, image_type)? {
        return Err(BlockError::from_kind(BlockErrorKind::ImageTypeMismatch {
            specified: image_type,
        })
        .with_path(options.path));
    }

    if options.lock {
        lock_image(&file, options.readonly).map_err(|e| e.with_path(options.path))?;
    }

    let disk: Box<dyn AsyncFullDiskFile> = match image_type {
        ImageType::FixedVhd => open_fixed_vhd(file, options)?,
        ImageType::Raw => open_raw(file, options)?,
        ImageType::Qcow2 => open_qcow2(file, options)?,
        ImageType::Vhdx => open_vhdx(file, options)?,
        ImageType::FlatVmdk => open_flat_vmdk(file, options)?,
        ImageType::Unknown => unreachable!(),
    };

    Ok(disk)
}

fn open_vhdx(
    file: fs::File,
    options: &DiskOpenOptions<'_>,
) -> BlockResult<Box<dyn AsyncFullDiskFile>> {
    info!("Opening VHDX disk file with synchronous backend");
    Ok(Box::new(
        VhdxDisk::new(file, options.direct).map_err(|e| e.with_path(options.path))?,
    ))
}

fn open_fixed_vhd(
    file: fs::File,
    options: &DiskOpenOptions<'_>,
) -> BlockResult<Box<dyn AsyncFullDiskFile>> {
    #[cfg(feature = "io_uring")]
    if !options.disable_io_uring {
        if io_uring_supported() {
            info!("Opening fixed VHD disk file with io_uring backend");
            return Ok(Box::new(
                VhdDisk::new(file, true, options.direct).map_err(|e| e.with_path(options.path))?,
            ));
        }
        warn!("io_uring runtime probe failed for fixed VHD, using synchronous backend");
    }

    info!("Opening fixed VHD disk file with synchronous backend");
    Ok(Box::new(
        VhdDisk::new(file, false, options.direct).map_err(|e| e.with_path(options.path))?,
    ))
}

fn open_raw(
    file: fs::File,
    options: &DiskOpenOptions<'_>,
) -> BlockResult<Box<dyn AsyncFullDiskFile>> {
    if !options.readonly && !options.sparse {
        preallocate_disk(&file, options.path);
    }

    #[cfg(feature = "io_uring")]
    if !options.disable_io_uring {
        if io_uring_supported() {
            info!("Opening RAW disk file with io_uring backend");
            return Ok(Box::new(RawDisk::new(
                file,
                RawBackend::IoUring,
                options.direct,
            )));
        }
        warn!("io_uring runtime probe failed for RAW, trying next backend");
    }

    if !options.disable_aio {
        if aio_supported() {
            info!("Opening RAW disk file with AIO backend");
            return Ok(Box::new(RawDisk::new(
                file,
                RawBackend::Aio,
                options.direct,
            )));
        }
        warn!("AIO runtime probe failed for RAW, using synchronous backend");
    }

    info!("Opening RAW disk file with synchronous backend");
    Ok(Box::new(RawDisk::new(
        file,
        RawBackend::Sync,
        options.direct,
    )))
}

fn open_qcow2(
    file: fs::File,
    options: &DiskOpenOptions<'_>,
) -> BlockResult<Box<dyn AsyncFullDiskFile>> {
    #[cfg(feature = "io_uring")]
    if !options.disable_io_uring {
        if io_uring_supported() {
            info!("Opening QCOW2 disk file with io_uring backend");
            return Ok(Box::new(
                QcowDisk::new(
                    file,
                    options.direct,
                    options.backing_files,
                    options.sparse,
                    true,
                )
                .map_err(|e| e.with_path(options.path))?,
            ));
        }
        warn!("io_uring runtime probe failed for QCOW2, using synchronous backend");
    }

    info!("Opening QCOW2 disk file with synchronous backend");
    Ok(Box::new(
        QcowDisk::new(
            file,
            options.direct,
            options.backing_files,
            options.sparse,
            false,
        )
        .map_err(|e| e.with_path(options.path))?,
    ))
}

fn open_flat_vmdk(
    file: fs::File,
    options: &DiskOpenOptions<'_>,
) -> BlockResult<Box<dyn AsyncFullDiskFile>> {
    if !options.backing_files {
        return Err(BlockError::new(
            BlockErrorKind::UnsupportedFeature,
            io::Error::new(
                io::ErrorKind::Unsupported,
                "VMDK images require --disk backing_files=on",
            ),
        )
        .with_path(options.path));
    }

    info!("Opening VMDK disk file with synchronous backend");
    Ok(Box::new(
        VmdkDisk::new(file, options.path, options.readonly, options.direct)
            .map_err(|e| e.with_path(options.path))?,
    ))
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use vmm_sys_util::tempfile::TempFile;

    use super::*;
    use crate::fcntl::clear_lock;
    use crate::formats::qcow;

    fn default_options(path: &Path) -> DiskOpenOptions<'_> {
        DiskOpenOptions {
            path,
            readonly: false,
            direct: false,
            sparse: false,
            backing_files: false,
            disable_io_uring: true,
            disable_aio: true,
            lock: false,
        }
    }

    #[test]
    fn nonexistent_path_returns_error() {
        let path = Path::new("/tmp/no_such_disk_image.raw");
        let options = default_options(path);
        match open_disk(&options, ImageType::Raw) {
            Err(e) => assert_eq!(e.kind(), BlockErrorKind::Io),
            Ok(_) => panic!("expected error for nonexistent path"),
        }
    }

    #[test]
    fn detect_qcow2_image() {
        let tmp = qcow::QcowTempDisk::new(100 * 1024 * 1024, None, false, true, false)
            .unwrap()
            .into_tempfile();
        let path = tmp.as_path().to_owned();
        let options = default_options(&path);
        open_disk(&options, ImageType::Qcow2).unwrap();
    }

    #[test]
    fn mismatched_image_type_returns_error() {
        let tmp = TempFile::new().unwrap();
        tmp.as_file().set_len(1 << 20).unwrap();
        let path = tmp.as_path().to_owned();
        let options = default_options(&path);
        match open_disk(&options, ImageType::Qcow2) {
            Err(e) => assert_eq!(
                e.kind(),
                BlockErrorKind::ImageTypeMismatch {
                    specified: ImageType::Qcow2,
                }
            ),
            Ok(_) => panic!("expected error for mismatched image type"),
        }
    }

    #[test]
    fn open_readonly() {
        let tmp = TempFile::new().unwrap();
        tmp.as_file().set_len(1 << 20).unwrap();
        let path = tmp.as_path().to_owned();
        let mut options = default_options(&path);
        options.readonly = true;
        open_disk(&options, ImageType::Raw).unwrap();
    }

    #[test]
    fn readonly_opens_share_an_image() {
        let tmp = TempFile::new().unwrap();
        tmp.as_file().set_len(1 << 20).unwrap();
        let mut options = default_options(tmp.as_path());
        options.lock = true;
        options.readonly = true;
        let _first = open_disk(&options, ImageType::Raw).unwrap();
        let _second = open_disk(&options, ImageType::Raw).unwrap();

        options.readonly = false;
        let error = open_disk(&options, ImageType::Raw).unwrap_err();
        assert_eq!(error.kind(), BlockErrorKind::ImageLocked);
    }

    /// A migration source unlocks its images while it still has them open.
    #[test]
    fn unlocked_image_can_be_opened_again() {
        let tmp = qcow::QcowTempDisk::new(100 * 1024 * 1024, None, false, true, false)
            .unwrap()
            .into_tempfile();
        let mut options = default_options(tmp.as_path());
        options.lock = true;
        let source = open_disk(&options, ImageType::Qcow2).unwrap();
        let granularity = LockGranularity::ByteRange(0, source.logical_size().unwrap());
        try_acquire_lock(&source.fd(), LockType::Write, granularity).unwrap();
        open_disk(&options, ImageType::Qcow2).unwrap_err();

        clear_lock(&source.fd(), granularity).unwrap();
        open_disk(&options, ImageType::Qcow2).unwrap();
    }

    #[test]
    fn sync_fallback_when_async_disabled() {
        let tmp = TempFile::new().unwrap();
        let size = 1u64 << 20;
        tmp.as_file().set_len(size).unwrap();
        let path = tmp.as_path().to_owned();
        let options = DiskOpenOptions {
            path: &path,
            readonly: false,
            direct: false,
            sparse: false,
            backing_files: false,
            disable_io_uring: true,
            disable_aio: true,
            lock: false,
        };
        let disk = open_disk(&options, ImageType::Raw).unwrap();
        assert_eq!(disk.logical_size().unwrap(), size);
    }
}
