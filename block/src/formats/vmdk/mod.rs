// Copyright © 2026, Microsoft Corporation
//
// SPDX-License-Identifier: Apache-2.0

//! Flat VMDK block backend.
//!
//! Supports the `monolithicFlat` and `twoGbMaxExtentFlat` create types with
//! synchronous, extent-aware I/O.

mod descriptor;
mod engine_sync;
mod flat;

use std::fs::File;
use std::io;
use std::os::unix::io::AsRawFd;
use std::path::Path;

pub use descriptor::has_descriptor_header;
pub use descriptor::is_flat_vmdk;

use self::engine_sync::FlatVmdkSync;
use self::flat::FlatVmdk;
use crate::DiskTopology;
use crate::async_io::AsyncIo;
use crate::async_io::BorrowedDiskFd;
use crate::async_io::DiskFileError;
use crate::disk_file;
use crate::error::BlockError;
use crate::error::BlockErrorKind;
use crate::error::BlockResult;
use crate::error::ErrorOp;

#[derive(Debug)]
pub struct VmdkDisk {
    inner: FlatVmdk,
}

impl VmdkDisk {
    /// Builds a Flat VMDK disk backend.
    pub fn new(
        file: File,
        path: &Path,
        readonly: bool,
        direct: bool,
    ) -> Result<Self, BlockError> {
        let inner = FlatVmdk::new(file, path, readonly, direct)?;
        Ok(VmdkDisk { inner })
    }
}

impl disk_file::DiskSize for VmdkDisk {
    fn logical_size(&self) -> BlockResult<u64> {
        Ok(self.inner.virtual_block_size())
    }
}

impl disk_file::PhysicalSize for VmdkDisk {
    fn physical_size(&self) -> BlockResult<u64> {
        Ok(self.inner.physical_block_size())
    }
}

// Expose the descriptor file's fd for advisory image locking.
impl disk_file::DiskFd for VmdkDisk {
    fn fd(&self) -> BorrowedDiskFd<'_> {
        BorrowedDiskFd::new(self.inner.as_raw_fd())
    }
}

impl disk_file::Geometry for VmdkDisk {
    fn topology(&self) -> DiskTopology {
        self.inner.topology()
    }
}

impl disk_file::SparseCapable for VmdkDisk {}

// Flat VMDK keeps no in-memory format metadata, so no-op.
impl disk_file::MetadataSync for VmdkDisk {}

impl disk_file::Resizable for VmdkDisk {
    fn resize(&mut self, _size: u64) -> BlockResult<()> {
        Err(BlockError::new(
            BlockErrorKind::UnsupportedFeature,
            DiskFileError::ResizeError(io::Error::other(
                "resize not supported for flat VMDK",
            )),
        )
        .with_op(ErrorOp::Resize))
    }
}

impl disk_file::DiskFile for VmdkDisk {}

impl disk_file::AsyncDiskFile for VmdkDisk {
    fn try_clone(&self) -> BlockResult<Box<dyn disk_file::AsyncDiskFile>> {
        Ok(Box::new(VmdkDisk {
            inner: self.inner.clone(),
        }))
    }

    fn create_async_io(
        &self,
        ring_depth: u32,
    ) -> BlockResult<Box<dyn AsyncIo>> {
        // VMDK provides a synchronous, extent-aware worker, so the io_uring
        // ring depth is unused here.
        let _ = ring_depth;

        Ok(Box::new(FlatVmdkSync::new(
            self.inner.extents(),
            self.inner.virtual_block_size(),
        )))
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::fs::OpenOptions;
    use std::io::Write;
    use std::os::unix::fs::FileExt;
    use std::os::unix::io::AsRawFd;
    use std::path::PathBuf;
    use std::sync::Arc;

    use virtio_bindings::virtio_blk::VIRTIO_BLK_T_FLUSH;
    use virtio_bindings::virtio_blk::VIRTIO_BLK_T_OUT;
    use vm_memory::Bytes;
    use vm_memory::GuestAddress;
    use vm_memory::GuestMemoryMmap;
    use vmm_sys_util::tempdir::TempDir;

    use super::*;
    use crate::ImageType;
    use crate::async_io::AsyncIoError;
    use crate::async_io::OwnedIoBuffer;
    use crate::disk_file::AsyncDiskFile;
    use crate::disk_file::DiskFd;
    use crate::disk_file::DiskSize;
    use crate::disk_file::PhysicalSize;
    use crate::disk_file::Resizable;
    use crate::factory::DiskOpenOptions;
    use crate::factory::open_disk;
    use crate::formats::vmdk::descriptor::ExtentAccess;
    use crate::test_util::IoMode;
    use crate::test_util::check_direct_io_4k;
    use crate::test_util::execute_virtio_blk_request;
    use crate::test_util::read_disk_data;
    use crate::test_util::read_disk_range;
    use crate::test_util::require_direct_io;
    use crate::test_util::shared::QemuImgCommand;

    const SECTOR: u64 = 512;
    const DATA_ADDRESS: GuestAddress = GuestAddress(0x10000);

    #[test]
    fn direct_io_4k_vmdk() {
        check_direct_io_4k(
            ImageType::FlatVmdk,
            "vmdk",
            "subformat=monolithicFlat",
        );
    }

    // Builds a flat VMDK in `dir`: a descriptor plus one backing data file per
    // extent. When `allocate` is true the extent files are filled with real
    // blocks (fixed / pre-allocated layout used in practice), otherwise they
    // are created sparse via `set_len` (declared length but no allocated
    // blocks). `extents` entries are (filename, access, sectors). Returns the
    // descriptor path.
    fn build_flat_vmdk(
        dir: &Path,
        create_type: &str,
        extents: &[(&str, &str, u64)],
        allocate: bool,
    ) -> PathBuf {
        let mut desc = String::from("# Disk DescriptorFile\n");
        desc.push_str("version=1\n");
        desc.push_str("CID=fffffffe\n");
        desc.push_str("parentCID=ffffffff\n");
        desc.push_str(&format!("createType={create_type}\n"));
        desc.push_str("# Extent description\n");

        for (filename, access, sectors) in extents {
            let mut data = File::create(dir.join(filename)).unwrap();
            if allocate {
                data.write_all(&vec![0u8; (sectors * SECTOR) as usize])
                    .unwrap();
            } else {
                data.set_len(sectors * SECTOR).unwrap();
            }
            data.sync_all().unwrap();
            desc.push_str(&format!("{access} {sectors} FLAT \"{filename}\"\n"));
        }

        desc.push_str("# The Disk Data Base\n");
        desc.push_str("ddb.adapterType = \"ide\"\n");

        let desc_path = dir.join("disk.vmdk");
        let mut df = File::create(&desc_path).unwrap();
        df.write_all(desc.as_bytes()).unwrap();
        df.sync_all().unwrap();
        desc_path
    }

    // Sparse extents.
    fn write_flat_vmdk(
        dir: &Path,
        create_type: &str,
        extents: &[(&str, &str, u64)],
    ) -> PathBuf {
        build_flat_vmdk(dir, create_type, extents, false)
    }

    // Fully pre-allocated extents.
    fn write_flat_vmdk_allocated(
        dir: &Path,
        create_type: &str,
        extents: &[(&str, &str, u64)],
    ) -> PathBuf {
        build_flat_vmdk(dir, create_type, extents, true)
    }

    fn open_descriptor(path: &Path) -> File {
        File::open(path).unwrap()
    }

    // Writes a descriptor referencing `extent_lines` verbatim (no backing data
    // files are created). Used to exercise `FlatVmdk::new`'s per-extent
    // validation, whose zero-size/overflow checks all run before an extent file
    // would be opened.
    fn write_descriptor(
        dir: &Path,
        create_type: &str,
        extent_lines: &[&str],
    ) -> PathBuf {
        let mut desc = String::from("# Disk DescriptorFile\n");
        desc.push_str("version=1\n");
        desc.push_str("CID=fffffffe\n");
        desc.push_str("parentCID=ffffffff\n");
        desc.push_str(&format!("createType={create_type}\n"));
        desc.push_str("# Extent description\n");
        for line in extent_lines {
            desc.push_str(line);
            desc.push('\n');
        }
        desc.push_str("# The Disk Data Base\n");
        desc.push_str("ddb.adapterType = \"ide\"\n");

        let desc_path = dir.join("disk.vmdk");
        let mut df = File::create(&desc_path).unwrap();
        df.write_all(desc.as_bytes()).unwrap();
        df.sync_all().unwrap();
        desc_path
    }

    fn round_trip_options(path: &Path, io_mode: IoMode) -> DiskOpenOptions<'_> {
        DiskOpenOptions {
            path,
            readonly: false,
            direct: io_mode.is_direct(),
            sparse: false,
            backing_files: true,
            disable_io_uring: true,
            disable_aio: true,
        }
    }

    fn write_and_flush(
        io: &mut dyn AsyncIo,
        mem: &Arc<GuestMemoryMmap<()>>,
        offset: u64,
        payload: &[u8],
        disk_size: u64,
    ) {
        mem.write_slice(payload, DATA_ADDRESS).unwrap();
        execute_virtio_blk_request(
            io,
            mem,
            VIRTIO_BLK_T_OUT,
            offset,
            (DATA_ADDRESS, payload.len()),
            disk_size,
            2,
        );
        execute_virtio_blk_request(
            io,
            mem,
            VIRTIO_BLK_T_FLUSH,
            0,
            (DATA_ADDRESS, 0),
            disk_size,
            3,
        );
    }

    fn assert_data_round_trip(split: bool, io_mode: IoMode) {
        const EXTENT_SIZE: usize = 1024 * 1024;
        const DISK_SIZE: usize = 2 * EXTENT_SIZE;
        const IO_SIZE: usize = 4096;

        let dir = TempDir::new().unwrap();
        let mut expected: Vec<u8> =
            (0..DISK_SIZE).map(|offset| (offset % 251) as u8).collect();
        let image = if split {
            fs::write(
                dir.as_path().join("first-flat.vmdk"),
                &expected[..EXTENT_SIZE],
            )
            .unwrap();
            fs::write(
                dir.as_path().join("second-flat.vmdk"),
                &expected[EXTENT_SIZE..],
            )
            .unwrap();
            write_descriptor(
                dir.as_path(),
                "\"twoGbMaxExtentFlat\"",
                &[
                    "RW 2048 FLAT \"first-flat.vmdk\" 0",
                    "RW 2048 FLAT \"second-flat.vmdk\" 0",
                ],
            )
        } else {
            let raw = dir.as_path().join("source.raw");
            let image = dir.as_path().join("disk.vmdk");
            fs::write(&raw, &expected).unwrap();
            QemuImgCommand::new()
                .convert("raw", "vmdk", "subformat=monolithicFlat")
                .args(&[raw.to_str().unwrap(), image.to_str().unwrap()])
                .run("Failed to create monolithic flat VMDK fixture");
            image
        };

        let options = round_trip_options(&image, io_mode);
        let mem = Arc::new(
            GuestMemoryMmap::<()>::from_ranges(&[(
                GuestAddress(0),
                DISK_SIZE + 0x20000,
            )])
            .unwrap(),
        );
        let disk = open_disk(&options, ImageType::FlatVmdk).unwrap();
        assert_eq!(disk.logical_size().unwrap(), DISK_SIZE as u64);
        let mut io = disk.create_async_io(1).unwrap();
        assert_eq!(
            read_disk_data(io.as_mut(), &mem, DATA_ADDRESS, DISK_SIZE),
            expected
        );

        let offset = EXTENT_SIZE - IO_SIZE;
        let payload = &mut expected[offset..offset + 2 * IO_SIZE];
        payload[..IO_SIZE].fill(0xa0);
        payload[IO_SIZE..].fill(0xb1);
        write_and_flush(
            io.as_mut(),
            &mem,
            offset as u64,
            payload,
            DISK_SIZE as u64,
        );
        drop(io);
        drop(disk);

        let disk = open_disk(&options, ImageType::FlatVmdk).unwrap();
        let mut io = disk.create_async_io(1).unwrap();
        assert_eq!(
            read_disk_data(io.as_mut(), &mem, DATA_ADDRESS, DISK_SIZE),
            expected
        );
        for offset in [DISK_SIZE - IO_SIZE, DISK_SIZE] {
            let buffer = OwnedIoBuffer::from_vec(vec![0xcc; 2 * IO_SIZE]);
            let error = io
                .write_from_vec(offset as libc::off_t, buffer, 4)
                .unwrap_err();
            assert!(matches!(error, AsyncIoError::WriteVectored(source)
                if source.kind() == io::ErrorKind::InvalidData));
        }
        assert_eq!(disk.logical_size().unwrap(), DISK_SIZE as u64);
        drop(io);
        drop(disk);

        let image_path = image.to_str().unwrap();
        QemuImgCommand::new()
            .check(image_path)
            .run("Flat VMDK fixture failed its consistency check");
        let readback = dir.as_path().join("readback.raw");
        QemuImgCommand::new()
            .convert("vmdk", "raw", "")
            .args(&[image_path, readback.to_str().unwrap()])
            .run("Failed to read flat VMDK fixture with qemu-img");
        assert_eq!(fs::read(readback).unwrap(), expected);
    }

    #[test]
    fn flat_vmdk_data_round_trip() {
        for split in [false, true] {
            assert_data_round_trip(split, IoMode::Buffered);
        }
    }

    #[test]
    fn flat_vmdk_direct_io_data_round_trip() {
        require_direct_io!();
        for split in [false, true] {
            assert_data_round_trip(split, IoMode::Direct);
        }
    }

    fn assert_extent_contents(path: &Path, offset: u64, expected: &[u8]) {
        let file = File::open(path).unwrap();
        let mut contents = vec![0; expected.len()];
        file.read_exact_at(&mut contents, offset).unwrap();
        assert_eq!(contents, expected);
    }

    fn assert_two_gib_extent_round_trip(io_mode: IoMode) {
        const BOUNDARY: u64 = 2 << 30;
        const IO_SIZE: usize = 4096;
        let dir = TempDir::new().unwrap();
        let image = dir.as_path().join("disk.vmdk");
        let image_path = image.to_str().unwrap();
        QemuImgCommand::new()
            .create("vmdk", "subformat=twoGbMaxExtentFlat")
            .args(&[image_path, "3G"])
            .run("Failed to create split flat VMDK fixture");
        let options = round_trip_options(&image, io_mode);
        let disk_size = 3 << 30;
        let offset = BOUNDARY - IO_SIZE as u64;
        let mem = Arc::new(
            GuestMemoryMmap::<()>::from_ranges(&[(GuestAddress(0), 0x20000)])
                .unwrap(),
        );
        let mut payload = [0xa0; 2 * IO_SIZE];
        payload[IO_SIZE..].fill(0xb1);
        let disk = open_disk(&options, ImageType::FlatVmdk).unwrap();
        assert_eq!(disk.logical_size().unwrap(), disk_size);
        let mut backend_io = disk.create_async_io(1).unwrap();
        write_and_flush(backend_io.as_mut(), &mem, offset, &payload, disk_size);
        drop(backend_io);
        drop(disk);

        let disk = open_disk(&options, ImageType::FlatVmdk).unwrap();
        let mut backend_io = disk.create_async_io(1).unwrap();
        assert_eq!(
            read_disk_range(
                backend_io.as_mut(),
                &mem,
                DATA_ADDRESS,
                offset,
                payload.len(),
                disk_size
            ),
            payload
        );
        drop(backend_io);
        drop(disk);

        assert_extent_contents(
            &dir.as_path().join("disk-f001.vmdk"),
            offset,
            &payload[..IO_SIZE],
        );
        assert_extent_contents(
            &dir.as_path().join("disk-f002.vmdk"),
            0,
            &payload[IO_SIZE..],
        );

        QemuImgCommand::new()
            .check(image_path)
            .run("Split flat VMDK fixture failed its consistency check");
    }

    #[test]
    fn flat_vmdk_two_gib_extent_round_trip() {
        assert_two_gib_extent_round_trip(IoMode::Buffered);
    }

    #[test]
    fn flat_vmdk_two_gib_extent_direct_io_round_trip() {
        require_direct_io!();
        assert_two_gib_extent_round_trip(IoMode::Direct);
    }

    #[test]
    fn logical_and_physical_size_single_extent() {
        let dir = TempDir::new_with_prefix("/tmp/vmdk-test").unwrap();
        let path = write_flat_vmdk(
            dir.as_path(),
            "monolithicFlat",
            &[("disk-flat.vmdk", "RW", 2048)],
        );
        let disk =
            VmdkDisk::new(open_descriptor(&path), &path, false, false).unwrap();

        assert_eq!(disk.logical_size().unwrap(), 2048 * SECTOR);
        // The extent is created sparse (`set_len`), so no blocks are allocated
        // and the `st_blocks`-based physical size is 0.
        assert_eq!(disk.physical_size().unwrap(), 0);
    }

    #[test]
    fn logical_size_sums_multiple_extents() {
        let dir = TempDir::new_with_prefix("/tmp/vmdk-test").unwrap();
        let path = write_flat_vmdk(
            dir.as_path(),
            "twoGbMaxExtentFlat",
            &[("s001.vmdk", "RW", 2048), ("s002.vmdk", "RW", 1024)],
        );
        let disk =
            VmdkDisk::new(open_descriptor(&path), &path, false, false).unwrap();

        assert_eq!(disk.logical_size().unwrap(), (2048 + 1024) * SECTOR);
        // Sparse extents: no blocks are allocated, so physical size is 0.
        assert_eq!(disk.physical_size().unwrap(), 0);
    }

    #[test]
    fn physical_size_matches_fully_allocated_extents() {
        let dir = TempDir::new_with_prefix("/tmp/vmdk-test").unwrap();
        let path = write_flat_vmdk_allocated(
            dir.as_path(),
            "twoGbMaxExtentFlat",
            &[("s001.vmdk", "RW", 2048), ("s002.vmdk", "RW", 1024)],
        );
        let disk =
            VmdkDisk::new(open_descriptor(&path), &path, false, false).unwrap();

        // Fully pre-allocated extents: host allocation (st_blocks) equals the
        // declared logical size.
        assert_eq!(disk.logical_size().unwrap(), (2048 + 1024) * SECTOR);
        assert_eq!(disk.physical_size().unwrap(), (2048 + 1024) * SECTOR);
    }

    #[test]
    fn fd_exposes_descriptor_file() {
        let dir = TempDir::new_with_prefix("/tmp/vmdk-test").unwrap();
        let path = write_flat_vmdk(
            dir.as_path(),
            "monolithicFlat",
            &[("disk-flat.vmdk", "RW", 64)],
        );
        let file = open_descriptor(&path);
        let expected = file.as_raw_fd();

        let disk = VmdkDisk::new(file, &path, false, false).unwrap();

        assert_eq!(disk.fd().as_raw_fd(), expected);
    }

    // An out-of-range request must be rejected, not abort while formatting
    // the error message describing it.
    #[test]
    fn out_of_range_request_reports_error_without_overflow() {
        let dir = TempDir::new().unwrap();
        let path = build_flat_vmdk(
            dir.as_path(),
            "monolithicFlat",
            &[("e-flat.vmdk", "RW", 8)],
            true,
        );
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        let disk = VmdkDisk::new(file, &path, false, false).unwrap();
        let mut io = disk.create_async_io(1).unwrap();

        let buffer = OwnedIoBuffer::from_vec(vec![0u8; 512]);
        let result = io.read_to_vec(u64::MAX as libc::off_t, buffer, 0);

        assert!(result.is_err());
    }

    #[test]
    fn readonly_open_downgrades_rw_extent() {
        // The caller asked for a read-only disk, so the "RW" extent must be
        // opened without write access even though the descriptor allows it.
        let dir = TempDir::new_with_prefix("/tmp/vmdk-ro-test").unwrap();
        let path = write_flat_vmdk_allocated(
            dir.as_path(),
            "monolithicFlat",
            &[("disk-flat.vmdk", "RW", 8)],
        );
        let disk =
            VmdkDisk::new(open_descriptor(&path), &path, true, false).unwrap();

        let extents = disk.inner.extents();
        assert_eq!(extents.len(), 1);
        assert_eq!(extents[0].access, ExtentAccess::ReadOnly);
        assert!(
            !extents[0].file.as_ref().unwrap().is_writable(),
            "extent fd must not carry write access for a readonly open"
        );

        // And a write through the disk is refused rather than silently
        // reaching the host file.
        let mut io = disk.create_async_io(1).unwrap();
        let buffer = OwnedIoBuffer::from_vec(vec![0xAAu8; 512]);
        assert!(io.write_from_vec(0, buffer, 0).is_err());
    }

    #[test]
    fn writable_open_keeps_rw_extent_writable() {
        // Without a readonly request the descriptor's "RW" is honoured.
        let dir = TempDir::new_with_prefix("/tmp/vmdk-rw-test").unwrap();
        let path = write_flat_vmdk_allocated(
            dir.as_path(),
            "monolithicFlat",
            &[("disk-flat.vmdk", "RW", 8)],
        );
        let disk =
            VmdkDisk::new(open_descriptor(&path), &path, false, false).unwrap();

        let extents = disk.inner.extents();
        assert_eq!(extents[0].access, ExtentAccess::ReadWrite);
        assert!(extents[0].file.as_ref().unwrap().is_writable());
    }

    #[test]
    fn descriptor_rdonly_extent_stays_readonly_for_writable_open() {
        // A descriptor-declared RDONLY extent stays read-only even when the
        // caller did not ask for a readonly disk.
        let dir = TempDir::new_with_prefix("/tmp/vmdk-rdonly-test").unwrap();
        let path = write_flat_vmdk_allocated(
            dir.as_path(),
            "monolithicFlat",
            &[("disk-flat.vmdk", "RDONLY", 8)],
        );
        let disk =
            VmdkDisk::new(open_descriptor(&path), &path, false, false).unwrap();

        let extents = disk.inner.extents();
        assert_eq!(extents[0].access, ExtentAccess::ReadOnly);
        assert!(!extents[0].file.as_ref().unwrap().is_writable());

        let mut io = disk.create_async_io(1).unwrap();
        let buffer = OwnedIoBuffer::from_vec(vec![0xAAu8; 512]);
        assert!(io.write_from_vec(0, buffer, 0).is_err());
    }

    #[test]
    fn resize_is_unsupported() {
        let dir = TempDir::new_with_prefix("/tmp/vmdk-test").unwrap();
        let path = write_flat_vmdk(
            dir.as_path(),
            "monolithicFlat",
            &[("disk-flat.vmdk", "RW", 64)],
        );
        let mut disk =
            VmdkDisk::new(open_descriptor(&path), &path, false, false).unwrap();

        let err = disk.resize(4096).unwrap_err();
        assert_eq!(err.kind(), BlockErrorKind::UnsupportedFeature);
    }

    #[test]
    fn try_clone_preserves_size() {
        let dir = TempDir::new_with_prefix("/tmp/vmdk-test").unwrap();
        let path = write_flat_vmdk(
            dir.as_path(),
            "monolithicFlat",
            &[("disk-flat.vmdk", "RW", 2048)],
        );
        let disk =
            VmdkDisk::new(open_descriptor(&path), &path, false, false).unwrap();

        let cloned = disk.try_clone().unwrap();
        assert_eq!(
            cloned.logical_size().unwrap(),
            disk.logical_size().unwrap()
        );
    }

    #[test]
    fn new_rejects_zero_sector_extent() {
        let dir = TempDir::new_with_prefix("/tmp/vmdk-zero-test").unwrap();
        let path = write_descriptor(
            dir.as_path(),
            "monolithicFlat",
            &["RW 0 FLAT \"disk-flat.vmdk\""],
        );

        let err = FlatVmdk::new(open_descriptor(&path), &path, false, false)
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn new_rejects_extent_size_overflow() {
        // size_in_sectors * 512 must fit in a u64.
        let dir = TempDir::new_with_prefix("/tmp/vmdk-ovf-size-test").unwrap();
        let line = format!("RW {} FLAT \"disk-flat.vmdk\"", u64::MAX);
        let path =
            write_descriptor(dir.as_path(), "monolithicFlat", &[line.as_str()]);

        let err = FlatVmdk::new(open_descriptor(&path), &path, false, false)
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn new_rejects_extent_file_offset_overflow() {
        // The offset * 512 must fit in a u64.
        let dir =
            TempDir::new_with_prefix("/tmp/vmdk-ovf-offset-test").unwrap();
        let line = format!("RW 1 FLAT \"disk-flat.vmdk\" {}", u64::MAX);
        let path =
            write_descriptor(dir.as_path(), "monolithicFlat", &[line.as_str()]);

        let err = FlatVmdk::new(open_descriptor(&path), &path, false, false)
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn new_rejects_extent_file_range_overflow() {
        // Each of offset*512 and size*512 fits in a u64, but their sum (the
        // last byte the extent addresses in its backing file)
        // overflows.
        let dir = TempDir::new_with_prefix("/tmp/vmdk-ovf-range-test").unwrap();
        // offset_in_sectors = floor(u64::MAX / 512) => offset bytes = u64::MAX
        // - 511, size 1 sector (512 bytes) pushes the end one byte past
        // u64::MAX.
        let offset = u64::MAX / 512;
        let line = format!("RW 1 FLAT \"disk-flat.vmdk\" {offset}");
        let path =
            write_descriptor(dir.as_path(), "monolithicFlat", &[line.as_str()]);

        let err = FlatVmdk::new(open_descriptor(&path), &path, false, false)
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn new_rejects_total_virtual_size_overflow() {
        // Two extents whose individual lengths fit in a u64 but whose running
        // sum (the total virtual disk size) overflows. size = 2^55 - 1 =>
        // length = 2^64 - 512, two of them overflow the total.
        let dir = TempDir::new_with_prefix("/tmp/vmdk-ovf-total-test").unwrap();
        let size = (1u64 << 55) - 1;
        let l1 = format!("NOACCESS {size} FLAT \"s001.vmdk\"");
        let l2 = format!("NOACCESS {size} FLAT \"s002.vmdk\"");
        let path = write_descriptor(
            dir.as_path(),
            "twoGbMaxExtentFlat",
            &[l1.as_str(), l2.as_str()],
        );

        let err = FlatVmdk::new(open_descriptor(&path), &path, false, false)
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }
}
