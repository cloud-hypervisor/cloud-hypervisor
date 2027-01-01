// Copyright 2026 The Cloud Hypervisor Authors. All rights reserved.
//
// SPDX-License-Identifier: Apache-2.0

//! Shared helpers for block unit tests.

use std::env;
use std::ffi::OsStr;
use std::ffi::OsString;
use std::fs::OpenOptions;
use std::os::unix::fs::OpenOptionsExt;
use std::process::Command;
use std::sync::Arc;
use std::thread;
use std::time::Duration;
use std::time::Instant;

use virtio_bindings::virtio_blk::VIRTIO_BLK_T_DISCARD;
use virtio_bindings::virtio_blk::VIRTIO_BLK_T_FLUSH;
use virtio_bindings::virtio_blk::VIRTIO_BLK_T_IN;
use virtio_bindings::virtio_blk::VIRTIO_BLK_T_OUT;
use virtio_bindings::virtio_blk::VIRTIO_BLK_T_WRITE_ZEROES;
use virtio_bindings::virtio_ring::VRING_DESC_F_NEXT;
use virtio_bindings::virtio_ring::VRING_DESC_F_WRITE;
use virtio_queue::QueueT;
use vm_memory::Bytes;
use vm_memory::GuestAddress;
use vm_memory::GuestAddressSpace;
use vm_memory::GuestMemoryAtomic;
use vm_memory::GuestMemoryMmap;
use vm_virtio::queue::testing::VirtQueue;
use vmm_sys_util::tempdir::TempDir;
use vmm_sys_util::tempfile::TempFile;

use self::shared::QemuImgCommand;
use crate::DiskTopology;
use crate::ImageType;
use crate::Request;
use crate::SECTOR_SIZE;
use crate::aligned_buffer::AlignedBuffer;
use crate::async_io::AsyncIo;
use crate::async_io::AsyncIoCompletion;
use crate::factory::DiskOpenOptions;
use crate::factory::open_disk;

#[path = "../../cloud-hypervisor/tests/common/mod.rs"]
pub mod shared;

const TEST_SUBPROCESS_ARG: &str = "CH_BLOCK_TEST_SUBPROCESS_ARG";

pub(crate) fn test_subprocess_arg() -> Option<OsString> {
    env::var_os(TEST_SUBPROCESS_ARG)
}

pub(crate) fn run_test_subprocess(test_path: &str, arg: impl AsRef<OsStr>) {
    let (_, test_name) = test_path.split_once("::").unwrap();
    let output = Command::new(env::current_exe().unwrap())
        .args(["--exact", test_name])
        .env(TEST_SUBPROCESS_ARG, arg)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
}

fn wait_for_completion(io: &mut dyn AsyncIo) -> AsyncIoCompletion {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(completion) = io.next_completed_request() {
            return completion;
        }
        assert!(
            Instant::now() < deadline,
            "Timed out waiting for block completion"
        );
        thread::yield_now();
    }
}

pub(crate) fn execute_virtio_blk_request(
    io: &mut dyn AsyncIo,
    mem: &Arc<GuestMemoryMmap<()>>,
    request_type: u32,
    offset: u64,
    (data_address, len): (GuestAddress, usize),
    disk_size: u64,
    user_data: u64,
) {
    assert!(offset.is_multiple_of(SECTOR_SIZE));
    mem.write_obj(request_type.to_le(), GuestAddress(0x8000))
        .unwrap();
    mem.write_obj((offset / SECTOR_SIZE).to_le(), GuestAddress(0x8008))
        .unwrap();
    let guest_queue = VirtQueue::new(GuestAddress(0x1000), mem.as_ref(), 4);
    guest_queue.dtable[0].set(
        0x8000,
        16,
        VRING_DESC_F_NEXT as u16,
        if request_type == VIRTIO_BLK_T_FLUSH {
            2
        } else {
            1
        },
    );
    let data_flags = if request_type == VIRTIO_BLK_T_IN {
        VRING_DESC_F_NEXT | VRING_DESC_F_WRITE
    } else {
        VRING_DESC_F_NEXT
    };
    guest_queue.dtable[1].set(
        data_address.0,
        len.try_into().unwrap(),
        data_flags as u16,
        2,
    );
    guest_queue.dtable[2].set(0x9000, 1, VRING_DESC_F_WRITE as u16, 0);
    guest_queue.avail.ring[0].set(0);
    guest_queue.avail.idx.set(1);

    let mem_atomic = GuestMemoryAtomic::new(mem.as_ref().clone());
    let mut queue = guest_queue.create_queue();
    let mut chain = queue.pop_descriptor_chain(mem_atomic.memory()).unwrap();
    let (request, status_addr) = Request::parse(&mut chain, None);
    assert_eq!(status_addr, Some(GuestAddress(0x9000)));
    let mut request = request.unwrap();
    request.may_unmap = request_type == VIRTIO_BLK_T_WRITE_ZEROES;
    let result = request
        .execute_async(
            Arc::clone(mem),
            disk_size / SECTOR_SIZE,
            io,
            &[],
            user_data,
        )
        .unwrap();
    assert!(result.async_complete);
    if let Some(operation) = result.batch_request {
        io.submit_batch_requests(vec![operation]).unwrap();
    }
    let mut completion = wait_for_completion(io);
    assert_eq!(completion.user_data, user_data);
    let expected = match request_type {
        VIRTIO_BLK_T_DISCARD | VIRTIO_BLK_T_WRITE_ZEROES => 0,
        _ => len as i32,
    };
    assert_eq!(completion.result, expected);
    request
        .complete_async(mem.as_ref(), &mut completion)
        .unwrap();
}

pub(crate) fn read_disk_data(
    io: &mut dyn AsyncIo,
    mem: &Arc<GuestMemoryMmap<()>>,
    data_address: GuestAddress,
    len: usize,
) -> Vec<u8> {
    read_disk_range(io, mem, data_address, 0, len, len as u64)
}

pub(crate) fn read_disk_range(
    io: &mut dyn AsyncIo,
    mem: &Arc<GuestMemoryMmap<()>>,
    data_address: GuestAddress,
    offset: u64,
    len: usize,
    disk_size: u64,
) -> Vec<u8> {
    let mut data = vec![0x5a; len];
    mem.write_slice(&data, data_address).unwrap();
    execute_virtio_blk_request(
        io,
        mem,
        VIRTIO_BLK_T_IN,
        offset,
        (data_address, len),
        disk_size,
        1,
    );
    mem.read_slice(&mut data, data_address).unwrap();
    data
}

#[derive(Clone, Copy)]
pub(crate) enum IoMode {
    Buffered,
    Direct,
}

impl IoMode {
    pub(crate) fn is_direct(&self) -> bool {
        matches!(self, Self::Direct)
    }
}

/// Returns whether the filesystem supports O_DIRECT reads.
pub(crate) fn direct_io_supported() -> bool {
    let Ok(tmp) = TempFile::new() else {
        return false;
    };
    if tmp.as_file().set_len(1 << 20).is_err() {
        return false;
    }
    let Ok(file) = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECT)
        .open(tmp.as_path())
    else {
        return false;
    };
    let Ok(mut buf) = AlignedBuffer::new(0, 4096, 4096) else {
        return false;
    };
    buf.read_from(&file).is_ok()
}

/// Skips the current test when the filesystem does not support O_DIRECT.
macro_rules! require_direct_io {
    () => {
        if !$crate::test_util::direct_io_supported() {
            eprintln!("skipping: O_DIRECT not supported on this filesystem");
            return;
        }
    };
}

pub(crate) use require_direct_io;

pub(crate) fn check_direct_io_4k(
    image_type: ImageType,
    format: &str,
    format_options: &str,
) {
    require_direct_io!();
    check_aligned_io_4k(image_type, format, format_options, IoMode::Direct);
}

pub(crate) fn check_aligned_io_4k(
    image_type: ImageType,
    format: &str,
    format_options: &str,
    mode: IoMode,
) {
    const OFFSET: u64 = 4096;
    const LENGTH: usize = 8 * 4096;
    let dir = TempDir::new().unwrap();
    let path = dir.as_path().join("disk.vmdk");
    QemuImgCommand::new()
        .create(format, format_options)
        .args(&[path.to_str().unwrap(), "64M"])
        .run(&format!("Failed to create {image_type} image"));

    let disk = open_disk(
        &DiskOpenOptions {
            path: &path,
            readonly: false,
            direct: mode.is_direct(),
            sparse: true,
            backing_files: image_type == ImageType::FlatVmdk,
            disable_io_uring: true,
            disable_aio: true,
        },
        image_type,
    )
    .unwrap();

    let expected = match image_type {
        _ if !mode.is_direct() => None,
        ImageType::Qcow2 | ImageType::Vhdx => Some(SECTOR_SIZE),
        _ => {
            let backing_path = if image_type == ImageType::FlatVmdk {
                path.with_file_name("disk-flat.vmdk")
            } else {
                path
            };
            let file = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_DIRECT)
                .open(backing_path)
                .unwrap();
            Some(DiskTopology::probe(&file).unwrap().logical_block_size)
        }
    };
    if let Some(expected) = expected {
        assert_eq!(disk.topology().logical_block_size, expected);
    }

    let disk_size = disk.logical_size().unwrap();
    let mut io = disk.create_async_io(4).unwrap();
    let payload = GuestAddress(0xa000);
    let mem = Arc::new(
        GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x12000)]).unwrap(),
    );
    let pattern = vec![0xA5; LENGTH];
    mem.write_slice(&pattern, payload).unwrap();
    execute_virtio_blk_request(
        io.as_mut(),
        &mem,
        VIRTIO_BLK_T_OUT,
        OFFSET,
        (payload, LENGTH),
        disk_size,
        1,
    );
    execute_virtio_blk_request(
        io.as_mut(),
        &mem,
        VIRTIO_BLK_T_FLUSH,
        0,
        (payload, 0),
        disk_size,
        2,
    );
    assert_eq!(
        read_disk_range(io.as_mut(), &mem, payload, OFFSET, LENGTH, disk_size),
        pattern
    );
}
