// Copyright © 2021 Intel Corporation
//
// Copyright 2026 The Cloud Hypervisor Authors. All rights reserved.
//
// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// SPDX-License-Identifier: Apache-2.0 AND BSD-3-Clause

//! QCOW2 async disk backend.

use std::io;
use std::os::unix::io::AsRawFd;
use std::sync::Arc;

use vmm_sys_util::eventfd::EventFd;

use super::common::cow_write_sync;
use super::common::deallocate_range_result;
use super::common::scatter_read_sync;
use super::decoder::Decoder;
use super::metadata::BackingRead;
use super::metadata::ClusterReadMapping;
use super::metadata::QcowMetadata;
use super::qcow_raw_file::QcowRawFile;
use crate::async_io::AsyncIo;
use crate::async_io::AsyncIoCompletion;
use crate::async_io::AsyncIoError;
use crate::async_io::AsyncIoOperation;
use crate::async_io::AsyncIoResult;
use crate::async_io::UringDataIo;

/// Per queue QCOW2 I/O worker using io_uring.
///
/// Reads whose clusters are all allocated in this image and adjacent in
/// the image file are submitted to io_uring for true asynchronous
/// completion. All other reads (zero, compressed or backing clusters,
/// or allocated clusters that are not adjacent) fall back to
/// synchronous I/O with synthetic completions.
///
/// Writes are synchronous because metadata allocation must complete
/// before the host offset is known.
pub(super) struct QcowAsync {
    metadata: Arc<QcowMetadata>,
    // Drop before data_file so pending SQEs can be submitted while fd is
    // valid.
    data_io: UringDataIo,
    data_file: QcowRawFile,
    backing_file: Option<Arc<dyn BackingRead>>,
    sparse: bool,
    cluster_size: u64,
    decoder: Arc<dyn Decoder>,
}

impl QcowAsync {
    pub(crate) fn new(
        metadata: Arc<QcowMetadata>,
        data_file: QcowRawFile,
        backing_file: Option<Arc<dyn BackingRead>>,
        sparse: bool,
        ring_depth: u32,
    ) -> io::Result<Self> {
        Ok(QcowAsync {
            cluster_size: metadata.cluster_size(),
            decoder: metadata.decoder(),
            metadata,
            data_io: UringDataIo::new(ring_depth)?,
            data_file,
            backing_file,
            sparse,
        })
    }

    fn async_error_result(error: &AsyncIoError) -> i32 {
        let io_error = match error {
            AsyncIoError::ReadVectored(e)
            | AsyncIoError::WriteVectored(e)
            | AsyncIoError::SubmitBatchRequests(e)
            | AsyncIoError::Fsync(e)
            | AsyncIoError::PunchHole(e)
            | AsyncIoError::WriteZeroes(e) => e,
        };
        -io_error.raw_os_error().unwrap_or(libc::EIO)
    }

    fn inject_operation_completion(
        &mut self,
        op: AsyncIoOperation,
        result: i32,
    ) {
        self.data_io
            .inject_completion(AsyncIoCompletion::from_operation(op, result));
    }

    fn prepare_read_operation(
        &mut self,
        mut op: AsyncIoOperation,
    ) -> Result<Option<AsyncIoOperation>, Box<(AsyncIoOperation, AsyncIoError)>>
    {
        let total_len = op.total_len();
        let host_offset = match Self::resolve_read(
            &self.metadata,
            &self.data_file,
            &self.backing_file,
            op.offset() as u64,
            &mut op,
            total_len,
            self.cluster_size,
            &*self.decoder,
        ) {
            Ok(host_offset) => host_offset,
            Err(e) => return Err(Box::new((op, e))),
        };

        if let Some(host_offset) = host_offset {
            op.set_offset(host_offset as libc::off_t);
            Ok(Some(op))
        } else {
            self.inject_operation_completion(op, total_len as i32);
            Ok(None)
        }
    }

    fn complete_write_operation_sync(
        &mut self,
        op: AsyncIoOperation,
    ) -> Result<(), Box<(AsyncIoOperation, AsyncIoError)>> {
        // TODO Make writes async.
        // Writes are synchronous. Async writes require a multi step
        // state machine for COW (backing read, cluster allocation, data
        // write, L2 commit) with per request buffer lifetime tracking
        // and write ordering.
        let total_len = op.total_len();
        if let Err(e) = cow_write_sync(
            op.offset() as u64,
            &op,
            &self.metadata,
            &self.backing_file,
            self.cluster_size,
        ) {
            return Err(Box::new((op, e)));
        }

        self.inject_operation_completion(op, total_len as i32);
        Ok(())
    }
}

impl AsyncIo for QcowAsync {
    fn notifier(&self) -> &EventFd {
        self.data_io.notifier()
    }

    fn submit_data_operation(
        &mut self,
        op: AsyncIoOperation,
    ) -> AsyncIoResult<()> {
        if op.is_read() {
            match self.prepare_read_operation(op) {
                Ok(Some(op)) => {
                    self.data_io
                        .submit_operation(self.data_file.as_raw_fd(), op)
                        .map_err(AsyncIoError::ReadVectored)?;
                }
                Ok(None) => {}
                Err(e) => return Err(e.1),
            }
            Ok(())
        } else {
            self.complete_write_operation_sync(op).map_err(|e| e.1)
        }
    }

    fn fsync(&mut self, user_data: Option<u64>) -> AsyncIoResult<()> {
        self.metadata.flush().map_err(AsyncIoError::Fsync)?;
        if let Some(user_data) = user_data {
            self.data_io
                .inject_completion(AsyncIoCompletion::new(user_data, 0, None));
        }
        Ok(())
    }

    fn next_completed_request(&mut self) -> Option<AsyncIoCompletion> {
        self.data_io.next_completion()
    }

    fn punch_hole(
        &mut self,
        offset: u64,
        length: u64,
        user_data: u64,
    ) -> AsyncIoResult<()> {
        let result = deallocate_range_result(
            &self.metadata,
            &mut self.data_file,
            offset,
            length as usize,
            self.sparse,
            false,
            self.backing_file.as_deref(),
        );
        self.data_io
            .inject_completion(AsyncIoCompletion::new(user_data, result, None));
        Ok(())
    }

    fn write_zeroes(
        &mut self,
        offset: u64,
        length: u64,
        user_data: u64,
    ) -> AsyncIoResult<()> {
        let result = deallocate_range_result(
            &self.metadata,
            &mut self.data_file,
            offset,
            length as usize,
            self.sparse,
            true,
            self.backing_file.as_deref(),
        );
        self.data_io
            .inject_completion(AsyncIoCompletion::new(user_data, result, None));
        Ok(())
    }

    fn batch_requests_enabled(&self) -> bool {
        true
    }

    fn submit_batch_requests(
        &mut self,
        batch_request: Vec<AsyncIoOperation>,
    ) -> AsyncIoResult<()> {
        let mut async_reads = Vec::new();

        for op in batch_request {
            if op.is_read() {
                match self.prepare_read_operation(op) {
                    Ok(Some(op)) => async_reads.push(op),
                    Ok(None) => {}
                    Err(boxed) => {
                        let (op, e) = *boxed;
                        // The operation was not submitted to the kernel. Accept
                        // it at the qcow layer and surface the failure through
                        // the common completion path so batch acceptance
                        // remains all-or-none for the
                        // virtqueue.
                        let result = Self::async_error_result(&e);
                        self.inject_operation_completion(op, result);
                    }
                }
            } else if let Err(boxed) = self.complete_write_operation_sync(op) {
                let (op, e) = *boxed;
                let result = Self::async_error_result(&e);
                self.inject_operation_completion(op, result);
            }
        }

        if !async_reads.is_empty() {
            self.data_io
                .submit_batch(self.data_file.as_raw_fd(), async_reads)
                .map_err(AsyncIoError::SubmitBatchRequests)?;
        }

        Ok(())
    }
}

impl QcowAsync {
    /// Returns the host offset of a read whose clusters are all allocated in
    /// this image and adjacent in the file, so that one host read serves it.
    fn contiguous_host_offset(
        mappings: &[ClusterReadMapping],
        total_len: usize,
    ) -> Option<u64> {
        let mut start = None;
        let mut end = 0;
        for mapping in mappings {
            let ClusterReadMapping::Allocated { offset, length } = mapping
            else {
                return None;
            };
            if start.is_some() && *offset != end {
                return None;
            }
            start.get_or_insert(*offset);
            end = offset + length;
        }
        start.filter(|start| (end - start) as usize == total_len)
    }

    /// Resolves read mappings for a guest read request.
    ///
    /// Returns `Some(host_offset)` if the entire read falls within allocated
    /// clusters that are adjacent in the image file (fast path). Otherwise
    /// handles the read synchronously via `scatter_read_sync` and returns
    /// `None`.
    #[expect(clippy::too_many_arguments)]
    fn resolve_read(
        metadata: &QcowMetadata,
        data_file: &QcowRawFile,
        backing_file: &Option<Arc<dyn BackingRead>>,
        address: u64,
        op: &mut AsyncIoOperation,
        total_len: usize,
        cluster_size: u64,
        decoder: &dyn Decoder,
    ) -> AsyncIoResult<Option<u64>> {
        let has_backing = backing_file.is_some();
        let mappings = metadata
            .map_clusters_for_read(address, total_len, has_backing)
            .map_err(AsyncIoError::ReadVectored)?;

        // The fast path returns a host offset so the caller can submit a
        // single io_uring readv with the original iovecs.  This only works
        // without O_DIRECT because it requires I/O
        // size and file offset to be multiples of the device sector size.
        // Guest requests can be smaller (e.g. 512 byte UEFI reads on a
        // 4096 byte sector device), so O_DIRECT reads fall through to the
        // alignment aware synchronous path instead.
        if !data_file.file().is_direct()
            && let Some(host_offset) =
                Self::contiguous_host_offset(&mappings, total_len)
        {
            return Ok(Some(host_offset));
        }

        scatter_read_sync(
            mappings,
            op,
            data_file,
            backing_file,
            cluster_size,
            decoder,
        )?;
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use std::assert_matches;
    use std::io::ErrorKind;
    use std::io::Write;
    use std::mem;
    use std::sync::Arc;
    use std::thread;

    use vm_memory::Bytes;
    use vm_memory::GuestAddress;
    use vm_memory::GuestMemoryMmap;
    use vmm_sys_util::tempfile::TempFile;

    use super::*;
    use crate::async_io::AsyncIoCompletion;
    use crate::async_io::AsyncIoOperation;
    use crate::async_io::GuestMemoryTarget;
    use crate::async_io::OwnedIoBuffer;
    use crate::disk_file::AsyncDiskFile;
    use crate::formats::qcow::BackingFileConfig;
    use crate::formats::qcow::ImageType;
    use crate::formats::qcow::QcowDisk;
    use crate::formats::qcow::QcowTempDisk;
    use crate::formats::qcow::test_util::compress_allocated_clusters;
    use crate::test_util::require_direct_io;

    fn create_disk_with_data(
        file_size: u64,
        data: &[u8],
        offset: u64,
        sparse: bool,
    ) -> (TempFile, QcowDisk) {
        let temp_file = if data.is_empty() {
            QcowTempDisk::new(file_size, None, false, sparse, true)
                .unwrap()
                .into_tempfile()
        } else {
            let tmp_disk =
                QcowTempDisk::new(file_size, None, false, sparse, true)
                    .unwrap();
            tmp_disk.disk().write_all_at(offset, data);
            tmp_disk.into_tempfile()
        };
        let disk = QcowDisk::new(
            temp_file.as_file().try_clone().unwrap(),
            false,
            false,
            sparse,
            true,
        )
        .unwrap();
        (temp_file, disk)
    }

    fn create_overlay_disk_with_raw_backing_pattern(
        file_size: u64,
        value: u8,
    ) -> (TempFile, TempFile, QcowDisk) {
        let backing_temp = TempFile::new().unwrap();
        let backing_data = vec![value; file_size as usize];
        backing_temp.as_file().write_all(&backing_data).unwrap();
        backing_temp.as_file().sync_all().unwrap();
        let backing_path = backing_temp.as_path().to_str().unwrap().to_string();

        let backing_config = BackingFileConfig {
            path: backing_path,
            format: Some(ImageType::Raw),
        };
        let overlay_temp = QcowTempDisk::new(
            file_size,
            Some(&backing_config),
            false,
            true,
            false,
        )
        .unwrap()
        .into_tempfile();

        let disk = QcowDisk::new(
            overlay_temp.as_file().try_clone().unwrap(),
            false,
            true,
            true,
            true,
        )
        .unwrap();

        (backing_temp, overlay_temp, disk)
    }

    fn wait_for_completion(async_io: &mut dyn AsyncIo) -> AsyncIoCompletion {
        loop {
            if let Some(c) = async_io.next_completed_request() {
                return c;
            }
            // Drain the eventfd when signaled (io_uring or synthetic).
            if let Err(err) = async_io.notifier().read() {
                assert_matches!(
                    err.kind(),
                    ErrorKind::WouldBlock | ErrorKind::Interrupted,
                    "Failed to read completion eventfd: {err}"
                );
            }
        }
    }

    fn completion_tuple(completion: &AsyncIoCompletion) -> (u64, i32) {
        (completion.user_data, completion.result)
    }

    fn async_write(disk: &QcowDisk, offset: u64, data: &[u8]) {
        let mut async_io = disk.create_async_io(1).unwrap();
        async_io
            .write_from_vec(
                offset as libc::off_t,
                OwnedIoBuffer::from_vec(data.to_vec()),
                2,
            )
            .unwrap();
        let completion = wait_for_completion(async_io.as_mut());
        let (user_data, result) = completion_tuple(&completion);
        assert_eq!(user_data, 2);
        assert_eq!(
            result as usize,
            data.len(),
            "write should return requested length"
        );
    }

    fn async_read(disk: &QcowDisk, offset: u64, len: usize) -> Vec<u8> {
        let mut async_io = disk.create_async_io(1).unwrap();
        async_io
            .read_to_vec(
                offset as libc::off_t,
                OwnedIoBuffer::from_vec(vec![0xFF; len]),
                1,
            )
            .unwrap();
        let mut completion = wait_for_completion(async_io.as_mut());
        let (user_data, result) = completion_tuple(&completion);
        assert_eq!(user_data, 1);
        assert_eq!(result as usize, len, "read should return requested length");
        match completion.buffer.take() {
            Some(buffer) => buffer.as_slice().to_vec(),
            other => panic!("unexpected read completion: {other:?}"),
        }
    }

    #[test]
    fn test_qcow_async_punch_hole_completion() {
        let data = vec![0xDD; 128 * 1024];
        let offset = 0u64;
        let (_temp, disk) =
            create_disk_with_data(100 * 1024 * 1024, &data, offset, true);

        let mut async_io = disk.create_async_io(1).unwrap();
        async_io.punch_hole(offset, data.len() as u64, 100).unwrap();
        let completion = async_io.next_completed_request().unwrap();
        let (user_data, result) = completion_tuple(&completion);
        assert_eq!(user_data, 100);
        assert_eq!(result, 0, "punch_hole should succeed");
        drop(async_io);

        let read_buf = async_read(&disk, offset, data.len());
        assert!(
            read_buf.iter().all(|&b| b == 0),
            "Punched hole should read as zeros"
        );
    }

    #[test]
    fn test_qcow_async_write_zeroes_completion() {
        let data = vec![0xAA; 128 * 1024];
        let offset = 0u64;
        let (_temp, disk) =
            create_disk_with_data(100 * 1024 * 1024, &data, offset, true);

        let mut async_io = disk.create_async_io(1).unwrap();
        async_io
            .write_zeroes(offset, data.len() as u64, 200)
            .unwrap();
        let completion = async_io.next_completed_request().unwrap();
        let (user_data, result) = completion_tuple(&completion);
        assert_eq!(user_data, 200);
        assert_eq!(result, 0, "write_zeroes should succeed");
        drop(async_io);

        let read_buf = async_read(&disk, offset, data.len());
        assert!(
            read_buf.iter().all(|&b| b == 0),
            "Write zeroes region should read as zeros"
        );
    }

    #[test]
    fn test_qcow_async_write_zeroes_unallocated_overlay_with_backing_must_read_zero()
     {
        let cluster_size = 1u64 << 16;
        let file_size = cluster_size * 4;
        let offset = cluster_size;
        let (_backing_temp, _overlay_temp, disk) =
            create_overlay_disk_with_raw_backing_pattern(file_size, 0xAB);

        let mut async_io = disk.create_async_io(1).unwrap();
        async_io.write_zeroes(offset, cluster_size, 201).unwrap();
        let completion = wait_for_completion(async_io.as_mut());
        let (user_data, result) = completion_tuple(&completion);
        assert_eq!(user_data, 201);
        assert_eq!(result, 0, "write_zeroes should succeed");
        drop(async_io);

        let read_buf = async_read(&disk, offset, cluster_size as usize);
        assert!(
            read_buf.iter().all(|&b| b == 0),
            "zeroed unallocated overlay cluster exposed backing data"
        );
    }

    #[test]
    fn test_qcow_async_write_read_roundtrip() {
        let file_size = 100 * 1024 * 1024;
        let temp_file = QcowTempDisk::new(file_size, None, false, true, false)
            .unwrap()
            .into_tempfile();
        let disk = QcowDisk::new(
            temp_file.as_file().try_clone().unwrap(),
            false,
            false,
            true,
            true,
        )
        .unwrap();

        let pattern: Vec<u8> =
            (0..128 * 1024).map(|i| (i % 251) as u8).collect();
        let offset = 64 * 1024;

        async_write(&disk, offset, &pattern);
        let read_buf = async_read(&disk, offset, pattern.len());
        assert_eq!(read_buf, pattern, "read should match written data");
    }

    #[test]
    fn test_qcow_async_read_spanning_cluster_boundary() {
        let cluster_size: u64 = 65536;
        let file_size = 100 * 1024 * 1024;

        // Write distinct patterns into two adjacent clusters.
        let pattern_a = vec![0xAA; cluster_size as usize];
        let pattern_b = vec![0xBB; cluster_size as usize];
        let (_temp, disk) =
            create_disk_with_data(file_size, &pattern_a, 0, true);
        async_write(&disk, cluster_size, &pattern_b);

        // Read across the boundary: last 4K of cluster 0 + first 4K of cluster
        // 1.
        let read_offset = cluster_size - 4096;
        let read_len = 8192;
        let buf = async_read(&disk, read_offset, read_len);

        assert!(
            buf[..4096].iter().all(|&b| b == 0xAA),
            "first half should come from cluster 0"
        );
        assert!(
            buf[4096..].iter().all(|&b| b == 0xBB),
            "second half should come from cluster 1"
        );
    }

    #[test]
    fn test_qcow_async_sync_read_to_guest_memory() {
        let cluster_size = 65536usize;
        let file_size = 100 * 1024 * 1024;
        let data: Vec<u8> =
            (0..cluster_size * 2).map(|i| (i % 251) as u8).collect();
        let (_temp, disk) = create_disk_with_data(file_size, &data, 0, true);
        let mem = Arc::new(
            GuestMemoryMmap::<()>::from_ranges(&[(
                GuestAddress(0x1000),
                0x4000,
            )])
            .unwrap(),
        );
        let ranges =
            [(GuestAddress(0x1000), 2048), (GuestAddress(0x2000), 2048)];
        let target = GuestMemoryTarget::new(Arc::clone(&mem), &ranges).unwrap();
        let read_offset = cluster_size as u64 - 2048;

        let mut async_io = disk.create_async_io(1).unwrap();
        async_io
            .read_to_memory(read_offset as libc::off_t, target, 55)
            .unwrap();

        let completion = wait_for_completion(async_io.as_mut());
        assert_eq!(completion_tuple(&completion), (55, 4096));
        assert!(completion.buffer.is_none());

        let mut first = vec![0u8; 2048];
        let mut second = vec![0u8; 2048];
        mem.read_slice(&mut first, GuestAddress(0x1000)).unwrap();
        mem.read_slice(&mut second, GuestAddress(0x2000)).unwrap();

        let expected = &data[read_offset as usize..read_offset as usize + 4096];
        assert_eq!(&first[..], &expected[..2048]);
        assert_eq!(&second[..], &expected[2048..]);
    }

    #[test]
    fn test_qcow_async_sync_write_from_guest_memory() {
        let file_size = 100 * 1024 * 1024;
        let temp_file = QcowTempDisk::new(file_size, None, false, true, false)
            .unwrap()
            .into_tempfile();
        let disk = QcowDisk::new(
            temp_file.as_file().try_clone().unwrap(),
            false,
            false,
            true,
            true,
        )
        .unwrap();
        let mem = Arc::new(
            GuestMemoryMmap::<()>::from_ranges(&[(
                GuestAddress(0x1000),
                0x4000,
            )])
            .unwrap(),
        );
        let first = vec![0x5a; 2048];
        let second = vec![0xc3; 2048];
        mem.write_slice(&first, GuestAddress(0x1000)).unwrap();
        mem.write_slice(&second, GuestAddress(0x2000)).unwrap();
        let ranges =
            [(GuestAddress(0x1000), 2048), (GuestAddress(0x2000), 2048)];
        let target = GuestMemoryTarget::new(Arc::clone(&mem), &ranges).unwrap();

        let mut async_io = disk.create_async_io(1).unwrap();
        async_io.write_from_memory(4096, target, 56).unwrap();
        let completion = wait_for_completion(async_io.as_mut());
        assert_eq!(completion_tuple(&completion), (56, 4096));
        drop(async_io);

        let mut expected = first;
        expected.extend_from_slice(&second);
        let read_buf = async_read(&disk, 4096, expected.len());
        assert_eq!(read_buf, expected);
    }

    #[test]
    fn test_qcow_async_batch_mixed_requests() {
        let file_size = 100 * 1024 * 1024;
        let temp_file = QcowTempDisk::new(file_size, None, false, true, false)
            .unwrap()
            .into_tempfile();
        let disk = QcowDisk::new(
            temp_file.as_file().try_clone().unwrap(),
            false,
            false,
            true,
            true,
        )
        .unwrap();

        let mut async_io = disk.create_async_io(8).unwrap();

        // Prepare write data for two regions.
        let write_a = vec![0xAA; 4096];
        let write_b = vec![0xBB; 4096];
        let offset_a: u64 = 0;
        let offset_b: u64 = 65536;

        let batch = vec![
            AsyncIoOperation::write_from_vec(
                offset_a as libc::off_t,
                OwnedIoBuffer::from_vec(write_a.clone()),
                10,
            ),
            AsyncIoOperation::write_from_vec(
                offset_b as libc::off_t,
                OwnedIoBuffer::from_vec(write_b.clone()),
                20,
            ),
        ];

        async_io.submit_batch_requests(batch).unwrap();

        let mut completions = [
            completion_tuple(&wait_for_completion(async_io.as_mut())),
            completion_tuple(&wait_for_completion(async_io.as_mut())),
        ];
        completions.sort_by_key(|c| c.0);
        assert_eq!(completions[0], (10, 4096));
        assert_eq!(completions[1], (20, 4096));
        drop(async_io);

        // Batch read both regions back.
        let mut async_io = disk.create_async_io(8).unwrap();
        let read_batch = vec![
            AsyncIoOperation::read_to_vec(
                offset_a as libc::off_t,
                OwnedIoBuffer::from_vec(vec![0; 4096]),
                30,
            ),
            AsyncIoOperation::read_to_vec(
                offset_b as libc::off_t,
                OwnedIoBuffer::from_vec(vec![0; 4096]),
                40,
            ),
        ];

        async_io.submit_batch_requests(read_batch).unwrap();

        let mut completion_a = wait_for_completion(async_io.as_mut());
        let mut completion_b = wait_for_completion(async_io.as_mut());
        if completion_a.user_data > completion_b.user_data {
            mem::swap(&mut completion_a, &mut completion_b);
        }
        assert_eq!(completion_tuple(&completion_a), (30, 4096));
        assert_eq!(completion_tuple(&completion_b), (40, 4096));

        let read_a = match completion_a.buffer.take() {
            Some(buffer) => buffer.as_slice().to_vec(),
            other => panic!("unexpected read completion A: {other:?}"),
        };
        let read_b = match completion_b.buffer.take() {
            Some(buffer) => buffer.as_slice().to_vec(),
            other => panic!("unexpected read completion B: {other:?}"),
        };
        assert_eq!(read_a, write_a, "batch read A should match written data");
        assert_eq!(read_b, write_b, "batch read B should match written data");
    }

    #[test]
    fn test_qcow_async_read_unallocated() {
        let file_size = 100 * 1024 * 1024;
        let temp_file = QcowTempDisk::new(file_size, None, false, true, false)
            .unwrap()
            .into_tempfile();
        let disk = QcowDisk::new(
            temp_file.as_file().try_clone().unwrap(),
            false,
            false,
            true,
            true,
        )
        .unwrap();

        let buf = async_read(&disk, 0, 128 * 1024);
        assert!(
            buf.iter().all(|&b| b == 0),
            "unallocated region should read as zeroes"
        );
    }

    #[test]
    fn test_qcow_async_sub_cluster_write() {
        let cluster_size = 65536usize;
        let file_size = 100 * 1024 * 1024;
        let temp_file = QcowTempDisk::new(file_size, None, false, true, false)
            .unwrap()
            .into_tempfile();
        let disk = QcowDisk::new(
            temp_file.as_file().try_clone().unwrap(),
            false,
            false,
            true,
            true,
        )
        .unwrap();

        // Write 4K into the middle of a cluster.
        let write_offset = 4096u64;
        let write_len = 4096;
        let pattern = vec![0xCC; write_len];
        async_write(&disk, write_offset, &pattern);

        // Read the entire cluster back.
        let buf = async_read(&disk, 0, cluster_size);

        assert!(
            buf[..write_offset as usize].iter().all(|&b| b == 0),
            "bytes before the write should be zero"
        );
        assert_eq!(
            &buf[write_offset as usize..write_offset as usize + write_len],
            &pattern[..],
            "written region should match"
        );
        assert!(
            buf[write_offset as usize + write_len..]
                .iter()
                .all(|&b| b == 0),
            "bytes after the write should be zero"
        );
    }

    #[test]
    fn test_qcow_async_write_after_punch_hole() {
        let data = vec![0xAA; 64 * 1024];
        let offset = 0u64;
        let (_temp, disk) =
            create_disk_with_data(100 * 1024 * 1024, &data, offset, true);

        let buf = async_read(&disk, offset, data.len());
        assert!(buf.iter().all(|&b| b == 0xAA));

        let mut async_io = disk.create_async_io(1).unwrap();
        async_io.punch_hole(offset, data.len() as u64, 10).unwrap();
        let result = wait_for_completion(async_io.as_mut()).result;
        assert_eq!(result, 0);
        drop(async_io);

        let buf = async_read(&disk, offset, data.len());
        assert!(
            buf.iter().all(|&b| b == 0),
            "should be zero after punch hole"
        );

        let new_data = vec![0xBB; 64 * 1024];
        async_write(&disk, offset, &new_data);

        let buf = async_read(&disk, offset, new_data.len());
        assert_eq!(buf, new_data, "should read new data after rewrite");
    }

    #[test]
    fn test_qcow_async_large_sequential_io() {
        let cluster_size = 64 * 1024;
        let num_clusters = 8;
        let total_len = cluster_size * num_clusters;
        let offset = 0u64;

        let mut data = vec![0u8; total_len];
        for (i, chunk) in data.chunks_mut(cluster_size).enumerate() {
            chunk.fill((i + 1) as u8);
        }

        let (_temp, disk) =
            create_disk_with_data(100 * 1024 * 1024, &data, offset, true);

        let buf = async_read(&disk, offset, total_len);
        assert_eq!(buf.len(), total_len);
        for (i, chunk) in buf.chunks(cluster_size).enumerate() {
            assert!(
                chunk.iter().all(|&b| b == (i + 1) as u8),
                "cluster {i} mismatch"
            );
        }
    }

    #[test]
    fn test_qcow_async_sub_sector_read_with_direct_io() {
        require_direct_io!();
        let tmp_disk =
            QcowTempDisk::new(100 * 1024 * 1024, None, true, true, true)
                .unwrap();

        let pattern = vec![0xAB; 65536];
        async_write(tmp_disk.disk(), 0, &pattern);

        let buf = async_read(tmp_disk.disk(), 0, 512);
        assert!(
            buf.iter().all(|&b| b == 0xAB),
            "sub-sector O_DIRECT read should return written data"
        );
    }

    #[test]
    fn test_qcow_async_direct_io_write_read_roundtrip() {
        require_direct_io!();
        let tmp_disk =
            QcowTempDisk::new(100 * 1024 * 1024, None, true, true, true)
                .unwrap();

        let pattern: Vec<u8> =
            (0..128 * 1024).map(|i| (i % 251) as u8).collect();
        async_write(tmp_disk.disk(), 0, &pattern);

        let buf = async_read(tmp_disk.disk(), 0, pattern.len());
        assert_eq!(buf, pattern, "O_DIRECT roundtrip should match");
    }

    #[test]
    fn test_compressed_read_multi_queue() {
        let cluster_size = 65536usize;
        let data: Vec<u8> = (0..=255).cycle().take(cluster_size).collect();
        let (temp, disk) =
            create_disk_with_data(100 * 1024 * 1024, &data, 0, false);
        drop(disk);

        compress_allocated_clusters(&mut temp.as_file().try_clone().unwrap());

        let disk = Arc::new(
            QcowDisk::new(
                temp.as_file().try_clone().unwrap(),
                false,
                false,
                false,
                true,
            )
            .unwrap(),
        );

        let handles: Vec<_> = (0..4)
            .map(|_| {
                let disk = Arc::clone(&disk);
                let expected = data.clone();
                thread::spawn(move || {
                    let mut async_io = disk.create_async_io(1).unwrap();
                    async_io
                        .read_to_vec(
                            0,
                            OwnedIoBuffer::from_vec(vec![0xFF; cluster_size]),
                            1,
                        )
                        .unwrap();
                    let mut completion = wait_for_completion(async_io.as_mut());
                    let result = completion.result;
                    assert_eq!(result as usize, cluster_size);
                    let buf = match completion.buffer.take() {
                        Some(buffer) => buffer.as_slice().to_vec(),
                        other => {
                            panic!("unexpected read completion: {other:?}")
                        }
                    };
                    assert_eq!(buf, expected);
                })
            })
            .collect();

        for h in handles {
            h.join().unwrap();
        }
    }

    #[test]
    fn test_contiguous_host_offset() {
        const CLUSTER: u64 = 1 << 16;
        let allocated =
            |offset, length| ClusterReadMapping::Allocated { offset, length };
        let offset = |mappings: &[ClusterReadMapping], total_len: u64| {
            QcowAsync::contiguous_host_offset(mappings, total_len as usize)
        };

        assert_eq!(
            offset(&[allocated(3 * CLUSTER, 512)], 512),
            Some(3 * CLUSTER)
        );
        // Entered and left mid cluster.
        assert_eq!(
            offset(
                &[
                    allocated(4 * CLUSTER - 512, 512),
                    allocated(4 * CLUSTER, CLUSTER),
                    allocated(5 * CLUSTER, 4096),
                ],
                512 + CLUSTER + 4096
            ),
            Some(4 * CLUSTER - 512)
        );

        // Not adjacent in the image file.
        let gap = [
            allocated(3 * CLUSTER, CLUSTER),
            allocated(5 * CLUSTER, CLUSTER),
        ];
        assert_eq!(offset(&gap, 2 * CLUSTER), None);
        let reversed = [
            allocated(4 * CLUSTER, CLUSTER),
            allocated(3 * CLUSTER, CLUSTER),
        ];
        assert_eq!(offset(&reversed, 2 * CLUSTER), None);

        // Not all allocated in this image.
        let zero = [
            allocated(3 * CLUSTER, CLUSTER),
            ClusterReadMapping::Zero { length: CLUSTER },
        ];
        assert_eq!(offset(&zero, 2 * CLUSTER), None);
        let backing = [
            ClusterReadMapping::Backing {
                offset: 0,
                length: CLUSTER,
            },
            allocated(3 * CLUSTER, CLUSTER),
        ];
        assert_eq!(offset(&backing, 2 * CLUSTER), None);
        let compressed = [
            allocated(3 * CLUSTER, CLUSTER),
            ClusterReadMapping::Compressed {
                host_offset: 4 * CLUSTER,
                compressed_size: 512,
                cluster_offset: 0,
                length: CLUSTER as usize,
            },
        ];
        assert_eq!(offset(&compressed, 2 * CLUSTER), None);

        // The mappings do not cover the read.
        assert_eq!(
            offset(&[allocated(3 * CLUSTER, CLUSTER)], 2 * CLUSTER),
            None
        );
        assert_eq!(offset(&[], 0), None);
    }

    #[test]
    fn test_qcow_async_read_of_adjacent_clusters_is_one_host_read() {
        let cluster_size = 1u64 << 16;
        let data: Vec<u8> = (0..3 * cluster_size as usize)
            .map(|i| (i % 251) as u8)
            .collect();
        let (_temp, disk) =
            create_disk_with_data(100 * 1024 * 1024, &data, 0, true);
        // Leaves cluster 3 unallocated.
        async_write(
            &disk,
            4 * cluster_size,
            &vec![0xCC; cluster_size as usize],
        );

        let decoder = disk.metadata().decoder();
        let resolve = |address: u64, len: usize| {
            let mut op = AsyncIoOperation::read_to_vec(
                address as libc::off_t,
                OwnedIoBuffer::from_vec(vec![0xFF; len]),
                1,
            );
            let host_offset = QcowAsync::resolve_read(
                disk.metadata(),
                &disk.data_raw_file,
                &None,
                address,
                &mut op,
                len,
                cluster_size,
                &*decoder,
            )
            .unwrap();
            (host_offset, op)
        };

        // Clusters 0 to 2, entered and left mid cluster.
        let (host_offset, _) = resolve(4096, 2 * cluster_size as usize);
        let first = disk
            .metadata()
            .map_clusters_for_read(4096, 1, false)
            .unwrap();
        assert_matches!(
            first.as_slice(),
            [ClusterReadMapping::Allocated { offset, .. }] if Some(*offset) == host_offset
        );

        // The hole at cluster 3 takes the synchronous path.
        let (host_offset, op) =
            resolve(2 * cluster_size, 3 * cluster_size as usize);
        assert_eq!(host_offset, None);
        let buffer = op.into_completion_buffer().unwrap();
        let (cluster2, rest) =
            buffer.as_slice().split_at(cluster_size as usize);
        let (cluster3, cluster4) = rest.split_at(cluster_size as usize);
        assert_eq!(cluster2, &data[2 * cluster_size as usize..]);
        assert!(cluster3.iter().all(|&b| b == 0));
        assert!(cluster4.iter().all(|&b| b == 0xCC));
    }
}
