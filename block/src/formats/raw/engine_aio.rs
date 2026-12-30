// Copyright © 2023 Intel Corporation
//
// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// SPDX-License-Identifier: Apache-2.0 AND BSD-3-Clause
//
// Copyright © 2023 Crusoe Energy Systems LLC
//

use std::fs::File;
use std::os::unix::io::AsRawFd;

use vmm_sys_util::eventfd::EventFd;

use crate::SECTOR_SIZE;
use crate::async_io::AioDataIo;
use crate::async_io::AsyncIo;
use crate::async_io::AsyncIoCompletion;
use crate::async_io::AsyncIoError;
use crate::async_io::AsyncIoOperation;
use crate::async_io::AsyncIoResult;
use crate::error::BlockError;
use crate::error::BlockErrorKind;
use crate::error::BlockResult;
use crate::is_block_device;
use crate::probe_direct_alignment;
use crate::sparse::punch_hole;
use crate::sparse::write_zeroes;

pub(super) struct RawAio {
    raw_file: File,
    data_io: AioDataIo,
    alignment: Option<u64>,
    is_block_device: bool,
}

impl RawAio {
    pub(super) fn new(
        raw_file: File,
        direct: bool,
        queue_depth: u32,
    ) -> BlockResult<Self> {
        let data_io = AioDataIo::new(queue_depth)
            .map_err(|e| BlockError::new(BlockErrorKind::Io, e))?;
        let is_block_device = is_block_device(&raw_file);
        let alignment = if direct {
            Some(probe_direct_alignment(&raw_file).unwrap_or(SECTOR_SIZE))
        } else {
            None
        };

        Ok(RawAio {
            raw_file,
            data_io,
            alignment,
            is_block_device,
        })
    }
}

impl AsyncIo for RawAio {
    fn notifier(&self) -> &EventFd {
        self.data_io.notifier()
    }

    fn alignment(&self) -> Option<u64> {
        self.alignment
    }

    fn submit_data_operation(
        &mut self,
        op: AsyncIoOperation,
    ) -> AsyncIoResult<()> {
        let is_read = op.is_read();

        let fd = self.raw_file.as_raw_fd();
        self.data_io.submit_operation(fd, op).map_err(|e| {
            if is_read {
                AsyncIoError::ReadVectored(e)
            } else {
                AsyncIoError::WriteVectored(e)
            }
        })
    }

    fn fsync(&mut self, user_data: Option<u64>) -> AsyncIoResult<()> {
        let fd = self.raw_file.as_raw_fd();
        if let Some(user_data) = user_data {
            self.data_io
                .submit_fsync(fd, user_data)
                .map_err(AsyncIoError::Fsync)?;
        } else {
            self.raw_file.sync_all().map_err(AsyncIoError::Fsync)?;
        }

        Ok(())
    }

    fn next_completed_request(&mut self) -> Option<AsyncIoCompletion> {
        self.data_io.next_completion()
    }

    fn batch_requests_enabled(&self) -> bool {
        true
    }

    fn submit_batch_requests(
        &mut self,
        batch_request: Vec<AsyncIoOperation>,
    ) -> AsyncIoResult<()> {
        self.data_io
            .submit_batch(self.raw_file.as_raw_fd(), batch_request)
            .map_err(AsyncIoError::SubmitBatchRequests)
    }

    fn punch_hole(
        &mut self,
        offset: u64,
        length: u64,
        user_data: u64,
    ) -> AsyncIoResult<()> {
        // Linux AIO has no IOCB command for fallocate, so perform the
        // operation synchronously and signal completion via the completion
        // list, matching the pattern used by the sync backend (RawSync).
        punch_hole(&mut self.raw_file, self.is_block_device, offset, length)
            .map_err(AsyncIoError::PunchHole)?;
        self.data_io
            .inject_completion(AsyncIoCompletion::new(user_data, 0, None));

        Ok(())
    }

    fn write_zeroes(
        &mut self,
        offset: u64,
        length: u64,
        user_data: u64,
    ) -> AsyncIoResult<()> {
        // Same as punch_hole().
        write_zeroes(&mut self.raw_file, self.is_block_device, offset, length)
            .map_err(AsyncIoError::WriteZeroes)?;
        self.data_io
            .inject_completion(AsyncIoCompletion::new(user_data, 0, None));

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use vmm_sys_util::tempfile::TempFile;

    use super::*;
    use crate::formats::raw::test_helpers;

    #[test]
    fn test_punch_hole() {
        let temp_file = TempFile::new().unwrap();
        let mut file = temp_file.into_file();
        let mut async_io =
            RawAio::new(file.try_clone().unwrap(), false, 128).unwrap();
        test_helpers::test_punch_hole(&mut async_io, &mut file);
    }

    #[test]
    fn test_write_zeroes() {
        let temp_file = TempFile::new().unwrap();
        let mut file = temp_file.into_file();
        let mut async_io =
            RawAio::new(file.try_clone().unwrap(), false, 128).unwrap();
        test_helpers::test_write_zeroes(&mut async_io, &mut file);
    }

    #[test]
    fn test_punch_hole_multiple_operations() {
        let temp_file = TempFile::new().unwrap();
        let mut file = temp_file.into_file();
        let mut async_io =
            RawAio::new(file.try_clone().unwrap(), false, 128).unwrap();
        test_helpers::test_punch_hole_multiple_operations(
            &mut async_io,
            &mut file,
        );
    }

    #[test]
    fn test_batch_requests_write_and_read_back() {
        use std::io::Read;
        use std::io::Seek;
        use std::io::SeekFrom;
        use std::thread::sleep;
        use std::time::Duration;

        use crate::async_io::OwnedIoBuffer;

        let temp_file = TempFile::new().unwrap();
        let mut file = temp_file.into_file();
        file.set_len(4096).unwrap();
        let mut async_io =
            RawAio::new(file.try_clone().unwrap(), false, 128).unwrap();
        assert!(async_io.batch_requests_enabled());

        let batch = (0..4u64)
            .map(|i| {
                let mut buf = OwnedIoBuffer::new(512, 512).unwrap();
                buf.as_mut_slice().fill((0x10 + i) as u8);
                AsyncIoOperation::write_from_vec(
                    (i * 512) as libc::off_t,
                    buf,
                    i + 1,
                )
            })
            .collect();
        async_io.submit_batch_requests(batch).unwrap();

        let mut completed = Vec::new();
        for _ in 0..4 {
            let c = (0..1000)
                .find_map(|_| {
                    let next = async_io.next_completed_request();
                    if next.is_none() {
                        sleep(Duration::from_millis(1));
                    }
                    next
                })
                .expect("timed out waiting for batched RawAio completion");
            assert_eq!(c.result, 512);
            completed.push(c.user_data);
        }
        completed.sort_unstable();
        assert_eq!(completed, vec![1, 2, 3, 4]);

        file.seek(SeekFrom::Start(0)).unwrap();
        let mut on_disk = [0u8; 2048];
        file.read_exact(&mut on_disk).unwrap();
        for i in 0..4 {
            assert!(
                on_disk[i * 512..(i + 1) * 512]
                    .iter()
                    .all(|&b| b == (0x10 + i) as u8)
            );
        }
    }
}
