// Copyright © 2021 Intel Corporation
//
// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// SPDX-License-Identifier: Apache-2.0 AND BSD-3-Clause

use vmm_sys_util::eventfd::EventFd;

use crate::async_io::{
    AsyncIo, AsyncIoCompletion, AsyncIoError, AsyncIoOperation, AsyncIoResult, CompletionCommon,
};
use crate::sparse::{punch_hole, write_zeroes};
use crate::{AlignedFile, is_block_device};

pub(crate) struct RawSync {
    raw_file: AlignedFile,
    completions: CompletionCommon,
    alignment: Option<u64>,
    is_block_device: bool,
}

impl RawSync {
    pub(crate) fn new(raw_file: AlignedFile) -> Self {
        let is_block_device = is_block_device(raw_file.file());
        let alignment = raw_file.alignment().map(|alignment| alignment as u64);
        RawSync {
            raw_file,
            completions: CompletionCommon::new(),
            alignment,
            is_block_device,
        }
    }
}

impl AsyncIo for RawSync {
    fn notifier(&self) -> &EventFd {
        self.completions.notifier()
    }

    fn alignment(&self) -> Option<u64> {
        self.alignment
    }

    fn submit_data_operation(&mut self, op: AsyncIoOperation) -> AsyncIoResult<()> {
        let is_read = op.is_read();
        let iovecs = op.iovecs();
        let offset = op.offset() as u64;

        let result = if is_read {
            // SAFETY: op.iovecs() describes valid memory for iov_len bytes by
            // construction of AsyncIoOperation.
            unsafe { self.raw_file.read_vectored_at(iovecs, offset) }
                .map_err(AsyncIoError::ReadVectored)?
        } else {
            // SAFETY: op.iovecs() describes valid memory for iov_len bytes by
            // construction of AsyncIoOperation.
            unsafe { self.raw_file.write_vectored_at(iovecs, offset) }
                .map_err(AsyncIoError::WriteVectored)?
        } as i32;
        self.completions
            .complete(AsyncIoCompletion::from_operation(op, result));

        Ok(())
    }

    fn fsync(&mut self, user_data: Option<u64>) -> AsyncIoResult<()> {
        self.raw_file.sync_all().map_err(AsyncIoError::Fsync)?;

        if let Some(user_data) = user_data {
            self.completions
                .complete(AsyncIoCompletion::new(user_data, 0, None));
        }

        Ok(())
    }

    fn next_completed_request(&mut self) -> Option<AsyncIoCompletion> {
        self.completions.next_completed()
    }

    fn punch_hole(&mut self, offset: u64, length: u64, user_data: u64) -> AsyncIoResult<()> {
        punch_hole(
            self.raw_file.file_mut(),
            self.is_block_device,
            offset,
            length,
        )
        .map_err(AsyncIoError::PunchHole)?;
        self.completions
            .complete(AsyncIoCompletion::new(user_data, 0, None));
        Ok(())
    }

    fn write_zeroes(&mut self, offset: u64, length: u64, user_data: u64) -> AsyncIoResult<()> {
        write_zeroes(
            self.raw_file.file_mut(),
            self.is_block_device,
            offset,
            length,
        )
        .map_err(AsyncIoError::WriteZeroes)?;
        self.completions
            .complete(AsyncIoCompletion::new(user_data, 0, None));
        Ok(())
    }

    fn punch_hole_zeroes(&self) -> bool {
        // On a block device punch_hole() is BLKDISCARD, which does not
        // guarantee zeroes (for example, a zvol keeps partial volblocks).
        !self.is_block_device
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
        let mut async_io = RawSync::new(AlignedFile::new(file.try_clone().unwrap(), false));
        test_helpers::test_punch_hole(&mut async_io, &mut file);
    }

    #[test]
    fn test_write_zeroes() {
        let temp_file = TempFile::new().unwrap();
        let mut file = temp_file.into_file();
        let mut async_io = RawSync::new(AlignedFile::new(file.try_clone().unwrap(), false));
        test_helpers::test_write_zeroes(&mut async_io, &mut file);
    }

    #[test]
    fn test_punch_hole_zeroes_only_on_regular_files() {
        let temp_file = TempFile::new().unwrap();
        let mut async_io = RawSync::new(AlignedFile::new(temp_file.into_file(), false));
        assert!(async_io.punch_hole_zeroes());
        async_io.is_block_device = true;
        assert!(!async_io.punch_hole_zeroes());
    }

    #[test]
    fn test_punch_hole_multiple_operations() {
        let temp_file = TempFile::new().unwrap();
        let mut file = temp_file.into_file();
        let mut async_io = RawSync::new(AlignedFile::new(file.try_clone().unwrap(), false));
        test_helpers::test_punch_hole_multiple_operations(&mut async_io, &mut file);
    }
}
