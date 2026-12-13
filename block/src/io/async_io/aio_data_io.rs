// Copyright © 2023 Intel Corporation
//
// Copyright © 2023 Crusoe Energy Systems LLC
//
// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// SPDX-License-Identifier: Apache-2.0 AND BSD-3-Clause

use std::collections::HashMap;
use std::io;
use std::os::fd::{AsRawFd, RawFd};

use log::warn;
use vmm_sys_util::aio;
use vmm_sys_util::eventfd::EventFd;

use super::common::{duplicate_user_data_error, errno_result, validate_batch};
use super::{AsyncIoCompletion, AsyncIoOperation, CompletionCommon};

/// Retained Linux AIO queue for owned async data I/O operations.
pub struct AioDataIo {
    // Keep this before `in_flight`: Rust drops fields in declaration order, so
    // dropping the context destroys kernel AIO state before retained
    // operations release the buffers referenced by their iovecs.
    ctx: aio::IoContext,
    // `in_flight` tracks every user_data value accepted by the kernel. Owned
    // data operations store `Some(op)` so their iovecs and backing buffers
    // remain valid until completion; metadata operations store `None`.
    in_flight: HashMap<u64, Option<AsyncIoOperation>>,
    completions: CompletionCommon,
}

impl AioDataIo {
    /// Creates a Linux AIO context and its completion eventfd.
    pub fn new(queue_depth: u32) -> io::Result<Self> {
        Ok(Self {
            ctx: aio::IoContext::new(queue_depth)?,
            in_flight: HashMap::new(),
            completions: CompletionCommon::new(),
        })
    }

    /// Returns the eventfd signaled when completions are available.
    pub fn notifier(&self) -> &EventFd {
        self.completions.notifier()
    }

    /// Submits one owned read or write operation to the queue.
    ///
    /// Submission failures are converted into injected completions so callers
    /// can observe every accepted request through the normal completion path.
    pub fn submit_operation(&mut self, fd: RawFd, op: AsyncIoOperation) -> io::Result<()> {
        self.submit_batch(fd, vec![op])
    }

    fn build_iocb(fd: RawFd, resfd: u32, op: &AsyncIoOperation) -> aio::IoControlBlock {
        let iovecs = op.iovecs();
        let opcode = if op.is_read() {
            aio::IOCB_CMD_PREADV
        } else {
            aio::IOCB_CMD_PWRITEV
        };
        let rw_flags = if op.is_fua() {
            libc::RWF_DSYNC as u32
        } else {
            0
        };
        aio::IoControlBlock {
            aio_fildes: fd.as_raw_fd() as u32,
            aio_lio_opcode: opcode as u16,
            // `aio_reserved1` in vmm-sys-util aliases `__kernel_rwf_t aio_rw_flags`
            // in Linux's `struct iocb`.
            aio_reserved1: rw_flags,
            aio_buf: iovecs.as_ptr() as u64,
            aio_nbytes: iovecs.len() as u64,
            aio_offset: op.offset(),
            aio_data: op.user_data(),
            aio_flags: aio::IOCB_FLAG_RESFD,
            aio_resfd: resfd,
            ..Default::default()
        }
    }

    /// Submits a batch of owned read and write operations with one `io_submit` call.
    ///
    /// Any unsubmitted tail after a partial or failed submission is returned as
    /// local completions through the normal completion path.
    pub fn submit_batch(&mut self, fd: RawFd, batch: Vec<AsyncIoOperation>) -> io::Result<()> {
        if batch.is_empty() {
            return Ok(());
        }

        validate_batch(|user_data| self.in_flight.contains_key(&user_data), &batch)?;

        let resfd = self.completions.notifier().as_raw_fd() as u32;
        let mut request_ids = Vec::with_capacity(batch.len());
        let mut iocbs = Vec::with_capacity(batch.len());

        for op in batch {
            let user_data = op.user_data();
            iocbs.push(Self::build_iocb(fd, resfd, &op));
            request_ids.push(user_data);
            self.in_flight.insert(user_data, Some(op));
        }

        let iocb_refs: Vec<&mut aio::IoControlBlock> = iocbs.iter_mut().collect();
        let (submitted, tail_err) = match self.ctx.submit(&iocb_refs) {
            Ok(n) if n == request_ids.len() => return Ok(()),
            Ok(n) => (n, -libc::EAGAIN),
            Err(e) => (0, errno_result(&e)),
        };

        for &user_data in &request_ids[submitted..] {
            let buffer = self
                .in_flight
                .remove(&user_data)
                .flatten()
                .and_then(AsyncIoOperation::into_completion_buffer);
            self.inject_completion(AsyncIoCompletion::new(user_data, tail_err, buffer));
        }

        Ok(())
    }

    /// Submits an fsync operation carrying `user_data`.
    pub fn submit_fsync(&mut self, fd: RawFd, user_data: u64) -> io::Result<()> {
        if self.in_flight.contains_key(&user_data) {
            return Err(duplicate_user_data_error(user_data));
        }

        let mut iocb = aio::IoControlBlock {
            aio_fildes: fd.as_raw_fd() as u32,
            aio_lio_opcode: aio::IOCB_CMD_FSYNC as u16,
            aio_data: user_data,
            aio_flags: aio::IOCB_FLAG_RESFD,
            aio_resfd: self.completions.notifier().as_raw_fd() as u32,
            ..Default::default()
        };
        self.in_flight.insert(user_data, None);
        let result = match self.ctx.submit(&[&mut iocb]) {
            Ok(1) => return Ok(()),
            Ok(_) => -libc::EAGAIN,
            Err(e) => errno_result(&e),
        };

        self.in_flight.remove(&user_data);
        self.inject_completion(AsyncIoCompletion::new(user_data, result, None));
        Ok(())
    }

    /// Injects a completion that did not come from a kernel AIO event.
    ///
    /// The notifier is signaled so callers can drain it with
    /// [`Self::next_completion`].
    pub fn inject_completion(&mut self, completion: AsyncIoCompletion) {
        self.completions.complete(completion);
    }

    /// Returns the next kernel or injected completion if one is available.
    ///
    /// Consuming a kernel completion returns ownership of any buffer retained
    /// by the corresponding operation.
    pub fn next_completion(&mut self) -> Option<AsyncIoCompletion> {
        if let Some(completion) = self.completions.next_completed() {
            return Some(completion);
        }

        if self.in_flight.is_empty() {
            return None;
        }

        let mut events = [aio::IoEvent::default(); 32];
        let rc = match self.ctx.get_events(0, &mut events, None) {
            Ok(rc) => rc,
            Err(e) => {
                warn!("Linux AIO get_events failed: {e}");
                return None;
            }
        };
        for event in &events[..rc] {
            self.completions.enqueue(AsyncIoCompletion::new(
                event.data,
                event.res as i32,
                self.in_flight
                    .remove(&event.data)
                    .flatten()
                    .and_then(AsyncIoOperation::into_completion_buffer),
            ));
        }

        self.completions.next_completed()
    }
}

#[cfg(test)]
mod tests {
    use std::io::{self, Write};
    use std::os::fd::AsRawFd;
    use std::thread::sleep;
    use std::time::Duration;

    use vmm_sys_util::tempfile::TempFile;

    use super::AioDataIo;
    use crate::async_io::{AsyncIoCompletion, AsyncIoOperation, OwnedIoBuffer};

    fn wait_for_completion(data_io: &mut AioDataIo) -> AsyncIoCompletion {
        for _ in 0..1000 {
            if let Some(completion) = data_io.next_completion() {
                return completion;
            }
            sleep(Duration::from_millis(1));
        }

        panic!("timed out waiting for Linux AIO completion");
    }

    #[test]
    fn aio_rejects_duplicate_user_data_for_metadata_ops() {
        let mut file = TempFile::new().unwrap().into_file();
        file.write_all(&[0xa5; 512]).unwrap();
        let fd = file.as_raw_fd();
        let mut data_io = AioDataIo::new(8).unwrap();

        data_io
            .submit_operation(
                fd,
                AsyncIoOperation::read_to_vec(0, OwnedIoBuffer::from_vec(vec![0; 512]), 7),
            )
            .unwrap();

        assert_eq!(
            data_io.submit_fsync(fd, 7).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );

        let completion = wait_for_completion(&mut data_io);
        assert_eq!(completion.user_data, 7);
        assert_eq!(completion.result, 512);
        assert_eq!(
            completion.buffer.unwrap().as_slice(),
            [0xa5; 512].as_slice()
        );
    }

    #[test]
    fn aio_injected_completion_uses_completion_path() {
        let mut data_io = AioDataIo::new(8).unwrap();

        data_io.inject_completion(AsyncIoCompletion::new(9, -libc::EIO, None));

        let completion = data_io.next_completion().unwrap();
        assert_eq!(completion.user_data, 9);
        assert_eq!(completion.result, -libc::EIO);
        assert!(completion.buffer.is_none());
        assert!(data_io.next_completion().is_none());
    }

    #[test]
    fn aio_kernel_completion_does_not_resignal_notifier() {
        let temp = TempFile::new().unwrap();
        let file = temp.as_file();
        file.set_len(4096).unwrap();

        let mut data_io = AioDataIo::new(8).unwrap();
        data_io
            .submit_operation(
                file.as_raw_fd(),
                AsyncIoOperation::write_from_vec(0, OwnedIoBuffer::new(512, 512).unwrap(), 42),
            )
            .unwrap();

        // Wait for kernel AIO to signal the notifier, then clear it as
        // BlockEpollHandler does before draining completions.
        for _ in 0..1000 {
            if data_io.notifier().read().is_ok() {
                break;
            }
            sleep(Duration::from_millis(1));
        }

        let completion = wait_for_completion(&mut data_io);
        assert_eq!(completion.user_data, 42);
        assert_eq!(completion.result, 512);
        assert!(data_io.next_completion().is_none());

        // Draining kernel completions must not write to the eventfd again.
        let err = data_io.notifier().read().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
    }

    #[test]
    fn aio_submit_batch_completes_multiple_ops() {
        let temp = TempFile::new().unwrap();
        let file = temp.as_file();
        file.set_len(4096).unwrap();

        let mut data_io = AioDataIo::new(8).unwrap();
        let batch = (0..4u64)
            .map(|i| {
                AsyncIoOperation::write_from_vec(
                    (i * 512) as libc::off_t,
                    OwnedIoBuffer::new(512, 512).unwrap(),
                    i + 1,
                )
            })
            .collect();
        data_io.submit_batch(file.as_raw_fd(), batch).unwrap();

        let mut seen = Vec::new();
        for _ in 0..4 {
            let completion = wait_for_completion(&mut data_io);
            assert_eq!(completion.result, 512);
            seen.push(completion.user_data);
        }
        seen.sort_unstable();
        assert_eq!(seen, vec![1, 2, 3, 4]);
    }

    #[test]
    fn aio_submit_batch_rejects_duplicate_user_data_without_submitting() {
        let temp = TempFile::new().unwrap();
        let file = temp.as_file();
        file.set_len(4096).unwrap();

        let mut data_io = AioDataIo::new(8).unwrap();
        let batch = vec![
            AsyncIoOperation::write_from_vec(0, OwnedIoBuffer::new(512, 512).unwrap(), 11),
            AsyncIoOperation::write_from_vec(512, OwnedIoBuffer::new(512, 512).unwrap(), 11),
        ];
        let err = data_io.submit_batch(file.as_raw_fd(), batch).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        assert!(data_io.next_completion().is_none());
    }

    #[test]
    fn aio_submit_batch_error_completes_all_ops_and_returns_read_buffers() {
        let mut data_io = AioDataIo::new(8).unwrap();
        let batch: Vec<_> = (0..4u64)
            .map(|i| {
                AsyncIoOperation::read_to_vec(
                    (i * 512) as libc::off_t,
                    OwnedIoBuffer::new(512, 512).unwrap(),
                    i + 1,
                )
            })
            .collect();
        // Invalid fd forces io_submit to return -EBADF; every op in the batch
        // must complete locally with -EBADF and return its read buffer.
        data_io.submit_batch(-1, batch).unwrap();

        let mut seen = Vec::new();
        for _ in 0..4 {
            let completion = data_io.next_completion().unwrap();
            assert_eq!(completion.result, -libc::EBADF);
            assert!(completion.buffer.is_some());
            seen.push(completion.user_data);
        }
        seen.sort_unstable();
        assert_eq!(seen, vec![1, 2, 3, 4]);
        assert!(data_io.next_completion().is_none());
    }

    #[test]
    fn aio_write_with_fua_sets_rwf_dsync_and_completes() {
        let temp = TempFile::new().unwrap();
        let file = temp.as_file();
        file.set_len(4096).unwrap();

        let mut data_io = AioDataIo::new(8).unwrap();
        let mut buf = OwnedIoBuffer::new(4096, 4096).unwrap();
        buf.as_mut_slice().fill(0xa5);
        let op = AsyncIoOperation::write_from_vec(0, buf, 88).with_fua(true);

        let fua_iocb = AioDataIo::build_iocb(file.as_raw_fd(), 0, &op);
        assert_eq!(fua_iocb.aio_reserved1, libc::RWF_DSYNC as u32);
        let plain_op =
            AsyncIoOperation::write_from_vec(0, OwnedIoBuffer::new(4096, 4096).unwrap(), 89);
        assert_eq!(
            AioDataIo::build_iocb(file.as_raw_fd(), 0, &plain_op).aio_reserved1,
            0
        );

        data_io.submit_operation(file.as_raw_fd(), op).unwrap();

        let completion = wait_for_completion(&mut data_io);
        assert_eq!(completion.user_data, 88);
        assert_eq!(completion.result, 4096);
    }
}
