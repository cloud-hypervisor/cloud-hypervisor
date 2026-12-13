// Copyright 2018 Amazon.com, Inc. or its affiliates. All Rights Reserved.
//
// Portions Copyright 2017 The Chromium OS Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE-BSD-3-Clause file.
//
// Copyright © 2020 Intel Corporation
//
// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// SPDX-License-Identifier: Apache-2.0 AND BSD-3-Clause

use std::mem;
use std::os::unix::fs::FileExt;
use std::sync::Arc;
use std::time::Instant;

use smallvec::SmallVec;
use virtio_bindings::virtio_blk::{
    VIRTIO_BLK_T_DISCARD, VIRTIO_BLK_T_FLUSH, VIRTIO_BLK_T_GET_ID, VIRTIO_BLK_T_IN,
    VIRTIO_BLK_T_OUT, VIRTIO_BLK_T_WRITE_ZEROES, VIRTIO_BLK_WRITE_ZEROES_FLAG_UNMAP,
    virtio_blk_discard_write_zeroes, virtio_blk_outhdr,
};
use virtio_queue::DescriptorChain;
use vm_memory::bitmap::Bitmap;
use vm_memory::{Address as _, Bytes as _, GuestAddress, GuestMemoryBackend, GuestMemoryLoadGuard};
use vm_virtio::checked_descriptor::CheckedDescriptor;
use vm_virtio::{AccessPlatform, AccessType};
use vmm_sys_util::file_traits::FileSync;

use crate::async_io::{
    AsyncIo, AsyncIoCompletion, AsyncIoOperation, GuestMemoryTarget, OwnedIoBuffer,
};
use crate::{
    Error, ExecuteError, VIRTIO_BLK_REQ_FLAG_OUT_FUA_MASK, request_flags, request_type, sector,
};

const SECTOR_SHIFT: u8 = 9;
pub const SECTOR_SIZE: u64 = 0x01 << SECTOR_SHIFT;

/// Maximum number of segments per DISCARD or WRITE_ZEROES request.
pub const MAX_DISCARD_WRITE_ZEROES_SEG: u32 = 1;
/// Size and field offsets within `struct virtio_blk_discard_write_zeroes`.
const DISCARD_WZ_SEG_SIZE: u32 = size_of::<virtio_blk_discard_write_zeroes>() as u32;
const DISCARD_WZ_MAX_PAYLOAD: u32 = DISCARD_WZ_SEG_SIZE * MAX_DISCARD_WRITE_ZEROES_SEG;
const DISCARD_WZ_SECTOR_OFFSET: u64 =
    mem::offset_of!(virtio_blk_discard_write_zeroes, sector) as u64;
const DISCARD_WZ_NUM_SECTORS_OFFSET: u64 =
    mem::offset_of!(virtio_blk_discard_write_zeroes, num_sectors) as u64;
const DISCARD_WZ_FLAGS_OFFSET: u64 = mem::offset_of!(virtio_blk_discard_write_zeroes, flags) as u64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RequestType {
    In,
    Out,
    Flush,
    GetDeviceId,
    Discard,
    WriteZeroes,
    Unsupported(u32),
}

pub const DEFAULT_DESCRIPTOR_VEC_SIZE: usize = 32;

#[derive(Debug)]
pub struct ExecuteAsync {
    // `true` if the execution will complete asynchronously
    pub async_complete: bool,
    // request need to be batched for submission if any
    pub batch_request: Option<AsyncIoOperation>,
}

#[derive(Debug)]
pub struct Request {
    request_type: RequestType,
    flags: u32,
    sector: u64,
    data_descriptors: SmallVec<[(GuestAddress, u32); DEFAULT_DESCRIPTOR_VEC_SIZE]>,
    pub writeback: bool,
    pub may_unmap: bool,
    pub req_flags_negotiated: bool,
    pub fua_negotiated: bool,
    start: Instant,
}

impl Request {
    pub fn parse<M: GuestMemoryBackend>(
        desc_chain: &mut DescriptorChain<GuestMemoryLoadGuard<M>>,
        access_platform: Option<&dyn AccessPlatform>,
    ) -> (Result<Request, Error>, Option<GuestAddress>) {
        let mut status_addr = None;

        let result = (|| -> Result<Request, Error> {
            let hdr_desc = desc_chain.next().ok_or(Error::DescriptorChainTooShort)?;
            let hdr_desc = CheckedDescriptor::new(
                hdr_desc,
                desc_chain.memory(),
                access_platform,
                AccessType::Read,
            )
            .map_err(Error::InvalidDescriptor)?;

            if (hdr_desc.len() as usize) < size_of::<virtio_blk_outhdr>() {
                return Err(Error::DescriptorLengthTooSmall);
            }

            let hdr_desc_addr = hdr_desc.addr();

            let mut req = Request {
                request_type: request_type(desc_chain.memory(), hdr_desc_addr)?,
                flags: request_flags(desc_chain.memory(), hdr_desc_addr)?,
                sector: sector(desc_chain.memory(), hdr_desc_addr)?,
                data_descriptors: SmallVec::with_capacity(DEFAULT_DESCRIPTOR_VEC_SIZE),
                writeback: true,
                may_unmap: false,
                req_flags_negotiated: false,
                fua_negotiated: false,
                start: Instant::now(),
            };

            let mut desc = desc_chain.next().ok_or(Error::DescriptorChainTooShort)?;

            if desc.has_next() {
                let access_type = match req.request_type {
                    RequestType::Out | RequestType::Discard | RequestType::WriteZeroes => {
                        Some(AccessType::Read)
                    }
                    RequestType::In | RequestType::GetDeviceId => Some(AccessType::Write),
                    RequestType::Flush | RequestType::Unsupported(_) => None,
                };
                if access_type.is_some() {
                    req.data_descriptors.reserve_exact(1);
                }
                while desc.has_next() {
                    if let Some(access_type) = access_type {
                        let checked = CheckedDescriptor::new(
                            desc,
                            desc_chain.memory(),
                            access_platform,
                            access_type,
                        )
                        .map_err(Error::InvalidDescriptor)?;
                        req.data_descriptors.push((checked.addr(), checked.len()));
                    }
                    desc = desc_chain.next().ok_or(Error::DescriptorChainTooShort)?;
                }
            }

            // Record the status address first so a missing data error can be reported.
            let status_desc = CheckedDescriptor::new(
                desc,
                desc_chain.memory(),
                access_platform,
                AccessType::Write,
            )
            .map_err(Error::InvalidDescriptor)?;
            status_addr = Some(status_desc.addr());

            if req.data_descriptors.is_empty()
                && !matches!(
                    req.request_type,
                    RequestType::Flush | RequestType::Unsupported(_)
                )
            {
                return Err(Error::DescriptorChainTooShort);
            }

            Ok(req)
        })();

        let status_addr =
            status_addr.or_else(|| Self::find_status_addr(desc_chain, access_platform));

        (result, status_addr)
    }

    fn find_status_addr<M: GuestMemoryBackend>(
        desc_chain: &mut DescriptorChain<GuestMemoryLoadGuard<M>>,
        access_platform: Option<&dyn AccessPlatform>,
    ) -> Option<GuestAddress> {
        let status_desc = desc_chain.by_ref().last()?;
        if status_desc.has_next() {
            return None;
        }

        CheckedDescriptor::new(
            status_desc,
            desc_chain.memory(),
            access_platform,
            AccessType::Write,
        )
        .ok()
        .map(|desc| desc.addr())
    }

    pub fn execute<T: FileExt + FileSync, M: GuestMemoryBackend>(
        &self,
        disk: &mut T,
        disk_nsectors: u64,
        mem: &M,
        serial: &[u8],
    ) -> Result<u32, ExecuteError> {
        self.check_data_bounds(disk_nsectors)?;

        match self.request_type {
            RequestType::Flush => {
                disk.fsync().map_err(ExecuteError::Flush)?;
                return Ok(0);
            }
            RequestType::Unsupported(t) => return Err(ExecuteError::Unsupported(t)),
            _ => {}
        }

        let mut offset = self.sector << SECTOR_SHIFT;
        let mut len = 0;
        for (data_addr, data_len) in &self.data_descriptors {
            match self.request_type {
                RequestType::In => {
                    let mut buf = vec![0u8; *data_len as usize];
                    disk.read_exact_at(&mut buf, offset)
                        .map_err(ExecuteError::ReadExact)?;
                    mem.read_exact_volatile_from(
                        *data_addr,
                        &mut buf.as_slice(),
                        *data_len as usize,
                    )
                    .map_err(ExecuteError::Read)?;
                    offset += u64::from(*data_len);
                    len += data_len;
                }
                RequestType::Out => {
                    let mut buf: Vec<u8> = Vec::new();
                    mem.write_all_volatile_to(*data_addr, &mut buf, *data_len as usize)
                        .map_err(ExecuteError::Write)?;
                    disk.write_all_at(&buf, offset)
                        .map_err(ExecuteError::WriteAll)?;
                    if !self.writeback {
                        disk.fsync().map_err(ExecuteError::Flush)?;
                    }
                    offset += u64::from(*data_len);
                }
                RequestType::GetDeviceId => {
                    if (*data_len as usize) < serial.len() {
                        return Err(ExecuteError::BadRequest(Error::GetIdBufferTooSmall {
                            len: *data_len,
                            needed: serial.len(),
                        }));
                    }
                    mem.write_slice(serial, *data_addr)
                        .map_err(ExecuteError::Write)?;
                }
                RequestType::Discard => {
                    return Err(ExecuteError::Unsupported(VIRTIO_BLK_T_DISCARD));
                }
                RequestType::WriteZeroes => {
                    return Err(ExecuteError::Unsupported(VIRTIO_BLK_T_WRITE_ZEROES));
                }
                RequestType::Flush | RequestType::Unsupported(_) => unreachable!(),
            }
        }
        Ok(len)
    }

    pub fn execute_async<M: GuestMemoryBackend + Send + Sync + 'static>(
        &mut self,
        mem: Arc<M>,
        disk_nsectors: u64,
        disk_image: &mut dyn AsyncIo,
        serial: &[u8],
        user_data: u64,
    ) -> Result<ExecuteAsync, ExecuteError> {
        let sector = self.sector;
        let request_type = self.request_type;
        let offset = (sector << SECTOR_SHIFT) as libc::off_t;
        let alignment = disk_image.alignment();

        self.check_data_bounds(disk_nsectors)?;

        let fua = if self.req_flags_negotiated {
            let unsupported = self.flags & !VIRTIO_BLK_REQ_FLAG_OUT_FUA_MASK;
            let fua_requested = (self.flags & VIRTIO_BLK_REQ_FLAG_OUT_FUA_MASK) != 0;
            if unsupported != 0
                || (fua_requested && (request_type != RequestType::Out || !self.fua_negotiated))
            {
                return Err(ExecuteError::UnsupportedFlags {
                    request_type: self.raw_request_type(),
                    flags: self.flags,
                });
            }
            fua_requested
        } else {
            false
        };

        let mut ret = ExecuteAsync {
            async_complete: true,
            batch_request: None,
        };
        // Queue operations expected to be submitted.
        match request_type {
            RequestType::In | RequestType::Out => {
                let op = self
                    .build_data_operation(mem, offset, alignment, user_data)?
                    .with_fua(fua);
                if disk_image.batch_requests_enabled() {
                    ret.batch_request = Some(op);
                } else {
                    disk_image.submit_data_operation(op).map_err(|e| {
                        if request_type == RequestType::In {
                            ExecuteError::AsyncRead(e)
                        } else {
                            ExecuteError::AsyncWrite(e)
                        }
                    })?;
                }
            }
            RequestType::Flush => {
                disk_image
                    .fsync(Some(user_data))
                    .map_err(ExecuteError::AsyncFlush)?;
            }
            RequestType::GetDeviceId => {
                let (data_addr, data_len) = if self.data_descriptors.len() == 1 {
                    (self.data_descriptors[0].0, self.data_descriptors[0].1)
                } else {
                    return Err(ExecuteError::BadRequest(Error::TooManyDescriptors));
                };
                if (data_len as usize) < serial.len() {
                    return Err(ExecuteError::BadRequest(Error::GetIdBufferTooSmall {
                        len: data_len,
                        needed: serial.len(),
                    }));
                }
                mem.write_slice(serial, data_addr)
                    .map_err(ExecuteError::Write)?;
                ret.async_complete = false;
                return Ok(ret);
            }
            RequestType::Discard => {
                let (data_addr, data_len) = if self.data_descriptors.len() == 1 {
                    (self.data_descriptors[0].0, self.data_descriptors[0].1)
                } else {
                    return Err(ExecuteError::BadRequest(Error::TooManyDescriptors));
                };

                if data_len < DISCARD_WZ_SEG_SIZE {
                    return Err(ExecuteError::BadRequest(Error::DescriptorLengthTooSmall));
                }
                if data_len > DISCARD_WZ_MAX_PAYLOAD {
                    return Err(ExecuteError::BadRequest(Error::TooManySegments(
                        data_len.div_ceil(DISCARD_WZ_SEG_SIZE),
                    )));
                }

                let mut discard_sector = [0u8; 8];
                let mut discard_num_sectors = [0u8; 4];
                let mut discard_flags = [0u8; 4];

                let sector_addr = data_addr.checked_add(DISCARD_WZ_SECTOR_OFFSET).unwrap();
                mem.read_slice(&mut discard_sector, sector_addr)
                    .map_err(ExecuteError::Read)?;

                let num_sectors_addr = data_addr
                    .checked_add(DISCARD_WZ_NUM_SECTORS_OFFSET)
                    .unwrap();
                mem.read_slice(&mut discard_num_sectors, num_sectors_addr)
                    .map_err(ExecuteError::Read)?;

                let flags_addr = data_addr.checked_add(DISCARD_WZ_FLAGS_OFFSET).unwrap();
                mem.read_slice(&mut discard_flags, flags_addr)
                    .map_err(ExecuteError::Read)?;

                let discard_flags = u32::from_le_bytes(discard_flags);
                // Per virtio spec v1.2 reject discard if any flag is set, including unmap.
                if discard_flags != 0 {
                    return Err(ExecuteError::UnsupportedFlags {
                        request_type: VIRTIO_BLK_T_DISCARD,
                        flags: discard_flags,
                    });
                }

                let discard_sector = u64::from_le_bytes(discard_sector);
                let discard_num_sectors = u32::from_le_bytes(discard_num_sectors);

                let top = discard_sector
                    .checked_add(discard_num_sectors as u64)
                    .ok_or(ExecuteError::BadRequest(Error::InvalidOffset))?;
                if top > disk_nsectors {
                    return Err(ExecuteError::BadRequest(Error::InvalidOffset));
                }

                let discard_offset = discard_sector * SECTOR_SIZE;
                let discard_length = (discard_num_sectors as u64) * SECTOR_SIZE;

                disk_image
                    .punch_hole(discard_offset, discard_length, user_data)
                    .map_err(ExecuteError::AsyncPunchHole)?;
            }
            RequestType::WriteZeroes => {
                let (data_addr, data_len) = if self.data_descriptors.len() == 1 {
                    (self.data_descriptors[0].0, self.data_descriptors[0].1)
                } else {
                    return Err(ExecuteError::BadRequest(Error::TooManyDescriptors));
                };

                if data_len < DISCARD_WZ_SEG_SIZE {
                    return Err(ExecuteError::BadRequest(Error::DescriptorLengthTooSmall));
                }
                if data_len > DISCARD_WZ_MAX_PAYLOAD {
                    return Err(ExecuteError::BadRequest(Error::TooManySegments(
                        data_len.div_ceil(DISCARD_WZ_SEG_SIZE),
                    )));
                }

                let mut wz_sector = [0u8; 8];
                let mut wz_num_sectors = [0u8; 4];
                let mut wz_flags = [0u8; 4];

                let sector_addr = data_addr.checked_add(DISCARD_WZ_SECTOR_OFFSET).unwrap();
                mem.read_slice(&mut wz_sector, sector_addr)
                    .map_err(ExecuteError::Read)?;

                let num_sectors_addr = data_addr
                    .checked_add(DISCARD_WZ_NUM_SECTORS_OFFSET)
                    .unwrap();
                mem.read_slice(&mut wz_num_sectors, num_sectors_addr)
                    .map_err(ExecuteError::Read)?;

                let flags_addr = data_addr.checked_add(DISCARD_WZ_FLAGS_OFFSET).unwrap();
                mem.read_slice(&mut wz_flags, flags_addr)
                    .map_err(ExecuteError::Read)?;

                let wz_sector = u64::from_le_bytes(wz_sector);
                let wz_num_sectors = u32::from_le_bytes(wz_num_sectors);

                let wz_flags = u32::from_le_bytes(wz_flags);
                // Per virtio spec v1.2 reject write zeroes if any unknown flag is set.
                if (wz_flags & !VIRTIO_BLK_WRITE_ZEROES_FLAG_UNMAP) != 0 {
                    return Err(ExecuteError::UnsupportedFlags {
                        request_type: VIRTIO_BLK_T_WRITE_ZEROES,
                        flags: wz_flags,
                    });
                }

                let top = wz_sector
                    .checked_add(wz_num_sectors as u64)
                    .ok_or(ExecuteError::BadRequest(Error::InvalidOffset))?;
                if top > disk_nsectors {
                    return Err(ExecuteError::BadRequest(Error::InvalidOffset));
                }

                let wz_offset = wz_sector * SECTOR_SIZE;

                let wz_length = (wz_num_sectors as u64) * SECTOR_SIZE;

                if wz_flags & VIRTIO_BLK_WRITE_ZEROES_FLAG_UNMAP != 0 && self.may_unmap {
                    disk_image
                        .punch_hole(wz_offset, wz_length, user_data)
                        .map_err(ExecuteError::AsyncPunchHole)?;
                } else {
                    disk_image
                        .write_zeroes(wz_offset, wz_length, user_data)
                        .map_err(ExecuteError::AsyncWriteZeroes)?;
                }
            }
            RequestType::Unsupported(t) => return Err(ExecuteError::Unsupported(t)),
        }

        Ok(ret)
    }

    fn raw_request_type(&self) -> u32 {
        match self.request_type {
            RequestType::In => VIRTIO_BLK_T_IN,
            RequestType::Out => VIRTIO_BLK_T_OUT,
            RequestType::Flush => VIRTIO_BLK_T_FLUSH,
            RequestType::GetDeviceId => VIRTIO_BLK_T_GET_ID,
            RequestType::Discard => VIRTIO_BLK_T_DISCARD,
            RequestType::WriteZeroes => VIRTIO_BLK_T_WRITE_ZEROES,
            RequestType::Unsupported(t) => t,
        }
    }

    // Builds a read or write operation for IO to or from `mem`.
    fn build_data_operation<M: GuestMemoryBackend + Send + Sync + 'static>(
        &self,
        mem: Arc<M>,
        offset: libc::off_t,
        alignment: Option<u64>,
        user_data: u64,
    ) -> Result<AsyncIoOperation, ExecuteError> {
        if offset < 0 {
            return Err(ExecuteError::BadRequest(Error::InvalidOffset));
        }

        if let Some(alignment) = alignment
            && (!(offset as u64).is_multiple_of(alignment)
                || !(self.data_len() as u64).is_multiple_of(alignment))
        {
            return Err(ExecuteError::BadRequest(Error::InvalidDataAlignment(
                alignment,
            )));
        }

        if let Some(alignment) = alignment
            && !self.guest_memory_is_aligned(mem.as_ref(), alignment)?
        {
            // The guest-memory buffers are unaligned, so use an aligned bounce buffer.
            let mut buffer = OwnedIoBuffer::new(self.data_len(), alignment as usize)
                .map_err(ExecuteError::TemporaryBufferAllocation)?;

            if self.request_type == RequestType::Out {
                self.copy_guest_to_buffer(mem.as_ref(), buffer.as_mut_slice())?;
            }

            return Ok(match self.request_type {
                RequestType::In => AsyncIoOperation::read_to_vec(offset, buffer, user_data),
                RequestType::Out => AsyncIoOperation::write_from_vec(offset, buffer, user_data),
                _ => unreachable!("unexpected data operation type"),
            });
        }

        let target = GuestMemoryTarget::new(mem, &self.data_descriptors)
            .map_err(ExecuteError::GetHostAddress)?;
        Ok(match self.request_type {
            RequestType::In => AsyncIoOperation::read_to_memory(offset, target, user_data),
            RequestType::Out => AsyncIoOperation::write_from_memory(offset, target, user_data),
            _ => unreachable!("unexpected data operation type"),
        })
    }

    // Checks whether `self.data_descriptors` are aligned to `alignment`.
    fn guest_memory_is_aligned<M: GuestMemoryBackend>(
        &self,
        mem: &M,
        alignment: u64,
    ) -> Result<bool, ExecuteError> {
        if alignment <= 1 {
            return Ok(true);
        }

        for &(data_addr, data_len) in &self.data_descriptors {
            let _: u32 = data_len;
            const _: () = assert!(
                size_of::<u32>() <= size_of::<usize>(),
                "unsupported platform"
            );
            if data_len == 0 {
                continue;
            }
            let data_len = data_len as usize;
            let origin_ptr = mem
                .get_slice(data_addr, data_len)
                .map_err(ExecuteError::GetHostAddress)?;
            let origin_ptr = origin_ptr.ptr_guard_mut();
            if !(origin_ptr.as_ptr() as u64).is_multiple_of(alignment)
                || !(origin_ptr.len() as u64).is_multiple_of(alignment)
            {
                return Ok(false);
            }
        }

        Ok(true)
    }

    // Returns the sum of the lengths of `self.data_descriptors`.
    fn data_len(&self) -> usize {
        self.data_descriptors
            .iter()
            .map(|(_, len)| *len as usize)
            .sum()
    }

    // Marks the first `len` bytes of the read destinations dirty.
    fn mark_read_dirty<M: GuestMemoryBackend>(&self, mem: &M, len: usize) -> Result<(), Error> {
        let mut remaining = len;
        for (data_addr, data_len) in &self.data_descriptors {
            if *data_len == 0 {
                continue;
            }
            if remaining == 0 {
                break;
            }
            let data_len = (*data_len as usize).min(remaining);
            mem.get_slice(*data_addr, data_len)
                .map_err(Error::GuestMemory)?
                .bitmap()
                .mark_dirty(0, data_len);
            remaining -= data_len;
        }
        Ok(())
    }

    // Copies guest descriptor contents into a contiguous host buffer.
    fn copy_guest_to_buffer<M: GuestMemoryBackend>(
        &self,
        mem: &M,
        buffer: &mut [u8],
    ) -> Result<(), ExecuteError> {
        let mut offset = 0usize;
        for (data_addr, data_len) in &self.data_descriptors {
            let data_len = *data_len as usize;
            mem.read_slice(&mut buffer[offset..offset + data_len], *data_addr)
                .map_err(ExecuteError::Read)?;
            offset += data_len;
        }
        Ok(())
    }

    // Copies a host completion buffer back into guest descriptors.
    fn copy_buffer_to_guest<M: GuestMemoryBackend>(
        &self,
        mem: &M,
        buffer: &[u8],
    ) -> Result<(), Error> {
        let mut buffer_offset = 0usize;
        for (data_addr, data_len) in &self.data_descriptors {
            if buffer_offset >= buffer.len() {
                break;
            }
            let data_len = (*data_len as usize).min(buffer.len() - buffer_offset);
            mem.write_slice(&buffer[buffer_offset..buffer_offset + data_len], *data_addr)
                .map_err(Error::GuestMemory)?;
            buffer_offset += data_len;
        }
        Ok(())
    }

    pub fn complete_async<M: GuestMemoryBackend>(
        &mut self,
        mem: &M,
        completion: &mut AsyncIoCompletion,
    ) -> Result<(), Error> {
        if self.request_type == RequestType::In && completion.result > 0 {
            if let Some(buffer) = completion.buffer.take() {
                let len = (completion.result as usize).min(buffer.as_slice().len());
                self.copy_buffer_to_guest(mem, &buffer.as_slice()[..len])?;
            } else {
                // No bounce buffer: the kernel read through raw iovecs (io_uring,
                // AIO or preadv()) straight into guest memory, which bypasses the
                // dirty bitmap. Formats that copy the data themselves already
                // marked it, so marking it again is harmless.
                self.mark_read_dirty(mem, completion.result as usize)?;
            }
        }

        Ok(())
    }

    #[inline]
    pub fn data_descriptors(
        &self,
    ) -> &SmallVec<[(GuestAddress, u32); DEFAULT_DESCRIPTOR_VEC_SIZE]> {
        &self.data_descriptors
    }

    #[inline]
    pub fn start(&self) -> Instant {
        self.start
    }

    #[inline]
    pub fn sector(&self) -> u64 {
        self.sector
    }

    #[inline]
    pub fn request_type(&self) -> RequestType {
        self.request_type
    }

    #[inline]
    pub fn is_fua(&self) -> bool {
        self.req_flags_negotiated
            && self.fua_negotiated
            && self.request_type == RequestType::Out
            && (self.flags & VIRTIO_BLK_REQ_FLAG_OUT_FUA_MASK) != 0
    }

    /// For In and Out requests, checks that the descriptors collectively fit in a backing disk of
    /// the given size. Returns `Ok(())` if they fit, or `ExecuteError::BadRequest` otherwise.
    fn check_data_bounds(&self, disk_nsectors: u64) -> Result<(), ExecuteError> {
        if !matches!(self.request_type, RequestType::In | RequestType::Out) {
            return Ok(());
        }
        let mut total_bytes: u64 = 0;
        for (_, data_len) in &self.data_descriptors {
            total_bytes = total_bytes
                .checked_add(u64::from(*data_len))
                .ok_or(ExecuteError::BadRequest(Error::InvalidOffset))?;
        }
        if !total_bytes.is_multiple_of(SECTOR_SIZE) {
            return Err(ExecuteError::BadRequest(Error::InvalidDataLength));
        }
        let total_sectors = total_bytes / SECTOR_SIZE;
        let end_sector = self
            .sector
            .checked_add(total_sectors)
            .ok_or(ExecuteError::BadRequest(Error::InvalidOffset))?;
        if end_sector > disk_nsectors {
            return Err(ExecuteError::BadRequest(Error::InvalidOffset));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::assert_matches;
    use std::sync::Arc;

    use vm_memory::GuestMemoryMmap;
    use vm_virtio::checked_descriptor::CheckedDescriptorError;
    use vmm_sys_util::eventfd::EventFd;

    use super::*;
    use crate::async_io::{AsyncIo, AsyncIoCompletion, AsyncIoOperation, AsyncIoResult};

    /// Records submitted data operations instead of performing them.
    struct RecordingAsyncIo {
        notifier: EventFd,
        submitted: Vec<AsyncIoOperation>,
        punch_hole_calls: usize,
        write_zeroes_calls: usize,
    }

    impl RecordingAsyncIo {
        fn new() -> Self {
            Self {
                notifier: EventFd::new(0).unwrap(),
                submitted: Vec::new(),
                punch_hole_calls: 0,
                write_zeroes_calls: 0,
            }
        }
    }

    impl AsyncIo for RecordingAsyncIo {
        fn notifier(&self) -> &EventFd {
            &self.notifier
        }
        fn submit_data_operation(&mut self, op: AsyncIoOperation) -> AsyncIoResult<()> {
            self.submitted.push(op);
            Ok(())
        }
        fn fsync(&mut self, _: Option<u64>) -> AsyncIoResult<()> {
            unreachable!()
        }
        fn punch_hole(&mut self, _: u64, _: u64, _: u64) -> AsyncIoResult<()> {
            self.punch_hole_calls += 1;
            Ok(())
        }
        fn write_zeroes(&mut self, _: u64, _: u64, _: u64) -> AsyncIoResult<()> {
            self.write_zeroes_calls += 1;
            Ok(())
        }
        fn next_completed_request(&mut self) -> Option<AsyncIoCompletion> {
            None
        }
    }

    #[test]
    fn invalid_data_operations_are_rejected() {
        let mem = Arc::new(GuestMemoryMmap::<()>::from_ranges(&[(GuestAddress(0), 8192)]).unwrap());
        for request_type in [RequestType::In, RequestType::Out] {
            for (alignment, offset, len) in [
                (Some(4096), 512, 4096),
                (Some(4096), 0, 512),
                (None, -512, 0),
                (Some(4096), -512, 0),
            ] {
                let request = Request {
                    request_type,
                    flags: 0,
                    sector: 0,
                    data_descriptors: SmallVec::from_slice(&[(GuestAddress(0), len)]),
                    writeback: true,
                    may_unmap: false,
                    req_flags_negotiated: false,
                    fua_negotiated: false,
                    start: Instant::now(),
                };
                let result = request.build_data_operation(Arc::clone(&mem), offset, alignment, 1);
                if offset < 0 {
                    assert_matches!(result, Err(ExecuteError::BadRequest(Error::InvalidOffset)));
                } else {
                    assert_matches!(
                        result,
                        Err(ExecuteError::BadRequest(Error::InvalidDataAlignment(4096)))
                    );
                }
            }
        }
    }

    #[test]
    fn unaligned_guest_buffers_are_bounced() {
        let mem = Arc::new(GuestMemoryMmap::<()>::from_ranges(&[(GuestAddress(0), 8192)]).unwrap());
        mem.write_slice(&vec![0x5a; 4096], GuestAddress(1)).unwrap();
        for request_type in [RequestType::In, RequestType::Out] {
            let request = Request {
                request_type,
                flags: 0,
                sector: 8,
                data_descriptors: SmallVec::from_slice(&[
                    (GuestAddress(1), 512),
                    (GuestAddress(513), 3584),
                ]),
                writeback: true,
                may_unmap: false,
                req_flags_negotiated: false,
                fua_negotiated: false,
                start: Instant::now(),
            };
            let op = request
                .build_data_operation(Arc::clone(&mem), 4096, Some(4096), 1)
                .unwrap();
            assert_eq!(op.offset(), 4096);
            assert_eq!(op.total_len(), 4096);
            assert_eq!(op.iovecs().len(), 1);
            assert!((op.iovecs()[0].iov_base as usize).is_multiple_of(4096));
            match op {
                AsyncIoOperation::WriteFromVec { buffer, .. } => {
                    assert!(buffer.as_slice().iter().all(|byte| *byte == 0x5a));
                }
                AsyncIoOperation::ReadToVec { .. } => {}
                _ => panic!("Expected an owned bounce buffer"),
            }
        }
    }

    #[test]
    fn write_zeroes_rejects_sector_arithmetic_overflow() {
        let mem = Arc::new(GuestMemoryMmap::<()>::from_ranges(&[(GuestAddress(0), 4096)]).unwrap());
        mem.write_slice(&(u64::MAX - 100).to_le_bytes(), GuestAddress(0))
            .unwrap();
        mem.write_slice(&1000u32.to_le_bytes(), GuestAddress(8))
            .unwrap();

        let mut request = Request {
            request_type: RequestType::WriteZeroes,
            flags: 0,
            sector: 0,
            data_descriptors: SmallVec::from_slice(&[(GuestAddress(0), DISCARD_WZ_SEG_SIZE)]),
            writeback: true,
            may_unmap: false,
            req_flags_negotiated: false,
            fua_negotiated: false,
            start: Instant::now(),
        };
        let mut disk = RecordingAsyncIo::new();

        let Err(ExecuteError::BadRequest(Error::InvalidOffset)) =
            request.execute_async(mem, 1024, &mut disk, &[], 0)
        else {
            panic!("expected BadRequest(InvalidOffset)");
        };
    }

    #[test]
    fn write_zeroes_unmap_respects_may_unmap() {
        let mem = Arc::new(GuestMemoryMmap::<()>::from_ranges(&[(GuestAddress(0), 4096)]).unwrap());
        mem.write_slice(&0u64.to_le_bytes(), GuestAddress(0))
            .unwrap();
        mem.write_slice(&8u32.to_le_bytes(), GuestAddress(8))
            .unwrap();
        mem.write_slice(
            &VIRTIO_BLK_WRITE_ZEROES_FLAG_UNMAP.to_le_bytes(),
            GuestAddress(12),
        )
        .unwrap();

        let mut request = Request {
            request_type: RequestType::WriteZeroes,
            flags: 0,
            sector: 0,
            data_descriptors: SmallVec::from_slice(&[(GuestAddress(0), DISCARD_WZ_SEG_SIZE)]),
            writeback: true,
            may_unmap: false,
            req_flags_negotiated: false,
            fua_negotiated: false,
            start: Instant::now(),
        };
        let mut disk = RecordingAsyncIo::new();

        request
            .execute_async(Arc::clone(&mem), 1024, &mut disk, &[], 0)
            .unwrap();
        assert_eq!((disk.punch_hole_calls, disk.write_zeroes_calls), (0, 1));

        request.may_unmap = true;
        request.execute_async(mem, 1024, &mut disk, &[], 0).unwrap();
        assert_eq!((disk.punch_hole_calls, disk.write_zeroes_calls), (1, 1));
    }

    /// Drives the real submit path: page-aligned buffers are read straight
    /// into guest memory, the completion is built from the submitted
    /// operation as the engines do, and the dirty log is harvested while the
    /// read is in flight, as the migration thread does. A mark placed before
    /// the submit does not survive that harvest.
    #[test]
    fn read_marks_survive_a_dirty_log_harvest_while_in_flight() {
        use vm_allocator::page_size::get_page_size;
        use vm_memory::bitmap::AtomicBitmap;
        use vm_memory::{GuestMemoryBackend, GuestMemoryRegion};

        let page_size = get_page_size();
        let mem = Arc::new(
            GuestMemoryMmap::<AtomicBitmap>::from_ranges(&[(
                GuestAddress(0),
                16 * page_size as usize,
            )])
            .unwrap(),
        );
        let mut request = Request {
            request_type: RequestType::In,
            flags: 0,
            sector: 0,
            data_descriptors: SmallVec::from_slice(&[
                (GuestAddress(page_size), page_size as u32),
                (GuestAddress(4 * page_size), 2 * page_size as u32),
            ]),
            writeback: true,
            may_unmap: false,
            req_flags_negotiated: false,
            fua_negotiated: false,
            start: Instant::now(),
        };
        let mut disk = RecordingAsyncIo::new();
        request
            .execute_async(Arc::clone(&mem), 1024, &mut disk, &[], 0)
            .unwrap();
        let op = disk.submitted.pop().unwrap();
        assert_matches!(op, AsyncIoOperation::ReadToMemory { .. });

        // The interesting part: the migration thread harvests the dirty log
        // while the read is still in flight. A page marked dirty at submit
        // time is consumed here, and nothing would mark it dirty again.
        let region = mem.find_region(GuestAddress(0)).unwrap();
        (**region).bitmap().get_and_reset();

        // The backend filled the first buffer and one page of the second
        let mut completion = AsyncIoCompletion::from_operation(op, 2 * page_size as i32);
        request
            .complete_async(mem.as_ref(), &mut completion)
            .unwrap();

        let bitmap = region.bitmap();
        assert!(bitmap.dirty_at(page_size as usize));
        assert!(bitmap.dirty_at(4 * page_size as usize));
        assert!(!bitmap.dirty_at(5 * page_size as usize));
    }

    // A request without data still has to start within the disk.
    #[test]
    fn zero_length_request_past_capacity_is_rejected() {
        for request_type in [RequestType::In, RequestType::Out] {
            for (sector, valid) in [(1024, true), (1025, false), (1 << 54, false)] {
                let request = Request {
                    request_type,
                    flags: 0,
                    sector,
                    data_descriptors: SmallVec::from_slice(&[(GuestAddress(0), 0)]),
                    writeback: true,
                    may_unmap: false,
                    req_flags_negotiated: false,
                    fua_negotiated: false,
                    start: Instant::now(),
                };
                let result = request.check_data_bounds(1024);
                if valid {
                    result.expect("an empty request at capacity should be accepted");
                } else {
                    assert_matches!(
                        result,
                        Err(ExecuteError::BadRequest(Error::InvalidOffset)),
                        "empty request at sector {sector} was accepted"
                    );
                }
            }
        }
    }

    #[test]
    fn short_header_descriptor_is_rejected() {
        use virtio_bindings::virtio_blk::VIRTIO_BLK_T_IN;
        use virtio_bindings::virtio_ring::{VRING_DESC_F_NEXT, VRING_DESC_F_WRITE};
        use virtio_queue::QueueT;
        use vm_memory::bitmap::AtomicBitmap;
        use vm_memory::{GuestAddressSpace, GuestMemoryAtomic};
        use vm_virtio::queue::testing::VirtQueue as GuestQ;

        let mem =
            GuestMemoryMmap::<AtomicBitmap>::from_ranges(&[(GuestAddress(0), 0x10000)]).unwrap();
        mem.write_obj(VIRTIO_BLK_T_IN, GuestAddress(0x2000))
            .unwrap();
        let mem_atomic = GuestMemoryAtomic::new(mem.clone());

        for (hdr_len, valid) in [(0, false), (8, false), (15, false), (16, true)] {
            let vq = GuestQ::new(GuestAddress(0x1000), &mem, 4);
            vq.dtable[0].set(0x2000, hdr_len, VRING_DESC_F_NEXT as u16, 1);
            vq.dtable[1].set(
                0x3000,
                512,
                (VRING_DESC_F_NEXT | VRING_DESC_F_WRITE) as u16,
                2,
            );
            vq.dtable[2].set(0x4000, 1, VRING_DESC_F_WRITE as u16, 0);
            vq.avail.ring[0].set(0);
            vq.avail.idx.set(1);

            let mut queue = vq.create_queue();
            let mut chain = queue.pop_descriptor_chain(mem_atomic.memory()).unwrap();
            let (result, _) = Request::parse(&mut chain, None);
            if valid {
                assert_eq!(result.unwrap().request_type(), RequestType::In);
            } else if hdr_len == 0 {
                assert_matches!(
                    result,
                    Err(Error::InvalidDescriptor(
                        CheckedDescriptorError::ZeroLength(_)
                    )),
                    "header of 0 bytes was accepted"
                );
            } else {
                assert_matches!(
                    result,
                    Err(Error::DescriptorLengthTooSmall),
                    "header of {hdr_len} bytes was accepted"
                );
            }
        }
    }

    type TestDescriptor = (u64, u32, bool);
    const TEST_HEADER: TestDescriptor = (0x2000, 16, false);
    const TEST_STATUS: TestDescriptor = (0x4000, 1, true);

    fn parse_descriptor_chain(
        request_type: u32,
        descriptors: &[TestDescriptor],
        access_platform: Option<&dyn AccessPlatform>,
    ) -> (Result<Request, Error>, Option<GuestAddress>) {
        use virtio_bindings::virtio_ring::{VRING_DESC_F_NEXT, VRING_DESC_F_WRITE};
        use virtio_queue::QueueT;
        use vm_memory::bitmap::AtomicBitmap;
        use vm_memory::{GuestAddressSpace, GuestMemoryAtomic};
        use vm_virtio::queue::testing::VirtQueue as GuestQ;

        let mem =
            GuestMemoryMmap::<AtomicBitmap>::from_ranges(&[(GuestAddress(0), 0x10000)]).unwrap();
        mem.write_obj(request_type, GuestAddress(0x2000)).unwrap();
        let vq = GuestQ::new(GuestAddress(0x1000), &mem, 8);
        for (i, &(address, length, writable)) in descriptors.iter().enumerate() {
            let last = i + 1 == descriptors.len();
            let mut flags = 0;
            if writable {
                flags |= VRING_DESC_F_WRITE;
            }
            if !last {
                flags |= VRING_DESC_F_NEXT;
            }
            let next = if last { 0 } else { i as u16 + 1 };
            vq.dtable[i].set(address, length, flags as u16, next);
        }
        vq.avail.ring[0].set(0);
        vq.avail.idx.set(1);

        let mem_atomic = GuestMemoryAtomic::new(mem.clone());
        let mut queue = vq.create_queue();
        let mut chain = queue.pop_descriptor_chain(mem_atomic.memory()).unwrap();
        Request::parse(&mut chain, access_platform)
    }

    #[test]
    fn parse_returns_request_and_status_address() {
        use virtio_bindings::virtio_blk::{
            VIRTIO_BLK_T_FLUSH, VIRTIO_BLK_T_GET_ID, VIRTIO_BLK_T_IN, VIRTIO_BLK_T_OUT,
        };

        for (request_type, data, expected) in [
            (VIRTIO_BLK_T_IN, vec![(0x3000, 512, true)], RequestType::In),
            (
                VIRTIO_BLK_T_IN,
                vec![(0x3000, 512, true), (0x5000, 512, true)],
                RequestType::In,
            ),
            (
                VIRTIO_BLK_T_OUT,
                vec![(0x3000, 512, false)],
                RequestType::Out,
            ),
            (VIRTIO_BLK_T_FLUSH, vec![], RequestType::Flush),
            (
                VIRTIO_BLK_T_GET_ID,
                vec![(0x3000, 20, true)],
                RequestType::GetDeviceId,
            ),
            (
                VIRTIO_BLK_T_DISCARD,
                vec![(0x3000, 16, false)],
                RequestType::Discard,
            ),
            (
                VIRTIO_BLK_T_WRITE_ZEROES,
                vec![(0x3000, 16, false)],
                RequestType::WriteZeroes,
            ),
        ] {
            let descriptors = [&[TEST_HEADER][..], &data[..], &[TEST_STATUS][..]].concat();
            let (request, status_address) =
                parse_descriptor_chain(request_type, &descriptors, None);
            let request = request.unwrap();
            assert_eq!(request.request_type(), expected);
            assert_eq!(request.data_descriptors.len(), data.len());
            assert_eq!(status_address, Some(GuestAddress(0x4000)));
        }
    }

    #[test]
    fn unusable_status_descriptor_yields_no_status_address() {
        use virtio_bindings::virtio_blk::VIRTIO_BLK_T_IN;

        let data = (0x3000, 512, true);

        let read_only = (0x4000, 1, false);
        let (result, status_address) =
            parse_descriptor_chain(VIRTIO_BLK_T_IN, &[TEST_HEADER, data, read_only], None);
        assert_matches!(
            result,
            Err(Error::InvalidDescriptor(
                CheckedDescriptorError::WrongDirection(_)
            ))
        );
        assert_eq!(status_address, None);

        let empty = (0x4000, 0, true);
        let (result, status_address) =
            parse_descriptor_chain(VIRTIO_BLK_T_IN, &[TEST_HEADER, data, empty], None);
        assert_matches!(
            result,
            Err(Error::InvalidDescriptor(
                CheckedDescriptorError::ZeroLength(_)
            ))
        );
        assert_eq!(status_address, None);

        let outside_guest_memory = (0x2_0000, 1, true);
        let (result, status_address) = parse_descriptor_chain(
            VIRTIO_BLK_T_IN,
            &[TEST_HEADER, data, outside_guest_memory],
            None,
        );
        assert_matches!(
            result,
            Err(Error::InvalidDescriptor(
                CheckedDescriptorError::InvalidAddress(_)
            ))
        );
        assert_eq!(status_address, None);
    }

    #[test]
    fn rejected_request_keeps_status_address() {
        use virtio_bindings::virtio_blk::{VIRTIO_BLK_T_IN, VIRTIO_BLK_T_OUT};

        let write_only_header = (0x2000, 16, true);
        let short_header = (0x2000, 8, false);
        let outside_header = (0x2_0000, 16, false);
        let readable = (0x3000, 512, false);
        let writable = (0x3000, 512, true);
        let writable_second = (0x5000, 512, true);
        let outside_data = (0x2_0000, 512, true);

        let (result, status_address) = parse_descriptor_chain(
            VIRTIO_BLK_T_OUT,
            &[TEST_HEADER, writable, TEST_STATUS],
            None,
        );
        assert_matches!(
            result,
            Err(Error::InvalidDescriptor(
                CheckedDescriptorError::WrongDirection(_)
            ))
        );
        assert_eq!(status_address, Some(GuestAddress(0x4000)));

        let (result, status_address) =
            parse_descriptor_chain(VIRTIO_BLK_T_IN, &[TEST_HEADER, readable, TEST_STATUS], None);
        assert_matches!(
            result,
            Err(Error::InvalidDescriptor(
                CheckedDescriptorError::WrongDirection(_)
            ))
        );
        assert_eq!(status_address, Some(GuestAddress(0x4000)));

        let (result, status_address) = parse_descriptor_chain(
            VIRTIO_BLK_T_IN,
            &[
                TEST_HEADER,
                writable,
                readable,
                writable_second,
                TEST_STATUS,
            ],
            None,
        );
        assert_matches!(
            result,
            Err(Error::InvalidDescriptor(
                CheckedDescriptorError::WrongDirection(_)
            ))
        );
        assert_eq!(status_address, Some(GuestAddress(0x4000)));

        let (result, status_address) =
            parse_descriptor_chain(VIRTIO_BLK_T_IN, &[TEST_HEADER, TEST_STATUS], None);
        assert_matches!(result, Err(Error::DescriptorChainTooShort));
        assert_eq!(status_address, Some(GuestAddress(0x4000)));

        let (result, status_address) = parse_descriptor_chain(
            VIRTIO_BLK_T_IN,
            &[write_only_header, writable, TEST_STATUS],
            None,
        );
        assert_matches!(
            result,
            Err(Error::InvalidDescriptor(
                CheckedDescriptorError::WrongDirection(_)
            ))
        );
        assert_eq!(status_address, Some(GuestAddress(0x4000)));

        let (result, status_address) = parse_descriptor_chain(
            VIRTIO_BLK_T_IN,
            &[short_header, writable, TEST_STATUS],
            None,
        );
        assert_matches!(result, Err(Error::DescriptorLengthTooSmall));
        assert_eq!(status_address, Some(GuestAddress(0x4000)));

        let (result, status_address) = parse_descriptor_chain(
            VIRTIO_BLK_T_IN,
            &[outside_header, writable, TEST_STATUS],
            None,
        );
        assert_matches!(
            result,
            Err(Error::InvalidDescriptor(
                CheckedDescriptorError::InvalidAddress(_)
            ))
        );
        assert_eq!(status_address, Some(GuestAddress(0x4000)));

        let (result, status_address) = parse_descriptor_chain(
            VIRTIO_BLK_T_IN,
            &[TEST_HEADER, outside_data, TEST_STATUS],
            None,
        );
        assert_matches!(
            result,
            Err(Error::InvalidDescriptor(
                CheckedDescriptorError::InvalidAddress(_)
            ))
        );
        assert_eq!(status_address, Some(GuestAddress(0x4000)));

        let empty_data = (0x3000, 0, true);
        let (result, status_address) = parse_descriptor_chain(
            VIRTIO_BLK_T_IN,
            &[TEST_HEADER, empty_data, TEST_STATUS],
            None,
        );
        assert_matches!(
            result,
            Err(Error::InvalidDescriptor(
                CheckedDescriptorError::ZeroLength(_)
            ))
        );
        assert_eq!(status_address, Some(GuestAddress(0x4000)));
    }

    #[test]
    fn status_address_is_translated() {
        use std::io;
        use std::sync::atomic::{AtomicUsize, Ordering};

        use virtio_bindings::virtio_blk::{VIRTIO_BLK_T_FLUSH, VIRTIO_BLK_T_IN};

        #[derive(Debug, Default)]
        struct Offset {
            translations: AtomicUsize,
        }
        impl Offset {
            fn take_translations(&self) -> usize {
                self.translations.swap(0, Ordering::Relaxed)
            }
        }
        impl AccessPlatform for Offset {
            fn translate_gva(&self, base: u64, _: u64, _: AccessType) -> io::Result<u64> {
                self.translations.fetch_add(1, Ordering::Relaxed);
                base.checked_sub(0x8000_0000)
                    .ok_or_else(|| io::Error::other("unmapped"))
            }
            fn translate_gpa(&self, base: u64, _: u64) -> io::Result<u64> {
                Ok(base + 0x8000_0000)
            }
        }

        let offset = Offset::default();
        let header = (0x8000_2000, 16, false);
        let data = (0x8000_3000, 512, true);
        let second_data = (0x8000_5000, 512, true);
        let unmapped_data = (0x3000, 512, true);
        let status = (0x8000_4000, 1, true);
        let unmapped_status = (0x4000, 1, true);

        let (request, status_address) =
            parse_descriptor_chain(VIRTIO_BLK_T_IN, &[header, data, status], Some(&offset));
        assert_eq!(request.unwrap().request_type(), RequestType::In);
        assert_eq!(status_address, Some(GuestAddress(0x4000)));
        assert_eq!(offset.take_translations(), 3);

        let (result, status_address) = parse_descriptor_chain(
            VIRTIO_BLK_T_IN,
            &[header, unmapped_data, second_data, status],
            Some(&offset),
        );
        assert_matches!(
            result,
            Err(Error::InvalidDescriptor(
                CheckedDescriptorError::Translation(_, _)
            ))
        );
        assert_eq!(status_address, Some(GuestAddress(0x4000)));
        assert_eq!(offset.take_translations(), 3);

        let (result, status_address) =
            parse_descriptor_chain(VIRTIO_BLK_T_IN, &[header, status], Some(&offset));
        assert_matches!(result, Err(Error::DescriptorChainTooShort));
        assert_eq!(status_address, Some(GuestAddress(0x4000)));
        assert_eq!(offset.take_translations(), 2);

        let (result, status_address) = parse_descriptor_chain(
            VIRTIO_BLK_T_IN,
            &[header, data, unmapped_status],
            Some(&offset),
        );
        assert_matches!(
            result,
            Err(Error::InvalidDescriptor(
                CheckedDescriptorError::Translation(_, _)
            ))
        );
        assert_eq!(status_address, None);
        assert_eq!(offset.take_translations(), 3);

        for req_type in [VIRTIO_BLK_T_FLUSH, 0x7f] {
            let (result, status_address) =
                parse_descriptor_chain(req_type, &[header, unmapped_data, status], Some(&offset));
            assert!(result.unwrap().data_descriptors().is_empty());
            assert_eq!(status_address, Some(GuestAddress(0x4000)));
            assert_eq!(offset.take_translations(), 2);
        }
    }

    #[test]
    fn single_descriptor_chain_yields_no_status_address() {
        use virtio_bindings::virtio_blk::VIRTIO_BLK_T_IN;

        let (result, status_address) =
            parse_descriptor_chain(VIRTIO_BLK_T_IN, &[TEST_HEADER], None);
        assert_matches!(result, Err(Error::DescriptorChainTooShort));
        assert_eq!(status_address, None);

        let write_only = (0x2000, 16, true);
        let (result, status_address) = parse_descriptor_chain(VIRTIO_BLK_T_IN, &[write_only], None);
        assert_matches!(
            result,
            Err(Error::InvalidDescriptor(
                CheckedDescriptorError::WrongDirection(_)
            ))
        );
        assert_eq!(status_address, None);
    }

    #[test]
    fn status_descriptor_extending_past_memory_yields_no_status_address() {
        use virtio_bindings::virtio_blk::VIRTIO_BLK_T_IN;

        let data = (0x3000, 512, true);
        let outside_data = (0x2_0000, 512, true);
        let partial_status = (0xffff, 16, true);

        let (result, status_address) =
            parse_descriptor_chain(VIRTIO_BLK_T_IN, &[TEST_HEADER, data, partial_status], None);
        assert_matches!(
            result,
            Err(Error::InvalidDescriptor(
                CheckedDescriptorError::InvalidAddress(_)
            ))
        );
        assert_eq!(status_address, None);

        let (result, status_address) = parse_descriptor_chain(
            VIRTIO_BLK_T_IN,
            &[TEST_HEADER, outside_data, partial_status],
            None,
        );
        assert_matches!(
            result,
            Err(Error::InvalidDescriptor(
                CheckedDescriptorError::InvalidAddress(_)
            ))
        );
        assert_eq!(status_address, None);
    }

    #[test]
    fn rejected_request_with_unusable_status_keeps_first_error() {
        use virtio_bindings::virtio_blk::{VIRTIO_BLK_T_IN, VIRTIO_BLK_T_OUT};
        use virtio_bindings::virtio_ring::{VRING_DESC_F_NEXT, VRING_DESC_F_WRITE};
        use virtio_queue::QueueT;
        use vm_memory::bitmap::AtomicBitmap;
        use vm_memory::{GuestAddressSpace, GuestMemoryAtomic};
        use vm_virtio::queue::testing::VirtQueue as GuestQ;

        let writable = (0x3000, 512, true);
        let read_only_status = (0x4000, 1, false);
        let (result, status_address) = parse_descriptor_chain(
            VIRTIO_BLK_T_OUT,
            &[TEST_HEADER, writable, read_only_status],
            None,
        );
        assert_matches!(
            result,
            Err(Error::InvalidDescriptor(
                CheckedDescriptorError::WrongDirection(_)
            ))
        );
        assert_eq!(status_address, None);

        let mem =
            GuestMemoryMmap::<AtomicBitmap>::from_ranges(&[(GuestAddress(0), 0x10000)]).unwrap();
        mem.write_obj(VIRTIO_BLK_T_IN, GuestAddress(0x2000))
            .unwrap();
        let mem_atomic = GuestMemoryAtomic::new(mem.clone());
        let next = VRING_DESC_F_NEXT as u16;
        let write = VRING_DESC_F_WRITE as u16;

        let truncated_vq = GuestQ::new(GuestAddress(0x1000), &mem, 4);
        truncated_vq.dtable[0].set(0x2000, 16, next, 1);
        truncated_vq.dtable[1].set(0x2_0000, 512, next | write, 2);
        truncated_vq.dtable[2].set(0x4000, 1, next | write, 9);
        truncated_vq.avail.ring[0].set(0);
        truncated_vq.avail.idx.set(1);
        let mut queue = truncated_vq.create_queue();
        let mut chain = queue.pop_descriptor_chain(mem_atomic.memory()).unwrap();
        let (result, status_address) = Request::parse(&mut chain, None);
        assert_matches!(
            result,
            Err(Error::InvalidDescriptor(
                CheckedDescriptorError::InvalidAddress(_)
            ))
        );
        assert_eq!(status_address, None);

        let cyclic_vq = GuestQ::new(GuestAddress(0x1000), &mem, 4);
        cyclic_vq.dtable[0].set(0x2000, 16, next, 1);
        cyclic_vq.dtable[1].set(0x2_0000, 512, next | write, 2);
        cyclic_vq.dtable[2].set(0x3000, 512, next | write, 3);
        cyclic_vq.dtable[3].set(0x4000, 1, next | write, 2);
        cyclic_vq.avail.ring[0].set(0);
        cyclic_vq.avail.idx.set(1);
        let mut queue = cyclic_vq.create_queue();
        let mut chain = queue.pop_descriptor_chain(mem_atomic.memory()).unwrap();
        let (result, status_address) = Request::parse(&mut chain, None);
        assert_matches!(
            result,
            Err(Error::InvalidDescriptor(
                CheckedDescriptorError::InvalidAddress(_)
            ))
        );
        assert_eq!(status_address, None);
    }

    #[test]
    fn fua_request_flags_validation_and_forwarding() {
        use virtio_bindings::virtio_blk::VIRTIO_BLK_S_UNSUPP;

        let mem = Arc::new(GuestMemoryMmap::<()>::from_ranges(&[(GuestAddress(0), 8192)]).unwrap());

        // OUT with FUA negotiated forwards fua=true for both aligned and bounced buffers.
        for (addr, len) in [(0u64, 4096u32), (1u64, 4096u32)] {
            let mut req = Request {
                request_type: RequestType::Out,
                flags: VIRTIO_BLK_REQ_FLAG_OUT_FUA_MASK,
                sector: 0,
                data_descriptors: SmallVec::from_slice(&[(GuestAddress(addr), len)]),
                writeback: true,
                may_unmap: false,
                req_flags_negotiated: true,
                fua_negotiated: true,
                start: Instant::now(),
            };
            let mut disk = RecordingAsyncIo::new();
            req.execute_async(Arc::clone(&mem), 1024, &mut disk, &[], 1)
                .unwrap();
            let op = disk.submitted.pop().unwrap();
            assert!(op.is_fua(), "addr={addr} must propagate FUA");
        }

        // Without VIRTIO_BLK_F_REQ_FLAGS, offset 4 is legacy ioprio and must be ignored.
        {
            let mut req = Request {
                request_type: RequestType::Out,
                flags: 0xdead_beef,
                sector: 0,
                data_descriptors: SmallVec::from_slice(&[(GuestAddress(0), 4096)]),
                writeback: true,
                may_unmap: false,
                req_flags_negotiated: false,
                fua_negotiated: false,
                start: Instant::now(),
            };
            let mut disk = RecordingAsyncIo::new();
            req.execute_async(Arc::clone(&mem), 1024, &mut disk, &[], 2)
                .unwrap();
            assert!(!disk.submitted.pop().unwrap().is_fua());
        }

        // Unknown flag bits, FUA on non-OUT (IN/FLUSH), or FUA without bit 19 return UNSUPP.
        for (req_type, flags, fua_neg) in [
            (RequestType::Out, 1u32 << 1, true),
            (RequestType::Out, VIRTIO_BLK_REQ_FLAG_OUT_FUA_MASK, false),
            (RequestType::In, VIRTIO_BLK_REQ_FLAG_OUT_FUA_MASK, true),
            (RequestType::Flush, VIRTIO_BLK_REQ_FLAG_OUT_FUA_MASK, true),
        ] {
            let mut req = Request {
                request_type: req_type,
                flags,
                sector: 0,
                data_descriptors: SmallVec::from_slice(&[(GuestAddress(0), 4096)]),
                writeback: true,
                may_unmap: false,
                req_flags_negotiated: true,
                fua_negotiated: fua_neg,
                start: Instant::now(),
            };
            let mut disk = RecordingAsyncIo::new();
            let err = req
                .execute_async(Arc::clone(&mem), 1024, &mut disk, &[], 3)
                .unwrap_err();
            assert_eq!(err.status(), VIRTIO_BLK_S_UNSUPP as u8);
            assert!(disk.submitted.is_empty());
        }
    }
}
