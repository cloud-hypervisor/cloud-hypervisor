// Copyright © 2025 Demi Marie Obenour
//
// SPDX-License-Identifier: Apache-2.0 OR BSD-3-Clause

//! Helpers for `mmap()`

use std::ffi::{c_int, c_void};
use std::io::{self, Error, ErrorKind};
use std::os::fd::{AsRawFd as _, BorrowedFd};
use std::ptr::null_mut;

use libc::size_t;
use log::warn;
use thiserror::Error;

use crate::page_size::{get_page_size, is_page_size_aligned};

/// Errors returned when validating `mmap()` file offset and length parameters.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum FileMappingError {
    /// Mapping length is zero.
    #[error("Mapping length must be non-zero")]
    ZeroLength,
    /// Mapping length does not fit in both `isize` and `libc::size_t`.
    #[error("Mapping length must fit in both isize and libc::size_t")]
    LengthOverflow,
    /// File offset or end offset does not fit in `libc::off_t`.
    #[error("File mapping range must fit in libc::off_t")]
    OffsetOverflow,
    /// Mapping length is not a multiple of the host page size.
    #[error("Mapping length is not page-aligned")]
    UnalignedLength,
    /// File offset is not a multiple of the host page size.
    #[error("File offset is not page-aligned")]
    UnalignedOffset,
}

/// Validates that a file mapping's `(offset, len)` has non-zero length, fits
/// in `isize` and `libc::size_t`, and spans an end offset within `libc::off_t`.
pub fn validate_file_mapping_bounds(
    offset: u64,
    len: u64,
) -> Result<(libc::off_t, size_t), FileMappingError> {
    if len == 0 {
        return Err(FileMappingError::ZeroLength);
    }
    if isize::try_from(len).is_err() {
        return Err(FileMappingError::LengthOverflow);
    }
    let len_size = size_t::try_from(len).map_err(|_| FileMappingError::LengthOverflow)?;
    let off = libc::off_t::try_from(offset).map_err(|_| FileMappingError::OffsetOverflow)?;
    let end = offset
        .checked_add(len)
        .ok_or(FileMappingError::OffsetOverflow)?;
    libc::off_t::try_from(end).map_err(|_| FileMappingError::OffsetOverflow)?;
    Ok((off, len_size))
}

/// Validates file mapping bounds and requires both `offset` and `len` to be
/// multiples of the host page size.
///
/// Linux `mmap()` rejects unaligned offsets but silently rounds unaligned
/// lengths up to a page boundary (exposing trailing bytes), and hypervisors
/// reject unaligned memory slot sizes.
pub fn validate_page_aligned_file_mapping(
    offset: u64,
    len: u64,
) -> Result<(libc::off_t, size_t), FileMappingError> {
    let (off, len_size) = validate_file_mapping_bounds(offset, len)?;
    if !is_page_size_aligned(len) {
        return Err(FileMappingError::UnalignedLength);
    }
    if !is_page_size_aligned(offset) {
        return Err(FileMappingError::UnalignedOffset);
    }
    Ok((off, len_size))
}

/// # SAFETY
///
/// Callers must guarantee that the range can be passed to munmap().
unsafe fn munmap(addr: *mut c_void, len: size_t) {
    // SAFETY: see function comment
    let ret = unsafe { libc::munmap(addr, len) };

    if ret != 0 {
        warn!(
            "Failed to munmap region address {:p} length 0x{:x}, {}, leaking...",
            addr,
            len,
            Error::last_os_error()
        );
    }
}

fn reserve_mapping(reserve: size_t, alignment: usize) -> io::Result<(*mut c_void, *mut c_void)> {
    // SAFETY: FFI call. Reserving address space with a NULL hint and no fd.
    let base = unsafe {
        libc::mmap(
            null_mut(),
            reserve,
            libc::PROT_NONE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE,
            -1,
            0,
        )
    };
    if base == libc::MAP_FAILED {
        return Err(Error::last_os_error());
    }

    let aligned = (base as usize).next_multiple_of(alignment) as *mut c_void;

    Ok((base, aligned))
}

fn tail_trim_range(
    base_addr: usize,
    reserve: size_t,
    aligned_addr: usize,
    len: size_t,
) -> (usize, size_t) {
    let page_size = get_page_size() as usize;
    let mapped_end = aligned_addr + len;
    // munmap() requires a page-aligned address, so trim from the next page.
    let tail_addr = mapped_end.next_multiple_of(page_size);
    let tail_len = (base_addr + reserve) - tail_addr;
    assert!(tail_len > 0);

    (tail_addr, tail_len)
}

/// # SAFETY
///
/// Callers must make sure base and aligned come from the same valid mapping
/// from mmap.
unsafe fn trim_mapping(base: *mut c_void, reserve: size_t, aligned: *mut c_void, len: size_t) {
    let base_addr = base as usize;
    let aligned_addr = aligned as usize;

    let head_len = aligned_addr - base_addr;
    if head_len > 0 {
        // SAFETY: [base, base+head_len) is a valid region
        unsafe {
            munmap(base, head_len);
        }
    }

    let (tail_addr, tail_len) = tail_trim_range(base_addr, reserve, aligned_addr, len);
    // SAFETY: [tail_addr, tail_addr+tail_len) is a valid region
    unsafe {
        munmap(tail_addr as *mut c_void, tail_len);
    }
}

fn allocate_aligned_mapping(
    len: size_t,
    alignment: usize,
    prot: c_int,
    fd: BorrowedFd,
    offset: libc::off_t,
) -> io::Result<*mut c_void> {
    if !alignment.is_power_of_two() || alignment < get_page_size() as usize {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "Alignment must be a power of two and at least the page size",
        ));
    }

    if alignment == get_page_size() as usize {
        // SAFETY: FFI call with correct parameters.
        let addr = unsafe {
            libc::mmap(
                null_mut(),
                len,
                prot,
                libc::MAP_SHARED,
                fd.as_raw_fd(),
                offset,
            )
        };
        if addr == libc::MAP_FAILED {
            return Err(Error::last_os_error());
        }
        return Ok(addr);
    }

    let Some(reserve) = len.checked_add(alignment) else {
        return Err(Error::new(
            ErrorKind::InvalidInput,
            "Length+Alignment overflows",
        ));
    };

    let (base, aligned) = reserve_mapping(reserve, alignment)?;
    // SAFETY: base and aligned are from the same mmap region
    unsafe {
        trim_mapping(base, reserve, aligned, len);
    }

    // SAFETY: FFI call. MAP_FIXED is safe here because it only replaces the
    // remaining anonymous reservation we just created.
    let addr = unsafe {
        libc::mmap(
            aligned,
            len,
            prot,
            libc::MAP_SHARED | libc::MAP_FIXED,
            fd.as_raw_fd(),
            offset,
        )
    };
    if addr == libc::MAP_FAILED {
        let err = Error::last_os_error();
        // SAFETY: [aligned, aligned+len) is a valid region
        unsafe {
            munmap(aligned, len);
        };
        return Err(err);
    }

    Ok(addr)
}

/// A region of `mmap()`-allocated memory that calls `munmap()` when dropped.
/// This guarantees that the buffer is valid and that its address space
/// will be reserved.  The address space is not guaranteed to be accessible.
/// Atomic access to the data will not cause undefined behavior but might
/// cause SIGSEGV or SIGBUS.  Non-atomic access will generally cause data
/// races and thus Undefined Behavior.
#[derive(Debug)]
pub(crate) struct AlignedMapping {
    addr: *mut u8,
    len: size_t,
}

impl Drop for AlignedMapping {
    fn drop(&mut self) {
        // SAFETY: guaranteed by type validity invariant
        unsafe {
            munmap(self.addr.cast(), self.len);
        }
    }
}
// SAFETY: the caller is responsible for avoiding data races
unsafe impl Send for AlignedMapping {}
// SAFETY: the caller is responsible for avoiding data races
unsafe impl Sync for AlignedMapping {}

impl AlignedMapping {
    /// Return the host address of the mapping.
    #[inline]
    pub(crate) fn addr(&self) -> *mut u8 {
        self.addr
    }

    /// Create an [`AlignedMapping`] using `mmap` of a file descriptor.
    pub(crate) fn mmap(
        len: u64,
        alignment: usize,
        prot: c_int,
        fd: BorrowedFd,
        offset1: u64,
        offset2: u64,
    ) -> io::Result<Self> {
        let Some(offset) = offset1.checked_add(offset2) else {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                FileMappingError::OffsetOverflow,
            ));
        };
        let (offset, len) = validate_file_mapping_bounds(offset, len)
            .map_err(|err| Error::new(ErrorKind::InvalidInput, err))?;

        assert_eq!(
            (prot & !(libc::PROT_READ | libc::PROT_WRITE | libc::PROT_EXEC)),
            0,
            "bad protection"
        );

        let addr = allocate_aligned_mapping(len, alignment, prot, fd, offset)?;

        Ok(Self {
            addr: addr.cast(),
            len,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tail_trim_range_from_len(
        base_addr: usize,
        len: size_t,
        alignment: usize,
    ) -> (usize, size_t) {
        let reserve = len.strict_add(alignment);
        let aligned_addr = base_addr.next_multiple_of(alignment);

        tail_trim_range(base_addr, reserve, aligned_addr, len)
    }

    #[test]
    fn tail_trim_range_rounds_non_page_sized_len_up() {
        let page_size = get_page_size() as usize;
        let base_addr = 0x1000_0000;
        let len = page_size * 3 + 1;
        let alignment = page_size * 4;

        let (tail_addr, tail_len) = tail_trim_range_from_len(base_addr, len, alignment);

        // The tail starts at the first page boundary past the mapping ...
        assert_eq!(tail_addr, base_addr + page_size * 4);
        assert_eq!(tail_addr % page_size, 0);
        // ... and reaches the end of the reserved region.
        assert_eq!(tail_addr + tail_len, base_addr + len + alignment);
    }

    #[test]
    fn tail_trim_range_uses_exact_end_for_page_sized_len() {
        let page_size = get_page_size() as usize;
        let base_addr = 0x1000_0000;
        let len = page_size * 3;
        let alignment = page_size * 4;

        let (tail_addr, tail_len) = tail_trim_range_from_len(base_addr, len, alignment);

        // A page-aligned end needs no rounding.
        assert_eq!(tail_addr, base_addr + len);
        assert_eq!(tail_addr + tail_len, base_addr + len + alignment);
    }

    #[test]
    fn tail_trim_range_trims_after_partial_final_page() {
        let page_size = get_page_size() as usize;
        let base_addr = 0x1000_0000;
        let len = page_size * 512 + 1;
        let alignment = page_size * 1024;

        let (tail_addr, tail_len) = tail_trim_range_from_len(base_addr, len, alignment);

        assert_eq!(tail_addr, base_addr + page_size * 513);
        assert_eq!(tail_addr % page_size, 0);
        assert_eq!(tail_addr + tail_len, base_addr + len + alignment);
    }

    #[test]
    fn validate_file_mapping_bounds_and_alignment() {
        let page = get_page_size();
        assert_eq!(
            validate_file_mapping_bounds(0, 0),
            Err(FileMappingError::ZeroLength)
        );
        assert_eq!(
            validate_file_mapping_bounds(0, (isize::MAX as u64) + 1),
            Err(FileMappingError::LengthOverflow)
        );
        assert_eq!(
            validate_file_mapping_bounds((libc::off_t::MAX as u64) + 1, page),
            Err(FileMappingError::OffsetOverflow)
        );
        let near_max = (libc::off_t::MAX as u64) & !(page - 1);
        assert_eq!(
            validate_file_mapping_bounds(near_max, 2 * page),
            Err(FileMappingError::OffsetOverflow)
        );
        assert_eq!(
            validate_file_mapping_bounds(1, 3),
            Ok((1 as libc::off_t, 3usize))
        );
        assert_eq!(
            validate_page_aligned_file_mapping(0, page + 1),
            Err(FileMappingError::UnalignedLength)
        );
        assert_eq!(
            validate_page_aligned_file_mapping(1, page),
            Err(FileMappingError::UnalignedOffset)
        );
        assert_eq!(
            validate_page_aligned_file_mapping(page, 2 * page),
            Ok((page as libc::off_t, (2 * page) as usize))
        );
    }
}
