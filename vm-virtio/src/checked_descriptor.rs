// Copyright © 2026 Cloud Hypervisor Authors
//
// SPDX-License-Identifier: Apache-2.0

//! Centralized descriptor validation for virtio devices.
use std::ops::Deref;
use std::{io, slice};

use thiserror::Error;
use virtio_queue::desc::split::Descriptor;
use virtio_queue::{DescriptorChain, Queue, QueueT};
use vm_memory::{
    Bytes, GuestAddress, GuestMemoryBackend, GuestMemoryError, ReadVolatile, WriteVolatile,
};

use crate::{AccessPlatform, AccessType};

#[derive(Debug, Error)]
pub enum CheckedDescriptorError {
    #[error("Descriptor at {:#x} has unexpected direction", .0.0)]
    WrongDirection(GuestAddress),
    #[error("Descriptor at {:#x} has zero length", .0.0)]
    ZeroLength(GuestAddress),
    #[error("Failed to translate descriptor address {:#x}", .0.0)]
    Translation(GuestAddress, #[source] io::Error),
    #[error("Descriptor at {:#x} has invalid address", .0.0)]
    InvalidAddress(GuestAddress),
}

#[derive(Debug)]
enum DescriptorBuffer {
    Contiguous((u64, u64)),
    Segmented(Vec<(u64, u64)>),
}

impl DescriptorBuffer {
    fn ranges(&self) -> &[(u64, u64)] {
        match self {
            Self::Contiguous(range) => slice::from_ref(range),
            Self::Segmented(ranges) => ranges,
        }
    }
}

/// A descriptor whose buffer range has been validated against guest memory.
#[derive(Debug)]
pub struct CheckedDescriptor {
    inner: Descriptor,
    buffer: DescriptorBuffer,
}

impl CheckedDescriptor {
    /// Checks direction (writability) and length (non-zero) before translating.
    pub fn new<M: GuestMemoryBackend + ?Sized>(
        desc: Descriptor,
        memory: &M,
        access_platform: Option<&dyn AccessPlatform>,
        access_type: AccessType,
    ) -> Result<Self, CheckedDescriptorError> {
        let desc_addr = desc.addr();
        let expects_write = access_type == AccessType::Write;
        if desc.is_write_only() != expects_write {
            return Err(CheckedDescriptorError::WrongDirection(desc_addr));
        }

        if desc.len() == 0 {
            return Err(CheckedDescriptorError::ZeroLength(desc_addr));
        }

        let desc_len = u64::from(desc.len());
        let buffer = match access_platform {
            Some(platform) => {
                let mut ranges = platform
                    .translate_gva_ranges(desc_addr.0, desc_len, access_type)
                    .map_err(|e| CheckedDescriptorError::Translation(desc_addr, e))?;
                if ranges.len() == 1 {
                    DescriptorBuffer::Contiguous(ranges.pop().unwrap())
                } else {
                    DescriptorBuffer::Segmented(ranges)
                }
            }
            None => DescriptorBuffer::Contiguous((desc_addr.0, desc_len)),
        };
        let mut remaining = desc_len;
        for &(addr, len) in buffer.ranges() {
            if len == 0 || len > remaining || !memory.check_range(GuestAddress(addr), len as usize)
            {
                return Err(CheckedDescriptorError::InvalidAddress(desc_addr));
            }
            remaining -= len;
        }
        if remaining != 0 {
            return Err(CheckedDescriptorError::InvalidAddress(desc_addr));
        }

        Ok(Self {
            inner: desc,
            buffer,
        })
    }

    /// Physical segments in descriptor byte order.
    pub fn ranges(&self) -> impl Iterator<Item = (GuestAddress, usize)> + '_ {
        self.buffer
            .ranges()
            .iter()
            .map(|&(addr, len)| (GuestAddress(addr), len as usize))
    }

    /// Return the base address only if the entire buffer is physically contiguous.
    pub fn contiguous_addr(&self) -> Result<GuestAddress, GuestMemoryError> {
        let mut ranges = self.ranges();
        let (base, mut covered) = ranges.next().unwrap();
        for (addr, len) in ranges {
            if base.0.checked_add(covered as u64) != Some(addr.0) {
                return Err(GuestMemoryError::IOError(io::Error::other(format!(
                    "Descriptor buffer is not physically contiguous: addr {:#x} len {}",
                    self.inner.addr().0,
                    self.len()
                ))));
            }
            covered += len;
        }
        Ok(base)
    }

    #[allow(clippy::len_without_is_empty)]
    pub fn len(&self) -> u32 {
        self.inner.len()
    }

    pub fn has_next(&self) -> bool {
        self.inner.has_next()
    }

    fn buffer_ranges(
        &self,
        mut offset: usize,
        count: usize,
        access_type: AccessType,
    ) -> Result<impl Iterator<Item = (GuestAddress, usize)> + '_, GuestMemoryError> {
        if self.inner.is_write_only() != (access_type == AccessType::Write) {
            return Err(GuestMemoryError::IOError(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Descriptor access direction mismatch",
            )));
        }
        if offset > self.len() as usize || count > self.len() as usize - offset {
            return Err(GuestMemoryError::IOError(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("Descriptor buffer range is out of bounds: offset {offset} size {count}"),
            )));
        }
        let mut remaining = count;
        Ok(self.ranges().filter_map(move |(addr, len)| {
            if offset >= len {
                offset -= len;
                return None;
            }
            let copied = (len - offset).min(remaining);
            let addr = GuestAddress(addr.0 + offset as u64);
            offset = 0;
            remaining -= copied;
            (copied > 0).then_some((addr, copied))
        }))
    }

    /// Read at a byte offset within the descriptor.
    pub fn read_slice<M: GuestMemoryBackend>(
        &self,
        mem: &M,
        buf: &mut [u8],
        offset: usize,
    ) -> Result<(), GuestMemoryError> {
        let mut copied = 0;
        for (addr, len) in self.buffer_ranges(offset, buf.len(), AccessType::Read)? {
            mem.read_slice(&mut buf[copied..copied + len], addr)?;
            copied += len;
        }
        Ok(())
    }

    /// Write at a byte offset within the descriptor and mark the pages dirty.
    pub fn write_slice<M: GuestMemoryBackend>(
        &self,
        mem: &M,
        buf: &[u8],
        offset: usize,
    ) -> Result<(), GuestMemoryError> {
        let mut copied = 0;
        for (addr, len) in self.buffer_ranges(offset, buf.len(), AccessType::Write)? {
            mem.write_slice(&buf[copied..copied + len], addr)?;
            copied += len;
        }
        Ok(())
    }

    /// Fill the descriptor from `src`, stopping on a short read.
    pub fn read_volatile_from<M: GuestMemoryBackend, F: ReadVolatile>(
        &self,
        mem: &M,
        src: &mut F,
        count: usize,
        offset: usize,
    ) -> Result<usize, GuestMemoryError> {
        let mut copied = 0;
        for (addr, len) in self.buffer_ranges(offset, count, AccessType::Write)? {
            let read = mem.read_volatile_from(addr, src, len)?;
            copied += read;
            if read < len {
                break;
            }
        }
        Ok(copied)
    }

    /// Write to `dst` in descriptor byte order.
    pub fn write_all_volatile_to<M: GuestMemoryBackend, F: WriteVolatile>(
        &self,
        mem: &M,
        dst: &mut F,
        count: usize,
        offset: usize,
    ) -> Result<(), GuestMemoryError> {
        for (addr, len) in self.buffer_ranges(offset, count, AccessType::Read)? {
            mem.write_all_volatile_to(addr, dst, len)?;
        }
        Ok(())
    }
}

/// Iterator adapter that validates descriptors via [`CheckedDescriptor::new`].
pub struct CheckedDescriptorIter<'a, M> {
    chain: &'a mut DescriptorChain<M>,
    access_platform: Option<&'a dyn AccessPlatform>,
    access_type: AccessType,
    done: bool,
}

impl<'a, M> CheckedDescriptorIter<'a, M>
where
    M: Deref,
    M::Target: GuestMemoryBackend,
{
    pub fn new(
        chain: &'a mut DescriptorChain<M>,
        access_platform: Option<&'a dyn AccessPlatform>,
        access_type: AccessType,
    ) -> Self {
        Self {
            chain,
            access_platform,
            access_type,
            done: false,
        }
    }
}

impl<M> Iterator for CheckedDescriptorIter<'_, M>
where
    M: Deref,
    M::Target: GuestMemoryBackend,
{
    type Item = Result<CheckedDescriptor, CheckedDescriptorError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }

        let result = self
            .chain
            .next_checked(self.access_platform, self.access_type)
            .transpose()?;
        self.done = result.is_err();
        Some(result)
    }
}

/// Extension trait on [`DescriptorChain`] providing validated iteration.
pub trait DescriptorChainExt<M> {
    fn checked_iter<'a>(
        &'a mut self,
        access_platform: Option<&'a dyn AccessPlatform>,
        access_type: AccessType,
    ) -> CheckedDescriptorIter<'a, M>;

    fn next_checked(
        &mut self,
        access_platform: Option<&dyn AccessPlatform>,
        access_type: AccessType,
    ) -> Result<Option<CheckedDescriptor>, CheckedDescriptorError>;
}

impl<M> DescriptorChainExt<M> for DescriptorChain<M>
where
    M: Deref,
    M::Target: GuestMemoryBackend,
{
    fn checked_iter<'a>(
        &'a mut self,
        access_platform: Option<&'a dyn AccessPlatform>,
        access_type: AccessType,
    ) -> CheckedDescriptorIter<'a, M> {
        CheckedDescriptorIter::new(self, access_platform, access_type)
    }

    fn next_checked(
        &mut self,
        access_platform: Option<&dyn AccessPlatform>,
        access_type: AccessType,
    ) -> Result<Option<CheckedDescriptor>, CheckedDescriptorError> {
        self.next()
            .map(|desc| CheckedDescriptor::new(desc, self.memory(), access_platform, access_type))
            .transpose()
    }
}

/// A popped descriptor chain that yields an error once and stops if
/// validation rejects a descriptor.
pub struct CheckedDescriptorChain<'a, M> {
    chain: DescriptorChain<M>,
    access_platform: Option<&'a dyn AccessPlatform>,
    access_type: AccessType,
    done: bool,
}

impl<M> CheckedDescriptorChain<'_, M>
where
    M: Deref,
    M::Target: GuestMemoryBackend,
{
    pub fn head_index(&self) -> u16 {
        self.chain.head_index()
    }

    pub fn memory(&self) -> &M::Target {
        self.chain.memory()
    }
}

impl<M> Iterator for CheckedDescriptorChain<'_, M>
where
    M: Deref,
    M::Target: GuestMemoryBackend,
{
    type Item = Result<CheckedDescriptor, CheckedDescriptorError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }

        let desc = self.chain.next()?;
        let result = CheckedDescriptor::new(
            desc,
            self.chain.memory(),
            self.access_platform,
            self.access_type,
        );
        self.done = result.is_err();
        Some(result)
    }
}

/// Checked descriptor chain access for a virtio queue.
pub trait QueueExt: QueueT {
    /// Pop one chain and validate its descriptors as they are consumed.
    fn pop_checked_chain<'a, M>(
        &mut self,
        memory: M,
        access_platform: Option<&'a dyn AccessPlatform>,
        access_type: AccessType,
    ) -> Option<CheckedDescriptorChain<'a, M>>
    where
        M: Clone + Deref,
        M::Target: GuestMemoryBackend,
    {
        Some(CheckedDescriptorChain {
            chain: self.pop_descriptor_chain(memory)?,
            access_platform,
            access_type,
            done: false,
        })
    }
}

impl QueueExt for Queue {}

#[cfg(test)]
mod tests {
    use std::assert_matches;

    use virtio_bindings::virtio_ring::{VRING_DESC_F_NEXT, VRING_DESC_F_WRITE};
    use virtio_queue::{Queue, QueueT};
    use vm_memory::bitmap::{AtomicBitmap, Bitmap, BitmapSlice};
    use vm_memory::{
        GuestAddress, GuestAddressSpace, GuestMemoryAtomic, GuestMemoryMmap, VolatileMemoryError,
        VolatileSlice,
    };

    use super::*;
    use crate::queue::testing::{MockAccessPlatform, VirtQueue as GuestQ};

    type TestMmap = GuestMemoryMmap<AtomicBitmap>;

    /// Set up a single descriptor in a virtqueue backed by `mem_size` bytes
    /// of guest RAM. Returns the guest memory, an atomic wrapper around it,
    /// and the ready queue.
    fn setup_vq(
        mem_size: usize,
        desc_addr: u64,
        desc_len: u32,
        desc_flags: u16,
    ) -> (TestMmap, GuestMemoryAtomic<TestMmap>, Queue) {
        const QSIZE: u16 = 2;

        let mem = TestMmap::from_ranges(&[(GuestAddress(0), mem_size)]).unwrap();
        let guest_vq = GuestQ::new(GuestAddress(0x1_0000), &mem, QSIZE);
        let queue = guest_vq.create_queue();

        guest_vq.dtable[0].set(desc_addr, desc_len, desc_flags, 0);
        guest_vq.avail.ring[0].set(0);
        guest_vq.avail.idx.set(1);

        let mem_atomic = GuestMemoryAtomic::new(mem.clone());
        (mem, mem_atomic, queue)
    }

    /// Set up a chain of descriptors linked via VRING_DESC_F_NEXT in a
    /// virtqueue backed by `mem_size` bytes of guest RAM. Each entry is
    /// `(addr, len, flags)`; the helper adds the NEXT flag on every
    /// descriptor except the last.
    fn setup_vq_chain(
        mem_size: usize,
        descs: &[(u64, u32, u16)],
    ) -> (TestMmap, GuestMemoryAtomic<TestMmap>, Queue) {
        let qsize = descs.len() as u16;
        assert!(qsize >= 1);

        let mem = TestMmap::from_ranges(&[(GuestAddress(0), mem_size)]).unwrap();
        let guest_vq = GuestQ::new(GuestAddress(0x1_0000), &mem, qsize);
        let queue = guest_vq.create_queue();

        let last = descs.len() - 1;
        for (i, &(addr, len, flags)) in descs.iter().enumerate() {
            let (flags, next) = if i < last {
                (
                    flags | u16::try_from(VRING_DESC_F_NEXT).unwrap(),
                    (i + 1) as u16,
                )
            } else {
                (flags, 0)
            };
            guest_vq.dtable[i].set(addr, len, flags, next);
        }
        guest_vq.avail.ring[0].set(0);
        guest_vq.avail.idx.set(1);

        let mem_atomic = GuestMemoryAtomic::new(mem.clone());
        (mem, mem_atomic, queue)
    }

    fn segmented_descriptor(flags: u16) -> (TestMmap, CheckedDescriptor) {
        let (mem, atomic, mut queue) = setup_vq(0x80000, 0x100000, 16, flags);
        let platform = MockAccessPlatform {
            addr: 0x100000,
            len: 16,
            access_type: if flags & VRING_DESC_F_WRITE as u16 != 0 {
                AccessType::Write
            } else {
                AccessType::Read
            },
            ranges: vec![(0x40000, 8), (0x20000, 8)],
        };
        let desc = queue
            .pop_descriptor_chain(atomic.memory())
            .unwrap()
            .next_checked(Some(&platform), platform.access_type)
            .unwrap()
            .unwrap();
        (mem, desc)
    }

    #[test]
    fn segmented_reads_preserve_descriptor_boundaries() {
        let (mem, atomic, mut queue) =
            setup_vq_chain(0x80000, &[(0x100000, 16, 0), (0x5000, 4, 0)]);
        let platform = MockAccessPlatform {
            addr: 0x100000,
            len: 16,
            access_type: AccessType::Read,
            ranges: vec![(0x40000, 8), (0x20000, 8)],
        };
        mem.write_slice(b"abcdefgh", GuestAddress(0x40000)).unwrap();
        mem.write_slice(b"ijklmnop", GuestAddress(0x20000)).unwrap();
        let mut chain = queue.pop_descriptor_chain(atomic.memory()).unwrap();
        let desc = chain
            .next_checked(Some(&platform), AccessType::Read)
            .unwrap()
            .unwrap();
        assert_eq!(desc.len(), 16);
        assert!(desc.has_next());
        desc.contiguous_addr().unwrap_err();

        let mut bytes = [0; 6];
        desc.read_slice(&mem, &mut bytes, 6).unwrap();
        assert_eq!(&bytes, b"ghijkl");
        let mut output = Vec::new();
        desc.write_all_volatile_to(&mem, &mut output, 12, 2)
            .unwrap();
        assert_eq!(output, b"cdefghijklmn");
        desc.write_slice(&mem, b"x", 0).unwrap_err();
        desc.read_slice(&mem, &mut bytes, 12).unwrap_err();
        assert_eq!(&bytes, b"ghijkl");

        let tail = chain.next_checked(None, AccessType::Read).unwrap().unwrap();
        assert_eq!(tail.contiguous_addr().unwrap(), GuestAddress(0x5000));
        assert_eq!(tail.len(), 4);
        assert!(!tail.has_next());
        assert!(
            chain
                .next_checked(None, AccessType::Read)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn segmented_writes_check_bounds_and_mark_dirty_pages() {
        let (mem, desc) = segmented_descriptor(VRING_DESC_F_WRITE as u16);
        for addr in [0x40000, 0x20000] {
            mem.write_slice(&[0xcd; 8], GuestAddress(addr)).unwrap();
        }
        let region = mem.find_region(GuestAddress(0)).unwrap().get_mmap();
        let bitmap = region.bitmap();
        bitmap.reset();
        desc.write_slice(&mem, b"abcdef", 12).unwrap_err();
        desc.read_slice(&mem, &mut [0; 1], 0).unwrap_err();
        assert!(!bitmap.dirty_at(0x40000));
        assert!(!bitmap.dirty_at(0x20000));

        desc.write_slice(&mem, b"abcdef", 6).unwrap();
        let mut bytes = [0; 8];
        mem.read_slice(&mut bytes, GuestAddress(0x40000)).unwrap();
        assert_eq!(bytes, [0xcd, 0xcd, 0xcd, 0xcd, 0xcd, 0xcd, b'a', b'b']);
        mem.read_slice(&mut bytes, GuestAddress(0x20000)).unwrap();
        assert_eq!(bytes, [b'c', b'd', b'e', b'f', 0xcd, 0xcd, 0xcd, 0xcd]);
        assert!(bitmap.dirty_at(0x40000));
        assert!(bitmap.dirty_at(0x20000));
        assert!(!bitmap.dirty_at(0x30000));
    }

    #[test]
    fn segmented_volatile_input_handles_short_reads() {
        struct ShortReader {
            calls: usize,
        }
        impl ReadVolatile for ShortReader {
            fn read_volatile<B: BitmapSlice>(
                &mut self,
                buf: &mut VolatileSlice<B>,
            ) -> Result<usize, VolatileMemoryError> {
                self.calls += 1;
                buf.copy_from(b"abc");
                Ok(3)
            }
        }

        let (mem, desc) = segmented_descriptor(VRING_DESC_F_WRITE as u16);
        let mut source = ShortReader { calls: 0 };
        assert_eq!(
            desc.read_volatile_from(&mem, &mut source, 16, 0).unwrap(),
            3
        );
        assert_eq!(source.calls, 1);
        let mut bytes = [0; 8];
        mem.read_slice(&mut bytes, GuestAddress(0x40000)).unwrap();
        assert_eq!(&bytes[..3], b"abc");
        mem.read_slice(&mut bytes, GuestAddress(0x20000)).unwrap();
        assert_eq!(bytes, [0; 8]);

        let mut source = b"abcdefghijklmnop".as_slice();
        desc.read_volatile_from(&mem, &mut source, 17, 0)
            .unwrap_err();
        assert_eq!(source.len(), 16);
        assert_eq!(
            desc.read_volatile_from(&mem, &mut source, 16, 0).unwrap(),
            16
        );
        assert!(source.is_empty());
        mem.read_slice(&mut bytes, GuestAddress(0x20000)).unwrap();
        assert_eq!(&bytes, b"ijklmnop");
        desc.write_all_volatile_to(&mem, &mut Vec::new(), 16, 0)
            .unwrap_err();
    }

    #[test]
    fn segmented_descriptors_reject_invalid_translations() {
        for ranges in [
            vec![],
            vec![(0x4000, 0)],
            vec![(0x4000, 15)],
            vec![(0x4000, 17)],
            vec![(u64::MAX, 16)],
            vec![(0x4000, 8), (0x80000, 8)],
        ] {
            let (_mem, atomic, mut queue) = setup_vq(0x80000, 0x100000, 16, 0);
            let platform = MockAccessPlatform {
                addr: 0x100000,
                len: 16,
                access_type: AccessType::Read,
                ranges,
            };
            let mut chain = queue
                .pop_checked_chain(atomic.memory(), Some(&platform), AccessType::Read)
                .unwrap();
            chain.next().unwrap().unwrap_err();
            assert!(chain.next().is_none());
        }
    }

    #[test]
    fn yields_valid_single_descriptor() {
        let (_mem, mem_atomic, mut queue) =
            setup_vq(128 * 1024, 0x4000, 256, VRING_DESC_F_WRITE as u16);
        let mem_guard = mem_atomic.memory();
        let mut chain = queue.pop_descriptor_chain(mem_guard).unwrap();
        let mut it = chain.checked_iter(None, AccessType::Write);
        let desc = it
            .next()
            .unwrap()
            .expect("valid descriptor must be yielded");
        assert_eq!(desc.contiguous_addr().unwrap().0, 0x4000);
        assert_eq!(desc.len(), 256);
        assert!(it.next().is_none());
    }

    #[test]
    fn rejects_out_of_range_descriptor() {
        let (_mem, mem_atomic, mut queue) = setup_vq(128 * 1024, 0x4000, 1 << 30, 0);
        let mem_guard = mem_atomic.memory();
        let mut chain = queue.pop_descriptor_chain(mem_guard).unwrap();
        let mut it = chain.checked_iter(None, AccessType::Read);
        let result = it.next().expect("iterator must yield an item");
        assert_matches!(
            result,
            Err(CheckedDescriptorError::InvalidAddress(GuestAddress(0x4000)))
        );
    }

    #[test]
    fn rejects_zero_length_descriptor() {
        let (_mem, mem_atomic, mut queue) = setup_vq(128 * 1024, 0x4000, 0, 0);
        let mem_guard = mem_atomic.memory();
        let mut chain = queue.pop_descriptor_chain(mem_guard).unwrap();
        let mut it = chain.checked_iter(Some(&PanickingTranslator), AccessType::Read);
        let result = it.next().expect("iterator must yield an item");
        assert_matches!(
            result,
            Err(CheckedDescriptorError::ZeroLength(GuestAddress(0x4000)))
        );
    }

    #[test]
    fn yields_valid_prefix_then_err_on_invalid() {
        let (_mem, mem_atomic, mut queue) =
            setup_vq_chain(128 * 1024, &[(0x4000, 256, 0), (0x8000, 1 << 30, 0)]);
        let mem_guard = mem_atomic.memory();
        let mut chain = queue.pop_descriptor_chain(mem_guard).unwrap();
        let mut it = chain.checked_iter(None, AccessType::Read);
        let first = it.next().unwrap().expect("first descriptor must be Ok");
        assert_eq!(first.contiguous_addr().unwrap().0, 0x4000);
        assert_eq!(first.len(), 256);
        let second = it.next().expect("second must yield an item");
        second.unwrap_err();
        assert!(it.next().is_none());
    }

    #[test]
    fn next_checked_returns_valid_descriptor() {
        let (_mem, mem_atomic, mut queue) = setup_vq(128 * 1024, 0x4000, 256, 0);
        let mem_guard = mem_atomic.memory();
        let mut chain = queue.pop_descriptor_chain(mem_guard).unwrap();
        let desc = chain
            .next_checked(None, AccessType::Read)
            .expect("validation must succeed")
            .expect("descriptor must be present");
        assert_eq!(desc.contiguous_addr().unwrap().0, 0x4000);
        assert_eq!(desc.len(), 256);
    }

    #[test]
    fn next_checked_returns_none_when_exhausted() {
        let (_mem, mem_atomic, mut queue) = setup_vq(128 * 1024, 0x4000, 256, 0);
        let mem_guard = mem_atomic.memory();
        let mut chain = queue.pop_descriptor_chain(mem_guard).unwrap();
        // Consume the single descriptor.
        let _ = chain.next_checked(None, AccessType::Read).unwrap().unwrap();
        // The chain is now exhausted; expect Ok(None).
        let res = chain.next_checked(None, AccessType::Read);
        assert_matches!(res, Ok(None));
    }

    #[test]
    fn next_checked_returns_err_on_invalid_descriptor() {
        let (_mem, mem_atomic, mut queue) = setup_vq(128 * 1024, 0x4000, 1 << 30, 0);
        let mem_guard = mem_atomic.memory();
        let mut chain = queue.pop_descriptor_chain(mem_guard).unwrap();
        let err = chain
            .next_checked(None, AccessType::Read)
            .expect_err("validation must reject the descriptor");
        assert_matches!(
            err,
            CheckedDescriptorError::InvalidAddress(GuestAddress(0x4000))
        );
    }

    #[test]
    fn accepts_descriptor_at_memory_end() {
        // 128 KiB of guest RAM ends at 0x20000. A descriptor whose buffer
        // ends exactly at that boundary must be accepted.
        const MEM_SIZE: usize = 128 * 1024;
        const LEN: u32 = 256;
        let addr = (MEM_SIZE as u64) - LEN as u64;
        let (_mem, mem_atomic, mut queue) = setup_vq(MEM_SIZE, addr, LEN, 0);
        let mem_guard = mem_atomic.memory();
        let mut chain = queue.pop_descriptor_chain(mem_guard).unwrap();
        let mut it = chain.checked_iter(None, AccessType::Read);
        let desc = it.next().unwrap().expect("boundary descriptor must be Ok");
        assert_eq!(desc.contiguous_addr().unwrap().0, addr);
        assert_eq!(desc.len(), LEN);
    }

    #[test]
    fn rejects_descriptor_one_past_memory_end() {
        // A descriptor whose buffer extends one byte past the end of guest
        // RAM must be rejected.
        const MEM_SIZE: usize = 128 * 1024;
        const LEN: u32 = 256;
        let addr = (MEM_SIZE as u64) - LEN as u64 + 1;
        let (_mem, mem_atomic, mut queue) = setup_vq(MEM_SIZE, addr, LEN, 0);
        let mem_guard = mem_atomic.memory();
        let mut chain = queue.pop_descriptor_chain(mem_guard).unwrap();
        let mut it = chain.checked_iter(None, AccessType::Read);
        let result = it.next().expect("must yield an item");
        assert_matches!(
            result,
            Err(CheckedDescriptorError::InvalidAddress(GuestAddress(address))) if address == addr
        );
    }

    #[test]
    fn rejects_descriptor_with_address_overflow() {
        // A descriptor whose addr plus len would wrap around the u64 address
        // space must be rejected without panicking.
        const MEM_SIZE: usize = 128 * 1024;
        let addr = u64::MAX - 100;
        let len: u32 = 1024;
        let (_mem, mem_atomic, mut queue) = setup_vq(MEM_SIZE, addr, len, 0);
        let mem_guard = mem_atomic.memory();
        let mut chain = queue.pop_descriptor_chain(mem_guard).unwrap();
        let mut it = chain.checked_iter(None, AccessType::Read);
        let result = it.next().expect("must yield an item");
        assert_matches!(
            result,
            Err(CheckedDescriptorError::InvalidAddress(GuestAddress(address))) if address == addr
        );
    }

    /// AccessPlatform stub that applies a fixed offset between GVA and GPA.
    #[derive(Debug)]
    struct OffsetTranslator {
        gva_base: u64,
        gpa_base: u64,
    }

    impl AccessPlatform for OffsetTranslator {
        fn translate_gva(
            &self,
            base: u64,
            _size: u64,
            _access_type: AccessType,
        ) -> io::Result<u64> {
            Ok(base - self.gva_base + self.gpa_base)
        }
        fn translate_gpa(&self, base: u64, _size: u64) -> io::Result<u64> {
            Ok(base - self.gpa_base + self.gva_base)
        }
    }

    #[test]
    fn default_range_translation_validates_span() {
        let platform = OffsetTranslator {
            gva_base: 0x1000,
            gpa_base: 0x4000,
        };
        assert_eq!(
            platform
                .translate_gva_ranges(0x1100, 0x100, AccessType::Read)
                .unwrap(),
            vec![(0x4100, 0x100)]
        );
        for (addr, size) in [(0, 0), (u64::MAX, 2)] {
            platform
                .translate_gva_ranges(addr, size, AccessType::Read)
                .unwrap_err();
        }
        FailingTranslator
            .translate_gva_ranges(0x1000, 0x100, AccessType::Write)
            .unwrap_err();
    }

    #[test]
    fn translates_descriptor_via_access_platform() {
        const MEM_SIZE: usize = 128 * 1024;
        const LEN: u32 = 256;
        let gva = 0x1_0000_0000u64;
        let gpa = 0x4000u64;
        let (_mem, mem_atomic, mut queue) = setup_vq(MEM_SIZE, gva, LEN, 0);
        let mem_guard = mem_atomic.memory();
        let mut chain = queue.pop_descriptor_chain(mem_guard).unwrap();
        let ap = OffsetTranslator {
            gva_base: gva,
            gpa_base: gpa,
        };
        let mut it = chain.checked_iter(Some(&ap), AccessType::Read);
        let desc = it
            .next()
            .unwrap()
            .expect("translated descriptor must be Ok");
        assert_eq!(desc.contiguous_addr().unwrap().0, gpa);
        assert_eq!(desc.len(), LEN);
    }

    #[test]
    fn popped_chain_stops_at_first_validation_error() {
        const GVA: u64 = 0x1_0000_0000;
        let (_mem, mem_atomic, mut queue) = setup_vq_chain(
            128 * 1024,
            &[
                (GVA, 8, 0),
                (GVA + 0x2_0000, 8, 0),
                (GVA, 8, 0),
                (GVA, 8, 0),
            ],
        );
        let ap = OffsetTranslator {
            gva_base: GVA,
            gpa_base: 0x4000,
        };
        let mut chain = queue
            .pop_checked_chain(mem_atomic.memory(), Some(&ap), AccessType::Read)
            .unwrap();
        assert_eq!(
            chain.next().unwrap().unwrap().contiguous_addr().unwrap(),
            GuestAddress(0x4000)
        );
        assert_matches!(
            chain.next().unwrap(),
            Err(CheckedDescriptorError::InvalidAddress(GuestAddress(address)))
                if address == GVA + 0x2_0000
        );
        assert!(chain.next().is_none());

        queue
            .add_used(chain.memory(), chain.head_index(), 0)
            .unwrap();
        assert!(
            queue
                .pop_checked_chain(mem_atomic.memory(), None, AccessType::Read)
                .is_none()
        );
    }

    /// AccessPlatform stub that always fails translation.
    #[derive(Debug)]
    struct FailingTranslator;

    impl AccessPlatform for FailingTranslator {
        fn translate_gva(
            &self,
            _base: u64,
            _size: u64,
            _access_type: AccessType,
        ) -> io::Result<u64> {
            Err(io::Error::other("translation failed"))
        }
        fn translate_gpa(&self, _base: u64, _size: u64) -> io::Result<u64> {
            Err(io::Error::other("translation failed"))
        }
    }

    #[test]
    fn rejects_descriptor_when_translation_fails() {
        use std::error::Error as _;

        const MEM_SIZE: usize = 128 * 1024;
        let gva = 0x4000u64;
        let (_mem, mem_atomic, mut queue) = setup_vq(MEM_SIZE, gva, 256, 0);
        let mem_guard = mem_atomic.memory();
        let mut chain = queue.pop_descriptor_chain(mem_guard).unwrap();
        let ap = FailingTranslator;
        let mut it = chain.checked_iter(Some(&ap), AccessType::Read);
        let error = it.next().expect("must yield an item").unwrap_err();
        assert_matches!(
            error,
            CheckedDescriptorError::Translation(GuestAddress(address), _) if address == gva
        );
        assert_eq!(error.source().unwrap().to_string(), "translation failed");
    }

    #[test]
    fn accessors_reflect_underlying_descriptor() {
        let (_mem, mem_atomic, mut queue) = setup_vq_chain(
            128 * 1024,
            &[
                (0x4000, 256, VRING_DESC_F_WRITE as u16),
                (0x5000, 128, VRING_DESC_F_WRITE as u16),
            ],
        );
        let mem_guard = mem_atomic.memory();
        let mut chain = queue.pop_descriptor_chain(mem_guard).unwrap();
        let mut it = chain.checked_iter(None, AccessType::Write);

        let head = it.next().unwrap().expect("head must be Ok");
        assert_eq!(head.contiguous_addr().unwrap().0, 0x4000);
        assert_eq!(head.len(), 256);
        assert!(head.has_next());

        let tail = it.next().unwrap().expect("tail must be Ok");
        assert_eq!(tail.contiguous_addr().unwrap().0, 0x5000);
        assert_eq!(tail.len(), 128);
        assert!(!tail.has_next());

        assert!(it.next().is_none());
    }

    #[derive(Debug)]
    struct PanickingTranslator;

    impl AccessPlatform for PanickingTranslator {
        fn translate_gva(&self, base: u64, size: u64, access_type: AccessType) -> io::Result<u64> {
            panic!(
                "translate_gva should not be called: base={base:#x} size={size} {access_type:?}"
            );
        }
        fn translate_gpa(&self, base: u64, _size: u64) -> io::Result<u64> {
            Ok(base)
        }
    }

    #[test]
    fn new_rejects_invalid_descriptors_before_translation() {
        let mem = TestMmap::from_ranges(&[(GuestAddress(0), 128 * 1024)]).unwrap();
        let ap = PanickingTranslator;

        let write_desc = Descriptor::new(0x4000, 256, VRING_DESC_F_WRITE as u16, 0);
        assert_matches!(
            CheckedDescriptor::new(write_desc, &mem, Some(&ap), AccessType::Read),
            Err(CheckedDescriptorError::WrongDirection(GuestAddress(0x4000)))
        );

        let read_desc = Descriptor::new(0x5000, 256, 0, 0);
        assert_matches!(
            CheckedDescriptor::new(read_desc, &mem, Some(&ap), AccessType::Write),
            Err(CheckedDescriptorError::WrongDirection(GuestAddress(0x5000)))
        );

        let empty_desc = Descriptor::new(0x6000, 0, 0, 0);
        assert_matches!(
            CheckedDescriptor::new(empty_desc, &mem, Some(&ap), AccessType::Read),
            Err(CheckedDescriptorError::ZeroLength(GuestAddress(0x6000)))
        );
    }
}
