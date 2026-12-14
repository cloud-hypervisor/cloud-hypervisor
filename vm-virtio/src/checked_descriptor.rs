// Copyright © 2026 Cloud Hypervisor Authors
//
// SPDX-License-Identifier: Apache-2.0

//! Centralized descriptor buffer validation for virtio devices.
//!
//! [`QueueExt::pop_checked_chain`] and [`DescriptorChainExt::checked_iter`]
//! yield descriptors after translating each nonempty buffer's address and
//! checking its range against guest memory.

use std::io;
use std::ops::Deref;

use log::warn;
use thiserror::Error;
use virtio_queue::desc::split::Descriptor;
use virtio_queue::{DescriptorChain, Queue, QueueT};
use vm_memory::{GuestAddress, GuestMemoryBackend};

use crate::{AccessPlatform, AccessType, Translatable};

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

/// A descriptor whose buffer range has been validated against guest memory.
#[derive(Debug)]
pub struct CheckedDescriptor {
    inner: Descriptor,
    /// The translated guest physical address.
    addr: GuestAddress,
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

        let desc_len = desc.len() as usize;
        let addr = match access_platform {
            Some(access_platform) => GuestAddress(
                access_platform
                    .translate_gva(desc_addr.0, u64::from(desc.len()), access_type)
                    .map_err(|e| CheckedDescriptorError::Translation(desc_addr, e))?,
            ),
            None => desc_addr,
        };

        if !memory.check_range(addr, desc_len) {
            return Err(CheckedDescriptorError::InvalidAddress(desc_addr));
        }

        Ok(Self { inner: desc, addr })
    }

    pub fn addr(&self) -> GuestAddress {
        self.addr
    }

    pub fn len(&self) -> u32 {
        self.inner.len()
    }

    pub fn is_empty(&self) -> bool {
        self.inner.len() == 0
    }

    pub fn is_write_only(&self) -> bool {
        self.inner.is_write_only()
    }

    pub fn has_next(&self) -> bool {
        self.inner.has_next()
    }
}

/// Iterator adapter that validates each descriptor's buffer against guest
/// memory before yielding it.
///
/// Each call to [`Iterator::next`] returns `Some(Ok(desc))` for a valid
/// descriptor, `Some(Err(addr))` when validation rejects a descriptor
/// (with the offending guest address), or `None` when the chain is
/// exhausted.
pub struct CheckedDescriptorIter<'a, M> {
    chain: &'a mut DescriptorChain<M>,
    access_platform: Option<&'a dyn AccessPlatform>,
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
    ) -> Self {
        Self {
            chain,
            access_platform,
            done: false,
        }
    }
}

impl<M> Iterator for CheckedDescriptorIter<'_, M>
where
    M: Deref,
    M::Target: GuestMemoryBackend,
{
    type Item = Result<CheckedDescriptor, GuestAddress>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }

        let desc = self.chain.next()?;

        // A zero length descriptor describes no buffer, so skip
        // translation and range checks and let the device layer
        // decide. See CVE-2023-5158 for why hosts must tolerate them.
        if desc.len() == 0 {
            return Some(Ok(CheckedDescriptor {
                addr: desc.addr(),
                inner: desc,
            }));
        }

        let desc_addr = desc.addr();
        let desc_len = desc.len() as usize;
        let access_type = if desc.is_write_only() {
            AccessType::Write
        } else {
            AccessType::Read
        };

        let result = desc_addr
            .translate_gva(self.access_platform, desc_len, access_type)
            .map_err(|_| {
                warn!(
                    "Descriptor address translation failed: addr=0x{:x} len={}",
                    desc_addr.0, desc_len
                );
                desc_addr
            })
            .and_then(|addr| {
                if self.chain.memory().check_range(addr, desc_len) {
                    Ok(CheckedDescriptor { inner: desc, addr })
                } else {
                    warn!(
                        "Descriptor buffer extends past guest memory: addr=0x{:x} len={}",
                        addr.0, desc_len
                    );
                    Err(addr)
                }
            });

        if result.is_err() {
            self.done = true;
        }
        Some(result)
    }
}

/// Extension trait on [`DescriptorChain`] providing validated iteration.
pub trait DescriptorChainExt<M> {
    fn checked_iter<'a>(
        &'a mut self,
        access_platform: Option<&'a dyn AccessPlatform>,
    ) -> CheckedDescriptorIter<'a, M>;

    /// Fetch the next descriptor from the chain, validating its buffer range
    /// against guest memory.
    ///
    /// Returns `Ok(None)` when the chain is exhausted, and
    /// `Err(failing_addr)` when validation rejected a descriptor. Callers can
    /// map the failing address into a domain specific error.
    fn next_checked(
        &mut self,
        access_platform: Option<&dyn AccessPlatform>,
    ) -> Result<Option<CheckedDescriptor>, GuestAddress>;
}

impl<M> DescriptorChainExt<M> for DescriptorChain<M>
where
    M: Deref,
    M::Target: GuestMemoryBackend,
{
    fn checked_iter<'a>(
        &'a mut self,
        access_platform: Option<&'a dyn AccessPlatform>,
    ) -> CheckedDescriptorIter<'a, M> {
        CheckedDescriptorIter::new(self, access_platform)
    }

    fn next_checked(
        &mut self,
        access_platform: Option<&dyn AccessPlatform>,
    ) -> Result<Option<CheckedDescriptor>, GuestAddress> {
        match self.checked_iter(access_platform).next() {
            Some(Ok(desc)) => Ok(Some(desc)),
            Some(Err(addr)) => Err(addr),
            None => Ok(None),
        }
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
    use vm_memory::bitmap::AtomicBitmap;
    use vm_memory::{GuestAddress, GuestAddressSpace, GuestMemoryAtomic, GuestMemoryMmap};

    use super::*;
    use crate::queue::testing::VirtQueue as GuestQ;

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

    #[test]
    fn yields_valid_single_descriptor() {
        let (_mem, mem_atomic, mut queue) =
            setup_vq(128 * 1024, 0x4000, 256, VRING_DESC_F_WRITE as u16);
        let mem_guard = mem_atomic.memory();
        let mut chain = queue.pop_descriptor_chain(mem_guard).unwrap();
        let mut it = chain.checked_iter(None);
        let desc = it
            .next()
            .unwrap()
            .expect("valid descriptor must be yielded");
        assert_eq!(desc.addr().0, 0x4000);
        assert_eq!(desc.len(), 256);
        assert!(desc.is_write_only());
        assert!(it.next().is_none());
    }

    #[test]
    fn rejects_out_of_range_descriptor() {
        let (_mem, mem_atomic, mut queue) = setup_vq(128 * 1024, 0x4000, 1 << 30, 0);
        let mem_guard = mem_atomic.memory();
        let mut chain = queue.pop_descriptor_chain(mem_guard).unwrap();
        let mut it = chain.checked_iter(None);
        let result = it.next().expect("iterator must yield an item");
        result.unwrap_err();
    }

    #[test]
    fn passes_through_zero_length_descriptor() {
        let (_mem, mem_atomic, mut queue) = setup_vq(128 * 1024, 0x4000, 0, 0);
        let mem_guard = mem_atomic.memory();
        let mut chain = queue.pop_descriptor_chain(mem_guard).unwrap();
        let mut it = chain.checked_iter(None);
        let desc = it
            .next()
            .unwrap()
            .expect("zero length descriptor must pass through");
        assert_eq!(desc.len(), 0);
    }

    #[test]
    fn yields_valid_prefix_then_err_on_invalid() {
        let (_mem, mem_atomic, mut queue) =
            setup_vq_chain(128 * 1024, &[(0x4000, 256, 0), (0x8000, 1 << 30, 0)]);
        let mem_guard = mem_atomic.memory();
        let mut chain = queue.pop_descriptor_chain(mem_guard).unwrap();
        let mut it = chain.checked_iter(None);
        let first = it.next().unwrap().expect("first descriptor must be Ok");
        assert_eq!(first.addr().0, 0x4000);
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
            .next_checked(None)
            .expect("validation must succeed")
            .expect("descriptor must be present");
        assert_eq!(desc.addr().0, 0x4000);
        assert_eq!(desc.len(), 256);
    }

    #[test]
    fn next_checked_returns_none_when_exhausted() {
        let (_mem, mem_atomic, mut queue) = setup_vq(128 * 1024, 0x4000, 256, 0);
        let mem_guard = mem_atomic.memory();
        let mut chain = queue.pop_descriptor_chain(mem_guard).unwrap();
        // Consume the single descriptor.
        let _ = chain.next_checked(None).unwrap().unwrap();
        // The chain is now exhausted; expect Ok(None).
        let res = chain.next_checked(None);
        assert_matches!(res, Ok(None));
    }

    #[test]
    fn next_checked_returns_err_on_invalid_descriptor() {
        let (_mem, mem_atomic, mut queue) = setup_vq(128 * 1024, 0x4000, 1 << 30, 0);
        let mem_guard = mem_atomic.memory();
        let mut chain = queue.pop_descriptor_chain(mem_guard).unwrap();
        let err = chain
            .next_checked(None)
            .expect_err("validation must reject the descriptor");
        assert_eq!(err.0, 0x4000);
    }

    #[test]
    fn err_reports_rejected_address() {
        let (_mem, mem_atomic, mut queue) = setup_vq(128 * 1024, 0x4000, 1 << 30, 0);
        let mem_guard = mem_atomic.memory();
        let mut chain = queue.pop_descriptor_chain(mem_guard).unwrap();
        let mut it = chain.checked_iter(None);
        let result = it.next().expect("must yield an item");
        assert_eq!(result.unwrap_err(), GuestAddress(0x4000));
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
        let mut it = chain.checked_iter(None);
        let desc = it.next().unwrap().expect("boundary descriptor must be Ok");
        assert_eq!(desc.addr().0, addr);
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
        let mut it = chain.checked_iter(None);
        let result = it.next().expect("must yield an item");
        assert_eq!(result.unwrap_err(), GuestAddress(addr));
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
        let mut it = chain.checked_iter(None);
        let result = it.next().expect("must yield an item");
        assert_eq!(result.unwrap_err(), GuestAddress(addr));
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
        let mut it = chain.checked_iter(Some(&ap));
        let desc = it
            .next()
            .unwrap()
            .expect("translated descriptor must be Ok");
        assert_eq!(desc.addr().0, gpa);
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
        assert_eq!(chain.next().unwrap().unwrap().addr(), GuestAddress(0x4000));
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
        const MEM_SIZE: usize = 128 * 1024;
        let gva = 0x4000u64;
        let (_mem, mem_atomic, mut queue) = setup_vq(MEM_SIZE, gva, 256, 0);
        let mem_guard = mem_atomic.memory();
        let mut chain = queue.pop_descriptor_chain(mem_guard).unwrap();
        let ap = FailingTranslator;
        let mut it = chain.checked_iter(Some(&ap));
        let result = it.next().expect("must yield an item");
        // The error reports the original descriptor address, not a
        // translated one.
        assert_eq!(result.unwrap_err(), GuestAddress(gva));
    }

    #[test]
    fn accessors_reflect_underlying_descriptor() {
        // Two descriptor chain: a non-empty writable head followed by a
        // zero length tail. Verify the CheckedDescriptor accessors agree
        // with the descriptor flags and length on each entry.
        let (_mem, mem_atomic, mut queue) = setup_vq_chain(
            128 * 1024,
            &[(0x4000, 256, VRING_DESC_F_WRITE as u16), (0x5000, 0, 0)],
        );
        let mem_guard = mem_atomic.memory();
        let mut chain = queue.pop_descriptor_chain(mem_guard).unwrap();
        let mut it = chain.checked_iter(None);

        let head = it.next().unwrap().expect("head must be Ok");
        assert_eq!(head.addr().0, 0x4000);
        assert_eq!(head.len(), 256);
        assert!(!head.is_empty());
        assert!(head.is_write_only());
        assert!(head.has_next());

        let tail = it.next().unwrap().expect("tail must be Ok");
        assert_eq!(tail.addr().0, 0x5000);
        assert_eq!(tail.len(), 0);
        assert!(tail.is_empty());
        assert!(!tail.is_write_only());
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
