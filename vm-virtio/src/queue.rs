// Copyright 2018 Amazon.com, Inc. or its affiliates. All Rights Reserved.
//
// Portions Copyright 2017 The Chromium OS Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE-BSD-3-Clause file.
//
// Copyright © 2019 Intel Corporation
//
// SPDX-License-Identifier: Apache-2.0 AND BSD-3-Clause

pub mod testing {
    use std::io;
    use std::marker::PhantomData;

    use virtio_queue::{Queue, QueueT};
    use vm_memory::{Address, Bytes, GuestAddress, GuestMemoryBackend, GuestUsize};
    use zerocopy::{FromBytes, Immutable, IntoBytes};

    use crate::{AccessPlatform, AccessType};

    #[derive(Debug)]
    pub struct MockAccessPlatform {
        pub addr: u64,
        pub len: u64,
        pub access_type: AccessType,
        pub ranges: Vec<(u64, u64)>,
    }

    impl AccessPlatform for MockAccessPlatform {
        fn translate_gva(&self, _base: u64, _size: u64, _access: AccessType) -> io::Result<u64> {
            Err(io::Error::from(io::ErrorKind::Unsupported))
        }

        fn translate_gva_ranges(
            &self,
            base: u64,
            size: u64,
            access_type: AccessType,
        ) -> io::Result<Vec<(u64, u64)>> {
            assert_eq!(
                (base, size, access_type),
                (self.addr, self.len, self.access_type)
            );
            Ok(self.ranges.clone())
        }

        fn translate_gpa(&self, _base: u64, _size: u64) -> io::Result<u64> {
            Err(io::Error::from(io::ErrorKind::Unsupported))
        }
    }

    #[repr(C)]
    #[derive(Clone, Copy, Debug, Default, FromBytes, Immutable, IntoBytes)]
    pub struct VirtqUsedElem {
        id: u32,
        len: u32,
    }

    impl VirtqUsedElem {
        pub fn id(&self) -> u32 {
            u32::from_le(self.id)
        }

        #[allow(clippy::len_without_is_empty)]
        pub fn len(&self) -> u32 {
            u32::from_le(self.len)
        }
    }

    // Represents a location in guest memory which holds a given type.
    pub struct SomeplaceInMemory<'a, T, M> {
        pub location: GuestAddress,
        mem: &'a M,
        phantom: PhantomData<*const T>,
    }

    // Zerocopy traits are required to read and write object bytes.
    impl<'a, T, M: GuestMemoryBackend> SomeplaceInMemory<'a, T, M>
    where
        T: FromBytes + IntoBytes + Immutable + Copy + Send + Sync,
    {
        fn new(location: GuestAddress, mem: &'a M) -> Self {
            SomeplaceInMemory {
                location,
                mem,
                phantom: PhantomData,
            }
        }

        // Reads from the actual memory location.
        pub fn get(&self) -> T {
            let mut value = T::new_zeroed();
            self.mem
                .read_slice(value.as_mut_bytes(), self.location)
                .unwrap();
            value
        }

        // Writes to the actual memory location.
        pub fn set(&self, val: T) {
            self.mem.write_slice(val.as_bytes(), self.location).unwrap();
        }

        // This function returns a place in memory which holds a value of type U, and starts
        // offset bytes after the current location.
        fn map_offset<U>(&self, offset: GuestUsize) -> SomeplaceInMemory<'a, U, M> {
            SomeplaceInMemory {
                location: self.location.checked_add(offset).unwrap(),
                mem: self.mem,
                phantom: PhantomData,
            }
        }

        // This function returns a place in memory which holds a value of type U, and starts
        // immediately after the end of self (which is location + sizeof(T)).
        fn next_place<U>(&self) -> SomeplaceInMemory<'a, U, M> {
            self.map_offset::<U>(size_of::<T>() as u64)
        }

        fn end(&self) -> GuestAddress {
            self.location.checked_add(size_of::<T>() as u64).unwrap()
        }
    }

    // Represents a virtio descriptor in guest memory.
    pub struct VirtqDesc<'a, M> {
        pub addr: SomeplaceInMemory<'a, u64, M>,
        pub len: SomeplaceInMemory<'a, u32, M>,
        pub flags: SomeplaceInMemory<'a, u16, M>,
        pub next: SomeplaceInMemory<'a, u16, M>,
    }

    impl<'a, M: GuestMemoryBackend> VirtqDesc<'a, M> {
        pub fn new(start: GuestAddress, mem: &'a M) -> Self {
            assert_eq!(start.0 & 0xf, 0);

            let addr = SomeplaceInMemory::new(start, mem);
            let len = addr.next_place();
            let flags = len.next_place();
            let next = flags.next_place();

            VirtqDesc {
                addr,
                len,
                flags,
                next,
            }
        }

        fn start(&self) -> GuestAddress {
            self.addr.location
        }

        fn end(&self) -> GuestAddress {
            self.next.end()
        }

        pub fn set(&self, addr: u64, len: u32, flags: u16, next: u16) {
            self.addr.set(addr);
            self.len.set(len);
            self.flags.set(flags);
            self.next.set(next);
        }
    }

    // Represents a virtio queue ring. The only difference between the used and available rings,
    // is the ring element type.
    pub struct VirtqRing<'a, T, M> {
        pub flags: SomeplaceInMemory<'a, u16, M>,
        pub idx: SomeplaceInMemory<'a, u16, M>,
        pub ring: Vec<SomeplaceInMemory<'a, T, M>>,
        pub event: SomeplaceInMemory<'a, u16, M>,
    }

    impl<'a, T, M: GuestMemoryBackend> VirtqRing<'a, T, M>
    where
        T: FromBytes + IntoBytes + Immutable + Copy + Send + Sync,
    {
        fn new(start: GuestAddress, mem: &'a M, qsize: u16, alignment: GuestUsize) -> Self {
            assert_eq!(start.0 & (alignment - 1), 0);

            let flags = SomeplaceInMemory::new(start, mem);
            let idx = flags.next_place();

            let mut ring = Vec::with_capacity(qsize as usize);

            ring.push(idx.next_place());

            for _ in 1..qsize as usize {
                let x = ring.last().unwrap().next_place();
                ring.push(x);
            }

            let event = ring.last().unwrap().next_place();

            flags.set(0);
            idx.set(0);
            event.set(0);

            VirtqRing {
                flags,
                idx,
                ring,
                event,
            }
        }

        pub fn end(&self) -> GuestAddress {
            self.event.end()
        }
    }

    pub type VirtqAvail<'a, M> = VirtqRing<'a, u16, M>;
    pub type VirtqUsed<'a, M> = VirtqRing<'a, VirtqUsedElem, M>;

    pub struct VirtQueue<'a, M> {
        pub dtable: Vec<VirtqDesc<'a, M>>,
        pub avail: VirtqAvail<'a, M>,
        pub used: VirtqUsed<'a, M>,
        pub mem: &'a M,
    }

    impl<'a, M: GuestMemoryBackend> VirtQueue<'a, M> {
        // We try to make sure things are aligned properly :-s
        pub fn new(start: GuestAddress, mem: &'a M, qsize: u16) -> Self {
            // power of 2?
            assert!(qsize.is_power_of_two());

            let mut dtable = Vec::with_capacity(qsize as usize);

            let mut end = start;

            for _ in 0..qsize {
                let d = VirtqDesc::new(end, mem);
                end = d.end();
                dtable.push(d);
            }

            const AVAIL_ALIGN: u64 = 2;

            let avail = VirtqAvail::new(end, mem, qsize, AVAIL_ALIGN);

            const USED_ALIGN: u64 = 4;

            let mut x = avail.end().0;
            x = (x + USED_ALIGN - 1) & !(USED_ALIGN - 1);

            let used = VirtqUsed::new(GuestAddress(x), mem, qsize, USED_ALIGN);

            VirtQueue {
                dtable,
                avail,
                used,
                mem,
            }
        }

        fn size(&self) -> u16 {
            self.dtable.len() as u16
        }

        pub fn dtable_start(&self) -> GuestAddress {
            self.dtable.first().unwrap().start()
        }

        pub fn avail_start(&self) -> GuestAddress {
            self.avail.flags.location
        }

        pub fn used_start(&self) -> GuestAddress {
            self.used.flags.location
        }

        // Creates a new Queue, using the underlying memory regions represented by the VirtQueue.
        pub fn create_queue(&self) -> Queue {
            let mut q = Queue::new(self.size()).unwrap();

            q.set_size(self.size());
            q.set_ready(true);
            q.try_set_desc_table_address(self.dtable_start()).unwrap();
            q.try_set_avail_ring_address(self.avail_start()).unwrap();
            q.try_set_used_ring_address(self.used_start()).unwrap();

            q
        }

        pub fn start(&self) -> GuestAddress {
            self.dtable_start()
        }

        pub fn end(&self) -> GuestAddress {
            self.used.end()
        }
    }
}
