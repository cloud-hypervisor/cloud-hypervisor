// Copyright 2018 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
//
// Portions Copyright 2017 The Chromium OS Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE-BSD-3-Clause file.

//! Handles routing to devices in an address space.

use std::cmp::Ordering;
use std::collections::btree_map::BTreeMap;
use std::collections::btree_map::Entry;
use std::convert;
use std::io;
use std::ptr;
use std::result;
use std::sync::Arc;
use std::sync::Barrier;
use std::sync::Mutex;
use std::sync::RwLock;
use std::sync::Weak;

use thiserror::Error;

const BUS_DEFAULT_READ_VALUE: u8 = 0x00;
const BUS_UNASSIGNED_READ_VALUE: u8 = 0xff;

/// Trait for devices that respond to reads or writes in an arbitrary address
/// space.
///
/// The device does not care where it exists in address space as each method is
/// only given an offset into its allocated portion of address space.
#[expect(unused_variables)]
pub trait BusDevice: Send {
    /// Reads at `offset` from this device
    fn read(&mut self, base: u64, offset: u64, data: &mut [u8]) {}
    /// Writes at `offset` into this device
    fn write(
        &mut self,
        base: u64,
        offset: u64,
        data: &[u8],
    ) -> Option<Arc<Barrier>> {
        None
    }
}

#[expect(unused_variables)]
pub trait BusDeviceSync: Send + Sync {
    /// Reads at `offset` from this device
    fn read(&self, base: u64, offset: u64, data: &mut [u8]) {}
    /// Writes at `offset` into this device
    fn write(
        &self,
        base: u64,
        offset: u64,
        data: &[u8],
    ) -> Option<Arc<Barrier>> {
        None
    }
}

impl<B: BusDevice> BusDeviceSync for Mutex<B> {
    /// Reads at `offset` from this device
    fn read(&self, base: u64, offset: u64, data: &mut [u8]) {
        self.lock()
            .expect("Failed to acquire device lock")
            .read(base, offset, data);
    }
    /// Writes at `offset` into this device
    fn write(
        &self,
        base: u64,
        offset: u64,
        data: &[u8],
    ) -> Option<Arc<Barrier>> {
        self.lock()
            .expect("Failed to acquire device lock")
            .write(base, offset, data)
    }
}

#[derive(Error, Debug)]
pub enum Error {
    /// The new range overlaps with the range of an existing device.
    #[error(
        "Range {new_base:#x} (len {new_len:#x}) overlaps existing range {old_base:#x} (len {old_len:#x})"
    )]
    Overlap {
        new_base: u64,
        new_len: u64,
        old_base: u64,
        old_len: u64,
    },
    /// The end of the range does not fit into the address space.
    #[error("Range {base:#x} (len {len:#x}) overflows the address space")]
    RangeOverflow { base: u64, len: u64 },
    /// Failed to operate on zero sized range.
    #[error("Zero-sized range at {base:#x}")]
    ZeroSizedRange { base: u64 },
    /// Failed to find unassigned address range.
    #[error("No device assigned to address {0:#x}")]
    UnassignedAddressRange(u64),
}

pub(crate) type Result<T> = result::Result<T, Error>;

impl convert::From<Error> for io::Error {
    fn from(e: Error) -> Self {
        io::Error::other(e)
    }
}

/// Holds a base and length representing the address space occupied by a
/// `BusDevice`.
///
/// * base - The address at which the range start.
/// * len - The length of the range in bytes.
#[derive(Debug, Copy, Clone)]
struct BusRange {
    pub base: u64,
    pub len: u64,
}

impl BusRange {
    /// Returns true if there is overlap with the given range.
    pub(crate) fn overlaps(&self, base: u64, len: u64) -> bool {
        self.base < base.saturating_add(len)
            && base < self.base.saturating_add(self.len)
    }
}

impl Eq for BusRange {}

impl PartialEq for BusRange {
    fn eq(&self, other: &BusRange) -> bool {
        self.base == other.base
    }
}

impl Ord for BusRange {
    fn cmp(&self, other: &BusRange) -> Ordering {
        self.base.cmp(&other.base)
    }
}

impl PartialOrd for BusRange {
    fn partial_cmp(&self, other: &BusRange) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// A device container for routing reads and writes over some address space.
///
/// This doesn't have any restrictions on what kind of device or address space
/// this applies to. The only restriction is that no two devices can overlap in
/// this address space.
#[derive(Default)]
pub struct Bus {
    devices: RwLock<BTreeMap<BusRange, Weak<dyn BusDeviceSync>>>,
}

impl Bus {
    /// Constructs an a bus with an empty address space.
    pub fn new() -> Bus {
        Bus {
            devices: RwLock::new(BTreeMap::new()),
        }
    }

    fn first_before(
        &self,
        addr: u64,
    ) -> Option<(BusRange, Arc<dyn BusDeviceSync>)> {
        let devices = self.devices.read().unwrap();
        let (range, dev) = devices
            .range(..=BusRange { base: addr, len: 1 })
            .next_back()?;
        dev.upgrade().map(|d| (*range, Arc::clone(&d)))
    }

    fn resolve(&self, addr: u64) -> Option<(u64, u64, Arc<dyn BusDeviceSync>)> {
        if let Some((range, dev)) = self.first_before(addr) {
            let offset = addr - range.base;
            if offset < range.len {
                return Some((range.base, offset, dev));
            }
        }
        None
    }

    /// Inserts a bus device into the bus.
    ///
    /// The bus will only hold a weak reference to the object.
    #[expect(clippy::needless_pass_by_value)]
    pub fn insert(
        &self,
        device: Arc<dyn BusDeviceSync>,
        base: u64,
        len: u64,
    ) -> Result<()> {
        if len == 0 {
            return Err(Error::ZeroSizedRange { base });
        }
        if base.checked_add(len).is_none() {
            return Err(Error::RangeOverflow { base, len });
        }

        let mut devices = self.devices.write().unwrap();

        // Reject all cases where the new device's range overlaps with an
        // existing device.
        if let Some(existing) =
            devices.keys().find(|range| range.overlaps(base, len))
        {
            return Err(Error::Overlap {
                new_base: base,
                new_len: len,
                old_base: existing.base,
                old_len: existing.len,
            });
        }

        // The occupied case is not reachable: ranges are keyed by base, and the
        // check above already rejects an equal base.
        match devices.entry(BusRange { base, len }) {
            Entry::Occupied(entry) => Err(Error::Overlap {
                new_base: base,
                new_len: len,
                old_base: entry.key().base,
                old_len: entry.key().len,
            }),
            Entry::Vacant(entry) => {
                entry.insert(Arc::downgrade(&device));
                Ok(())
            }
        }
    }

    /// Removes the device at the given address space range.
    pub fn remove(&self, base: u64, len: u64) -> Result<()> {
        if len == 0 {
            return Err(Error::ZeroSizedRange { base });
        }
        if base.checked_add(len).is_none() {
            return Err(Error::RangeOverflow { base, len });
        }

        let bus_range = BusRange { base, len };

        if self.devices.write().unwrap().remove(&bus_range).is_none() {
            return Err(Error::UnassignedAddressRange(base));
        }

        Ok(())
    }

    /// Removes all entries referencing the given device.
    pub fn remove_by_device(&self, device: &dyn BusDeviceSync) -> Result<()> {
        let mut device_list = self.devices.write().unwrap();
        let mut remove_key_list = Vec::new();

        for (key, value) in device_list.iter() {
            let value = value.upgrade().unwrap();
            if ptr::addr_eq(Arc::as_ptr(&value), device) {
                remove_key_list.push(*key);
            }
        }

        for key in remove_key_list.iter() {
            device_list.remove(key);
        }

        Ok(())
    }

    /// Updates the address range for an existing device. The device keeps its
    /// old range if the new one overlaps another device.
    pub fn update_range(
        &self,
        old_base: u64,
        old_len: u64,
        new_base: u64,
        new_len: u64,
    ) -> Result<()> {
        if new_len == 0 {
            return Err(Error::ZeroSizedRange { base: new_base });
        }
        if new_base.checked_add(new_len).is_none() {
            return Err(Error::RangeOverflow {
                base: new_base,
                len: new_len,
            });
        }

        let mut devices = self.devices.write().unwrap();
        let (old_range, device) = devices
            .remove_entry(&BusRange {
                base: old_base,
                len: old_len,
            })
            .ok_or(Error::UnassignedAddressRange(old_base))?;

        if let Some(existing) = devices
            .keys()
            .find(|range| range.overlaps(new_base, new_len))
            .copied()
        {
            devices.insert(old_range, device);
            return Err(Error::Overlap {
                new_base,
                new_len,
                old_base: existing.base,
                old_len: existing.len,
            });
        }

        devices.insert(
            BusRange {
                base: new_base,
                len: new_len,
            },
            device,
        );

        Ok(())
    }

    /// Reads data from the device that owns the range containing `addr` and
    /// puts it into `data`.
    ///
    /// Fills the buffer with BUS_DEFAULT_READ_VALUE before dispatching the read
    /// to the owning device. Fills the buffer with
    /// BUS_UNASSIGNED_READ_VALUE if no device owns the range.
    pub fn read(&self, addr: u64, data: &mut [u8]) -> Result<()> {
        if let Some((base, offset, dev)) = self.resolve(addr) {
            // The Linux kernel doesn't zero the memory it gives us.
            data.fill(BUS_DEFAULT_READ_VALUE);
            // OK to unwrap as lock() failing is a serious error condition and
            // should panic.
            dev.read(base, offset, data);
            Ok(())
        } else {
            data.fill(BUS_UNASSIGNED_READ_VALUE);
            Err(Error::UnassignedAddressRange(addr))
        }
    }

    /// Writes `data` to the device that owns the range containing `addr`.
    ///
    /// Returns true on success, otherwise `data` is untouched.
    pub fn write(
        &self,
        addr: u64,
        data: &[u8],
    ) -> Result<Option<Arc<Barrier>>> {
        if let Some((base, offset, dev)) = self.resolve(addr) {
            // OK to unwrap as lock() failing is a serious error condition and
            // should panic.
            Ok(dev.write(base, offset, data))
        } else {
            Err(Error::UnassignedAddressRange(addr))
        }
    }
}

#[cfg(test)]
mod tests {
    use std::assert_matches;

    use super::*;

    struct DummyDevice;
    impl BusDeviceSync for DummyDevice {}

    struct ConstantDevice;
    impl BusDeviceSync for ConstantDevice {
        fn read(&self, _base: u64, offset: u64, data: &mut [u8]) {
            for (i, v) in data.iter_mut().enumerate() {
                *v = (offset as u8) + (i as u8);
            }
        }

        fn write(
            &self,
            _base: u64,
            offset: u64,
            data: &[u8],
        ) -> Option<Arc<Barrier>> {
            for (i, v) in data.iter().enumerate() {
                assert_eq!(*v, (offset as u8) + (i as u8));
            }

            None
        }
    }

    #[test]
    fn bus_insert() {
        let bus = Bus::new();
        let dummy: Arc<dyn BusDeviceSync> = Arc::new(DummyDevice);
        bus.insert(Arc::clone(&dummy), 0x10, 0).unwrap_err();
        bus.insert(Arc::clone(&dummy), 0x10, 0x10).unwrap();

        let result = bus.insert(Arc::clone(&dummy), 0x0f, 0x10);
        assert_matches!(
            result,
            Err(Error::Overlap {
                old_base: 0x10,
                old_len: 0x10,
                ..
            })
        );

        bus.insert(Arc::clone(&dummy), 0x10, 0x10).unwrap_err();
        bus.insert(Arc::clone(&dummy), 0x10, 0x15).unwrap_err();
        bus.insert(Arc::clone(&dummy), 0x12, 0x15).unwrap_err();
        bus.insert(Arc::clone(&dummy), 0x12, 0x01).unwrap_err();
        bus.insert(Arc::clone(&dummy), 0x0, 0x20).unwrap_err();
        bus.insert(Arc::clone(&dummy), 0x20, 0x05).unwrap();
        bus.insert(Arc::clone(&dummy), 0x25, 0x05).unwrap();
        bus.insert(dummy, 0x0, 0x10).unwrap();
    }

    #[test]
    fn bus_read_write() {
        let bus = Bus::new();
        let dummy: Arc<dyn BusDeviceSync> = Arc::new(DummyDevice);
        bus.insert(Arc::clone(&dummy), 0x10, 0x10).unwrap();
        bus.read(0x10, &mut [0, 0, 0, 0]).unwrap();
        bus.write(0x10, &[0, 0, 0, 0]).unwrap();
        bus.read(0x11, &mut [0, 0, 0, 0]).unwrap();
        bus.write(0x11, &[0, 0, 0, 0]).unwrap();
        bus.read(0x16, &mut [0, 0, 0, 0]).unwrap();
        bus.write(0x16, &[0, 0, 0, 0]).unwrap();
        bus.read(0x20, &mut [0, 0, 0, 0]).unwrap_err();
        bus.write(0x20, &[0, 0, 0, 0]).unwrap_err();
        bus.read(0x06, &mut [0, 0, 0, 0]).unwrap_err();
        bus.write(0x06, &[0, 0, 0, 0]).unwrap_err();
    }

    #[test]
    fn bus_read_write_values() {
        let bus = Bus::new();
        let dummy: Arc<dyn BusDeviceSync> = Arc::new(ConstantDevice);
        bus.insert(Arc::clone(&dummy), 0x10, 0x10).unwrap();

        let mut values = [0, 1, 2, 3];
        bus.read(0x10, &mut values).unwrap();
        assert_eq!(values, [0, 1, 2, 3]);
        bus.write(0x10, &values).unwrap();
        bus.read(0x15, &mut values).unwrap();
        assert_eq!(values, [5, 6, 7, 8]);
        bus.write(0x15, &values).unwrap();
    }

    #[test]
    fn busrange_cmp() {
        let range = BusRange { base: 0x10, len: 2 };
        assert_eq!(range, BusRange { base: 0x10, len: 3 });
        assert_eq!(range, BusRange { base: 0x10, len: 2 });

        assert!(range < BusRange { base: 0x12, len: 1 });
        assert!(range < BusRange { base: 0x12, len: 3 });

        assert_eq!(range, range.clone());

        let bus = Bus::new();
        let mut data = [1, 2, 3, 4];
        let device: Arc<dyn BusDeviceSync> = Arc::new(DummyDevice);
        bus.insert(Arc::clone(&device), 0x10, 0x10).unwrap();
        bus.write(0x10, &data).unwrap();
        bus.read(0x10, &mut data).unwrap();
        assert_eq!(data, [0, 0, 0, 0]);
    }

    #[test]
    fn bus_range_overlap() {
        let a = BusRange {
            base: 0x1000,
            len: 0x400,
        };
        assert!(a.overlaps(0x1000, 0x400));
        assert!(a.overlaps(0xf00, 0x400));
        assert!(a.overlaps(0x1000, 0x01));
        assert!(a.overlaps(0xfff, 0x02));
        assert!(a.overlaps(0x1100, 0x100));
        assert!(a.overlaps(0x13ff, 0x100));
        assert!(!a.overlaps(0x1400, 0x100));
        assert!(!a.overlaps(0xf00, 0x100));
        assert!(!a.overlaps(0xffff_0000_0000_0000, 0x0002_0000_0000_0000));

        let over = BusRange {
            base: 0xffff_0000_0000_0000,
            len: 0x0002_0000_0000_0000,
        };
        assert!(over.overlaps(0xfffe_0000_0000_0000, 0x0003_0000_0000_0000));
    }

    #[test]
    fn bus_overflow_range_rejected() {
        let bus = Bus::new();
        let dev: Arc<dyn BusDeviceSync> = Arc::new(DummyDevice);

        // Range where base + len overflows u64 (equals 2^64).
        let res = bus.insert(dev, 0xffff_0000_0000_0000, 0x0001_0000_0000_0000);
        assert!(res.is_err(), "Overflowing address range must be rejected");
    }

    #[test]
    fn bus_update_range() {
        let bus = Bus::new();
        let dummy: Arc<dyn BusDeviceSync> = Arc::new(DummyDevice);
        bus.insert(Arc::clone(&dummy), 0x10, 0x10).unwrap();
        bus.insert(Arc::clone(&dummy), 0x40, 0x10).unwrap();

        bus.update_range(0x10, 0x10, 0x20, 0x10).unwrap();
        bus.read(0x10, &mut [0]).unwrap_err();
        bus.read(0x20, &mut [0]).unwrap();

        // An overlapping destination leaves the device at its old range.
        bus.update_range(0x20, 0x10, 0x38, 0x10).unwrap_err();
        bus.read(0x20, &mut [0]).unwrap();
        bus.read(0x38, &mut [0]).unwrap_err();

        bus.update_range(0x30, 0x10, 0x60, 0x10).unwrap_err();
    }

    #[test]
    fn bus_read_unassigned() {
        let bus = Bus::new();
        let mut values = [0, 1, 2, 3];
        assert_matches!(
            bus.read(0x10, &mut values).unwrap_err(),
            Error::UnassignedAddressRange(addr) if addr == 0x10
        );
        assert_eq!(values, [BUS_UNASSIGNED_READ_VALUE; 4]);
    }
}
