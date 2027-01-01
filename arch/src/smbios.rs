// Copyright © 2020 Intel Corporation
//
// Copyright 2019 The Chromium OS Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.
//
// SPDX-License-Identifier: Apache-2.0 AND BSD-3-Clause

use std::result;

use thiserror::Error;
use uuid::Uuid;
use vm_memory::Address;
use vm_memory::Bytes;
use vm_memory::GuestAddress;
use vm_memory::GuestMemoryBackend;
use zerocopy::FromBytes;
#[cfg(test)]
use zerocopy::FromZeros;
use zerocopy::Immutable;
use zerocopy::IntoBytes;

use crate::layout::SMBIOS_MAX_SIZE;
use crate::layout::SMBIOS_START;

#[derive(Debug, Error)]
pub enum Error {
    /// There was too little guest memory to store the entire SMBIOS table.
    #[error("There was too little guest memory to store the SMBIOS table")]
    NotEnoughMemory,
    /// The SMBIOS table does not fit into its reserved guest memory range.
    #[error("SMBIOS table size {size:#x} exceeds the maximum of {max:#x}")]
    TableTooLarge { size: u64, max: u64 },
    /// Failure to write SMBIOS entrypoint structure
    #[error("Failure to write SMBIOS entrypoint structure")]
    WriteSmbiosEp(#[source] vm_memory::GuestMemoryError),
    /// Failure to write additional data to memory
    #[error("Failure to write additional data to memory")]
    WriteData(#[source] vm_memory::GuestMemoryError),
    /// Failure to parse uuid, uuid format may be error
    #[error("Failure to parse uuid: {1}")]
    ParseUuid(#[source] uuid::Error, String),
    /// SMBIOS string index overflow (u8 limit reached).
    #[error("SMBIOS string index overflow (u8 limit reached: {})", u8::MAX)]
    TooManyStrings,
}

type Result<T> = result::Result<T, Error>;

// Constants sourced from SMBIOS Spec 3.9.0.
const SM3_MAGIC_IDENT: &[u8; 5usize] = b"_SM3_";
const BIOS_INFORMATION: u8 = 0;
const SYSTEM_INFORMATION: u8 = 1;
const OEM_STRINGS: u8 = 11;
const SYSTEM_ENCLOSURE: u8 = 3;
const END_OF_TABLE: u8 = 127;
const SYSTEM_WAKE_UP_TYPE_UNKNOWN: u8 = 0x02;
const CHASSIS_TYPE_UNKNOWN: u8 = 0x02;
const CHASSIS_STATE_UNKNOWN: u8 = 0x02;
const CHASSIS_SECURITY_STATUS_NONE: u8 = 0x03;
const PCI_SUPPORTED: u64 = 1 << 7;
const IS_VIRTUAL_MACHINE: u8 = 1 << 4;
const DEFAULT_SYSTEM_MANUFACTURER: &str = "Cloud Hypervisor";
const DEFAULT_SYSTEM_PRODUCT_NAME: &str = "cloud-hypervisor";

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SmbiosConfig {
    pub system: Option<SmbiosSystem>,
    pub chassis: Option<SmbiosChassisConfig>,
    pub oem_strings: Box<[String]>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SmbiosSystem {
    pub manufacturer: Option<String>,
    pub product_name: Option<String>,
    pub version: Option<String>,
    pub serial_number: Option<String>,
    pub uuid: Option<String>,
    pub sku_number: Option<String>,
    pub family: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SmbiosChassisConfig {
    pub asset_tag: Option<String>,
}

impl SmbiosConfig {
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

fn compute_checksum<
    T: FromBytes + IntoBytes + Immutable + Copy + Send + Sync,
>(
    v: &T,
) -> u8 {
    let mut checksum: u8 = 0;
    for i in v.as_bytes().iter() {
        checksum = checksum.wrapping_add(*i);
    }
    (!checksum).wrapping_add(1)
}

#[repr(C, packed)]
#[derive(Default, Copy, Clone, FromBytes, Immutable, IntoBytes)]
struct Smbios30Entrypoint {
    signature: [u8; 5usize],
    checksum: u8,
    length: u8,
    majorver: u8,
    minorver: u8,
    docrev: u8,
    revision: u8,
    reserved: u8,
    max_size: u32,
    physptr: u64,
}

#[repr(C, packed)]
#[derive(Default, Copy, Clone, FromBytes, Immutable, IntoBytes)]
struct SmbiosBiosInfo {
    r#type: u8,
    length: u8,
    handle: u16,
    vendor: u8,
    version: u8,
    start_addr: u16,
    release_date: u8,
    rom_size: u8,
    characteristics: u64,
    characteristics_ext1: u8,
    characteristics_ext2: u8,
}

#[repr(C, packed)]
#[derive(Default, Copy, Clone, FromBytes, Immutable, IntoBytes)]
struct SmbiosSysInfo {
    r#type: u8,
    length: u8,
    handle: u16,
    manufacturer: u8,
    product_name: u8,
    version: u8,
    serial_number: u8,
    uuid: [u8; 16usize],
    wake_up_type: u8,
    sku: u8,
    family: u8,
}

#[repr(C, packed)]
#[derive(Default, Copy, Clone, FromBytes, Immutable, IntoBytes)]
struct SmbiosOemStrings {
    r#type: u8,
    length: u8,
    handle: u16,
    count: u8,
}

/// SMBIOS Chassis Table (Type 3) as defined in DMTF SMBIOS 3.9.0:
/// https://www.dmtf.org/sites/default/files/standards/documents/DSP0134_3.9.0.pdf
/// Note: trailing fields are omitted, so this structure is not complete.
#[repr(C, packed)]
#[derive(Default, Copy, Clone, FromBytes, Immutable, IntoBytes)]
struct SmbiosChassis {
    r#type: u8,
    length: u8,
    handle: u16,
    manufacturer: u8,
    chassis_type: u8,
    version: u8,
    serial_number: u8,
    asset_tag: u8,
    bootup_state: u8,
    power_supply_state: u8,
    thermal_state: u8,
    security_status: u8,
    oem_defined: u32,
    height: u8,
    number_of_power_cords: u8,
    contained_element_count: u8,
    contained_element_record_length: u8,
    // followed by contained element records (optional, variable-length)
    // followed by sku_number: u8, rack_type: u8, rack_height: u8
}

#[repr(C, packed)]
#[derive(Default, Copy, Clone, FromBytes, Immutable, IntoBytes)]
struct SmbiosEndOfTable {
    r#type: u8,
    length: u8,
    handle: u16,
}

fn write_and_incr<
    T: FromBytes + IntoBytes + Immutable + Copy + Send + Sync,
    M: GuestMemoryBackend,
>(
    mem: &M,
    val: T,
    mut curptr: GuestAddress,
) -> Result<GuestAddress> {
    mem.write_slice(val.as_bytes(), curptr)
        .map_err(Error::WriteData)?;
    curptr = curptr
        .checked_add(size_of::<T>() as u64)
        .ok_or(Error::NotEnoughMemory)?;
    Ok(curptr)
}

fn write_string<M: GuestMemoryBackend>(
    mem: &M,
    val: &str,
    mut curptr: GuestAddress,
) -> Result<GuestAddress> {
    for c in val.as_bytes().iter() {
        curptr = write_and_incr(mem, *c, curptr)?;
    }
    curptr = write_and_incr(mem, 0u8, curptr)?;
    Ok(curptr)
}

fn write_opt_string<M: GuestMemoryBackend>(
    mem: &M,
    s: Option<&str>,
    cur: GuestAddress,
) -> Result<GuestAddress> {
    if let Some(v) = s {
        write_string(mem, v, cur)
    } else {
        Ok(cur)
    }
}

fn write_string_terminator<M: GuestMemoryBackend>(
    mem: &M,
    cur: GuestAddress,
    has_strings: bool,
) -> Result<GuestAddress> {
    // SMBIOS DSP0134 §6.1.3: if all string-reference fields are 0, follow the
    // formatted section with two null bytes (empty string-set).
    if has_strings {
        write_and_incr(mem, 0u8, cur)
    } else {
        let cur = write_and_incr(mem, 0u8, cur)?;
        write_and_incr(mem, 0u8, cur)
    }
}

/// Allocate the next string index for an SMBIOS string-set.
///
/// Per SMBIOS DSP0134, index `0` means "no string", so valid indices run from
/// `1` to `255`. Returns `0` when `present` is `false`. Otherwise returns the
/// current value of `*next` and advances it by one. Fails with
/// [`Error::TooManyStrings`] once all 255 indices have been used: `next`
/// starts at `1`, so it can only be `0` here after wrapping past `255`.
fn alloc_index(next: &mut u8, present: bool) -> Result<u8> {
    if !present {
        return Ok(0);
    }

    let idx = *next;
    if idx == 0 {
        return Err(Error::TooManyStrings);
    }

    *next = next.wrapping_add(1);
    Ok(idx)
}

fn write_type1_system<M: GuestMemoryBackend>(
    mem: &M,
    curptr: &mut GuestAddress,
    handle: &mut u16,
    system: Option<&SmbiosSystem>,
) -> Result<()> {
    *handle += 1;

    let manufacturer = system
        .and_then(|s| s.manufacturer.as_deref())
        .unwrap_or(DEFAULT_SYSTEM_MANUFACTURER);
    let product = system
        .and_then(|s| s.product_name.as_deref())
        .unwrap_or(DEFAULT_SYSTEM_PRODUCT_NAME);
    let version = system.and_then(|s| s.version.as_deref());
    let serial = system.and_then(|s| s.serial_number.as_deref());
    let uuid = system.and_then(|s| s.uuid.as_deref());
    let sku = system.and_then(|s| s.sku_number.as_deref());
    let family = system.and_then(|s| s.family.as_deref());

    let uuid_number = uuid
        .map(Uuid::parse_str)
        .transpose()
        .map_err(|e| Error::ParseUuid(e, uuid.unwrap().to_string()))?
        .unwrap_or(Uuid::nil());

    let mut next = 1u8;
    let manufacturer_idx = alloc_index(&mut next, true)?;
    let product_idx = alloc_index(&mut next, true)?;
    let version_idx = alloc_index(&mut next, version.is_some())?;
    let serial_idx = alloc_index(&mut next, serial.is_some())?;
    let sku_idx = alloc_index(&mut next, sku.is_some())?;
    let family_idx = alloc_index(&mut next, family.is_some())?;

    let sys = SmbiosSysInfo {
        r#type: SYSTEM_INFORMATION,
        length: size_of::<SmbiosSysInfo>() as u8,
        handle: *handle,
        manufacturer: manufacturer_idx,
        product_name: product_idx,
        version: version_idx,
        serial_number: serial_idx,
        uuid: uuid_number.to_bytes_le(),
        wake_up_type: SYSTEM_WAKE_UP_TYPE_UNKNOWN,
        sku: sku_idx,
        family: family_idx,
    };

    *curptr = write_and_incr(mem, sys, *curptr)?;
    *curptr = write_string(mem, manufacturer, *curptr)?;
    *curptr = write_string(mem, product, *curptr)?;
    *curptr = write_opt_string(mem, version, *curptr)?;
    *curptr = write_opt_string(mem, serial, *curptr)?;
    *curptr = write_opt_string(mem, sku, *curptr)?;
    *curptr = write_opt_string(mem, family, *curptr)?;
    *curptr = write_and_incr(mem, 0u8, *curptr)?;
    Ok(())
}

fn write_type3_chassis<M: GuestMemoryBackend>(
    mem: &M,
    curptr: &mut GuestAddress,
    handle: &mut u16,
    chassis: &SmbiosChassisConfig,
) -> Result<()> {
    *handle += 1;

    let asset_tag = chassis.asset_tag.as_deref();
    let mut next = 1u8;
    let asset_idx = alloc_index(&mut next, asset_tag.is_some())?;

    let ch = SmbiosChassis {
        r#type: SYSTEM_ENCLOSURE,
        length: size_of::<SmbiosChassis>() as u8,
        handle: *handle,
        manufacturer: 0,
        chassis_type: CHASSIS_TYPE_UNKNOWN,
        version: 0,
        serial_number: 0,
        asset_tag: asset_idx,
        bootup_state: CHASSIS_STATE_UNKNOWN,
        power_supply_state: CHASSIS_STATE_UNKNOWN,
        thermal_state: CHASSIS_STATE_UNKNOWN,
        security_status: CHASSIS_SECURITY_STATUS_NONE,
        contained_element_count: 0,
        contained_element_record_length: 0,
        ..Default::default()
    };

    *curptr = write_and_incr(mem, ch, *curptr)?;
    *curptr = write_opt_string(mem, asset_tag, *curptr)?;
    *curptr = write_string_terminator(mem, *curptr, asset_tag.is_some())?;
    Ok(())
}

pub(crate) fn setup_smbios<M: GuestMemoryBackend>(
    mem: &M,
    smbios: Option<&SmbiosConfig>,
) -> Result<u64> {
    let system = smbios.and_then(|cfg| cfg.system.as_ref());
    let chassis = smbios.and_then(|cfg| cfg.chassis.as_ref());
    let oem_strings: &[String] = smbios.map_or(&[], |cfg| &cfg.oem_strings);
    let physptr = SMBIOS_START
        .checked_add(size_of::<Smbios30Entrypoint>() as u64)
        .ok_or(Error::NotEnoughMemory)?;
    let mut curptr = physptr;
    let mut handle = 0;

    {
        handle += 1;
        let smbios_biosinfo = SmbiosBiosInfo {
            r#type: BIOS_INFORMATION,
            length: size_of::<SmbiosBiosInfo>() as u8,
            handle,
            vendor: 1,  // First string written in this section
            version: 2, // Second string written in this section
            characteristics: PCI_SUPPORTED,
            characteristics_ext2: IS_VIRTUAL_MACHINE,
            ..Default::default()
        };
        curptr = write_and_incr(mem, smbios_biosinfo, curptr)?;
        curptr = write_string(mem, "cloud-hypervisor", curptr)?;
        curptr = write_string(mem, "0", curptr)?;
        curptr = write_and_incr(mem, 0u8, curptr)?;
    }

    write_type1_system(mem, &mut curptr, &mut handle, system)?;

    if let Some(chassis) = chassis {
        write_type3_chassis(mem, &mut curptr, &mut handle, chassis)?;
    }

    if !oem_strings.is_empty() {
        handle += 1;

        let smbios_oemstrings = SmbiosOemStrings {
            r#type: OEM_STRINGS,
            length: size_of::<SmbiosOemStrings>() as u8,
            handle,
            count: oem_strings.len() as u8,
        };

        curptr = write_and_incr(mem, smbios_oemstrings, curptr)?;

        for s in oem_strings {
            curptr = write_string(mem, s, curptr)?;
        }

        curptr = write_string_terminator(mem, curptr, true)?;
    }

    {
        handle += 1;
        let smbios_end = SmbiosEndOfTable {
            r#type: END_OF_TABLE,
            length: size_of::<SmbiosEndOfTable>() as u8,
            handle,
        };
        curptr = write_and_incr(mem, smbios_end, curptr)?;
        curptr = write_and_incr(mem, 0u8, curptr)?;
        curptr = write_and_incr(mem, 0u8, curptr)?;
    }

    {
        let mut smbios_ep = Smbios30Entrypoint {
            signature: *SM3_MAGIC_IDENT,
            length: size_of::<Smbios30Entrypoint>() as u8,
            // SMBIOS rev 3.2.0
            majorver: 0x03,
            minorver: 0x02,
            docrev: 0x00,
            revision: 0x01, // SMBIOS 3.0
            max_size: curptr.unchecked_offset_from(physptr) as u32,
            physptr: physptr.0,
            ..Default::default()
        };
        smbios_ep.checksum = compute_checksum(&smbios_ep);
        mem.write_slice(smbios_ep.as_bytes(), SMBIOS_START)
            .map_err(Error::WriteSmbiosEp)?;
    }

    let table_size = curptr.unchecked_offset_from(physptr) as u64;
    let total_size = table_size
        .checked_add(size_of::<Smbios30Entrypoint>() as u64)
        .ok_or(Error::NotEnoughMemory)?;

    if total_size > SMBIOS_MAX_SIZE {
        return Err(Error::TableTooLarge {
            size: total_size,
            max: SMBIOS_MAX_SIZE,
        });
    }

    Ok(total_size)
}

#[cfg(test)]
mod tests {
    use std::assert_matches;

    use vm_allocator::GuestMemory;
    use vm_memory::GuestAddressSpace;

    use super::*;

    /// Collects all strings after a SMBIOS structure, stopping at the
    /// double-NUL terminator and returns next addr.
    fn read_string_set<M: GuestMemoryBackend>(
        mem: &M,
        addr: GuestAddress,
    ) -> (Vec<String>, GuestAddress) {
        let mut cur = addr;
        let read_byte =
            |addr: GuestAddress| -> u8 { mem.read_obj(addr).unwrap() };

        // SMBIOS string-set: NUL-terminated strings, terminated by an extra
        // NUL. Empty string-set is exactly "\0\0".
        if read_byte(cur) == 0 {
            let next = cur.checked_add(1).unwrap();
            assert_eq!(read_byte(next), 0);
            return (Vec::new(), next.checked_add(1).unwrap());
        }

        let mut strings = Vec::new();
        loop {
            let mut bytes = Vec::new();
            loop {
                let b = read_byte(cur);
                cur = cur.checked_add(1).unwrap();
                if b == 0 {
                    break;
                }
                bytes.push(b);
            }
            strings.push(String::from_utf8(bytes).unwrap());

            // If the next byte is NUL, that's the extra terminator.
            if read_byte(cur) == 0 {
                cur = cur.checked_add(1).unwrap();
                break;
            }
        }

        (strings, cur)
    }

    #[test]
    fn entrypoint_checksum() {
        let mem = GuestMemory::from_ranges(&[(SMBIOS_START, 4096)])
            .unwrap()
            .memory();

        setup_smbios(&*mem, None).unwrap();

        let mut smbios_ep = Smbios30Entrypoint::new_zeroed();
        mem.read_slice(smbios_ep.as_mut_bytes(), SMBIOS_START)
            .unwrap();

        assert_eq!(compute_checksum(&smbios_ep), 0);
    }

    #[test]
    fn entrypoint_struct_size() {
        assert_eq!(
            size_of::<Smbios30Entrypoint>(),
            0x18usize,
            concat!("Size of: ", stringify!(Smbios30Entrypoint))
        );
        assert_eq!(
            size_of::<SmbiosBiosInfo>(),
            0x14usize,
            concat!("Size of: ", stringify!(SmbiosBiosInfo))
        );
        assert_eq!(
            size_of::<SmbiosSysInfo>(),
            0x1busize,
            concat!("Size of: ", stringify!(SmbiosSysInfo))
        );
    }

    #[test]
    fn smbios_chassis_empty_string_set_has_double_null() {
        let mem = GuestMemory::from_ranges(&[(SMBIOS_START, 4096)])
            .unwrap()
            .memory();
        let smbios = SmbiosConfig {
            chassis: Some(SmbiosChassisConfig::default()),
            ..Default::default()
        };

        setup_smbios(&*mem, Some(&smbios)).unwrap();

        let mut smbios_ep = Smbios30Entrypoint::new_zeroed();
        mem.read_slice(smbios_ep.as_mut_bytes(), SMBIOS_START)
            .unwrap();
        let mut cur = GuestAddress(smbios_ep.physptr);

        let mut bios = SmbiosBiosInfo::new_zeroed();
        mem.read_slice(bios.as_mut_bytes(), cur).unwrap();
        cur = cur.checked_add(bios.length as u64).unwrap();
        let (_, next) = read_string_set(&*mem, cur);
        cur = next;

        let mut sys = SmbiosSysInfo::new_zeroed();
        mem.read_slice(sys.as_mut_bytes(), cur).unwrap();
        cur = cur.checked_add(sys.length as u64).unwrap();
        let (_, next) = read_string_set(&*mem, cur);
        cur = next;

        let mut chassis = SmbiosChassis::new_zeroed();
        mem.read_slice(chassis.as_mut_bytes(), cur).unwrap();
        cur = cur.checked_add(chassis.length as u64).unwrap();
        // SMBIOS DSP0134 §6.1.3: empty string-set ends with double NUL.
        let b0: u8 = mem.read_obj(cur).unwrap();
        let b1: u8 = mem.read_obj(cur.checked_add(1).unwrap()).unwrap();
        assert_eq!(b0, 0);
        assert_eq!(b1, 0);
        cur = cur.checked_add(2).unwrap();

        let mut end = SmbiosEndOfTable::new_zeroed();
        mem.read_slice(end.as_mut_bytes(), cur).unwrap();
        assert_eq!(end.r#type, END_OF_TABLE);
    }

    #[test]
    fn smbios_chassis_oem_strings_layout() {
        let mem = GuestMemory::from_ranges(&[(SMBIOS_START, 4096)])
            .unwrap()
            .memory();

        let smbios = SmbiosConfig {
            chassis: Some(SmbiosChassisConfig {
                asset_tag: Some("rack1".to_string()),
            }),
            oem_strings: ["o1".to_string(), "o2".to_string()].into(),
            ..Default::default()
        };

        setup_smbios(&*mem, Some(&smbios)).unwrap();

        let mut smbios_ep = Smbios30Entrypoint::new_zeroed();
        mem.read_slice(smbios_ep.as_mut_bytes(), SMBIOS_START)
            .unwrap();
        let mut cur = GuestAddress(smbios_ep.physptr);

        let mut bios = SmbiosBiosInfo::new_zeroed();
        mem.read_slice(bios.as_mut_bytes(), cur).unwrap();
        cur = cur.checked_add(bios.length as u64).unwrap();
        let (_, next) = read_string_set(&*mem, cur);
        cur = next;

        let mut sys = SmbiosSysInfo::new_zeroed();
        mem.read_slice(sys.as_mut_bytes(), cur).unwrap();
        cur = cur.checked_add(sys.length as u64).unwrap();
        let (_, next) = read_string_set(&*mem, cur);
        cur = next;

        let mut chassis = SmbiosChassis::new_zeroed();
        mem.read_slice(chassis.as_mut_bytes(), cur).unwrap();
        assert_eq!(chassis.r#type, SYSTEM_ENCLOSURE);
        assert_eq!(chassis.asset_tag, 1);
        cur = cur.checked_add(chassis.length as u64).unwrap();
        let (chassis_strings, next) = read_string_set(&*mem, cur);
        assert_eq!(chassis_strings, vec!["rack1"]);
        cur = next;

        let mut oem = SmbiosOemStrings::new_zeroed();
        mem.read_slice(oem.as_mut_bytes(), cur).unwrap();
        assert_eq!(oem.r#type, OEM_STRINGS);
        assert_eq!(oem.count, 2);
        cur = cur.checked_add(oem.length as u64).unwrap();
        let (oem_strings, next) = read_string_set(&*mem, cur);
        assert_eq!(oem_strings, vec!["o1", "o2"]);
        cur = next;

        let mut end = SmbiosEndOfTable::new_zeroed();
        mem.read_slice(end.as_mut_bytes(), cur).unwrap();
        assert_eq!(end.r#type, END_OF_TABLE);
    }

    #[test]
    fn smbios_strings_terminators_default() {
        let mem = GuestMemory::from_ranges(&[(SMBIOS_START, 4096)])
            .unwrap()
            .memory();

        setup_smbios(&*mem, None).unwrap();

        let mut smbios_ep = Smbios30Entrypoint::new_zeroed();
        mem.read_slice(smbios_ep.as_mut_bytes(), SMBIOS_START)
            .unwrap();
        let mut cur = GuestAddress(smbios_ep.physptr);

        let mut bios = SmbiosBiosInfo::new_zeroed();
        mem.read_slice(bios.as_mut_bytes(), cur).unwrap();
        assert_eq!(bios.r#type, BIOS_INFORMATION);
        cur = cur.checked_add(bios.length as u64).unwrap();
        let (bios_strings, next) = read_string_set(&*mem, cur);
        assert_eq!(bios_strings, vec!["cloud-hypervisor", "0"]);
        cur = next;

        let mut sys = SmbiosSysInfo::new_zeroed();
        mem.read_slice(sys.as_mut_bytes(), cur).unwrap();
        assert_eq!(sys.r#type, SYSTEM_INFORMATION);
        assert_eq!(sys.manufacturer, 1);
        assert_eq!(sys.product_name, 2);
        assert_eq!(sys.version, 0);
        assert_eq!(sys.serial_number, 0);
        assert_eq!(sys.sku, 0);
        assert_eq!(sys.family, 0);
        cur = cur.checked_add(sys.length as u64).unwrap();
        let (sys_strings, next) = read_string_set(&*mem, cur);
        assert_eq!(
            sys_strings,
            vec![DEFAULT_SYSTEM_MANUFACTURER, DEFAULT_SYSTEM_PRODUCT_NAME]
        );
        cur = next;

        let mut end = SmbiosEndOfTable::new_zeroed();
        mem.read_slice(end.as_mut_bytes(), cur).unwrap();
        assert_eq!(end.r#type, END_OF_TABLE);
    }

    #[test]
    fn smbios_strings_too_many() {
        let mut next = 1u8;
        for _ in 0..255 {
            alloc_index(&mut next, true).unwrap();
        }
        let err = alloc_index(&mut next, true).unwrap_err();
        assert_matches!(err, Error::TooManyStrings);
    }

    #[test]
    fn smbios_uuid_invalid_rejected() {
        let mem = GuestMemory::from_ranges(&[(SMBIOS_START, 4096)])
            .unwrap()
            .memory();
        let smbios = SmbiosConfig {
            system: Some(SmbiosSystem {
                uuid: Some("not-a-uuid".to_string()),
                ..Default::default()
            }),
            ..Default::default()
        };

        let err = setup_smbios(&*mem, Some(&smbios)).unwrap_err();
        assert_matches!(err, Error::ParseUuid(_, _));
    }

    #[test]
    fn smbios_uuid_written_le() {
        let mem = GuestMemory::from_ranges(&[(SMBIOS_START, 4096)])
            .unwrap()
            .memory();
        let uuid_str = "00112233-4455-6677-8899-aabbccddeeff";
        let smbios = SmbiosConfig {
            system: Some(SmbiosSystem {
                uuid: Some(uuid_str.to_string()),
                ..Default::default()
            }),
            ..Default::default()
        };

        setup_smbios(&*mem, Some(&smbios)).unwrap();

        let mut smbios_ep = Smbios30Entrypoint::new_zeroed();
        mem.read_slice(smbios_ep.as_mut_bytes(), SMBIOS_START)
            .unwrap();
        let mut cur = GuestAddress(smbios_ep.physptr);

        let mut bios = SmbiosBiosInfo::new_zeroed();
        mem.read_slice(bios.as_mut_bytes(), cur).unwrap();
        cur = cur.checked_add(bios.length as u64).unwrap();
        let (_, next) = read_string_set(&*mem, cur);
        cur = next;

        let mut sys = SmbiosSysInfo::new_zeroed();
        mem.read_slice(sys.as_mut_bytes(), cur).unwrap();
        assert_eq!(sys.uuid, Uuid::parse_str(uuid_str).unwrap().to_bytes_le());
    }

    #[test]
    fn smbios_oversized_oem_strings_rejected() {
        // The region is deliberately larger than SMBIOS_MAX_SIZE so that the
        // rejection comes from the size check below, not from running out of
        // guest memory.
        let mem = GuestMemory::from_ranges(&[(
            SMBIOS_START,
            (SMBIOS_MAX_SIZE * 2) as usize,
        )])
        .unwrap()
        .memory();

        // A single OEM string larger than the whole reservation. Reachable
        // via `--platform oem_strings=...`, which places no bound on length.
        let smbios = SmbiosConfig {
            oem_strings: ["A".repeat(SMBIOS_MAX_SIZE as usize + 4096)].into(),
            ..Default::default()
        };

        let err = setup_smbios(&*mem, Some(&smbios)).unwrap_err();
        assert_matches!(err, Error::TableTooLarge { .. });
    }

    #[test]
    fn smbios_write_fails_with_too_small_memory() {
        let mem = GuestMemory::from_ranges(&[(
            SMBIOS_START,
            size_of::<Smbios30Entrypoint>(),
        )])
        .unwrap()
        .memory();

        let err = setup_smbios(&*mem, None).unwrap_err();
        assert_matches!(err, Error::WriteData(_));
    }

    #[test]
    fn smbios_type0_is_virtual_machine_bit_set() {
        let mem = GuestMemory::from_ranges(&[(SMBIOS_START, 4096)])
            .unwrap()
            .memory();

        setup_smbios(&*mem, None).unwrap();

        let mut smbios_ep = Smbios30Entrypoint::new_zeroed();
        mem.read_slice(smbios_ep.as_mut_bytes(), SMBIOS_START)
            .unwrap();
        let type0_addr = GuestAddress(smbios_ep.physptr);

        let characteristics_ext2: u8 =
            mem.read_obj(type0_addr.checked_add(0x13).unwrap()).unwrap();
        assert_eq!(
            characteristics_ext2 & IS_VIRTUAL_MACHINE,
            IS_VIRTUAL_MACHINE
        );
    }
}
