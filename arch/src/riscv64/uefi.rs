// Copyright 2020 Arm Limited (or its affiliates). All rights reserved.
//
// SPDX-License-Identifier: Apache-2.0

use std::io::Read;
use std::io::Seek;
use std::io::SeekFrom;
use std::io::{self};
use std::os::fd::AsFd;
use std::result;

use thiserror::Error;
use vm_memory::GuestMemoryError;
use vm_memory::GuestMemoryRegionBytes;
use vm_memory::MemoryRegionAddress;

/// Errors thrown while loading UEFI binary
#[derive(Debug, Error)]
pub enum Error {
    /// Unable to seek to UEFI image start.
    #[error("Unable to seek to UEFI image start")]
    SeekUefiStart(#[source] io::Error),
    /// Unable to seek to UEFI image end.
    #[error("Unable to seek to UEFI image end")]
    SeekUefiEnd(#[source] io::Error),
    /// UEFI image too big.
    #[error("UEFI image size {size:#x} exceeds the maximum of {max:#x}")]
    UefiTooBig { size: usize, max: usize },
    /// Unable to read UEFI image
    #[error("Unable to read UEFI image")]
    ReadUefiImage(#[source] GuestMemoryError),
}
type Result<T> = result::Result<T, Error>;

/// The edk2 image on virtual platforms is smaller than 3 MiB.
const UEFI_MAX_SIZE: usize = 0x300000;

pub fn load_uefi<F, M: GuestMemoryRegionBytes>(
    guest_region: &M,
    uefi_image: &mut F,
) -> Result<()>
where
    F: Read + Seek + AsFd,
{
    let uefi_size = uefi_image
        .seek(SeekFrom::End(0))
        .map_err(Error::SeekUefiEnd)? as usize;

    if uefi_size > UEFI_MAX_SIZE {
        return Err(Error::UefiTooBig {
            size: uefi_size,
            max: UEFI_MAX_SIZE,
        });
    }
    uefi_image.rewind().map_err(Error::SeekUefiStart)?;
    guest_region
        .read_exact_volatile_from(
            MemoryRegionAddress(0),
            &mut uefi_image.as_fd(),
            uefi_size,
        )
        .map_err(Error::ReadUefiImage)
}
