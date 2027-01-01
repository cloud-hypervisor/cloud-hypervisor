// Copyright © 2026 Contributors to the Cloud Hypervisor project
//
// SPDX-License-Identifier: Apache-2.0
//

//! Memory delta files, which hold the guest pages that changed since a
//! copy-on-write restore

use std::fs::File;
use std::fs::OpenOptions;
use std::io::BufReader;
use std::io::Read;
use std::io::Write;
use std::io::{self};
use std::path::Path;
use std::path::PathBuf;

use thiserror::Error;
use vm_memory::Bytes;
use vm_memory::GuestAddress;
use vm_memory::GuestMemoryBackend;
use vm_migration::protocol::MemoryRange;
use vm_migration::protocol::MemoryRangeTable;

use crate::memory_manager::Error as MemoryManagerError;
use crate::memory_manager::write_guest_range;

const MAGIC: [u8; 8] = *b"CH_DELTA";
// Magic and entry count
const PREFIX_LEN: u64 = 16;
// Guest address and length of one entry
const ENTRY_LEN: u64 = 16;

#[derive(Debug, Error)]
pub enum DeltaError {
    #[error("Error reading the memory delta header")]
    Read(#[source] io::Error),
    #[error("Not a memory delta file")]
    BadMagic,
    #[error("Delta entry table of {0} entries does not fit in the file")]
    TableTooLarge(u64),
    #[error("Empty delta entry at {0:#x}")]
    EmptyEntry(u64),
    #[error("Delta entry {gpa:#x}+{length:#x} is outside the memory layout")]
    OutsideLayout { gpa: u64, length: u64 },
    #[error("Delta data size does not match its entry table")]
    SizeMismatch,
    #[error("Error creating memory delta file {path:?}")]
    Create {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("Error writing memory delta header")]
    WriteHeader(#[source] io::Error),
    #[error("Error syncing memory delta file")]
    Sync(#[source] io::Error),
}

fn read_u64(reader: &mut impl Read) -> Result<u64, DeltaError> {
    let mut buf = [0u8; 8];
    reader.read_exact(&mut buf).map_err(DeltaError::Read)?;
    Ok(u64::from_le_bytes(buf))
}

/// Header of a memory delta file. It lists the guest ranges whose contents
/// follow it in the file, in the same order.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct GuestMemoryDeltaHeader {
    entries: Vec<MemoryRange>,
}

impl GuestMemoryDeltaHeader {
    pub(crate) fn from_memory_ranges(entries: Vec<MemoryRange>) -> Self {
        Self { entries }
    }

    /// Reads and checks the header of a memory delta file that is `file_len`
    /// bytes long. Every entry must lie inside `layout`.
    pub(crate) fn from_reader(
        reader: &mut impl Read,
        file_len: u64,
        layout: &MemoryRangeTable,
    ) -> Result<Self, DeltaError> {
        let mut magic = [0u8; 8];
        reader.read_exact(&mut magic).map_err(DeltaError::Read)?;
        if magic != MAGIC {
            return Err(DeltaError::BadMagic);
        }
        let count = read_u64(reader)?;

        let header_len = count
            .checked_mul(ENTRY_LEN)
            .and_then(|n| n.checked_add(PREFIX_LEN))
            .filter(|&n| n <= file_len)
            .ok_or(DeltaError::TableTooLarge(count))?;

        // Buffer the table reads, without reading past the table
        let mut table =
            BufReader::new(reader.by_ref().take(header_len - PREFIX_LEN));
        let mut entries = Vec::new();
        let mut data_len: u64 = 0;
        for _ in 0..count {
            let gpa = read_u64(&mut table)?;
            let length = read_u64(&mut table)?;
            if length == 0 {
                return Err(DeltaError::EmptyEntry(gpa));
            }
            let inside = gpa.checked_add(length).is_some_and(|end| {
                layout
                    .ranges()
                    .iter()
                    .any(|r| gpa >= r.gpa && end <= r.gpa + r.length)
            });
            if !inside {
                return Err(DeltaError::OutsideLayout { gpa, length });
            }
            data_len = data_len
                .checked_add(length)
                .ok_or(DeltaError::SizeMismatch)?;
            entries.push(MemoryRange { gpa, length });
        }

        if header_len.checked_add(data_len) != Some(file_len) {
            return Err(DeltaError::SizeMismatch);
        }

        Ok(Self { entries })
    }

    /// Returns the guest ranges that the file carries.
    pub(crate) fn entries(&self) -> &[MemoryRange] {
        &self.entries
    }

    /// Returns the magic, the entry count, and the entries, all in
    /// little-endian
    pub(crate) fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            PREFIX_LEN as usize + ENTRY_LEN as usize * self.entries.len(),
        );
        out.extend_from_slice(&MAGIC);
        out.extend_from_slice(&(self.entries.len() as u64).to_le_bytes());

        for entry in &self.entries {
            out.extend_from_slice(&entry.gpa.to_le_bytes());
            out.extend_from_slice(&entry.length.to_le_bytes());
        }

        out
    }
}

/// Writes a memory delta file at `path` with the guest memory of `entries`
pub(crate) fn write_memory_delta<M: GuestMemoryBackend>(
    guest_memory: &M,
    entries: Vec<MemoryRange>,
    path: &Path,
) -> Result<(), MemoryManagerError> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|source| DeltaError::Create {
            path: path.to_path_buf(),
            source,
        })
        .map_err(MemoryManagerError::SnapshotWriteDelta)?;
    let header = GuestMemoryDeltaHeader::from_memory_ranges(entries);
    let header_bytes = header.to_bytes();
    file.write_all(&header_bytes)
        .map_err(DeltaError::WriteHeader)
        .map_err(MemoryManagerError::SnapshotWriteDelta)?;
    let mut file_offset = header_bytes.len() as u64;
    for entry in header.entries() {
        write_guest_range(
            guest_memory,
            &mut file,
            file_offset,
            entry.gpa,
            entry.length,
        )?;
        file_offset += entry.length;
    }
    file.sync_all()
        .map_err(DeltaError::Sync)
        .map_err(MemoryManagerError::SnapshotWriteDelta)?;
    Ok(())
}

/// Writes the pages of the memory delta file at `path` over restored guest
/// memory
pub(crate) fn apply_memory_delta<M: GuestMemoryBackend>(
    guest_memory: &M,
    path: &Path,
    layout: &MemoryRangeTable,
) -> Result<(), MemoryManagerError> {
    let mut file =
        File::open(path).map_err(|e| MemoryManagerError::SnapshotOpen {
            path: path.to_path_buf(),
            source: e,
        })?;
    let file_len = file
        .metadata()
        .map_err(|e| MemoryManagerError::SnapshotOpen {
            path: path.to_path_buf(),
            source: e,
        })?
        .len();
    let header =
        GuestMemoryDeltaHeader::from_reader(&mut file, file_len, layout)
            .map_err(MemoryManagerError::InvalidSnapshotDeltaFile)?;
    for entry in header.entries() {
        let mut offset = 0;
        while offset < entry.length {
            let n = guest_memory
                .read_volatile_from(
                    GuestAddress(entry.gpa + offset),
                    &mut file,
                    (entry.length - offset) as usize,
                )
                .map_err(MemoryManagerError::SnapshotCopy)?;
            if n == 0 {
                return Err(MemoryManagerError::SnapshotRead(io::Error::from(
                    io::ErrorKind::UnexpectedEof,
                )));
            }
            offset += n as u64;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_header(entries: &[MemoryRange]) -> Vec<u8> {
        GuestMemoryDeltaHeader::from_memory_ranges(entries.to_vec()).to_bytes()
    }

    fn read_header(
        reader: &mut impl Read,
        file_len: u64,
        layout: &MemoryRangeTable,
    ) -> Result<Vec<MemoryRange>, DeltaError> {
        GuestMemoryDeltaHeader::from_reader(reader, file_len, layout)
            .map(|h| h.entries().to_vec())
    }

    // Two 1 MiB ranges with a 1 MiB gap between them
    fn layout() -> MemoryRangeTable {
        let mut layout = MemoryRangeTable::default();
        layout.push(MemoryRange {
            gpa: 0,
            length: 0x100000,
        });
        layout.push(MemoryRange {
            gpa: 0x200000,
            length: 0x100000,
        });
        layout
    }

    #[test]
    fn header_round_trip() {
        let entries = vec![
            MemoryRange {
                gpa: 0,
                length: 4096,
            },
            MemoryRange {
                gpa: 0x10000,
                length: 8192,
            },
        ];
        let mut layout = MemoryRangeTable::default();
        layout.push(MemoryRange {
            gpa: 0,
            length: 0x100000,
        });

        let header = encode_header(&entries);
        let file_len = header.len() as u64 + 4096 + 8192;
        let decoded =
            read_header(&mut header.as_slice(), file_len, &layout).unwrap();
        assert_eq!(decoded, entries);
    }

    #[test]
    fn header_stops_at_data() {
        let entries = vec![MemoryRange {
            gpa: 0,
            length: 4096,
        }];
        let mut file = encode_header(&entries);
        file.extend_from_slice(&[0xab; 4096]);
        let mut reader = file.as_slice();
        read_header(&mut reader, file.len() as u64, &layout()).unwrap();
        assert_eq!(reader, &[0xab; 4096][..]);
    }

    #[test]
    fn header_layout() {
        let header = encode_header(&[MemoryRange {
            gpa: 0x1000,
            length: 0x2000,
        }]);
        assert_eq!(header.len(), 32);
        assert_eq!(&header[0..8], b"CH_DELTA");
        assert_eq!(&header[8..16], &1u64.to_le_bytes()); // count = 1
        assert_eq!(&header[16..24], &0x1000u64.to_le_bytes());
        assert_eq!(&header[24..32], &0x2000u64.to_le_bytes());
    }

    #[test]
    fn bad_magic() {
        let mut header = encode_header(&[]);
        header[0] = b'X';
        let mut layout = MemoryRangeTable::default();
        layout.push(MemoryRange {
            gpa: 0,
            length: 0x100000,
        });
        assert!(matches!(
            read_header(&mut header.as_slice(), 16, &layout),
            Err(DeltaError::BadMagic)
        ));
    }

    #[test]
    fn short_header() {
        let header = encode_header(&[]);
        let short = &header[..10];
        let layout = MemoryRangeTable::default();
        assert!(matches!(
            read_header(&mut &short[..], 10, &layout),
            Err(DeltaError::Read(ref e)) if e.kind() == io::ErrorKind::UnexpectedEof
        ));
    }

    #[test]
    fn empty_header() {
        let header = encode_header(&[]);
        let entries =
            read_header(&mut header.as_slice(), PREFIX_LEN, &layout()).unwrap();
        assert!(entries.is_empty());
    }

    #[test]
    fn table_too_large() {
        let mut header = encode_header(&[]);
        header[8..16].copy_from_slice(&5u64.to_le_bytes());
        assert!(matches!(
            read_header(&mut header.as_slice(), PREFIX_LEN, &layout()),
            Err(DeltaError::TableTooLarge(5))
        ));
    }

    #[test]
    fn table_size_overflow() {
        let mut header = encode_header(&[]);
        header[8..16].copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(matches!(
            read_header(&mut header.as_slice(), PREFIX_LEN, &layout()),
            Err(DeltaError::TableTooLarge(u64::MAX))
        ));
    }

    #[test]
    fn empty_entry() {
        let header = encode_header(&[MemoryRange {
            gpa: 0x1000,
            length: 0,
        }]);
        assert!(matches!(
            read_header(&mut header.as_slice(), header.len() as u64, &layout()),
            Err(DeltaError::EmptyEntry(0x1000))
        ));
    }

    #[test]
    fn entry_outside_layout() {
        let header = encode_header(&[MemoryRange {
            gpa: 0x150000,
            length: 0x1000,
        }]);
        let file_len = header.len() as u64 + 0x1000;
        assert!(matches!(
            read_header(&mut header.as_slice(), file_len, &layout()),
            Err(DeltaError::OutsideLayout {
                gpa: 0x150000,
                length: 0x1000
            })
        ));
    }

    #[test]
    fn entry_straddles_ranges() {
        let header = encode_header(&[MemoryRange {
            gpa: 0xff000,
            length: 0x2000,
        }]);
        let file_len = header.len() as u64 + 0x2000;
        assert!(matches!(
            read_header(&mut header.as_slice(), file_len, &layout()),
            Err(DeltaError::OutsideLayout { .. })
        ));
    }

    #[test]
    fn entry_end_overflow() {
        let header = encode_header(&[MemoryRange {
            gpa: u64::MAX,
            length: 2,
        }]);
        let file_len = header.len() as u64 + 2;
        assert!(matches!(
            read_header(&mut header.as_slice(), file_len, &layout()),
            Err(DeltaError::OutsideLayout { .. })
        ));
    }

    #[test]
    fn data_size_mismatch() {
        let header = encode_header(&[MemoryRange {
            gpa: 0,
            length: 0x1000,
        }]);
        let file_len = header.len() as u64 + 0x1000;
        for len in [file_len - 1, file_len + 1] {
            assert!(matches!(
                read_header(&mut header.as_slice(), len, &layout()),
                Err(DeltaError::SizeMismatch)
            ));
        }
    }
}
