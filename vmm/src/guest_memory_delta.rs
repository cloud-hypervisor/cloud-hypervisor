// Copyright © 2026 Contributors to the Cloud Hypervisor project
//
// SPDX-License-Identifier: Apache-2.0
//

//! Memory delta files, which hold the guest pages that changed since a copy-on-write restore

use std::fs::{File, OpenOptions};
use std::io::{self, BufReader, Read, Write};
use std::path::{Path, PathBuf};

use thiserror::Error;
use vm_memory::{Bytes, GuestAddress, GuestMemoryBackend};
use vm_migration::MigratableError;
use vm_migration::protocol::{MemoryRange, MemoryRangeTable};

use crate::memory_manager::{Error as MemoryManagerError, write_guest_range};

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
        let mut table = BufReader::new(reader.by_ref().take(header_len - PREFIX_LEN));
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

    /// Returns the magic, the entry count, and the entries, all in little-endian
    pub(crate) fn to_bytes(&self) -> Vec<u8> {
        let mut out =
            Vec::with_capacity(PREFIX_LEN as usize + ENTRY_LEN as usize * self.entries.len());
        out.extend_from_slice(&MAGIC);
        out.extend_from_slice(&(self.entries.len() as u64).to_le_bytes());

        for entry in &self.entries {
            out.extend_from_slice(&entry.gpa.to_le_bytes());
            out.extend_from_slice(&entry.length.to_le_bytes());
        }

        out
    }
}

// Align to file offsets: a zero page can straddle two allocated blocks.
const ZERO_CHUNK: u64 = 64 * 1024;

fn zero_run_len<M: GuestMemoryBackend>(
    guest_memory: &M,
    gpa: u64,
    length: u64,
) -> Result<u64, MigratableError> {
    // Small probes let us reject nonzero chunks early.
    const PROBE: usize = 4096;
    let mut buf = [0u8; PROBE];
    let mut len = 0;
    while length - len >= ZERO_CHUNK {
        for offset in (0..ZERO_CHUNK).step_by(PROBE) {
            guest_memory
                .read_slice(&mut buf, GuestAddress(gpa + len + offset))
                .map_err(MemoryManagerError::SnapshotWrite)
                .map_err(|e| MigratableError::MigrateSend(e.into()))?;
            if buf != [0; PROBE] {
                return Ok(len);
            }
        }
        len += ZERO_CHUNK;
    }
    Ok(len)
}

// Use a new file so skipped bytes read as zeroes and override the base.
fn write_delta_range<M: GuestMemoryBackend>(
    guest_memory: &M,
    file: &mut File,
    file_offset: u64,
    entry: &MemoryRange,
) -> Result<(), MigratableError> {
    let write_data = |file: &mut File, start: u64, end: u64| {
        if start == end {
            return Ok(());
        }
        write_guest_range(
            guest_memory,
            file,
            file_offset + start,
            entry.gpa + start,
            end - start,
        )
    };

    let mut data_start = 0;
    let mut pos = file_offset.next_multiple_of(ZERO_CHUNK) - file_offset;
    while pos + ZERO_CHUNK <= entry.length {
        let len = zero_run_len(guest_memory, entry.gpa + pos, entry.length - pos)?;
        if len > 0 {
            write_data(file, data_start, pos)?;
            // A trailing hole has no later write to extend the file.
            if let Err(e) = file.set_len(file_offset + pos + len) {
                if e.kind() == io::ErrorKind::Unsupported {
                    return write_data(file, pos, entry.length);
                }
                return Err(MigratableError::MigrateSend(
                    MemoryManagerError::SnapshotWriteSparse(e).into(),
                ));
            }
            data_start = pos + len;
        }
        // The first nonzero chunk needs writing, not another scan.
        pos += len + ZERO_CHUNK;
    }
    write_data(file, data_start, entry.length)
}

/// Writes a memory delta file at `path` with the guest memory of `entries`
pub(crate) fn write_memory_delta<M: GuestMemoryBackend>(
    guest_memory: &M,
    entries: Vec<MemoryRange>,
    path: &Path,
) -> Result<(), MigratableError> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|source| DeltaError::Create {
            path: path.to_path_buf(),
            source,
        })
        .map_err(|e| MigratableError::MigrateSend(e.into()))?;
    let header = GuestMemoryDeltaHeader::from_memory_ranges(entries);
    let header_bytes = header.to_bytes();
    file.write_all(&header_bytes)
        .map_err(DeltaError::WriteHeader)
        .map_err(|e| MigratableError::MigrateSend(e.into()))?;
    let mut file_offset = header_bytes.len() as u64;
    for entry in header.entries() {
        write_delta_range(guest_memory, &mut file, file_offset, entry)?;
        file_offset += entry.length;
    }
    file.sync_all()
        .map_err(DeltaError::Sync)
        .map_err(|e| MigratableError::MigrateSend(e.into()))?;
    Ok(())
}

/// Writes the pages of the memory delta file at `path` over restored guest memory
pub(crate) fn apply_memory_delta<M: GuestMemoryBackend>(
    guest_memory: &M,
    path: &Path,
    layout: &MemoryRangeTable,
) -> Result<(), MemoryManagerError> {
    let mut file = File::open(path).map_err(|e| MemoryManagerError::SnapshotOpen {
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
    let header = GuestMemoryDeltaHeader::from_reader(&mut file, file_len, layout)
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
    use std::fs;

    use vm_memory::GuestAddressSpace;

    use super::*;

    fn encode_header(entries: &[MemoryRange]) -> Vec<u8> {
        GuestMemoryDeltaHeader::from_memory_ranges(entries.to_vec()).to_bytes()
    }

    fn read_header(
        reader: &mut impl Read,
        file_len: u64,
        layout: &MemoryRangeTable,
    ) -> Result<Vec<MemoryRange>, DeltaError> {
        GuestMemoryDeltaHeader::from_reader(reader, file_len, layout).map(|h| h.entries().to_vec())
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
    fn zero_run_stops_at_partial_or_nonzero_chunk() {
        let size = 3 * ZERO_CHUNK;
        let mem = crate::GuestMemory::from_ranges(&[(GuestAddress(0), size as usize)])
            .unwrap()
            .memory();
        assert_eq!(zero_run_len(&*mem, 0, size - 1).unwrap(), 2 * ZERO_CHUNK);
        assert!(matches!(
            zero_run_len(&*mem, 0, size + ZERO_CHUNK),
            Err(MigratableError::MigrateSend(_))
        ));

        mem.write_obj(1u8, GuestAddress(2 * ZERO_CHUNK - 1))
            .unwrap();
        assert_eq!(zero_run_len(&*mem, 0, size).unwrap(), ZERO_CHUNK);
        assert_eq!(zero_run_len(&*mem, ZERO_CHUNK, ZERO_CHUNK).unwrap(), 0);
    }

    #[test]
    fn zero_range_needs_no_data_blocks() {
        use std::os::unix::fs::MetadataExt;

        let length = 2 * ZERO_CHUNK;
        // Some filesystems allocate blocks on extension.
        let mut file = tempfile::tempfile().unwrap();
        if let Err(e) = file.set_len(length) {
            assert_eq!(e.kind(), io::ErrorKind::Unsupported);
            return;
        }
        if file.metadata().unwrap().blocks() != 0 {
            return;
        }
        file.set_len(0).unwrap();
        let mem = crate::GuestMemory::from_ranges(&[(GuestAddress(0), length as usize)])
            .unwrap()
            .memory();
        write_delta_range(&*mem, &mut file, 0, &MemoryRange { gpa: 0, length }).unwrap();
        let metadata = file.metadata().unwrap();
        assert_eq!(metadata.len(), length);
        assert_eq!(metadata.blocks(), 0);
    }

    #[test]
    fn sparse_delta_preserves_offsets_and_overwrites_the_base() {
        let chunk = ZERO_CHUNK as usize;
        let header_len = (PREFIX_LEN + 2 * ENTRY_LEN) as usize;
        // Leave a gap between guest ranges and a hole at EOF.
        let first = 0..5 * chunk;
        let second = 6 * chunk..8 * chunk - header_len;
        let entries = [first.clone(), second.clone()].map(|range| MemoryRange {
            gpa: range.start as u64,
            length: range.len() as u64,
        });
        let mut data = vec![0u8; 8 * chunk];
        data[0] = 1;
        data[3 * chunk - header_len - 1] = 2;
        data[first.end - 1] = 3;
        data[second.start] = 4;
        let mem = crate::GuestMemory::from_ranges(&[(GuestAddress(0), data.len())])
            .unwrap()
            .memory();
        mem.write_slice(&data, GuestAddress(0)).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("delta");
        write_memory_delta(&*mem, entries.to_vec(), &path).unwrap();

        let mut expected = encode_header(&entries);
        expected.extend_from_slice(&data[first.clone()]);
        expected.extend_from_slice(&data[second.clone()]);
        assert!(fs::read(&path).unwrap() == expected);

        let mut restored = vec![7; data.len()];
        mem.write_slice(&restored, GuestAddress(0)).unwrap();
        apply_memory_delta(&*mem, &path, &layout()).unwrap();
        mem.read_slice(&mut restored, GuestAddress(0)).unwrap();
        data[first.end..second.start].fill(7);
        data[second.end..].fill(7);
        assert!(restored == data);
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
        let decoded = read_header(&mut header.as_slice(), file_len, &layout).unwrap();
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
        let entries = read_header(&mut header.as_slice(), PREFIX_LEN, &layout()).unwrap();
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
