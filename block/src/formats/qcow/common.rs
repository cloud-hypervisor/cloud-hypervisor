// Copyright © 2021 Intel Corporation
//
// Copyright 2026 The Cloud Hypervisor Authors. All rights reserved.
//
// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// SPDX-License-Identifier: Apache-2.0 AND BSD-3-Clause

//! Shared helpers for QCOW2 sync and async backends.

use std::cmp::min;
use std::io;
use std::os::unix::fs::FileExt;
use std::sync::Arc;

use vmm_sys_util::write_zeroes::PunchHole;

use super::decoder::Decoder;
use super::metadata::BackingRead;
use super::metadata::ClusterReadMapping;
use super::metadata::DeallocAction;
use super::metadata::QcowMetadata;
use super::qcow_raw_file::QcowRawFile;
use crate::async_io::AsyncIoError;
use crate::async_io::AsyncIoOperation;
use crate::async_io::AsyncIoResult;

/// Decompress a full QCOW2 cluster from compressed data.
///
/// Returns a `cluster_size` byte buffer with the decompressed cluster
/// content. Fails if the decoder does not produce exactly `cluster_size`
/// bytes.
pub(super) fn decompress_cluster(
    compressed: &[u8],
    cluster_size: usize,
    decoder: &dyn Decoder,
) -> io::Result<Vec<u8>> {
    let mut decompressed = vec![0u8; cluster_size];
    let n = decoder
        .decode(compressed, &mut decompressed)
        .map_err(|_| io::Error::from_raw_os_error(libc::EIO))?;
    if n != cluster_size {
        return Err(io::Error::from_raw_os_error(libc::EIO));
    }
    Ok(decompressed)
}

/// Applies one deallocation action to the data file and refcount table.
pub(super) fn apply_dealloc_action(
    metadata: &QcowMetadata,
    data_file: &mut QcowRawFile,
    action: &DeallocAction,
) -> io::Result<()> {
    match action {
        DeallocAction::PunchHole {
            host_offset,
            length,
        } => {
            data_file.file_mut().punch_hole(*host_offset, *length)?;
            metadata.complete_punch_hole(*host_offset);
            Ok(())
        }
    }
}

/// Deallocates a byte range and returns the completion result, 0 on
/// success or a negative errno on the first failing action.
pub(super) fn deallocate_range_result(
    metadata: &QcowMetadata,
    data_file: &mut QcowRawFile,
    offset: u64,
    length: usize,
    sparse: bool,
    write_zeroes: bool,
    backing_file: Option<&dyn BackingRead>,
) -> i32 {
    let wrap_error: fn(io::Error) -> AsyncIoError = if write_zeroes {
        AsyncIoError::WriteZeroes
    } else {
        AsyncIoError::PunchHole
    };
    let result = metadata
        .deallocate_bytes(
            offset,
            length,
            sparse,
            write_zeroes || backing_file.is_some(),
            backing_file,
        )
        .and_then(|actions| {
            let mut first_error = None;
            for action in &actions {
                if let Err(e) =
                    apply_dealloc_action(metadata, data_file, action)
                {
                    first_error.get_or_insert(e);
                }
            }
            first_error.map_or(Ok(()), Err)
        })
        .map_err(wrap_error);
    match result {
        Ok(()) => 0,
        Err(AsyncIoError::PunchHole(e) | AsyncIoError::WriteZeroes(e)) => {
            -e.raw_os_error().unwrap_or(libc::EIO)
        }
        Err(_) => -libc::EIO,
    }
}

/// Writes an operation to the data file cluster by cluster, allocating
/// and copying up backing data as needed. Writes are synchronous because
/// the host offset is only known after the metadata allocation.
pub(super) fn cow_write_sync(
    address: u64,
    op: &AsyncIoOperation,
    metadata: &QcowMetadata,
    backing_file: &Option<Arc<dyn BackingRead>>,
    cluster_size: u64,
) -> AsyncIoResult<()> {
    let total_len = op.total_len();
    let mut buf_offset = 0usize;

    while buf_offset < total_len {
        let curr_addr = address + buf_offset as u64;
        let intra_offset = curr_addr & (cluster_size - 1);
        let remaining_in_cluster = (cluster_size - intra_offset) as usize;
        let count = min(total_len - buf_offset, remaining_in_cluster);

        // Only a partial cluster write needs the rest of the cluster.
        let backing = backing_file
            .as_deref()
            .filter(|_| intra_offset != 0 || count < cluster_size as usize);

        let mut buf = vec![0u8; count];
        op.read_bytes_at(buf_offset, &mut buf)
            .map_err(AsyncIoError::WriteVectored)?;

        metadata
            .write_cluster(curr_addr, backing, &buf)
            .map_err(AsyncIoError::WriteVectored)?;

        buf_offset += count;
    }
    Ok(())
}

/// Reads cluster mappings synchronously into an owned operation, filling
/// holes, decompressing, and reading from the backing file as each
/// mapping requires.
pub(super) fn scatter_read_sync(
    mappings: Vec<ClusterReadMapping>,
    op: &mut AsyncIoOperation,
    data_file: &QcowRawFile,
    backing_file: &Option<Arc<dyn BackingRead>>,
    cluster_size: u64,
    decoder: &dyn Decoder,
) -> AsyncIoResult<()> {
    if let [ClusterReadMapping::Allocated { offset, length }] =
        mappings.as_slice()
        && op.is_read()
        && *length as usize == op.total_len()
    {
        // SAFETY: the iovecs come from op, which owns the destination
        // memory for the duration of this call.
        let n =
            unsafe { data_file.file().read_vectored_at(op.iovecs(), *offset) };
        if matches!(n, Ok(n) if n == op.total_len()) {
            return Ok(());
        }
    }

    let mut buf_offset = 0usize;
    for mapping in mappings {
        match mapping {
            ClusterReadMapping::Zero { length } => {
                op.fill_zeroes_at(buf_offset, length as usize)
                    .map_err(AsyncIoError::ReadVectored)?;
                buf_offset += length as usize;
            }
            ClusterReadMapping::Allocated {
                offset: host_offset,
                length,
            } => {
                let len = length as usize;
                let mut buf = vec![0u8; len];
                data_file
                    .file()
                    .read_exact_at(&mut buf, host_offset)
                    .map_err(AsyncIoError::ReadVectored)?;
                op.write_bytes_at(buf_offset, &buf)
                    .map_err(AsyncIoError::ReadVectored)?;
                buf_offset += len;
            }
            ClusterReadMapping::Compressed {
                host_offset,
                compressed_size,
                cluster_offset,
                length,
            } => {
                let mut compressed = vec![0u8; compressed_size];
                data_file
                    .file()
                    .read_exact_at(&mut compressed, host_offset)
                    .map_err(AsyncIoError::ReadVectored)?;
                let decompressed = decompress_cluster(
                    &compressed,
                    cluster_size as usize,
                    decoder,
                )
                .map_err(AsyncIoError::ReadVectored)?;
                op.write_bytes_at(
                    buf_offset,
                    &decompressed[cluster_offset..cluster_offset + length],
                )
                .map_err(AsyncIoError::ReadVectored)?;
                buf_offset += length;
            }
            ClusterReadMapping::Backing {
                offset: backing_offset,
                length,
            } => {
                let mut buf = vec![0u8; length as usize];
                backing_file
                    .as_ref()
                    .unwrap()
                    .read_at(backing_offset, &mut buf)
                    .map_err(AsyncIoError::ReadVectored)?;
                op.write_bytes_at(buf_offset, &buf)
                    .map_err(AsyncIoError::ReadVectored)?;
                buf_offset += length as usize;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::io::{self};
    use std::sync::Arc;
    use std::sync::Mutex;
    use std::sync::atomic::AtomicUsize;
    use std::sync::atomic::Ordering;

    use flate2::Compression;
    use flate2::write::DeflateEncoder;
    use vmm_sys_util::tempfile::TempFile;

    use super::super::QcowDisk;
    use super::super::decoder::ZlibDecoder;
    use super::super::metadata::BackingRead;
    use super::super::metadata::ClusterReadMapping;
    use super::super::qcow_raw_file::QcowRawFile;
    use super::super::test_util::TestImage;
    use super::cow_write_sync;
    use super::decompress_cluster;
    use super::scatter_read_sync;
    use crate::aligned_file::AlignedFile;
    use crate::async_io::AsyncIoOperation;
    use crate::async_io::OwnedIoBuffer;

    #[test]
    fn test_decompress_cluster() {
        let cluster_size = 65536;
        let original: Vec<u8> = (0..=255).cycle().take(cluster_size).collect();

        let mut encoder =
            DeflateEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(&original).unwrap();
        let compressed = encoder.finish().unwrap();

        let result =
            decompress_cluster(&compressed, cluster_size, &ZlibDecoder {})
                .unwrap();
        assert_eq!(result, original);
    }

    #[test]
    fn test_decompress_cluster_corrupt_input() {
        let corrupt = vec![0xffu8; 64];
        let err =
            decompress_cluster(&corrupt, 65536, &ZlibDecoder {}).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::EIO));
    }

    #[test]
    fn single_full_mapping_short_read_errors() {
        // The mapping claims 200 bytes but the file holds only 100.
        let src: Vec<u8> = (0..100u8).collect();
        let tmp = TempFile::new().unwrap();
        tmp.as_file().write_all(&src).unwrap();
        tmp.as_file().sync_all().unwrap();

        let aligned =
            AlignedFile::new(tmp.as_file().try_clone().unwrap(), false);
        let data_file = QcowRawFile::from(aligned, 65536, 16).unwrap();

        let mut op = AsyncIoOperation::read_to_vec(
            0,
            OwnedIoBuffer::from_vec(vec![0u8; 200]),
            1,
        );
        let mappings = vec![ClusterReadMapping::Allocated {
            offset: 0,
            length: 200,
        }];

        assert!(
            scatter_read_sync(
                mappings,
                &mut op,
                &data_file,
                &None,
                65536,
                &ZlibDecoder {}
            )
            .is_err()
        );
    }

    #[test]
    fn single_full_mapping_reads_fast_path() {
        let cluster = 65536usize;
        let src: Vec<u8> = (0..cluster).map(|i| (i % 251) as u8).collect();
        let tmp = TempFile::new().unwrap();
        tmp.as_file().write_all(&src).unwrap();
        tmp.as_file().sync_all().unwrap();

        let aligned =
            AlignedFile::new(tmp.as_file().try_clone().unwrap(), false);
        let data_file = QcowRawFile::from(aligned, cluster as u64, 16).unwrap();

        let mut op = AsyncIoOperation::read_to_vec(
            0,
            OwnedIoBuffer::from_vec(vec![0u8; cluster]),
            1,
        );
        let mappings = vec![ClusterReadMapping::Allocated {
            offset: 0,
            length: cluster as u64,
        }];

        scatter_read_sync(
            mappings,
            &mut op,
            &data_file,
            &None,
            cluster as u64,
            &ZlibDecoder {},
        )
        .unwrap();

        let buffer = op.into_completion_buffer().unwrap();
        assert_eq!(buffer.as_slice(), src.as_slice());
    }

    const CLUSTER: u64 = 65536;

    type ReadHook = Box<dyn FnOnce() + Send>;

    /// Backing file of 0xBB bytes that counts how often it is read. A hook
    /// set with Overlay::during_next_backing_read runs in the middle of the
    /// next read, where another queue could run.
    struct CountingBacking {
        reads: AtomicUsize,
        hook: Mutex<Option<ReadHook>>,
    }

    impl BackingRead for CountingBacking {
        fn read_at(&self, _address: u64, buf: &mut [u8]) -> io::Result<()> {
            self.reads.fetch_add(1, Ordering::Relaxed);
            let hook = self.hook.lock().unwrap().take();
            if let Some(hook) = hook {
                hook();
            }
            buf.fill(0xBB);
            Ok(())
        }
    }

    struct Overlay {
        _image: TestImage,
        disk: QcowDisk,
        counting: Arc<CountingBacking>,
        backing: Option<Arc<dyn BackingRead>>,
    }

    impl Overlay {
        fn new() -> Self {
            let image = TestImage::new(4 * CLUSTER);
            let disk = image.open().unwrap();
            let counting = Arc::new(CountingBacking {
                reads: AtomicUsize::new(0),
                hook: Mutex::new(None),
            });
            Self {
                _image: image,
                disk,
                backing: Some(Arc::clone(&counting) as Arc<dyn BackingRead>),
                counting,
            }
        }

        fn write(&self, address: u64, data: Vec<u8>) {
            let op = AsyncIoOperation::write_from_vec(
                address as libc::off_t,
                OwnedIoBuffer::from_vec(data),
                1,
            );
            cow_write_sync(
                address,
                &op,
                self.disk.metadata(),
                &self.backing,
                CLUSTER,
            )
            .unwrap();
        }

        fn backing_reads(&self) -> usize {
            self.counting.reads.load(Ordering::Relaxed)
        }

        fn during_next_backing_read(
            &self,
            hook: impl FnOnce() + Send + 'static,
        ) {
            *self.counting.hook.lock().unwrap() = Some(Box::new(hook));
        }

        fn read_cluster(&self, index: u64) -> Vec<u8> {
            let address = index * CLUSTER;
            let mappings = self
                .disk
                .metadata()
                .map_clusters_for_read(address, CLUSTER as usize, true)
                .unwrap();
            let mut op = AsyncIoOperation::read_to_vec(
                address as libc::off_t,
                OwnedIoBuffer::from_vec(vec![0u8; CLUSTER as usize]),
                1,
            );
            scatter_read_sync(
                mappings,
                &mut op,
                &self.disk.data_raw_file,
                &self.backing,
                CLUSTER,
                &ZlibDecoder {},
            )
            .unwrap();
            op.into_completion_buffer().unwrap().as_slice().to_vec()
        }
    }

    #[test]
    fn partial_write_reads_backing_only_for_unallocated_clusters() {
        let overlay = Overlay::new();

        // First write to cluster 0 copies the rest of the cluster up.
        overlay.write(4096, vec![0x11; 4096]);
        assert_eq!(overlay.backing_reads(), 1);

        // The overlay now holds cluster 0.
        overlay.write(8192, vec![0x22; 4096]);
        assert_eq!(overlay.backing_reads(), 1);

        // A full cluster write never needs backing data.
        overlay.write(CLUSTER, vec![0x33; CLUSTER as usize]);
        assert_eq!(overlay.backing_reads(), 1);

        // Tail of the allocated cluster 1 and head of the unallocated cluster
        // 2.
        overlay.write(2 * CLUSTER - 4096, vec![0x44; 8192]);
        assert_eq!(overlay.backing_reads(), 2);

        let mut cluster0 = vec![0xBB; CLUSTER as usize];
        cluster0[4096..8192].fill(0x11);
        cluster0[8192..12288].fill(0x22);
        let mut cluster1 = vec![0x33; CLUSTER as usize];
        cluster1[CLUSTER as usize - 4096..].fill(0x44);
        let mut cluster2 = vec![0xBB; CLUSTER as usize];
        cluster2[..4096].fill(0x44);
        assert_eq!(overlay.read_cluster(0), cluster0);
        assert_eq!(overlay.read_cluster(1), cluster1);
        assert_eq!(overlay.read_cluster(2), cluster2);
        assert_eq!(overlay.backing_reads(), 2);
    }

    #[test]
    fn partial_write_to_zeroed_cluster_does_not_read_backing() {
        let overlay = Overlay::new();

        overlay
            .disk
            .metadata()
            .deallocate_bytes(
                0,
                CLUSTER as usize,
                true,
                true,
                overlay.backing.as_deref(),
            )
            .unwrap();
        overlay.write(4096, vec![0x11; 4096]);
        assert_eq!(overlay.backing_reads(), 0);

        let mut cluster0 = vec![0; CLUSTER as usize];
        cluster0[4096..8192].fill(0x11);
        assert_eq!(overlay.read_cluster(0), cluster0);
        assert_eq!(overlay.backing_reads(), 0);
    }

    #[test]
    fn backing_data_is_dropped_if_the_cluster_is_allocated_meanwhile() {
        let overlay = Overlay::new();

        // Another queue writes the whole cluster while the backing file is
        // read.
        let metadata = Arc::clone(&overlay.disk.metadata);
        overlay.during_next_backing_read(move || {
            assert!(
                !metadata.is_locked(),
                "the backing file must be read without the metadata lock"
            );
            metadata
                .write_cluster(0, None, &[0x77; CLUSTER as usize])
                .unwrap();
        });
        overlay.write(4096, vec![0x11; 4096]);
        assert_eq!(overlay.backing_reads(), 1);

        let mut cluster0 = vec![0x77; CLUSTER as usize];
        cluster0[4096..8192].fill(0x11);
        assert_eq!(overlay.read_cluster(0), cluster0);
    }

    #[test]
    fn backing_data_is_dropped_if_the_cluster_is_zeroed_meanwhile() {
        let overlay = Overlay::new();

        // Another queue zeroes the whole cluster while the backing file is
        // read.
        let metadata = Arc::clone(&overlay.disk.metadata);
        let backing = overlay.backing.clone();
        overlay.during_next_backing_read(move || {
            assert!(
                !metadata.is_locked(),
                "the backing file must be read without the metadata lock"
            );
            metadata
                .deallocate_bytes(
                    0,
                    CLUSTER as usize,
                    true,
                    true,
                    backing.as_deref(),
                )
                .unwrap();
        });
        overlay.write(4096, vec![0x11; 4096]);
        assert_eq!(overlay.backing_reads(), 1);

        let mut cluster0 = vec![0; CLUSTER as usize];
        cluster0[4096..8192].fill(0x11);
        assert_eq!(overlay.read_cluster(0), cluster0);
        assert_eq!(overlay.backing_reads(), 1);
    }
}
