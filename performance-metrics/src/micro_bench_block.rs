// Copyright 2026 The Cloud Hypervisor Authors. All rights reserved.
//
// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// SPDX-License-Identifier: Apache-2.0

//! In process micro benchmarks for block layer internals.
//!
//! These run without booting a VM and measure hot path operations
//! (e.g. AIO completion draining) at the syscall level.

use std::time::Instant;

use block::async_io::AsyncIoOperation;
use block::disk_file::AsyncDiskFile;
use block::formats::raw::RawBackend;
use block::formats::raw::RawDisk;

use crate::PerformanceTestControl;
use crate::util::BLOCK_SIZE;
use crate::util::L2_ENTRIES_PER_TABLE;
use crate::util::QCOW_CLUSTER_SIZE;
use crate::util::deterministic_permutation;
use crate::util::drain_async_completions;
use crate::util::drain_completions;
use crate::util::submit_reads;
use crate::util::submit_writes;
use crate::util::{self};

/// Submit num_ops AIO writes, wait for them all to land, then time
/// how long it takes to drain every completion via next_completed_request().
///
/// Returns the drain wall clock time in seconds.
pub(crate) fn micro_bench_aio_drain(control: &PerformanceTestControl) -> f64 {
    let num_ops = control.num_ops.expect("num_ops required") as usize;
    let tmp = util::sized_tempfile(num_ops);
    let disk = RawDisk::new(
        tmp.as_file().try_clone().unwrap(),
        RawBackend::Aio,
        false,
    );
    let mut aio = disk
        .create_async_io(num_ops as u32)
        .expect("failed to create AIO context");

    let mem = util::guest_memory_buffer(BLOCK_SIZE as usize);
    util::fill_guest_memory(&mem, BLOCK_SIZE as usize, 0xA5);

    // Submit all writes.
    for i in 0..num_ops {
        let target = util::guest_memory_target(&mem, BLOCK_SIZE as usize);
        aio.write_from_memory(
            (i as u64 * BLOCK_SIZE) as libc::off_t,
            target,
            i as u64,
        )
        .expect("write_from_memory failed");
    }

    // Wait until the eventfd signals that completions are available.
    util::wait_for_eventfd(aio.notifier());

    // Drain all completions and measure.
    let start = Instant::now();
    let mut drained = 0usize;
    while drained < num_ops {
        if aio.next_completed_request().is_some() {
            drained += 1;
        }
    }
    start.elapsed().as_secs_f64()
}

/// Read num_ops clusters from a prepopulated qcow2 image through the
/// QcowSync async_io path and time the total read wall clock.
///
/// This exercises the hot read path: L2 lookup via map_clusters_for_read,
/// pread64 for allocated data, and iovec scatter.
///
/// Returns the total read wall clock time in seconds.
pub(crate) fn micro_bench_qcow_read(control: &PerformanceTestControl) -> f64 {
    let num_ops = control.num_ops.expect("num_ops required") as usize;
    let (_tmp, disk) = util::qcow_tempfile(num_ops);
    let mut async_io = disk.create_async_io(1).expect("create_async_io failed");
    let mem = util::guest_memory_buffer(QCOW_CLUSTER_SIZE as usize);

    let start = Instant::now();
    submit_reads(
        async_io.as_mut(),
        &mem,
        num_ops,
        QCOW_CLUSTER_SIZE,
        QCOW_CLUSTER_SIZE as usize,
    );
    let elapsed = start.elapsed().as_secs_f64();

    // Drain completions so Drop is clean.
    drain_completions(async_io.as_mut(), num_ops);

    elapsed
}

/// Read num_ops clusters from a prepopulated qcow2 image in random order.
///
/// Unlike micro_bench_qcow_read which reads sequentially, this shuffles
/// the cluster indices to exercise L2 cache miss and eviction behaviour
/// under random access patterns.
///
/// Returns the total read wall clock time in seconds.
pub(crate) fn micro_bench_qcow_random_read(
    control: &PerformanceTestControl,
) -> f64 {
    let num_ops = control.num_ops.expect("num_ops required") as usize;
    let (_tmp, disk) = util::qcow_tempfile(num_ops);
    let mut async_io = disk.create_async_io(1).expect("create_async_io failed");

    let indices = deterministic_permutation(num_ops);
    let mem = util::guest_memory_buffer(QCOW_CLUSTER_SIZE as usize);

    let start = Instant::now();
    for (seq, &cluster_idx) in indices.iter().enumerate() {
        let target =
            util::guest_memory_target(&mem, QCOW_CLUSTER_SIZE as usize);
        async_io
            .read_to_memory(
                (cluster_idx as u64 * QCOW_CLUSTER_SIZE) as libc::off_t,
                target,
                seq as u64,
            )
            .expect("read_to_memory failed");
    }
    let elapsed = start.elapsed().as_secs_f64();

    drain_completions(async_io.as_mut(), num_ops);

    elapsed
}

/// Write num_ops clusters into an empty qcow2 image through the
/// QcowSync async_io path and time the total write wall clock.
///
/// This exercises the write allocation path: map_cluster_for_write
/// allocates a new cluster and bumps refcounts, then pwrite_all writes
/// the data.
///
/// Returns the total write wall clock time in seconds.
pub(crate) fn micro_bench_qcow_write(control: &PerformanceTestControl) -> f64 {
    let num_ops = control.num_ops.expect("num_ops required") as usize;
    let (_tmp, disk) = util::empty_qcow_tempfile(num_ops);
    let mut async_io = disk.create_async_io(1).expect("create_async_io failed");
    let mem = util::guest_memory_buffer(QCOW_CLUSTER_SIZE as usize);
    util::fill_guest_memory(&mem, QCOW_CLUSTER_SIZE as usize, 0xA5);

    let start = Instant::now();
    submit_writes(
        async_io.as_mut(),
        &mem,
        num_ops,
        QCOW_CLUSTER_SIZE,
        QCOW_CLUSTER_SIZE as usize,
    );
    let elapsed = start.elapsed().as_secs_f64();

    // Drain completions so Drop is clean.
    drain_completions(async_io.as_mut(), num_ops);

    elapsed
}

/// Punch holes for num_ops clusters in a prepopulated qcow2 image through
/// the QcowSync async_io path and time the total punch_hole wall clock.
///
/// This exercises the discard path: deallocate_bytes decrements refcounts,
/// frees clusters and issues fallocate punch_hole on the host file.
///
/// Returns the total punch_hole wall clock time in seconds.
pub(crate) fn micro_bench_qcow_punch_hole(
    control: &PerformanceTestControl,
) -> f64 {
    let num_ops = control.num_ops.expect("num_ops required") as usize;
    let (_tmp, disk) = util::qcow_tempfile(num_ops);
    let mut async_io = disk.create_async_io(1).expect("create_async_io failed");

    let start = Instant::now();
    for i in 0..num_ops {
        async_io
            .punch_hole(
                i as u64 * QCOW_CLUSTER_SIZE,
                QCOW_CLUSTER_SIZE,
                i as u64,
            )
            .expect("punch_hole failed");
    }
    let elapsed = start.elapsed().as_secs_f64();

    // Drain completions so Drop is clean.
    drain_completions(async_io.as_mut(), num_ops);

    elapsed
}

/// Write num_ops clusters into an empty qcow2 image to dirty L2 and
/// refcount metadata, then time a single fsync that flushes all dirty
/// tables to disk.
///
/// This isolates the metadata flush cost which scales with the number
/// of dirty L2 table entries and refcount blocks.
///
/// Returns the fsync wall clock time in seconds.
pub(crate) fn micro_bench_qcow_fsync(control: &PerformanceTestControl) -> f64 {
    let num_ops = control.num_ops.expect("num_ops required") as usize;
    let (_tmp, disk) = util::empty_qcow_tempfile(num_ops);
    let mut async_io = disk.create_async_io(1).expect("create_async_io failed");
    let mem = util::guest_memory_buffer(QCOW_CLUSTER_SIZE as usize);
    util::fill_guest_memory(&mem, QCOW_CLUSTER_SIZE as usize, 0xA5);

    // Write num_ops clusters to dirty L2 and refcount metadata.
    submit_writes(
        async_io.as_mut(),
        &mem,
        num_ops,
        QCOW_CLUSTER_SIZE,
        QCOW_CLUSTER_SIZE as usize,
    );
    // Drain write completions.
    drain_completions(async_io.as_mut(), num_ops);

    // Time the flush.
    let start = Instant::now();
    async_io.fsync(Some(num_ops as u64)).expect("fsync failed");
    let elapsed = start.elapsed().as_secs_f64();

    drain_completions(async_io.as_mut(), 1);

    elapsed
}

/// Read num_ops clusters from a QCOW2 overlay whose data lives entirely
/// in a raw backing file.
///
/// This exercises the backing file read path: L2 lookup finds no
/// allocated cluster and falls through to the backing file for every
/// read.
///
/// Returns the total read wall clock time in seconds.
pub(crate) fn micro_bench_qcow_backing_read(
    control: &PerformanceTestControl,
) -> f64 {
    let num_ops = control.num_ops.expect("num_ops required") as usize;
    let (_backing, _overlay, disk) = util::qcow_overlay_tempfile(num_ops);
    let mut async_io = disk.create_async_io(1).expect("create_async_io failed");
    let mem = util::guest_memory_buffer(QCOW_CLUSTER_SIZE as usize);

    let start = Instant::now();
    submit_reads(
        async_io.as_mut(),
        &mem,
        num_ops,
        QCOW_CLUSTER_SIZE,
        QCOW_CLUSTER_SIZE as usize,
    );
    let elapsed = start.elapsed().as_secs_f64();

    drain_completions(async_io.as_mut(), num_ops);

    elapsed
}

/// Write num_ops clusters into a QCOW2 overlay backed by a raw file.
///
/// Each write triggers copy-on-write: the overlay must allocate a new
/// cluster, update L2 and refcount tables, then write the data.  This
/// measures the COW allocation overhead compared to writing into an
/// empty image (no backing read needed since we overwrite the full
/// cluster).
///
/// Returns the total write wall clock time in seconds.
pub(crate) fn micro_bench_qcow_cow_write(
    control: &PerformanceTestControl,
) -> f64 {
    let num_ops = control.num_ops.expect("num_ops required") as usize;
    let (_backing, _overlay, disk) = util::qcow_overlay_tempfile(num_ops);
    let mut async_io = disk.create_async_io(1).expect("create_async_io failed");
    let mem = util::guest_memory_buffer(QCOW_CLUSTER_SIZE as usize);
    util::fill_guest_memory(&mem, QCOW_CLUSTER_SIZE as usize, 0xBB);

    let start = Instant::now();
    submit_writes(
        async_io.as_mut(),
        &mem,
        num_ops,
        QCOW_CLUSTER_SIZE,
        QCOW_CLUSTER_SIZE as usize,
    );
    let elapsed = start.elapsed().as_secs_f64();

    drain_completions(async_io.as_mut(), num_ops);

    elapsed
}

/// Read num_ops clusters from a zlib compressed QCOW2 image.
///
/// Every cluster is stored compressed, so each read triggers
/// decompression.  This isolates the decompression overhead from
/// the normal allocated-cluster read path.
///
/// Returns the total read wall clock time in seconds.
pub(crate) fn micro_bench_qcow_compressed_read(
    control: &PerformanceTestControl,
) -> f64 {
    let num_ops = control.num_ops.expect("num_ops required") as usize;
    let (_tmp, disk) = util::compressed_qcow_tempfile(num_ops);
    let mut async_io = disk.create_async_io(1).expect("create_async_io failed");
    let mem = util::guest_memory_buffer(QCOW_CLUSTER_SIZE as usize);

    let start = Instant::now();
    submit_reads(
        async_io.as_mut(),
        &mem,
        num_ops,
        QCOW_CLUSTER_SIZE,
        QCOW_CLUSTER_SIZE as usize,
    );
    let elapsed = start.elapsed().as_secs_f64();

    drain_completions(async_io.as_mut(), num_ops);

    elapsed
}

/// Issue large multicluster reads from a prepopulated QCOW2 image.
///
/// Each read call spans `CLUSTERS_PER_READ` contiguous clusters
/// (8 x 64 KiB = 512 KiB).  This exercises the mapping coalesce path
/// where multiple L2 entries are merged into fewer host I/O operations.
/// `num_ops` is the total number of clusters; reads are issued in
/// chunks of CLUSTERS_PER_READ.
///
/// Returns the total read wall clock time in seconds.
pub(crate) fn micro_bench_qcow_multi_cluster_read(
    control: &PerformanceTestControl,
) -> f64 {
    const CLUSTERS_PER_READ: usize = 8;

    let num_ops = control.num_ops.expect("num_ops required") as usize;
    let (_tmp, disk) = util::qcow_tempfile(num_ops);
    let mut async_io = disk.create_async_io(1).expect("create_async_io failed");

    let read_size = CLUSTERS_PER_READ * QCOW_CLUSTER_SIZE as usize;

    let num_reads = num_ops / CLUSTERS_PER_READ;
    let mem = util::guest_memory_buffer(read_size);
    let start = Instant::now();
    submit_reads(
        async_io.as_mut(),
        &mem,
        num_reads,
        read_size as u64,
        read_size,
    );
    let elapsed = start.elapsed().as_secs_f64();

    drain_completions(async_io.as_mut(), num_reads);

    elapsed
}

/// Read one cluster from each of num_ops distinct L2 tables in a
/// sparsely allocated QCOW2 image.
///
/// The clusters are spaced L2_ENTRIES_PER_TABLE apart so every read
/// touches a different L2 table.  With num_ops exceeding the L2 cache
/// capacity (100 entries), this forces eviction on nearly every read
/// and measures the cold L2 cache miss overhead.
///
/// Returns the total read wall clock time in seconds.
pub(crate) fn micro_bench_qcow_l2_cache_miss(
    control: &PerformanceTestControl,
) -> f64 {
    let num_ops = control.num_ops.expect("num_ops required") as usize;
    let (_tmp, disk) = util::sparse_qcow_tempfile(num_ops);
    let mut async_io = disk.create_async_io(1).expect("create_async_io failed");
    let mem = util::guest_memory_buffer(QCOW_CLUSTER_SIZE as usize);

    let stride = L2_ENTRIES_PER_TABLE as u64 * QCOW_CLUSTER_SIZE;
    let start = Instant::now();
    submit_reads(
        async_io.as_mut(),
        &mem,
        num_ops,
        stride,
        QCOW_CLUSTER_SIZE as usize,
    );
    let elapsed = start.elapsed().as_secs_f64();

    drain_completions(async_io.as_mut(), num_ops);

    elapsed
}

/// Read num_ops clusters from a prepopulated qcow2 image through the
/// QcowAsync io_uring path and time the total wall clock.
///
/// Unlike micro_bench_qcow_read which uses the synchronous backend,
/// this uses the io_uring backend where single allocated cluster reads go
/// through io_uring for true asynchronous completion.
///
/// Returns the total read wall clock time in seconds.
pub(crate) fn micro_bench_qcow_async_read(
    control: &PerformanceTestControl,
) -> f64 {
    let num_ops = control.num_ops.expect("num_ops required") as usize;
    let (_tmp, disk) = util::qcow_async_tempfile(num_ops);
    let mut async_io = disk
        .create_async_io(num_ops as u32)
        .expect("create_async_io failed");
    let mem = util::guest_memory_buffer(QCOW_CLUSTER_SIZE as usize);

    let start = Instant::now();
    submit_reads(
        async_io.as_mut(),
        &mem,
        num_ops,
        QCOW_CLUSTER_SIZE,
        QCOW_CLUSTER_SIZE as usize,
    );

    // Drain all io_uring completions before stopping the clock.
    drain_async_completions(async_io.as_mut(), num_ops);
    start.elapsed().as_secs_f64()
}

/// Measure QCOW2 batch read submission via io_uring.
///
/// Builds a batch of `num_ops` read requests and submits them all at once
/// through `submit_batch_requests`, which packs multiple SQEs into a single
/// io_uring submission. Returns the total wall clock time in seconds.
pub(crate) fn micro_bench_qcow_batch_read(
    control: &PerformanceTestControl,
) -> f64 {
    let num_ops = control.num_ops.expect("num_ops required") as usize;
    let (_tmp, disk) = util::qcow_async_tempfile(num_ops);
    let mut async_io = disk
        .create_async_io(num_ops as u32)
        .expect("create_async_io failed");
    let mem = util::guest_memory_buffer(QCOW_CLUSTER_SIZE as usize);

    let batch: Vec<AsyncIoOperation> = (0..num_ops)
        .map(|i| {
            AsyncIoOperation::read_to_memory(
                (i as u64 * QCOW_CLUSTER_SIZE) as libc::off_t,
                util::guest_memory_target(&mem, QCOW_CLUSTER_SIZE as usize),
                i as u64,
            )
        })
        .collect();

    let start = Instant::now();
    async_io
        .submit_batch_requests(batch)
        .expect("submit_batch_requests failed");

    // Drain all io_uring completions before stopping the clock.
    drain_async_completions(async_io.as_mut(), num_ops);
    start.elapsed().as_secs_f64()
}

/// Read num_ops clusters from a prepopulated QCOW2 image in random order
/// through the QcowAsync io_uring path.
///
/// Returns the total read wall clock time in seconds.
pub(crate) fn micro_bench_qcow_async_random_read(
    control: &PerformanceTestControl,
) -> f64 {
    let num_ops = control.num_ops.expect("num_ops required") as usize;
    let (_tmp, disk) = util::qcow_async_tempfile(num_ops);
    let mut async_io = disk
        .create_async_io(num_ops as u32)
        .expect("create_async_io failed");

    let indices = deterministic_permutation(num_ops);
    let mem = util::guest_memory_buffer(QCOW_CLUSTER_SIZE as usize);

    let start = Instant::now();
    for (seq, &cluster_idx) in indices.iter().enumerate() {
        let target =
            util::guest_memory_target(&mem, QCOW_CLUSTER_SIZE as usize);
        async_io
            .read_to_memory(
                (cluster_idx as u64 * QCOW_CLUSTER_SIZE) as libc::off_t,
                target,
                seq as u64,
            )
            .expect("read_to_memory failed");
    }

    drain_async_completions(async_io.as_mut(), num_ops);
    start.elapsed().as_secs_f64()
}

/// Issue large multi-cluster reads from a prepopulated QCOW2 image
/// through the QcowAsync io_uring path.
///
/// Each read spans 8 contiguous clusters (512 KiB). With coalesced
/// mappings, this can hit the io_uring fast path for a single Readv.
///
/// Returns the total read wall clock time in seconds.
pub(crate) fn micro_bench_qcow_async_multi_cluster_read(
    control: &PerformanceTestControl,
) -> f64 {
    const CLUSTERS_PER_READ: usize = 8;

    let num_ops = control.num_ops.expect("num_ops required") as usize;
    let (_tmp, disk) = util::qcow_async_tempfile(num_ops);
    let mut async_io = disk
        .create_async_io(num_ops as u32)
        .expect("create_async_io failed");

    let read_size = CLUSTERS_PER_READ * QCOW_CLUSTER_SIZE as usize;

    let num_reads = num_ops / CLUSTERS_PER_READ;
    let mem = util::guest_memory_buffer(read_size);
    let start = Instant::now();
    submit_reads(
        async_io.as_mut(),
        &mem,
        num_reads,
        read_size as u64,
        read_size,
    );

    drain_async_completions(async_io.as_mut(), num_reads);
    start.elapsed().as_secs_f64()
}

/// Read num_ops clusters from a QCOW2 overlay backed by a raw file
/// through the QcowAsync io_uring path.
///
/// All reads fall through to the backing file (sync fallback in
/// QcowAsync since the mapping is not a single allocated cluster).
///
/// Returns the total read wall clock time in seconds.
pub(crate) fn micro_bench_qcow_async_backing_read(
    control: &PerformanceTestControl,
) -> f64 {
    let num_ops = control.num_ops.expect("num_ops required") as usize;
    let (_backing, _overlay, disk) = util::qcow_async_overlay_tempfile(num_ops);
    let mut async_io = disk
        .create_async_io(num_ops as u32)
        .expect("create_async_io failed");
    let mem = util::guest_memory_buffer(QCOW_CLUSTER_SIZE as usize);

    let start = Instant::now();
    submit_reads(
        async_io.as_mut(),
        &mem,
        num_ops,
        QCOW_CLUSTER_SIZE,
        QCOW_CLUSTER_SIZE as usize,
    );

    drain_async_completions(async_io.as_mut(), num_ops);
    start.elapsed().as_secs_f64()
}

/// Compressed clusters take the sync fallback in QcowAsync since they
/// require decompression. This measures decompression overhead through
/// the async code path.
///
/// Returns the total read wall clock time in seconds.
pub(crate) fn micro_bench_qcow_async_compressed_read(
    control: &PerformanceTestControl,
) -> f64 {
    let num_ops = control.num_ops.expect("num_ops required") as usize;
    let (_tmp, disk) = util::compressed_qcow_async_tempfile(num_ops);
    let mut async_io = disk
        .create_async_io(num_ops as u32)
        .expect("create_async_io failed");
    let mem = util::guest_memory_buffer(QCOW_CLUSTER_SIZE as usize);

    let start = Instant::now();
    submit_reads(
        async_io.as_mut(),
        &mem,
        num_ops,
        QCOW_CLUSTER_SIZE,
        QCOW_CLUSTER_SIZE as usize,
    );

    drain_async_completions(async_io.as_mut(), num_ops);
    start.elapsed().as_secs_f64()
}

/// Write num_ops clusters into an empty QCOW2 image through the
/// QcowAsync io_uring path.
///
/// Writes in QcowAsync are synchronous (COW metadata allocation must
/// complete before the host offset is known), so this measures the
/// write path overhead through the async code path.
///
/// Returns the total write wall clock time in seconds.
pub(crate) fn micro_bench_qcow_async_write(
    control: &PerformanceTestControl,
) -> f64 {
    let num_ops = control.num_ops.expect("num_ops required") as usize;
    let (_tmp, disk) = util::empty_qcow_async_tempfile(num_ops);
    let mut async_io = disk
        .create_async_io(num_ops as u32)
        .expect("create_async_io failed");
    let mem = util::guest_memory_buffer(QCOW_CLUSTER_SIZE as usize);
    util::fill_guest_memory(&mem, QCOW_CLUSTER_SIZE as usize, 0xA5);

    let start = Instant::now();
    submit_writes(
        async_io.as_mut(),
        &mem,
        num_ops,
        QCOW_CLUSTER_SIZE,
        QCOW_CLUSTER_SIZE as usize,
    );

    drain_async_completions(async_io.as_mut(), num_ops);
    start.elapsed().as_secs_f64()
}

/// Read one cluster from each of num_ops distinct L2 tables in a sparse
/// QCOW2 image through the QcowAsync io_uring path.
///
/// Returns the total read wall clock time in seconds.
pub(crate) fn micro_bench_qcow_async_l2_cache_miss(
    control: &PerformanceTestControl,
) -> f64 {
    let num_ops = control.num_ops.expect("num_ops required") as usize;
    let (_tmp, disk) = util::sparse_qcow_async_tempfile(num_ops);
    let mut async_io = disk
        .create_async_io(num_ops as u32)
        .expect("create_async_io failed");
    let mem = util::guest_memory_buffer(QCOW_CLUSTER_SIZE as usize);

    let stride = L2_ENTRIES_PER_TABLE as u64 * QCOW_CLUSTER_SIZE;
    let start = Instant::now();
    submit_reads(
        async_io.as_mut(),
        &mem,
        num_ops,
        stride,
        QCOW_CLUSTER_SIZE as usize,
    );

    drain_async_completions(async_io.as_mut(), num_ops);
    start.elapsed().as_secs_f64()
}

/// Measure QCOW2 batch write submission via io_uring.
///
/// Builds a batch of num_ops write requests and submits them all at once
/// through submit_batch_requests. Writes in QcowAsync are synchronous
/// (COW path), so this measures whether batching reduces per-request
/// overhead compared to individual write calls.
///
/// Returns the total wall clock time in seconds.
pub(crate) fn micro_bench_qcow_batch_write(
    control: &PerformanceTestControl,
) -> f64 {
    let num_ops = control.num_ops.expect("num_ops required") as usize;
    let (_tmp, disk) = util::empty_qcow_async_tempfile(num_ops);
    let mut async_io = disk
        .create_async_io(num_ops as u32)
        .expect("create_async_io failed");
    let mem = util::guest_memory_buffer(QCOW_CLUSTER_SIZE as usize);
    util::fill_guest_memory(&mem, QCOW_CLUSTER_SIZE as usize, 0xA5);

    let batch: Vec<AsyncIoOperation> = (0..num_ops)
        .map(|i| {
            AsyncIoOperation::write_from_memory(
                (i as u64 * QCOW_CLUSTER_SIZE) as libc::off_t,
                util::guest_memory_target(&mem, QCOW_CLUSTER_SIZE as usize),
                i as u64,
            )
        })
        .collect();

    let start = Instant::now();
    async_io
        .submit_batch_requests(batch)
        .expect("submit_batch_requests failed");

    drain_async_completions(async_io.as_mut(), num_ops);
    start.elapsed().as_secs_f64()
}
