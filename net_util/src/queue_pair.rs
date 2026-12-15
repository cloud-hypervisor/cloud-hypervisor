// Copyright (c) 2020 Intel Corporation. All rights reserved.
//
// SPDX-License-Identifier: Apache-2.0 AND BSD-3-Clause

use std::collections::VecDeque;
use std::io;
use std::mem::offset_of;
use std::num::Wrapping;
use std::os::unix::io::{AsRawFd, RawFd};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering, fence};

use log::{debug, error, info};
use rate_limiter::{RateLimiter, TokenType};
use smallvec::SmallVec;
use thiserror::Error;
use virtio_bindings::virtio_net::{
    VIRTIO_NET_F_CSUM, VIRTIO_NET_F_HOST_ECN, VIRTIO_NET_F_HOST_TSO4, VIRTIO_NET_F_HOST_TSO6,
    VIRTIO_NET_F_HOST_UFO, VIRTIO_NET_F_HOST_USO, VIRTIO_NET_F_MRG_RXBUF,
    VIRTIO_NET_HDR_F_NEEDS_CSUM, VIRTIO_NET_HDR_GSO_ECN, VIRTIO_NET_HDR_GSO_NONE,
    VIRTIO_NET_HDR_GSO_TCPV4, VIRTIO_NET_HDR_GSO_TCPV6, VIRTIO_NET_HDR_GSO_UDP,
    VIRTIO_NET_HDR_GSO_UDP_L4, virtio_net_hdr_v1,
};
use virtio_queue::{DescriptorChain, Queue, QueueOwnedT, QueueT};
use vm_memory::bitmap::Bitmap;
use vm_memory::{Address, Bytes, GuestAddress, GuestMemoryBackend};
use vm_virtio::{AccessPlatform, AccessType, Translatable};

use super::{Tap, register_listener, unregister_listener, vnet_hdr_len};

/// Linux sets MAX_SKB_FRAGS + 2 descriptors per RX chain when guest offloads
/// are on and mergeable RX buffers are off [0, 1, 2], and at most
/// MAX_SKB_FRAGS + 2 per TX chain [3].
///
/// [0]: https://elixir.bootlin.com/linux/v7.2/source/include/linux/skbuff.h#L354
/// [1]: https://elixir.bootlin.com/linux/v7.2/source/drivers/net/virtio_net.c#L6695
/// [2]: https://elixir.bootlin.com/linux/v7.2/source/drivers/net/virtio_net.c#L2647
/// [3]: https://elixir.bootlin.com/linux/v7.2/source/drivers/net/virtio_net.c#L3316
const CHAIN_INLINE_DESCS: usize = 19;

/// Room for the largest frame the tap can deliver: the virtio-net header,
/// Ethernet and VLAN headers, and a 64 KiB GSO packet. With mergeable RX
/// buffers, Linux sizes its buffers so that a full ring holds this much [0].
///
/// [0]: https://elixir.bootlin.com/linux/v7.2/source/drivers/net/virtio_net.c#L6413
const MRG_RXBUF_FRAME_ROOM: usize = size_of::<virtio_net_hdr_v1>() + 14 + 4 + 65535;

/// Smallest RX queue for which the device waits until the available buffers
/// can hold the largest frame. Reading into fewer buffers drops a large
/// frame that does not fit, but waiting stalls a driver that refills only
/// once enough buffers are used. Linux refills once more than
/// min(NAPI budget, size) / 2 are used [0], 32 by default, so from 256
/// entries the rest hold the largest frame.
///
/// [0]: https://elixir.bootlin.com/linux/v7.2/source/drivers/net/virtio_net.c#L2930
const MRG_RXBUF_WAIT_QUEUE_SIZE: usize = 256;

type Iovecs = SmallVec<[libc::iovec; CHAIN_INLINE_DESCS]>;

/// Resolves guest ranges to host iovecs for readv()/writev(). The pointers
/// stay valid as long as `mem` is mapped.
fn guest_ranges_to_iovecs<M: GuestMemoryBackend>(
    guest_ranges: &[(GuestAddress, usize)],
    mem: &M,
) -> Result<Iovecs, NetQueuePairError> {
    guest_ranges
        .iter()
        .map(|(addr, len)| {
            let buf = mem
                .get_slice(*addr, *len)
                .map_err(NetQueuePairError::GuestMemory)?;
            assert!(buf.len() >= *len);
            let buf = buf.ptr_guard_mut();

            Ok(libc::iovec {
                iov_base: buf.as_ptr().cast(),
                iov_len: *len,
            })
        })
        .collect()
}

/// Parses an RX chain into translated guest ranges. The chain must be
/// device-writable and hold at least the virtio-net header.
fn rx_chain_ranges<M, A>(
    desc_chain: &mut DescriptorChain<&M>,
    access_platform: Option<&dyn AccessPlatform>,
) -> Result<SmallVec<A>, NetQueuePairError>
where
    M: GuestMemoryBackend,
    A: smallvec::Array<Item = (GuestAddress, usize)>,
{
    let mut guest_ranges = SmallVec::new();
    let mut next_desc = Some(
        desc_chain
            .next()
            .ok_or(NetQueuePairError::DescriptorChainTooShort)?,
    );

    while let Some(desc) = next_desc {
        if !desc.is_write_only() || desc.len() == 0 {
            error!(
                "Invalid descriptor chain: address = 0x{:x} length = {} write_only = {}",
                desc.addr().0,
                desc.len(),
                desc.is_write_only()
            );
            return Err(NetQueuePairError::DescriptorChainInvalid);
        }
        let desc_addr = desc
            .addr()
            .translate_gva(access_platform, desc.len() as usize, AccessType::Write)
            .map_err(|e| NetQueuePairError::GuestMemory(vm_memory::GuestMemoryError::IOError(e)))?;
        guest_ranges.push((desc_addr, desc.len() as usize));
        next_desc = desc_chain.next();
    }

    if guest_ranges.iter().map(|(_, len)| *len).sum::<usize>() < vnet_hdr_len() {
        return Err(NetQueuePairError::DescriptorInvalidHeader);
    }

    Ok(guest_ranges)
}

/// readv() bypasses the dirty bitmap, so mark the first `len` bytes of the
/// guest ranges dirty manually.
fn mark_rx_dirty<M: GuestMemoryBackend>(
    mem: &M,
    guest_ranges: &[(GuestAddress, usize)],
    mut len: usize,
) {
    for (addr, range_len) in guest_ranges {
        if len == 0 {
            break;
        }
        let n = len.min(*range_len);
        if let Ok(buf) = mem.get_slice(*addr, n) {
            buf.bitmap().mark_dirty(0, n);
        }
        len -= n;
    }
}

/// Writes num_buffers into the virtio-net header at the start of the guest
/// ranges. The field can straddle descriptors.
fn write_num_buffers<M: GuestMemoryBackend>(
    mem: &M,
    guest_ranges: &[(GuestAddress, usize)],
    num_buffers: u16,
) -> Result<(), vm_memory::GuestMemoryError> {
    let num_buffers = num_buffers.to_le_bytes();
    let mut remaining = num_buffers.as_slice();
    let mut offset = offset_of!(virtio_net_hdr_v1, num_buffers);
    for (addr, range_len) in guest_ranges {
        if offset >= *range_len {
            offset -= *range_len;
            continue;
        }
        let copied = remaining.len().min(*range_len - offset);
        mem.write_slice(&remaining[..copied], GuestAddress(addr.0 + offset as u64))?;
        remaining = &remaining[copied..];
        if remaining.is_empty() {
            break;
        }
        offset = 0;
    }
    Ok(())
}

#[derive(Clone)]
pub struct TxVirtio {
    pub counter_bytes: Wrapping<u64>,
    pub counter_frames: Wrapping<u64>,
    acked_features: u64,
}

impl TxVirtio {
    /// Create a TX queue that only accepts the offloads in `acked_features`.
    pub fn new(acked_features: u64) -> Self {
        TxVirtio {
            counter_bytes: Wrapping(0),
            counter_frames: Wrapping(0),
            acked_features,
        }
    }

    pub fn set_acked_features(&mut self, acked_features: u64) {
        self.acked_features = acked_features;
    }

    fn tx_is_header_valid(
        header: &[u8; size_of::<virtio_net_hdr_v1>()],
        header_len: usize,
        acked_features: u64,
    ) -> bool {
        let acked = |feature: u32| acked_features & (1 << feature) != 0;
        let flags = u32::from(header[0]);
        let gso_type = u32::from(header[1]);

        // The tap does not know which offloads were negotiated and accepts
        // any segmentation type, so only allow the negotiated ones.
        let gso_acked = match gso_type & !VIRTIO_NET_HDR_GSO_ECN {
            VIRTIO_NET_HDR_GSO_NONE => true,
            VIRTIO_NET_HDR_GSO_TCPV4 => acked(VIRTIO_NET_F_HOST_TSO4),
            VIRTIO_NET_HDR_GSO_TCPV6 => acked(VIRTIO_NET_F_HOST_TSO6),
            VIRTIO_NET_HDR_GSO_UDP => acked(VIRTIO_NET_F_HOST_UFO),
            VIRTIO_NET_HDR_GSO_UDP_L4 => acked(VIRTIO_NET_F_HOST_USO),
            _ => false,
        };
        let ecn_acked = gso_type & VIRTIO_NET_HDR_GSO_ECN == 0 || acked(VIRTIO_NET_F_HOST_ECN);

        // Segmentation offloads also require checksum offload support.
        header_len == header.len()
            && gso_acked
            && ecn_acked
            && (acked(VIRTIO_NET_F_CSUM)
                || (flags & VIRTIO_NET_HDR_F_NEEDS_CSUM == 0
                    && gso_type == VIRTIO_NET_HDR_GSO_NONE))
    }

    pub fn process_desc_chain<M: GuestMemoryBackend>(
        &mut self,
        mem: &M,
        tap: &Tap,
        queue: &mut Queue,
        rate_limiter: &mut Option<RateLimiter>,
        access_platform: Option<&dyn AccessPlatform>,
    ) -> Result<bool, NetQueuePairError> {
        let mut retry_write = false;
        let mut rate_limit_reached = false;

        loop {
            let mut iter = queue
                .iter(mem)
                .map_err(NetQueuePairError::QueueIteratorFailed)?;
            let Some(mut desc_chain) = iter.next() else {
                break;
            };
            if rate_limit_reached {
                queue.go_to_previous_position();
                break;
            }

            let mut next_desc = desc_chain.next();

            let mut header = [0u8; size_of::<virtio_net_hdr_v1>()];
            let mut header_len = 0;
            // Parse the descriptor chain into iovecs. On error, the offending
            // head descriptor is still added to the used ring with len 0
            // below, so the guest does not see a descriptor leak.
            let parse_result: Result<Iovecs, NetQueuePairError> = (|| {
                let mut guest_ranges: SmallVec<[(GuestAddress, usize); CHAIN_INLINE_DESCS]> =
                    SmallVec::new();
                while let Some(desc) = next_desc {
                    if desc.is_write_only() || desc.len() == 0 {
                        error!(
                            "Invalid descriptor chain: address = 0x{:x} length = {} write_only = {}",
                            desc.addr().0,
                            desc.len(),
                            desc.is_write_only()
                        );
                        return Err(NetQueuePairError::DescriptorChainInvalid);
                    }
                    let desc_addr = desc
                        .addr()
                        .translate_gva(access_platform, desc.len() as usize, AccessType::Read)
                        .map_err(|e| {
                            NetQueuePairError::GuestMemory(vm_memory::GuestMemoryError::IOError(e))
                        })?;
                    guest_ranges.push((desc_addr, desc.len() as usize));
                    next_desc = desc_chain.next();
                }
                // Copy the header out of the guest ranges because the guest
                // can modify its buffers between validation and the TAP write.
                for (addr, len) in guest_ranges.iter_mut() {
                    if header_len == header.len() {
                        break;
                    }
                    let copied = desc_chain
                        .memory()
                        .get_slice(*addr, *len)
                        .map_err(NetQueuePairError::GuestMemory)?
                        .copy_to(&mut header[header_len..]);
                    header_len += copied;
                    addr.0 += copied as u64;
                    *len -= copied;
                }
                guest_ranges.retain(|(_, len)| *len > 0);
                guest_ranges_to_iovecs(&guest_ranges, desc_chain.memory())
            })();

            let mut iovecs = match parse_result {
                Ok(iovecs) => iovecs,
                Err(e) => {
                    // Surface the bad descriptor to the guest with len 0 so the
                    // used ring stays consistent before bailing.
                    queue
                        .add_used(desc_chain.memory(), desc_chain.head_index(), 0)
                        .map_err(NetQueuePairError::QueueAddUsed)?;
                    return Err(e);
                }
            };

            if Self::tx_is_header_valid(&header, header_len, self.acked_features) {
                iovecs.insert(
                    0,
                    libc::iovec {
                        iov_base: header.as_mut_ptr().cast(),
                        iov_len: header.len(),
                    },
                );
            } else {
                // Do not send invalid guest packets to TAP.
                debug!("Dropping TX packets due to invalid header");
                iovecs.clear();
            }

            let bytes_sent = if iovecs.is_empty() {
                0
            } else {
                // SAFETY: The iovecs refer to checked guest memory ranges and
                // the private header. All remain valid for the duration of the write.
                let result = unsafe {
                    libc::writev(
                        tap.as_raw_fd() as libc::c_int,
                        iovecs.as_ptr(),
                        iovecs.len() as libc::c_int,
                    )
                };

                if result < 0 {
                    let e = io::Error::last_os_error();

                    /* EAGAIN */
                    if e.kind() == io::ErrorKind::WouldBlock {
                        queue.go_to_previous_position();
                        retry_write = true;
                        break;
                    }

                    // Like QEMU, drop the frame on any other error
                    error!("net: tx: dropping frame, failed writing to tap: {e}");
                    0
                } else if (result as usize) < vnet_hdr_len() {
                    error!("net: tx: short tap write ({result} < {})", vnet_hdr_len());
                    0
                } else {
                    self.counter_bytes += Wrapping(result as u64 - vnet_hdr_len() as u64);
                    self.counter_frames += Wrapping(1);

                    result as u64
                }
            };

            // For the sake of simplicity (similar to the RX rate limiting), we always
            // let the 'last' descriptor chain go-through even if it was over the rate
            // limit, and simply stop processing oncoming `avail_desc` if any.
            if let Some(rate_limiter) = rate_limiter {
                rate_limit_reached = !rate_limiter.consume(1, TokenType::Ops)
                    || !rate_limiter.consume(bytes_sent, TokenType::Bytes);
            }

            // TX descriptors are device-readable only; the device wrote
            // nothing back to guest memory, so per the virtio spec the used
            // length is 0.
            queue
                .add_used(desc_chain.memory(), desc_chain.head_index(), 0)
                .map_err(NetQueuePairError::QueueAddUsed)?;

            if !queue
                .enable_notification(mem)
                .map_err(NetQueuePairError::QueueEnableNotification)?
            {
                break;
            }
        }

        Ok(retry_write)
    }
}

/// Adds the chains holding one frame to the used ring and makes them visible
/// to the driver with a single used index update. Linux drops a frame whose
/// num_buffers chains are not all visible yet [0], and add_used() publishes
/// the index for every chain.
///
/// [0]: https://elixir.bootlin.com/linux/v7.2/source/drivers/net/virtio_net.c#L2424
fn add_used_frame<M: GuestMemoryBackend>(
    queue: &mut Queue,
    mem: &M,
    used: &[(u16, u32)],
) -> Result<(), NetQueuePairError> {
    let Some(((last_head, last_len), rest)) = used.split_last() else {
        return Ok(());
    };
    let next_used = Wrapping(queue.next_used());
    for (i, (head, len)) in rest.iter().enumerate() {
        let slot = (next_used + Wrapping(i as u16)).0 % queue.size();
        let elem = u64::from(*head) | (u64::from(*len) << 32);
        let addr = GuestAddress(queue.used_ring())
            .checked_add(4 + u64::from(slot) * 8)
            .ok_or(NetQueuePairError::QueueAddUsed(
                virtio_queue::Error::AddressOverflow,
            ))?;
        mem.write_obj(elem.to_le(), addr)
            .map_err(NetQueuePairError::GuestMemory)?;
    }
    queue.set_next_used((next_used + Wrapping(rest.len() as u16)).0);
    queue
        .add_used(mem, *last_head, *last_len)
        .map_err(NetQueuePairError::QueueAddUsed)
}

/// Checks VIRTIO_RING_F_EVENT_IDX against every used element added since
/// `old_used`. Queue::needs_notification() only counts add_used() calls,
/// which add_used_frame() does once per frame.
fn rx_needs_notification<M: GuestMemoryBackend>(
    queue: &Queue,
    mem: &M,
    old_used: Wrapping<u16>,
) -> Result<bool, NetQueuePairError> {
    if !queue.event_idx_enabled() {
        return Ok(true);
    }

    // Complete the used ring writes before reading used_event.
    fence(Ordering::SeqCst);
    let used_event_addr = GuestAddress(queue.avail_ring())
        .checked_add(4 + 2 * u64::from(queue.size()))
        .ok_or(NetQueuePairError::QueueNeedsNotification(
            virtio_queue::Error::AddressOverflow,
        ))?;
    let used_event = Wrapping(u16::from_le(
        mem.load(used_event_addr, Ordering::Relaxed)
            .map_err(NetQueuePairError::GuestMemory)?,
    ));
    let new_used = Wrapping(queue.next_used());

    Ok(new_used - used_event - Wrapping(1) < new_used - old_used)
}

/// An RX chain popped ahead of the tap read with mergeable RX buffers.
#[derive(Clone)]
struct RxChain {
    head_index: u16,
    guest_ranges: SmallVec<[(GuestAddress, usize); 1]>,
    len: usize,
}

#[derive(Clone)]
pub struct RxVirtio {
    pub counter_bytes: Wrapping<u64>,
    pub counter_frames: Wrapping<u64>,
    mrg_rxbuf: bool,
    /// Chains owned by the device until a frame is written to them, in
    /// available ring order. Restoring a snapshot relies on that order, as it
    /// resumes from the used index.
    pending: VecDeque<RxChain>,
    pending_len: usize,
    pending_descs: usize,
}

impl RxVirtio {
    /// Create an RX queue that uses mergeable RX buffers if
    /// VIRTIO_NET_F_MRG_RXBUF is in `acked_features`.
    pub fn new(acked_features: u64) -> Self {
        RxVirtio {
            counter_bytes: Wrapping(0),
            counter_frames: Wrapping(0),
            mrg_rxbuf: acked_features & (1 << VIRTIO_NET_F_MRG_RXBUF) != 0,
            pending: VecDeque::new(),
            pending_len: 0,
            pending_descs: 0,
        }
    }

    /// Returns every pending chain to the driver with len 0, in order.
    fn return_pending<M: GuestMemoryBackend>(
        &mut self,
        queue: &mut Queue,
        mem: &M,
    ) -> Result<(), NetQueuePairError> {
        self.pending_len = 0;
        self.pending_descs = 0;
        for chain in self.pending.drain(..) {
            queue
                .add_used(mem, chain.head_index, 0)
                .map_err(NetQueuePairError::QueueAddUsed)?;
        }
        Ok(())
    }

    /// Receives frames with VIRTIO_NET_F_MRG_RXBUF. The size of a frame is
    /// only known after reading it, so chains are popped ahead of the read
    /// and kept across calls, with a large enough queue until they can hold
    /// the largest frame. Each frame is then read with a single readv()
    /// spanning as many chains as it may need, and only the chains it fills
    /// are used. A frame that does not fit is dropped.
    fn process_mergeable<M: GuestMemoryBackend>(
        &mut self,
        mem: &M,
        tap: &Tap,
        queue: &mut Queue,
        rate_limiter: &mut Option<RateLimiter>,
        access_platform: Option<&dyn AccessPlatform>,
    ) -> Result<bool, NetQueuePairError> {
        // Host iovecs of the first `covered` pending chains. The pointers are
        // only valid while `mem` is held, so they are rebuilt on every call.
        let mut iovecs: Vec<libc::iovec> = Vec::new();
        let mut covered = 0;
        let mut covered_len = 0;
        // readv() returns at most the size of its buffers, so a frame that
        // spills into this byte did not fit into the chains.
        let mut overflow = 0u8;
        let mut rate_limit_reached = false;
        let queue_size = usize::from(queue.size());
        // Used elements and dropped frames of this call. The guest is only
        // notified once the call returns, so returning after half the queue
        // lets it take and refill buffers while the device fills the rest,
        // instead of waiting for an empty queue. This also keeps the
        // notification check within the 16-bit used index.
        let mut processed = 0;

        loop {
            if rate_limit_reached || processed > queue_size / 2 {
                return Ok(false);
            }

            while self.pending_len < MRG_RXBUF_FRAME_ROOM && self.pending_descs < queue_size {
                let mut iter = queue
                    .iter(mem)
                    .map_err(NetQueuePairError::QueueIteratorFailed)?;
                let Some(mut desc_chain) = iter.next() else {
                    // Ask for a kick only while waiting for more chains.
                    if queue
                        .enable_notification(mem)
                        .map_err(NetQueuePairError::QueueEnableNotification)?
                    {
                        continue;
                    }
                    if self.pending.is_empty() || queue_size >= MRG_RXBUF_WAIT_QUEUE_SIZE {
                        return Ok(true);
                    }
                    break;
                };
                let head_index = desc_chain.head_index();
                // The overflow byte below needs an iovec of its own.
                let parse_result = rx_chain_ranges(&mut desc_chain, access_platform).and_then(
                    |guest_ranges: SmallVec<[_; 1]>| {
                        if guest_ranges.len() < libc::UIO_MAXIOV as usize {
                            Ok(guest_ranges)
                        } else {
                            Err(NetQueuePairError::DescriptorChainInvalid)
                        }
                    },
                );
                match parse_result {
                    Ok(guest_ranges) => {
                        let len = guest_ranges.iter().map(|(_, len)| len).sum();
                        self.pending_len += len;
                        self.pending_descs += guest_ranges.len();
                        self.pending.push_back(RxChain {
                            head_index,
                            guest_ranges,
                            len,
                        });
                    }
                    Err(e) => {
                        self.return_pending(queue, mem)?;
                        queue
                            .add_used(mem, head_index, 0)
                            .map_err(NetQueuePairError::QueueAddUsed)?;
                        return Err(e);
                    }
                }
            }

            while covered < self.pending.len() && covered_len < MRG_RXBUF_FRAME_ROOM {
                let chain = &self.pending[covered];
                if covered > 0
                    && iovecs.len() + chain.guest_ranges.len() >= libc::UIO_MAXIOV as usize
                {
                    break;
                }
                match guest_ranges_to_iovecs(&chain.guest_ranges, mem) {
                    Ok(chain_iovecs) => iovecs.extend(chain_iovecs),
                    Err(e) => {
                        self.return_pending(queue, mem)?;
                        return Err(e);
                    }
                }
                covered_len += chain.len;
                covered += 1;
            }

            iovecs.push(libc::iovec {
                iov_base: (&raw mut overflow).cast(),
                iov_len: 1,
            });
            // SAFETY: The iovecs refer to checked guest memory ranges, which
            // stay mapped while `mem` is held, and to `overflow`.
            let result = unsafe {
                libc::readv(
                    tap.as_raw_fd() as libc::c_int,
                    iovecs.as_ptr(),
                    iovecs.len() as libc::c_int,
                )
            };
            iovecs.pop();
            let dropped = result > 0 && result as usize > covered_len;
            let len = if dropped {
                // The chains stay pending, so the guest sees no used element.
                debug!("net: rx: dropping frame larger than the {covered_len} bytes of RX buffers");
                for chain in self.pending.range(..covered) {
                    mark_rx_dirty(mem, &chain.guest_ranges, chain.len);
                }
                covered_len
            } else if result < 0 {
                let e = io::Error::last_os_error();
                if e.kind() == io::ErrorKind::WouldBlock {
                    return Ok(false);
                }
                if e.raw_os_error() == Some(libc::EINVAL) {
                    error!("net: rx: dropping undersized buffer: {e}");
                    0
                } else {
                    error!("net: rx: failed reading from tap: {e}");
                    return Err(NetQueuePairError::ReadTap(e));
                }
            } else if (result as usize) < vnet_hdr_len() {
                error!(
                    "net: rx: buffer too short for virtio_net_hdr ({result} < {})",
                    vnet_hdr_len()
                );
                0
            } else {
                result as usize
            };

            if dropped {
                processed += 1;
            } else {
                // A failed read gives the first chain back with len 0.
                let mut used: SmallVec<[(u16, u32); 4]> = SmallVec::new();
                let mut remaining = len;
                for chain in &self.pending {
                    let chain_used = remaining.min(chain.len);
                    mark_rx_dirty(mem, &chain.guest_ranges, chain_used);
                    used.push((chain.head_index, chain_used as u32));
                    remaining -= chain_used;
                    if remaining == 0 {
                        break;
                    }
                }

                let num_buffers = if len == 0 { 0 } else { used.len() as u16 };
                if let Err(e) = write_num_buffers(mem, &self.pending[0].guest_ranges, num_buffers) {
                    self.return_pending(queue, mem)?;
                    return Err(NetQueuePairError::GuestMemory(e));
                }
                add_used_frame(queue, mem, &used)?;
                processed += used.len();

                let mut used_iovecs = 0;
                for chain in self.pending.drain(..used.len()) {
                    self.pending_len -= chain.len;
                    self.pending_descs -= chain.guest_ranges.len();
                    covered_len -= chain.len;
                    used_iovecs += chain.guest_ranges.len();
                }
                iovecs.drain(..used_iovecs);
                covered -= used.len();

                if len != 0 {
                    self.counter_bytes += Wrapping((len - vnet_hdr_len()) as u64);
                    self.counter_frames += Wrapping(1);
                }
            }

            // As without mergeable RX buffers, the frame over the rate limit
            // still goes through.
            if let Some(rate_limiter) = rate_limiter {
                rate_limit_reached = !rate_limiter.consume(1, TokenType::Ops)
                    || !rate_limiter.consume(len as u64, TokenType::Bytes);
            }
        }
    }

    pub fn process_desc_chain<M: GuestMemoryBackend>(
        &mut self,
        mem: &M,
        tap: &Tap,
        queue: &mut Queue,
        rate_limiter: &mut Option<RateLimiter>,
        access_platform: Option<&dyn AccessPlatform>,
    ) -> Result<bool, NetQueuePairError> {
        if self.mrg_rxbuf {
            return self.process_mergeable(mem, tap, queue, rate_limiter, access_platform);
        }

        let mut exhausted_descs = true;
        let mut rate_limit_reached = false;

        loop {
            let mut iter = queue
                .iter(mem)
                .map_err(NetQueuePairError::QueueIteratorFailed)?;
            let Some(mut desc_chain) = iter.next() else {
                break;
            };
            if rate_limit_reached {
                exhausted_descs = false;
                queue.go_to_previous_position();
                break;
            }

            // Parse the descriptor chain into guest ranges, kept for dirty
            // tracking after readv(), and host iovecs. On error, the offending
            // head descriptor is still added to the used ring with len 0
            // below, so the guest does not see a descriptor leak.
            let parse_result =
                rx_chain_ranges::<_, [_; CHAIN_INLINE_DESCS]>(&mut desc_chain, access_platform)
                    .and_then(|guest_ranges| {
                        let iovecs = guest_ranges_to_iovecs(&guest_ranges, desc_chain.memory())?;
                        Ok((guest_ranges, iovecs))
                    });

            let (guest_ranges, iovecs) = match parse_result {
                Ok(parsed) => parsed,
                Err(e) => {
                    queue
                        .add_used(desc_chain.memory(), desc_chain.head_index(), 0)
                        .map_err(NetQueuePairError::QueueAddUsed)?;
                    return Err(e);
                }
            };

            let len = if iovecs.is_empty() {
                0
            } else {
                // SAFETY: FFI call with correct arguments
                let result = unsafe {
                    libc::readv(
                        tap.as_raw_fd() as libc::c_int,
                        iovecs.as_ptr(),
                        iovecs.len() as libc::c_int,
                    )
                };
                if result < 0 {
                    let e = io::Error::last_os_error();

                    /* EAGAIN */
                    if e.kind() == io::ErrorKind::WouldBlock {
                        exhausted_descs = false;
                        queue.go_to_previous_position();
                        break;
                    }

                    if e.raw_os_error() == Some(libc::EINVAL) {
                        error!("net: rx: dropping undersized buffer: {e}");
                        0
                    } else {
                        queue.go_to_previous_position();
                        error!("net: rx: failed reading from tap: {e}");
                        return Err(NetQueuePairError::ReadTap(e));
                    }
                } else if (result as usize) < vnet_hdr_len() {
                    error!(
                        "net: rx: buffer too short for virtio_net_hdr ({result} < {})",
                        vnet_hdr_len()
                    );
                    0
                } else {
                    mark_rx_dirty(desc_chain.memory(), &guest_ranges, result as usize);
                    result as u32
                }
            };

            // A received frame uses one chain even when its header is split
            // across several buffers.
            if let Err(e) =
                write_num_buffers(desc_chain.memory(), &guest_ranges, u16::from(len != 0))
            {
                queue
                    .add_used(desc_chain.memory(), desc_chain.head_index(), 0)
                    .map_err(NetQueuePairError::QueueAddUsed)?;
                return Err(NetQueuePairError::GuestMemory(e));
            }

            if len != 0 {
                self.counter_bytes += Wrapping(u64::from(len) - vnet_hdr_len() as u64);
                self.counter_frames += Wrapping(1);
            }

            // For the sake of simplicity (keeping the handling of RX_QUEUE_EVENT and
            // RX_TAP_EVENT totally asynchronous), we always let the 'last' descriptor
            // chain go-through even if it was over the rate limit, and simply stop
            // processing oncoming `avail_desc` if any.
            if let Some(rate_limiter) = rate_limiter {
                rate_limit_reached = !rate_limiter.consume(1, TokenType::Ops)
                    || !rate_limiter.consume(len as u64, TokenType::Bytes);
            }

            queue
                .add_used(desc_chain.memory(), desc_chain.head_index(), len)
                .map_err(NetQueuePairError::QueueAddUsed)?;

            if !queue
                .enable_notification(mem)
                .map_err(NetQueuePairError::QueueEnableNotification)?
            {
                break;
            }
        }

        Ok(exhausted_descs)
    }
}

#[derive(Default, Clone)]
pub struct NetCounters {
    pub tx_bytes: Arc<AtomicU64>,
    pub tx_frames: Arc<AtomicU64>,
    pub rx_bytes: Arc<AtomicU64>,
    pub rx_frames: Arc<AtomicU64>,
}

#[derive(Error, Debug)]
pub enum NetQueuePairError {
    #[error("Error registering listener")]
    RegisterListener(#[source] io::Error),
    #[error("Error unregistering listener")]
    UnregisterListener(#[source] io::Error),
    #[error("Error reading from the TAP device")]
    ReadTap(#[source] io::Error),
    #[error("Error related to guest memory")]
    GuestMemory(#[source] vm_memory::GuestMemoryError),
    #[error("Returned an error while iterating through the queue")]
    QueueIteratorFailed(#[source] virtio_queue::Error),
    #[error("Descriptor chain is too short")]
    DescriptorChainTooShort,
    #[error("Descriptor chain does not contain valid descriptors")]
    DescriptorChainInvalid,
    #[error("Failed to determine if queue needed notification")]
    QueueNeedsNotification(#[source] virtio_queue::Error),
    #[error("Failed to enable notification on the queue")]
    QueueEnableNotification(#[source] virtio_queue::Error),
    #[error("Failed to add used index to the queue")]
    QueueAddUsed(#[source] virtio_queue::Error),
    #[error("Descriptor with invalid virtio-net header")]
    DescriptorInvalidHeader,
}

pub struct NetQueuePair {
    pub tap: Tap,
    // With epoll each FD must be unique. So in order to filter the
    // events we need to get a second FD responding to the original
    // device so that we can send EPOLLOUT and EPOLLIN to separate
    // events.
    pub tap_for_write_epoll: Tap,
    pub rx: RxVirtio,
    pub tx: TxVirtio,
    pub epoll_fd: Option<RawFd>,
    pub rx_tap_listening: bool,
    pub tx_tap_listening: bool,
    pub counters: NetCounters,
    pub tap_rx_event_id: u16,
    pub tap_tx_event_id: u16,
    pub rx_desc_avail: bool,
    pub rx_rate_limiter: Option<RateLimiter>,
    pub tx_rate_limiter: Option<RateLimiter>,
    pub access_platform: Option<Arc<dyn AccessPlatform>>,
}

impl NetQueuePair {
    pub fn process_tx<M: GuestMemoryBackend>(
        &mut self,
        mem: &M,
        queue: &mut Queue,
    ) -> Result<bool, NetQueuePairError> {
        let tx_tap_retry = self.tx.process_desc_chain(
            mem,
            &self.tap,
            queue,
            &mut self.tx_rate_limiter,
            self.access_platform.as_deref(),
        )?;

        // We got told to try again when writing to the tap. Wait for the TAP to be writable
        if tx_tap_retry && !self.tx_tap_listening {
            register_listener(
                self.epoll_fd.unwrap(),
                self.tap_for_write_epoll.as_raw_fd(),
                epoll::Events::EPOLLOUT,
                u64::from(self.tap_tx_event_id),
            )
            .map_err(NetQueuePairError::RegisterListener)?;
            self.tx_tap_listening = true;
            info!("Writing to TAP returned EAGAIN. Listening for TAP to become writable.");
        } else if !tx_tap_retry && self.tx_tap_listening {
            unregister_listener(
                self.epoll_fd.unwrap(),
                self.tap_for_write_epoll.as_raw_fd(),
                epoll::Events::EPOLLOUT,
                u64::from(self.tap_tx_event_id),
            )
            .map_err(NetQueuePairError::UnregisterListener)?;
            self.tx_tap_listening = false;
            info!("Writing to TAP succeeded. No longer listening for TAP to become writable.");
        }

        self.counters
            .tx_bytes
            .fetch_add(self.tx.counter_bytes.0, Ordering::AcqRel);
        self.counters
            .tx_frames
            .fetch_add(self.tx.counter_frames.0, Ordering::AcqRel);
        self.tx.counter_bytes = Wrapping(0);
        self.tx.counter_frames = Wrapping(0);

        queue
            .needs_notification(mem)
            .map_err(NetQueuePairError::QueueNeedsNotification)
    }

    pub fn process_rx<M: GuestMemoryBackend>(
        &mut self,
        mem: &M,
        queue: &mut Queue,
    ) -> Result<bool, NetQueuePairError> {
        let old_used = Wrapping(queue.next_used());
        self.rx_desc_avail = !self.rx.process_desc_chain(
            mem,
            &self.tap,
            queue,
            &mut self.rx_rate_limiter,
            self.access_platform.as_deref(),
        )?;
        let rate_limit_reached = self
            .rx_rate_limiter
            .as_ref()
            .is_some_and(|r| r.is_blocked());

        // Stop listening on the `RX_TAP_EVENT` when:
        // 1) there is no available describes, or
        // 2) the RX rate limit is reached.
        if self.rx_tap_listening && (!self.rx_desc_avail || rate_limit_reached) {
            unregister_listener(
                self.epoll_fd.unwrap(),
                self.tap.as_raw_fd(),
                epoll::Events::EPOLLIN,
                u64::from(self.tap_rx_event_id),
            )
            .map_err(NetQueuePairError::UnregisterListener)?;
            self.rx_tap_listening = false;
        }

        self.counters
            .rx_bytes
            .fetch_add(self.rx.counter_bytes.0, Ordering::AcqRel);
        self.counters
            .rx_frames
            .fetch_add(self.rx.counter_frames.0, Ordering::AcqRel);
        self.rx.counter_bytes = Wrapping(0);
        self.rx.counter_frames = Wrapping(0);

        if self.rx.mrg_rxbuf {
            return rx_needs_notification(queue, mem, old_used);
        }
        queue
            .needs_notification(mem)
            .map_err(NetQueuePairError::QueueNeedsNotification)
    }
}

#[cfg(test)]
mod tests {
    use std::assert_matches;
    use std::fs::File;
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixDatagram;

    use virtio_bindings::virtio_net::VIRTIO_NET_HDR_F_DATA_VALID;
    use virtio_bindings::virtio_ring::{VRING_DESC_F_NEXT, VRING_DESC_F_WRITE};
    use virtio_queue::desc::RawDescriptor;
    use virtio_queue::desc::split::Descriptor;
    use virtio_queue::mock::MockSplitQueue;
    use vm_allocator::page_size::get_page_size;
    use vm_memory::bitmap::AtomicBitmap;
    use vm_memory::{GuestMemoryMmap, GuestMemoryRegion};

    use super::*;

    const CSUM: u64 = 1 << VIRTIO_NET_F_CSUM;

    #[test]
    fn tx_header_must_be_complete() {
        let header = [0; size_of::<virtio_net_hdr_v1>()];
        let len = header.len();
        assert!(!TxVirtio::tx_is_header_valid(&header, len - 1, CSUM));
        assert!(!TxVirtio::tx_is_header_valid(&header, len - 1, 0));
        assert!(TxVirtio::tx_is_header_valid(&header, len, 0));
    }

    #[test]
    fn tx_header_respects_checksum_offload() {
        let mut header = [0; size_of::<virtio_net_hdr_v1>()];
        let len = header.len();
        header[0] = VIRTIO_NET_HDR_F_NEEDS_CSUM as u8;
        assert!(!TxVirtio::tx_is_header_valid(&header, len, 0));
        assert!(TxVirtio::tx_is_header_valid(&header, len, CSUM));

        header[0] = VIRTIO_NET_HDR_F_DATA_VALID as u8;
        assert!(TxVirtio::tx_is_header_valid(&header, len, 0));

        header[1] = VIRTIO_NET_HDR_GSO_TCPV4 as u8;
        let tso4 = 1 << VIRTIO_NET_F_HOST_TSO4;
        assert!(!TxVirtio::tx_is_header_valid(&header, len, tso4));
        assert!(TxVirtio::tx_is_header_valid(&header, len, CSUM | tso4));
    }

    #[test]
    fn tx_header_respects_segmentation_offload() {
        let mut header = [0; size_of::<virtio_net_hdr_v1>()];
        let len = header.len();
        header[0] = VIRTIO_NET_HDR_F_NEEDS_CSUM as u8;

        for (gso_type, feature) in [
            (VIRTIO_NET_HDR_GSO_TCPV4, VIRTIO_NET_F_HOST_TSO4),
            (VIRTIO_NET_HDR_GSO_TCPV6, VIRTIO_NET_F_HOST_TSO6),
            (VIRTIO_NET_HDR_GSO_UDP, VIRTIO_NET_F_HOST_UFO),
            (VIRTIO_NET_HDR_GSO_UDP_L4, VIRTIO_NET_F_HOST_USO),
        ] {
            header[1] = gso_type as u8;
            assert!(!TxVirtio::tx_is_header_valid(&header, len, CSUM));
            assert!(TxVirtio::tx_is_header_valid(
                &header,
                len,
                CSUM | (1 << feature)
            ));
        }

        header[1] = (VIRTIO_NET_HDR_GSO_TCPV4 | VIRTIO_NET_HDR_GSO_ECN) as u8;
        let tso4 = CSUM | (1 << VIRTIO_NET_F_HOST_TSO4);
        assert!(!TxVirtio::tx_is_header_valid(&header, len, tso4));
        assert!(TxVirtio::tx_is_header_valid(
            &header,
            len,
            tso4 | (1 << VIRTIO_NET_F_HOST_ECN)
        ));
    }

    #[test]
    fn tx_drops_frame_the_tap_refuses() {
        const HDR0: u64 = 0x10000;
        const DATA0: u64 = 0x20000;
        const HDR1: u64 = 0x30000;
        const DATA1: u64 = 0x40000;
        const SMALL_FRAME: usize = 64;

        let mem =
            GuestMemoryMmap::<AtomicBitmap>::from_ranges(&[(GuestAddress(0), 0x10_0000)]).unwrap();
        // Two TX chains: a frame larger than the socket send buffer, then a
        // small one
        let vq = MockSplitQueue::new(&mem, 16);
        vq.add_desc_chains(
            &[
                RawDescriptor::from(Descriptor::new(
                    HDR0,
                    vnet_hdr_len() as u32,
                    VRING_DESC_F_NEXT as u16,
                    1,
                )),
                RawDescriptor::from(Descriptor::new(DATA0, 0x8000, 0, 0)),
                RawDescriptor::from(Descriptor::new(
                    HDR1,
                    vnet_hdr_len() as u32,
                    VRING_DESC_F_NEXT as u16,
                    3,
                )),
                RawDescriptor::from(Descriptor::new(DATA1, SMALL_FRAME as u32, 0, 0)),
            ],
            0,
        )
        .unwrap();
        let mut queue: Queue = vq.create_queue().unwrap();
        let (tap_end, peer) = UnixDatagram::pair().unwrap();
        peer.set_nonblocking(true).unwrap();
        let sndbuf: libc::c_int = 4096;
        // SAFETY: valid socket fd and a pointer to a c_int of the given size
        let ret = unsafe {
            libc::setsockopt(
                tap_end.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_SNDBUF,
                (&raw const sndbuf).cast(),
                size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        assert_eq!(ret, 0);
        let tap = Tap::new_for_fuzzing(File::from(OwnedFd::from(tap_end)), "test");

        // writev() of the first frame fails with EMSGSIZE, like a tap fails
        // with ENOBUFS for a frame it cannot allocate. The device must drop
        // that frame and still send the next one.
        TxVirtio::new(0)
            .process_desc_chain(&mem, &tap, &mut queue, &mut None, None)
            .expect("an undeliverable frame should be dropped");

        assert_eq!(u16::from_le(vq.used().idx().load()), 2);
        for (i, head) in [(0, 0), (1, 2)] {
            let used = vq.used().ring().ref_at(i).unwrap().load();
            assert_eq!((used.id(), used.len()), (head, 0));
        }
        let mut buf = [0u8; 0x10000];
        assert_eq!(peer.recv(&mut buf).unwrap(), vnet_hdr_len() + SMALL_FRAME);
        assert_eq!(
            peer.recv(&mut buf).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn rx_marks_all_written_pages_dirty() {
        const SPILL: usize = 1904;
        const FILL: u8 = 0xab;

        let page_size = get_page_size();
        let buf0 = 16 * page_size;
        let buf1 = 32 * page_size;
        let mem = GuestMemoryMmap::<AtomicBitmap>::from_ranges(&[(
            GuestAddress(0),
            256 * page_size as usize,
        )])
        .unwrap();
        // One RX chain: one page at buf0, two pages at buf1
        let vq = MockSplitQueue::new(&mem, 16);
        vq.add_desc_chains(
            &[
                RawDescriptor::from(Descriptor::new(
                    buf0,
                    page_size as u32,
                    (VRING_DESC_F_WRITE | VRING_DESC_F_NEXT) as u16,
                    1,
                )),
                RawDescriptor::from(Descriptor::new(
                    buf1,
                    2 * page_size as u32,
                    VRING_DESC_F_WRITE as u16,
                    0,
                )),
            ],
            0,
        )
        .unwrap();
        let mut queue: Queue = vq.create_queue().unwrap();
        // A frame that spills from the first buffer into the second one
        let tap = {
            let (tx, rx) = UnixDatagram::pair().unwrap();
            rx.set_nonblocking(true).unwrap();
            tx.send(&vec![FILL; page_size as usize + SPILL]).unwrap();
            Tap::new_for_fuzzing(File::from(OwnedFd::from(rx)), "test")
        };

        // readv() writes into guest memory through raw pointers, which the
        // vm-memory dirty bitmap cannot see. The device must mark those bytes
        // itself, or a live migration never resends them.
        RxVirtio::new(0)
            .process_desc_chain(&mem, &tap, &mut queue, &mut None, None)
            .unwrap();

        // readv() fills buf0 and spills the remaining SPILL bytes into buf1
        assert_eq!(mem.read_obj::<u8>(GuestAddress(buf1 + 100)).unwrap(), FILL);
        let bitmap = mem.find_region(GuestAddress(0)).unwrap().bitmap();
        assert!(bitmap.dirty_at(buf0 as usize));
        assert!(bitmap.dirty_at(buf1 as usize));
        // Only SPILL bytes, less than a page, were written to the second buffer
        assert!(!bitmap.dirty_at((buf1 + page_size) as usize));
    }

    #[test]
    fn rx_receives_split_header_across_wrapped_chain() {
        const BUFS: [u64; 3] = [0x10000, 0x20000, 0x30000];
        const SLOTS: [u16; 3] = [15, 0, 1];
        const CANARY: u8 = 0xcd;

        for (first, second) in [(5, 9), (11, 1), (1, 1)] {
            for packet_len in [100, 5] {
                let mem =
                    GuestMemoryMmap::<AtomicBitmap>::from_ranges(&[(GuestAddress(0), 0x10_0000)])
                        .unwrap();
                let vq = MockSplitQueue::new(&mem, 16);
                let lens = [first, second, 100 - first - second];
                for i in 0..3 {
                    mem.write_slice(&[CANARY; 101], GuestAddress(BUFS[i]))
                        .unwrap();
                    vq.desc_table()
                        .store(
                            SLOTS[i],
                            RawDescriptor::from(Descriptor::new(
                                BUFS[i],
                                lens[i],
                                (VRING_DESC_F_WRITE | if i < 2 { VRING_DESC_F_NEXT } else { 0 })
                                    as u16,
                                if i < 2 { SLOTS[i + 1] } else { 0 },
                            )),
                        )
                        .unwrap();
                }
                vq.avail().ring().ref_at(15).unwrap().store(15);
                vq.avail().idx().store(16);
                let mut queue: Queue = vq.create_queue().unwrap();
                queue.set_next_avail(15);
                queue.set_next_used(15);
                vq.used().idx().store(15);
                let tap = {
                    let (tx, rx) = UnixDatagram::pair().unwrap();
                    rx.set_nonblocking(true).unwrap();
                    tx.send(&vec![0xab; packet_len]).unwrap();
                    Tap::new_for_fuzzing(File::from(OwnedFd::from(rx)), "test")
                };
                let mut rx = RxVirtio::new(0);
                rx.process_desc_chain(&mem, &tap, &mut queue, &mut None, None)
                    .unwrap();

                let mut expected = [CANARY; 100];
                expected[..packet_len].fill(0xab);
                let valid = packet_len >= vnet_hdr_len();
                expected[10..12].copy_from_slice(&u16::from(valid).to_le_bytes());
                let mut received = Vec::new();
                for (addr, len) in BUFS.iter().zip(lens) {
                    let mut buf = vec![0; len as usize];
                    mem.read_slice(&mut buf, GuestAddress(*addr)).unwrap();
                    received.extend_from_slice(&buf);
                    assert_eq!(
                        mem.read_obj::<u8>(GuestAddress(*addr + u64::from(len)))
                            .unwrap(),
                        CANARY
                    );
                }
                assert_eq!(received, expected);
                assert_eq!(u16::from_le(vq.used().idx().load()), 16);
                let used = vq.used().ring().ref_at(15).unwrap().load();
                assert_eq!(
                    (used.id(), used.len()),
                    (15, if valid { packet_len as u32 } else { 0 })
                );
                assert_eq!(rx.counter_frames.0, u64::from(valid));
                assert_eq!(
                    rx.counter_bytes.0,
                    if valid {
                        (packet_len - vnet_hdr_len()) as u64
                    } else {
                        0
                    }
                );
            }
        }
    }

    #[test]
    fn rx_rejects_chain_shorter_than_header() {
        const BUF0: u64 = 0x10000;
        const BUF1: u64 = 0x20000;
        const CANARY: u8 = 0xcd;

        let mem =
            GuestMemoryMmap::<AtomicBitmap>::from_ranges(&[(GuestAddress(0), 0x10_0000)]).unwrap();
        mem.write_slice(&[CANARY; 16], GuestAddress(BUF0)).unwrap();
        // One RX chain with only eleven bytes in total.
        let vq = MockSplitQueue::new(&mem, 16);
        vq.add_desc_chains(
            &[
                RawDescriptor::from(Descriptor::new(
                    BUF0,
                    1,
                    (VRING_DESC_F_WRITE | VRING_DESC_F_NEXT) as u16,
                    1,
                )),
                RawDescriptor::from(Descriptor::new(BUF1, 10, VRING_DESC_F_WRITE as u16, 0)),
            ],
            0,
        )
        .unwrap();
        let mut queue: Queue = vq.create_queue().unwrap();
        let tap = {
            let (tx, rx) = UnixDatagram::pair().unwrap();
            rx.set_nonblocking(true).unwrap();
            tx.send(&[0xab; 100]).unwrap();
            Tap::new_for_fuzzing(File::from(OwnedFd::from(rx)), "test")
        };

        let result = RxVirtio::new(0).process_desc_chain(&mem, &tap, &mut queue, &mut None, None);

        assert_matches!(result, Err(NetQueuePairError::DescriptorInvalidHeader));
        // The device must not write num_buffers past the one byte it was given
        let mut buf = [0u8; 16];
        mem.read_slice(&mut buf, GuestAddress(BUF0)).unwrap();
        assert_eq!(buf, [CANARY; 16]);
    }

    #[derive(Debug)]
    struct RejectEmptyTranslation;

    impl AccessPlatform for RejectEmptyTranslation {
        fn translate_gva(&self, base: u64, size: u64, _access_type: AccessType) -> io::Result<u64> {
            assert!(size > 0, "translate_gva called with zero size at {base:#x}");
            Ok(base)
        }

        fn translate_gpa(&self, base: u64, _size: u64) -> io::Result<u64> {
            Ok(base)
        }
    }

    #[test]
    fn tx_and_rx_skip_zero_length_translation() {
        let mem =
            GuestMemoryMmap::<AtomicBitmap>::from_ranges(&[(GuestAddress(0), 0x10_0000)]).unwrap();
        let (tx_sock, rx_sock) = UnixDatagram::pair().unwrap();
        rx_sock.set_nonblocking(true).unwrap();
        let tap = Tap::new_for_fuzzing(File::from(OwnedFd::from(rx_sock)), "test");
        let _keep = tx_sock;
        let platform = RejectEmptyTranslation;

        let vq = MockSplitQueue::new(&mem, 16);
        vq.add_desc_chains(&[RawDescriptor::from(Descriptor::new(0, 0, 0, 0))], 0)
            .unwrap();
        let mut queue: Queue = vq.create_queue().unwrap();
        let res =
            TxVirtio::new(0).process_desc_chain(&mem, &tap, &mut queue, &mut None, Some(&platform));
        assert_matches!(res, Err(NetQueuePairError::DescriptorChainInvalid));

        let vq = MockSplitQueue::new(&mem, 16);
        vq.add_desc_chains(
            &[
                RawDescriptor::from(Descriptor::new(
                    0x10000,
                    vnet_hdr_len() as u32,
                    (VRING_DESC_F_WRITE | VRING_DESC_F_NEXT) as u16,
                    1,
                )),
                RawDescriptor::from(Descriptor::new(0, 0, VRING_DESC_F_WRITE as u16, 0)),
            ],
            0,
        )
        .unwrap();
        let mut queue: Queue = vq.create_queue().unwrap();
        let res =
            RxVirtio::new(0).process_desc_chain(&mem, &tap, &mut queue, &mut None, Some(&platform));
        assert_matches!(res, Err(NetQueuePairError::DescriptorChainInvalid));
    }

    const MRG_RXBUF: u64 = 1 << VIRTIO_NET_F_MRG_RXBUF;

    /// Makes a single-descriptor RX chain of `len` bytes at each address.
    fn add_rx_buffers(
        vq: &MockSplitQueue<'_, GuestMemoryMmap<AtomicBitmap>>,
        addrs: &[u64],
        len: u32,
    ) {
        let descs: Vec<RawDescriptor> = addrs
            .iter()
            .map(|addr| {
                RawDescriptor::from(Descriptor::new(*addr, len, VRING_DESC_F_WRITE as u16, 0))
            })
            .collect();
        vq.add_desc_chains(&descs, 0).unwrap();
    }

    fn tap_with_frames(frames: &[&[u8]]) -> Tap {
        let (tx, rx) = UnixDatagram::pair().unwrap();
        rx.set_nonblocking(true).unwrap();
        for frame in frames {
            tx.send(frame).unwrap();
        }
        Tap::new_for_fuzzing(File::from(OwnedFd::from(rx)), "test")
    }

    /// MockSplitQueue places its used ring over the end of the available
    /// ring, used_event included, so the RX tests move it here.
    const USED_RING: u64 = 0x8_0000;

    fn rx_queue(vq: &MockSplitQueue<'_, GuestMemoryMmap<AtomicBitmap>>) -> Queue {
        let mut queue: Queue = vq.create_queue().unwrap();
        queue
            .try_set_used_ring_address(GuestAddress(USED_RING))
            .unwrap();
        queue
    }

    fn used_elems(mem: &GuestMemoryMmap<AtomicBitmap>) -> Vec<(u32, u32)> {
        let idx = u16::from_le(mem.read_obj(GuestAddress(USED_RING + 2)).unwrap());
        (0..u64::from(idx))
            .map(|i| {
                let elem = u64::from_le(mem.read_obj(GuestAddress(USED_RING + 4 + 8 * i)).unwrap());
                (elem as u32, (elem >> 32) as u32)
            })
            .collect()
    }

    fn frame(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i % 251) as u8).collect()
    }

    fn read_guest(mem: &GuestMemoryMmap<AtomicBitmap>, addr: u64, len: usize) -> Vec<u8> {
        let mut buf = vec![0; len];
        mem.read_slice(&mut buf, GuestAddress(addr)).unwrap();
        buf
    }

    #[test]
    fn rx_mergeable_spreads_frame_over_chains() {
        const BUF_LEN: usize = 0x8000;
        const BUFS: [u64; 3] = [0x10_0000, 0x20_0000, 0x30_0000];
        let mem =
            GuestMemoryMmap::<AtomicBitmap>::from_ranges(&[(GuestAddress(0), 0x100_0000)]).unwrap();
        let vq = MockSplitQueue::new(&mem, 8);
        add_rx_buffers(&vq, &BUFS, BUF_LEN as u32);
        let mut queue = rx_queue(&vq);
        let big = frame(BUF_LEN + 7232);
        let small = frame(100);
        let tap = tap_with_frames(&[&big, &small]);
        let mut rx = RxVirtio::new(MRG_RXBUF);

        // The big frame fills two chains and the small one the third.
        rx.process_desc_chain(&mem, &tap, &mut queue, &mut None, None)
            .unwrap();

        assert_eq!(
            used_elems(&mem),
            [(0, BUF_LEN as u32), (1, 7232), (2, small.len() as u32)]
        );
        let mut expected = big[..BUF_LEN].to_vec();
        expected[10..12].copy_from_slice(&2u16.to_le_bytes());
        assert_eq!(read_guest(&mem, BUFS[0], BUF_LEN), expected);
        assert_eq!(read_guest(&mem, BUFS[1], 7232), big[BUF_LEN..]);
        let mut expected = small.clone();
        expected[10..12].copy_from_slice(&1u16.to_le_bytes());
        assert_eq!(read_guest(&mem, BUFS[2], small.len()), expected);
        assert_eq!(rx.counter_frames.0, 2);
        assert_eq!(
            rx.counter_bytes.0,
            (big.len() + small.len() - 2 * vnet_hdr_len()) as u64
        );
    }

    #[test]
    fn rx_mergeable_waits_for_room_with_large_queue() {
        let mem =
            GuestMemoryMmap::<AtomicBitmap>::from_ranges(&[(GuestAddress(0), 0x100_0000)]).unwrap();
        // Two 32 KiB chains hold less than the largest frame. Reading into
        // them would drop a GSO frame that the next chains could hold.
        let vq = MockSplitQueue::new(&mem, 256);
        add_rx_buffers(&vq, &[0x10_0000, 0x20_0000], 0x8000);
        let mut queue = rx_queue(&vq);
        let tap = tap_with_frames(&[&frame(100)]);

        RxVirtio::new(MRG_RXBUF)
            .process_desc_chain(&mem, &tap, &mut queue, &mut None, None)
            .unwrap();

        assert_eq!(used_elems(&mem), []);
    }

    #[test]
    fn rx_mergeable_reads_when_chains_take_every_descriptor() {
        const DESCS: u16 = 256;
        let mem =
            GuestMemoryMmap::<AtomicBitmap>::from_ranges(&[(GuestAddress(0), 0x100_0000)]).unwrap();
        // Chains of two 256 byte descriptors take up the whole table, so the
        // driver cannot add more although they hold less than the largest
        // frame.
        let vq = MockSplitQueue::new(&mem, DESCS);
        let descs: Vec<RawDescriptor> = (0..DESCS)
            .map(|i| {
                let (flags, next) = if i % 2 == 0 {
                    (VRING_DESC_F_WRITE | VRING_DESC_F_NEXT, i + 1)
                } else {
                    (VRING_DESC_F_WRITE, 0)
                };
                RawDescriptor::from(Descriptor::new(
                    0x10_0000 + u64::from(i) * 0x100,
                    256,
                    flags as u16,
                    next,
                ))
            })
            .collect();
        vq.add_desc_chains(&descs, 0).unwrap();
        let mut queue = rx_queue(&vq);
        let tap = tap_with_frames(&[&frame(300)]);

        RxVirtio::new(MRG_RXBUF)
            .process_desc_chain(&mem, &tap, &mut queue, &mut None, None)
            .unwrap();

        assert_eq!(used_elems(&mem), [(0, 300)]);
    }

    #[test]
    fn rx_mergeable_uses_every_chain_before_refill() {
        const CHAINS: u16 = 64;
        const FRAMES: usize = 30;
        let mem =
            GuestMemoryMmap::<AtomicBitmap>::from_ranges(&[(GuestAddress(0), 0x100_0000)]).unwrap();
        // Linux refills its RX queue only once more than half of it is used.
        // 43 of these chains hold the largest frame, so the device must not
        // wait for more chains once the available ring is empty.
        let vq = MockSplitQueue::new(&mem, CHAINS);
        let addrs: Vec<u64> = (0..u64::from(CHAINS))
            .map(|i| 0x10_0000 + i * 0x1000)
            .collect();
        add_rx_buffers(&vq, &addrs, 1536);
        let mut queue = rx_queue(&vq);
        let small = frame(100);
        let tap = tap_with_frames(&[small.as_slice(); FRAMES]);

        RxVirtio::new(MRG_RXBUF)
            .process_desc_chain(&mem, &tap, &mut queue, &mut None, None)
            .unwrap();

        let expected: Vec<(u32, u32)> = (0..FRAMES as u32).map(|i| (i, 100)).collect();
        assert_eq!(used_elems(&mem), expected);
    }

    #[test]
    fn rx_mergeable_rejects_chain_without_room_for_overflow_iovec() {
        const DESCS: u16 = libc::UIO_MAXIOV as u16;
        let mem =
            GuestMemoryMmap::<AtomicBitmap>::from_ranges(&[(GuestAddress(0), 0x100_0000)]).unwrap();
        let vq = MockSplitQueue::new(&mem, DESCS);
        // One chain of one-byte buffers, as many as readv() accepts
        let descs: Vec<RawDescriptor> = (0..DESCS)
            .map(|i| {
                let last = i == DESCS - 1;
                let flags = VRING_DESC_F_WRITE | if last { 0 } else { VRING_DESC_F_NEXT };
                RawDescriptor::from(Descriptor::new(
                    0x10_0000 + u64::from(i),
                    1,
                    flags as u16,
                    if last { 0 } else { i + 1 },
                ))
            })
            .collect();
        vq.add_desc_chains(&descs, 0).unwrap();
        let mut queue = rx_queue(&vq);
        let tap = tap_with_frames(&[&frame(1500)]);

        // Reading into it could not detect a truncated frame.
        let result =
            RxVirtio::new(MRG_RXBUF).process_desc_chain(&mem, &tap, &mut queue, &mut None, None);

        assert_matches!(result, Err(NetQueuePairError::DescriptorChainInvalid));
        assert_eq!(used_elems(&mem), [(0, 0)]);
    }

    #[test]
    fn rx_mergeable_drops_frame_larger_than_all_chains() {
        const BUF_LEN: u32 = 2048;
        let mem =
            GuestMemoryMmap::<AtomicBitmap>::from_ranges(&[(GuestAddress(0), 0x100_0000)]).unwrap();
        let vq = MockSplitQueue::new(&mem, 4);
        add_rx_buffers(&vq, &[0x10_0000, 0x20_0000, 0x30_0000, 0x40_0000], BUF_LEN);
        let mut queue = rx_queue(&vq);
        let small = frame(100);
        let tap = tap_with_frames(&[&frame(4 * BUF_LEN as usize + 1), &small]);
        let mut rx = RxVirtio::new(MRG_RXBUF);

        // The tap truncates a frame to the buffers it is read into. The
        // guest must not receive the truncated frame as a complete one.
        rx.process_desc_chain(&mem, &tap, &mut queue, &mut None, None)
            .unwrap();

        assert_eq!(used_elems(&mem), [(0, small.len() as u32)]);
        let mut expected = small.clone();
        expected[10..12].copy_from_slice(&1u16.to_le_bytes());
        assert_eq!(read_guest(&mem, 0x10_0000, small.len()), expected);
        assert_eq!(rx.counter_frames.0, 1);
    }

    #[test]
    fn rx_mergeable_notifies_for_any_chain_of_frame() {
        const BUF_LEN: u32 = 0x8000;
        const QUEUE_SIZE: u16 = 8;

        // The driver asks for a notification once the used ring moves past
        // `used_event`. A frame over two chains moves it from 0 to 2.
        for (used_event, notify) in [(0u16, true), (1, true), (2, false)] {
            let mem =
                GuestMemoryMmap::<AtomicBitmap>::from_ranges(&[(GuestAddress(0), 0x100_0000)])
                    .unwrap();
            let vq = MockSplitQueue::new(&mem, QUEUE_SIZE);
            add_rx_buffers(&vq, &[0x10_0000, 0x20_0000, 0x30_0000], BUF_LEN);
            mem.write_obj(
                used_event.to_le(),
                vq.avail_addr().unchecked_add(4 + 2 * u64::from(QUEUE_SIZE)),
            )
            .unwrap();
            let mut queue = rx_queue(&vq);
            queue.set_event_idx(true);
            let tap = tap_with_frames(&[&frame(BUF_LEN as usize + 100)]);
            let mut net = NetQueuePair {
                tap_for_write_epoll: tap.clone(),
                tap,
                rx: RxVirtio::new(MRG_RXBUF),
                tx: TxVirtio::new(0),
                epoll_fd: None,
                rx_tap_listening: false,
                tx_tap_listening: false,
                counters: NetCounters::default(),
                tap_rx_event_id: 0,
                tap_tx_event_id: 1,
                rx_desc_avail: false,
                rx_rate_limiter: None,
                tx_rate_limiter: None,
                access_platform: None,
            };

            assert_eq!(net.process_rx(&mem, &mut queue).unwrap(), notify);
            assert_eq!(used_elems(&mem).len(), 2);
        }
    }

    #[test]
    fn rx_mergeable_returns_pending_chains_in_order_on_invalid_chain() {
        let mem =
            GuestMemoryMmap::<AtomicBitmap>::from_ranges(&[(GuestAddress(0), 0x100_0000)]).unwrap();
        let vq = MockSplitQueue::new(&mem, 8);
        // A valid chain followed by one the device cannot write to
        vq.add_desc_chains(
            &[
                RawDescriptor::from(Descriptor::new(
                    0x10_0000,
                    0x8000,
                    VRING_DESC_F_WRITE as u16,
                    0,
                )),
                RawDescriptor::from(Descriptor::new(0x20_0000, 0x8000, 0, 0)),
            ],
            0,
        )
        .unwrap();
        let mut queue = rx_queue(&vq);
        let tap = tap_with_frames(&[&frame(100)]);

        let result =
            RxVirtio::new(MRG_RXBUF).process_desc_chain(&mem, &tap, &mut queue, &mut None, None);

        // Restoring a snapshot resumes the available ring at the used index,
        // which needs the used ring in available ring order.
        assert_matches!(result, Err(NetQueuePairError::DescriptorChainInvalid));
        assert_eq!(used_elems(&mem), [(0, 0), (1, 0)]);
    }
}
