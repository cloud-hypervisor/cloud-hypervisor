// Copyright (c) 2020 Intel Corporation. All rights reserved.
//
// SPDX-License-Identifier: Apache-2.0 AND BSD-3-Clause

use std::io;
use std::mem::offset_of;
use std::num::Wrapping;
use std::os::unix::io::{AsRawFd, RawFd};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use log::{debug, error, info};
use rate_limiter::{RateLimiter, TokenType};
use smallvec::SmallVec;
use thiserror::Error;
use virtio_bindings::virtio_net::{
    VIRTIO_NET_F_CSUM, VIRTIO_NET_F_HOST_ECN, VIRTIO_NET_F_HOST_TSO4, VIRTIO_NET_F_HOST_TSO6,
    VIRTIO_NET_F_HOST_UFO, VIRTIO_NET_F_HOST_USO, VIRTIO_NET_HDR_F_NEEDS_CSUM,
    VIRTIO_NET_HDR_GSO_ECN, VIRTIO_NET_HDR_GSO_NONE, VIRTIO_NET_HDR_GSO_TCPV4,
    VIRTIO_NET_HDR_GSO_TCPV6, VIRTIO_NET_HDR_GSO_UDP, VIRTIO_NET_HDR_GSO_UDP_L4, virtio_net_hdr_v1,
};
use virtio_queue::{Queue, QueueOwnedT, QueueT};
use vm_memory::bitmap::Bitmap;
use vm_memory::{Bytes, GuestAddress, GuestMemoryBackend};
use vm_virtio::{AccessPlatform, AccessType, Translatable};

use super::{Tap, register_listener, unregister_listener, vnet_hdr_len};

/// Linux sets MAX_SKB_FRAGS + 2 descriptors per RX chain when guest offloads
/// are on and mergeable RX buffers are off, as with this device [0, 1, 2], and
/// at most MAX_SKB_FRAGS + 2 per TX chain [3].
///
/// [0]: https://elixir.bootlin.com/linux/v7.2/source/include/linux/skbuff.h#L354
/// [1]: https://elixir.bootlin.com/linux/v7.2/source/drivers/net/virtio_net.c#L6695
/// [2]: https://elixir.bootlin.com/linux/v7.2/source/drivers/net/virtio_net.c#L2647
/// [3]: https://elixir.bootlin.com/linux/v7.2/source/drivers/net/virtio_net.c#L3316
const CHAIN_INLINE_DESCS: usize = 19;

type Iovecs = SmallVec<[libc::iovec; CHAIN_INLINE_DESCS]>;

// The virtio-iommu advertises 4 KiB as its minimum mapping granule.
const IOMMU_PAGE_SIZE: u64 = 0x1000;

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
                    let mut addr = desc.addr();
                    let end = addr.0.checked_add(u64::from(desc.len())).ok_or(
                        NetQueuePairError::GuestMemory(
                            vm_memory::GuestMemoryError::InvalidGuestAddress(addr),
                        ),
                    )?;
                    while addr.0 < end {
                        let len = if access_platform.is_some() {
                            (end - addr.0).min(IOMMU_PAGE_SIZE - addr.0 % IOMMU_PAGE_SIZE)
                        } else {
                            end - addr.0
                        } as usize;
                        let gpa = addr
                            .translate_gva(access_platform, len, AccessType::Read)
                            .map_err(|e| {
                                NetQueuePairError::GuestMemory(
                                    vm_memory::GuestMemoryError::IOError(e),
                                )
                            })?;
                        guest_ranges.push((gpa, len));
                        addr.0 += len as u64;
                    }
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

#[derive(Clone)]
pub struct RxVirtio {
    pub counter_bytes: Wrapping<u64>,
    pub counter_frames: Wrapping<u64>,
}

impl Default for RxVirtio {
    fn default() -> Self {
        Self::new()
    }
}

impl RxVirtio {
    pub fn new() -> Self {
        RxVirtio {
            counter_bytes: Wrapping(0),
            counter_frames: Wrapping(0),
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

            // Ranges for translation into host iovecs and for dirty tracking after readv()
            let mut guest_ranges: SmallVec<[(GuestAddress, usize); CHAIN_INLINE_DESCS]> =
                SmallVec::new();

            // Parse the descriptor chain into iovecs. On error, the offending
            // head descriptor is still added to the used ring with len 0
            // below, so the guest does not see a descriptor leak.
            let parse_result: Result<Iovecs, NetQueuePairError> = (|| {
                let desc = desc_chain
                    .next()
                    .ok_or(NetQueuePairError::DescriptorChainTooShort)?;
                let mut next_desc = Some(desc);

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
                        .map_err(|e| {
                            NetQueuePairError::GuestMemory(vm_memory::GuestMemoryError::IOError(e))
                        })?;
                    guest_ranges.push((desc_addr, desc.len() as usize));
                    next_desc = desc_chain.next();
                }

                if guest_ranges.iter().map(|(_, len)| *len).sum::<usize>() < vnet_hdr_len() {
                    return Err(NetQueuePairError::DescriptorInvalidHeader);
                }

                guest_ranges_to_iovecs(&guest_ranges, desc_chain.memory())
            })();

            let iovecs = match parse_result {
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
                    // readv() bypasses dirty bitmap. Update the touched pages manually
                    let mut remaining = result as usize;
                    for (addr, len) in &guest_ranges {
                        if *len == 0 {
                            continue;
                        }
                        if remaining == 0 {
                            break;
                        }
                        let n = remaining.min(*len);
                        if let Ok(buf) = desc_chain.memory().get_slice(*addr, n) {
                            buf.bitmap().mark_dirty(0, n);
                        }
                        remaining -= n;
                    }

                    result as u32
                }
            };

            // num_buffers can straddle descriptors. A received frame uses
            // one chain even when its header is split across several buffers.
            let num_buffers = u16::from(len != 0).to_le_bytes();
            let mut remaining = num_buffers.as_slice();
            let mut offset = offset_of!(virtio_net_hdr_v1, num_buffers);
            for (addr, range_len) in &guest_ranges {
                if offset >= *range_len {
                    offset -= *range_len;
                    continue;
                }
                let copied = remaining.len().min(*range_len - offset);
                if let Err(e) = desc_chain
                    .memory()
                    .write_slice(&remaining[..copied], GuestAddress(addr.0 + offset as u64))
                {
                    queue
                        .add_used(desc_chain.memory(), desc_chain.head_index(), 0)
                        .map_err(NetQueuePairError::QueueAddUsed)?;
                    return Err(NetQueuePairError::GuestMemory(e));
                }
                remaining = &remaining[copied..];
                if remaining.is_empty() {
                    break;
                }
                offset = 0;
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
        RxVirtio::new()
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
                let mut rx = RxVirtio::new();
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

        let result = RxVirtio::new().process_desc_chain(&mem, &tap, &mut queue, &mut None, None);

        assert_matches!(result, Err(NetQueuePairError::DescriptorInvalidHeader));
        // The device must not write num_buffers past the one byte it was given
        let mut buf = [0u8; 16];
        mem.read_slice(&mut buf, GuestAddress(BUF0)).unwrap();
        assert_eq!(buf, [CANARY; 16]);
    }

    #[derive(Debug)]
    struct NonContiguousMapping;

    impl AccessPlatform for NonContiguousMapping {
        fn translate_gva(&self, base: u64, size: u64, access_type: AccessType) -> io::Result<u64> {
            assert_eq!(access_type, AccessType::Read);
            let gpa = match base & !0xfff {
                0x10000 => 0x20000,
                0x11000 => 0x40000,
                _ => return Err(io::Error::from(io::ErrorKind::NotFound)),
            };
            if size > 0x1000 - base % 0x1000 {
                return Err(io::Error::other("Translation crosses a mapping boundary"));
            }
            Ok(gpa + base % 0x1000)
        }

        fn translate_gpa(&self, _base: u64, _size: u64) -> io::Result<u64> {
            Err(io::Error::from(io::ErrorKind::Unsupported))
        }
    }

    #[test]
    fn tx_spans_noncontiguous_iommu_mappings() {
        for offset in [0xb50, 0xff5] {
            let mem = GuestMemoryMmap::<AtomicBitmap>::from_ranges(&[(GuestAddress(0), 0x10_0000)])
                .unwrap();
            let mut packet = [0xab; 0x4d4];
            packet[..vnet_hdr_len()].fill(0);
            let first_len = 0x1000 - offset;
            mem.write_slice(&packet[..first_len], GuestAddress(0x20000 + offset as u64))
                .unwrap();
            mem.write_slice(&packet[first_len..], GuestAddress(0x40000))
                .unwrap();
            let vq = MockSplitQueue::new(&mem, 16);
            vq.add_desc_chains(
                &[RawDescriptor::from(Descriptor::new(
                    0x10000 + offset as u64,
                    packet.len() as u32,
                    0,
                    0,
                ))],
                0,
            )
            .unwrap();
            let mut queue: Queue = vq.create_queue().unwrap();
            let (tap_end, peer) = UnixDatagram::pair().unwrap();
            peer.set_nonblocking(true).unwrap();
            let tap = Tap::new_for_fuzzing(File::from(OwnedFd::from(tap_end)), "test");
            TxVirtio::new(0)
                .process_desc_chain(
                    &mem,
                    &tap,
                    &mut queue,
                    &mut None,
                    Some(&NonContiguousMapping),
                )
                .unwrap();
            let mut received = [0; 0x4d5];
            assert_eq!(peer.recv(&mut received).unwrap(), packet.len());
            assert_eq!(&received[..packet.len()], packet);
            assert_eq!(u16::from_le(vq.used().idx().load()), 1);
        }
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
            RxVirtio::new().process_desc_chain(&mem, &tap, &mut queue, &mut None, Some(&platform));
        assert_matches!(res, Err(NetQueuePairError::DescriptorChainInvalid));
    }
}
