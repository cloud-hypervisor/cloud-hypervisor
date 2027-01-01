// Copyright (c) 2021 Intel Corporation. All rights reserved.
//
// SPDX-License-Identifier: Apache-2.0 AND BSD-3-Clause

use std::result;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::AtomicU16;
use std::sync::atomic::Ordering;

use log::debug;
use log::error;
use log::info;
use log::warn;
use thiserror::Error;
use virtio_bindings::virtio_net::VIRTIO_NET_CTRL_ANNOUNCE;
use virtio_bindings::virtio_net::VIRTIO_NET_CTRL_ANNOUNCE_ACK;
use virtio_bindings::virtio_net::VIRTIO_NET_CTRL_GUEST_OFFLOADS;
use virtio_bindings::virtio_net::VIRTIO_NET_CTRL_GUEST_OFFLOADS_SET;
use virtio_bindings::virtio_net::VIRTIO_NET_CTRL_MQ;
use virtio_bindings::virtio_net::VIRTIO_NET_CTRL_MQ_VQ_PAIRS_MAX;
use virtio_bindings::virtio_net::VIRTIO_NET_CTRL_MQ_VQ_PAIRS_MIN;
use virtio_bindings::virtio_net::VIRTIO_NET_CTRL_MQ_VQ_PAIRS_SET;
use virtio_bindings::virtio_net::VIRTIO_NET_CTRL_RX;
use virtio_bindings::virtio_net::VIRTIO_NET_CTRL_RX_ALLMULTI;
use virtio_bindings::virtio_net::VIRTIO_NET_CTRL_RX_ALLUNI;
use virtio_bindings::virtio_net::VIRTIO_NET_CTRL_RX_NOBCAST;
use virtio_bindings::virtio_net::VIRTIO_NET_CTRL_RX_NOMULTI;
use virtio_bindings::virtio_net::VIRTIO_NET_CTRL_RX_NOUNI;
use virtio_bindings::virtio_net::VIRTIO_NET_CTRL_RX_PROMISC;
use virtio_bindings::virtio_net::VIRTIO_NET_CTRL_VLAN;
use virtio_bindings::virtio_net::VIRTIO_NET_CTRL_VLAN_ADD;
use virtio_bindings::virtio_net::VIRTIO_NET_CTRL_VLAN_DEL;
use virtio_bindings::virtio_net::VIRTIO_NET_ERR;
use virtio_bindings::virtio_net::VIRTIO_NET_F_GUEST_CSUM;
use virtio_bindings::virtio_net::VIRTIO_NET_F_GUEST_ECN;
use virtio_bindings::virtio_net::VIRTIO_NET_F_GUEST_TSO4;
use virtio_bindings::virtio_net::VIRTIO_NET_F_GUEST_TSO6;
use virtio_bindings::virtio_net::VIRTIO_NET_F_GUEST_UFO;
use virtio_bindings::virtio_net::VIRTIO_NET_OK;
use virtio_queue::Queue;
use virtio_queue::QueueT;
use vm_memory::Bytes;
use vm_memory::GuestMemoryBackend;
use vm_memory::GuestMemoryError;
use vm_virtio::AccessPlatform;
use vm_virtio::AccessType;
use vm_virtio::checked_descriptor::CheckedDescriptorError;
use vm_virtio::checked_descriptor::DescriptorChainExt;
use zerocopy::FromBytes;
use zerocopy::FromZeros;
use zerocopy::Immutable;
use zerocopy::IntoBytes;

use super::virtio_features_to_tap_offload;
use crate::Tap;
use crate::associate_taps;

const GUEST_OFFLOAD_FEATURES: u64 = (1 << VIRTIO_NET_F_GUEST_CSUM)
    | (1 << VIRTIO_NET_F_GUEST_TSO4)
    | (1 << VIRTIO_NET_F_GUEST_TSO6)
    | (1 << VIRTIO_NET_F_GUEST_ECN)
    | (1 << VIRTIO_NET_F_GUEST_UFO);

#[derive(Error, Debug)]
pub enum Error {
    /// Read queue failed.
    #[error("Read queue failed")]
    GuestMemory(#[source] GuestMemoryError),
    /// Invalid descriptor
    #[error("Invalid descriptor")]
    InvalidDescriptor(#[source] CheckedDescriptorError),
    /// Descriptor is shorter than the expected payload
    #[error("Descriptor is shorter than the expected payload")]
    DescriptorTooShort,
    /// No control header descriptor
    #[error("No control header descriptor")]
    NoControlHeaderDescriptor,
    /// Missing the data descriptor in the chain.
    #[error("Missing the data descriptor in the chain")]
    NoDataDescriptor,
    /// No status descriptor
    #[error("No status descriptor")]
    NoStatusDescriptor,
    /// Failed adding used index
    #[error("Failed adding used index")]
    QueueAddUsed(#[source] virtio_queue::Error),
    /// Failed enabling notification for the queue
    #[error("Failed enabling notification for the queue")]
    QueueEnableNotification(#[source] virtio_queue::Error),
}

type Result<T> = result::Result<T, Error>;

#[repr(C, packed)]
#[derive(Debug, Clone, Copy, Default, FromBytes, Immutable, IntoBytes)]
struct ControlHeader {
    pub class: u8,
    pub cmd: u8,
}

fn is_tolerated_ctrl_command(ctrl_hdr: ControlHeader) -> bool {
    match u32::from(ctrl_hdr.class) {
        VIRTIO_NET_CTRL_RX => matches!(
            u32::from(ctrl_hdr.cmd),
            VIRTIO_NET_CTRL_RX_PROMISC
                | VIRTIO_NET_CTRL_RX_ALLMULTI
                | VIRTIO_NET_CTRL_RX_ALLUNI
                | VIRTIO_NET_CTRL_RX_NOMULTI
                | VIRTIO_NET_CTRL_RX_NOUNI
                | VIRTIO_NET_CTRL_RX_NOBCAST
        ),
        VIRTIO_NET_CTRL_VLAN => matches!(
            u32::from(ctrl_hdr.cmd),
            VIRTIO_NET_CTRL_VLAN_ADD | VIRTIO_NET_CTRL_VLAN_DEL
        ),
        _ => false,
    }
}

pub struct CtrlQueue {
    pub taps: Vec<Tap>,
    pub announce_pending: Arc<AtomicBool>,
    pub max_virtqueue_pairs: u16,
    pub curr_queue_pairs: Arc<AtomicU16>,
    pub acked_features: u64,
}

impl CtrlQueue {
    pub fn new(
        taps: Vec<Tap>,
        announce_pending: Arc<AtomicBool>,
        max_virtqueue_pairs: u16,
        curr_queue_pairs: Arc<AtomicU16>,
        acked_features: u64,
    ) -> Self {
        CtrlQueue {
            taps,
            announce_pending,
            max_virtqueue_pairs,
            curr_queue_pairs,
            acked_features,
        }
    }

    pub fn process<M: GuestMemoryBackend>(
        &mut self,
        mem: &M,
        queue: &mut Queue,
        access_platform: Option<&dyn AccessPlatform>,
    ) -> Result<()> {
        while let Some(mut desc_chain) = queue.pop_descriptor_chain(mem) {
            let ctrl_desc = desc_chain
                .next_checked(access_platform, AccessType::Read)
                .map_err(Error::InvalidDescriptor)?
                .ok_or(Error::NoControlHeaderDescriptor)?;
            if (ctrl_desc.len() as usize) < size_of::<ControlHeader>() {
                return Err(Error::DescriptorTooShort);
            }

            let mut ctrl_hdr = ControlHeader::new_zeroed();
            desc_chain
                .memory()
                .read_slice(ctrl_hdr.as_mut_bytes(), ctrl_desc.addr())
                .map_err(Error::GuestMemory)?;

            let (ok, status_desc) = match u32::from(ctrl_hdr.class) {
                VIRTIO_NET_CTRL_MQ => {
                    let data_desc = desc_chain
                        .next_checked(access_platform, AccessType::Read)
                        .map_err(Error::InvalidDescriptor)?
                        .ok_or(Error::NoDataDescriptor)?;
                    if (data_desc.len() as usize) < size_of::<u16>() {
                        return Err(Error::DescriptorTooShort);
                    }

                    let status_desc = desc_chain
                        .next_checked(access_platform, AccessType::Write)
                        .map_err(Error::InvalidDescriptor)?
                        .ok_or(Error::NoStatusDescriptor)?;

                    let queue_pairs = desc_chain
                        .memory()
                        .read_obj::<u16>(data_desc.addr())
                        .map_err(Error::GuestMemory)?;
                    let ok = if u32::from(ctrl_hdr.cmd)
                        != VIRTIO_NET_CTRL_MQ_VQ_PAIRS_SET
                    {
                        warn!("Unsupported command: {}", ctrl_hdr.cmd);
                        false
                    } else if (queue_pairs
                        < VIRTIO_NET_CTRL_MQ_VQ_PAIRS_MIN as u16)
                        || (queue_pairs
                            > VIRTIO_NET_CTRL_MQ_VQ_PAIRS_MAX as u16)
                        || queue_pairs > self.max_virtqueue_pairs
                    {
                        warn!("Number of MQ pairs out of range: {queue_pairs}");
                        false
                    } else {
                        info!("Number of MQ pairs requested: {queue_pairs}");
                        associate_taps(&self.taps, queue_pairs.into())
                            .inspect(|()| {
                                self.curr_queue_pairs.store(queue_pairs, Ordering::Release);
                            })
                            .inspect_err(|e| {
                                error!("Error setting the number of tap queues: {e}");
                            })
                            .is_ok()
                    };
                    (ok, status_desc)
                }
                VIRTIO_NET_CTRL_GUEST_OFFLOADS => {
                    let data_desc = desc_chain
                        .next_checked(access_platform, AccessType::Read)
                        .map_err(Error::InvalidDescriptor)?
                        .ok_or(Error::NoDataDescriptor)?;
                    if (data_desc.len() as usize) < size_of::<u64>() {
                        return Err(Error::DescriptorTooShort);
                    }

                    let status_desc = desc_chain
                        .next_checked(access_platform, AccessType::Write)
                        .map_err(Error::InvalidDescriptor)?
                        .ok_or(Error::NoStatusDescriptor)?;

                    let features = desc_chain
                        .memory()
                        .read_obj::<u64>(data_desc.addr())
                        .map_err(Error::GuestMemory)?;
                    let guest_offloads = features & GUEST_OFFLOAD_FEATURES;
                    let acked_guest_offloads =
                        guest_offloads & self.acked_features;
                    let unacked_guest_offloads =
                        guest_offloads & !self.acked_features;
                    let non_offload_bits = features & !GUEST_OFFLOAD_FEATURES;
                    let ok = if u32::from(ctrl_hdr.cmd)
                        != VIRTIO_NET_CTRL_GUEST_OFFLOADS_SET
                    {
                        // Only GUEST_OFFLOADS_SET carries a guest-offload
                        // feature bitmask.
                        warn!("Unsupported command: {}", ctrl_hdr.cmd);
                        false
                    } else if non_offload_bits != 0 {
                        // Reject malformed payloads containing non-offload
                        // feature bits.
                        debug!(
                            "Rejecting guest offloads set: requested {features:#x}, \
                             non-offload bits {non_offload_bits:#x}",
                        );
                        false
                    } else if unacked_guest_offloads != 0 {
                        // Guests can only enable offloads negotiated with the
                        // host on feature setup.
                        debug!(
                            "Rejecting guest offloads set: requested {features:#x}, \
                             unacked {unacked_guest_offloads:#x}, acked {acked_guest_offloads:#x}",
                        );
                        false
                    } else {
                        // Try reprogramming each TAP with the requested
                        // offloads negotiated at feature setup.
                        let mut ok = true;
                        for tap in self.taps.iter_mut() {
                            info!(
                                "Reprogramming tap offload with features: {features}"
                            );
                            tap.set_offload(virtio_features_to_tap_offload(
                                features,
                            ))
                            .map_err(|e| {
                                error!("Error programming tap offload: {e}");
                                ok = false;
                            })
                            .ok();
                        }
                        ok
                    };
                    (ok, status_desc)
                }
                VIRTIO_NET_CTRL_ANNOUNCE => {
                    let status_desc = desc_chain
                        .next_checked(access_platform, AccessType::Write)
                        .map_err(Error::InvalidDescriptor)?
                        .ok_or(Error::NoStatusDescriptor)?;
                    let ok = if u32::from(ctrl_hdr.cmd)
                        == VIRTIO_NET_CTRL_ANNOUNCE_ACK
                    {
                        self.announce_pending.store(false, Ordering::Release);
                        true
                    } else {
                        warn!("Unsupported command: {}", ctrl_hdr.cmd);
                        false
                    };
                    (ok, status_desc)
                }
                _ => {
                    let _data_desc =
                        desc_chain.next().ok_or(Error::NoDataDescriptor)?;
                    let status_desc = desc_chain
                        .next_checked(access_platform, AccessType::Write)
                        .map_err(Error::InvalidDescriptor)?
                        .ok_or(Error::NoStatusDescriptor)?;
                    let ok = if is_tolerated_ctrl_command(ctrl_hdr) {
                        debug!(
                            "Ignoring unsupported but tolerated control command {ctrl_hdr:?}"
                        );
                        true
                    } else {
                        warn!("Unsupported command {ctrl_hdr:?}");
                        false
                    };
                    (ok, status_desc)
                }
            };

            desc_chain
                .memory()
                .write_slice(
                    (if ok { VIRTIO_NET_OK } else { VIRTIO_NET_ERR } as u8)
                        .as_bytes(),
                    status_desc.addr(),
                )
                .map_err(Error::GuestMemory)?;
            // Per the virtio spec the used length is bytes the device wrote
            // to device-writable descriptors; here just the 1-byte ack.
            queue
                .add_used(desc_chain.memory(), desc_chain.head_index(), 1)
                .map_err(Error::QueueAddUsed)?;

            if !queue
                .enable_notification(mem)
                .map_err(Error::QueueEnableNotification)?
            {
                break;
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::assert_matches;
    use std::mem::size_of;
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;
    use std::sync::atomic::Ordering;

    use virtio_bindings::virtio_net::VIRTIO_NET_F_MAC;
    use virtio_bindings::virtio_ring::VRING_DESC_F_NEXT;
    use virtio_bindings::virtio_ring::VRING_DESC_F_WRITE;
    use vm_memory::Bytes;
    use vm_memory::GuestAddress;
    use vm_virtio::queue::testing::VirtQueue as GuestQ;

    use super::*;
    use crate::GuestMemoryMmap;

    const TEST_MEM_SIZE: usize = 0x20_0000;
    const TEST_QUEUE_ADDR: u64 = 0x0010_0000;
    const TEST_HEADER_ADDR: u64 = 0x0011_0000;
    const TEST_DATA_ADDR: u64 = 0x0011_1000;
    const TEST_STATUS_ADDR: u64 = 0x0011_2000;
    const DESC_WRITE: u16 = VRING_DESC_F_WRITE as u16;

    fn setup_ctrl_queue(descs: &[(u64, u32, u16)]) -> (GuestMemoryMmap, Queue) {
        let mem =
            GuestMemoryMmap::from_ranges(&[(GuestAddress(0), TEST_MEM_SIZE)])
                .unwrap();
        let qsize = (descs.len() as u16).next_power_of_two();
        let guest_q = GuestQ::new(GuestAddress(TEST_QUEUE_ADDR), &mem, qsize);
        let last = descs.len() - 1;
        let next = u16::try_from(VRING_DESC_F_NEXT).unwrap();
        for (i, &(addr, len, flags)) in descs.iter().enumerate() {
            let (flags, next_idx) = if i < last {
                (flags | next, (i + 1) as u16)
            } else {
                (flags, 0)
            };
            guest_q.dtable[i].set(addr, len, flags, next_idx);
        }
        guest_q.avail.ring[0].set(0);
        guest_q.avail.idx.set(1);
        let queue = guest_q.create_queue();
        (mem, queue)
    }

    #[test]
    fn test_process_announce_ack_without_data_descriptor() {
        // ANNOUNCE_ACK carries only a readable header and writable status
        // descriptor, with no data descriptor between them.
        let (mem, mut queue) = setup_ctrl_queue(&[
            (TEST_HEADER_ADDR, size_of::<ControlHeader>() as u32, 0),
            (TEST_STATUS_ADDR, 1, DESC_WRITE),
        ]);

        mem.write_slice(
            (ControlHeader {
                class: VIRTIO_NET_CTRL_ANNOUNCE as u8,
                cmd: VIRTIO_NET_CTRL_ANNOUNCE_ACK as u8,
            })
            .as_bytes(),
            GuestAddress(TEST_HEADER_ADDR),
        )
        .unwrap();
        mem.write_slice(0xff_u8.as_bytes(), GuestAddress(TEST_STATUS_ADDR))
            .unwrap();

        let announce_pending = Arc::new(AtomicBool::new(true));
        let mut ctrl_q = CtrlQueue::new(
            Vec::new(),
            Arc::clone(&announce_pending),
            1,
            Arc::new(AtomicU16::new(1)),
            0,
        );

        ctrl_q.process(&mem, &mut queue, None).unwrap();

        assert!(!announce_pending.load(Ordering::Acquire));
        assert_eq!(
            mem.read_obj::<u8>(GuestAddress(TEST_STATUS_ADDR)).unwrap(),
            VIRTIO_NET_OK as u8
        );
    }

    /// Build a three-descriptor VIRTIO_NET_CTRL_MQ_VQ_PAIRS_SET request
    /// (readable header, readable le16 payload, writable status) and return the
    /// status byte the device wrote.
    fn run_mq_vq_pairs_set(
        requested: u16,
        max_virtqueue_pairs: u16,
    ) -> (u8, u16) {
        let (mem, mut queue) = setup_ctrl_queue(&[
            (TEST_HEADER_ADDR, size_of::<ControlHeader>() as u32, 0),
            (TEST_DATA_ADDR, size_of::<u16>() as u32, 0),
            (TEST_STATUS_ADDR, 1, DESC_WRITE),
        ]);

        mem.write_slice(
            (ControlHeader {
                class: VIRTIO_NET_CTRL_MQ as u8,
                cmd: VIRTIO_NET_CTRL_MQ_VQ_PAIRS_SET as u8,
            })
            .as_bytes(),
            GuestAddress(TEST_HEADER_ADDR),
        )
        .unwrap();
        mem.write_slice(requested.as_bytes(), GuestAddress(TEST_DATA_ADDR))
            .unwrap();
        mem.write_slice(0xff_u8.as_bytes(), GuestAddress(TEST_STATUS_ADDR))
            .unwrap();

        let curr_queue_pairs = Arc::new(AtomicU16::new(1));
        let mut ctrl_q = CtrlQueue::new(
            Vec::new(),
            Arc::new(AtomicBool::new(false)),
            max_virtqueue_pairs,
            Arc::clone(&curr_queue_pairs),
            0,
        );
        ctrl_q.process(&mem, &mut queue, None).unwrap();

        (
            mem.read_obj::<u8>(GuestAddress(TEST_STATUS_ADDR)).unwrap(),
            curr_queue_pairs.load(Ordering::Acquire),
        )
    }

    #[test]
    fn test_process_mq_vq_pairs_set_within_max_is_accepted() {
        // The spec permits any value up to max_virtqueue_pairs, so a request
        // for exactly that many pairs must be acknowledged.
        assert_eq!(run_mq_vq_pairs_set(4, 4), (VIRTIO_NET_OK as u8, 4));
        assert_eq!(run_mq_vq_pairs_set(1, 4), (VIRTIO_NET_OK as u8, 1));
    }

    #[test]
    fn test_process_mq_vq_pairs_set_above_max_is_rejected() {
        // "The driver MUST NOT request a virtqueue_pairs of 0 or greater than
        // max_virtqueue_pairs in the device configuration space."
        // Such a request must not be acknowledged as successful.
        assert_eq!(run_mq_vq_pairs_set(5, 4), (VIRTIO_NET_ERR as u8, 1));
        assert_eq!(run_mq_vq_pairs_set(0, 4), (VIRTIO_NET_ERR as u8, 1));
    }

    #[test]
    fn test_process_guest_offloads_without_data_descriptor_fails() {
        // GUEST_OFFLOADS_SET requires a data descriptor, so a header-only
        // chain must fail with NoDataDescriptor.
        let (mem, mut queue) = setup_ctrl_queue(&[(
            TEST_HEADER_ADDR,
            size_of::<ControlHeader>() as u32,
            0,
        )]);

        mem.write_slice(
            (ControlHeader {
                class: VIRTIO_NET_CTRL_GUEST_OFFLOADS as u8,
                cmd: VIRTIO_NET_CTRL_GUEST_OFFLOADS_SET as u8,
            })
            .as_bytes(),
            GuestAddress(TEST_HEADER_ADDR),
        )
        .unwrap();

        let mut ctrl_q = CtrlQueue::new(
            Vec::new(),
            Arc::new(AtomicBool::new(false)),
            1,
            Arc::new(AtomicU16::new(1)),
            0,
        );

        assert_matches!(
            ctrl_q.process(&mem, &mut queue, None),
            Err(Error::NoDataDescriptor)
        );
    }

    /// Build a control chain whose data and status descriptors have the given
    /// lengths and flags, process it, and return the result and status byte.
    fn run_ctrl_chain<
        T: FromBytes + IntoBytes + Immutable + Copy + Send + Sync,
    >(
        ctrl_hdr: ControlHeader,
        data: T,
        acked_features: u64,
        data_len: u32,
        data_flags: u16,
        status_len: u32,
        status_flags: u16,
    ) -> (Result<()>, u8) {
        let (mem, mut queue) = setup_ctrl_queue(&[
            (TEST_HEADER_ADDR, size_of::<ControlHeader>() as u32, 0),
            (TEST_DATA_ADDR, data_len, data_flags),
            (TEST_STATUS_ADDR, status_len, status_flags),
        ]);

        mem.write_slice(ctrl_hdr.as_bytes(), GuestAddress(TEST_HEADER_ADDR))
            .unwrap();
        mem.write_slice(data.as_bytes(), GuestAddress(TEST_DATA_ADDR))
            .unwrap();
        mem.write_slice(0xff_u8.as_bytes(), GuestAddress(TEST_STATUS_ADDR))
            .unwrap();

        let mut ctrl_q = CtrlQueue::new(
            Vec::new(),
            Arc::new(AtomicBool::new(false)),
            1,
            Arc::new(AtomicU16::new(1)),
            acked_features,
        );
        let result = ctrl_q.process(&mem, &mut queue, None);

        (
            result,
            mem.read_obj::<u8>(GuestAddress(TEST_STATUS_ADDR)).unwrap(),
        )
    }

    fn run_mq_chain(
        data_len: u32,
        data_flags: u16,
        status_len: u32,
        status_flags: u16,
    ) -> (Result<()>, u8) {
        run_ctrl_chain(
            ControlHeader {
                class: VIRTIO_NET_CTRL_MQ as u8,
                cmd: VIRTIO_NET_CTRL_MQ_VQ_PAIRS_SET as u8,
            },
            1u16,
            0,
            data_len,
            data_flags,
            status_len,
            status_flags,
        )
    }

    #[test]
    fn test_process_guest_offloads_feature_validation() {
        let guest_csum = 1 << VIRTIO_NET_F_GUEST_CSUM;
        let guest_tso4 = 1 << VIRTIO_NET_F_GUEST_TSO4;
        let mac = 1 << VIRTIO_NET_F_MAC;
        let acked_features = guest_csum | mac;
        let write = u16::try_from(VRING_DESC_F_WRITE).unwrap();

        for (features, expected_status) in [
            (mac, VIRTIO_NET_ERR),        // Non-offload bit.
            (guest_tso4, VIRTIO_NET_ERR), // Unacknowledged offload.
            (guest_csum, VIRTIO_NET_OK),  // Acknowledged offload.
            (guest_csum | mac, VIRTIO_NET_ERR), /* Offload and non-offload
                                           * bits. */
            (guest_csum | guest_tso4, VIRTIO_NET_ERR), /* Acknowledged and
                                                        * unacknowledged
                                                        * offloads. */
        ] {
            let (result, status) = run_ctrl_chain(
                ControlHeader {
                    class: VIRTIO_NET_CTRL_GUEST_OFFLOADS as u8,
                    cmd: VIRTIO_NET_CTRL_GUEST_OFFLOADS_SET as u8,
                },
                features,
                acked_features,
                size_of::<u64>() as u32,
                0,
                1,
                write,
            );
            result.unwrap();
            assert_eq!(status, expected_status as u8);
        }
    }

    #[test]
    fn test_process_rejects_status_descriptor_the_device_cannot_write() {
        // The status byte goes into the last descriptor, so the driver must
        // offer it as device-writable with room for one byte. A driver-only
        // descriptor and an empty one must both be refused before any write.
        let write = u16::try_from(VRING_DESC_F_WRITE).unwrap();
        let (result, status) = run_mq_chain(size_of::<u16>() as u32, 0, 1, 0);
        assert_matches!(
            result,
            Err(Error::InvalidDescriptor(
                CheckedDescriptorError::WrongDirection(_)
            ))
        );
        assert_eq!(status, 0xff);

        let (result, status) =
            run_mq_chain(size_of::<u16>() as u32, 0, 0, write);
        assert_matches!(
            result,
            Err(Error::InvalidDescriptor(
                CheckedDescriptorError::ZeroLength(_)
            ))
        );
        assert_eq!(status, 0xff);
    }

    #[test]
    fn test_process_rejects_data_descriptor_shorter_than_the_payload() {
        // The le16 queue-pair count is read from the data descriptor, which
        // must be driver-readable and at least two bytes long.
        let write = u16::try_from(VRING_DESC_F_WRITE).unwrap();
        let (result, status) = run_mq_chain(1, 0, 1, write);
        assert_matches!(result, Err(Error::DescriptorTooShort));
        assert_eq!(status, 0xff);

        let (result, status) =
            run_mq_chain(size_of::<u16>() as u32, write, 1, write);
        assert_matches!(
            result,
            Err(Error::InvalidDescriptor(
                CheckedDescriptorError::WrongDirection(_)
            ))
        );
        assert_eq!(status, 0xff);
    }

    #[test]
    fn test_process_rejects_out_of_range_status_before_side_effects() {
        const OOB_STATUS_ADDR: u64 = TEST_MEM_SIZE as u64;

        let (mem, mut queue) = setup_ctrl_queue(&[
            (TEST_HEADER_ADDR, size_of::<ControlHeader>() as u32, 0),
            (OOB_STATUS_ADDR, 1, DESC_WRITE),
        ]);
        mem.write_slice(
            (ControlHeader {
                class: VIRTIO_NET_CTRL_ANNOUNCE as u8,
                cmd: VIRTIO_NET_CTRL_ANNOUNCE_ACK as u8,
            })
            .as_bytes(),
            GuestAddress(TEST_HEADER_ADDR),
        )
        .unwrap();

        let announce_pending = Arc::new(AtomicBool::new(true));
        let mut ctrl_q = CtrlQueue::new(
            Vec::new(),
            Arc::clone(&announce_pending),
            1,
            Arc::new(AtomicU16::new(1)),
            0,
        );

        assert_matches!(
            ctrl_q.process(&mem, &mut queue, None),
            Err(Error::InvalidDescriptor(
                CheckedDescriptorError::InvalidAddress(GuestAddress(
                    OOB_STATUS_ADDR
                ))
            ))
        );
        assert!(announce_pending.load(Ordering::Acquire));
    }

    #[test]
    fn test_process_unsupported_command_skips_data_descriptor_translation() {
        use std::io;
        use std::sync::atomic::AtomicUsize;

        const GVA_OFFSET: u64 = 0x8000_0000;

        #[derive(Debug, Default)]
        struct CountingOffset {
            translations: AtomicUsize,
        }
        impl AccessPlatform for CountingOffset {
            fn translate_gva(
                &self,
                base: u64,
                _: u64,
                _: AccessType,
            ) -> io::Result<u64> {
                self.translations.fetch_add(1, Ordering::Relaxed);
                base.checked_sub(GVA_OFFSET)
                    .ok_or_else(|| io::Error::other("unmapped"))
            }
            fn translate_gpa(&self, base: u64, _: u64) -> io::Result<u64> {
                Ok(base + GVA_OFFSET)
            }
        }

        let (mem, mut queue) = setup_ctrl_queue(&[
            (
                TEST_HEADER_ADDR + GVA_OFFSET,
                size_of::<ControlHeader>() as u32,
                0,
            ),
            // The data descriptor is deliberately unmapped.
            (0x3000, 64, DESC_WRITE),
            (TEST_STATUS_ADDR + GVA_OFFSET, 1, DESC_WRITE),
        ]);
        mem.write_slice(
            (ControlHeader {
                class: 0xff,
                cmd: 0,
            })
            .as_bytes(),
            GuestAddress(TEST_HEADER_ADDR),
        )
        .unwrap();
        mem.write_obj(0xffu8, GuestAddress(TEST_STATUS_ADDR))
            .unwrap();

        let platform = CountingOffset::default();
        let mut ctrl_q = CtrlQueue::new(
            Vec::new(),
            Arc::new(AtomicBool::new(false)),
            1,
            Arc::new(AtomicU16::new(1)),
            0,
        );

        ctrl_q.process(&mem, &mut queue, Some(&platform)).unwrap();
        // Only the header and status descriptors need translation.
        assert_eq!(platform.translations.load(Ordering::Relaxed), 2);
        let status: u8 = mem.read_obj(GuestAddress(TEST_STATUS_ADDR)).unwrap();
        assert_eq!(status, VIRTIO_NET_ERR as u8);
    }
}
