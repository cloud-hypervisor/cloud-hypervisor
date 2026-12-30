// Copyright © 2026, Microsoft Corporation
//
// SPDX-License-Identifier: Apache-2.0 OR BSD-3-Clause
//

use std::io;
use std::ops::Deref;
use std::os::unix::io::AsRawFd;
use std::result;
use std::sync::Arc;
use std::time::SystemTime;
use std::time::UNIX_EPOCH;

use event_monitor::event;
use log::error;
use log::info;
use log::warn;
use seccompiler::SeccompAction;
use serde::Deserialize;
use serde::Serialize;
use thiserror::Error;
use virtio_queue::Queue;
use virtio_queue::QueueT;
use vm_memory::Address;
use vm_memory::Bytes;
use vm_memory::GuestAddressSpace;
use vm_memory::guest_memory;
use vm_migration::ComponentError;
use vm_migration::Migratable;
use vm_migration::Pausable;
use vm_migration::Snapshot;
use vm_migration::Snapshottable;
use vm_virtio::AccessPlatform;
use vm_virtio::AccessType;
use vm_virtio::checked_descriptor::CheckedDescriptorError;
use vm_virtio::checked_descriptor::DescriptorChainExt;
use vmm_sys_util::eventfd::EventFd;
use zerocopy::FromBytes;
use zerocopy::FromZeros;
use zerocopy::Immutable;
use zerocopy::IntoBytes;

use super::ActivateResult;
use super::EPOLL_HELPER_EVENT_LAST;
use super::EpollHelper;
use super::EpollHelperError;
use super::EpollHelperHandler;
use super::Error as DeviceError;
use super::FeatureResult;
use super::VIRTIO_F_ACCESS_PLATFORM;
use super::VIRTIO_F_VERSION_1;
use super::VirtioCommon;
use super::VirtioDevice;
use super::VirtioDeviceType;
use crate::GuestMemory;
use crate::VirtioInterrupt;
use crate::VirtioInterruptType;
use crate::device::ActivationContext;
use crate::seccomp_filters::Thread;
use crate::thread_helper::PauseCommon;

const QUEUE_SIZE: u16 = 256;
const QUEUE_SIZES: &[u16] = &[QUEUE_SIZE];

// New descriptors are pending on the virtio queue.
const QUEUE_AVAIL_EVENT: u16 = EPOLL_HELPER_EVENT_LAST + 1;

// Virtio RTC request message types
const VIRTIO_RTC_REQ_READ: u16 = 0x0001;
const VIRTIO_RTC_REQ_CFG: u16 = 0x1000;
const VIRTIO_RTC_REQ_CLOCK_CAP: u16 = 0x1001;
const VIRTIO_RTC_REQ_CROSS_CAP: u16 = 0x1002;

// Virtio RTC status codes
const VIRTIO_RTC_S_OK: u8 = 0;
const VIRTIO_RTC_S_EOPNOTSUPP: u8 = 2;
const VIRTIO_RTC_S_ENODEV: u8 = 3;
const VIRTIO_RTC_S_EINVAL: u8 = 4;
const VIRTIO_RTC_S_EIO: u8 = 5;

// Clock types
const VIRTIO_RTC_CLOCK_UTC_MAYBE_SMEARED: u8 = 4;
const VIRTIO_RTC_SMEAR_UNSPECIFIED: u8 = 0;

// Number of clocks exposed by this device
const NUM_CLOCKS: u16 = 1;

/// Request header: 8 bytes
#[derive(Copy, Clone, Debug, Default, FromBytes, Immutable, IntoBytes)]
#[repr(C)]
struct VirtioRtcReqHead {
    msg_type: u16,
    reserved: [u8; 6],
}

/// Response header: 8 bytes
#[derive(Copy, Clone, Debug, Default, FromBytes, Immutable, IntoBytes)]
#[repr(C)]
struct VirtioRtcRespHead {
    status: u8,
    reserved: [u8; 7],
}

/// Request body for READ and CLOCK_CAP (after head): 8 bytes
#[derive(Copy, Clone, Debug, Default, FromBytes, Immutable, IntoBytes)]
#[repr(C)]
struct VirtioRtcReqClockBody {
    clock_id: u16,
    reserved: [u8; 6],
}

/// Request body for CROSS_CAP (after head): 8 bytes
#[derive(Copy, Clone, Debug, Default, FromBytes, Immutable, IntoBytes)]
#[repr(C)]
struct VirtioRtcReqCrossCapBody {
    clock_id: u16,
    hw_counter: u8,
    reserved: [u8; 5],
}

/// CFG response: head (8) + num_clocks (2) + reserved (6) = 16 bytes
#[derive(Copy, Clone, Debug, Default, FromBytes, Immutable, IntoBytes)]
#[repr(C)]
struct VirtioRtcRespCfg {
    head: VirtioRtcRespHead,
    num_clocks: u16,
    reserved: [u8; 6],
}

/// CLOCK_CAP response: head (8) + type (1) + leap_second_smearing (1) + flags
/// (1) + reserved (5) = 16 bytes
#[derive(Copy, Clone, Debug, Default, FromBytes, Immutable, IntoBytes)]
#[repr(C)]
struct VirtioRtcRespClockCap {
    head: VirtioRtcRespHead,
    type_: u8,
    leap_second_smearing: u8,
    flags: u8,
    reserved: [u8; 5],
}

/// READ response: head (8) + clock_reading (8) = 16 bytes
#[derive(Copy, Clone, Debug, Default, FromBytes, Immutable, IntoBytes)]
#[repr(C)]
struct VirtioRtcRespRead {
    head: VirtioRtcRespHead,
    clock_reading: u64,
}

/// CROSS_CAP response: head (8) + flags (1) + reserved (7) = 16 bytes
#[derive(Copy, Clone, Debug, Default, FromBytes, Immutable, IntoBytes)]
#[repr(C)]
struct VirtioRtcRespCrossCap {
    head: VirtioRtcRespHead,
    flags: u8,
    reserved: [u8; 7],
}

/// Parsed request from guest.
enum VirtioRtcRequest {
    Cfg,
    ClockCap { clock_id: u16 },
    Read { clock_id: u16 },
    CrossCap { clock_id: u16, _hw_counter: u8 },
    Invalid,
    Unknown,
}

/// Response to be written back to the guest.
enum VirtioRtcResponse {
    Cfg(VirtioRtcRespCfg),
    ClockCap(VirtioRtcRespClockCap),
    Read(VirtioRtcRespRead),
    CrossCap(VirtioRtcRespCrossCap),
    Error(VirtioRtcRespHead),
}

#[derive(Error, Debug)]
enum Error {
    #[error("Descriptor chain too short")]
    DescriptorChainTooShort,
    #[error("Invalid descriptor")]
    InvalidDescriptor(#[source] CheckedDescriptorError),
    #[error("Descriptor too short")]
    DescriptorTooShort,
    #[error("Failed to read request from guest memory")]
    GuestMemoryRead(#[source] guest_memory::Error),
    #[error("Failed to write to guest memory")]
    GuestMemoryWrite(#[source] guest_memory::Error),
    #[error("Failed adding used index")]
    QueueAddUsed(#[source] virtio_queue::Error),
    #[error("Failed to get queue event")]
    ReadQueueEvent(#[source] io::Error),
    #[error("Failed to signal used queue")]
    SignalUsedQueue(#[source] DeviceError),
}

struct RtcEpollHandler {
    mem: GuestMemory,
    queue: Queue,
    interrupt_cb: Arc<dyn VirtioInterrupt>,
    queue_evt: EventFd,
    kill_evt: EventFd,
    pause_evt: EventFd,
    access_platform: Option<Arc<dyn AccessPlatform>>,
}

impl RtcEpollHandler {
    fn process_queue(&mut self) -> Result<bool, Error> {
        let mut used_descs = false;

        while let Some(mut desc_chain) =
            self.queue.pop_descriptor_chain(self.mem.memory())
        {
            let access_platform = self.access_platform.as_deref();

            // Process the descriptor chain and prepare the response.
            // If processing fails, we still need to add a used descriptor with
            // a response indicating the error. And continue the
            // loop to process the full queue, instead of breaking on the first
            // error.
            let resp_len = match Self::process_descriptor(
                access_platform,
                &mut desc_chain,
            ) {
                Ok(len) => len,
                Err(e) => {
                    error!("Failed to process virtio-rtc descriptor: {e}");
                    0
                }
            };

            self.queue
                .add_used(
                    desc_chain.memory(),
                    desc_chain.head_index(),
                    resp_len,
                )
                .map_err(Error::QueueAddUsed)?;

            used_descs = true;
        }

        Ok(used_descs)
    }

    fn process_descriptor<M>(
        access_platform: Option<&dyn AccessPlatform>,
        desc_chain: &mut virtio_queue::DescriptorChain<M>,
    ) -> Result<u32, Error>
    where
        M: Deref,
        M::Target: vm_memory::GuestMemoryBackend,
    {
        let req_desc = desc_chain
            .next_checked(access_platform, AccessType::Read)
            .map_err(Error::InvalidDescriptor)?
            .ok_or(Error::DescriptorChainTooShort)?;
        let req_len = req_desc.len();

        if req_len < size_of::<VirtioRtcReqHead>() as u32 {
            return Err(Error::DescriptorTooShort);
        }

        // Read the request header
        let mut req_head = VirtioRtcReqHead::new_zeroed();
        desc_chain
            .memory()
            .read_slice(req_head.as_mut_bytes(), req_desc.addr())
            .map_err(Error::GuestMemoryRead)?;

        let body_addr = req_desc
            .addr()
            .checked_add(size_of::<VirtioRtcReqHead>() as u64)
            .ok_or_else(|| {
                Error::GuestMemoryRead(
                    guest_memory::Error::InvalidGuestAddress(req_desc.addr()),
                )
            })?;

        // Parse the full request based on msg_type
        let request = match req_head.msg_type {
            VIRTIO_RTC_REQ_CFG => VirtioRtcRequest::Cfg,
            VIRTIO_RTC_REQ_CLOCK_CAP => {
                if req_len
                    < (size_of::<VirtioRtcReqHead>()
                        + size_of::<VirtioRtcReqClockBody>())
                        as u32
                {
                    VirtioRtcRequest::Invalid
                } else {
                    let mut body = VirtioRtcReqClockBody::new_zeroed();
                    desc_chain
                        .memory()
                        .read_slice(body.as_mut_bytes(), body_addr)
                        .map_err(Error::GuestMemoryRead)?;
                    VirtioRtcRequest::ClockCap {
                        clock_id: body.clock_id,
                    }
                }
            }
            VIRTIO_RTC_REQ_READ => {
                if req_len
                    < (size_of::<VirtioRtcReqHead>()
                        + size_of::<VirtioRtcReqClockBody>())
                        as u32
                {
                    VirtioRtcRequest::Invalid
                } else {
                    let mut body = VirtioRtcReqClockBody::new_zeroed();
                    desc_chain
                        .memory()
                        .read_slice(body.as_mut_bytes(), body_addr)
                        .map_err(Error::GuestMemoryRead)?;
                    VirtioRtcRequest::Read {
                        clock_id: body.clock_id,
                    }
                }
            }
            VIRTIO_RTC_REQ_CROSS_CAP => {
                if req_len
                    < (size_of::<VirtioRtcReqHead>()
                        + size_of::<VirtioRtcReqCrossCapBody>())
                        as u32
                {
                    VirtioRtcRequest::Invalid
                } else {
                    let mut body = VirtioRtcReqCrossCapBody::new_zeroed();
                    desc_chain
                        .memory()
                        .read_slice(body.as_mut_bytes(), body_addr)
                        .map_err(Error::GuestMemoryRead)?;
                    VirtioRtcRequest::CrossCap {
                        clock_id: body.clock_id,
                        _hw_counter: body.hw_counter,
                    }
                }
            }
            _ => VirtioRtcRequest::Unknown,
        };

        let response = Self::handle_request(&request);

        let resp_desc = desc_chain
            .next_checked(access_platform, AccessType::Write)
            .map_err(Error::InvalidDescriptor)?
            .ok_or(Error::DescriptorChainTooShort)?;

        let resp_len = match &response {
            VirtioRtcResponse::Cfg(_) => size_of::<VirtioRtcRespCfg>() as u32,
            VirtioRtcResponse::ClockCap(_) => {
                size_of::<VirtioRtcRespClockCap>() as u32
            }
            VirtioRtcResponse::Read(_) => size_of::<VirtioRtcRespRead>() as u32,
            VirtioRtcResponse::CrossCap(_) => {
                size_of::<VirtioRtcRespCrossCap>() as u32
            }
            VirtioRtcResponse::Error(_) => {
                size_of::<VirtioRtcRespHead>() as u32
            }
        };

        if resp_desc.len() < resp_len {
            // If the write-only buffer can at least hold the response head,
            // write an EINVAL status per the spec.
            if resp_desc.len() >= size_of::<VirtioRtcRespHead>() as u32 {
                let einval = VirtioRtcRespHead {
                    status: VIRTIO_RTC_S_EINVAL,
                    ..Default::default()
                };
                desc_chain
                    .memory()
                    .write_slice(einval.as_bytes(), resp_desc.addr())
                    .map_err(Error::GuestMemoryWrite)?;
                return Ok(size_of::<VirtioRtcRespHead>() as u32);
            }
            return Err(Error::DescriptorTooShort);
        }

        match &response {
            VirtioRtcResponse::Cfg(resp) => {
                desc_chain
                    .memory()
                    .write_slice((*resp).as_bytes(), resp_desc.addr())
                    .map_err(Error::GuestMemoryWrite)?;
            }
            VirtioRtcResponse::ClockCap(resp) => {
                desc_chain
                    .memory()
                    .write_slice((*resp).as_bytes(), resp_desc.addr())
                    .map_err(Error::GuestMemoryWrite)?;
            }
            VirtioRtcResponse::Read(resp) => {
                desc_chain
                    .memory()
                    .write_slice((*resp).as_bytes(), resp_desc.addr())
                    .map_err(Error::GuestMemoryWrite)?;
            }
            VirtioRtcResponse::CrossCap(resp) => {
                desc_chain
                    .memory()
                    .write_slice((*resp).as_bytes(), resp_desc.addr())
                    .map_err(Error::GuestMemoryWrite)?;
            }
            VirtioRtcResponse::Error(resp) => {
                warn!(
                    "virtio-rtc: responding with error status {}",
                    resp.status
                );
                desc_chain
                    .memory()
                    .write_slice((*resp).as_bytes(), resp_desc.addr())
                    .map_err(Error::GuestMemoryWrite)?;
            }
        }

        Ok(resp_len)
    }

    fn handle_request(req: &VirtioRtcRequest) -> VirtioRtcResponse {
        match req {
            VirtioRtcRequest::Cfg => VirtioRtcResponse::Cfg(VirtioRtcRespCfg {
                head: VirtioRtcRespHead {
                    status: VIRTIO_RTC_S_OK,
                    ..Default::default()
                },
                num_clocks: NUM_CLOCKS,
                ..Default::default()
            }),
            VirtioRtcRequest::ClockCap { clock_id } => match clock_id {
                0 => VirtioRtcResponse::ClockCap(VirtioRtcRespClockCap {
                    head: VirtioRtcRespHead {
                        status: VIRTIO_RTC_S_OK,
                        ..Default::default()
                    },
                    type_: VIRTIO_RTC_CLOCK_UTC_MAYBE_SMEARED,
                    leap_second_smearing: VIRTIO_RTC_SMEAR_UNSPECIFIED,
                    flags: 0, // alarm not supported
                    ..Default::default()
                }),
                _ => VirtioRtcResponse::ClockCap(VirtioRtcRespClockCap {
                    head: VirtioRtcRespHead {
                        status: VIRTIO_RTC_S_ENODEV,
                        ..Default::default()
                    },
                    ..Default::default()
                }),
            },
            VirtioRtcRequest::Read { clock_id } => match clock_id {
                // Use CLOCK_REALTIME (SystemTime) intentionally: this is the
                // PTP reference clock for chronyd in MSHV L2
                // guests, so readings must track the L1 host's
                // NTP-disciplined wall clock. CLOCK_MONOTONIC would drift from
                // L1 wall time as NTP adjusts, causing L2-L1
                // divergence.
                0 => match SystemTime::now().duration_since(UNIX_EPOCH) {
                    Ok(now) => {
                        let nanos = now.as_nanos();
                        if nanos > u64::MAX as u128 {
                            return VirtioRtcResponse::Read(
                                VirtioRtcRespRead {
                                    head: VirtioRtcRespHead {
                                        status: VIRTIO_RTC_S_EIO,
                                        ..Default::default()
                                    },
                                    ..Default::default()
                                },
                            );
                        }
                        VirtioRtcResponse::Read(VirtioRtcRespRead {
                            head: VirtioRtcRespHead {
                                status: VIRTIO_RTC_S_OK,
                                ..Default::default()
                            },
                            clock_reading: nanos as u64,
                        })
                    }
                    Err(_) => VirtioRtcResponse::Read(VirtioRtcRespRead {
                        head: VirtioRtcRespHead {
                            status: VIRTIO_RTC_S_EIO,
                            ..Default::default()
                        },
                        ..Default::default()
                    }),
                },
                _ => VirtioRtcResponse::Read(VirtioRtcRespRead {
                    head: VirtioRtcRespHead {
                        status: VIRTIO_RTC_S_ENODEV,
                        ..Default::default()
                    },
                    ..Default::default()
                }),
            },
            VirtioRtcRequest::CrossCap { clock_id, .. } => match clock_id {
                0 => VirtioRtcResponse::CrossCap(VirtioRtcRespCrossCap {
                    head: VirtioRtcRespHead {
                        status: VIRTIO_RTC_S_OK,
                        ..Default::default()
                    },
                    flags: 0, // no cross-timestamping support
                    ..Default::default()
                }),
                _ => VirtioRtcResponse::CrossCap(VirtioRtcRespCrossCap {
                    head: VirtioRtcRespHead {
                        status: VIRTIO_RTC_S_ENODEV,
                        ..Default::default()
                    },
                    ..Default::default()
                }),
            },
            VirtioRtcRequest::Invalid => {
                VirtioRtcResponse::Error(VirtioRtcRespHead {
                    status: VIRTIO_RTC_S_EINVAL,
                    ..Default::default()
                })
            }
            VirtioRtcRequest::Unknown => {
                VirtioRtcResponse::Error(VirtioRtcRespHead {
                    status: VIRTIO_RTC_S_EOPNOTSUPP,
                    ..Default::default()
                })
            }
        }
    }

    fn signal_used_queue(&self) -> result::Result<(), DeviceError> {
        self.interrupt_cb
            .trigger(VirtioInterruptType::Queue(0))
            .map_err(DeviceError::FailedSignalingUsedQueue)
    }

    fn run(
        &mut self,
        pause_common: &PauseCommon,
    ) -> result::Result<(), EpollHelperError> {
        let mut helper = EpollHelper::new(&self.kill_evt, &self.pause_evt)?;
        helper.add_event(self.queue_evt.as_raw_fd(), QUEUE_AVAIL_EVENT)?;
        helper.run(pause_common, self)?;

        Ok(())
    }
}

impl EpollHelperHandler for RtcEpollHandler {
    fn handle_event(
        &mut self,
        _helper: &mut EpollHelper,
        event: &epoll::Event,
    ) -> result::Result<(), EpollHelperError> {
        let ev_type = event.data as u16;
        match ev_type {
            QUEUE_AVAIL_EVENT => {
                self.queue_evt
                    .read()
                    .map_err(Error::ReadQueueEvent)
                    .map_err(|e| EpollHelperError::HandleEvent(e.into()))?;
                let needs_notification = self
                    .process_queue()
                    .map_err(|e| EpollHelperError::ProcessQueue(e.into()))?;
                if needs_notification {
                    self.signal_used_queue()
                        .map_err(Error::SignalUsedQueue)
                        .map_err(|e| EpollHelperError::HandleEvent(e.into()))?;
                }
            }
            _ => {
                return Err(EpollHelperError::UnexpectedEvent(ev_type));
            }
        }
        Ok(())
    }
}

/// Virtio RTC device exposing high-resolution host clocks to the guest.
pub struct Rtc {
    common: VirtioCommon,
    id: String,
    seccomp_action: SeccompAction,
    exit_evt: EventFd,
}

#[derive(Deserialize, Serialize)]
pub struct RtcState {
    pub avail_features: u64,
    pub acked_features: u64,
}

impl Rtc {
    /// Create a new virtio RTC device.
    pub fn new(
        id: String,
        access_platform_enabled: bool,
        seccomp_action: SeccompAction,
        exit_evt: EventFd,
        state: Option<RtcState>,
    ) -> io::Result<Rtc> {
        let (avail_features, acked_features, paused) =
            if let Some(state) = state {
                info!("Restoring virtio-rtc {id}");
                (state.avail_features, state.acked_features, true)
            } else {
                let mut avail_features = 1u64 << VIRTIO_F_VERSION_1;

                if access_platform_enabled {
                    avail_features |= 1u64 << VIRTIO_F_ACCESS_PLATFORM;
                }

                (avail_features, 0, false)
            };

        Ok(Rtc {
            common: VirtioCommon {
                device_type: VirtioDeviceType::Rtc as u32,
                queue_sizes: QUEUE_SIZES.to_vec(),
                avail_features,
                acked_features,
                min_queues: 1,
                ..VirtioCommon::new(paused)?
            },
            id,
            seccomp_action,
            exit_evt,
        })
    }

    fn state(&self) -> RtcState {
        RtcState {
            avail_features: self.common.avail_features,
            acked_features: self.common.acked_features,
        }
    }

    #[cfg(fuzzing)]
    pub fn wait_for_epoll_threads(&mut self) {
        self.common.wait_for_epoll_threads();
    }
}

impl VirtioDevice for Rtc {
    fn config_size(&self) -> Option<u64> {
        Some(0)
    }

    fn device_type(&self) -> u32 {
        self.common.device_type
    }

    fn queue_max_sizes(&self) -> &[u16] {
        &self.common.queue_sizes
    }

    fn features(&self) -> u64 {
        self.common.avail_features
    }

    fn ack_features(&mut self, value: u64) {
        self.common.ack_features(value);
    }

    fn check_features(&self) -> FeatureResult {
        self.common.check_features()
    }

    fn activate(&mut self, context: ActivationContext) -> ActivateResult {
        let ActivationContext {
            mem,
            interrupt_cb,
            mut queues,
            device_status,
            ..
        } = context;
        self.common.activate(&queues, Arc::clone(&interrupt_cb))?;
        let (kill_evt, pause_evt) = self.common.dup_eventfds()?;

        let (_, queue, queue_evt) = queues.remove(0);

        let mut handler = RtcEpollHandler {
            mem,
            queue,
            interrupt_cb: Arc::clone(&interrupt_cb),
            queue_evt,
            kill_evt,
            pause_evt,
            access_platform: self.common.access_platform(),
        };

        self.common.spawn_worker(
            &self.id,
            &self.seccomp_action,
            Thread::VirtioRtc,
            &self.exit_evt,
            Arc::clone(&device_status),
            Arc::clone(&interrupt_cb),
            move |pause_common| handler.run(pause_common),
        )?;

        event!("virtio-device", "activated", "id", &self.id);
        Ok(())
    }

    fn reset(&mut self) {
        self.common.reset();
        event!("virtio-device", "reset", "id", &self.id);
    }

    fn set_access_platform(
        &mut self,
        access_platform: Arc<dyn AccessPlatform>,
    ) {
        self.common.set_access_platform(access_platform);
    }

    fn access_platform(&self) -> Option<Arc<dyn AccessPlatform>> {
        self.common.access_platform()
    }
}

impl Pausable for Rtc {
    fn pause(&mut self) -> result::Result<(), ComponentError> {
        self.common.pause()
    }

    fn resume(&mut self) -> result::Result<(), ComponentError> {
        self.common.resume()
    }
}

impl Snapshottable for Rtc {
    fn id(&self) -> String {
        self.id.clone()
    }

    fn snapshot(&mut self) -> result::Result<Snapshot, ComponentError> {
        Snapshot::new_from_state(&self.state())
    }
}

impl Migratable for Rtc {}
