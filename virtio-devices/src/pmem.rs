// Copyright 2019 The Chromium OS Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.
//
// Copyright © 2019 Intel Corporation
//
// SPDX-License-Identifier: Apache-2.0 AND BSD-3-Clause

use std::fs::File;
use std::io;
use std::ops::Deref;
use std::os::unix::io::AsRawFd;
use std::result;
use std::sync::Arc;
use std::sync::Mutex;

use event_monitor::event;
use log::error;
use log::info;
use log::warn;
use pci::PciBarRegion;
use pci::UNASSIGNED_BAR_ADDRESS;
use seccompiler::SeccompAction;
use serde::Deserialize;
use serde::Serialize;
use thiserror::Error;
use virtio_queue::DescriptorChain;
use virtio_queue::Queue;
use virtio_queue::QueueT;
use vm_memory::Address;
use vm_memory::Bytes;
use vm_memory::GuestAddress;
use vm_memory::GuestAddressSpace;
use vm_memory::GuestMemoryBackend;
use vm_memory::GuestMemoryError;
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

use super::ActivateError;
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
use crate::device::VirtioSharedMemory;
use crate::device::VirtioSharedMemoryList;
use crate::seccomp_filters::Thread;
use crate::thread_helper::PauseCommon;

const QUEUE_SIZE: u16 = 256;
const QUEUE_SIZES: &[u16] = &[QUEUE_SIZE];

const VIRTIO_PMEM_REQ_TYPE_FLUSH: u32 = 0;
const VIRTIO_PMEM_RESP_TYPE_OK: u32 = 0;
const VIRTIO_PMEM_RESP_TYPE_ERR: u32 = u32::MAX;

// New descriptors are pending on the virtio queue.
const QUEUE_AVAIL_EVENT: u16 = EPOLL_HELPER_EVENT_LAST + 1;

#[derive(
    Copy,
    Clone,
    Debug,
    Default,
    Serialize,
    Deserialize,
    FromBytes,
    Immutable,
    IntoBytes,
)]
#[repr(C)]
struct VirtioPmemConfig {
    start: u64,
    size: u64,
}

#[derive(Copy, Clone, Debug, Default, FromBytes, Immutable, IntoBytes)]
#[repr(C)]
struct VirtioPmemReq {
    type_: u32,
}

#[derive(Copy, Clone, Debug, Default, FromBytes, Immutable, IntoBytes)]
#[repr(C)]
struct VirtioPmemResp {
    ret: u32,
}

#[derive(Error, Debug)]
enum Error {
    #[error("Bad guest memory addresses")]
    GuestMemory(#[source] GuestMemoryError),
    #[error("Invalid descriptor")]
    InvalidDescriptor(#[source] CheckedDescriptorError),
    #[error("Descriptor chain too short")]
    DescriptorChainTooShort,
    #[error("Buffer length too small")]
    BufferLengthTooSmall,
    #[error("Invalid request")]
    InvalidRequest,
    #[error("Failed adding used index")]
    QueueAddUsed(#[source] virtio_queue::Error),
    #[error("Failed to get queue event")]
    ReadQueueEvent(#[source] io::Error),
    #[error("Failed to signal used queue")]
    SignalUsedQueue(#[source] DeviceError),
}

#[derive(Debug, PartialEq, Eq)]
enum RequestType {
    Flush,
    Unknown(u32),
}

struct Request {
    type_: RequestType,
    status_addr: GuestAddress,
}

impl Request {
    fn parse<M>(
        desc_chain: &mut DescriptorChain<M>,
        access_platform: Option<&dyn AccessPlatform>,
    ) -> result::Result<Request, Error>
    where
        M: Deref,
        M::Target: GuestMemoryBackend,
    {
        let desc = desc_chain
            .next_checked(access_platform, AccessType::Read)
            .map_err(Error::InvalidDescriptor)?
            .ok_or(Error::DescriptorChainTooShort)?;

        if (desc.len() as usize) < size_of::<VirtioPmemReq>() {
            return Err(Error::InvalidRequest);
        }

        let mut request = VirtioPmemReq::new_zeroed();
        desc_chain
            .memory()
            .read_slice(request.as_mut_bytes(), desc.addr())
            .map_err(Error::GuestMemory)?;

        let request_type = match request.type_ {
            VIRTIO_PMEM_REQ_TYPE_FLUSH => RequestType::Flush,
            t => RequestType::Unknown(t),
        };

        let status_desc = desc_chain
            .next_checked(access_platform, AccessType::Write)
            .map_err(Error::InvalidDescriptor)?
            .ok_or(Error::DescriptorChainTooShort)?;

        if (status_desc.len() as usize) < size_of::<VirtioPmemResp>() {
            return Err(Error::BufferLengthTooSmall);
        }

        Ok(Request {
            type_: request_type,
            status_addr: status_desc.addr(),
        })
    }
}

struct PmemEpollHandler {
    mem: GuestMemory,
    queue: Queue,
    disk: Option<File>,
    interrupt_cb: Arc<dyn VirtioInterrupt>,
    queue_evt: EventFd,
    kill_evt: EventFd,
    pause_evt: EventFd,
    access_platform: Option<Arc<dyn AccessPlatform>>,
}

impl PmemEpollHandler {
    fn process_queue(&mut self) -> result::Result<bool, Error> {
        let mut used_descs = false;
        while let Some(mut desc_chain) =
            self.queue.pop_descriptor_chain(self.mem.memory())
        {
            let len = match Request::parse(
                &mut desc_chain,
                self.access_platform.as_deref(),
            ) {
                Ok(ref req) => {
                    let status_code = match req.type_ {
                        RequestType::Flush => match self.disk.as_ref() {
                            None => VIRTIO_PMEM_RESP_TYPE_OK,
                            Some(disk) => match disk.sync_all() {
                                Ok(()) => VIRTIO_PMEM_RESP_TYPE_OK,
                                Err(e) => {
                                    error!("Failed flushing disk image: {e}");
                                    VIRTIO_PMEM_RESP_TYPE_ERR
                                }
                            },
                        },
                        RequestType::Unknown(t) => {
                            warn!("Unknown request type: {t}");
                            VIRTIO_PMEM_RESP_TYPE_ERR
                        }
                    };

                    let resp = VirtioPmemResp { ret: status_code };
                    match desc_chain
                        .memory()
                        .write_slice(resp.as_bytes(), req.status_addr)
                    {
                        Ok(_) => size_of::<VirtioPmemResp>() as u32,
                        Err(e) => {
                            error!("bad guest memory address: {e}");
                            0
                        }
                    }
                }
                Err(e) => {
                    error!("Failed to parse available descriptor chain: {e}");
                    0
                }
            };

            self.queue
                .add_used(desc_chain.memory(), desc_chain.head_index(), len)
                .map_err(Error::QueueAddUsed)?;
            used_descs = true;
        }

        Ok(used_descs)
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

impl EpollHelperHandler for PmemEpollHandler {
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

pub struct Pmem {
    common: VirtioCommon,
    id: String,
    disk: Option<File>,
    config: VirtioPmemConfig,
    mapping: Arc<Mutex<PciBarRegion>>,
    // False when restoring a snapshot that predates the pmem PCI BAR and uses
    // a fixed MMIO mapping instead.
    bar_backed: bool,
    seccomp_action: SeccompAction,
    exit_evt: EventFd,
}

#[derive(Serialize, Deserialize)]
pub struct PmemState {
    avail_features: u64,
    acked_features: u64,
    config: VirtioPmemConfig,
}

impl Pmem {
    #[expect(clippy::too_many_arguments)]
    pub fn new(
        id: String,
        disk: Option<File>,
        mapping: PciBarRegion,
        bar_backed: bool,
        access_platform_enabled: bool,
        seccomp_action: SeccompAction,
        exit_evt: EventFd,
        state: Option<PmemState>,
    ) -> io::Result<Pmem> {
        let (avail_features, acked_features, config, paused) =
            if let Some(state) = state {
                info!("Restoring virtio-pmem {id}");
                let size = u64::from_le(state.config.size);
                if size != mapping.size() as u64 {
                    return Err(io::Error::other(format!(
                        "Size {:#x} differs from the restored size {size:#x}",
                        mapping.size()
                    )));
                }
                (
                    state.avail_features,
                    state.acked_features,
                    state.config,
                    true,
                )
            } else {
                let config = VirtioPmemConfig {
                    start: UNASSIGNED_BAR_ADDRESS.to_le(),
                    size: (mapping.size() as u64).to_le(),
                };

                let mut avail_features = 1u64 << VIRTIO_F_VERSION_1;

                if access_platform_enabled {
                    avail_features |= 1u64 << VIRTIO_F_ACCESS_PLATFORM;
                }
                (avail_features, 0, config, false)
            };

        Ok(Pmem {
            common: VirtioCommon {
                device_type: VirtioDeviceType::Pmem as u32,
                queue_sizes: QUEUE_SIZES.to_vec(),
                avail_features,
                acked_features,
                min_queues: 1,
                ..VirtioCommon::new(paused)?
            },
            id,
            disk,
            config,
            mapping: Arc::new(Mutex::new(mapping)),
            bar_backed,
            seccomp_action,
            exit_evt,
        })
    }

    fn state(&self) -> PmemState {
        PmemState {
            avail_features: self.common.avail_features,
            acked_features: self.common.acked_features,
            config: self.config,
        }
    }

    #[cfg(fuzzing)]
    pub fn wait_for_epoll_threads(&mut self) {
        self.common.wait_for_epoll_threads();
    }
}

impl VirtioDevice for Pmem {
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

    fn read_config(&self, offset: u64, data: &mut [u8]) {
        // Read the base address from the mapping so guest BAR assignment and
        // relocation are reflected in the virtio-pmem config space.
        let config = VirtioPmemConfig {
            start: self
                .mapping
                .lock()
                .unwrap()
                .bar_address()
                .map_or(UNASSIGNED_BAR_ADDRESS, |address| address.raw_value())
                .to_le(),
            ..self.config
        };
        self.read_config_from_slice(config.as_bytes(), offset, data);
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
        let disk = self
            .disk
            .as_ref()
            .map(File::try_clone)
            .transpose()
            .map_err(ActivateError::CloneBackingFile)?;

        let (_, queue, queue_evt) = queues.remove(0);

        let mut handler = PmemEpollHandler {
            mem,
            queue,
            disk,
            interrupt_cb: Arc::clone(&interrupt_cb),
            queue_evt,
            kill_evt,
            pause_evt,
            access_platform: self.common.access_platform(),
        };

        self.common.spawn_worker(
            &self.id,
            &self.seccomp_action,
            Thread::VirtioPmem,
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

    fn is_removable(&self) -> bool {
        true
    }

    fn get_shm_regions(&self) -> Option<VirtioSharedMemoryList> {
        if !self.bar_backed {
            return None;
        }
        Some(VirtioSharedMemoryList {
            mapping: Arc::clone(&self.mapping),
            region_list: vec![VirtioSharedMemory {
                offset: 0,
                len: u64::from_le(self.config.size),
            }],
        })
    }
}

impl Pausable for Pmem {
    fn pause(&mut self) -> result::Result<(), ComponentError> {
        self.common.pause()
    }

    fn resume(&mut self) -> result::Result<(), ComponentError> {
        self.common.resume()
    }
}

impl Snapshottable for Pmem {
    fn id(&self) -> String {
        self.id.clone()
    }

    fn snapshot(&mut self) -> result::Result<Snapshot, ComponentError> {
        Snapshot::new_from_state(&self.state())
    }
}

impl Migratable for Pmem {}

#[cfg(test)]
mod tests {
    use virtio_bindings::virtio_ring::VRING_DESC_F_NEXT;
    use virtio_bindings::virtio_ring::VRING_DESC_F_WRITE;
    use vm_virtio::queue::testing::VirtQueue;
    use vmm_sys_util::eventfd::EFD_NONBLOCK;

    use super::*;
    use crate::vsock::tests::NoopVirtioInterrupt;

    fn run_request(disk: Option<File>, request_type: u32) -> [u8; 4] {
        let guest_memory =
            GuestMemory::from_ranges(&[(GuestAddress(0), 0x10000)]).unwrap();
        let mem = guest_memory.memory();
        let queue = VirtQueue::new(GuestAddress(0x1000), &*mem, 2);
        mem.write_slice(&request_type.to_le_bytes(), GuestAddress(0x2000))
            .unwrap();
        queue.dtable[0].set(0x2000, 4, VRING_DESC_F_NEXT as u16, 1);
        queue.dtable[1].set(0x3000, 4, VRING_DESC_F_WRITE as u16, 0);
        queue.avail.ring[0].set(0);
        queue.avail.idx.set(1);
        let evt = || EventFd::new(EFD_NONBLOCK).unwrap();
        let mut handler = PmemEpollHandler {
            mem: guest_memory.clone(),
            queue: queue.create_queue(),
            disk,
            interrupt_cb: Arc::new(NoopVirtioInterrupt {}),
            queue_evt: evt(),
            kill_evt: evt(),
            pause_evt: evt(),
            access_platform: None,
        };

        assert!(handler.process_queue().unwrap());
        assert_eq!(queue.used.idx.get(), 1);
        let mut response = [0; 4];
        mem.read_slice(&mut response, GuestAddress(0x3000)).unwrap();
        response
    }

    #[test]
    fn test_failed_flush_and_unknown_request_response() {
        for request_type in [VIRTIO_PMEM_REQ_TYPE_FLUSH, 1] {
            let response = run_request(
                Some(File::open("/dev/null").unwrap()),
                request_type,
            );
            // Per spec: must return -1 on failure.
            assert_eq!(response, [0xff; 4], "request type {request_type}");
        }
    }

    #[test]
    fn test_flush_without_backing_file_succeeds() {
        assert_eq!(
            run_request(None, VIRTIO_PMEM_REQ_TYPE_FLUSH),
            VIRTIO_PMEM_RESP_TYPE_OK.to_le_bytes()
        );
        assert_eq!(
            run_request(None, 1),
            VIRTIO_PMEM_RESP_TYPE_ERR.to_le_bytes()
        );
    }
}
