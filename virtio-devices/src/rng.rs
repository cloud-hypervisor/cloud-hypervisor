// Copyright 2017 The Chromium OS Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.
//
// SPDX-License-Identifier: Apache-2.0 AND BSD-3-Clause

use std::fs::File;
use std::os::unix::io::AsRawFd;
use std::sync::Arc;
use std::{io, result};

use event_monitor::event;
use log::{error, info, warn};
use seccompiler::SeccompAction;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use virtio_queue::{Queue, QueueT};
use vm_memory::GuestAddressSpace;
use vm_migration::{Migratable, MigratableError, Pausable, Snapshot, Snapshottable, Transportable};
use vm_virtio::checked_descriptor::QueueExt;
use vm_virtio::{AccessPlatform, AccessType};
use vmm_sys_util::eventfd::EventFd;

use super::{
    ActivateError, ActivateResult, EPOLL_HELPER_EVENT_LAST, EpollHelper, EpollHelperError,
    EpollHelperHandler, Error as DeviceError, FeatureResult, VIRTIO_F_ACCESS_PLATFORM,
    VIRTIO_F_VERSION_1, VirtioCommon, VirtioDevice, VirtioDeviceType,
};
use crate::device::ActivationContext;
use crate::seccomp_filters::Thread;
use crate::thread_helper::PauseCommon;
use crate::{GuestMemory, VirtioInterrupt, VirtioInterruptType};

const QUEUE_SIZE: u16 = 256;
const QUEUE_SIZES: &[u16] = &[QUEUE_SIZE];

// New descriptors are pending on the virtio queue.
const QUEUE_AVAIL_EVENT: u16 = EPOLL_HELPER_EVENT_LAST + 1;

#[derive(Error, Debug)]
enum Error {
    #[error("Failed adding used index")]
    QueueAddUsed(#[source] virtio_queue::Error),
    #[error("Failed to get queue event")]
    ReadQueueEvent(#[source] io::Error),
    #[error("Failed to signal used queue")]
    SignalUsedQueue(#[source] DeviceError),
}

struct RngEpollHandler {
    mem: GuestMemory,
    queue: Queue,
    random_file: File,
    interrupt_cb: Arc<dyn VirtioInterrupt>,
    queue_evt: EventFd,
    kill_evt: EventFd,
    pause_evt: EventFd,
    access_platform: Option<Arc<dyn AccessPlatform>>,
}

impl RngEpollHandler {
    fn process_queue(&mut self) -> result::Result<bool, Error> {
        let queue = &mut self.queue;

        let mut used_descs = false;
        while let Some(mut desc_chain) = queue.pop_checked_chain(
            self.mem.memory(),
            self.access_platform.as_deref(),
            AccessType::Write,
        ) {
            let mut total_len: usize = 0;

            while let Some(Ok(desc)) = desc_chain.next() {
                match desc.read_volatile_from(
                    desc_chain.memory(),
                    &mut self.random_file,
                    desc.len() as usize,
                    0,
                ) {
                    Ok(written) => total_len += written,
                    Err(e) => {
                        warn!("Failed to read entropy into descriptor: {e}");
                        break;
                    }
                }
            }

            queue
                .add_used(
                    desc_chain.memory(),
                    desc_chain.head_index(),
                    total_len as u32,
                )
                .map_err(Error::QueueAddUsed)?;
            used_descs = true;
        }

        Ok(used_descs)
    }

    fn signal_used_queue(&self) -> result::Result<(), DeviceError> {
        self.interrupt_cb
            .trigger(VirtioInterruptType::Queue(0))
            .map_err(|e| {
                error!("Failed to signal used queue: {e}");
                DeviceError::FailedSignalingUsedQueue(e)
            })
    }

    fn run(&mut self, pause_common: &PauseCommon) -> result::Result<(), EpollHelperError> {
        let mut helper = EpollHelper::new(&self.kill_evt, &self.pause_evt)?;
        helper.add_event(self.queue_evt.as_raw_fd(), QUEUE_AVAIL_EVENT)?;
        helper.run(pause_common, self)?;

        Ok(())
    }
}

impl EpollHelperHandler for RngEpollHandler {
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

/// Virtio device for exposing entropy to the guest OS through virtio.
pub struct Rng {
    common: VirtioCommon,
    id: String,
    random_file: Option<File>,
    seccomp_action: SeccompAction,
    exit_evt: EventFd,
}

#[derive(Deserialize, Serialize)]
pub struct RngState {
    pub avail_features: u64,
    pub acked_features: u64,
}

impl Rng {
    /// Create a new virtio rng device that gets random data from /dev/urandom.
    pub fn new(
        id: String,
        path: &str,
        access_platform_enabled: bool,
        seccomp_action: SeccompAction,
        exit_evt: EventFd,
        state: Option<RngState>,
    ) -> io::Result<Rng> {
        let random_file = File::open(path)?;

        let (avail_features, acked_features, paused) = if let Some(state) = state {
            info!("Restoring virtio-rng {id}");
            (state.avail_features, state.acked_features, true)
        } else {
            let mut avail_features = 1u64 << VIRTIO_F_VERSION_1;

            if access_platform_enabled {
                avail_features |= 1u64 << VIRTIO_F_ACCESS_PLATFORM;
            }

            (avail_features, 0, false)
        };

        Ok(Rng {
            common: VirtioCommon {
                device_type: VirtioDeviceType::Rng as u32,
                queue_sizes: QUEUE_SIZES.to_vec(),
                avail_features,
                acked_features,
                min_queues: 1,
                ..VirtioCommon::new(paused)?
            },
            id,
            random_file: Some(random_file),
            seccomp_action,
            exit_evt,
        })
    }

    fn state(&self) -> RngState {
        RngState {
            avail_features: self.common.avail_features,
            acked_features: self.common.acked_features,
        }
    }

    #[cfg(fuzzing)]
    pub fn wait_for_epoll_threads(&mut self) {
        self.common.wait_for_epoll_threads();
    }
}

impl VirtioDevice for Rng {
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

        if let Some(file) = self.random_file.as_ref() {
            let random_file = file.try_clone().map_err(|e| {
                error!("failed cloning rng source: {e}");
                ActivateError::BadActivate
            })?;

            let (_, queue, queue_evt) = queues.remove(0);

            let mut handler = RngEpollHandler {
                mem,
                queue,
                random_file,
                interrupt_cb: Arc::clone(&interrupt_cb),
                queue_evt,
                kill_evt,
                pause_evt,
                access_platform: self.common.access_platform(),
            };

            self.common.spawn_worker(
                &self.id,
                &self.seccomp_action,
                Thread::VirtioRng,
                &self.exit_evt,
                Arc::clone(&device_status),
                Arc::clone(&interrupt_cb),
                move |pause_common| handler.run(pause_common),
            )?;

            event!("virtio-device", "activated", "id", &self.id);
            return Ok(());
        }
        Err(ActivateError::BadActivate)
    }

    fn reset(&mut self) {
        self.common.reset();
        event!("virtio-device", "reset", "id", &self.id);
    }

    fn set_access_platform(&mut self, access_platform: Arc<dyn AccessPlatform>) {
        self.common.set_access_platform(access_platform);
    }

    fn access_platform(&self) -> Option<Arc<dyn AccessPlatform>> {
        self.common.access_platform()
    }
}

impl Pausable for Rng {
    fn pause(&mut self) -> result::Result<(), MigratableError> {
        self.common.pause()
    }

    fn resume(&mut self) -> result::Result<(), MigratableError> {
        self.common.resume()
    }
}

impl Snapshottable for Rng {
    fn id(&self) -> String {
        self.id.clone()
    }

    fn snapshot(&mut self) -> result::Result<Snapshot, MigratableError> {
        Snapshot::new_from_state(&self.state())
    }
}

impl Transportable for Rng {}
impl Migratable for Rng {}

#[cfg(test)]
mod tests {
    use virtio_bindings::virtio_ring::VRING_DESC_F_WRITE;
    use vm_memory::bitmap::Bitmap;
    use vm_memory::{Bytes, GuestAddress, GuestMemoryBackend};
    use vm_virtio::AccessType;
    use vm_virtio::queue::testing::{MockAccessPlatform, VirtQueue};
    use vmm_sys_util::eventfd::EFD_NONBLOCK;

    use super::*;

    struct NoopInterrupt;

    impl VirtioInterrupt for NoopInterrupt {
        fn trigger(&self, _: VirtioInterruptType) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn fills_noncontiguous_translated_buffer() {
        let guest_memory = GuestMemory::from_ranges(&[(GuestAddress(0), 0x80000)]).unwrap();
        let mem = guest_memory.memory();
        let vq = VirtQueue::new(GuestAddress(0x1000), &*mem, 4);
        vq.dtable[0].set(0x100000, 16, VRING_DESC_F_WRITE as u16, 0);
        vq.avail.ring[0].set(0);
        vq.avail.idx.set(1);
        for addr in [0x40000, 0x20000] {
            mem.write_slice(&[0xcd; 9], GuestAddress(addr)).unwrap();
        }
        let region = mem.find_region(GuestAddress(0)).unwrap();
        let bitmap = region.bitmap();
        bitmap.reset();
        let evt = || EventFd::new(EFD_NONBLOCK).unwrap();
        let mut handler = RngEpollHandler {
            mem: guest_memory.clone(),
            queue: vq.create_queue(),
            random_file: File::open("/dev/zero").unwrap(),
            interrupt_cb: Arc::new(NoopInterrupt),
            queue_evt: evt(),
            kill_evt: evt(),
            pause_evt: evt(),
            access_platform: Some(Arc::new(MockAccessPlatform {
                addr: 0x100000,
                len: 16,
                access_type: AccessType::Write,
                ranges: vec![(0x40000, 8), (0x20000, 8)],
            })),
        };

        assert!(handler.process_queue().unwrap());
        assert_eq!(vq.used.idx.get(), 1);
        assert_eq!(vq.used.ring[0].get().len(), 16);
        for addr in [0x40000, 0x20000] {
            let mut bytes = [0; 9];
            mem.read_slice(&mut bytes, GuestAddress(addr)).unwrap();
            assert_eq!(bytes, [0, 0, 0, 0, 0, 0, 0, 0, 0xcd]);
            assert!(bitmap.dirty_at(addr as usize));
        }
        assert!(!bitmap.dirty_at(0x30000));
    }
}
