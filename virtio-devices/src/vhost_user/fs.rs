// Copyright 2019 Intel Corporation. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

use std::result;
use std::sync::Arc;
use std::sync::Mutex;

use event_monitor::event;
use log::info;
use seccompiler::SeccompAction;
use serde::Deserialize;
use serde::Serialize;
use serde_with::Bytes;
use serde_with::serde_as;
use vhost::vhost_user::FrontendReqHandler;
use vhost::vhost_user::VhostUserFrontend;
use vhost::vhost_user::VhostUserFrontendReqHandler;
use vhost::vhost_user::message::VhostUserProtocolFeatures;
use vm_migration::ComponentError;
use vm_migration::Migratable;
use vm_migration::Pausable;
use vm_migration::Snapshot;
use vm_migration::Snapshottable;
use vm_migration::protocol::MemoryRangeTable;
use vmm_sys_util::eventfd::EventFd;
use zerocopy::FromBytes;
use zerocopy::Immutable;
use zerocopy::IntoBytes;

use super::DEFAULT_VIRTIO_FEATURES;
use super::Error;
use super::Result;
use super::vu_common_ctrl::VhostUserHandle;
use crate::ActivateResult;
use crate::FeatureResult;
use crate::VIRTIO_F_ACCESS_PLATFORM;
use crate::VirtioCommon;
use crate::VirtioDevice;
use crate::VirtioDeviceType;
use crate::VirtioSharedMemoryList;
use crate::device::ActivationContext;
use crate::seccomp_filters::Thread;
use crate::vhost_user::PostcopyHandler;
use crate::vhost_user::VhostUserCommon;
use crate::vhost_user::VhostUserState;

const NUM_QUEUE_OFFSET: u16 = 1;
const DEFAULT_QUEUE_NUMBER: u16 = 2;

pub type State = VhostUserState<VirtioFsConfig>;

struct BackendReqHandler {}
impl VhostUserFrontendReqHandler for BackendReqHandler {}

pub const VIRTIO_FS_TAG_LEN: usize = 36;
#[serde_as]
#[derive(
    Copy, Clone, Serialize, Deserialize, FromBytes, Immutable, IntoBytes,
)]
#[repr(C, packed)]
pub struct VirtioFsConfig {
    #[serde_as(as = "Bytes")]
    pub tag: [u8; VIRTIO_FS_TAG_LEN],
    pub num_request_queues: u32,
}

impl Default for VirtioFsConfig {
    fn default() -> Self {
        VirtioFsConfig {
            tag: [0; VIRTIO_FS_TAG_LEN],
            num_request_queues: 0,
        }
    }
}

pub struct Fs {
    vu_common: VhostUserCommon,
    id: String,
    config: VirtioFsConfig,
    // Hold ownership of the memory that is allocated for the device
    // which will be automatically dropped when the device is dropped
    cache: Option<VirtioSharedMemoryList>,
    seccomp_action: SeccompAction,
    exit_evt: EventFd,
}

impl Fs {
    /// Create a new virtio-fs device.
    #[expect(clippy::too_many_arguments)]
    pub fn new(
        id: String,
        path: &str,
        tag: &str,
        req_num_queues: u16,
        queue_size: u16,
        cache: Option<VirtioSharedMemoryList>,
        seccomp_action: SeccompAction,
        exit_evt: EventFd,
        access_platform_enabled: bool,
        state: Option<State>,
        postcopy_handler: Option<Arc<dyn PostcopyHandler>>,
    ) -> Result<Fs> {
        // Calculate the actual number of queues needed.
        let num_queues = req_num_queues
            .checked_add(NUM_QUEUE_OFFSET)
            .ok_or(Error::BadQueueNum)?;

        // Connect to the vhost-user socket.
        let mut vu = VhostUserHandle::connect(
            false,
            path,
            num_queues,
            false,
            &exit_evt,
            |_| Ok(()),
        )?;

        let (
            avail_features,
            acked_features,
            acked_protocol_features,
            vu_num_queues,
            config,
            paused,
            vring_bases,
        ) = if let Some(state) = state {
            info!("Restoring vhost-user-fs {id}");

            vu.set_protocol_features(
                state.acked_protocol_features,
                postcopy_handler.is_some(),
            )?;

            vu.restore_state(&state)?;

            (
                state.avail_features,
                state.acked_features,
                state.acked_protocol_features,
                state.vu_num_queues,
                state.config,
                true,
                state.vring_bases,
            )
        } else {
            // Filling device and vring features VMM supports.
            let avail_features = DEFAULT_VIRTIO_FEATURES;

            let avail_protocol_features = VhostUserProtocolFeatures::MQ
                | VhostUserProtocolFeatures::CONFIGURE_MEM_SLOTS
                | VhostUserProtocolFeatures::REPLY_ACK
                | VhostUserProtocolFeatures::INFLIGHT_SHMFD
                | VhostUserProtocolFeatures::LOG_SHMFD
                | VhostUserProtocolFeatures::DEVICE_STATE;

            let (acked_features, acked_protocol_features) = vu
                .negotiate_features(
                    avail_features,
                    avail_protocol_features,
                    postcopy_handler.is_some(),
                )?;

            let backend_num_queues = if acked_protocol_features
                & VhostUserProtocolFeatures::MQ.bits()
                != 0
            {
                vu.socket_handle()
                    .get_queue_num()
                    .map_err(Error::VhostUserGetQueueMaxNum)?
            } else {
                DEFAULT_QUEUE_NUMBER as u64
            };

            if num_queues as u64 > backend_num_queues {
                return Err(Error::TooManyQueues {
                    requested: num_queues,
                    supported: backend_num_queues,
                });
            }

            // Create virtio-fs device configuration.
            let mut config = VirtioFsConfig::default();
            let tag_bytes_slice = tag.as_bytes();
            let len = if tag_bytes_slice.len() < config.tag.len() {
                tag_bytes_slice.len()
            } else {
                config.tag.len()
            };
            config.tag[..len].copy_from_slice(tag_bytes_slice[..len].as_ref());
            config.num_request_queues = req_num_queues as u32;

            let mut avail_features = acked_features;
            if access_platform_enabled {
                avail_features |= 1u64 << VIRTIO_F_ACCESS_PLATFORM;
            }

            (
                avail_features,
                0,
                acked_protocol_features,
                num_queues,
                config,
                false,
                None,
            )
        };

        if let Some(postcopy_handler) = postcopy_handler {
            vu.start_postcopy(id.clone(), postcopy_handler)?;
        }

        let virtio_common = VirtioCommon {
            device_type: VirtioDeviceType::Fs as u32,
            avail_features,
            acked_features,
            queue_sizes: vec![queue_size; num_queues as usize],
            min_queues: 1,
            ..VirtioCommon::new(paused).map_err(Error::CreateEventFd)?
        };

        Ok(Fs {
            vu_common: VhostUserCommon {
                vu: Some(Arc::new(Mutex::new(vu))),
                acked_protocol_features,
                socket_path: path.to_string(),
                vu_num_queues,
                vring_bases,
                ..VhostUserCommon::new(virtio_common)
            },
            id,
            config,
            cache,
            seccomp_action,
            exit_evt,
        })
    }

    fn state(&self) -> result::Result<State, ComponentError> {
        self.vu_common.state(self.config)
    }
}

impl Drop for Fs {
    fn drop(&mut self) {
        self.vu_common.shutdown();
    }
}

impl VirtioDevice for Fs {
    fn device_type(&self) -> u32 {
        self.vu_common.virtio_common.device_type
    }

    fn queue_max_sizes(&self) -> &[u16] {
        &self.vu_common.virtio_common.queue_sizes
    }

    fn features(&self) -> u64 {
        self.vu_common.virtio_common.avail_features
    }

    fn ack_features(&mut self, value: u64) {
        self.vu_common.virtio_common.ack_features(value);
    }

    fn check_features(&self) -> FeatureResult {
        self.vu_common.virtio_common.check_features()
    }

    fn read_config(&self, offset: u64, data: &mut [u8]) {
        self.read_config_from_slice(self.config.as_bytes(), offset, data);
    }

    fn activate(&mut self, context: ActivationContext) -> ActivateResult {
        let ActivationContext {
            mem,
            interrupt_cb,
            queues,
            device_status,
            restoring,
        } = context;
        self.vu_common
            .virtio_common
            .activate(&queues, Arc::clone(&interrupt_cb))?;

        let backend_req_handler: Option<FrontendReqHandler<BackendReqHandler>> =
            None;
        // Run a dedicated thread for handling potential reconnections with
        // the backend.
        let (kill_evt, pause_evt) =
            self.vu_common.virtio_common.dup_eventfds()?;

        let mut handler = self.vu_common.activate(
            mem,
            &queues,
            Arc::clone(&interrupt_cb),
            self.vu_common.virtio_common.acked_features,
            backend_req_handler,
            kill_evt,
            pause_evt,
            restoring,
        )?;

        self.vu_common.spawn_worker(
            &self.id,
            &self.seccomp_action,
            Thread::VirtioVhostFs,
            &self.exit_evt,
            Arc::clone(&device_status),
            Arc::clone(&interrupt_cb),
            move |pause_common| handler.run(pause_common),
        )?;

        event!("virtio-device", "activated", "id", &self.id);
        Ok(())
    }

    fn reset(&mut self) {
        self.vu_common.reset(&self.id);
    }

    fn shutdown(&mut self) {
        self.vu_common.shutdown();
    }

    fn get_shm_regions(&self) -> Option<VirtioSharedMemoryList> {
        self.cache.clone()
    }

    fn set_shm_regions(
        &mut self,
        shm_regions: VirtioSharedMemoryList,
    ) -> result::Result<(), crate::Error> {
        if let Some(cache) = self.cache.as_mut() {
            *cache = shm_regions;
            Ok(())
        } else {
            Err(crate::Error::SetShmRegionsNotSupported)
        }
    }

    fn is_removable(&self) -> bool {
        true
    }
}

impl Pausable for Fs {
    fn pause(&mut self) -> result::Result<(), ComponentError> {
        self.vu_common.pause()
    }

    fn resume(&mut self) -> result::Result<(), ComponentError> {
        self.vu_common.virtio_common.resume()?;
        self.vu_common.resume()
    }
}

impl Snapshottable for Fs {
    fn id(&self) -> String {
        self.id.clone()
    }

    fn snapshot(&mut self) -> result::Result<Snapshot, ComponentError> {
        self.vu_common.snapshot(&self.state()?)
    }
}

impl Migratable for Fs {
    fn start_dirty_log(&mut self) -> result::Result<(), ComponentError> {
        self.vu_common.start_dirty_log()
    }

    fn stop_dirty_log(&mut self) -> result::Result<(), ComponentError> {
        self.vu_common.stop_dirty_log()
    }

    fn dirty_log(
        &mut self,
    ) -> result::Result<MemoryRangeTable, ComponentError> {
        self.vu_common.dirty_log()
    }

    fn notify_started_migration(
        &mut self,
    ) -> result::Result<(), ComponentError> {
        self.vu_common.notify_started_migration()
    }

    fn notify_failed_migration(
        &mut self,
    ) -> result::Result<(), ComponentError> {
        self.vu_common.notify_failed_migration()
    }

    fn notify_completed_migration(
        &mut self,
    ) -> result::Result<(), ComponentError> {
        self.vu_common.notify_completed_migration()
    }
}
