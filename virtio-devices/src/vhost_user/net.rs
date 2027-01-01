// Copyright 2019 Intel Corporation. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

use std::result;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::AtomicU16;
use std::sync::atomic::Ordering;

use log::info;
use net_util::CtrlQueue;
use net_util::MacAddr;
use net_util::VirtioNetConfig;
use seccompiler::SeccompAction;
use vhost::vhost_user::FrontendReqHandler;
use vhost::vhost_user::VhostUserFrontend;
use vhost::vhost_user::VhostUserFrontendReqHandler;
use vhost::vhost_user::message::VhostUserConfigFlags;
use vhost::vhost_user::message::VhostUserProtocolFeatures;
use virtio_bindings::virtio_net::VIRTIO_NET_F_CSUM;
use virtio_bindings::virtio_net::VIRTIO_NET_F_CTRL_VQ;
use virtio_bindings::virtio_net::VIRTIO_NET_F_GUEST_ANNOUNCE;
use virtio_bindings::virtio_net::VIRTIO_NET_F_GUEST_CSUM;
use virtio_bindings::virtio_net::VIRTIO_NET_F_GUEST_ECN;
use virtio_bindings::virtio_net::VIRTIO_NET_F_GUEST_TSO4;
use virtio_bindings::virtio_net::VIRTIO_NET_F_GUEST_TSO6;
use virtio_bindings::virtio_net::VIRTIO_NET_F_GUEST_UFO;
use virtio_bindings::virtio_net::VIRTIO_NET_F_HOST_ECN;
use virtio_bindings::virtio_net::VIRTIO_NET_F_HOST_TSO4;
use virtio_bindings::virtio_net::VIRTIO_NET_F_HOST_TSO6;
use virtio_bindings::virtio_net::VIRTIO_NET_F_HOST_UFO;
use virtio_bindings::virtio_net::VIRTIO_NET_F_MAC;
use virtio_bindings::virtio_net::VIRTIO_NET_F_MQ;
use virtio_bindings::virtio_net::VIRTIO_NET_F_MRG_RXBUF;
use virtio_bindings::virtio_net::VIRTIO_NET_F_MTU;
use virtio_bindings::virtio_net::VIRTIO_NET_F_STATUS;
use virtio_bindings::virtio_net::VIRTIO_NET_S_ANNOUNCE;
use virtio_bindings::virtio_net::VIRTIO_NET_S_LINK_UP;
use virtio_bindings::virtio_ring::VIRTIO_RING_F_EVENT_IDX;
use virtio_queue::QueueT;
use vm_migration::ComponentError;
use vm_migration::Migratable;
use vm_migration::Pausable;
use vm_migration::Snapshot;
use vm_migration::Snapshottable;
use vm_migration::protocol::MemoryRangeTable;
use vmm_sys_util::eventfd::EventFd;
use vmm_sys_util::timerfd::TimerFd;
use zerocopy::FromBytes;
use zerocopy::IntoBytes;

use crate::ActivateError;
use crate::ActivateResult;
use crate::FeatureResult;
use crate::NetCtrlEpollHandler;
use crate::VIRTIO_F_ACCESS_PLATFORM;
use crate::VirtioCommon;
use crate::VirtioDevice;
use crate::VirtioDeviceType;
use crate::device::ActivationContext;
use crate::net::AnnounceOps;
use crate::net::AnnouncementState;
use crate::net::Announcer;
use crate::net::VirtioNetGuestAnnounceOps;
use crate::seccomp_filters::Thread;
use crate::vhost_user::DEFAULT_VIRTIO_FEATURES;
use crate::vhost_user::Error;
use crate::vhost_user::PostcopyHandler;
use crate::vhost_user::Result;
use crate::vhost_user::VhostUserCommon;
use crate::vhost_user::VhostUserState;
use crate::vhost_user::vu_common_ctrl::VhostUserConfig;
use crate::vhost_user::vu_common_ctrl::VhostUserHandle;

const DEFAULT_QUEUE_NUMBER: u16 = 2;

pub type State = VhostUserState<VirtioNetConfig>;

struct BackendReqHandler {}
impl VhostUserFrontendReqHandler for BackendReqHandler {}

pub struct Net {
    vu_common: VhostUserCommon,
    id: String,
    config: VirtioNetConfig,
    seccomp_action: SeccompAction,
    exit_evt: EventFd,
    announce: AnnouncementState,
}

impl Net {
    /// Derive the guest-visible feature set from the backend-negotiated
    /// features plus frontend only bits.
    fn guest_avail_features(
        backend_acked_features: u64,
        advertise_mtu: bool,
    ) -> u64 {
        let mut guest_avail_features =
            backend_acked_features | (1 << VIRTIO_NET_F_MAC);

        // Guest announce is implemented by the frontend through config
        // changes and the locally handled control queue.
        if guest_avail_features & (1 << VIRTIO_NET_F_CTRL_VQ) != 0 {
            guest_avail_features |= 1 << VIRTIO_NET_F_STATUS;
            guest_avail_features |= 1 << VIRTIO_NET_F_GUEST_ANNOUNCE;
        }

        if advertise_mtu {
            guest_avail_features |= 1 << VIRTIO_NET_F_MTU;
        }

        guest_avail_features
    }

    /// Create a new vhost-user-net device
    #[expect(clippy::too_many_arguments)]
    pub fn new(
        id: String,
        mac_addr: &mut Option<MacAddr>,
        mtu: Option<u16>,
        vu_cfg: VhostUserConfig,
        server: bool,
        seccomp_action: SeccompAction,
        exit_evt: EventFd,
        access_platform_enabled: bool,
        state: Option<State>,
        postcopy_handler: Option<Arc<dyn PostcopyHandler>>,
        offload_tso: bool,
        offload_ufo: bool,
        offload_csum: bool,
    ) -> Result<Net> {
        let mut num_queues = vu_cfg.num_queues;

        let mut vu = VhostUserHandle::connect(
            server,
            &vu_cfg.socket,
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
            announce_pending,
        ) = if let Some(state) = state {
            info!("Restoring vhost-user-net {id}");

            vu.set_protocol_features(
                state.acked_protocol_features,
                postcopy_handler.is_some(),
            )?;

            vu.restore_state(&state)?;

            // If the control queue feature has been negotiated, let's
            // increase the number of queues.
            if state.acked_features & (1 << VIRTIO_NET_F_CTRL_VQ) != 0 {
                num_queues =
                    num_queues.checked_add(1).ok_or(Error::BadQueueNum)?;
            }

            // Always set the announcement pending if the device was restored
            // and VIRTIO_NET_F_GUEST_ANNOUNCE was negotiated, to
            // make sure the device announces itself.
            let announce_pending = (state.acked_features
                & (1u64 << VIRTIO_NET_F_GUEST_ANNOUNCE))
                != 0;

            (
                state.avail_features,
                state.acked_features,
                state.acked_protocol_features,
                state.vu_num_queues,
                state.config,
                true,
                state.vring_bases,
                announce_pending,
            )
        } else {
            // Filling device and vring features VMM supports.
            let mut backend_avail_features = (1 << VIRTIO_NET_F_MRG_RXBUF)
                | (1 << VIRTIO_NET_F_CTRL_VQ)
                | (1 << VIRTIO_NET_F_GUEST_ANNOUNCE)
                | (1 << VIRTIO_NET_F_MAC)
                | (1 << VIRTIO_NET_F_MTU)
                | (1 << VIRTIO_NET_F_MQ)
                | DEFAULT_VIRTIO_FEATURES;

            // Configure TSO/UFO features when hardware checksum offload is
            // enabled.
            if offload_csum {
                backend_avail_features |=
                    (1 << VIRTIO_NET_F_CSUM) | (1 << VIRTIO_NET_F_GUEST_CSUM);

                if offload_tso {
                    backend_avail_features |= (1 << VIRTIO_NET_F_HOST_ECN)
                        | (1 << VIRTIO_NET_F_HOST_TSO4)
                        | (1 << VIRTIO_NET_F_HOST_TSO6)
                        | (1 << VIRTIO_NET_F_GUEST_ECN)
                        | (1 << VIRTIO_NET_F_GUEST_TSO4)
                        | (1 << VIRTIO_NET_F_GUEST_TSO6);
                }

                if offload_ufo {
                    backend_avail_features |= (1 << VIRTIO_NET_F_HOST_UFO)
                        | (1 << VIRTIO_NET_F_GUEST_UFO);
                }
            }

            let avail_protocol_features = VhostUserProtocolFeatures::MQ
                | VhostUserProtocolFeatures::CONFIGURE_MEM_SLOTS
                | VhostUserProtocolFeatures::REPLY_ACK
                | VhostUserProtocolFeatures::INFLIGHT_SHMFD
                | VhostUserProtocolFeatures::LOG_SHMFD
                | VhostUserProtocolFeatures::DEVICE_STATE
                | VhostUserProtocolFeatures::CONFIG;

            let (backend_acked_features, acked_protocol_features) = vu
                .negotiate_features(
                    backend_avail_features,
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

            let backend_config = if acked_protocol_features
                & VhostUserProtocolFeatures::CONFIG.bits()
                != 0
            {
                let config_len = size_of::<VirtioNetConfig>();
                let config_space: Vec<u8> = vec![0u8; config_len];

                let (_, config_space) = vu
                    .socket_handle()
                    .get_config(
                        0,
                        config_len as u32,
                        VhostUserConfigFlags::WRITABLE,
                        config_space.as_slice(),
                    )
                    .map_err(Error::VhostUserGetConfig)?;
                VirtioNetConfig::ref_from_bytes(config_space.as_slice())
                    .ok()
                    .copied()
            } else {
                None
            };

            let backend_provides_mac =
                backend_acked_features & (1 << VIRTIO_NET_F_MAC) != 0
                    && backend_config.is_some()
                    && mac_addr.is_none();

            let guest_mac = if backend_provides_mac {
                None
            } else {
                Some(*mac_addr.get_or_insert_with(MacAddr::local_random))
            };

            let backend_provides_mtu =
                backend_acked_features & (1 << VIRTIO_NET_F_MTU) != 0
                    && backend_config.is_some()
                    && mtu.is_none();

            let mut config = backend_config.unwrap_or_default();
            config.populate(guest_mac, num_queues, mtu);

            // If the control queue feature has been negotiated, let's increase
            // the number of queues.
            let vu_num_queues = num_queues;
            if backend_acked_features & (1 << VIRTIO_NET_F_CTRL_VQ) != 0 {
                num_queues =
                    num_queues.checked_add(1).ok_or(Error::BadQueueNum)?;
            }

            // Build the feature set that gets exposed to the guest. Some
            // frontend available features are dependent on the
            // features the backend supports.
            let mut guest_avail_features = Self::guest_avail_features(
                backend_acked_features,
                backend_provides_mtu || mtu.is_some(),
            );
            if access_platform_enabled {
                guest_avail_features |= 1u64 << VIRTIO_F_ACCESS_PLATFORM;
            }

            (
                guest_avail_features,
                0,
                acked_protocol_features,
                vu_num_queues,
                config,
                false,
                None,
                false,
            )
        };

        if let Some(postcopy_handler) = postcopy_handler {
            vu.start_postcopy(id.clone(), postcopy_handler)?;
        }

        let virtio_common = VirtioCommon {
            device_type: VirtioDeviceType::Net as u32,
            queue_sizes: vec![vu_cfg.queue_size; num_queues as usize],
            avail_features,
            acked_features,
            min_queues: DEFAULT_QUEUE_NUMBER,
            ..VirtioCommon::new(paused).map_err(Error::CreateEventFd)?
        };

        Ok(Net {
            id,
            vu_common: VhostUserCommon {
                vu: Some(Arc::new(Mutex::new(vu))),
                acked_protocol_features,
                socket_path: vu_cfg.socket,
                vu_num_queues,
                server,
                vring_bases,
                ..VhostUserCommon::new(virtio_common)
            },
            config,
            seccomp_action,
            exit_evt,
            announce: AnnouncementState::new(announce_pending)
                .map_err(Error::CreateEventFd)?,
        })
    }

    fn state(&self) -> result::Result<State, ComponentError> {
        self.vu_common.state(self.config)
    }

    /// Compute the guest-visible virtio-net status field.
    fn guest_visible_status(&self) -> u16 {
        let mut status = 0;

        if self
            .vu_common
            .virtio_common
            .feature_acked(VIRTIO_NET_F_STATUS.into())
        {
            status |= VIRTIO_NET_S_LINK_UP as u16;

            if self
                .vu_common
                .virtio_common
                .feature_acked(VIRTIO_NET_F_GUEST_ANNOUNCE.into())
                && self.announce.pending.load(Ordering::Acquire)
            {
                status |= VIRTIO_NET_S_ANNOUNCE as u16;
            }
        }

        status
    }
}

impl Drop for Net {
    fn drop(&mut self) {
        self.vu_common.shutdown();
    }
}

impl VirtioDevice for Net {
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
        let mut config = self.config;
        config.status = self.guest_visible_status();
        self.read_config_from_slice(config.as_bytes(), offset, data);
    }

    fn activate(&mut self, context: ActivationContext) -> ActivateResult {
        let ActivationContext {
            mem,
            interrupt_cb,
            mut queues,
            device_status,
            restoring,
        } = context;
        self.vu_common
            .virtio_common
            .activate(&queues, Arc::clone(&interrupt_cb))?;

        let event_idx = self
            .vu_common
            .virtio_common
            .feature_acked(VIRTIO_RING_F_EVENT_IDX.into());
        if self
            .vu_common
            .virtio_common
            .feature_acked(VIRTIO_NET_F_CTRL_VQ.into())
            && let Some(position) = queues.iter().position(|(index, _, _)| {
                *index == self.vu_common.vu_num_queues
            })
        {
            let (ctrl_queue_index, mut ctrl_queue, ctrl_queue_evt) =
                queues.remove(position);

            ctrl_queue.set_event_idx(event_idx);

            let (kill_evt, pause_evt) =
                self.vu_common.virtio_common.dup_eventfds()?;

            let announce_ops = VirtioNetGuestAnnounceOps::new(
                Arc::clone(&interrupt_cb),
                self.vu_common
                    .virtio_common
                    .feature_acked(VIRTIO_NET_F_GUEST_ANNOUNCE.into()),
                &self.announce,
            );

            let announcer = Announcer::new(
                &self.announce,
                vec![Box::new(announce_ops) as Box<dyn AnnounceOps>]
                    .into_boxed_slice(),
            );

            let mut ctrl_handler = NetCtrlEpollHandler {
                mem: mem.clone(),
                kill_evt,
                pause_evt,
                ctrl_q: CtrlQueue::new(
                    Vec::new(),
                    Arc::clone(&self.announce.pending),
                    self.config.max_virtqueue_pairs,
                    Arc::new(AtomicU16::new(1)),
                    self.vu_common.virtio_common.acked_features,
                ),
                queue: ctrl_queue,
                queue_evt: ctrl_queue_evt,
                access_platform: None,
                interrupt_cb: Arc::clone(&interrupt_cb),
                queue_index: ctrl_queue_index,
                announce_evt: self
                    .announce
                    .evt
                    .try_clone()
                    .map_err(ActivateError::CloneEventFd)?,
                announce_retry_timer: TimerFd::new()
                    .map_err(ActivateError::CreateTimerFd)?,
                announcer,
            };

            self.vu_common.virtio_common.spawn_worker(
                &format!("{}_ctrl", self.id),
                &self.seccomp_action,
                Thread::VirtioVhostNetCtl,
                &self.exit_evt,
                Arc::clone(&device_status),
                Arc::clone(&interrupt_cb),
                move |pause_common| ctrl_handler.run_ctrl(pause_common),
            )?;
        }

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
            Thread::VirtioVhostNet,
            &self.exit_evt,
            Arc::clone(&device_status),
            Arc::clone(&interrupt_cb),
            move |pause_common| handler.run(pause_common),
        )?;

        self.announce.notify(
            self.vu_common
                .virtio_common
                .feature_acked(VIRTIO_NET_F_GUEST_ANNOUNCE.into()),
        );

        Ok(())
    }

    fn reset(&mut self) {
        self.vu_common.reset(&self.id);
        self.announce.reset();
    }

    fn shutdown(&mut self) {
        self.vu_common.shutdown();
    }

    fn is_removable(&self) -> bool {
        true
    }
}

impl Pausable for Net {
    fn pause(&mut self) -> result::Result<(), ComponentError> {
        self.announce.invalidate();
        self.vu_common.pause()
    }

    fn resume(&mut self) -> result::Result<(), ComponentError> {
        self.vu_common.virtio_common.resume()?;
        self.vu_common.resume()?;
        self.announce.notify(
            self.vu_common
                .virtio_common
                .feature_acked(VIRTIO_NET_F_GUEST_ANNOUNCE.into()),
        );
        Ok(())
    }
}

impl Snapshottable for Net {
    fn id(&self) -> String {
        self.id.clone()
    }

    fn snapshot(&mut self) -> result::Result<Snapshot, ComponentError> {
        self.vu_common.snapshot(&self.state()?)
    }
}

impl Migratable for Net {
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
        self.announce.invalidate();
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

#[cfg(test)]
mod tests {
    use std::mem::offset_of;
    use std::mem::size_of;

    use seccompiler::SeccompAction;
    use virtio_bindings::virtio_net::VIRTIO_NET_F_STATUS;
    use virtio_bindings::virtio_net::VIRTIO_NET_S_LINK_UP;
    use vmm_sys_util::eventfd::EventFd;

    use super::*;
    use crate::VirtioInterrupt;

    fn test_net(
        acked_features: u64,
        interrupt_cb: Option<Arc<dyn VirtioInterrupt>>,
    ) -> Result<Net> {
        let virtio_common = VirtioCommon {
            acked_features,
            interrupt_cb,
            ..VirtioCommon::new(false).unwrap()
        };

        Ok(Net {
            vu_common: VhostUserCommon::new(virtio_common),
            id: "test-vu-net".to_string(),
            config: VirtioNetConfig::default(),
            seccomp_action: SeccompAction::Allow,
            exit_evt: EventFd::new(libc::EFD_NONBLOCK).unwrap(),
            announce: AnnouncementState::new(false)
                .map_err(Error::CreateEventFd)?,
        })
    }

    const STATUS_OFFSET: usize = offset_of!(VirtioNetConfig, status);
    fn read_status(device: &Net) -> u16 {
        let mut data = vec![0; size_of::<VirtioNetConfig>()];
        device.read_config(0, &mut data);

        u16::from_le_bytes(
            *data[STATUS_OFFSET..STATUS_OFFSET + size_of::<u16>()]
                .as_array()
                .unwrap(),
        )
    }

    #[test]
    fn test_status_feature_reports_link_up() {
        // The current implementation should always report "link up" if
        // VIRTIO_NET_F_STATUS has been negotiated.
        let net = test_net(1 << VIRTIO_NET_F_STATUS, None).unwrap();

        assert_eq!(read_status(&net), VIRTIO_NET_S_LINK_UP as u16);
    }
}
