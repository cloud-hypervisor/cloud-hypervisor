// Copyright 2019 Intel Corporation. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

use std::fs::{File, remove_file};
use std::io::ErrorKind;
use std::ops::Deref;
use std::os::unix::io::{AsRawFd, OwnedFd};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use std::{io, mem, process, result};

use anyhow::{Context, anyhow};
use event_monitor::event;
use log::{error, info, warn};
use seccompiler::SeccompAction;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use util::flatten_error_chain_to_string;
use vhost::Error as VhostError;
use vhost::vhost_user::message::{VhostUserInflight, VhostUserProtocolFeatures};
use vhost::vhost_user::{Error as VhostUserError, FrontendReqHandler, VhostUserFrontendReqHandler};
use virtio_queue::{Error as QueueError, Queue, QueueT};
use vm_allocator::GuestMemoryNotification;
use vm_memory::mmap::MmapRegionError;
use vm_memory::{Address, GuestAddressSpace, GuestMemoryBackend};
use vm_migration::protocol::MemoryRangeTable;
use vm_migration::{MigratableError, Pausable, Snapshot};
use vmm_sys_util::eventfd::EventFd;
use vu_common_ctrl::VhostUserHandle;

use crate::seccomp_filters::Thread;
use crate::thread_helper::PauseCommon;
use crate::{
    ActivateError, EPOLL_HELPER_EVENT_LAST, EpollHelper, EpollHelperError, EpollHelperHandler,
    GuestMemory, GuestRegion, HostAddressRangeError, VIRTIO_F_IN_ORDER, VIRTIO_F_NOTIFICATION_DATA,
    VIRTIO_F_ORDER_PLATFORM, VIRTIO_F_RING_EVENT_IDX, VIRTIO_F_RING_INDIRECT_DESC,
    VIRTIO_F_VERSION_1, VirtioCommon, VirtioInterrupt,
};

pub mod blk;
pub mod fs;
pub mod generic_vhost_user;
pub mod net;
pub mod vu_common_ctrl;

pub use self::blk::Blk;
pub use self::fs::*;
pub use self::generic_vhost_user::GenericVhostUser;
pub use self::net::Net;
pub use self::vu_common_ctrl::VhostUserConfig;

/// A guest memory region mapped by a vhost-user backend.
pub struct PostcopyRegion {
    pub host_addr: u64,
    pub memory_size: u64,
    pub backend_addr: u64,
}

pub trait PostcopyHandler: Send + Sync {
    fn register_uffd_regions(
        &self,
        id: &str,
        fd: OwnedFd,
        regions: &[PostcopyRegion],
    ) -> io::Result<()>;

    fn postcopy_done_event(&self) -> &EventFd;
}

#[derive(Error, Debug)]
pub enum Error {
    #[error("Failed to get interrupt notifier")]
    GetInterruptNotifier(#[source] io::Error),
    #[error("Failed accepting connection on vhost-user socket {path:?}")]
    AcceptConnection {
        path: String,
        #[source]
        source: io::Error,
    },
    #[error("Invalid available address")]
    AvailAddress(#[source] HostAddressRangeError),
    #[error("Queue number is not correct")]
    BadQueueNum,
    #[error("Requested {requested} queues but the backend supports only {supported}")]
    TooManyQueues { requested: u16, supported: u64 },
    #[error("Failed binding vhost-user socket {path:?}")]
    BindSocket {
        path: String,
        #[source]
        source: io::Error,
    },
    #[error("Creating eventfd failed")]
    CreateEventFd(#[source] io::Error),
    #[error("Invalid descriptor table address")]
    DescriptorTableAddress(#[source] HostAddressRangeError),
    #[error("Signal used queue failed")]
    FailedSignalingUsedQueue(#[source] io::Error),
    #[error("Failed removing vhost-user socket {path:?}")]
    RemoveSocketPath {
        path: String,
        #[source]
        source: io::Error,
    },
    #[error("Connection to socket failed")]
    VhostUserConnect(#[source] VhostError),
    #[error("Get features failed")]
    VhostUserGetFeatures(#[source] VhostError),
    #[error("Get queue max number failed")]
    VhostUserGetQueueMaxNum(#[source] VhostError),
    #[error("Get protocol features failed")]
    VhostUserGetProtocolFeatures(#[source] VhostError),
    #[error("Backend does not support protocol features {0:#x}")]
    UnsupportedProtocolFeatures(u64),
    #[error("Backend does not support VHOST_USER_F_PROTOCOL_FEATURES")]
    ProtocolFeaturesUnsupported,
    #[error(
        "The backend does not support PAGEFAULT, which postcopy migration and on-demand restore require"
    )]
    VhostUserPageFaultUnsupported,
    #[error("Get vring base failed")]
    VhostUserGetVringBase(#[source] VhostError),
    #[error("Set owner failed")]
    VhostUserSetOwner(#[source] VhostError),
    #[error("Set features failed")]
    VhostUserSetFeatures(#[source] VhostError),
    #[error("Set protocol features failed")]
    VhostUserSetProtocolFeatures(#[source] VhostError),
    #[error("Postcopy advise failed")]
    VhostUserPostcopyAdvise(#[source] VhostError),
    #[error("Postcopy listen failed")]
    VhostUserPostcopyListen(#[source] VhostError),
    #[error("Postcopy end failed")]
    VhostUserPostcopyEnd(#[source] VhostError),
    #[error("The memory table was not sent in postcopy mode")]
    PostcopyMemTableBasesMissing,
    #[error("Failed to register the backend's userfaultfd")]
    PostcopyRegister(#[source] io::Error),
    #[error("Reconnecting during postcopy is not supported")]
    PostcopyReconnect,
    #[error("Set mem table failed")]
    VhostUserSetMemTable(#[source] VhostError),
    #[error("Set vring num failed")]
    VhostUserSetVringNum(#[source] VhostError),
    #[error("Set vring addr failed")]
    VhostUserSetVringAddr(#[source] VhostError),
    #[error("Set vring base failed")]
    VhostUserSetVringBase(#[source] VhostError),
    #[error("Set vring call failed")]
    VhostUserSetVringCall(#[source] VhostError),
    #[error("Set vring kick failed")]
    VhostUserSetVringKick(#[source] VhostError),
    #[error("Set vring enable failed")]
    VhostUserSetVringEnable(#[source] VhostError),
    #[error("Guest memory region at {gpa:#x} has no backing file")]
    MissingRegionFile { gpa: u64 },
    #[error("Failed to create the frontend request handler from backend")]
    FrontendReqHandlerCreation(#[source] VhostUserError),
    #[error("Set backend request fd failed")]
    VhostUserSetBackendRequestFd(#[source] vhost::Error),
    #[error("Add memory region failed")]
    VhostUserAddMemReg(#[source] VhostError),
    #[error("Remove memory region failed")]
    VhostUserRemoveMemReg(#[source] VhostError),
    #[error("Failed getting the configuration")]
    VhostUserGetConfig(#[source] VhostError),
    #[error("Failed setting the configuration")]
    VhostUserSetConfig(#[source] VhostError),
    #[error("Failed getting inflight shm log")]
    VhostUserGetInflight(#[source] VhostError),
    #[error("Failed setting inflight shm log")]
    VhostUserSetInflight(#[source] VhostError),
    #[error("Failed setting the log base")]
    VhostUserSetLogBase(#[source] VhostError),
    #[error("Invalid used address")]
    UsedAddress(#[source] HostAddressRangeError),
    #[error("Failed getting the available index")]
    GetAvailableIndex(#[source] QueueError),
    #[error("Failed getting the used index")]
    GetUsedIndex(#[source] QueueError),
    #[error("Failed to kick vhost-user vring")]
    VhostUserKickVring(#[source] io::Error),
    #[error("Migration is not supported by this vhost-user device")]
    MigrationNotSupported,
    #[error("Failed creating memfd")]
    MemfdCreate(#[source] io::Error),
    #[error("Failed truncating the file size to the expected size")]
    SetFileSize(#[source] io::Error),
    #[error("Failed to set the seals on the file")]
    SetSeals(#[source] io::Error),
    #[error("Failed creating new mmap region")]
    NewMmapRegion(#[source] MmapRegionError),
    #[error("Could not find the shm log region")]
    MissingShmLogRegion,
    #[error("Failed setting device state fd")]
    VhostUserSetDeviceStateFd(#[source] VhostError),
    #[error("Failed checking device state")]
    VhostUserCheckDeviceState(#[source] VhostError),
    #[error("Failed saving/restoring backend state")]
    SaveRestoreBackendState(#[source] io::Error),
    #[error("Vring bases count ({0}) does not match queue count ({1})")]
    VringBasesCountMismatch(usize, u16),
    #[error("Backend state and vring bases must both be present or both be absent")]
    InconsistentBackendState,
    #[error("Failed to create timerfd")]
    TimerFdCreate(#[source] io::Error),
    #[error("Failed to arm timerfd")]
    TimerFdArm(#[source] io::Error),
    #[error("Failed waiting on timerfd")]
    TimerFdWait(#[source] io::Error),
    #[error("Failed to create epoll instance")]
    EpollCreate(#[source] io::Error),
    #[error("Failed to add fd to epoll")]
    EpollCtl(#[source] io::Error),
    #[error("Failed waiting on epoll")]
    EpollWait(#[source] io::Error),
    #[error("Aborted vhost-user connect: kill event received")]
    ConnectKilled,
    #[error("Timed out after {timeout:?} waiting for vhost-user connection on socket {path:?}")]
    VhostUserConnectTimeout { path: String, timeout: Duration },
}
type Result<T> = result::Result<T, Error>;

fn io_error_is_connection_lost(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        ErrorKind::BrokenPipe
            | ErrorKind::ConnectionAborted
            | ErrorKind::ConnectionReset
            | ErrorKind::NotConnected
            | ErrorKind::UnexpectedEof
    )
}

fn vhost_user_error_is_transport_lost(error: &VhostUserError) -> bool {
    match error {
        VhostUserError::Disconnected
        | VhostUserError::PartialMessage
        | VhostUserError::SocketBroken(_)
        | VhostUserError::SocketConnect(_) => true,
        VhostUserError::SocketError(e) => io_error_is_connection_lost(e),
        _ => false,
    }
}

fn vhost_error_is_transport_lost(error: &VhostError) -> bool {
    match error {
        VhostError::VhostUserProtocol(e) => vhost_user_error_is_transport_lost(e),
        VhostError::IOError(e) => io_error_is_connection_lost(e),
        _ => false,
    }
}

impl Error {
    fn is_transport_lost(&self) -> bool {
        match self {
            Error::VhostUserConnect(_) => true,
            Error::VhostUserGetFeatures(e)
            | Error::VhostUserGetQueueMaxNum(e)
            | Error::VhostUserGetProtocolFeatures(e)
            | Error::VhostUserGetVringBase(e)
            | Error::VhostUserSetOwner(e)
            | Error::VhostUserSetFeatures(e)
            | Error::VhostUserSetProtocolFeatures(e)
            | Error::VhostUserPostcopyAdvise(e)
            | Error::VhostUserPostcopyListen(e)
            | Error::VhostUserPostcopyEnd(e)
            | Error::VhostUserSetMemTable(e)
            | Error::VhostUserSetVringNum(e)
            | Error::VhostUserSetVringAddr(e)
            | Error::VhostUserSetVringBase(e)
            | Error::VhostUserSetVringCall(e)
            | Error::VhostUserSetVringKick(e)
            | Error::VhostUserSetVringEnable(e)
            | Error::VhostUserSetBackendRequestFd(e)
            | Error::VhostUserAddMemReg(e)
            | Error::VhostUserRemoveMemReg(e)
            | Error::VhostUserGetConfig(e)
            | Error::VhostUserSetConfig(e)
            | Error::VhostUserGetInflight(e)
            | Error::VhostUserSetInflight(e)
            | Error::VhostUserSetLogBase(e)
            | Error::VhostUserSetDeviceStateFd(e)
            | Error::VhostUserCheckDeviceState(e) => vhost_error_is_transport_lost(e),
            Error::FrontendReqHandlerCreation(e) => vhost_user_error_is_transport_lost(e),
            _ => false,
        }
    }
}

pub const DEFAULT_VIRTIO_FEATURES: u64 = (1 << VIRTIO_F_RING_INDIRECT_DESC)
    | (1 << VIRTIO_F_RING_EVENT_IDX)
    | (1 << VIRTIO_F_VERSION_1)
    | (1 << VIRTIO_F_IN_ORDER)
    | (1 << VIRTIO_F_ORDER_PLATFORM)
    | (1 << VIRTIO_F_NOTIFICATION_DATA);

const HUP_CONNECTION_EVENT: u16 = EPOLL_HELPER_EVENT_LAST + 1;
const BACKEND_REQ_EVENT: u16 = EPOLL_HELPER_EVENT_LAST + 2;
const RESUME_EVENT: u16 = EPOLL_HELPER_EVENT_LAST + 3;
const POSTCOPY_DONE_EVENT: u16 = EPOLL_HELPER_EVENT_LAST + 4;

#[derive(Default)]
pub struct Inflight {
    pub info: VhostUserInflight,
    pub fd: Option<File>,
}

pub struct VhostUserEpollHandler<S: VhostUserFrontendReqHandler> {
    pub vu: Arc<Mutex<VhostUserHandle>>,
    pub mem: GuestMemory,
    pub kill_evt: EventFd,
    pub pause_evt: EventFd,
    pub queues: Vec<(u16, Queue, EventFd)>,
    pub virtio_interrupt: Arc<dyn VirtioInterrupt>,
    pub acked_features: u64,
    pub acked_protocol_features: u64,
    pub socket_path: String,
    pub server: bool,
    pub backend_req_handler: Option<FrontendReqHandler<S>>,
    pub inflight: Option<Inflight>,
    /// Flag set by the worker when the vhost-user backend is no longer reachable.
    pub disconnected: Arc<AtomicBool>,
    pub resume_evt: EventFd,
    vu_num_queues: u16,
    pause_common: Arc<PauseCommon>,
}

impl<S: VhostUserFrontendReqHandler> VhostUserEpollHandler<S> {
    pub fn run(&mut self, pause_common: &PauseCommon) -> result::Result<(), EpollHelperError> {
        self.epoll_helper()?.run(pause_common, self)
    }

    fn epoll_helper(&self) -> result::Result<EpollHelper, EpollHelperError> {
        let mut helper = EpollHelper::new(&self.kill_evt, &self.pause_evt)?;
        helper.add_event_custom(
            self.vu.lock().unwrap().socket_handle().as_raw_fd(),
            HUP_CONNECTION_EVENT,
            epoll::Events::EPOLLHUP,
        )?;

        if let Some(backend_req_handler) = &self.backend_req_handler {
            helper.add_event(backend_req_handler.as_raw_fd(), BACKEND_REQ_EVENT)?;
        }

        helper.add_event(self.resume_evt.as_raw_fd(), RESUME_EVENT)?;

        if let Some(postcopy_handler) = self.vu.lock().unwrap().postcopy_handler() {
            // Shared with the other backends, so it's never read and only
            // fires once.
            helper.add_event_custom(
                postcopy_handler.postcopy_done_event().as_raw_fd(),
                POSTCOPY_DONE_EVENT,
                epoll::Events::EPOLLIN | epoll::Events::EPOLLONESHOT,
            )?;
        }

        Ok(helper)
    }

    fn reconnect(&mut self, helper: &mut EpollHelper) -> result::Result<(), EpollHelperError> {
        info!(
            "vhost-user backend for socket {} disconnected, attempting reconnection",
            self.socket_path
        );
        self.reconnect_inner(helper)
            .with_context(|| {
                format!(
                    "Failed to reconnect vhost-user backend for socket {}",
                    self.socket_path
                )
            })
            .map_err(EpollHelperError::HandleEvent)
    }

    fn reconnect_inner(
        &mut self,
        helper: &mut EpollHelper,
    ) -> result::Result<(), EpollHelperError> {
        let unlink_socket = {
            let mut vu = self.vu.lock().unwrap();
            if !vu.reconnect {
                return Ok(());
            }
            if vu.postcopy_handler().is_some() {
                return Err(EpollHelperError::IoError(io::Error::other(
                    Error::PostcopyReconnect,
                )));
            }

            helper.del_event_custom(
                vu.socket_handle().as_raw_fd(),
                HUP_CONNECTION_EVENT,
                epoll::Events::EPOLLHUP,
            )?;
            vu.unlink_socket
        };

        let queues = self
            .queues
            .iter()
            .map(|(i, q, e)| (*i, vm_virtio::clone_queue(q), e.try_clone().unwrap()))
            .collect::<Vec<_>>();

        self.disconnected.store(true, Ordering::Relaxed);
        match VhostUserHandle::reconnect(
            self.server,
            &self.socket_path,
            self.vu_num_queues,
            unlink_socket,
            &self.kill_evt,
            &self.pause_common,
            |vhost_user| {
                // Hold the handle lock from sampling memory until the new backend
                // takes over, so concurrent notifications reach the right connection.
                let mut current = self.vu.lock().unwrap();
                vhost_user.reinitialize(
                    self.mem.memory().deref(),
                    &queues,
                    self.virtio_interrupt.as_ref(),
                    self.acked_features,
                    self.acked_protocol_features,
                    &self.backend_req_handler,
                    self.inflight.as_mut(),
                    current.vring_bases.as_deref(),
                    current.backend_state.as_deref(),
                )?;
                mem::swap(&mut *current, vhost_user);
                self.disconnected.store(false, Ordering::Relaxed);
                Ok(())
            },
        ) {
            Ok(_) => {}
            // Kill event fired during the reconnect retry loop; abandon the
            // reconnect attempt. The EpollHelper observes the same kill
            // event and will tear down on its next iteration.
            Err(Error::ConnectKilled) => return Ok(()),
            Err(e) => {
                return Err(EpollHelperError::IoError(io::Error::other(e)));
            }
        }

        helper.add_event_custom(
            self.vu.lock().unwrap().socket_handle().as_raw_fd(),
            HUP_CONNECTION_EVENT,
            epoll::Events::EPOLLHUP,
        )?;

        Ok(())
    }
}

impl<S: VhostUserFrontendReqHandler> EpollHelperHandler for VhostUserEpollHandler<S> {
    // Reconnecting on resume removes the old socket from epoll. Leave any
    // pending hangup in the kernel so it is removed with the socket.
    fn max_events(&self) -> usize {
        1
    }

    fn handle_event(
        &mut self,
        helper: &mut EpollHelper,
        event: &epoll::Event,
    ) -> result::Result<(), EpollHelperError> {
        let ev_type = event.data as u16;
        let result = match ev_type {
            HUP_CONNECTION_EVENT => self.reconnect(helper),
            BACKEND_REQ_EVENT => {
                if let Some(backend_req_handler) = self.backend_req_handler.as_mut() {
                    match backend_req_handler.handle_request() {
                        Ok(_) => Ok(()),
                        Err(VhostUserError::ReqHandlerError(e)) => {
                            warn!(
                                "Backend request handler returned error for socket {}: {e}",
                                self.socket_path
                            );
                            Ok(())
                        }
                        Err(e) => Err(EpollHelperError::HandleEvent(
                            anyhow::Error::from(e)
                                .context("Failed to handle request from vhost-user backend"),
                        )),
                    }
                } else {
                    Ok(())
                }
            }
            RESUME_EVENT => {
                let _ = self.resume_evt.read();
                let mut vu = self.vu.lock().unwrap();
                match vu.resume(
                    self.mem.memory().deref(),
                    &self.queues,
                    self.virtio_interrupt.as_ref(),
                    self.acked_features,
                    &self.backend_req_handler,
                    self.inflight.as_mut(),
                ) {
                    Err(e) if vu.reconnect && e.is_transport_lost() => {
                        drop(vu);
                        self.reconnect(helper)
                    }
                    result => result
                        .with_context(|| {
                            format!(
                                "Failed to resume vhost-user backend for socket {}",
                                self.socket_path
                            )
                        })
                        .map_err(EpollHelperError::HandleEvent),
                }
            }
            POSTCOPY_DONE_EVENT => self
                .vu
                .lock()
                .unwrap()
                .stop_postcopy()
                .with_context(|| {
                    format!(
                        "Failed to end postcopy on vhost-user backend for socket {}",
                        self.socket_path
                    )
                })
                .map_err(EpollHelperError::HandleEvent),
            _ => Err(EpollHelperError::HandleEvent(anyhow!(
                "Unknown event for vhost-user thread"
            ))),
        };

        // If the backend hits an error it is unusable from this point on.
        if result.is_err() {
            self.disconnected.store(true, Ordering::Relaxed);
        }
        result
    }
}

/// Common snapshot state for all vhost-user device types.
///
/// Generic over `C` which is the device-specific config type
/// (e.g. VirtioBlockConfig, VirtioFsConfig, VirtioNetConfig).
/// Devices without a config type use `()`.
#[derive(Default, Serialize, Deserialize)]
pub struct VhostUserState<C> {
    pub avail_features: u64,
    pub acked_features: u64,
    pub config: C,
    pub acked_protocol_features: u64,
    pub vu_num_queues: u16,
    #[serde(default)]
    pub vring_bases: Option<Vec<u64>>,
    #[serde(default)]
    pub backend_state: Option<Vec<u8>>,
}

impl<C> VhostUserState<C> {
    pub fn validate(&self) -> Result<()> {
        if self.backend_state.is_some() != self.vring_bases.is_some() {
            return Err(Error::InconsistentBackendState);
        }
        Ok(())
    }
}

struct VhostUserMemoryNotifier {
    vu: Arc<Mutex<VhostUserHandle>>,
    memory: GuestMemory,
    features: u64,
    disconnected: Arc<AtomicBool>,
    socket_path: String,
}

impl VhostUserMemoryNotifier {
    fn update(&self, region: &GuestRegion, added: bool) {
        let mut vu = self.vu.lock().unwrap();
        if self.disconnected.load(Ordering::Relaxed) {
            return;
        }
        if let Err(e) = vu.update_memory_region(&self.memory, region, added, self.features) {
            if e.is_transport_lost() {
                warn!(
                    "Lost vhost-user backend {} during memory update: {e}",
                    self.socket_path
                );
                self.disconnected.store(true, Ordering::Relaxed);
            } else {
                error!(
                    "FATAL: Failed updating vhost-user memory for {}: {}",
                    self.socket_path,
                    flatten_error_chain_to_string(&e)
                );
                process::exit(1);
            }
        }
    }
}

impl GuestMemoryNotification for VhostUserMemoryNotifier {
    fn region_added(&self, region: &GuestRegion) {
        self.update(region, true);
    }

    fn region_removed(&self, region: &GuestRegion) {
        self.update(region, false);
    }
}

pub struct VhostUserCommon {
    pub virtio_common: VirtioCommon,
    pub vu: Option<Arc<Mutex<VhostUserHandle>>>,
    pub guest_memory: Option<GuestMemory>,
    pub acked_protocol_features: u64,
    pub socket_path: String,
    pub vu_num_queues: u16,
    pub migration_started: bool,
    pub server: bool,
    pub vring_bases: Option<Vec<u64>>,
    /// Indicates that the backend is no longer reachable. Shared with EPollHandler.
    pub disconnected: Arc<AtomicBool>,
    memory_notifier: Option<Arc<VhostUserMemoryNotifier>>,
    saved_dirty_log: Option<MemoryRangeTable>,
    dirty_logging: bool,
    resume_evt: Option<EventFd>,
}

impl VhostUserCommon {
    pub fn new(virtio_common: VirtioCommon) -> Self {
        Self {
            virtio_common,
            vu: None,
            guest_memory: None,
            acked_protocol_features: 0,
            socket_path: String::new(),
            vu_num_queues: 0,
            migration_started: false,
            server: false,
            vring_bases: None,
            disconnected: Arc::new(AtomicBool::new(false)),
            memory_notifier: None,
            saved_dirty_log: None,
            dirty_logging: false,
            resume_evt: None,
        }
    }

    #[expect(clippy::too_many_arguments)]
    pub fn activate<T: VhostUserFrontendReqHandler>(
        &mut self,
        mem: GuestMemory,
        queues: &[(u16, Queue, EventFd)],
        interrupt_cb: Arc<dyn VirtioInterrupt>,
        acked_features: u64,
        backend_req_handler: Option<FrontendReqHandler<T>>,
        kill_evt: EventFd,
        pause_evt: EventFd,
        restoring: bool,
    ) -> result::Result<VhostUserEpollHandler<T>, ActivateError> {
        self.guest_memory = Some(mem.clone());

        if self.disconnected.load(Ordering::Relaxed) {
            warn!(
                "Not activating disconnected vhost-user device for socket {}",
                self.socket_path
            );
            return Err(ActivateError::BadActivate);
        }

        let mut inflight: Option<Inflight> =
            if self.acked_protocol_features & VhostUserProtocolFeatures::INFLIGHT_SHMFD.bits() != 0
            {
                let queue_size = queues
                    .iter()
                    .map(|(_, queue, _)| queue.size())
                    .max()
                    .ok_or(ActivateError::VhostUserSetup(Error::BadQueueNum))?;
                Some(Inflight {
                    info: VhostUserInflight::new(0, 0, self.vu_num_queues, queue_size),
                    fd: None,
                })
            } else {
                None
            };

        let Some(vu) = self.vu.as_ref() else {
            error!("Missing vhost-user handle for socket {}", self.socket_path);
            return Err(ActivateError::BadActivate);
        };
        if self.memory_notifier.is_none() {
            let notifier = Arc::new(VhostUserMemoryNotifier {
                vu: Arc::clone(vu),
                memory: mem.clone(),
                features: self.acked_protocol_features,
                disconnected: Arc::clone(&self.disconnected),
                socket_path: self.socket_path.clone(),
            });
            let weak = Arc::downgrade(&notifier);
            mem.add_notifier(weak);
            self.memory_notifier = Some(notifier);
        }
        let queues = queues
            .iter()
            .map(|(i, q, e)| (*i, vm_virtio::clone_queue(q), e.try_clone().unwrap()))
            .collect::<Vec<_>>();
        let vring_bases = if restoring {
            self.vring_bases.take()
        } else {
            Some(vec![0; queues.len()])
        };
        vu.lock()
            .unwrap()
            .setup(
                mem.memory().deref(),
                &queues,
                interrupt_cb.as_ref(),
                acked_features,
                &backend_req_handler,
                inflight.as_mut(),
                vring_bases.as_deref(),
            )
            .map_err(ActivateError::VhostUserSetup)?;

        let resume_evt = EventFd::new(libc::EFD_NONBLOCK).map_err(ActivateError::CreateEventFd)?;
        self.resume_evt = Some(
            resume_evt
                .try_clone()
                .map_err(ActivateError::CloneEventFd)?,
        );

        Ok(VhostUserEpollHandler {
            vu: Arc::clone(vu),
            mem,
            kill_evt,
            pause_evt,
            queues,
            virtio_interrupt: interrupt_cb,
            acked_features,
            acked_protocol_features: self.acked_protocol_features,
            socket_path: self.socket_path.clone(),
            server: self.server,
            backend_req_handler,
            inflight,
            disconnected: Arc::clone(&self.disconnected),
            resume_evt,
            vu_num_queues: self.vu_num_queues,
            pause_common: Arc::clone(&self.virtio_common.pause_common),
        })
    }

    /// Like `VirtioCommon::spawn_worker`, but on failure also runs
    /// `self.reset(id)` to tear down the vhost-user backend.
    #[expect(clippy::too_many_arguments)]
    pub fn spawn_worker<F>(
        &mut self,
        id: &str,
        seccomp_action: &SeccompAction,
        thread_type: Thread,
        exit_evt: &EventFd,
        device_status: Arc<AtomicU8>,
        interrupt_cb: Arc<dyn VirtioInterrupt>,
        f: F,
    ) -> result::Result<(), ActivateError>
    where
        F: FnOnce(&PauseCommon) -> result::Result<(), EpollHelperError> + Send + 'static,
    {
        if let Err(e) = self.virtio_common.spawn_worker(
            id,
            seccomp_action,
            thread_type,
            exit_evt,
            device_status,
            interrupt_cb,
            f,
        ) {
            self.reset(id);
            return Err(e);
        }
        Ok(())
    }

    pub fn reset(&mut self, id: &str) {
        // Resume the virtio thread if it was paused. Reset must always
        // converge to fresh state, so backend resume / reset failures are
        // logged but don't skip the rest of the teardown.
        if self.virtio_common.pause_common.pause_requested()
            && let Err(e) = self.virtio_common.resume()
        {
            error!("Failed to resume paused device during reset: {e}");
        }

        // Skip reset if the backend is not connected.
        if !self.disconnected.load(Ordering::Relaxed)
            && let Some(vu) = &self.vu
            && let Err(e) = vu.lock().unwrap().reset()
        {
            if e.is_transport_lost() {
                warn!(
                    "Failed to reset vhost-user daemon for socket {}: {e}; \
                     marking device as disconnected",
                    self.socket_path
                );
                self.disconnected.store(true, Ordering::Relaxed);
            } else {
                warn!(
                    "Failed to reset vhost-user daemon for socket {}: {e}",
                    self.socket_path
                );
            }
        }

        self.virtio_common.reset();

        event!("virtio-device", "reset", "id", id);
    }

    pub fn shutdown(&mut self) {
        // Join the workers so they drop their Arc<VhostUserHandle> and the
        // socket closes, letting the migration destination reconnect.
        self.virtio_common.wait_for_epoll_threads();

        // Remove socket path if needed
        if self
            .vu
            .as_ref()
            .is_some_and(|vu| vu.lock().unwrap().unlink_socket)
        {
            let _ = remove_file(&self.socket_path);
        }

        // Drop the vhost-user handle
        self.memory_notifier = None;
        self.vu = None;
    }

    pub fn pause(&mut self) -> result::Result<(), MigratableError> {
        // Park the client worker first so a reconnect cannot enable queues
        // after we disable them.
        if !self.server {
            self.virtio_common.pause()?;
        }
        if self.disconnected.load(Ordering::Relaxed) {
            return Err(MigratableError::DeviceDisconnected(
                self.socket_path.clone(),
            ));
        }

        if let Some(vu) = &self.vu
            && let Err(e) = vu.lock().unwrap().pause()
        {
            if e.is_transport_lost() {
                self.disconnected.store(true, Ordering::Relaxed);
                return Err(MigratableError::DeviceDisconnected(
                    self.socket_path.clone(),
                ));
            }

            return Err(MigratableError::Pause(anyhow::Error::from(e).context(
                format!(
                    "Error pausing vhost-user backend for socket {}",
                    self.socket_path
                ),
            )));
        }
        if self.server {
            self.virtio_common.pause()?;
        }
        Ok(())
    }

    fn resume_internal(&mut self) -> result::Result<(), MigratableError> {
        if self.disconnected.load(Ordering::Relaxed) {
            return Err(MigratableError::DeviceDisconnected(
                self.socket_path.clone(),
            ));
        }

        let Some(evt) = &self.resume_evt else {
            return Ok(());
        };

        evt.write(1).map_err(|e| {
            MigratableError::Resume(anyhow!(
                "Error signaling vhost-user resume for socket {}: {e}",
                self.socket_path
            ))
        })
    }

    pub fn resume(&mut self) -> result::Result<(), MigratableError> {
        let ret = self.resume_internal();

        // Always run the interrupt loop so workers don't get stuck.
        for i in 0..self.vu_num_queues {
            self.virtio_common
                .trigger_interrupt(crate::VirtioInterruptType::Queue(i))
                .ok();
        }

        ret
    }

    pub fn state<C: Default>(
        &self,
        config: C,
    ) -> result::Result<VhostUserState<C>, MigratableError> {
        let mut state = VhostUserState {
            avail_features: self.virtio_common.avail_features,
            acked_features: self.virtio_common.acked_features,
            config,
            acked_protocol_features: self.acked_protocol_features,
            vu_num_queues: self.vu_num_queues,
            ..Default::default()
        };

        if let Some(vu) = &self.vu {
            let mut vu_locked = vu.lock().unwrap();
            if vu_locked.supports_device_state() {
                let (backend_state, vring_bases) = vu_locked
                    .save_backend_state()
                    .context("Failed saving backend state")
                    .map_err(MigratableError::Snapshot)?;
                state.backend_state = Some(backend_state);
                state.vring_bases = Some(vring_bases);
            } else if self.migration_started && self.virtio_common.workers.is_some() {
                vu_locked
                    .stop_vrings()
                    .context("Failed stopping vhost-user vrings")
                    .map_err(MigratableError::Snapshot)?;
            }
        }

        Ok(state)
    }

    pub fn snapshot<T>(&mut self, state: &T) -> result::Result<Snapshot, MigratableError>
    where
        T: Serialize,
    {
        let snapshot = Snapshot::new_from_state(state)?;

        if self.migration_started {
            // Precopy migration may enable dirty logging.
            if self.dirty_logging {
                self.saved_dirty_log = Some(self.dirty_log()?);
            }
            if let Some(vu) = &self.vu
                && self.virtio_common.workers.is_some()
            {
                let mut vu = vu.lock().unwrap();
                // Leave the worker parked with a pending socket hangup. On migration
                // failure it resumes and reconnects as it would after a backend restart.
                // SAFETY: vu owns the socket throughout shutdown.
                if unsafe { libc::shutdown(vu.socket_handle().as_raw_fd(), libc::SHUT_RDWR) } < 0 {
                    return Err(MigratableError::Snapshot(io::Error::last_os_error().into()));
                }
                vu.reconnect = false;
                self.disconnected.store(true, Ordering::Relaxed);
                if vu.unlink_socket {
                    remove_file(&self.socket_path)
                        .map_err(|e| MigratableError::Snapshot(e.into()))?;
                    vu.unlink_socket = false;
                }
            } else {
                self.shutdown();
            }
            self.dirty_logging = false;
        }

        Ok(snapshot)
    }

    pub fn start_dirty_log(&mut self) -> result::Result<(), MigratableError> {
        if let Some(vu) = &self.vu {
            if let Some(guest_memory) = &self.guest_memory {
                let last_ram_addr = guest_memory.memory().last_addr().raw_value();
                vu.lock()
                    .unwrap()
                    .start_dirty_log(last_ram_addr)
                    .context("Error starting migration for vhost-user backend")
                    .map_err(MigratableError::StartDirtyLog)?;
                self.dirty_logging = true;
                Ok(())
            } else {
                Err(MigratableError::StartDirtyLog(anyhow!(
                    "Missing guest memory"
                )))
            }
        } else {
            Ok(())
        }
    }

    pub fn stop_dirty_log(&mut self) -> result::Result<(), MigratableError> {
        if self.dirty_logging
            && let Some(vu) = &self.vu
        {
            vu.lock()
                .unwrap()
                .stop_dirty_log()
                .context("Error stopping migration for vhost-user backend")
                .map_err(MigratableError::StopDirtyLog)?;
        }

        self.dirty_logging = false;
        Ok(())
    }

    pub fn dirty_log(&mut self) -> result::Result<MemoryRangeTable, MigratableError> {
        if let Some(log) = self.saved_dirty_log.take() {
            return Ok(log);
        }
        if let Some(vu) = &self.vu {
            if let Some(guest_memory) = &self.guest_memory {
                let last_ram_addr = guest_memory.memory().last_addr().raw_value();
                vu.lock()
                    .unwrap()
                    .dirty_log(last_ram_addr)
                    .context("Error retrieving dirty ranges from vhost-user backend")
                    .map_err(MigratableError::DirtyLog)
            } else {
                Err(MigratableError::DirtyLog(anyhow!("Missing guest memory")))
            }
        } else {
            Ok(MemoryRangeTable::default())
        }
    }

    pub fn notify_started_migration(&mut self) -> result::Result<(), MigratableError> {
        self.migration_started = true;
        Ok(())
    }

    pub fn notify_failed_migration(&mut self) -> result::Result<(), MigratableError> {
        self.migration_started = false;
        self.saved_dirty_log = None;
        if let Some(vu) = &self.vu {
            vu.lock().unwrap().reconnect = true;
        }
        Ok(())
    }

    pub fn notify_completed_migration(&mut self) -> result::Result<(), MigratableError> {
        self.migration_started = false;
        self.dirty_logging = false;

        // Make sure the device thread is killed in order to prevent from
        // reconnections to the socket.
        if let Some(workers) = self.virtio_common.workers.as_ref() {
            workers
                .signal_exit()
                .context("Error killing vhost-user thread")
                .map_err(MigratableError::CompleteMigration)?;
        }

        // Drop the vhost-user handler to avoid further calls to fail because
        // the connection with the backend has been closed.
        self.memory_notifier = None;
        self.vu = None;

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::{assert_matches, thread};

    use vhost::vhost_user::message::{FrontendReq, VhostUserHeaderFlag, VhostUserVirtioFeatures};
    use virtio_queue::QueueT;
    use vm_memory::{FileOffset, GuestAddress};
    use vm_migration::Snapshottable;
    use vmm_sys_util::tempdir::TempDir;

    use super::*;
    use crate::vsock::tests::NoopVirtioInterrupt;
    use crate::{GuestMemory, MmapRegion, VIRTIO_F_ACCESS_PLATFORM, VirtioDevice};

    fn read_request(stream: &mut UnixStream, expected_request: FrontendReq) -> Vec<u8> {
        let mut header = [0u8; 12];
        stream.read_exact(&mut header).unwrap();
        assert_eq!(
            u32::from_ne_bytes(*header[0..4].as_array().unwrap()),
            u32::from(expected_request)
        );
        let size = u32::from_ne_bytes(*header[8..12].as_array().unwrap()) as usize;
        let mut payload = vec![0; size];
        stream.read_exact(&mut payload).unwrap();
        payload
    }

    fn write_reply(stream: &mut UnixStream, request: FrontendReq, value: u64) {
        let mut reply = Vec::with_capacity(20);
        reply.extend_from_slice(&u32::from(request).to_ne_bytes());
        reply.extend_from_slice(&(VhostUserHeaderFlag::REPLY.bits() | 1).to_ne_bytes());
        reply.extend_from_slice(&8u32.to_ne_bytes());
        reply.extend_from_slice(&value.to_ne_bytes());
        stream.write_all(&reply).unwrap();
    }

    fn accept_backend(listener: &UnixListener, features: u64) -> UnixStream {
        let (mut stream, _) = listener.accept().unwrap();
        assert!(read_request(&mut stream, FrontendReq::SET_OWNER).is_empty());
        assert!(read_request(&mut stream, FrontendReq::GET_FEATURES).is_empty());
        write_reply(&mut stream, FrontendReq::GET_FEATURES, features);
        stream
    }

    // Connects a handle to a fake backend that offers the given features.
    fn connect_handle(features: u64) -> (VhostUserHandle, UnixStream) {
        let temp_dir = TempDir::new_with_prefix("/tmp/vhost-user-handle-").unwrap();
        let socket_path = temp_dir.as_path().join("backend.sock");
        let listener = UnixListener::bind(&socket_path).unwrap();
        let backend = thread::spawn(move || accept_backend(&listener, features));

        let kill_evt = EventFd::new(libc::EFD_NONBLOCK).unwrap();
        let vu = VhostUserHandle::connect(
            false,
            socket_path.to_str().unwrap(),
            1,
            false,
            &kill_evt,
            |_| Ok(()),
        )
        .unwrap();

        (vu, backend.join().unwrap())
    }

    #[test]
    fn connect_retries_get_features_disconnect_with_fresh_socket() {
        let temp_dir = TempDir::new_with_prefix("/tmp/vhost-user-reconnect-").unwrap();
        let socket_path = temp_dir.as_path().join("backend.sock");
        let listener = UnixListener::bind(&socket_path).unwrap();
        let backend = thread::spawn(move || {
            let (mut first, _) = listener.accept().unwrap();
            assert!(read_request(&mut first, FrontendReq::SET_OWNER).is_empty());
            assert!(read_request(&mut first, FrontendReq::GET_FEATURES).is_empty());
            drop(first);

            let (mut second, _) = listener.accept().unwrap();
            assert!(read_request(&mut second, FrontendReq::SET_OWNER).is_empty());
            assert!(read_request(&mut second, FrontendReq::GET_FEATURES).is_empty());

            let mut reply = Vec::with_capacity(20);
            reply.extend_from_slice(&u32::from(FrontendReq::GET_FEATURES).to_ne_bytes());
            reply.extend_from_slice(&(VhostUserHeaderFlag::REPLY.bits() | 1).to_ne_bytes());
            reply.extend_from_slice(&8u32.to_ne_bytes());
            reply.extend_from_slice(
                &VhostUserVirtioFeatures::PROTOCOL_FEATURES
                    .bits()
                    .to_ne_bytes(),
            );
            second.write_all(&reply).unwrap();
        });

        let kill_evt = EventFd::new(libc::EFD_NONBLOCK).unwrap();
        VhostUserHandle::connect(
            false,
            socket_path.to_str().unwrap(),
            1,
            false,
            &kill_evt,
            |_| Ok(()),
        )
        .unwrap();

        backend.join().unwrap();
    }

    #[test]
    fn access_platform_is_preserved_in_guest_features() {
        let access_platform = 1u64 << VIRTIO_F_ACCESS_PLATFORM;
        let protocol_features = VhostUserVirtioFeatures::PROTOCOL_FEATURES.bits();
        for enabled in [false, true] {
            for backend_features in [protocol_features, protocol_features | access_platform] {
                let temp_dir = TempDir::new_with_prefix("/tmp/vhost-user-features-").unwrap();
                let socket_path = temp_dir.as_path().join("backend.sock");
                let listener = UnixListener::bind(&socket_path).unwrap();
                let backend = thread::spawn(move || {
                    let (mut stream, _) = listener.accept().unwrap();
                    assert!(read_request(&mut stream, FrontendReq::SET_OWNER).is_empty());
                    assert!(read_request(&mut stream, FrontendReq::GET_FEATURES).is_empty());
                    for value in [
                        u32::from(FrontendReq::GET_FEATURES),
                        VhostUserHeaderFlag::REPLY.bits() | 1,
                        8,
                    ] {
                        stream.write_all(&value.to_ne_bytes()).unwrap();
                    }
                    stream.write_all(&backend_features.to_ne_bytes()).unwrap();
                    assert!(
                        read_request(&mut stream, FrontendReq::GET_PROTOCOL_FEATURES).is_empty()
                    );
                    write_reply(&mut stream, FrontendReq::GET_PROTOCOL_FEATURES, 0);
                    assert_eq!(
                        read_request(&mut stream, FrontendReq::SET_PROTOCOL_FEATURES),
                        0u64.to_ne_bytes()
                    );
                });

                let mut device = GenericVhostUser::new(
                    "test".to_string(),
                    socket_path.to_str().unwrap(),
                    vec![256],
                    vm_virtio::VirtioDeviceType::Fs as u32,
                    None,
                    SeccompAction::Allow,
                    EventFd::new(libc::EFD_NONBLOCK).unwrap(),
                    enabled,
                    None,
                    None,
                )
                .unwrap();
                assert_eq!(device.features() & access_platform != 0, enabled);
                device.ack_features(access_platform);
                let state: VhostUserState<()> = device.snapshot().unwrap().to_state().unwrap();
                assert_eq!(state.avail_features, device.features());
                assert_eq!(state.acked_features & access_platform != 0, enabled);
                backend.join().unwrap();
            }
        }
    }

    struct BackendReqHandler;
    impl VhostUserFrontendReqHandler for BackendReqHandler {}

    fn activate_queue(
        avail_idx: u16,
        restoring: bool,
        saved_bases: Option<Vec<u64>>,
    ) -> (
        VhostUserCommon,
        VhostUserEpollHandler<BackendReqHandler>,
        UnixStream,
    ) {
        use vm_memory::Bytes;
        use vmm_sys_util::tempfile::TempFile;

        let backing = TempFile::new().unwrap();
        let file = backing.as_file().try_clone().unwrap();
        file.set_len(0x1000).unwrap();
        let mem = GuestMemory::from_ranges_with_files(&[(
            GuestAddress(0),
            0x1000,
            Some(FileOffset::new(file, 0)),
        )])
        .unwrap();
        let mut queue = Queue::new(8).unwrap();
        queue
            .try_set_avail_ring_address(GuestAddress(0x100))
            .unwrap();
        queue
            .try_set_used_ring_address(GuestAddress(0x200))
            .unwrap();
        queue.set_ready(true);
        mem.memory()
            .write_obj(avail_idx, GuestAddress(0x102))
            .unwrap();
        let event = || EventFd::new(libc::EFD_NONBLOCK).unwrap();
        let queues = [(0, queue, event())];

        let (vu, backend) = connect_handle(VhostUserVirtioFeatures::PROTOCOL_FEATURES.bits());
        let mut common = VhostUserCommon::new(VirtioCommon::new(restoring).unwrap());
        common.vu = Some(Arc::new(Mutex::new(vu)));
        common.vu_num_queues = 1;
        common.vring_bases = saved_bases;
        let handler = common
            .activate::<BackendReqHandler>(
                mem,
                &queues,
                Arc::new(NoopVirtioInterrupt {}),
                0,
                None,
                event(),
                event(),
                restoring,
            )
            .unwrap();
        (common, handler, backend)
    }

    fn expect_vring_enable(stream: &mut UnixStream, enabled: bool) {
        let request = read_request(stream, FrontendReq::SET_VRING_ENABLE);
        assert_eq!(&request[4..], &u32::from(enabled).to_ne_bytes());
    }

    fn read_vring_setup(backend: &mut UnixStream) -> u32 {
        for request in [
            FrontendReq::SET_FEATURES,
            FrontendReq::SET_MEM_TABLE,
            FrontendReq::SET_VRING_NUM,
            FrontendReq::SET_VRING_ADDR,
        ] {
            read_request(backend, request);
        }
        let base = read_request(backend, FrontendReq::SET_VRING_BASE);
        read_request(backend, FrontendReq::SET_VRING_KICK);
        expect_vring_enable(backend, true);
        u32::from_ne_bytes(base[4..].try_into().unwrap())
    }

    fn activated_vring_base(avail_idx: u16, restoring: bool, saved_bases: Option<Vec<u64>>) -> u32 {
        let (_common, _handler, mut backend) = activate_queue(avail_idx, restoring, saved_bases);
        backend.set_nonblocking(true).unwrap();
        read_vring_setup(&mut backend)
    }

    #[test]
    fn activation_sets_vring_base_for_fresh_and_restored_queues() {
        // Fresh activation starts at zero even when the driver already made
        // buffers available before DRIVER_OK.
        assert_eq!(activated_vring_base(3, false, None), 0);
        // Restoring without saved bases falls back to the queue's avail_idx.
        assert_eq!(activated_vring_base(3, true, None), 3);
        // Restoring with saved bases uses the saved index.
        assert_eq!(activated_vring_base(3, true, Some(vec![2])), 2);
    }

    fn reply_protocol_features(stream: &mut UnixStream, features: u64) {
        read_request(stream, FrontendReq::GET_PROTOCOL_FEATURES);
        write_reply(stream, FrontendReq::GET_PROTOCOL_FEATURES, features);
        read_request(stream, FrontendReq::SET_PROTOCOL_FEATURES);
    }

    #[test]
    fn pause_retries_rejected_disable() {
        let (mut common, handler, mut backend) = activate_queue(0, false, None);
        let ack = VhostUserProtocolFeatures::REPLY_ACK.bits();
        let peer = thread::spawn(move || {
            read_vring_setup(&mut backend);
            reply_protocol_features(&mut backend, ack);
            for _ in 0..2 {
                expect_vring_enable(&mut backend, false);
                write_reply(&mut backend, FrontendReq::SET_VRING_ENABLE, 1);
            }
        });

        handler
            .vu
            .lock()
            .unwrap()
            .set_protocol_features(ack, false)
            .unwrap();
        for _ in 0..2 {
            assert_matches!(common.pause(), Err(MigratableError::Pause(_)));
        }
        peer.join().unwrap();
    }

    #[test]
    fn resume_after_backend_disconnect() {
        use std::net::Shutdown;

        // Shutting down only the read side makes resume fail without a hangup.
        for shutdown in [Shutdown::Read, Shutdown::Both] {
            let dir = TempDir::new_with_prefix("/tmp/ch-vu-").unwrap();
            let path = dir.as_path().join("backend.sock");
            let listener = UnixListener::bind(&path).unwrap();
            let (mut common, mut handler, backend) = activate_queue(3, false, None);
            handler.socket_path = path.to_str().unwrap().to_owned();
            let mut helper = handler.epoll_helper().unwrap();
            common.pause().unwrap();
            handler.vu.lock().unwrap().vring_bases = Some(vec![2]);
            backend.shutdown(shutdown).unwrap();
            common.virtio_common.resume().unwrap();
            common.resume().unwrap();

            let replacement = thread::spawn(move || {
                let mut stream =
                    accept_backend(&listener, VhostUserVirtioFeatures::PROTOCOL_FEATURES.bits());
                reply_protocol_features(&mut stream, 0);
                stream
            });

            let mut events =
                vec![epoll::Event::new(epoll::Events::empty(), 0); handler.max_events()];
            assert_eq!(epoll::wait(helper.as_raw_fd(), 0, &mut events).unwrap(), 1);
            let first = events[0].data as u16;
            handler.handle_event(&mut helper, &events[0]).unwrap();
            assert!(handler.vu.lock().unwrap().vring_bases.is_none());

            let mut stream = replacement.join().unwrap();
            stream.set_nonblocking(true).unwrap();
            assert_eq!(read_vring_setup(&mut stream), 2);

            // Only a resume can still be pending after the socket was replaced.
            let pending = epoll::wait(helper.as_raw_fd(), 0, &mut events).unwrap();
            assert_eq!(pending, usize::from(first == HUP_CONNECTION_EVENT));
            if pending != 0 {
                assert_eq!(events[0].data as u16, RESUME_EVENT);
                handler.handle_event(&mut helper, &events[0]).unwrap();
            }

            // A late resume must not send a second enable before the next pause.
            common.pause().unwrap();
            expect_vring_enable(&mut stream, false);

            common.virtio_common.resume().unwrap();
            common.resume().unwrap();
            assert_eq!(epoll::wait(helper.as_raw_fd(), 0, &mut events).unwrap(), 1);
            assert_eq!(events[0].data as u16, RESUME_EVENT);
            handler.handle_event(&mut helper, &events[0]).unwrap();
            expect_vring_enable(&mut stream, true);
        }
    }

    #[test]
    fn setup_notifies_every_vring() {
        let temp_dir = TempDir::new_with_prefix("/tmp/vhost-user-kick-").unwrap();
        let socket_path = temp_dir.as_path().join("backend.sock");
        let listener = UnixListener::bind(&socket_path).unwrap();
        let features =
            (1u64 << VIRTIO_F_VERSION_1) | VhostUserVirtioFeatures::PROTOCOL_FEATURES.bits();
        let backend = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            assert!(read_request(&mut stream, FrontendReq::SET_OWNER).is_empty());
            assert!(read_request(&mut stream, FrontendReq::GET_FEATURES).is_empty());
            write_reply(&mut stream, FrontendReq::GET_FEATURES, features);
            for request in [
                FrontendReq::SET_FEATURES,
                FrontendReq::SET_MEM_TABLE,
                FrontendReq::SET_VRING_NUM,
                FrontendReq::SET_VRING_ADDR,
                FrontendReq::SET_VRING_BASE,
                FrontendReq::SET_VRING_KICK,
                FrontendReq::SET_VRING_ENABLE,
            ] {
                read_request(&mut stream, request);
            }
        });

        let file = File::options()
            .read(true)
            .write(true)
            .create_new(true)
            .open(temp_dir.as_path().join("memory"))
            .unwrap();
        file.set_len(0x1000).unwrap();
        let mem = GuestMemory::from_ranges_with_files(&[(
            GuestAddress(0),
            0x1000,
            Some(FileOffset::new(file, 0)),
        )])
        .unwrap();
        let kill_evt = EventFd::new(libc::EFD_NONBLOCK).unwrap();
        let mut vu = VhostUserHandle::connect(
            false,
            socket_path.to_str().unwrap(),
            1,
            false,
            &kill_evt,
            |_| Ok(()),
        )
        .unwrap();

        let mut queue = Queue::new(16).unwrap();
        queue.set_size(16);
        queue.set_desc_table_address(Some(0x0), Some(0));
        queue.set_avail_ring_address(Some(0x100), Some(0));
        queue.set_used_ring_address(Some(0x200), Some(0));
        queue.set_ready(true);
        let queue_evt = EventFd::new(libc::EFD_NONBLOCK).unwrap();

        struct BackendReqHandler;
        impl VhostUserFrontendReqHandler for BackendReqHandler {}
        vu.setup::<BackendReqHandler, _>(
            &*mem.memory(),
            &[(0, queue, queue_evt.try_clone().unwrap())],
            &NoopVirtioInterrupt {},
            features,
            &None,
            None,
            None,
        )
        .unwrap();
        backend.join().unwrap();

        assert_eq!(queue_evt.read().unwrap(), 1);
    }

    #[test]
    fn access_platform_is_not_sent_to_backend() {
        let temp_dir = TempDir::new_with_prefix("/tmp/vhost-user-features-").unwrap();
        let socket_path = temp_dir.as_path().join("backend.sock");
        let listener = UnixListener::bind(&socket_path).unwrap();
        let backend = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            assert!(read_request(&mut stream, FrontendReq::SET_OWNER).is_empty());
            assert!(read_request(&mut stream, FrontendReq::GET_FEATURES).is_empty());
            for value in [
                u32::from(FrontendReq::GET_FEATURES),
                VhostUserHeaderFlag::REPLY.bits() | 1,
                8,
            ] {
                stream.write_all(&value.to_ne_bytes()).unwrap();
            }
            let features = (1u64 << VIRTIO_F_VERSION_1)
                | (1u64 << VIRTIO_F_ACCESS_PLATFORM)
                | VhostUserVirtioFeatures::PROTOCOL_FEATURES.bits();
            stream.write_all(&features.to_ne_bytes()).unwrap();
            assert_eq!(
                read_request(&mut stream, FrontendReq::SET_FEATURES),
                ((1u64 << VIRTIO_F_VERSION_1) | VhostUserVirtioFeatures::PROTOCOL_FEATURES.bits())
                    .to_ne_bytes()
            );
            assert_eq!(
                read_request(&mut stream, FrontendReq::SET_MEM_TABLE).len(),
                40
            );
        });

        let file = File::options()
            .read(true)
            .write(true)
            .create_new(true)
            .open(temp_dir.as_path().join("memory"))
            .unwrap();
        file.set_len(0x1000).unwrap();
        let mem = GuestMemory::from_ranges_with_files(&[(
            GuestAddress(0),
            0x1000,
            Some(FileOffset::new(file, 0)),
        )])
        .unwrap();
        let kill_evt = EventFd::new(libc::EFD_NONBLOCK).unwrap();
        let mut vu = VhostUserHandle::connect(
            false,
            socket_path.to_str().unwrap(),
            1,
            false,
            &kill_evt,
            |_| Ok(()),
        )
        .unwrap();
        struct BackendReqHandler;
        impl VhostUserFrontendReqHandler for BackendReqHandler {}
        vu.setup::<BackendReqHandler, _>(
            &*mem.memory(),
            &[],
            &NoopVirtioInterrupt {},
            (1u64 << VIRTIO_F_VERSION_1) | (1u64 << VIRTIO_F_ACCESS_PLATFORM),
            &None,
            None,
            None,
        )
        .unwrap();
        backend.join().unwrap();
    }

    #[test]
    fn restored_protocol_features_must_be_supported() {
        let protocol_features = VhostUserVirtioFeatures::PROTOCOL_FEATURES.bits();
        let mq = VhostUserProtocolFeatures::MQ.bits();
        let config = VhostUserProtocolFeatures::CONFIG.bits();
        for (saved, available) in [(mq, mq | config), (mq, config), (1u64 << 63, mq)] {
            let missing = saved & !available;
            let temp_dir = TempDir::new_with_prefix("/tmp/vhost-user-protocol-").unwrap();
            let socket_path = temp_dir.as_path().join("backend.sock");
            let listener = UnixListener::bind(&socket_path).unwrap();
            let backend = thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                assert!(read_request(&mut stream, FrontendReq::SET_OWNER).is_empty());
                for (request, value) in [
                    (FrontendReq::GET_FEATURES, protocol_features),
                    (FrontendReq::GET_PROTOCOL_FEATURES, available),
                ] {
                    assert!(read_request(&mut stream, request).is_empty());
                    for field in [u32::from(request), VhostUserHeaderFlag::REPLY.bits() | 1, 8] {
                        stream.write_all(&field.to_ne_bytes()).unwrap();
                    }
                    stream.write_all(&value.to_ne_bytes()).unwrap();
                }
                if missing == 0 {
                    assert_eq!(
                        read_request(&mut stream, FrontendReq::SET_PROTOCOL_FEATURES),
                        saved.to_ne_bytes()
                    );
                }
                // An incompatible connection must close before sending any
                // protocol settings, device state, or memory addresses.
                assert_eq!(stream.read(&mut [0u8; 1]).unwrap(), 0);
            });

            let kill_evt = EventFd::new(libc::EFD_NONBLOCK).unwrap();
            let result = VhostUserHandle::connect(
                false,
                socket_path.to_str().unwrap(),
                1,
                false,
                &kill_evt,
                |vu| vu.set_protocol_features(saved, false),
            );
            match result {
                Ok(vu) => {
                    assert_eq!(missing, 0);
                    drop(vu);
                }
                Err(Error::UnsupportedProtocolFeatures(bits)) => {
                    assert_ne!(missing, 0);
                    assert_eq!(bits, missing);
                }
                Err(err) => panic!("Unexpected negotiation error: {err}"),
            }
            backend.join().unwrap();
        }
    }

    #[test]
    fn connect_rejects_backend_without_protocol_features() {
        let temp_dir = TempDir::new_with_prefix("/tmp/vhost-user-protocol-").unwrap();
        let socket_path = temp_dir.as_path().join("backend.sock");
        let listener = UnixListener::bind(&socket_path).unwrap();
        let backend = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            assert!(read_request(&mut stream, FrontendReq::SET_OWNER).is_empty());
            assert!(read_request(&mut stream, FrontendReq::GET_FEATURES).is_empty());
            write_reply(&mut stream, FrontendReq::GET_FEATURES, 0);
            assert_eq!(stream.read(&mut [0u8; 1]).unwrap(), 0);
        });

        let kill_evt = EventFd::new(libc::EFD_NONBLOCK).unwrap();
        let result = VhostUserHandle::connect(
            false,
            socket_path.to_str().unwrap(),
            1,
            false,
            &kill_evt,
            |_| Ok(()),
        );
        assert_matches!(result.err(), Some(Error::ProtocolFeaturesUnsupported));
        backend.join().unwrap();
    }

    #[test]
    fn add_memory_region_skips_disconnected_device() {
        let (vu, _backend) = connect_handle(VhostUserVirtioFeatures::PROTOCOL_FEATURES.bits());
        let notifier = VhostUserMemoryNotifier {
            vu: Arc::new(Mutex::new(vu)),
            features: VhostUserProtocolFeatures::CONFIGURE_MEM_SLOTS.bits(),
            memory: GuestMemory::from_ranges(&[(GuestAddress(0), 4096)]).unwrap(),
            socket_path: String::new(),
            disconnected: Arc::new(AtomicBool::new(true)),
        };

        // Sending this region would fail, as it has no backing file.
        let region = MmapRegion::new(0x1000).unwrap();
        let region = Arc::new(
            vm_memory::GuestRegionMmap::new(region, GuestAddress(0))
                .unwrap()
                .into(),
        );
        notifier.region_added(&region);
        notifier.region_removed(&region);
    }
}
