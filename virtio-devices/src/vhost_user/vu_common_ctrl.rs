// Copyright 2019 Intel Corporation. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeSet;
use std::fs::File;
use std::io::{Read, Write};
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};
use std::{ffi, fs, io};

use log::info;
use vhost::vhost_kern::vhost_binding::VHOST_VRING_F_LOG;
use vhost::vhost_user::message::{
    FrontendReq, VhostTransferStateDirection, VhostTransferStatePhase, VhostUserHeaderFlag,
    VhostUserProtocolFeatures, VhostUserVirtioFeatures,
};
use vhost::vhost_user::{
    Error as VhostUserError, Frontend, FrontendReqHandler, VhostUserFrontend,
    VhostUserFrontendReqHandler,
};
use vhost::{
    Error as VhostError, VhostBackend, VhostUserDirtyLogRegion, VhostUserMemoryRegionInfo,
    VringConfigData,
};
use virtio_queue::desc::RawDescriptor;
use virtio_queue::{Queue, QueueT};
use vm_memory::{
    Address, FileOffset, GuestAddress, GuestAddressSpace, GuestMemoryBackend, GuestMemoryRegion,
    VolatileMemory,
};
use vm_migration::protocol::MemoryRangeTable;
use vmm_sys_util::epoll::{ControlOperation, Epoll, EpollEvent, EventSet};
use vmm_sys_util::eventfd::EventFd;
use vmm_sys_util::timerfd::TimerFd;

use super::{Error, PostcopyHandler, PostcopyRegion, Result, VhostUserState};
use crate::thread_helper::PauseCommon;
use crate::vhost_user::Inflight;
use crate::{
    GuestMemory, GuestRegion, MmapRegion, VIRTIO_F_ACCESS_PLATFORM, VIRTIO_F_IN_ORDER,
    VirtioInterrupt, VirtioInterruptType, get_host_address_range,
};

// Size of a dirty page for vhost-user.
const VHOST_LOG_PAGE: u64 = 0x1000;

#[derive(Debug, Clone)]
pub struct VhostUserConfig {
    pub socket: String,
    pub num_queues: u16,
    pub queue_size: u16,
}

#[derive(Clone)]
struct VringInfo {
    queue_index: u16,
    config_data: VringConfigData,
    used_guest_addr: u64,
}

struct PostcopyContext {
    uffd: OwnedFd,
    id: String,
    handler: Arc<dyn PostcopyHandler>,
}

pub struct VhostUserHandle {
    vu: Frontend,
    backend_features: u64,
    ready: bool,
    supports_migration: bool,
    supports_device_state: bool,
    shm_log: Option<Arc<MmapRegion>>,
    acked_features: u64,
    vrings_info: Option<Vec<VringInfo>>,
    queue_indexes: Vec<u16>,
    pub(super) vring_bases: Option<Vec<u64>>,
    pub(super) backend_state: Option<Vec<u8>>,
    mapped_regions: Option<BTreeSet<u64>>,
    postcopy_ctx: Option<PostcopyContext>,
    pub(super) reconnect: bool,
    pub(super) unlink_socket: bool,
}

impl VhostUserHandle {
    pub fn update_mem_table<M: GuestMemoryBackend<R = GuestRegion>>(
        &mut self,
        mem: &M,
    ) -> Result<()> {
        let regions = mem
            .iter()
            .map(Self::memory_region_info)
            .collect::<Result<Vec<_>>>()?;

        if let Some(postcopy_ctx) = &self.postcopy_ctx {
            let uffd = postcopy_ctx
                .uffd
                .try_clone()
                .map_err(Error::PostcopyRegister)?;

            // The backend doesn't access the regions before the ack, by
            // which time its faults are served.
            let bases = self
                .vu
                .set_mem_table(&regions)
                .map_err(|e| Error::VhostUserRequest {
                    request: FrontendReq::SET_MEM_TABLE,
                    source: e,
                })?
                .ok_or(Error::PostcopyMemTableBasesMissing)?;
            let postcopy_regions = regions
                .iter()
                .zip(bases)
                .map(|(region, backend_addr)| PostcopyRegion {
                    host_addr: region.userspace_addr,
                    memory_size: region.memory_size,
                    backend_addr,
                })
                .collect::<Vec<_>>();
            postcopy_ctx
                .handler
                .register_uffd_regions(&postcopy_ctx.id, uffd, &postcopy_regions)
                .map_err(Error::PostcopyRegister)?;
            self.vu
                .postcopy_ack_mem_regions(FrontendReq::SET_MEM_TABLE)
                .map_err(|e| Error::VhostUserRequest {
                    request: FrontendReq::SET_MEM_TABLE,
                    source: e,
                })?;
        } else {
            self.vu
                .set_mem_table(regions.as_slice())
                .map_err(|e| Error::VhostUserRequest {
                    request: FrontendReq::SET_MEM_TABLE,
                    source: e,
                })?;
        }
        self.mapped_regions = Some(regions.iter().map(|r| r.guest_phys_addr).collect());
        Ok(())
    }

    pub fn postcopy_handler(&self) -> Option<&Arc<dyn PostcopyHandler>> {
        self.postcopy_ctx.as_ref().map(|p| &p.handler)
    }

    fn memory_region_info(region: &GuestRegion) -> Result<VhostUserMemoryRegionInfo> {
        let file = region
            .file_offset()
            .ok_or_else(|| Error::MissingRegionFile {
                gpa: region.start_addr().raw_value(),
            })?;
        Ok(VhostUserMemoryRegionInfo {
            guest_phys_addr: region.start_addr().raw_value(),
            memory_size: region.len(),
            userspace_addr: region.as_ptr() as u64,
            mmap_offset: file.start(),
            mmap_handle: file.file().as_raw_fd(),
        })
    }

    pub(super) fn update_memory_region(
        &mut self,
        memory: &GuestMemory,
        region: &GuestRegion,
        added: bool,
        features: u64,
    ) -> Result<()> {
        let gpa = region.start_addr().raw_value();
        // Setup or reconnect can send a full table before a pending notification
        // gets the handle lock. Skip updates already reflected in that table.
        let Some(mapped_regions) = &mut self.mapped_regions else {
            return Ok(());
        };
        if mapped_regions.contains(&gpa) == added {
            return Ok(());
        }
        if self.postcopy_ctx.is_some()
            || features & VhostUserProtocolFeatures::CONFIGURE_MEM_SLOTS.bits() == 0
        {
            self.update_mem_table(&*memory.memory())?;
        } else {
            let info = Self::memory_region_info(region)?;
            if added {
                self.vu
                    .add_mem_region(&info)
                    .map_err(|e| Error::VhostUserRequest {
                        request: FrontendReq::ADD_MEM_REG,
                        source: e,
                    })?;
                mapped_regions.insert(gpa);
            } else {
                self.vu
                    .remove_mem_region(&info)
                    .map_err(|e| Error::VhostUserRequest {
                        request: FrontendReq::REM_MEM_REG,
                        source: e,
                    })?;
                mapped_regions.remove(&gpa);
            }
        }
        // Without REPLY_ACK, wait for the backend to process the removal
        // before the caller can reuse the address.
        if !added && features & VhostUserProtocolFeatures::REPLY_ACK.bits() == 0 {
            self.vu
                .get_features()
                .map_err(|e| Error::VhostUserRequest {
                    request: FrontendReq::GET_FEATURES,
                    source: e,
                })?;
        }
        Ok(())
    }

    pub fn start_postcopy(
        &mut self,
        id: String,
        postcopy_handler: Arc<dyn PostcopyHandler>,
    ) -> Result<()> {
        let uffd = self
            .vu
            .postcopy_advise()
            .map_err(|e| Error::VhostUserRequest {
                request: FrontendReq::POSTCOPY_ADVISE,
                source: e,
            })?;
        self.vu
            .postcopy_listen()
            .map_err(|e| Error::VhostUserRequest {
                request: FrontendReq::POSTCOPY_LISTEN,
                source: e,
            })?;
        self.postcopy_ctx = Some(PostcopyContext {
            uffd: uffd.into(),
            id,
            handler: postcopy_handler,
        });
        Ok(())
    }

    pub fn stop_postcopy(&mut self) -> Result<()> {
        if self.postcopy_ctx.take().is_some() {
            self.vu
                .postcopy_end()
                .map_err(|e| Error::VhostUserRequest {
                    request: FrontendReq::POSTCOPY_END,
                    source: e,
                })?;
        }
        Ok(())
    }

    pub fn negotiate_features(
        &mut self,
        avail_features: u64,
        avail_protocol_features: VhostUserProtocolFeatures,
        postcopy: bool,
    ) -> Result<(u64, u64)> {
        let acked_features = avail_features & self.backend_features;

        let backend_protocol_features =
            self.vu
                .get_protocol_features()
                .map_err(|e| Error::VhostUserRequest {
                    request: FrontendReq::GET_PROTOCOL_FEATURES,
                    source: e,
                })?;
        if postcopy && !backend_protocol_features.contains(VhostUserProtocolFeatures::PAGEFAULT) {
            return Err(Error::VhostUserPageFaultUnsupported);
        }

        let acked_protocol_features = avail_protocol_features & backend_protocol_features;
        let mut enabled_protocol_features = acked_protocol_features;

        // Postcopy is not a feature we want to persist to state, since
        // it's enabled only if we're in postcopy, which we can't know
        // beforehand, so don't add it to the acked bitflag.
        if postcopy {
            enabled_protocol_features |= VhostUserProtocolFeatures::PAGEFAULT;
        }

        self.vu
            .set_protocol_features(enabled_protocol_features)
            .map_err(|e| Error::VhostUserRequest {
                request: FrontendReq::SET_PROTOCOL_FEATURES,
                source: e,
            })?;

        if avail_protocol_features.contains(VhostUserProtocolFeatures::REPLY_ACK)
            && acked_protocol_features.contains(VhostUserProtocolFeatures::REPLY_ACK)
        {
            self.vu.set_hdr_flags(VhostUserHeaderFlag::NEED_REPLY);
        }

        self.update_supported_protocol_features(acked_protocol_features.bits());

        Ok((acked_features, acked_protocol_features.bits()))
    }

    #[expect(clippy::too_many_arguments)]
    pub fn setup<S: VhostUserFrontendReqHandler, M: GuestMemoryBackend<R = GuestRegion>>(
        &mut self,
        mem: &M,
        queues: &[(u16, Queue, EventFd)],
        virtio_interrupt: &dyn VirtioInterrupt,
        acked_features: u64,
        backend_req_handler: &Option<FrontendReqHandler<S>>,
        inflight: Option<&mut Inflight>,
        vring_bases: Option<&[u64]>,
    ) -> Result<()> {
        let num_queues = u16::try_from(queues.len()).map_err(|_| Error::BadQueueNum)?;

        if let Some(bases) = &vring_bases
            && bases.len() != queues.len()
        {
            return Err(Error::VringBasesCountMismatch(bases.len(), num_queues));
        }

        // May run more than once on the same handle (resume after snapshot)
        self.queue_indexes.clear();

        // ACCESS_PLATFORM can be offered to confidential guests, but vhost-user
        // gives it IOTLB semantics, which this frontend does not implement.
        // PROTOCOL_FEATURES belongs to vhost-user, so guests never ack it, and
        // every backend offers it, as connecting checks.
        let acked_features =
            (acked_features & self.backend_features & !(1u64 << VIRTIO_F_ACCESS_PLATFORM))
                | VhostUserVirtioFeatures::PROTOCOL_FEATURES.bits();

        self.vu
            .set_features(acked_features)
            .map_err(|e| Error::VhostUserRequest {
                request: FrontendReq::SET_FEATURES,
                source: e,
            })?;

        // Update internal value after it's been sent to the backend.
        self.acked_features = acked_features;

        // Let's first provide the memory table to the backend.
        self.update_mem_table(mem)?;

        // Send set_vring_num here, since it could tell backends, like SPDK,
        // how many virt queues to be handled, which backend required to know
        // at early stage.
        for (queue_index, queue, _) in queues.iter() {
            self.vu
                .set_vring_num(*queue_index as usize, queue.size())
                .map_err(|e| Error::VhostUserRequest {
                    request: FrontendReq::SET_VRING_NUM,
                    source: e,
                })?;
        }

        // Setup for inflight I/O tracking shared memory.
        if let Some(inflight) = inflight {
            if inflight.fd.is_none() {
                let (info, fd) = self.vu.get_inflight_fd(&inflight.info).map_err(|e| {
                    Error::VhostUserRequest {
                        request: FrontendReq::GET_INFLIGHT_FD,
                        source: e,
                    }
                })?;
                inflight.info = info;
                inflight.fd = Some(fd);
            }
            // Unwrapping the inflight fd is safe here since we know it can't be None.
            self.vu
                .set_inflight_fd(&inflight.info, inflight.fd.as_ref().unwrap().as_raw_fd())
                .map_err(|e| Error::VhostUserRequest {
                    request: FrontendReq::SET_INFLIGHT_FD,
                    source: e,
                })?;
        }

        let mut vrings_info = Vec::new();
        for (i, (queue_index, queue, queue_evt)) in queues.iter().enumerate() {
            let actual_size: usize = queue.size().into();

            let config_data = VringConfigData {
                queue_max_size: queue.max_size(),
                queue_size: queue.size(),
                flags: 0u32,
                desc_table_addr: get_host_address_range(
                    mem,
                    GuestAddress(queue.desc_table()),
                    actual_size * size_of::<RawDescriptor>(),
                )
                .map_err(Error::DescriptorTableAddress)? as u64,
                // The used ring is {flags: u16; idx: u16; virtq_used_elem [{id: u16, len: u16}; actual_size]},
                // i.e. 4 + (4 + 4) * actual_size.
                used_ring_addr: get_host_address_range(
                    mem,
                    GuestAddress(queue.used_ring()),
                    4 + actual_size * 8,
                )
                .map_err(Error::UsedAddress)? as u64,
                // The used ring is {flags: u16; idx: u16; elem [u16; actual_size]},
                // i.e. 4 + (2) * actual_size.
                avail_ring_addr: get_host_address_range(
                    mem,
                    GuestAddress(queue.avail_ring()),
                    4 + actual_size * 2,
                )
                .map_err(Error::AvailAddress)? as u64,
                log_addr: None,
            };

            vrings_info.push(VringInfo {
                queue_index: *queue_index,
                config_data,
                used_guest_addr: queue.used_ring(),
            });

            self.vu
                .set_vring_addr(*queue_index as usize, &config_data)
                .map_err(|e| Error::VhostUserRequest {
                    request: FrontendReq::SET_VRING_ADDR,
                    source: e,
                })?;
            let base = if let Some(bases) = vring_bases {
                bases[i] as u16
            } else {
                queue
                    .avail_idx(mem, Ordering::Acquire)
                    .map_err(Error::GetAvailableIndex)?
                    .0
            };
            self.vu
                .set_vring_base(*queue_index as usize, base)
                .map_err(|e| Error::VhostUserRequest {
                    request: FrontendReq::SET_VRING_BASE,
                    source: e,
                })?;

            if let Some(eventfd) = virtio_interrupt
                .notifier(VirtioInterruptType::Queue(*queue_index))
                .map_err(Error::GetInterruptNotifier)?
            {
                self.vu
                    .set_vring_call(*queue_index as usize, &eventfd)
                    .map_err(|e| Error::VhostUserRequest {
                        request: FrontendReq::SET_VRING_CALL,
                        source: e,
                    })?;
            }

            self.vu
                .set_vring_kick(*queue_index as usize, queue_evt)
                .map_err(|e| Error::VhostUserRequest {
                    request: FrontendReq::SET_VRING_KICK,
                    source: e,
                })?;

            self.queue_indexes.push(*queue_index);
        }

        self.enable_vrings(self.queue_indexes.clone(), true)?;

        if let Some(backend_req_handler) = backend_req_handler {
            self.vu
                .set_backend_request_fd(&backend_req_handler.get_tx_raw_fd())
                .map_err(|e| Error::VhostUserRequest {
                    request: FrontendReq::SET_BACKEND_REQ_FD,
                    source: e,
                })?;
        }

        self.vrings_info = Some(vrings_info);
        self.ready = true;

        for (_, _, queue_evt) in queues {
            queue_evt.write(1).map_err(Error::VhostUserKickVring)?;
        }

        Ok(())
    }

    fn enable_vrings(&mut self, queue_indexes: Vec<u16>, enable: bool) -> Result<()> {
        for queue_index in queue_indexes {
            self.vu
                .set_vring_enable(queue_index as usize, enable)
                .map_err(|e| Error::VhostUserRequest {
                    request: FrontendReq::SET_VRING_ENABLE,
                    source: e,
                })?;
        }

        Ok(())
    }

    pub fn reset(&mut self) -> Result<()> {
        for queue_index in self.queue_indexes.drain(..) {
            self.vu
                .set_vring_enable(queue_index as usize, false)
                .map_err(|e| Error::VhostUserRequest {
                    request: FrontendReq::SET_VRING_ENABLE,
                    source: e,
                })?;

            let _ = self.vu.get_vring_base(queue_index as usize).map_err(|e| {
                Error::VhostUserRequest {
                    request: FrontendReq::GET_VRING_BASE,
                    source: e,
                }
            })?;
        }

        Ok(())
    }

    pub fn set_protocol_features(
        &mut self,
        acked_protocol_features: u64,
        postcopy: bool,
    ) -> Result<()> {
        let backend_protocol_features =
            self.vu
                .get_protocol_features()
                .map_err(|e| Error::VhostUserRequest {
                    request: FrontendReq::GET_PROTOCOL_FEATURES,
                    source: e,
                })?;
        let unsupported = acked_protocol_features & !backend_protocol_features.bits();
        if unsupported != 0 {
            return Err(Error::UnsupportedProtocolFeatures(unsupported));
        }
        if postcopy && !backend_protocol_features.contains(VhostUserProtocolFeatures::PAGEFAULT) {
            return Err(Error::VhostUserPageFaultUnsupported);
        }

        let mut enabled_protocol_features =
            VhostUserProtocolFeatures::from_bits_truncate(acked_protocol_features);
        // Postcopy is not a feature we want to persist to state, since
        // it's enabled only if we're in postcopy, which we can't know
        // beforehand, so don't add it to the acked bitflag.
        if postcopy {
            enabled_protocol_features |= VhostUserProtocolFeatures::PAGEFAULT;
        }
        self.vu
            .set_protocol_features(enabled_protocol_features)
            .map_err(|e| Error::VhostUserRequest {
                request: FrontendReq::SET_PROTOCOL_FEATURES,
                source: e,
            })?;

        if enabled_protocol_features.contains(VhostUserProtocolFeatures::REPLY_ACK) {
            self.vu.set_hdr_flags(VhostUserHeaderFlag::NEED_REPLY);
        }

        self.update_supported_protocol_features(acked_protocol_features);

        Ok(())
    }

    #[expect(clippy::too_many_arguments)]
    pub fn reinitialize<S: VhostUserFrontendReqHandler, M: GuestMemoryBackend<R = GuestRegion>>(
        &mut self,
        mem: &M,
        queues: &[(u16, Queue, EventFd)],
        virtio_interrupt: &dyn VirtioInterrupt,
        acked_features: u64,
        acked_protocol_features: u64,
        backend_req_handler: &Option<FrontendReqHandler<S>>,
        inflight: Option<&mut Inflight>,
        vring_bases: Option<&[u64]>,
        backend_state: Option<&[u8]>,
    ) -> Result<()> {
        self.set_protocol_features(acked_protocol_features, false)?;

        if let Some(state) = backend_state {
            self.restore_backend_state(state)?;
        }

        // With in-order processing, used_idx is a contiguous completion boundary.
        // Replay descriptors after it when inflight tracking is not available to
        // recover them more precisely.
        let used_indices = if vring_bases.is_none()
            && inflight.is_none()
            && acked_features & (1u64 << VIRTIO_F_IN_ORDER) != 0
        {
            let mut vring_bases = Vec::with_capacity(queues.len());
            for (_, queue, _) in queues {
                let used_idx = queue
                    .used_idx(mem, Ordering::Acquire)
                    .map_err(Error::GetUsedIndex)?
                    .0;
                vring_bases.push(u64::from(used_idx));
            }
            Some(vring_bases)
        } else {
            None
        };

        self.setup(
            mem,
            queues,
            virtio_interrupt,
            acked_features,
            backend_req_handler,
            inflight,
            vring_bases.or(used_indices.as_deref()),
        )?;

        Ok(())
    }

    fn read_backend_features(&mut self) -> Result<()> {
        let features = self
            .vu
            .get_features()
            .map_err(|e| Error::VhostUserRequest {
                request: FrontendReq::GET_FEATURES,
                source: e,
            })?;
        // Without PROTOCOL_FEATURES, vhost-user allows neither
        // SET_VRING_ENABLE, which activation and pausing need, nor any
        // protocol feature.
        if features & VhostUserVirtioFeatures::PROTOCOL_FEATURES.bits() == 0 {
            return Err(Error::ProtocolFeaturesUnsupported);
        }
        self.backend_features = features;
        Ok(())
    }

    /// Connect to a backend during initial device setup, failing if it does
    /// not become ready within `CONNECT_TIMEOUT`.
    pub fn connect(
        server: bool,
        socket_path: &str,
        num_queues: u16,
        unlink_socket: bool,
        kill_evt: &EventFd,
        initialize: impl FnMut(&mut Self) -> Result<()>,
    ) -> Result<Self> {
        Self::connect_internal(
            server,
            socket_path,
            num_queues,
            unlink_socket,
            kill_evt,
            None,
            initialize,
        )
    }

    /// Reconnect to a lost backend from the worker thread, retrying until the
    /// backend returns or `kill_evt` fires and parking whenever `pause` is
    /// requested.
    pub(super) fn reconnect(
        server: bool,
        socket_path: &str,
        num_queues: u16,
        unlink_socket: bool,
        kill_evt: &EventFd,
        pause: &PauseCommon,
        initialize: impl FnMut(&mut Self) -> Result<()>,
    ) -> Result<Self> {
        Self::connect_internal(
            server,
            socket_path,
            num_queues,
            unlink_socket,
            kill_evt,
            Some(pause),
            initialize,
        )
    }

    // `reconnect` is `None` for initial setup (bounded by `CONNECT_TIMEOUT`)
    // and `Some(pause)` when recovering a lost connection on the worker.
    fn connect_internal(
        server: bool,
        socket_path: &str,
        num_queues: u16,
        unlink_socket: bool,
        kill_evt: &EventFd,
        reconnect: Option<&PauseCommon>,
        mut initialize: impl FnMut(&mut Self) -> Result<()>,
    ) -> Result<Self> {
        if server {
            if unlink_socket {
                fs::remove_file(socket_path).map_err(|e| Error::RemoveSocketPath {
                    path: socket_path.to_owned(),
                    source: e,
                })?;
            }

            info!("Binding vhost-user listener...");
            let listener = UnixListener::bind(socket_path).map_err(|e| Error::BindSocket {
                path: socket_path.to_owned(),
                source: e,
            })?;
            info!("Waiting for incoming vhost-user connection...");
            let (stream, _) = listener.accept().map_err(|e| Error::AcceptConnection {
                path: socket_path.to_owned(),
                source: e,
            })?;

            let mut vhost_user = Self {
                vu: Frontend::from_stream(stream, num_queues as u64),
                backend_features: 0,
                ready: false,
                supports_migration: false,
                supports_device_state: false,
                shm_log: None,
                acked_features: 0,
                vrings_info: None,
                queue_indexes: Vec::new(),
                vring_bases: None,
                backend_state: None,
                mapped_regions: None,
                postcopy_ctx: None,
                reconnect: true,
                unlink_socket: true,
            };
            vhost_user
                .vu
                .set_owner()
                .map_err(|e| Error::VhostUserRequest {
                    request: FrontendReq::SET_OWNER,
                    source: e,
                })?;
            vhost_user.read_backend_features()?;
            initialize(&mut vhost_user)?;
            Ok(vhost_user)
        } else {
            const RETRY_INTERVAL: Duration = Duration::from_millis(100);
            const CONNECT_TIMEOUT: Duration = Duration::from_secs(60);

            #[repr(u64)]
            enum ConnectEvent {
                Timer = 0,
                Kill = 1,
            }

            let mut retry_timer = TimerFd::new().map_err(|e| Error::TimerFdCreate(e.into()))?;
            retry_timer
                .reset(RETRY_INTERVAL, Some(RETRY_INTERVAL))
                .map_err(|e| Error::TimerFdArm(e.into()))?;

            let epoll = Epoll::new().map_err(Error::EpollCreate)?;
            epoll
                .ctl(
                    ControlOperation::Add,
                    retry_timer.as_raw_fd(),
                    EpollEvent::new(EventSet::IN, ConnectEvent::Timer as u64),
                )
                .map_err(Error::EpollCtl)?;

            epoll
                .ctl(
                    ControlOperation::Add,
                    kill_evt.as_raw_fd(),
                    EpollEvent::new(EventSet::IN, ConnectEvent::Kill as u64),
                )
                .map_err(Error::EpollCtl)?;

            let start = Instant::now();
            let mut events = [EpollEvent::default(); 1];

            loop {
                let connection = Frontend::connect(socket_path, num_queues as u64).map(|vu| Self {
                    vu,
                    backend_features: 0,
                    ready: false,
                    supports_migration: false,
                    supports_device_state: false,
                    shm_log: None,
                    acked_features: 0,
                    vrings_info: None,
                    queue_indexes: Vec::new(),
                    vring_bases: None,
                    backend_state: None,
                    mapped_regions: None,
                    postcopy_ctx: None,
                    reconnect: true,
                    unlink_socket: false,
                });

                let (err, connect_failed) = match connection {
                    Ok(mut vhost_user) => match vhost_user
                        .vu
                        .set_owner()
                        .map_err(|e| Error::VhostUserRequest {
                            request: FrontendReq::SET_OWNER,
                            source: e,
                        })
                        .and_then(|()| {
                            vhost_user.read_backend_features()?;
                            initialize(&mut vhost_user)
                        }) {
                        Ok(()) => return Ok(vhost_user),
                        Err(e) if e.is_transport_lost() => (e, false),
                        Err(e) => return Err(e),
                    },
                    Err(source) => {
                        let retryable = match &source {
                            VhostError::VhostUserProtocol(VhostUserError::SocketConnect(
                                io_err,
                            )) => {
                                matches!(
                                    io_err.kind(),
                                    io::ErrorKind::NotFound
                                        | io::ErrorKind::Interrupted
                                        | io::ErrorKind::ConnectionRefused
                                )
                            }
                            _ => false,
                        };

                        let err = Error::VhostUserConnect {
                            path: socket_path.to_owned(),
                            source,
                        };
                        if !retryable {
                            return Err(err);
                        }

                        (err, true)
                    }
                };

                if let Some(pause) = reconnect {
                    pause.wait_if_paused();
                } else if start.elapsed() >= CONNECT_TIMEOUT {
                    if connect_failed {
                        return Err(Error::VhostUserConnectTimeout {
                            path: socket_path.to_owned(),
                            timeout: CONNECT_TIMEOUT,
                        });
                    }
                    return Err(err);
                }

                loop {
                    match epoll.wait(-1, &mut events) {
                        Ok(_) => break,
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(e) => return Err(Error::EpollWait(e)),
                    }
                }

                match events[0].data() {
                    x if x == ConnectEvent::Kill as u64 => {
                        info!(
                            "Aborting vhost-user connect for socket {socket_path}: kill event received"
                        );
                        return Err(Error::ConnectKilled);
                    }
                    x if x == ConnectEvent::Timer as u64 => {
                        // Drain the timerfd to clear the event.
                        retry_timer
                            .wait()
                            .map_err(|e| Error::TimerFdWait(e.into()))?;
                    }
                    _ => unreachable!(),
                }
            }
        }
    }

    pub fn socket_handle(&mut self) -> &mut Frontend {
        &mut self.vu
    }

    pub fn pause(&mut self) -> Result<()> {
        if self.ready {
            self.enable_vrings(self.queue_indexes.clone(), false)?;
        }

        Ok(())
    }

    fn resume_vrings(&mut self) -> Result<()> {
        if self.ready {
            self.enable_vrings(self.queue_indexes.clone(), true)?;
        }

        Ok(())
    }

    fn update_supported_protocol_features(&mut self, acked_protocol_features: u64) {
        self.supports_migration = self.backend_features & VhostUserVirtioFeatures::LOG_ALL.bits()
            != 0
            && acked_protocol_features & VhostUserProtocolFeatures::LOG_SHMFD.bits() != 0;
        self.supports_device_state =
            acked_protocol_features & VhostUserProtocolFeatures::DEVICE_STATE.bits() != 0;
    }

    pub fn supports_device_state(&self) -> bool {
        self.supports_device_state
    }

    pub(super) fn stop_vrings(&mut self) -> Result<Vec<u64>> {
        let mut vring_bases = Vec::new();
        for queue_index in &self.queue_indexes {
            let base = self.vu.get_vring_base(*queue_index as usize).map_err(|e| {
                Error::VhostUserRequest {
                    request: FrontendReq::GET_VRING_BASE,
                    source: e,
                }
            })?;
            vring_bases.push(base as u64);
        }

        // The backend considers the vrings stopped after GET_VRING_BASE.
        self.ready = false;

        // Resume needs the bases even if saving device state fails.
        self.vring_bases = Some(vring_bases.clone());

        Ok(vring_bases)
    }

    /// Save backend device state via the SET_DEVICE_STATE_FD protocol.
    /// Returns the opaque state blob and per-queue vring base indices.
    pub fn save_backend_state(&mut self) -> Result<(Vec<u8>, Vec<u64>)> {
        self.backend_state = None;
        let vring_bases = self.stop_vrings()?;
        let (local, remote) = UnixStream::pair().map_err(Error::SaveRestoreBackendState)?;

        let mut read_file: File = match self
            .vu
            .set_device_state_fd(
                VhostTransferStateDirection::SAVE,
                VhostTransferStatePhase::STOPPED,
                remote.into(),
            )
            .map_err(|e| Error::VhostUserRequest {
                request: FrontendReq::SET_DEVICE_STATE_FD,
                source: e,
            })? {
            Some(file) => file,
            None => OwnedFd::from(local).into(),
        };

        // Read all state from the socket
        let mut state = Vec::new();
        read_file
            .read_to_end(&mut state)
            .map_err(Error::SaveRestoreBackendState)?;

        // Verify the transfer succeeded
        self.vu
            .check_device_state()
            .map_err(|e| Error::VhostUserRequest {
                request: FrontendReq::CHECK_DEVICE_STATE,
                source: e,
            })?;

        self.backend_state = Some(state.clone());

        Ok((state, vring_bases))
    }

    /// Resume the vhost-user backend from the device thread.
    /// Initialize the vrings from the bases captured earlier, or simply
    /// enable them if they haven't been stopped.
    pub fn resume<S: VhostUserFrontendReqHandler, M: GuestMemoryBackend<R = GuestRegion>>(
        &mut self,
        mem: &M,
        queues: &[(u16, Queue, EventFd)],
        virtio_interrupt: &dyn VirtioInterrupt,
        acked_features: u64,
        backend_req_handler: &Option<FrontendReqHandler<S>>,
        inflight: Option<&mut Inflight>,
    ) -> Result<()> {
        self.backend_state = None;
        let Some(vring_bases) = self.vring_bases.take() else {
            return self.resume_vrings();
        };

        self.setup(
            mem,
            queues,
            virtio_interrupt,
            acked_features,
            backend_req_handler,
            inflight,
            Some(&vring_bases),
        )
    }

    pub fn restore_state<C>(&mut self, state: &VhostUserState<C>) -> Result<()> {
        state.validate()?;
        if let Some(backend_state) = &state.backend_state {
            self.restore_backend_state(backend_state)?;
        }
        Ok(())
    }

    /// Restore backend device state via the SET_DEVICE_STATE_FD protocol.
    /// Sends the saved opaque state blob to the backend via a socket.
    pub fn restore_backend_state(&mut self, state: &[u8]) -> Result<()> {
        let (local, remote) = UnixStream::pair().map_err(Error::SaveRestoreBackendState)?;

        // Explicit scope to close the write end and signal EOF to the backend
        {
            let mut write_file: File = match self
                .vu
                .set_device_state_fd(
                    VhostTransferStateDirection::LOAD,
                    VhostTransferStatePhase::STOPPED,
                    remote.into(),
                )
                .map_err(|e| Error::VhostUserRequest {
                    request: FrontendReq::SET_DEVICE_STATE_FD,
                    source: e,
                })? {
                Some(file) => file,
                None => OwnedFd::from(local).into(),
            };

            // Write the saved state to the socket
            write_file
                .write_all(state)
                .map_err(Error::SaveRestoreBackendState)?;
        }

        // Verify the transfer succeeded
        self.vu
            .check_device_state()
            .map_err(|e| Error::VhostUserRequest {
                request: FrontendReq::CHECK_DEVICE_STATE,
                source: e,
            })?;

        Ok(())
    }

    fn update_log_base(&mut self, last_ram_addr: u64) -> Result<Option<Arc<MmapRegion>>> {
        // Create the memfd
        let fd = memfd_create(
            c"vhost_user_dirty_log",
            libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
        )
        .map_err(Error::MemfdCreate)?;

        // SAFETY: we checked the file descriptor is valid
        let file = unsafe { File::from_raw_fd(fd) };
        // The size of the memory mapping corresponds to the size of a bitmap
        // covering all guest pages for addresses from 0 to the last physical
        // address in guest RAM.
        // A page is always 4kiB from a vhost-user perspective, and each bit is
        // a page. The bitmap is read back as u64 words, so round it up to a
        // whole word to keep the last pages of guest RAM covered.
        let ram_size_per_u64 = VHOST_LOG_PAGE * u64::from(u64::BITS);
        let mmap_size = (last_ram_addr / ram_size_per_u64 + 1) * size_of::<u64>() as u64;
        let mmap_handle = file.as_raw_fd();

        // Set shm_log region size
        file.set_len(mmap_size).map_err(Error::SetFileSize)?;

        // Set the seals
        // SAFETY: FFI call with valid arguments
        let res = unsafe {
            libc::fcntl(
                file.as_raw_fd(),
                libc::F_ADD_SEALS,
                libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL,
            )
        };
        if res < 0 {
            return Err(Error::SetSeals(io::Error::last_os_error()));
        }

        // Mmap shm_log region
        let region = MmapRegion::build(
            Some(FileOffset::new(file, 0)),
            mmap_size as usize,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED,
        )
        .map_err(Error::NewMmapRegion)?;

        // Make sure we hold onto the region to prevent the mapping from being
        // released.
        let old_region = self.shm_log.replace(Arc::new(region));

        // Send the shm_log fd over to the backend
        let log = VhostUserDirtyLogRegion {
            mmap_size,
            mmap_offset: 0,
            mmap_handle,
        };
        self.vu
            .set_log_base(0, Some(log))
            .map_err(|e| Error::VhostUserRequest {
                request: FrontendReq::SET_LOG_BASE,
                source: e,
            })?;

        Ok(old_region)
    }

    fn set_vring_logging(&mut self, enable: bool) -> Result<()> {
        if let Some(vrings_info) = &self.vrings_info {
            for vring_info in vrings_info {
                let mut config_data = vring_info.config_data;
                config_data.flags = if enable { 1 << VHOST_VRING_F_LOG } else { 0 };
                config_data.log_addr = if enable {
                    Some(vring_info.used_guest_addr)
                } else {
                    None
                };

                let queue_index = usize::from(vring_info.queue_index);
                self.vu
                    .set_vring_addr(queue_index, &config_data)
                    .map_err(|e| Error::VhostUserRequest {
                        request: FrontendReq::SET_VRING_ADDR,
                        source: e,
                    })?;
            }
        }

        Ok(())
    }

    pub fn start_dirty_log(&mut self, last_ram_addr: u64) -> Result<()> {
        if !self.supports_migration {
            return Err(Error::MigrationNotSupported);
        }

        // Set the shm log region
        self.update_log_base(last_ram_addr)?;

        // Enable VHOST_F_LOG_ALL feature
        let features = self.acked_features | VhostUserVirtioFeatures::LOG_ALL.bits();
        self.vu
            .set_features(features)
            .map_err(|e| Error::VhostUserRequest {
                request: FrontendReq::SET_FEATURES,
                source: e,
            })?;

        // Enable dirty page logging of used ring for all queues
        self.set_vring_logging(true)
    }

    pub fn stop_dirty_log(&mut self) -> Result<()> {
        if !self.supports_migration {
            return Err(Error::MigrationNotSupported);
        }

        // Disable dirty page logging of used ring for all queues
        self.set_vring_logging(false)?;

        // Disable VHOST_F_LOG_ALL feature
        self.vu
            .set_features(self.acked_features)
            .map_err(|e| Error::VhostUserRequest {
                request: FrontendReq::SET_FEATURES,
                source: e,
            })?;

        // This is important here since the log region goes out of scope,
        // invoking the Drop trait, hence unmapping the memory.
        self.shm_log = None;

        Ok(())
    }

    pub fn dirty_log(&mut self, last_ram_addr: u64) -> Result<MemoryRangeTable> {
        if !self.supports_migration {
            return Err(Error::MigrationNotSupported);
        }

        // The log region is updated by creating a new region that is sent to
        // the backend. This ensures the backend stops logging to the previous
        // region. The previous region is returned and processed to create the
        // bitmap representing the dirty pages.
        if let Some(region) = self.update_log_base(last_ram_addr)? {
            // The backend still has this region mapped and a misbehaving one
            // can keep writing to it, so copy the log out with volatile reads
            // instead of borrowing the shared mapping as a slice.
            let mut bitmap = vec![0u64; region.size() / size_of::<u64>()];
            region.as_volatile_slice().copy_to(&mut bitmap);
            Ok(MemoryRangeTable::from_dirty_bitmap(bitmap, 0, 4096))
        } else {
            Err(Error::MissingShmLogRegion)
        }
    }
}

fn memfd_create(name: &ffi::CStr, flags: u32) -> io::Result<RawFd> {
    // SAFETY: FFI call with valid arguments
    let res = unsafe { libc::syscall(libc::SYS_memfd_create, name.as_ptr(), flags) };

    if res < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(res as RawFd)
    }
}

#[cfg(test)]
mod tests {
    use std::fs::File;
    use std::io::{self, Read, Write};
    use std::sync::{Arc, Mutex};
    use std::{assert_matches, thread};

    use vhost::vhost_user::message::{
        VhostTransferStatePhase, VhostUserProtocolFeatures, VhostUserVirtioFeatures,
    };
    use vhost_user_backend::{VhostUserBackendMut, VhostUserDaemon, VringRwLock};
    use vm_memory::{FileOffset, GuestMemoryAtomic, GuestMemoryMmap};
    use vmm_sys_util::epoll::EventSet;
    use vmm_sys_util::tempdir::TempDir;
    use vmm_sys_util::tempfile::TempFile;

    use super::*;
    use crate::vsock::tests::NoopVirtioInterrupt;

    fn test_handle(vu: Frontend) -> VhostUserHandle {
        VhostUserHandle {
            vu,
            backend_features: 0,
            ready: false,
            supports_migration: false,
            supports_device_state: false,
            shm_log: None,
            acked_features: 0,
            vrings_info: None,
            queue_indexes: Vec::new(),
            vring_bases: None,
            backend_state: None,
            mapped_regions: None,
            postcopy_ctx: None,
            reconnect: true,
            unlink_socket: false,
        }
    }

    struct StatefulTestBackend {
        fail_check: bool,
        state: Mutex<Vec<u8>>,
        pending_load: Mutex<Option<File>>,
    }

    impl VhostUserBackendMut for StatefulTestBackend {
        type Bitmap = ();
        type Vring = VringRwLock;

        fn num_queues(&self) -> usize {
            2
        }
        fn max_queue_size(&self) -> usize {
            256
        }
        fn features(&self) -> u64 {
            (1 << 32) | VhostUserVirtioFeatures::PROTOCOL_FEATURES.bits()
        }
        fn protocol_features(&self) -> VhostUserProtocolFeatures {
            VhostUserProtocolFeatures::MQ | VhostUserProtocolFeatures::DEVICE_STATE
        }
        fn set_event_idx(&mut self, _enabled: bool) {}
        fn update_memory(&mut self, _mem: GuestMemoryAtomic<GuestMemoryMmap>) -> io::Result<()> {
            Ok(())
        }
        fn handle_event(
            &mut self,
            _device_event: u16,
            _evset: EventSet,
            _vrings: &[VringRwLock],
            _thread_id: usize,
        ) -> io::Result<()> {
            Ok(())
        }
        fn set_device_state_fd(
            &mut self,
            direction: VhostTransferStateDirection,
            _phase: VhostTransferStatePhase,
            mut file: File,
        ) -> io::Result<Option<File>> {
            match direction {
                VhostTransferStateDirection::SAVE => {
                    file.write_all(&self.state.lock().unwrap())?;
                }
                VhostTransferStateDirection::LOAD => {
                    // The frontend writes the state after SET_DEVICE_STATE_FD replies.
                    *self.pending_load.lock().unwrap() = Some(file);
                }
            }
            Ok(None)
        }
        fn check_device_state(&self) -> io::Result<()> {
            if let Some(mut file) = self.pending_load.lock().unwrap().take() {
                let mut state = self.state.lock().unwrap();
                state.clear();
                file.read_to_end(&mut state)?;
            }
            if self.fail_check {
                Err(io::Error::other("injected device state failure"))
            } else {
                Ok(())
            }
        }
    }

    fn spawn_daemon(dir: &TempDir, name: &str, backend: Arc<Mutex<StatefulTestBackend>>) -> String {
        let path = dir.as_path().join(name);
        let mut daemon = VhostUserDaemon::new(
            name.to_string(),
            backend,
            GuestMemoryAtomic::new(GuestMemoryMmap::new()),
        )
        .unwrap();
        let server_path = path.clone();
        thread::spawn(move || {
            let _ = daemon.serve(&server_path);
        });
        path.to_str().unwrap().to_string()
    }

    fn connected_handle(
        dir: &TempDir,
        name: &str,
        backend: Arc<Mutex<StatefulTestBackend>>,
    ) -> VhostUserHandle {
        let socket_path = spawn_daemon(dir, name, backend);

        // The daemon binds the socket asynchronously: retry for a short while.
        let mut vu = None;
        for _ in 0..50 {
            if let Ok(v) = Frontend::connect(&socket_path, 2) {
                vu = Some(v);
                break;
            }
            thread::sleep(Duration::from_millis(100));
        }
        let mut handle = test_handle(vu.expect("failed to connect to test backend"));

        handle.vu.set_owner().unwrap();
        handle.backend_features = handle.vu.get_features().unwrap();
        handle.vu.set_features(handle.backend_features).unwrap();
        handle
            .negotiate_features(
                handle.backend_features,
                VhostUserProtocolFeatures::MQ | VhostUserProtocolFeatures::DEVICE_STATE,
                false,
            )
            .unwrap();
        assert!(handle.supports_device_state());
        handle
    }

    /// When the state transfer fails after the vrings are stopped, the bases
    /// must still be stored, otherwise the device stays stopped.
    #[test]
    fn failed_state_check_keeps_vring_bases_for_resume() {
        let dir = TempDir::new_with_prefix("/tmp/ch-vu-").unwrap();
        let backend = Arc::new(Mutex::new(StatefulTestBackend {
            fail_check: true,
            state: Mutex::new(b"state".to_vec()),
            pending_load: Mutex::new(None),
        }));
        let mut handle = connected_handle(&dir, "vu.sock", backend);
        handle.queue_indexes = vec![0, 1];
        handle.ready = true;

        let err = handle.save_backend_state().unwrap_err();
        assert_matches!(
            err,
            Error::VhostUserRequest {
                request: FrontendReq::CHECK_DEVICE_STATE,
                ..
            },
            "{err:?}"
        );

        // GET_VRING_BASE stopped the backend
        assert!(!handle.ready);
        // the bases must be kept for resume(), while failed backend state is not.
        assert_eq!(handle.vring_bases.as_ref().map(Vec::len), Some(2));
        assert!(handle.backend_state.is_none());
    }

    #[test]
    fn reinitialize_restores_saved_backend_state() {
        struct BackendReqHandler;
        impl VhostUserFrontendReqHandler for BackendReqHandler {}

        let dir = TempDir::new_with_prefix("/tmp/ch-vu-").unwrap();
        let first_backend = Arc::new(Mutex::new(StatefulTestBackend {
            fail_check: false,
            state: Mutex::new(b"fuse-session".to_vec()),
            pending_load: Mutex::new(None),
        }));
        let mut handle = connected_handle(&dir, "first.sock", first_backend);
        handle.queue_indexes = vec![0];
        handle.ready = true;

        let (saved_state, saved_bases) = handle.save_backend_state().unwrap();
        assert_eq!(saved_state, b"fuse-session");
        assert_eq!(
            handle.backend_state.as_deref(),
            Some(b"fuse-session".as_slice())
        );
        assert_eq!(handle.vring_bases.as_deref(), Some(saved_bases.as_slice()));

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
        let queues = [(0, queue, EventFd::new(libc::EFD_NONBLOCK).unwrap())];

        let replacement_backend = Arc::new(Mutex::new(StatefulTestBackend {
            fail_check: false,
            state: Mutex::new(Vec::new()),
            pending_load: Mutex::new(None),
        }));
        let second_socket = spawn_daemon(&dir, "second.sock", Arc::clone(&replacement_backend));
        let kill_evt = EventFd::new(libc::EFD_NONBLOCK).unwrap();
        let acked_protocol_features =
            (VhostUserProtocolFeatures::MQ | VhostUserProtocolFeatures::DEVICE_STATE).bits();
        VhostUserHandle::connect(false, &second_socket, 2, false, &kill_evt, |replacement| {
            replacement.reinitialize::<BackendReqHandler, _>(
                &*mem.memory(),
                &queues,
                &NoopVirtioInterrupt {},
                1u64 << 32,
                acked_protocol_features,
                &None,
                None,
                handle.vring_bases.as_deref(),
                handle.backend_state.as_deref(),
            )
        })
        .unwrap();

        assert_eq!(
            &*replacement_backend.lock().unwrap().state.lock().unwrap(),
            b"fuse-session"
        );

        // Resuming in place clears the cached backend state as well.
        handle
            .resume::<BackendReqHandler, _>(
                &*mem.memory(),
                &queues,
                &NoopVirtioInterrupt {},
                1u64 << 32,
                &None,
                None,
            )
            .unwrap();
        assert!(handle.backend_state.is_none());
    }
}
