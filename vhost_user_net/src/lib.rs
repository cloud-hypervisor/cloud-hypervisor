// Copyright 2019 Intel Corporation. All Rights Reserved.
//
// Portions Copyright 2018 Amazon.com, Inc. or its affiliates. All Rights
// Reserved.
//
// Portions Copyright 2017 The Chromium OS Authors. All rights reserved.
//
// SPDX-License-Identifier: (Apache-2.0 AND BSD-3-Clause)

use std::io;
use std::net::IpAddr;
use std::net::Ipv4Addr;
use std::ops::Deref;
use std::os::unix::io::AsRawFd;
use std::os::unix::io::FromRawFd;
use std::os::unix::io::IntoRawFd;
use std::os::unix::io::RawFd;
use std::process;
use std::result;
use std::slice;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::RwLock;

use libc::EFD_NONBLOCK;
use log::debug;
use log::error;
use net_util::MacAddr;
use net_util::NetCounters;
use net_util::NetQueuePair;
use net_util::OpenTapError;
use net_util::RxVirtio;
use net_util::Tap;
use net_util::TapError;
use net_util::TxVirtio;
use net_util::VirtioNetConfig;
use net_util::associate_taps;
use net_util::open_tap;
use option_parser::OptionParser;
use option_parser::OptionParserError;
use option_parser::Toggle;
use thiserror::Error;
use vhost::vhost_user::Error as VhostUserError;
use vhost::vhost_user::Listener;
use vhost::vhost_user::message::*;
use vhost_user_backend::VhostUserBackendMut;
use vhost_user_backend::VhostUserDaemon;
use vhost_user_backend::VringRwLock;
use vhost_user_backend::VringT;
use vhost_user_backend::bitmap::BitmapMmapRegion;
use virtio_bindings::virtio_config::VIRTIO_F_NOTIFY_ON_EMPTY;
use virtio_bindings::virtio_config::VIRTIO_F_VERSION_1;
use virtio_bindings::virtio_net::*;
use virtio_queue::QueueT;
use vm_memory::GuestAddressSpace;
use vm_memory::GuestMemoryAtomic;
use vmm_sys_util::epoll::EventSet;
use vmm_sys_util::event::EventConsumer;
use vmm_sys_util::event::EventNotifier;
use vmm_sys_util::eventfd::EventFd;
use zerocopy::IntoBytes;

type GuestMemoryMmap = vm_memory::GuestMemoryMmap<BitmapMmapRegion>;

pub type Result<T> = result::Result<T, Error>;
type VhostUserBackendResult<T> = io::Result<T>;

#[derive(Error, Debug)]
pub enum Error {
    /// Failed to create kill eventfd.
    #[error("Failed to create kill eventfd")]
    CreateKillEventFd(#[source] io::Error),
    /// Failed to parse configuration string.
    #[error("Failed to parse configuration string")]
    FailedConfigParse(#[source] OptionParserError),
    /// Failed to signal used queue.
    #[error("Failed to signal used queue")]
    FailedSignalingUsedQueue(#[source] io::Error),
    /// Failed to handle unknown event.
    #[error("Failed to handle unknown event")]
    HandleEventUnknownEvent,
    /// Failed to open tap device.
    #[error("Failed to open tap device")]
    OpenTap(#[source] OpenTapError),
    /// No socket provided.
    #[error("No socket provided")]
    SocketParameterMissing,
    /// Underlying QueuePair error.
    #[error("Underlying QueuePair error")]
    NetQueuePair(#[source] net_util::NetQueuePairError),
    /// Failed to register the TAP listener.
    #[error("Failed to register the TAP listener")]
    RegisterTapListener(#[source] io::Error),
    /// Failed to attach or detach the TAP queue.
    #[error("Failed to attach or detach the TAP queue")]
    SetTapQueue(#[source] TapError),
    /// Failed to unregister the TAP listener.
    #[error("Failed to unregister the TAP listener")]
    UnregisterTapListener(#[source] io::Error),
}

/// Errors that prevent the backend from starting.
#[derive(Error, Debug)]
enum StartError {
    #[error("Failed parsing parameters")]
    ParseParameters(#[source] Error),
    #[error("Failed to create vhost-user-net backend")]
    CreateBackend(#[source] Error),
    #[error("Failed to listen on vhost-user-net socket {path:?}")]
    Listen {
        path: String,
        #[source]
        source: VhostUserError,
    },
    // vhost_user_backend::Error does not implement std::error::Error, but
    // its Display output already includes the inner error.
    #[error("Failed to create vhost-user-net daemon: {0}")]
    CreateDaemon(vhost_user_backend::Error),
    #[error(
        "Failed to start daemon for vhost-user-net on socket {path:?}: {error}"
    )]
    StartDaemon {
        path: String,
        error: vhost_user_backend::Error,
    },
    #[error(
        "Number of vring workers {workers} must be identical to the number of backend threads {threads}"
    )]
    WorkerCountMismatch { workers: usize, threads: usize },
}

pub const SYNTAX: &str = "vhost-user-net backend parameters \
    \"ip=<ip_addr>,mask=<net_mask>,mac=<mac_addr>,host_mac=<mac_addr>,mtu=<mtu>,\
    socket=<socket_path>,client=on|off,num_queues=<number_of_queues>,\
    queue_size=<size_of_each_queue>,tap=<if_name>\"";

impl From<Error> for io::Error {
    fn from(e: Error) -> Self {
        io::Error::other(e)
    }
}

struct VhostUserNetThread {
    net: NetQueuePair,
    kill_evt: EventFd,
    tap_attached: bool,
}

impl VhostUserNetThread {
    /// Create a new virtio network device with the given TAP interface.
    fn new(tap: Tap) -> Result<Self> {
        // Only an enabled queue pair drains its TAP queue, so start detached.
        associate_taps(slice::from_ref(&tap), 0).map_err(Error::SetTapQueue)?;
        Ok(VhostUserNetThread {
            tap_attached: false,
            kill_evt: EventFd::new(EFD_NONBLOCK)
                .map_err(Error::CreateKillEventFd)?,
            net: NetQueuePair {
                tap_for_write_epoll: tap.clone(),
                tap,
                rx: RxVirtio::new(),
                tx: TxVirtio::new(0),
                rx_tap_listening: false,
                tx_tap_listening: false,
                epoll_fd: None,
                counters: NetCounters::default(),
                tap_rx_event_id: 3,
                tap_tx_event_id: 4,
                rx_desc_avail: false,
                rx_rate_limiter: None,
                tx_rate_limiter: None,
                access_platform: None,
            },
        })
    }

    fn set_epoll_fd(&mut self, fd: RawFd) {
        self.net.epoll_fd = Some(fd);
    }

    fn attach_tap_queue(
        &mut self,
        rx_vring: &VringRwLock<GuestMemoryAtomic<GuestMemoryMmap>>,
    ) -> Result<()> {
        if self.tap_attached {
            return Ok(());
        }
        // A stopped vring stays enabled, so it must also be ready.
        let rx_vring = rx_vring.get_ref();
        if rx_vring.is_enabled() && rx_vring.get_queue().ready() {
            associate_taps(slice::from_ref(&self.net.tap), 1)
                .map_err(Error::SetTapQueue)?;
            self.tap_attached = true;
        }
        Ok(())
    }

    fn unregister_rx_tap_listener(&mut self) -> Result<()> {
        if self.net.rx_tap_listening {
            net_util::unregister_listener(
                self.net.epoll_fd.unwrap(),
                self.net.tap.as_raw_fd(),
                epoll::Events::EPOLLIN,
                u64::from(self.net.tap_rx_event_id),
            )
            .map_err(Error::UnregisterTapListener)?;
            self.net.rx_tap_listening = false;
        }
        Ok(())
    }

    fn unregister_tx_tap_listener(&mut self) -> Result<()> {
        if self.net.tx_tap_listening {
            net_util::unregister_listener(
                self.net.epoll_fd.unwrap(),
                self.net.tap_for_write_epoll.as_raw_fd(),
                epoll::Events::EPOLLOUT,
                u64::from(self.net.tap_tx_event_id),
            )
            .map_err(Error::UnregisterTapListener)?;
            self.net.tx_tap_listening = false;
        }
        Ok(())
    }
}

pub struct VhostUserNetBackend {
    threads: Vec<Mutex<VhostUserNetThread>>,
    num_queues: u16,
    queue_size: u16,
    queues_per_thread: Vec<u64>,
    mem: GuestMemoryAtomic<GuestMemoryMmap>,
    avail_features: u64,
    config: Option<VirtioNetConfig>,
}

impl VhostUserNetBackend {
    #[expect(clippy::too_many_arguments)]
    fn new(
        ip_addr: IpAddr,
        host_mac: MacAddr,
        mac: Option<MacAddr>,
        netmask: IpAddr,
        mtu: Option<u16>,
        num_queues: u16,
        queue_size: u16,
        ifname: Option<&str>,
        mem: GuestMemoryAtomic<GuestMemoryMmap>,
    ) -> Result<Self> {
        let mut taps = open_tap(
            ifname,
            Some(ip_addr),
            Some(netmask),
            Some(host_mac),
            mtu,
            (num_queues / 2) as usize,
            None,
        )
        .map_err(Error::OpenTap)?;

        let mut queues_per_thread = Vec::new();
        let mut threads = Vec::new();
        for (i, tap) in taps.drain(..).enumerate() {
            let thread = Mutex::new(VhostUserNetThread::new(tap)?);
            threads.push(thread);
            queues_per_thread.push(0b11 << (i * 2));
        }

        let mut avail_features = (1 << VIRTIO_NET_F_GUEST_CSUM)
            | (1 << VIRTIO_NET_F_CSUM)
            | (1 << VIRTIO_NET_F_GUEST_TSO4)
            | (1 << VIRTIO_NET_F_GUEST_TSO6)
            | (1 << VIRTIO_NET_F_GUEST_ECN)
            | (1 << VIRTIO_NET_F_GUEST_UFO)
            | (1 << VIRTIO_NET_F_HOST_TSO4)
            | (1 << VIRTIO_NET_F_HOST_TSO6)
            | (1 << VIRTIO_NET_F_HOST_ECN)
            | (1 << VIRTIO_NET_F_HOST_UFO)
            | (1 << VIRTIO_NET_F_CTRL_VQ)
            | (1 << VIRTIO_NET_F_MQ)
            | (1 << VIRTIO_F_NOTIFY_ON_EMPTY)
            | (1 << VIRTIO_F_VERSION_1);

        let config = if mac.is_some() || mtu.is_some() {
            let mut config = VirtioNetConfig::default();
            config.populate(mac, num_queues, mtu);
            if mac.is_some() {
                avail_features |= 1 << VIRTIO_NET_F_MAC;
            }
            if mtu.is_some() {
                avail_features |= 1 << VIRTIO_NET_F_MTU;
            }
            Some(config)
        } else {
            None
        };

        Ok(VhostUserNetBackend {
            threads,
            num_queues,
            queue_size,
            queues_per_thread,
            mem,
            avail_features,
            config,
        })
    }
}

impl VhostUserBackendMut for VhostUserNetBackend {
    type Bitmap = BitmapMmapRegion;
    type Vring = VringRwLock<GuestMemoryAtomic<GuestMemoryMmap>>;

    fn num_queues(&self) -> usize {
        self.num_queues as usize
    }

    fn max_queue_size(&self) -> usize {
        self.queue_size as usize
    }

    fn features(&self) -> u64 {
        self.avail_features | VhostUserVirtioFeatures::PROTOCOL_FEATURES.bits()
    }

    fn acked_features(&mut self, features: u64) {
        for thread in &mut self.threads {
            thread
                .get_mut()
                .unwrap()
                .net
                .tx
                .set_acked_features(features);
        }
    }

    fn reset_device(&mut self) {
        self.acked_features(0);
    }

    fn protocol_features(&self) -> VhostUserProtocolFeatures {
        VhostUserProtocolFeatures::MQ
            | VhostUserProtocolFeatures::REPLY_ACK
            | VhostUserProtocolFeatures::CONFIGURE_MEM_SLOTS
            | VhostUserProtocolFeatures::PAGEFAULT
            | if self.config.is_some() {
                VhostUserProtocolFeatures::CONFIG
            } else {
                VhostUserProtocolFeatures::empty()
            }
    }

    fn set_event_idx(&mut self, _enabled: bool) {}

    fn handle_event(
        &mut self,
        device_event: u16,
        _evset: EventSet,
        vrings: &[VringRwLock<GuestMemoryAtomic<GuestMemoryMmap>>],
        thread_id: usize,
    ) -> VhostUserBackendResult<()> {
        let thread = self.threads[thread_id].get_mut().unwrap();
        match device_event {
            0 => {
                thread.attach_tap_queue(&vrings[0])?;
                if thread.tap_attached && !thread.net.rx_tap_listening {
                    net_util::register_listener(
                        thread.net.epoll_fd.unwrap(),
                        thread.net.tap.as_raw_fd(),
                        epoll::Events::EPOLLIN,
                        u64::from(thread.net.tap_rx_event_id),
                    )
                    .map_err(Error::RegisterTapListener)?;
                    thread.net.rx_tap_listening = true;
                }
            }
            1 | 4 => {
                thread.attach_tap_queue(&vrings[0])?;
                let mut vring = vrings[1].get_mut();
                if !vring.get_queue().ready() {
                    thread.unregister_tx_tap_listener()?;
                    return Ok(());
                }
                if thread
                    .net
                    .process_tx(
                        self.mem.memory().deref(),
                        vring.get_queue_mut(),
                    )
                    .map_err(Error::NetQueuePair)?
                {
                    vring
                        .signal_used_queue()
                        .map_err(Error::FailedSignalingUsedQueue)?;
                }
            }
            3 => {
                let mut vring = vrings[0].get_mut();
                if !thread.tap_attached || !vring.get_queue().ready() {
                    thread.unregister_rx_tap_listener()?;
                    return Ok(());
                }
                if thread
                    .net
                    .process_rx(
                        self.mem.memory().deref(),
                        vring.get_queue_mut(),
                    )
                    .map_err(Error::NetQueuePair)?
                {
                    vring
                        .signal_used_queue()
                        .map_err(Error::FailedSignalingUsedQueue)?;
                }
            }
            _ => return Err(Error::HandleEventUnknownEvent.into()),
        }

        Ok(())
    }

    fn stop_vring(&mut self, queue_index: u32) -> VhostUserBackendResult<()> {
        if !queue_index.is_multiple_of(2) {
            return Ok(());
        }
        let Some(thread) = self.threads.get_mut(queue_index as usize / 2)
        else {
            return Ok(());
        };
        let thread = thread.get_mut().unwrap();
        if thread.tap_attached {
            // A detached queue polls as an error, so remove its listeners
            // first.
            thread.unregister_rx_tap_listener()?;
            thread.unregister_tx_tap_listener()?;
            associate_taps(slice::from_ref(&thread.net.tap), 0)
                .map_err(Error::SetTapQueue)?;
            thread.tap_attached = false;
        }
        Ok(())
    }

    fn exit_event(
        &self,
        thread_index: usize,
    ) -> Option<(EventConsumer, EventNotifier)> {
        let kill_evt = &self.threads[thread_index].lock().unwrap().kill_evt;
        // SAFETY: kill_evt is a valid eventfd
        unsafe {
            Some((
                EventConsumer::from_raw_fd(
                    kill_evt.try_clone().unwrap().into_raw_fd(),
                ),
                EventNotifier::from_raw_fd(
                    kill_evt.try_clone().unwrap().into_raw_fd(),
                ),
            ))
        }
    }

    fn queues_per_thread(&self) -> Vec<u64> {
        self.queues_per_thread.clone()
    }

    fn update_memory(
        &mut self,
        _mem: GuestMemoryAtomic<GuestMemoryMmap>,
    ) -> VhostUserBackendResult<()> {
        Ok(())
    }

    fn get_config(&self, offset: u32, size: u32) -> Vec<u8> {
        if let Some(config) = self.config {
            let subset = config
                .as_bytes()
                .get(offset as usize..(offset + size) as usize);

            if let Some(subset) = subset {
                subset.to_vec()
            } else {
                debug!("Invalid config offset {offset} or size {size}");
                vec![]
            }
        } else {
            vec![]
        }
    }
}

pub struct VhostUserNetBackendConfig {
    pub ip: IpAddr,
    pub host_mac: MacAddr,
    pub mask: IpAddr,
    pub mtu: Option<u16>,
    pub socket: String,
    pub num_queues: u16,
    pub queue_size: u16,
    pub tap: Option<String>,
    pub client: bool,
    pub mac: Option<MacAddr>,
}

impl VhostUserNetBackendConfig {
    pub fn parse(backend: &str) -> Result<Self> {
        let mut parser = OptionParser::new();

        parser
            .add("tap")
            .add("ip")
            .add("host_mac")
            .add("mask")
            .add("mtu")
            .add("queue_size")
            .add("num_queues")
            .add("socket")
            .add("client")
            .add("mac");

        parser.parse(backend).map_err(Error::FailedConfigParse)?;

        let tap = parser.get("tap");
        let ip = parser
            .convert("ip")
            .map_err(Error::FailedConfigParse)?
            .unwrap_or_else(|| IpAddr::V4(Ipv4Addr::new(192, 168, 100, 1)));
        let host_mac = parser
            .convert("host_mac")
            .map_err(Error::FailedConfigParse)?
            .unwrap_or_else(MacAddr::local_random);
        let mask = parser
            .convert("mask")
            .map_err(Error::FailedConfigParse)?
            .unwrap_or_else(|| IpAddr::V4(Ipv4Addr::new(255, 255, 255, 0)));
        let mtu = parser.convert("mtu").map_err(Error::FailedConfigParse)?;
        let queue_size = parser
            .convert("queue_size")
            .map_err(Error::FailedConfigParse)?
            .unwrap_or(256);
        let num_queues = parser
            .convert("num_queues")
            .map_err(Error::FailedConfigParse)?
            .unwrap_or(2);
        let socket =
            parser.get("socket").ok_or(Error::SocketParameterMissing)?;
        let client = parser
            .convert::<Toggle>("client")
            .map_err(Error::FailedConfigParse)?
            .unwrap_or(Toggle(false))
            .0;
        let mac = parser.convert("mac").map_err(Error::FailedConfigParse)?;

        Ok(VhostUserNetBackendConfig {
            ip,
            host_mac,
            mask,
            mtu,
            socket,
            num_queues,
            queue_size,
            tap,
            client,
            mac,
        })
    }
}

pub fn start_net_backend(backend_command: &str) {
    if let Err(e) = run_net_backend(backend_command) {
        util::cli_print_error_chain(&e, "vhost_user_net", |_, _, _| None);
        process::exit(1);
    }
}

fn run_net_backend(backend_command: &str) -> result::Result<(), StartError> {
    let backend_config = VhostUserNetBackendConfig::parse(backend_command)
        .map_err(StartError::ParseParameters)?;

    let tap = backend_config.tap.as_deref();

    let mem = GuestMemoryAtomic::new(GuestMemoryMmap::new());

    let net_backend = VhostUserNetBackend::new(
        backend_config.ip,
        backend_config.host_mac,
        backend_config.mac,
        backend_config.mask,
        backend_config.mtu,
        backend_config.num_queues,
        backend_config.queue_size,
        tap,
        mem.clone(),
    )
    .map_err(StartError::CreateBackend)?;
    let net_backend = Arc::new(RwLock::new(net_backend));

    let mut net_daemon = VhostUserDaemon::new(
        "vhost-user-net-backend".to_string(),
        Arc::clone(&net_backend),
        mem,
    )
    .map_err(StartError::CreateDaemon)?;

    let epoll_handlers = net_daemon.get_epoll_handlers();
    {
        let net_backend = net_backend.read().unwrap();
        if epoll_handlers.len() != net_backend.threads.len() {
            return Err(StartError::WorkerCountMismatch {
                workers: epoll_handlers.len(),
                threads: net_backend.threads.len(),
            });
        }

        for (index, thread) in net_backend.threads.iter().enumerate() {
            thread
                .lock()
                .unwrap()
                .set_epoll_fd(epoll_handlers[index].as_raw_fd());
        }
    }

    if backend_config.client {
        net_daemon
            .start_client(&backend_config.socket)
            .map_err(|e| StartError::StartDaemon {
                path: backend_config.socket.clone(),
                error: e,
            })?;
    } else {
        let mut listener = Listener::new(&backend_config.socket, true)
            .map_err(|e| StartError::Listen {
                path: backend_config.socket.clone(),
                source: e,
            })?;
        net_daemon.start(&mut listener).map_err(|e| {
            StartError::StartDaemon {
                path: backend_config.socket.clone(),
                error: e,
            }
        })?;
    }

    if let Err(e) = net_daemon.wait() {
        error!("Error from the main thread: {e}");
    }

    for thread in net_backend.read().unwrap().threads.iter() {
        if let Err(e) = thread.lock().unwrap().kill_evt.write(1) {
            error!("Error shutting down worker thread: {e}");
        }
    }

    Ok(())
}
