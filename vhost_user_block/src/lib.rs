// Copyright 2019 Red Hat, Inc. All Rights Reserved.
//
// Portions Copyright 2019 Intel Corporation. All Rights Reserved.
//
// Portions Copyright 2018 Amazon.com, Inc. or its affiliates. All Rights
// Reserved.
//
// Portions Copyright 2017 The Chromium OS Authors. All rights reserved.
//
// SPDX-License-Identifier: (Apache-2.0 AND BSD-3-Clause)

use std::convert;
use std::fs::File;
use std::fs::OpenOptions;
use std::io;
use std::ops::Deref;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::FromRawFd;
use std::os::unix::io::IntoRawFd;
use std::path::PathBuf;
use std::process;
use std::result;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::RwLock;
use std::sync::RwLockWriteGuard;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;
use std::time::Instant;

use block::AlignedFile;
use block::Request;
use block::RequestType;
use block::VirtioBlockConfig;
use block::build_serial;
use block::query_device_size;
use libc::EFD_NONBLOCK;
use log::debug;
use log::error;
use log::info;
use log::warn;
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
use vhost_user_backend::VringState;
use vhost_user_backend::VringT;
use vhost_user_backend::bitmap::BitmapMmapRegion;
use virtio_bindings::virtio_blk::*;
use virtio_bindings::virtio_config::VIRTIO_F_VERSION_1;
use virtio_bindings::virtio_ring::VIRTIO_RING_F_EVENT_IDX;
use virtio_queue::QueueT;
use vm_memory::Bytes;
use vm_memory::GuestAddressSpace;
use vm_memory::GuestMemoryAtomic;
use vmm_sys_util::epoll::EventSet;
use vmm_sys_util::event::EventConsumer;
use vmm_sys_util::event::EventNotifier;
use vmm_sys_util::eventfd::EventFd;
use zerocopy::IntoBytes;

type GuestMemoryMmap = vm_memory::GuestMemoryMmap<BitmapMmapRegion>;

const SECTOR_SHIFT: u8 = 9;
const SECTOR_SIZE: u64 = 0x01 << SECTOR_SHIFT;
const BLK_SIZE: u32 = 512;
// Current (2020) enterprise SSDs have a latency lower than 30us.
// Polling for 50us should be enough to cover for the device latency
// and the overhead of the emulation layer.
const POLL_QUEUE_US: u128 = 50;

type Result<T> = result::Result<T, Error>;
type VhostUserBackendResult<T> = io::Result<T>;

#[derive(Error, Debug)]
enum Error {
    /// Failed to create kill eventfd
    #[error("Failed to create kill eventfd")]
    CreateKillEventFd(#[source] io::Error),
    /// Failed to parse configuration string
    #[error("Failed to parse configuration string")]
    FailedConfigParse(#[source] OptionParserError),
    /// Failed to handle event other than input event.
    #[error("Failed to handle event other than input event")]
    HandleEventNotEpollIn,
    /// Failed to handle unknown event.
    #[error("Failed to handle unknown event")]
    HandleEventUnknownEvent,
    /// Failed to open the disk image
    #[error("Failed to open the disk image {path:?}")]
    OpenImage {
        path: String,
        #[source]
        source: io::Error,
    },
    /// No path provided
    #[error("No path provided")]
    PathParameterMissing,
    /// Failed to query the disk image size
    #[error("Failed to query the size of the disk image {path:?}")]
    QueryImageSize {
        path: String,
        #[source]
        source: io::Error,
    },
    /// No socket provided
    #[error("No socket provided")]
    SocketParameterMissing,
}

/// Errors that prevent the backend from starting.
#[derive(Error, Debug)]
enum StartError {
    #[error("Failed parsing parameters")]
    ParseParameters(#[source] Error),
    #[error("Failed to create vhost-user-block backend")]
    CreateBackend(#[source] Error),
    #[error("Failed to listen on vhost-user-block socket {path:?}")]
    Listen {
        path: String,
        #[source]
        source: VhostUserError,
    },
    // vhost_user_backend::Error does not implement std::error::Error, but
    // its Display output already includes the inner error.
    #[error("Failed to create vhost-user-block daemon: {0}")]
    CreateDaemon(vhost_user_backend::Error),
    #[error(
        "Failed to start daemon for vhost-user-block on socket {path:?}: {error}"
    )]
    StartDaemon {
        path: String,
        error: vhost_user_backend::Error,
    },
}

pub const SYNTAX: &str = "vhost-user-block backend parameters \
    \"path=<image_path>,socket=<socket_path>,num_queues=<number_of_queues>,\
    queue_size=<size_of_each_queue>,readonly=true|false,direct=true|false,\
    poll_queue=true|false\"";

impl convert::From<Error> for io::Error {
    fn from(e: Error) -> Self {
        io::Error::other(e)
    }
}

struct VhostUserBlkThread {
    disk_image: Arc<Mutex<AlignedFile>>,
    serial: Vec<u8>,
    disk_nsectors: u64,
    event_idx: bool,
    kill_evt: EventFd,
    writeback: Arc<AtomicBool>,
    mem: GuestMemoryAtomic<GuestMemoryMmap>,
}

impl VhostUserBlkThread {
    fn new(
        disk_image: Arc<Mutex<AlignedFile>>,
        serial: Vec<u8>,
        disk_nsectors: u64,
        writeback: Arc<AtomicBool>,
        mem: GuestMemoryAtomic<GuestMemoryMmap>,
    ) -> Result<Self> {
        Ok(VhostUserBlkThread {
            disk_image,
            serial,
            disk_nsectors,
            event_idx: false,
            kill_evt: EventFd::new(EFD_NONBLOCK)
                .map_err(Error::CreateKillEventFd)?,
            writeback,
            mem,
        })
    }

    fn process_queue(
        &mut self,
        vring: &mut RwLockWriteGuard<
            VringState<GuestMemoryAtomic<GuestMemoryMmap>>,
        >,
    ) -> bool {
        let mut used_descs = false;

        while let Some(mut desc_chain) = vring
            .get_queue_mut()
            .pop_descriptor_chain(self.mem.memory())
        {
            debug!("got an element in the queue");
            let len = match Request::parse(&mut desc_chain, None) {
                (Ok(mut request), Some(status_addr)) => {
                    debug!("element is a valid request");
                    request.writeback = self.writeback.load(Ordering::Acquire);
                    let (status, len) = match request.execute(
                        &mut *self.disk_image.lock().unwrap(),
                        self.disk_nsectors,
                        desc_chain.memory(),
                        &self.serial,
                    ) {
                        Ok(_)
                            if request.request_type()
                                == RequestType::GetDeviceId =>
                        {
                            (
                                VIRTIO_BLK_S_OK as u8,
                                self.serial.len() as u32 + 1,
                            )
                        }
                        Ok(l) => (VIRTIO_BLK_S_OK as u8, l + 1),
                        Err(e) => (e.status(), 1),
                    };

                    if let Err(e) = desc_chain
                        .memory()
                        .write_slice(status.as_bytes(), status_addr)
                    {
                        warn!(
                            "vhost-user-blk: failed to write status to 0x{:x}: {e}",
                            status_addr.0
                        );
                        0
                    } else {
                        len
                    }
                }
                (Ok(_), None) => unreachable!(
                    "parse() returns the status address with a request"
                ),
                (Err(err), status_addr) => {
                    error!("failed to parse available descriptor chain: {err}");
                    if let Some(status_addr) = status_addr
                        && let Err(e) = desc_chain.memory().write_slice(
                            (VIRTIO_BLK_S_IOERR as u8).as_bytes(),
                            status_addr,
                        )
                    {
                        info!(
                            "vhost-user-blk: failed to write status to 0x{:x}: {e}",
                            status_addr.0
                        );
                    }
                    0
                }
            };

            if let Err(e) = vring.get_queue_mut().add_used(
                desc_chain.memory(),
                desc_chain.head_index(),
                len,
            ) {
                error!("vhost-user-blk: add_used failed: {e}");
                // Stop processing this batch — the queue is in a bad state.
                break;
            }
            used_descs = true;
        }

        let needs_signalling = if self.event_idx {
            match vring
                .get_queue_mut()
                .needs_notification(self.mem.memory().deref())
            {
                Ok(true) => {
                    debug!("signalling queue");
                    true
                }
                Ok(false) => {
                    debug!("omitting signal (event_idx)");
                    false
                }
                Err(e) => {
                    error!("vhost-user-blk: needs_notification failed: {e}");
                    // Just signal — the guest can re-check.
                    true
                }
            }
        } else {
            debug!("signalling queue");
            true
        };

        if needs_signalling && let Err(e) = vring.signal_used_queue() {
            error!("vhost-user-blk: signal_used_queue failed: {e}");
        }

        used_descs
    }
}

struct VhostUserBlkBackend {
    threads: Vec<Mutex<VhostUserBlkThread>>,
    config: VirtioBlockConfig,
    rdonly: bool,
    poll_queue: bool,
    queues_per_thread: Vec<u64>,
    queue_size: usize,
    acked_features: u64,
    writeback: Arc<AtomicBool>,
    mem: GuestMemoryAtomic<GuestMemoryMmap>,
}

impl VhostUserBlkBackend {
    fn new(
        image_path: &str,
        num_queues: u16,
        rdonly: bool,
        direct: bool,
        poll_queue: bool,
        queue_size: usize,
        mem: GuestMemoryAtomic<GuestMemoryMmap>,
    ) -> Result<Self> {
        let mut options = OpenOptions::new();
        options.read(true);
        options.write(!rdonly);
        if direct {
            options.custom_flags(libc::O_DIRECT);
        }
        let image: File =
            options.open(image_path).map_err(|e| Error::OpenImage {
                path: image_path.to_owned(),
                source: e,
            })?;
        let raw_img = AlignedFile::new(image, direct);

        let serial = build_serial(None, &PathBuf::from(&image_path));
        let image = Arc::new(Mutex::new(raw_img));

        let nsectors = query_device_size(image.lock().unwrap().file())
            .map_err(|e| Error::QueryImageSize {
                path: image_path.to_owned(),
                source: e,
            })?
            .0
            / SECTOR_SIZE;
        let config = VirtioBlockConfig {
            capacity: nsectors,
            blk_size: BLK_SIZE,
            size_max: 65535,
            seg_max: 128 - 2,
            min_io_size: 1,
            opt_io_size: 1,
            num_queues,
            writeback: 1,
            ..Default::default()
        };

        let mut queues_per_thread = Vec::new();
        let mut threads = Vec::new();
        let writeback = Arc::new(AtomicBool::new(true));
        for i in 0..num_queues {
            let thread = Mutex::new(VhostUserBlkThread::new(
                Arc::clone(&image),
                serial.clone(),
                nsectors,
                Arc::clone(&writeback),
                mem.clone(),
            )?);
            threads.push(thread);
            queues_per_thread.push(0b1 << i);
        }

        Ok(VhostUserBlkBackend {
            threads,
            config,
            rdonly,
            poll_queue,
            queues_per_thread,
            queue_size,
            acked_features: 0,
            writeback,
            mem,
        })
    }

    fn update_writeback(&mut self) {
        // Use writeback from config if VIRTIO_BLK_F_CONFIG_WCE
        let writeback = if self.acked_features & (1 << VIRTIO_BLK_F_CONFIG_WCE)
            == 1 << VIRTIO_BLK_F_CONFIG_WCE
        {
            self.config.writeback == 1
        } else {
            // Else check if VIRTIO_BLK_F_FLUSH negotiated
            self.acked_features & (1 << VIRTIO_BLK_F_FLUSH)
                == 1 << VIRTIO_BLK_F_FLUSH
        };

        info!(
            "Changing cache mode to {}",
            if writeback {
                "writeback"
            } else {
                "writethrough"
            }
        );
        self.writeback.store(writeback, Ordering::Release);
    }
}

impl VhostUserBackendMut for VhostUserBlkBackend {
    type Bitmap = BitmapMmapRegion;
    type Vring = VringRwLock<GuestMemoryAtomic<GuestMemoryMmap>>;

    fn num_queues(&self) -> usize {
        self.config.num_queues as usize
    }

    fn max_queue_size(&self) -> usize {
        self.queue_size
    }

    fn features(&self) -> u64 {
        let mut avail_features = (1 << VIRTIO_BLK_F_SEG_MAX)
            | (1 << VIRTIO_BLK_F_BLK_SIZE)
            | (1 << VIRTIO_BLK_F_FLUSH)
            | (1 << VIRTIO_BLK_F_TOPOLOGY)
            | (1 << VIRTIO_BLK_F_MQ)
            | (1 << VIRTIO_BLK_F_CONFIG_WCE)
            | (1 << VIRTIO_RING_F_EVENT_IDX)
            | (1 << VIRTIO_F_VERSION_1)
            | VhostUserVirtioFeatures::PROTOCOL_FEATURES.bits();

        if self.rdonly {
            avail_features |= 1 << VIRTIO_BLK_F_RO;
        }
        avail_features
    }

    fn acked_features(&mut self, features: u64) {
        self.acked_features = features;
        self.update_writeback();
    }

    fn protocol_features(&self) -> VhostUserProtocolFeatures {
        VhostUserProtocolFeatures::CONFIG
            | VhostUserProtocolFeatures::MQ
            | VhostUserProtocolFeatures::CONFIGURE_MEM_SLOTS
            | VhostUserProtocolFeatures::DEVICE_STATE
            | VhostUserProtocolFeatures::PAGEFAULT
    }

    fn set_event_idx(&mut self, enabled: bool) {
        for thread in self.threads.iter_mut() {
            thread.get_mut().unwrap().event_idx = enabled;
        }
    }

    fn handle_event(
        &mut self,
        device_event: u16,
        evset: EventSet,
        vrings: &[VringRwLock<GuestMemoryAtomic<GuestMemoryMmap>>],
        thread_id: usize,
    ) -> VhostUserBackendResult<()> {
        if evset != EventSet::IN {
            return Err(Error::HandleEventNotEpollIn.into());
        }

        debug!("event received: {device_event:?}");

        let thread = self.threads[thread_id].get_mut().unwrap();
        match device_event {
            0 => {
                let mut vring = vrings[0].get_mut();

                if self.poll_queue {
                    // Actively poll the queue until POLL_QUEUE_US has passed
                    // without seeing a new request.
                    let mut now = Instant::now();
                    loop {
                        if thread.process_queue(&mut vring) {
                            now = Instant::now();
                        } else if now.elapsed().as_micros() > POLL_QUEUE_US {
                            break;
                        }
                    }
                }

                if thread.event_idx {
                    // vm-virtio's Queue implementation only checks avail_index
                    // once, so to properly support EVENT_IDX we need to keep
                    // calling process_queue() until it stops finding new
                    // requests on the queue.
                    loop {
                        if let Err(e) = vring
                            .get_queue_mut()
                            .enable_notification(self.mem.memory().deref())
                        {
                            error!(
                                "vhost-user-blk: enable_notification failed: {e}"
                            );
                            break;
                        }
                        if !thread.process_queue(&mut vring) {
                            break;
                        }
                    }
                } else {
                    // Without EVENT_IDX, a single call is enough.
                    thread.process_queue(&mut vring);
                }

                Ok(())
            }
            _ => Err(Error::HandleEventUnknownEvent.into()),
        }
    }

    fn get_config(&self, offset: u32, size: u32) -> Vec<u8> {
        let subset = self
            .config
            .as_bytes()
            .get(offset as usize..(offset + size) as usize);

        if let Some(subset) = subset {
            subset.to_vec()
        } else {
            debug!("Invalid config offset {offset} or size {size}");
            vec![]
        }
    }

    fn set_config(
        &mut self,
        offset: u32,
        data: &[u8],
    ) -> result::Result<(), io::Error> {
        let config_slice = self.config.as_mut_bytes();
        let data_len = data.len() as u32;
        let config_len = config_slice.len() as u32;
        let end = offset
            .checked_add(data_len)
            .ok_or_else(|| io::Error::from_raw_os_error(libc::EINVAL))?;
        if end > config_len {
            debug!(
                "Failed to write config space: offset {offset} + len {data_len} > {config_len}"
            );
            return Err(io::Error::from_raw_os_error(libc::EINVAL));
        }
        config_slice[offset as usize..end as usize].copy_from_slice(data);
        self.update_writeback();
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

    fn set_device_state_fd(
        &mut self,
        _direction: VhostTransferStateDirection,
        _phase: VhostTransferStatePhase,
        _file: File,
    ) -> VhostUserBackendResult<Option<File>> {
        // This device completes requests synchronously and keeps no inflight
        // state.
        Ok(None)
    }

    fn check_device_state(&self) -> VhostUserBackendResult<()> {
        Ok(())
    }
}

struct VhostUserBlkBackendConfig {
    path: String,
    socket: String,
    num_queues: u16,
    queue_size: usize,
    readonly: bool,
    direct: bool,
    poll_queue: bool,
}

impl VhostUserBlkBackendConfig {
    fn parse(backend: &str) -> Result<Self> {
        let mut parser = OptionParser::new();
        parser
            .add("path")
            .add("readonly")
            .add("direct")
            .add("num_queues")
            .add("queue_size")
            .add("socket")
            .add("poll_queue");
        parser.parse(backend).map_err(Error::FailedConfigParse)?;

        let path = parser.get("path").ok_or(Error::PathParameterMissing)?;
        let readonly = parser
            .convert::<Toggle>("readonly")
            .map_err(Error::FailedConfigParse)?
            .unwrap_or(Toggle(false))
            .0;
        let direct = parser
            .convert::<Toggle>("direct")
            .map_err(Error::FailedConfigParse)?
            .unwrap_or(Toggle(false))
            .0;
        let num_queues = parser
            .convert("num_queues")
            .map_err(Error::FailedConfigParse)?
            .unwrap_or(1);
        let socket =
            parser.get("socket").ok_or(Error::SocketParameterMissing)?;
        let poll_queue = parser
            .convert::<Toggle>("poll_queue")
            .map_err(Error::FailedConfigParse)?
            .unwrap_or(Toggle(true))
            .0;
        let queue_size = parser
            .convert("queue_size")
            .map_err(Error::FailedConfigParse)?
            .unwrap_or(1024);

        Ok(VhostUserBlkBackendConfig {
            path,
            socket,
            num_queues,
            queue_size,
            readonly,
            direct,
            poll_queue,
        })
    }
}

pub fn start_block_backend(backend_command: &str) {
    if let Err(e) = run_block_backend(backend_command) {
        util::cli_print_error_chain(&e, "vhost_user_block", |_, _, _| None);
        process::exit(1);
    }
}

fn run_block_backend(backend_command: &str) -> result::Result<(), StartError> {
    let backend_config = VhostUserBlkBackendConfig::parse(backend_command)
        .map_err(StartError::ParseParameters)?;

    let mem = GuestMemoryAtomic::new(GuestMemoryMmap::new());

    let blk_backend = VhostUserBlkBackend::new(
        &backend_config.path,
        backend_config.num_queues,
        backend_config.readonly,
        backend_config.direct,
        backend_config.poll_queue,
        backend_config.queue_size,
        mem.clone(),
    )
    .map_err(StartError::CreateBackend)?;
    let blk_backend = Arc::new(RwLock::new(blk_backend));

    debug!("blk_backend is created!\n");

    let mut listener =
        Listener::new(&backend_config.socket, true).map_err(|e| {
            StartError::Listen {
                path: backend_config.socket.clone(),
                source: e,
            }
        })?;

    let name = "vhost-user-blk-backend";
    let mut blk_daemon =
        VhostUserDaemon::new(name.to_string(), Arc::clone(&blk_backend), mem)
            .map_err(StartError::CreateDaemon)?;

    debug!("blk_daemon is created!\n");

    blk_daemon
        .start(&mut listener)
        .map_err(|e| StartError::StartDaemon {
            path: backend_config.socket.clone(),
            error: e,
        })?;

    if let Err(e) = blk_daemon.wait() {
        error!("Error from the main thread: {e}");
    }

    for thread in blk_backend.read().unwrap().threads.iter() {
        if let Err(e) = thread.lock().unwrap().kill_evt.write(1) {
            error!("Error shutting down worker thread: {e}");
        }
    }

    Ok(())
}
