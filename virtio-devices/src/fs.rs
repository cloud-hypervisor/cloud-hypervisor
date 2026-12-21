// Copyright 2026 The Cloud Hypervisor Authors.
// SPDX-License-Identifier: Apache-2.0 AND BSD-3-Clause

//! Virtio-fs device backed by an in-process FUSE server.

use std::io;
use std::os::unix::io::AsRawFd;
use std::path::Path;
use std::result;
use std::sync::Arc;

use event_monitor::event;
use fuse_backend_rs::Error as FuseError;
use fuse_backend_rs::api::server::Server;
use fuse_backend_rs::api::{Vfs, VfsOptions};
use fuse_backend_rs::passthrough::{CachePolicy, Config as PassthroughConfig, PassthroughFs};
use fuse_backend_rs::transport::{Error as TransportError, Reader, VirtioFsWriter, Writer};
use log::{error, info};
use seccompiler::SeccompAction;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use virtio_queue_017::Queue as Queue017;
use virtio_queue_017::QueueState as QueueState017;
use virtio_queue_017::{Error as QueueError, QueueOwnedT as _, QueueT as _};
use vm_memory::{
    Address as _, GuestAddressSpace as _, GuestMemoryBackend as _, GuestMemoryRegion as _,
};
use vm_memory_017::mmap::MmapRegionError as MmapRegion017Error;
use vm_memory_017::{
    GuestAddress as GuestAddress017, GuestMemoryMmap as GuestMemoryMmap017,
    GuestRegionCollectionError, GuestRegionMmap as GuestRegionMmap017, MmapRegion as MmapRegion017,
};
use vm_migration::{Migratable, MigratableError, Pausable, Snapshot, Snapshottable, Transportable};
use vmm_sys_util::eventfd::EventFd;

use super::{
    ActivateError, ActivateResult, EPOLL_HELPER_EVENT_LAST, EpollHelper, EpollHelperError,
    EpollHelperHandler, Error as DeviceError, FeatureResult, VIRTIO_F_VERSION_1, VirtioCommon,
    VirtioDevice, VirtioDeviceType, VirtioInterrupt, VirtioInterruptType,
};
use crate::GuestMemory;
use crate::device::ActivationContext;
use crate::seccomp_filters::Thread;
use crate::thread_helper::PauseCommon;

const CONFIG_SPACE_TAG_SIZE: usize = 36;
const CONFIG_SPACE_NUM_QUEUES_SIZE: usize = 4;
const CONFIG_SPACE_SIZE: usize = CONFIG_SPACE_TAG_SIZE + CONFIG_SPACE_NUM_QUEUES_SIZE;
const NUM_QUEUE_OFFSET: u16 = 1;

// New descriptors are pending on the virtio queue.
const QUEUE_AVAIL_EVENT: u16 = EPOLL_HELPER_EVENT_LAST + 1;

#[derive(Error, Debug)]
enum Error {
    #[error("Failed to build a guest memory view")]
    GuestMemoryView(#[source] GuestRegionCollectionError),
    #[error("Failed to map a guest memory region")]
    MapGuestMemory(#[source] MmapRegion017Error),
    #[error("Invalid guest memory region")]
    InvalidGuestMemoryRegion,
    #[error("Failed to iterate the virtio queue")]
    QueueIter(#[source] QueueError),
    #[error("Failed to parse the virtio descriptor chain")]
    DescriptorChain(#[source] TransportError),
    #[error("Failed to handle the FUSE request")]
    HandleRequest(#[source] FuseError),
    #[error("Failed to add a used descriptor")]
    AddUsed(#[source] QueueError),
    #[error("Failed to read the queue event")]
    ReadQueueEvent(#[source] io::Error),
    #[error("Failed to signal the used queue")]
    SignalUsedQueue(#[source] DeviceError),
}

/// Guest memory view handed over to the FUSE transport layer.
///
/// fuse-backend-rs 0.14 is built against an older vm-memory release, so the
/// device needs a second `GuestMemory` object. Its regions borrow the host
/// mappings of the device memory, which is kept alive here.
struct GuestMemoryView {
    view: GuestMemoryMmap017,
    _mem: GuestMemory,
}

impl GuestMemoryView {
    fn new(mem: &GuestMemory) -> result::Result<Self, Error> {
        let guard = mem.memory();
        let mut regions = Vec::new();

        for region in guard.iter() {
            // SAFETY: `region` is mapped and stays alive for as long as the
            // memory kept in `GuestMemoryView` is, and the view is dropped
            // before it.
            let mmap = unsafe {
                MmapRegion017::build_raw(
                    region.as_ptr(),
                    region.size(),
                    region.prot(),
                    region.flags(),
                )
            }
            .map_err(Error::MapGuestMemory)?;

            let guest_region =
                GuestRegionMmap017::new(mmap, GuestAddress017(region.start_addr().raw_value()))
                    .ok_or(Error::InvalidGuestMemoryRegion)?;
            regions.push(guest_region);
        }

        Ok(GuestMemoryView {
            view: GuestMemoryMmap017::from_regions(regions).map_err(Error::GuestMemoryView)?,
            _mem: mem.clone(),
        })
    }
}

struct FsEpollHandler {
    guest_mem: Arc<GuestMemoryView>,
    queue: Queue017,
    queue_evt: EventFd,
    kill_evt: EventFd,
    pause_evt: EventFd,
    server: Arc<Server<Arc<Vfs>>>,
    interrupt_cb: Arc<dyn VirtioInterrupt>,
    queue_index: u16,
}

impl FsEpollHandler {
    fn process_queue(&mut self) -> result::Result<bool, Error> {
        let mut used_descs = Vec::new();

        {
            let guest_mem = &self.guest_mem.view;
            let mut iter = self.queue.iter(guest_mem).map_err(Error::QueueIter)?;
            let server = &self.server;

            for desc_chain in &mut iter {
                let head_index = desc_chain.head_index();

                let written = (move || {
                    let reader = Reader::from_descriptor_chain(guest_mem, desc_chain.clone())
                        .map_err(Error::DescriptorChain)?;
                    let writer = Writer::VirtioFs(
                        VirtioFsWriter::new(guest_mem, desc_chain)
                            .map_err(Error::DescriptorChain)?,
                    );

                    server
                        .handle_message(reader, writer, None, None)
                        .map_err(Error::HandleRequest)
                })();

                let written = match written {
                    Ok(written) => written as u32,
                    Err(e) => {
                        error!("Failed to handle a virtio-fs request: {e}");
                        0
                    }
                };

                used_descs.push((head_index, written));
            }
        }

        let used_any = !used_descs.is_empty();
        for (head_index, written) in used_descs {
            self.queue
                .add_used(&self.guest_mem.view, head_index, written)
                .map_err(Error::AddUsed)?;
        }

        Ok(used_any)
    }

    fn signal_used_queue(&self) -> result::Result<(), DeviceError> {
        self.interrupt_cb
            .trigger(VirtioInterruptType::Queue(self.queue_index))
            .map_err(|e| {
                error!("Failed to signal virtio-fs queue {}: {e}", self.queue_index);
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

impl EpollHelperHandler for FsEpollHandler {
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

/// Virtio device exposing a host directory through an in-process FUSE server.
pub struct Fs {
    common: VirtioCommon,
    id: String,
    config: [u8; CONFIG_SPACE_SIZE],
    fs: Arc<Vfs>,
    seccomp_action: SeccompAction,
    exit_evt: EventFd,
}

#[derive(Deserialize, Serialize)]
pub struct FsState {
    pub avail_features: u64,
    pub acked_features: u64,
}

impl Fs {
    /// Create a new virtio-fs device sharing `shared_dir` with the guest.
    #[expect(clippy::too_many_arguments)]
    pub fn new(
        id: String,
        shared_dir: &Path,
        tag: &str,
        req_num_queues: u16,
        queue_size: u16,
        seccomp_action: SeccompAction,
        exit_evt: EventFd,
        state: Option<FsState>,
    ) -> io::Result<Self> {
        let num_queues = req_num_queues
            .checked_add(NUM_QUEUE_OFFSET)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Invalid number of virtio-fs request queues",
                )
            })?;

        if req_num_queues == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Virtio-fs requires at least one request queue",
            ));
        }
        if tag.len() > CONFIG_SPACE_TAG_SIZE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Virtio-fs tag is too long",
            ));
        }

        let shared_dir = shared_dir.canonicalize()?;
        if !shared_dir.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{} is not a directory", shared_dir.display()),
            ));
        }
        let root_dir = shared_dir.to_str().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{} is not a valid UTF-8 path", shared_dir.display()),
            )
        })?;

        let fs = Self::create_vfs(root_dir)?;

        let mut config = [0u8; CONFIG_SPACE_SIZE];
        config[..tag.len()].copy_from_slice(tag.as_bytes());
        config[CONFIG_SPACE_TAG_SIZE..].copy_from_slice(&(req_num_queues as u32).to_le_bytes());

        let (avail_features, acked_features, paused) = match state {
            Some(state) => {
                info!("Restoring virtio-fs {id}");
                (state.avail_features, state.acked_features, true)
            }
            None => (1u64 << VIRTIO_F_VERSION_1, 0, false),
        };

        Ok(Fs {
            common: VirtioCommon {
                device_type: VirtioDeviceType::Fs as u32,
                queue_sizes: vec![queue_size; num_queues as usize],
                avail_features,
                acked_features,
                min_queues: 1,
                ..VirtioCommon::new(paused)?
            },
            id,
            config,
            fs,
            seccomp_action,
            exit_evt,
        })
    }

    fn create_vfs(root_dir: &str) -> io::Result<Arc<Vfs>> {
        let passthrough_fs = PassthroughFs::<()>::new(PassthroughConfig {
            root_dir: root_dir.to_string(),
            do_import: false,
            writeback: false,
            no_open: false,
            no_readdir: false,
            killpriv_v2: false,
            xattr: false,
            cache_policy: CachePolicy::Auto,
            ..Default::default()
        })?;
        passthrough_fs.import()?;

        let vfs = Vfs::new(VfsOptions {
            no_writeback: true,
            no_open: false,
            ..Default::default()
        });
        vfs.mount(Box::new(passthrough_fs), "/")
            .map_err(|e| io::Error::other(format!("Failed to mount virtio-fs root: {e:?}")))?;

        Ok(Arc::new(vfs))
    }

    fn state(&self) -> FsState {
        FsState {
            avail_features: self.common.avail_features,
            acked_features: self.common.acked_features,
        }
    }
}

impl VirtioDevice for Fs {
    fn config_size(&self) -> Option<u64> {
        Some(CONFIG_SPACE_SIZE as u64)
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

    fn read_config(&self, offset: u64, data: &mut [u8]) {
        self.read_config_from_slice(&self.config, offset, data);
    }

    fn activate(&mut self, context: ActivationContext) -> ActivateResult {
        let ActivationContext {
            mem,
            interrupt_cb,
            queues,
            device_status,
            ..
        } = context;

        self.common.activate(&queues, Arc::clone(&interrupt_cb))?;

        let guest_mem = Arc::new(GuestMemoryView::new(&mem).map_err(|e| {
            error!("Failed to build the virtio-fs guest memory view: {e}");
            ActivateError::BadActivate
        })?);
        let server = Arc::new(Server::new(Arc::clone(&self.fs)));

        for (queue_index, queue, queue_evt) in queues {
            let state = queue.state();
            if !state.ready || state.size == 0 {
                continue;
            }

            let queue = Queue017::try_from(QueueState017 {
                max_size: state.max_size,
                next_avail: state.next_avail,
                next_used: state.next_used,
                event_idx_enabled: state.event_idx_enabled,
                size: state.size,
                ready: state.ready,
                desc_table: state.desc_table,
                avail_ring: state.avail_ring,
                used_ring: state.used_ring,
            })
            .map_err(|e| {
                error!("Failed to restore virtio-fs queue {queue_index}: {e}");
                ActivateError::BadActivate
            })?;

            let (kill_evt, pause_evt) = self.common.dup_eventfds()?;
            let mut handler = FsEpollHandler {
                guest_mem: Arc::clone(&guest_mem),
                queue,
                queue_evt,
                kill_evt,
                pause_evt,
                server: Arc::clone(&server),
                interrupt_cb: Arc::clone(&interrupt_cb),
                queue_index,
            };

            self.common.spawn_worker(
                &self.id,
                &self.seccomp_action,
                Thread::VirtioFs,
                &self.exit_evt,
                Arc::clone(&device_status),
                Arc::clone(&interrupt_cb),
                move |pause_common| handler.run(pause_common),
            )?;
        }

        event!("virtio-device", "activated", "id", &self.id);

        Ok(())
    }

    fn reset(&mut self) {
        self.common.reset();
        event!("virtio-device", "reset", "id", &self.id);
    }

    fn shutdown(&mut self) {
        self.common.wait_for_epoll_threads();
    }

    fn is_removable(&self) -> bool {
        true
    }
}

impl Pausable for Fs {
    fn pause(&mut self) -> result::Result<(), MigratableError> {
        self.common.pause()
    }

    fn resume(&mut self) -> result::Result<(), MigratableError> {
        self.common.resume()
    }
}

impl Snapshottable for Fs {
    fn id(&self) -> String {
        self.id.clone()
    }

    fn snapshot(&mut self) -> result::Result<Snapshot, MigratableError> {
        Snapshot::new_from_state(&self.state())
    }
}

impl Transportable for Fs {}
impl Migratable for Fs {}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use seccompiler::SeccompAction;
    use vm_memory::{Bytes as _, GuestAddress};
    use vm_memory_017::Bytes as _;
    use vmm_sys_util::eventfd::EventFd;
    use vmm_sys_util::tempdir::TempDir;

    use super::*;

    fn create_fs(shared_dir: &Path, tag: &str, num_queues: u16) -> Fs {
        Fs::new(
            "test-fs".to_string(),
            shared_dir,
            tag,
            num_queues,
            1024,
            SeccompAction::Allow,
            EventFd::new(0).unwrap(),
            None,
        )
        .unwrap()
    }

    #[test]
    fn test_fs_config_space() {
        let dir = TempDir::new().unwrap();
        let fs = create_fs(dir.as_path(), "mytag", 2);

        assert_eq!(fs.device_type(), VirtioDeviceType::Fs as u32);
        assert_eq!(fs.queue_max_sizes(), &[1024, 1024, 1024]);
        assert_eq!(fs.config_size(), Some(CONFIG_SPACE_SIZE as u64));

        let mut config = [0u8; CONFIG_SPACE_SIZE];
        fs.read_config(0, &mut config);
        assert_eq!(&config[..5], b"mytag");
        assert!(config[5..CONFIG_SPACE_TAG_SIZE].iter().all(|b| *b == 0));
        assert_eq!(
            u32::from_le_bytes(config[CONFIG_SPACE_TAG_SIZE..].try_into().unwrap()),
            2
        );
    }

    #[test]
    fn test_fs_is_removable() {
        let dir = TempDir::new().unwrap();
        let fs = create_fs(dir.as_path(), "mytag", 1);

        assert!(fs.is_removable());
    }

    #[test]
    fn test_fs_invalid_shared_dir() {
        let result = Fs::new(
            "test-fs".to_string(),
            Path::new("/this/path/does/not/exist"),
            "mytag",
            1,
            1024,
            SeccompAction::Allow,
            EventFd::new(0).unwrap(),
            None,
        );
        assert!(result.is_err());
    }

    #[test]
    fn test_guest_memory_view_shares_mappings() {
        let mem = GuestMemory::from_ranges(&[(GuestAddress::new(0), 0x1000)]).unwrap();
        let view = GuestMemoryView::new(&mem).unwrap();

        view.view
            .write_slice(&[0xaa, 0xbb], GuestAddress017(0x10))
            .unwrap();

        let mut buf = [0u8; 2];
        mem.memory()
            .read_slice(&mut buf, GuestAddress(0x10))
            .unwrap();
        assert_eq!(buf, [0xaa, 0xbb]);
    }

    #[test]
    fn test_fs_restore_state() {
        let dir = TempDir::new().unwrap();
        let state = FsState {
            avail_features: 1u64 << VIRTIO_F_VERSION_1,
            acked_features: 1u64 << VIRTIO_F_VERSION_1,
        };

        let fs = Fs::new(
            "test-fs".to_string(),
            dir.as_path(),
            "mytag",
            1,
            1024,
            SeccompAction::Allow,
            EventFd::new(0).unwrap(),
            Some(state),
        )
        .unwrap();

        assert_eq!(fs.features(), 1u64 << VIRTIO_F_VERSION_1);
        assert!(fs.common.pause_common.pause_requested());
    }
}
