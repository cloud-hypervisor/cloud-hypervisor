// Copyright © 2019 Intel Corporation
//
// SPDX-License-Identifier: Apache-2.0
//

use std::collections::{HashMap, HashSet};
use std::env::consts::ARCH;
use std::fs::File;
use std::io::{Read, Write, stdout};
use std::net::TcpListener;
use std::num::NonZeroU32;
use std::os::unix::io::{AsRawFd, FromRawFd, RawFd};
use std::panic::AssertUnwindSafe;
#[cfg(feature = "guest_debug")]
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(feature = "guest_debug")]
use std::sync::mpsc;
use std::sync::mpsc::{Receiver, RecvError, RecvTimeoutError, SendError, Sender, channel};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};
use std::{any, io, mem, panic, path, process, result, thread};

#[cfg(feature = "dbus_api")]
use api::dbus::{DBusApiOptions, DBusApiShutdownChannels};
use api::http::HttpApiHandle;
use console_devices::{ConsoleDeviceError, ConsoleInfo, pre_create_console_devices};
use event_monitor::event;
#[cfg(all(feature = "kvm", target_arch = "x86_64"))]
use hypervisor::arch::x86;
use landlock::LandlockError;
use libc::{EFD_NONBLOCK, SIGINT, SIGTERM, TCSANOW, tcsetattr, termios};
use log::{debug, error, info, warn};
use memory_manager::MemoryManagerSnapshotData;
use pci::PciBdf;
use seccompiler::{BpfProgram, SeccompAction, apply_filter};
use serde::ser::{SerializeStruct, Serializer};
use serde::{Deserialize, Serialize};
use signal_hook::iterator::{Handle, Signals};
use thiserror::Error;
use tracer::trace_scoped;
use util::flatten_error_chain_to_string;
use vm_allocator::{GuestMemory, GuestRegion};
use vm_memory::{Bytes, GuestAddress, GuestAddressSpace, GuestMemoryError};
use vm_migration::protocol::*;
use vm_migration::{
    MemoryMigrationContext, Migratable, MigratableError, OngoingMigrationContext, Pausable,
    Snapshot, Snapshottable, Transportable,
};
use vmm_sys_util::errno;
use vmm_sys_util::eventfd::EventFd;
use vmm_sys_util::signal::unblock_signal;
use vmm_sys_util::sock_ctrl_msg::ScmSocket;

use crate::api::{
    ApiRequest, ApiResponse, BalloonStatsResponse, MigrationMode, RequestHandler, TimeoutStrategy,
    VmInfoResponse, VmReceiveMigrationConfigError, VmReceiveMigrationData,
    VmSendMigrationConfigError, VmSendMigrationData, VmmPingResponse,
};
use crate::config::{
    MemoryRestoreMode, RestoreConfig, ValidationError, VmMemoryZoneUpdateData, VmSnapshotConfig,
};
#[cfg(all(target_arch = "x86_64", feature = "guest_debug"))]
use crate::coredump::GuestDebuggable;
use crate::device_manager::DeviceManager;
use crate::landlock::Landlock;
use crate::locked_unix_listener::LockedUnixListener;
use crate::memory_manager::{Error as MemoryManagerError, MemoryManager, MemoryRangePolicy};
use crate::migration::transport::{
    self, CONNECTION_SETUP_TIMEOUT, ReceiveAdditionalConnections, ReceiveListener,
    SendAdditionalConnections, SocketStream,
};
use crate::migration::worker::{
    MigrationSeccompFilters, MigrationWorker, MigrationWorkerHandle, MigrationWorkerResult,
};
use crate::migration::{check_vm_state_origin, get_vm_snapshot, recv_vm_config, recv_vm_state};
use crate::seccomp_filters::{Thread, get_seccomp_filter};
use crate::vm::{Error as VmError, SnapshotCompat, SnapshotInfo, SnapshotMetadata, Vm, VmState};
use crate::vm_config::{
    DeviceConfig, DiskConfig, FsConfig, GenericVhostUserConfig, HotplugMethod, NetConfig,
    PmemConfig, UserDeviceConfig, VdpaConfig, VmConfig, VsockConfig,
};

mod acpi;
pub mod api;
mod clone3;
pub mod config;
pub mod console_devices;
#[cfg(all(target_arch = "x86_64", feature = "guest_debug"))]
mod coredump;
pub mod cpu;
#[cfg(feature = "sev_snp")]
mod cvm;
pub mod device_manager;
pub mod device_tree;
pub mod external_fds;
#[cfg(feature = "guest_debug")]
mod gdb;
pub mod guest_memory_delta;
#[cfg(feature = "igvm")]
mod igvm;
pub mod interrupt;
pub mod landlock;
pub mod locked_unix_listener;
pub mod memory_manager;
pub mod migration;
mod pagemap;
mod pci_segment;
mod prefault;
pub mod seccomp_filters;
mod serial_manager;
mod sigwinch_listener;
pub mod sparse;
mod sync_utils;
mod uffd;
mod userfaultfd;
pub mod vm;
pub mod vm_config;

/// Errors associated with VMM management
#[derive(Debug, Error)]
pub enum Error {
    /// API request receive error
    #[error("Error receiving API request")]
    ApiRequestRecv(#[source] RecvError),

    /// API response send error
    #[error("Error sending API request")]
    ApiResponseSend(#[source] SendError<ApiResponse>),

    /// Cannot clone EventFd.
    #[error("Error cloning EventFd")]
    EventFdClone(#[source] io::Error),

    /// Cannot create EventFd.
    #[error("Error creating EventFd")]
    EventFdCreate(#[source] io::Error),

    /// Cannot read from EventFd.
    #[error("Error reading from EventFd")]
    EventFdRead(#[source] io::Error),

    /// Cannot create epoll context.
    #[error("Error creating epoll context")]
    Epoll(#[source] io::Error),

    /// Cannot create HTTP thread
    #[error("Error spawning HTTP thread")]
    HttpThreadSpawn(#[source] io::Error),

    /// Cannot create D-Bus thread
    #[cfg(feature = "dbus_api")]
    #[error("Error spawning D-Bus thread")]
    DBusThreadSpawn(#[source] io::Error),

    /// Cannot start D-Bus session
    #[cfg(feature = "dbus_api")]
    #[error("Error starting D-Bus session")]
    CreateDBusSession(#[source] Box<zbus::Error>),

    /// Cannot create `event-monitor` thread
    #[error("Error spawning `event-monitor` thread")]
    EventMonitorThreadSpawn(#[source] io::Error),

    /// Cannot reboot the VM
    #[error("Error rebooting VM")]
    VmReboot(#[source] VmError),

    /// Cannot shut the VM down
    #[error("Error shutting down VM")]
    VmShutdown(#[source] VmError),

    /// Cannot create VMM thread
    #[error("Error spawning VMM thread")]
    VmmThreadSpawn(#[source] io::Error),

    /// Cannot shut the VMM down
    #[error("Error shutting down VMM")]
    VmmShutdown(#[source] VmError),

    /// Cannot create seccomp filter
    #[error("Error creating seccomp filter")]
    CreateSeccompFilter(#[source] seccompiler::Error),

    /// Cannot apply seccomp filter
    #[error("Error applying seccomp filter")]
    ApplySeccompFilter(#[source] seccompiler::Error),

    /// Error activating virtio devices
    #[error("Error activating virtio devices")]
    ActivateVirtioDevices(#[source] VmError),

    /// Error creating API server
    // TODO We should add #[source] here once the type implements Error.
    // Then we also can remove the `: {}` to align with the other errors.
    #[error("Error creating API server: {0}")]
    CreateApiServer(micro_http::ServerError),

    /// Error binding API server socket
    #[error("Error creating API server socket {path:?}")]
    CreateApiServerSocket {
        path: path::PathBuf,
        #[source]
        source: io::Error,
    },

    /// The API server socket is already in use by another running instance
    #[error("API socket {0:?} is already in use by another running instance")]
    ApiSocketInUse(path::PathBuf),

    #[cfg(feature = "guest_debug")]
    #[error("Failed to start the GDB thread")]
    GdbThreadSpawn(#[source] io::Error),

    /// GDB request receive error
    #[cfg(feature = "guest_debug")]
    #[error("Error receiving GDB request")]
    GdbRequestRecv(#[source] RecvError),

    /// GDB response send error
    #[cfg(feature = "guest_debug")]
    #[error("Error sending GDB request")]
    GdbResponseSend(#[source] SendError<gdb::GdbResponse>),

    #[error("Cannot spawn a signal handler thread")]
    SignalHandlerSpawn(#[source] io::Error),

    #[error("Failed to join on threads: {0:?}")]
    ThreadCleanup(Box<dyn any::Any + Send>),

    /// Cannot create Landlock object
    #[error("Error creating landlock object")]
    CreateLandlock(#[source] LandlockError),

    /// Cannot apply landlock based sandboxing
    #[error("Error applying landlock")]
    ApplyLandlock(#[source] LandlockError),
}

/// Errors associated with updating memory zones
#[derive(Debug, Error)]
pub enum MemoryZoneUpdateError {
    /// Cannot apply update as the original configuration didn't specify any memory zones
    #[error("No zones specified in original config")]
    NoZones,
    /// The memory zone is backed by a shared file and thus cannot be bound to a NUMA node.
    #[error(
        "Zone with ID \"{0}\" is a shared zone backed by a regular file and thus cannot be bound to a node"
    )]
    SharedZoneBackedByFile(String),
    /// The original [`VmConfig`] did not contain the memory zone with the given
    /// ID, thus the memory zone update is not compatible with the original configuration.
    #[error("Zone ID \"{0}\" wasn't contained in original config")]
    ZoneNotFound(String),
    /// The update list contains multiple updates for the same memory zone ID. Any update is
    /// rejected because no assumptions can be made about which update is the correct one.
    #[error("Multiple updates were specified for memory zone with ID \"{0}\"")]
    MultipleUpdates(String),
}

#[derive(Debug, Error)]
pub(crate) enum MigrationConflictError {
    #[error("There is already an existing VM")]
    VmAlreadyExists,

    #[error("A migration is already in progress")]
    MigrationInProgress,

    #[error("An on-demand memory restore is still in progress")]
    OnDemandRestoreInProgress,

    #[error("There is no ongoing migration")]
    NoOngoingMigration,
}

#[derive(Debug, Error)]
pub(crate) enum MigrationSendError {
    #[error("VM is not running")]
    VmNotRunning,

    #[error("VM is not running or paused: {0:?}")]
    VmNotRunningOrPaused(VmState),

    #[error("Invalid send migration configuration")]
    InvalidConfig(#[source] VmSendMigrationConfigError),

    #[cfg(feature = "pkvm")]
    #[error("Live migration is not supported with pKVM")]
    Pkvm,

    #[cfg(target_arch = "aarch64")]
    #[error("Live migration not supported with aarch64 nested virtualization")]
    NestedVirtualization,

    #[error(
        "Migration with memory_mode=memfds requires shared=on or hugepages=on in --memory or in every --memory-zone"
    )]
    MemoryFdsWithoutSharedMemory,

    #[error("Failed to query VM info snapshot")]
    QueryVmInfo(#[source] VmError),

    #[error("Failed to clone check_migration_evt FD")]
    CloneCheckMigrationEvent(#[source] io::Error),

    #[error("Error creating migration seccomp filter")]
    CreateWorkerSeccompFilter(#[source] seccompiler::Error),

    #[error("Error creating migration TCP worker seccomp filter")]
    CreateTcpWorkerSeccompFilter(#[source] seccompiler::Error),

    #[error("Error applying migration seccomp filter")]
    ApplyWorkerSeccompFilter(#[source] seccompiler::Error),

    #[error("Precopy: Timeout reached: {}s: migration didn't converge in time", .0.as_secs())]
    PrecopyTimeout(Duration),

    #[error("Memory FD migration is only supported with UNIX sockets")]
    MemoryFdsWithoutUnixSocket,

    #[error("Error sending memory fd request for slot {slot}")]
    SendMemoryFdRequest {
        slot: u32,
        #[source]
        source: MigratableError,
    },

    #[error("Error sending memory fd for slot {slot}")]
    SendMemoryFd {
        slot: u32,
        #[source]
        source: errno::Error,
    },

    #[error("Unexpected memory transfer configuration: socket:{socket}, mode:{mode:?}")]
    UnexpectedMemoryTransfer { socket: String, mode: MigrationMode },
}

#[derive(Debug, Error)]
enum MigrationReceiveError {
    #[cfg(feature = "pkvm")]
    #[error("Live migration is not supported with pKVM")]
    Pkvm,

    #[error("Invalid receive migration configuration")]
    InvalidConfig(#[source] VmReceiveMigrationConfigError),

    #[error("Error receiving slot from socket")]
    ReceiveMemoryFd(#[source] errno::Error),

    #[error("No memory FD received for memory slot {slot}")]
    MissingMemoryFd { slot: u32 },

    #[error("Cannot receive memory FDs over a {socket} socket, only over a UNIX socket")]
    UnsupportedSocketType { socket: String },

    #[error("Can't handle command {command:?} in current receive state {state}")]
    InvalidCommand {
        command: Command,
        /// See [`ReceiveMigrationState::variant_name()`].
        state: &'static str,
    },

    #[error("Failed to read migration request in state {state}{hint}")]
    ReadRequest {
        /// See [`ReceiveMigrationState::variant_name()`].
        state: &'static str,
        hint: &'static str,
        #[source]
        source: MigratableError,
    },

    #[error("Migration command {command:?} failed")]
    HandleCommand {
        command: Command,
        #[source]
        source: MigratableError,
    },

    #[error("Failed to acknowledge command {command:?}")]
    AcknowledgeCommand {
        command: Command,
        #[source]
        source: MigratableError,
    },

    #[error("Error deserialising config")]
    DeserializeConfig(#[source] serde_json::Error),

    #[error("Error deserialising snapshot")]
    DeserializeSnapshot(#[source] serde_json::Error),
}

#[derive(Debug, Error)]
enum VmSetupError {
    #[cfg(all(feature = "kvm", target_arch = "x86_64"))]
    #[error("Error generating common cpuid")]
    GenerateCommonCpuid(#[source] arch::Error),

    #[cfg(all(feature = "kvm", target_arch = "x86_64"))]
    #[error("Error checking cpu feature compatibility")]
    CheckCpuidCompatibility(#[source] arch::x86_64::Error),

    #[error("Error updating memory zones")]
    UpdateMemoryZones(#[source] MemoryZoneUpdateError),

    #[error("Error updating console outputs")]
    UpdateConsoleOutputs(#[source] ValidationError),

    #[error("Error creating console devices")]
    CreateConsoleDevices(#[source] ConsoleDeviceError),

    #[error("Error applying landlock")]
    ApplyLandlock(#[source] LandlockError),

    #[error("Error creating hypervisor VM from snapshot")]
    CreateHypervisorVm(#[source] VmError),

    #[error("Error creating VM from snapshot")]
    CreateVm(#[source] VmError),

    #[error("Failed restoring the VM")]
    RestoreVm(#[source] VmError),

    #[error("Error creating MemoryManager from snapshot")]
    CreateMemoryManager(#[source] MemoryManagerError),

    #[error("Error cloning exit EventFd")]
    CloneExitEvent(#[source] io::Error),

    #[error("Error cloning reset EventFd")]
    CloneResetEvent(#[source] io::Error),

    #[error("Error cloning guest exit EventFd")]
    CloneGuestExitEvent(#[source] io::Error),

    #[cfg(feature = "guest_debug")]
    #[error("Error cloning debug EventFd")]
    CloneDebugEvent(#[source] io::Error),

    #[error("Error cloning activate EventFd")]
    CloneActivateEvent(#[source] io::Error),
}

#[derive(Debug, Error)]
enum PostcopyError {
    #[error("Timed out waiting for postcopy fault connection")]
    WaitForFaultConnection(#[source] RecvTimeoutError),

    #[error("Failed to start postcopy serving")]
    StartServing(#[source] MemoryManagerError),

    #[error("Postcopy fault connections must not exceed {0}")]
    TooManyFaultConnections(u32),

    #[error(
        "Postcopy migration is incompatible with memory prefault: the source VM must not be configured with prefault=on"
    )]
    IncompatibleWithPrefault,

    #[error("Error creating postcopy serve seccomp filter")]
    CreateSeccompFilter(#[source] seccompiler::Error),

    #[error("Error spawning postcopy serve thread")]
    SpawnServeThread(#[source] io::Error),

    #[error("Postcopy serve thread panicked")]
    ServeThreadPanicked,

    #[error("Error applying postcopy serve seccomp filter")]
    ApplySeccompFilter(#[source] seccompiler::Error),

    #[error("Postcopy: invalid page length {0:#x}")]
    InvalidPageLength(usize),

    #[error("Postcopy: reading guest memory gpa={gpa:#x} len={length:#x}")]
    ReadPage {
        gpa: u64,
        length: u64,
        #[source]
        source: GuestMemoryError,
    },

    #[error("Postcopy: unexpected command in serve loop: {0:?}")]
    UnexpectedCommand(Command),
}

impl From<&VmConfig> for hypervisor::HypervisorVmConfig {
    fn from(_value: &VmConfig) -> Self {
        hypervisor::HypervisorVmConfig {
            cvm: _value
                .supported_vm_type()
                .and_then(hypervisor::CvmConfig::from_vm_type),
            #[cfg(feature = "sev_snp")]
            mem_size: _value.memory.total_size(),
            nested: _value.cpus.nested,
            smt_enabled: _value
                .cpus
                .topology
                .as_ref()
                .is_some_and(|t| t.threads_per_core > 1),
        }
    }
}

pub type Result<T> = result::Result<T, Error>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u64)]
pub enum EpollDispatch {
    Exit = 0,
    Reset = 1,
    Api = 2,
    ActivateVirtioDevices = 3,
    Debug = 4,
    GuestExit = 5,
    CheckMigration = 6,
    Unknown,
}

impl From<u64> for EpollDispatch {
    fn from(v: u64) -> Self {
        use EpollDispatch::*;
        match v {
            0 => Exit,
            1 => Reset,
            2 => Api,
            3 => ActivateVirtioDevices,
            4 => Debug,
            5 => GuestExit,
            6 => CheckMigration,
            _ => Unknown,
        }
    }
}

pub struct EpollContext {
    epoll_file: File,
}

impl EpollContext {
    pub fn new() -> result::Result<EpollContext, io::Error> {
        let epoll_fd = epoll::create(true)?;
        // Use 'File' to enforce closing on 'epoll_fd'
        // SAFETY: the epoll_fd returned by epoll::create is valid and owned by us.
        let epoll_file = unsafe { File::from_raw_fd(epoll_fd) };

        Ok(EpollContext { epoll_file })
    }

    pub fn add_event<T>(&mut self, fd: &T, token: EpollDispatch) -> result::Result<(), io::Error>
    where
        T: AsRawFd,
    {
        let dispatch_index = token as u64;
        epoll::ctl(
            self.epoll_file.as_raw_fd(),
            epoll::ControlOptions::EPOLL_CTL_ADD,
            fd.as_raw_fd(),
            epoll::Event::new(epoll::Events::EPOLLIN, dispatch_index),
        )?;

        Ok(())
    }

    #[cfg(fuzzing)]
    pub fn add_event_custom<T>(
        &mut self,
        fd: &T,
        id: u64,
        evts: epoll::Events,
    ) -> result::Result<(), io::Error>
    where
        T: AsRawFd,
    {
        epoll::ctl(
            self.epoll_file.as_raw_fd(),
            epoll::ControlOptions::EPOLL_CTL_ADD,
            fd.as_raw_fd(),
            epoll::Event::new(evts, id),
        )?;

        Ok(())
    }
}

impl AsRawFd for EpollContext {
    fn as_raw_fd(&self) -> RawFd {
        self.epoll_file.as_raw_fd()
    }
}

pub struct PciDeviceInfo {
    pub id: String,
    pub bdf: PciBdf,
}

impl Serialize for PciDeviceInfo {
    fn serialize<S>(&self, serializer: S) -> result::Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let bdf_str = self.bdf.to_string();

        // Serialize the structure.
        let mut state = serializer.serialize_struct("PciDeviceInfo", 2)?;
        state.serialize_field("id", &self.id)?;
        state.serialize_field("bdf", &bdf_str)?;
        state.end()
    }
}

pub fn feature_list() -> Box<[String]> {
    Box::new([
        #[cfg(feature = "dbus_api")]
        "dbus_api".to_string(),
        #[cfg(feature = "dhat-heap")]
        "dhat-heap".to_string(),
        #[cfg(feature = "fw_cfg")]
        "fw_cfg".to_string(),
        #[cfg(feature = "guest_debug")]
        "guest_debug".to_string(),
        #[cfg(feature = "igvm")]
        "igvm".to_string(),
        #[cfg(feature = "io_uring")]
        "io_uring".to_string(),
        #[cfg(feature = "kvm")]
        "kvm".to_string(),
        #[cfg(feature = "mshv")]
        "mshv".to_string(),
        #[cfg(feature = "pkvm")]
        "pkvm".to_string(),
        #[cfg(feature = "sev_snp")]
        "sev_snp".to_string(),
        #[cfg(feature = "tracing")]
        "tracing".to_string(),
        #[cfg(feature = "ivshmem")]
        "ivshmem".to_string(),
    ])
}

#[must_use = "Dropping the handle stops the event monitor"]
pub struct EventMonitorThread {
    tx: Sender<event_monitor::Message>,
    thread: Option<thread::JoinHandle<Result<()>>>,
}

impl Drop for EventMonitorThread {
    fn drop(&mut self) {
        self.tx.send(event_monitor::Message::Shutdown).ok();
        if let Some(thread) = self.thread.take() {
            thread.join().ok();
        }
    }
}

pub fn start_event_monitor_thread(
    mut monitor: event_monitor::Monitor,
    seccomp_action: &SeccompAction,
    landlock_enable: bool,
    exit_event: EventFd,
) -> Result<EventMonitorThread> {
    // Retrieve seccomp filter
    let seccomp_filter = get_seccomp_filter(seccomp_action, Thread::EventMonitor, None)
        .map_err(Error::CreateSeccompFilter)?;

    let tx = monitor.tx;
    let thread = thread::Builder::new()
        .name("event-monitor".to_owned())
        .spawn(move || {
            // Apply seccomp filter
            if !seccomp_filter.is_empty() {
                apply_filter(&seccomp_filter)
                    .map_err(Error::ApplySeccompFilter)
                    .inspect_err(|e| {
                        error!(
                            "Error applying seccomp filter: {}",
                            flatten_error_chain_to_string(e)
                        );
                        exit_event.write(1).ok();
                    })?;
            }
            if landlock_enable {
                Landlock::new()
                    .map_err(Error::CreateLandlock)?
                    .restrict_self()
                    .map_err(Error::ApplyLandlock)
                    .inspect_err(|e| {
                        error!(
                            "Error applying landlock to event monitor thread: {}",
                            flatten_error_chain_to_string(e)
                        );
                        exit_event.write(1).ok();
                    })?;
            }

            panic::catch_unwind(AssertUnwindSafe(move || {
                while let Ok(event_monitor::Message::Event(event)) = monitor.rx.recv() {
                    let event = Arc::new(event);

                    if let Some(ref mut file) = monitor.file {
                        file.write_all(event.as_bytes().as_ref()).ok();
                        file.write_all(b"\n\n").ok();
                    }

                    for tx in monitor.broadcast.iter() {
                        tx.send(Arc::clone(&event)).ok();
                    }
                }
            }))
            .map_err(|_| {
                error!("`event-monitor` thread panicked");
                exit_event.write(1).ok();
            })
            .ok();

            Ok(())
        })
        .map_err(Error::EventMonitorThreadSpawn)?;

    Ok(EventMonitorThread {
        tx,
        thread: Some(thread),
    })
}

#[expect(clippy::too_many_arguments)]
pub fn start_vmm_thread(
    vmm_version: VmmVersionInfo,
    http_path: &Option<String>,
    http_fd: Option<RawFd>,
    #[cfg(feature = "dbus_api")] dbus_options: Option<DBusApiOptions>,
    api_event: EventFd,
    api_sender: Sender<ApiRequest>,
    api_receiver: Receiver<ApiRequest>,
    #[cfg(feature = "guest_debug")] debug_path: Option<PathBuf>,
    #[cfg(feature = "guest_debug")] debug_event: EventFd,
    #[cfg(feature = "guest_debug")] vm_debug_event: EventFd,
    exit_event: EventFd,
    seccomp_action: &SeccompAction,
    hypervisor: Arc<dyn hypervisor::Hypervisor>,
    shutdown_action: GuestShutdownAction,
    reset_action: GuestResetAction,
    landlock_enable: bool,
) -> Result<VmmThreadHandle> {
    #[cfg(feature = "guest_debug")]
    let gdb_hw_breakpoints = hypervisor.get_guest_debug_hw_bps();
    #[cfg(feature = "guest_debug")]
    let (gdb_sender, gdb_receiver) = mpsc::channel();
    #[cfg(feature = "guest_debug")]
    let gdb_debug_event = debug_event.try_clone().map_err(Error::EventFdClone)?;
    #[cfg(feature = "guest_debug")]
    let gdb_vm_debug_event = vm_debug_event.try_clone().map_err(Error::EventFdClone)?;

    let api_event_clone = api_event.try_clone().map_err(Error::EventFdClone)?;
    let hypervisor_type = hypervisor.hypervisor_type();

    // Retrieve seccomp filter
    let vmm_seccomp_filter = get_seccomp_filter(seccomp_action, Thread::Vmm, Some(hypervisor_type))
        .map_err(Error::CreateSeccompFilter)?;

    let vmm_seccomp_action = seccomp_action.clone();
    let thread = {
        let exit_event = exit_event.try_clone().map_err(Error::EventFdClone)?;
        thread::Builder::new()
            .name("vmm".to_string())
            .spawn(move || {
                // Apply seccomp filter for VMM thread.
                if !vmm_seccomp_filter.is_empty() {
                    apply_filter(&vmm_seccomp_filter).map_err(Error::ApplySeccompFilter)?;
                }

                let mut vmm = Vmm::new(
                    vmm_version,
                    api_event,
                    #[cfg(feature = "guest_debug")]
                    debug_event,
                    #[cfg(feature = "guest_debug")]
                    vm_debug_event,
                    vmm_seccomp_action,
                    hypervisor,
                    exit_event,
                    shutdown_action,
                    reset_action,
                )?;

                vmm.setup_signal_handler(landlock_enable)?;

                vmm.control_loop(
                    &api_receiver,
                    #[cfg(feature = "guest_debug")]
                    &gdb_receiver,
                )
            })
            .map_err(Error::VmmThreadSpawn)?
    };

    // The VMM thread is started, we can start the dbus thread
    // and start serving HTTP requests
    #[cfg(feature = "dbus_api")]
    let dbus_shutdown_chs = match dbus_options {
        Some(opts) => {
            let (_, chs) = api::start_dbus_thread(
                opts,
                api_event_clone.try_clone().map_err(Error::EventFdClone)?,
                api_sender.clone(),
                seccomp_action,
                exit_event.try_clone().map_err(Error::EventFdClone)?,
            )?;
            Some(chs)
        }
        None => None,
    };

    let http_api_handle = if let Some(http_path) = http_path {
        Some(api::start_http_path_thread(
            http_path,
            api_event_clone,
            api_sender,
            seccomp_action,
            exit_event,
            landlock_enable,
        )?)
    } else if let Some(http_fd) = http_fd {
        Some(api::start_http_fd_thread(
            http_fd,
            api_event_clone,
            api_sender,
            seccomp_action,
            exit_event,
            landlock_enable,
        )?)
    } else {
        None
    };

    #[cfg(feature = "guest_debug")]
    if let Some(debug_path) = debug_path {
        let target = gdb::GdbStub::new(
            gdb_sender,
            gdb_debug_event,
            gdb_vm_debug_event,
            gdb_hw_breakpoints,
        );
        thread::Builder::new()
            .name("gdb".to_owned())
            .spawn(move || gdb::gdb_thread(target, &debug_path))
            .map_err(Error::GdbThreadSpawn)?;
    }

    Ok(VmmThreadHandle {
        thread_handle: thread,
        #[cfg(feature = "dbus_api")]
        dbus_shutdown_chs,
        http_api_handle,
    })
}

/// Measures the time of the callback, in case it returns `Ok`.
fn measure_ok<T, E, F>(f: F) -> result::Result<(T, Duration), E>
where
    F: FnOnce() -> result::Result<T, E>,
{
    let begin = Instant::now();
    let value = f()?;
    let duration = begin.elapsed();
    Ok((value, duration))
}

#[derive(Clone, Deserialize, Serialize)]
pub struct VmMigrationConfig {
    vm_config: Arc<Mutex<VmConfig>>,
    #[cfg(all(feature = "kvm", target_arch = "x86_64"))]
    common_cpuid: Vec<x86::CpuIdEntry>,
    memory_manager_data: MemoryManagerSnapshotData,
    /// The memory transfer mode the sender uses. The receiver derives its
    /// behavior (e.g., serving page faults for postcopy).
    #[serde(default)]
    memory_mode: MigrationMode,
    #[serde(default = "VmMigrationConfig::default_postcopy_connections")]
    postcopy_connections: NonZeroU32,
}

impl VmMigrationConfig {
    fn default_postcopy_connections() -> NonZeroU32 {
        NonZeroU32::new(1).unwrap()
    }

    pub fn memory_manager_data(&self) -> &MemoryManagerSnapshotData {
        &self.memory_manager_data
    }

    pub fn memory_mode(&self) -> MigrationMode {
        self.memory_mode
    }

    /// Override the memory transfer mode. Used by senders that replay a
    /// persisted config, e.g. an offload daemon restoring a snapshot in
    /// on-demand (postcopy) mode.
    pub fn set_memory_mode(&mut self, memory_mode: MigrationMode) {
        self.memory_mode = memory_mode;
    }

    pub fn set_postcopy_connections(&mut self, connections: NonZeroU32) {
        self.postcopy_connections = connections;
    }
}

#[derive(Debug, Clone)]
pub struct VmmVersionInfo {
    pub build_version: String,
    pub version: String,
}

impl VmmVersionInfo {
    pub fn new(build_version: &str, version: &str) -> Self {
        Self {
            build_version: build_version.to_owned(),
            version: version.to_owned(),
        }
    }
}

pub struct VmmThreadHandle {
    pub thread_handle: thread::JoinHandle<Result<()>>,
    #[cfg(feature = "dbus_api")]
    pub dbus_shutdown_chs: Option<DBusApiShutdownChannels>,
    pub http_api_handle: Option<HttpApiHandle>,
}

/// Models the current ownership and associated state of the VM from the
/// perspective of the VMM.
enum VmOwnership {
    Owned(Vm),
    /// The VM is temporarily owned by an ongoing migration worker.
    ///
    /// We deliberately do not use shared access to the VM to prevent a whole
    /// class of race conditions.
    Migration {
        migration_worker_handle: MigrationWorkerHandle,
        /// Snapshot returned while the VMM cannot inspect the worker-owned VM.
        vm_info_response: VmInfoResponse,
        /// Access to VM state needed during migration.
        device_manager: Weak<Mutex<DeviceManager>>,
    },
    None,
}

impl VmOwnership {
    /// Returns a mutable reference to the underlying VM, if available.
    fn as_mut(&mut self) -> Option<&mut Vm> {
        match self {
            VmOwnership::Owned(vm) => Some(vm),
            _ => None,
        }
    }

    /// Takes the inner VM if it is currently owned.
    fn take_owned_or(&mut self, none_error: VmError) -> result::Result<Vm, VmError> {
        match mem::replace(self, VmOwnership::None) {
            VmOwnership::Owned(vm) => Ok(vm),
            old @ VmOwnership::Migration { .. } => {
                *self = old;
                Err(VmError::VmMigrating)
            }
            VmOwnership::None => Err(none_error),
        }
    }
}

/// Action to take when the guest requests shutdown.
#[derive(Default, Clone, Copy)]
pub enum GuestShutdownAction {
    /// Shut down the VM and exit the VMM.
    #[default]
    ExitVmm,
    /// Shut down the VM while keeping the VMM running.
    ShutdownVm,
}

/// Action to take when the guest requests a reset.
#[derive(Default, Clone, Copy, Debug)]
pub enum GuestResetAction {
    /// Reset the VM.
    #[default]
    ResetVm,
    /// Shut down the VM and exit the VMM.
    ExitVmm,
    /// Shut down the VM while keeping the VMM running.
    ShutdownVm,
}

pub struct Vmm {
    epoll: EpollContext,
    exit_evt: EventFd,
    reset_evt: EventFd,
    guest_exit_evt: EventFd,
    api_evt: EventFd,
    #[cfg(feature = "guest_debug")]
    debug_evt: EventFd,
    #[cfg(feature = "guest_debug")]
    vm_debug_evt: EventFd,
    version: VmmVersionInfo,
    snapshot_metadata: Arc<SnapshotMetadata>,
    vm: VmOwnership,
    vm_config: Option<Arc<Mutex<VmConfig>>>,
    seccomp_action: SeccompAction,
    hypervisor: Arc<dyn hypervisor::Hypervisor>,
    activate_evt: EventFd,
    signals: Option<Handle>,
    threads: Vec<thread::JoinHandle<()>>,
    original_termios_opt: Arc<Mutex<Option<termios>>>,
    console_resize_pipe: Option<Arc<File>>,
    console_info: Option<ConsoleInfo>,
    serial_socket_listener: Option<Arc<LockedUnixListener>>,
    console_socket_listener: Option<Arc<LockedUnixListener>>,
    serial_tcp_listener: Option<Arc<TcpListener>>,
    console_tcp_listener: Option<Arc<TcpListener>>,
    shutdown_action: GuestShutdownAction,
    reset_action: GuestResetAction,
    check_migration_evt: EventFd,
}

/// Time before aborting on the page fault connection.
const FAULT_CONNECTION_ACCEPT_TIMEOUT: Duration = Duration::from_secs(30);

/// Just a wrapper for the data that goes into
/// [`ReceiveMigrationState::Configured`]
struct ReceiveMigrationConfiguredData {
    memory_manager: Arc<Mutex<MemoryManager>>,
    guest_memory: GuestMemory,
    connections: ReceiveAdditionalConnections,
    shared_backing: bool,
    fault_rx: Receiver<SocketStream>,
    /// The memory transfer mode announced by the sender in the received
    /// [`VmMigrationConfig`].
    memory_mode: MigrationMode,
    /// Enable the background thread for faulting all remaining pages.
    background_fetch_pages: bool,
    postcopy_connections: NonZeroU32,
}

/// The receiver's state machine behind the migration protocol.
enum ReceiveMigrationState {
    /// The connection is established and we haven't received any commands yet.
    Established,

    /// We received the start command.
    Started,

    /// We received file descriptors for memory. This can only happen on UNIX domain sockets.
    MemoryFdsReceived(Vec<(u32, File)>),

    /// We received the VM configuration. We keep a direct reference to the guest memory
    /// around to populate it without having to acquire a lock (which we would have to do
    /// when accessing the memory through the memory manager).
    ///
    /// We keep the memory manager around to pass it into the next state. From this point
    /// on, the sender can start sending memory updates.
    Configured(ReceiveMigrationConfiguredData),

    /// Memory is populated and we received the state. The VM is ready to go.
    StateReceived {
        /// The timestamp where the VMM started to receive the final state.
        state_receive_begin: Instant,
    },

    /// The migration is successful.
    Completed,
}

impl ReceiveMigrationState {
    fn variant_name(&self) -> &'static str {
        match self {
            ReceiveMigrationState::Established => "Established",
            ReceiveMigrationState::Started => "Started",
            ReceiveMigrationState::MemoryFdsReceived(_) => "MemoryFdsReceived",
            ReceiveMigrationState::Configured(_) => "Configured",
            ReceiveMigrationState::StateReceived { .. } => "StateReceived",
            ReceiveMigrationState::Completed => "Completed",
        }
    }
}

impl Vmm {
    pub const HANDLED_SIGNALS: [i32; 2] = [SIGTERM, SIGINT];

    fn signal_handler(
        mut signals: Signals,
        original_termios_opt: &Mutex<Option<termios>>,
        exit_evt: &EventFd,
    ) {
        for sig in &Self::HANDLED_SIGNALS {
            unblock_signal(*sig).unwrap();
        }

        for signal in signals.forever() {
            match signal {
                #[expect(clippy::collapsible_match)]
                SIGTERM | SIGINT => {
                    if exit_evt.write(1).is_err() {
                        // Resetting the terminal is usually done as the VMM exits
                        if let Ok(lock) = original_termios_opt.lock() {
                            if let Some(termios) = *lock {
                                // SAFETY: FFI call
                                let _ = unsafe {
                                    tcsetattr(stdout().lock().as_raw_fd(), TCSANOW, &termios)
                                };
                            }
                        } else {
                            warn!("Failed to lock original termios");
                        }

                        process::exit(1);
                    }
                }
                _ => (),
            }
        }
    }

    fn setup_signal_handler(&mut self, landlock_enable: bool) -> Result<()> {
        let signals = Signals::new(Self::HANDLED_SIGNALS);
        match signals {
            Ok(signals) => {
                self.signals = Some(signals.handle());
                let exit_evt = self.exit_evt.try_clone().map_err(Error::EventFdClone)?;
                let original_termios_opt = Arc::clone(&self.original_termios_opt);

                let signal_handler_seccomp_filter =
                    get_seccomp_filter(&self.seccomp_action, Thread::SignalHandler, None)
                        .map_err(Error::CreateSeccompFilter)?;
                self.threads.push(
                    thread::Builder::new()
                        .name("vmm_signal_handler".to_string())
                        .spawn(move || {
                            if !signal_handler_seccomp_filter.is_empty() && let Err(e) = apply_filter(&signal_handler_seccomp_filter)
                                    .map_err(Error::ApplySeccompFilter)
                                {
                                    error!(
                                        "Error applying seccomp filter: {}",
                                        flatten_error_chain_to_string(&e)
                                    );
                                    exit_evt.write(1).ok();
                                    return;
                                }

                            if landlock_enable{
                                match Landlock::new() {
                                    Ok(landlock) => {
                                        let _ = landlock.restrict_self().map_err(Error::ApplyLandlock).map_err(|e| {
                                            error!(
                                                "Error applying Landlock to signal handler thread: {}",
                                                flatten_error_chain_to_string(&e)
                                            );
                                            exit_evt.write(1).ok();
                                        });
                                    }
                                    Err(e) => {
                                        error!(
                                            "Error creating Landlock object: {}",
                                            flatten_error_chain_to_string(&e)
                                        );
                                        exit_evt.write(1).ok();
                                    }
                                }
                            }

                            panic::catch_unwind(AssertUnwindSafe(|| {
                                Vmm::signal_handler(signals, original_termios_opt.as_ref(), &exit_evt);
                            }))
                            .map_err(|_| {
                                error!("vmm signal_handler thread panicked");
                                exit_evt.write(1).ok()
                            })
                            .ok();
                        })
                        .map_err(Error::SignalHandlerSpawn)?,
                );
            }
            Err(e) => error!("Signal not found {e}"),
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn new(
        vmm_version: VmmVersionInfo,
        api_evt: EventFd,
        #[cfg(feature = "guest_debug")] debug_evt: EventFd,
        #[cfg(feature = "guest_debug")] vm_debug_evt: EventFd,
        seccomp_action: SeccompAction,
        hypervisor: Arc<dyn hypervisor::Hypervisor>,
        exit_evt: EventFd,
        shutdown_action: GuestShutdownAction,
        reset_action: GuestResetAction,
    ) -> Result<Self> {
        let mut epoll = EpollContext::new().map_err(Error::Epoll)?;
        let reset_evt = EventFd::new(EFD_NONBLOCK).map_err(Error::EventFdCreate)?;
        let guest_exit_evt = EventFd::new(EFD_NONBLOCK).map_err(Error::EventFdCreate)?;
        let activate_evt = EventFd::new(EFD_NONBLOCK).map_err(Error::EventFdCreate)?;
        let check_migration_evt = EventFd::new(EFD_NONBLOCK).map_err(Error::EventFdCreate)?;

        epoll
            .add_event(&exit_evt, EpollDispatch::Exit)
            .map_err(Error::Epoll)?;

        epoll
            .add_event(&reset_evt, EpollDispatch::Reset)
            .map_err(Error::Epoll)?;

        epoll
            .add_event(&guest_exit_evt, EpollDispatch::GuestExit)
            .map_err(Error::Epoll)?;

        epoll
            .add_event(&activate_evt, EpollDispatch::ActivateVirtioDevices)
            .map_err(Error::Epoll)?;

        epoll
            .add_event(&api_evt, EpollDispatch::Api)
            .map_err(Error::Epoll)?;

        #[cfg(feature = "guest_debug")]
        epoll
            .add_event(&debug_evt, EpollDispatch::Debug)
            .map_err(Error::Epoll)?;

        epoll
            .add_event(&check_migration_evt, EpollDispatch::CheckMigration)
            .map_err(Error::Epoll)?;

        let snapshot_metadata = SnapshotMetadata {
            compat: SnapshotCompat {
                version: vmm_version.version.clone(),
                arch: ARCH.to_owned(),
                hypervisor: hypervisor.hypervisor_type().to_string(),
            },
            info: SnapshotInfo {
                build_version: vmm_version.build_version.clone(),
            },
        };

        Ok(Vmm {
            epoll,
            exit_evt,
            reset_evt,
            guest_exit_evt,
            api_evt,
            #[cfg(feature = "guest_debug")]
            debug_evt,
            #[cfg(feature = "guest_debug")]
            vm_debug_evt,
            version: vmm_version,
            snapshot_metadata: Arc::new(snapshot_metadata),
            vm: VmOwnership::None,
            vm_config: None,
            seccomp_action,
            hypervisor,
            activate_evt,
            signals: None,
            threads: vec![],
            original_termios_opt: Arc::new(Mutex::new(None)),
            console_resize_pipe: None,
            console_info: None,
            serial_socket_listener: None,
            console_socket_listener: None,
            serial_tcp_listener: None,
            console_tcp_listener: None,
            shutdown_action,
            reset_action,
            check_migration_evt,
        })
    }

    /// Try to receive a file descriptor from a socket. Returns the slot number and the file descriptor.
    fn vm_receive_memory_fd(
        socket: &mut SocketStream,
    ) -> result::Result<(u32, File), MigratableError> {
        if let SocketStream::Unix(unix_socket) = socket {
            let mut buf = [0u8; 4];
            let (_, file) = unix_socket
                .recv_with_fd(&mut buf)
                .map_err(MigrationReceiveError::ReceiveMemoryFd)
                .map_err(|e| MigratableError::MigrateReceive(e.into()))?;
            let slot = u32::from_le_bytes(buf);

            file.ok_or(MigrationReceiveError::MissingMemoryFd { slot })
                .map_err(|e| MigratableError::MigrateReceive(e.into()))
                .map(|file| (slot, file))
        } else {
            Err(MigratableError::MigrateReceive(
                MigrationReceiveError::UnsupportedSocketType {
                    socket: format!("{socket:?}"),
                }
                .into(),
            ))
        }
    }

    /// Handle a migration command and advance the protocol state machine.
    ///
    /// **Note**: This function is responsible for consuming any payloads! It also must
    /// _not_ write any response to the socket.
    fn vm_receive_migration_step(
        &mut self,
        socket: &mut SocketStream,
        listener: &ReceiveListener,
        state: ReceiveMigrationState,
        req: &Request,
        receive_data_migration: &mut VmReceiveMigrationData,
    ) -> result::Result<ReceiveMigrationState, MigratableError> {
        use ReceiveMigrationState::*;

        let invalid_command = |state: &'static str, command: Command| {
            Err(MigratableError::MigrateReceive(
                MigrationReceiveError::InvalidCommand { command, state }.into(),
            ))
        };

        let mut configure_vm =
            |socket: &mut SocketStream,
             memory_files: HashMap<u32, File>|
             -> result::Result<ReceiveMigrationConfiguredData, MigratableError> {
                let shared_backing = !memory_files.is_empty();
                let (memory_manager, memory_mode, postcopy_connections) =
                    self.vm_receive_config(req, socket, memory_files, receive_data_migration)?;
                let guest_memory = memory_manager.lock().unwrap().guest_memory();
                // Create the additional-connection receiver even in the single-connection case.
                // At this point the receiver does not know whether the sender will use extra TCP
                // connections. If it does not, no worker connections are accepted and memory
                // requests continue to arrive on the main connection.
                // The accept thread hands the page fault connection back via this channel.
                let (fault_tx, fault_rx) = channel();
                let connections = listener.try_clone().and_then(|l| {
                    ReceiveAdditionalConnections::new(
                        l,
                        guest_memory.clone(),
                        fault_tx,
                        &self.seccomp_action,
                    )
                })?;
                Ok(ReceiveMigrationConfiguredData {
                    memory_manager,
                    guest_memory,
                    connections,
                    shared_backing,
                    fault_rx,
                    memory_mode,
                    background_fetch_pages: receive_data_migration.background_fetch_pages,
                    postcopy_connections,
                })
            };

        let recv_memory_fd = |socket: &mut SocketStream,
                              mut memory_files: Vec<(u32, File)>|
         -> result::Result<Vec<(u32, File)>, MigratableError> {
            let (slot, file) = Self::vm_receive_memory_fd(socket)?;

            memory_files.push((slot, file));
            Ok(memory_files)
        };

        let state_name = state.variant_name();
        match state {
            Established => match req.command() {
                Command::Start => {
                    let migration_protocol_version = req.sender_protocol_version()?;
                    debug!("Using migration protocol {migration_protocol_version}");
                    Ok(Started)
                }
                c => invalid_command(state_name, c),
            },
            Started => match req.command() {
                Command::MemoryFd => recv_memory_fd(socket, Vec::new()).map(MemoryFdsReceived),
                Command::Config => configure_vm(socket, Default::default()).map(Configured),
                c => invalid_command(state_name, c),
            },
            MemoryFdsReceived(memory_files) => match req.command() {
                Command::MemoryFd => recv_memory_fd(socket, memory_files).map(MemoryFdsReceived),
                Command::Config => {
                    configure_vm(socket, HashMap::from_iter(memory_files)).map(Configured)
                }
                c => invalid_command(state_name, c),
            },
            Configured(mut config_data) => match req.command() {
                // Memory commands use the main connection only in the single-connection case.
                // When multiple TCP connections are configured, the worker connections carry
                // all memory commands and the main connection is used only for control traffic.
                Command::Memory => {
                    transport::receive_memory_ranges(&config_data.guest_memory, req, socket)
                    .inspect_err(|_| {
                        // connections.cleanup() already logs all errors that occurred in one of the
                        // threads. Furthermore, this path is only taken in the single-connection case,
                        // thus we do not expect any errors during this cleanup. The warning should
                        // reflect that.
                        if let Err(e) = config_data.connections.cleanup() {
                            warn!(
                                "Unexpected error while cleaning up migration connections after a main-connection memory receive failure: {e}"
                            );
                        }
                    })?;
                    Ok(Configured(config_data))
                }
                Command::State => self.vm_receive_state_command(
                    req,
                    socket,
                    config_data,
                    receive_data_migration.clock_restore_mode,
                ),
                c => invalid_command(state_name, c),
            },
            StateReceived {
                state_receive_begin,
            } => match req.command() {
                Command::CompletePaused => {
                    debug!("Migration (incoming): Receiving final state of a paused VM");
                    Ok(Completed)
                }
                Command::Complete => {
                    let vm = self
                        .vm
                        .as_mut()
                        .expect("VM should have been created by now");
                    let (_, resume_duration) = measure_ok(|| vm.resume())?;
                    debug!(
                        "Migration (incoming): resume:{}ms",
                        resume_duration.as_millis()
                    );
                    // This logs the downtime without the final memory delta, so
                    // it does not reflect the actual downtime. While we could
                    // pass along the timestamp from when the VM was paused,
                    // that would rely on both VM hosts having synchronized
                    // clocks, which we cannot guarantee. For that reason, this
                    // is logged as debug! rather than info!.
                    debug!(
                        "Migration (incoming): Receiving final state and resuming the VM took {}ms",
                        state_receive_begin.elapsed().as_millis()
                    );
                    Ok(Completed)
                }
                c => invalid_command(state_name, c),
            },
            Completed => {
                unreachable!("Performed a step on the finished state machine")
            }
        }
    }

    /// Runs the receiver side of the migration protocol.
    fn vm_receive_migration_protocol(
        &mut self,
        mut listener: ReceiveListener,
        receive_data_migration: &mut VmReceiveMigrationData,
    ) -> result::Result<(), MigratableError> {
        event!("vm", "migration-receive-ready");
        // Accept the connection and get the socket
        let mut socket = listener.accept()?;
        // The sender sends its first request right after connecting. Without
        // a timeout, a peer that stays silent blocks the receiver forever.
        socket
            .set_read_timeout(Some(CONNECTION_SETUP_TIMEOUT))
            .map_err(MigratableError::MigrateSocket)?;

        event!("vm", "migration-receive-starting");
        let mut state = ReceiveMigrationState::Established;

        while !matches!(state, ReceiveMigrationState::Completed) {
            let req = Request::read_from(&mut socket).map_err(|e| {
                let hint = match &e {
                    MigratableError::MigrateSocket(io_error)
                        if io_error.kind() == io::ErrorKind::UnexpectedEof =>
                    {
                        " (sender likely failed)"
                    }
                    _ => "",
                };
                MigratableError::MigrateReceive(
                    MigrationReceiveError::ReadRequest {
                        state: state.variant_name(),
                        hint,
                        source: e,
                    }
                    .into(),
                )
            })?;
            debug!("Command '{:?}' received", req.command());

            if matches!(state, ReceiveMigrationState::Established) {
                // Later requests can take long, e.g. while the memory goes over
                // the additional connections.
                socket
                    .set_read_timeout(None)
                    .map_err(MigratableError::MigrateSocket)?;
            }

            state = self
                .vm_receive_migration_step(
                    &mut socket,
                    &listener,
                    state,
                    &req,
                    receive_data_migration,
                )
                .inspect_err(|_| {
                    if let Err(response_err) = Response::error().write_to(&mut socket) {
                        warn!(
                            "Failed to send migration error response: {}",
                            flatten_error_chain_to_string(&response_err)
                        );
                    }
                })
                .map_err(|source| MigrationReceiveError::HandleCommand {
                    command: req.command(),
                    source,
                })
                .map_err(|e| MigratableError::MigrateReceive(e.into()))?;

            Response::ok()
                .write_to(&mut socket)
                .map_err(|source| MigrationReceiveError::AcknowledgeCommand {
                    command: req.command(),
                    source,
                })
                .map_err(|e| MigratableError::MigrateReceive(e.into()))?;

            // Connection and handshake established
            if matches!(state, ReceiveMigrationState::Started) {
                event!("vm", "migration-receive-started");
            }
        }

        match state {
            ReceiveMigrationState::Completed => Ok(()),
            _ => unreachable!("loop only exits in Completed or Aborted"),
        }
    }

    fn vm_receive_state_command(
        &mut self,
        req: &Request,
        socket: &mut SocketStream,
        mut config_data: ReceiveMigrationConfiguredData,
        clock_restore_mode: hypervisor::SnapshotClockMode,
    ) -> result::Result<ReceiveMigrationState, MigratableError> {
        let state_receive_begin = Instant::now();

        // Serve faults before restore so accesses during restore resolve on demand.
        if matches!(config_data.memory_mode, MigrationMode::Postcopy) {
            let shared_backing = config_data.shared_backing;
            let deadline = Instant::now() + FAULT_CONNECTION_ACCEPT_TIMEOUT;
            let mut fault_streams = Vec::new();
            for _ in 0..config_data.postcopy_connections.get() {
                let fault_stream = config_data
                    .fault_rx
                    .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                    .map_err(|e| {
                        config_data.connections.cleanup().ok();
                        MigratableError::MigrateReceive(
                            PostcopyError::WaitForFaultConnection(e).into(),
                        )
                    })?;
                fault_streams.push(fault_stream);
            }
            let mut mm = config_data.memory_manager.lock().unwrap();
            let saved_regions = mm.memory_range_table(MemoryRangePolicy::Full)?;
            mm.start_postcopy_serving(
                &saved_regions,
                shared_backing,
                config_data.background_fetch_pages,
                fault_streams,
                &self.exit_evt,
            )
            .inspect_err(|_| {
                config_data.connections.cleanup().ok();
            })
            .map_err(PostcopyError::StartServing)
            .map_err(|e| MigratableError::MigrateReceive(e.into()))?;
        }

        // The fault connection is in hand, so stop the accept thread.
        config_data.connections.cleanup()?;

        let (recv_state_dur, restore_vm_dur) =
            self.vm_receive_state(req, socket, config_data.memory_manager, clock_restore_mode)?;
        debug!(
            "Migration (incoming): recv_snapshot:{}ms restore:{}ms",
            recv_state_dur.as_millis(),
            restore_vm_dur.as_millis(),
        );

        Ok(ReceiveMigrationState::StateReceived {
            state_receive_begin,
        })
    }

    fn vm_receive_config<T>(
        &mut self,
        req: &Request,
        socket: &mut T,
        existing_memory_files: HashMap<u32, File>,
        receive_data_migration: &mut VmReceiveMigrationData,
    ) -> result::Result<(Arc<Mutex<MemoryManager>>, MigrationMode, NonZeroU32), MigratableError>
    where
        T: Read,
    {
        let zone_updates = &receive_data_migration.zone_updates;

        // Read in config data along with memory manager data
        let mut data: Vec<u8> = Vec::new();
        data.resize_with(req.length() as usize, Default::default);
        socket
            .read_exact(&mut data)
            .map_err(MigratableError::MigrateSocket)?;

        let vm_migration_config: VmMigrationConfig = serde_json::from_slice(&data)
            .map_err(MigrationReceiveError::DeserializeConfig)
            .map_err(|e| MigratableError::MigrateReceive(e.into()))?;

        vm_migration_config
            .vm_config
            .lock()
            .unwrap()
            .validate_vm_type()
            .map_err(|e| MigratableError::MigrateReceive(e.into()))?;
        #[cfg(feature = "pkvm")]
        if vm_migration_config
            .vm_config
            .lock()
            .unwrap()
            .is_pkvm_enabled()
        {
            return Err(MigratableError::MigrateReceive(
                MigrationReceiveError::Pkvm.into(),
            ));
        }

        {
            let mut vm_config = vm_migration_config.vm_config.lock().unwrap();

            // Device paths are invalid on the target host.
            vm_config
                .devices
                .iter_mut()
                .for_each(|device| device.path = None);
            vm_config
                .update_fds(mem::take(&mut receive_data_migration.external_fds))
                .map_err(|e| MigratableError::MigrateReceive(e.into()))?;
        }

        let mode = vm_migration_config.memory_mode();
        let postcopy_connections = vm_migration_config.postcopy_connections;
        if postcopy_connections.get() > transport::MAX_MIGRATION_CONNECTIONS {
            return Err(MigratableError::MigrateReceive(
                PostcopyError::TooManyFaultConnections(transport::MAX_MIGRATION_CONNECTIONS).into(),
            ));
        }

        // Eager prefault populates memory before UFFD is registered, so those
        // pages never fault and are never served. Reject postcopy+prefault
        // rather than serve stale data.
        if matches!(mode, MigrationMode::Postcopy) {
            let vm_config = vm_migration_config.vm_config.lock().unwrap();
            vm_config
                .check_postcopy_incompatible_device()
                .map_err(|e| MigratableError::MigrateReceive(e.into()))?;
            let memory = &vm_config.memory;
            let prefault_enabled = memory.prefault || memory.zones.iter().any(|zone| zone.prefault);
            if prefault_enabled {
                return Err(MigratableError::MigrateReceive(
                    PostcopyError::IncompatibleWithPrefault.into(),
                ));
            }
        }

        #[cfg(all(feature = "kvm", target_arch = "x86_64"))]
        self.vm_check_cpuid_compatibility(
            &vm_migration_config.vm_config,
            &vm_migration_config.common_cpuid,
        )?;

        update_memory_zones(zone_updates, &vm_migration_config.vm_config)
            .map_err(VmSetupError::UpdateMemoryZones)
            .map_err(|e| MigratableError::MigrateReceive(e.into()))?;

        let config = Arc::clone(&vm_migration_config.vm_config);
        self.vm_config = Some(vm_migration_config.vm_config);

        // Console setup
        {
            config
                .lock()
                .unwrap()
                .update_console_outputs(
                    receive_data_migration.serial.as_ref(),
                    receive_data_migration.console.as_ref(),
                )
                .map_err(VmSetupError::UpdateConsoleOutputs)
                .map_err(|e| MigratableError::MigrateReceive(e.into()))?;

            self.console_info = Some(
                pre_create_console_devices(self)
                    .map_err(VmSetupError::CreateConsoleDevices)
                    .map_err(|e| MigratableError::MigrateReceive(e.into()))?,
            );
        }

        let mut vm_config = config.lock().unwrap();

        if vm_config.landlock_enable {
            apply_landlock(&mut vm_config)
                .map_err(VmSetupError::ApplyLandlock)
                .map_err(|e| MigratableError::MigrateReceive(e.into()))?;
        }

        let vm = Vm::create_hypervisor_vm(self.hypervisor.as_ref(), (&*vm_config).into()).map_err(
            |e| MigratableError::MigrateReceive(VmSetupError::CreateHypervisorVm(e).into()),
        )?;

        #[cfg(all(feature = "kvm", target_arch = "x86_64"))]
        if vm_config.max_apic_id() > arch::x86_64::MAX_SUPPORTED_CPUS_LEGACY {
            vm.enable_x2apic_api().unwrap();
        }

        let phys_bits = vm::physical_bits(self.hypervisor.as_ref(), vm_config.cpus.max_phys_bits);

        let memory_manager = MemoryManager::new(
            vm,
            &vm_config.memory.clone(),
            None,
            phys_bits,
            #[cfg(feature = "sev_snp")]
            vm_config.is_sev_snp_enabled(),
            Some(&vm_migration_config.memory_manager_data),
            None,
            existing_memory_files,
        )
        .map_err(VmSetupError::CreateMemoryManager)
        .map_err(|e| MigratableError::MigrateReceive(e.into()))?;

        Ok((memory_manager, mode, postcopy_connections))
    }

    /// Receives the final VM state (devices, vCPUs) and restores the VM.
    ///
    /// Measures the time for each step.
    fn vm_receive_state<T>(
        &mut self,
        req: &Request,
        socket: &mut T,
        mm: Arc<Mutex<MemoryManager>>,
        clock_restore_mode: hypervisor::SnapshotClockMode,
    ) -> result::Result<
        (
            Duration, /* state receive + deserialize */
            Duration, /* restoring */
        ),
        MigratableError,
    >
    where
        T: Read,
    {
        let (snapshot, receive_duration): (Snapshot, Duration) = measure_ok(|| {
            let mut data: Vec<u8> = Vec::new();
            data.resize_with(req.length() as usize, Default::default);
            socket
                .read_exact(&mut data)
                .map_err(MigratableError::MigrateSocket)?;
            serde_json::from_slice(&data)
                .map_err(MigrationReceiveError::DeserializeSnapshot)
                .map_err(|e| MigratableError::MigrateReceive(e.into()))
        })?;
        check_vm_state_origin(
            get_vm_snapshot(&snapshot)?.metadata.as_ref(),
            &self.snapshot_metadata,
        )?;

        if let Some(memory_snapshot) = snapshot.snapshots.get(MEMORY_MANAGER_SNAPSHOT_ID) {
            mm.lock().unwrap().restore_state(memory_snapshot)?;
        }

        let exit_evt = self
            .exit_evt
            .try_clone()
            .map_err(VmSetupError::CloneExitEvent)
            .map_err(|e| MigratableError::MigrateReceive(e.into()))?;
        let reset_evt = self
            .reset_evt
            .try_clone()
            .map_err(VmSetupError::CloneResetEvent)
            .map_err(|e| MigratableError::MigrateReceive(e.into()))?;
        let guest_exit_evt = self
            .guest_exit_evt
            .try_clone()
            .map_err(VmSetupError::CloneGuestExitEvent)
            .map_err(|e| MigratableError::MigrateReceive(e.into()))?;
        #[cfg(feature = "guest_debug")]
        let debug_evt = self
            .vm_debug_evt
            .try_clone()
            .map_err(VmSetupError::CloneDebugEvent)
            .map_err(|e| MigratableError::MigrateReceive(e.into()))?;
        let activate_evt = self
            .activate_evt
            .try_clone()
            .map_err(VmSetupError::CloneActivateEvent)
            .map_err(|e| MigratableError::MigrateReceive(e.into()))?;

        let (vm, restore_duration) = measure_ok(|| {
            #[cfg(not(target_arch = "riscv64"))]
            let timestamp = Instant::now();
            let hypervisor_vm = Arc::clone(&mm.lock().unwrap().vm);

            let mut vm = Vm::new_from_memory_manager(
                self.vm_config.clone().unwrap(),
                mm,
                hypervisor_vm,
                exit_evt,
                reset_evt,
                guest_exit_evt,
                #[cfg(feature = "guest_debug")]
                debug_evt,
                &self.seccomp_action,
                Arc::clone(&self.hypervisor),
                activate_evt,
                #[cfg(not(target_arch = "riscv64"))]
                timestamp,
                self.console_info.clone(),
                self.console_resize_pipe.clone(),
                Arc::clone(&self.original_termios_opt),
                Arc::clone(&self.snapshot_metadata),
                Some(&snapshot),
                #[cfg(feature = "igvm")]
                None,
            )
            .map_err(VmSetupError::CreateVm)
            .map_err(|e| MigratableError::MigrateReceive(e.into()))?;

            // Create VM
            vm.restore(&snapshot, clock_restore_mode)
                .map_err(VmSetupError::RestoreVm)
                .map_err(|e| MigratableError::MigrateReceive(e.into()))?;

            Ok(vm)
        })?;

        self.vm = VmOwnership::Owned(vm);

        Ok((receive_duration, restore_duration))
    }

    /// Performs the initial memory transmission (iteration zero) plus a
    /// variable number of memory iterations with the goal to eventually migrate
    /// the VM in a reasonably small downtime.
    ///
    /// This returns as soon as the precopy migration indicates it is converged
    /// (e.g., reasonably small downtime) is reached.
    fn do_memory_iterations(
        vm: &mut Vm,
        socket: &mut SocketStream,
        ctx: &mut MemoryMigrationContext,
        is_converged: impl Fn(&MemoryMigrationContext) -> result::Result<bool, MigratableError>,
        mem_send: &mut SendAdditionalConnections,
        cancel_migration: &AtomicBool,
    ) -> result::Result<MemoryRangeTable /* remaining */, MigratableError> {
        loop {
            let iteration_begin = Instant::now();

            let iteration_table = if ctx.iteration == 0 {
                vm.memory_range_table(MemoryRangePolicy::Sparse)?
            } else {
                // TODO do this in a thread #7816
                vm.dirty_log()?
            };

            ctx.update_metrics_before_transfer(iteration_begin, &iteration_table);
            if is_converged(ctx)? {
                debug!("Precopy converged: {ctx}");
                break Ok(iteration_table);
            }

            // Send the current dirty pages
            let transfer_begin = Instant::now();
            mem_send.send_memory(iteration_table, socket, cancel_migration)?;
            let transfer_duration = transfer_begin.elapsed();
            ctx.update_metrics_after_transfer(transfer_begin, transfer_duration);

            // Log progress of the current iteration
            debug!("Precopy: {ctx}");

            // Enables management software (e.g., libvirt) to easily track forward progress.
            event!(
                "vm",
                "migration-memory-iteration",
                "id",
                ctx.iteration.to_string()
            );

            // Increment iteration last: This way we ensure that the logging
            // above matches the actual iteration.
            ctx.iteration += 1;
        }
    }

    /// Checks whether the precopy memory migration has converged and it is safe
    /// to proceed to the final (paused) memory iteration.
    ///
    /// Once this returns, the VM is expected to stop as soon as possible.
    ///
    /// Convergence is reached when any of the following criteria is met:
    ///
    /// 1. **No dirty pages remain** – the current iteration would transfer zero
    ///    bytes.
    /// 2. **Downtime budget is met** – the estimated downtime for the final
    ///    (paused) iteration is within the caller-specified
    ///    [`VmSendMigrationData::downtime`] budget.
    /// 3. **Timeout** – the precopy phase has been running for at least
    ///    [`VmSendMigrationData::timeout`]. The outcome depends on
    ///    [`VmSendMigrationData::timeout_strategy`]:
    ///    - [`TimeoutStrategy::Cancel`] – returns
    ///    - [`TimeoutStrategy::Ignore`] – the migration completes despite not
    ///      meeting the downtime budget.
    ///      [`MigratableError::MigrateSend`] so the caller can abort the
    ///      migration cleanly.
    ///
    /// # Returns
    ///
    /// * `Ok(true)` – convergence criterion met; the caller should stop precopy
    ///   iterations.
    /// * `Ok(false)` – not yet converged; the caller should run another
    ///   dirty-page iteration.
    /// * `Err(_)` – the timeout was reached and [`TimeoutStrategy::Cancel`]
    ///   is in effect.
    fn is_precopy_converged(
        ctx: &MemoryMigrationContext,
        send_data_migration: &VmSendMigrationData,
    ) -> result::Result<bool, MigratableError> {
        if ctx.current_iteration_total_bytes == 0 {
            debug!("Precopy: No more memory to transfer");
            return Ok(true);
        }

        // We currently ignore the time required to transfer the final
        // VM state (device state and vCPUs) and the time needed on the
        // receiver to create the VM and initialize its data structures
        // before execution can resume.
        //
        // Manual testing showed that migrating an idle VM on a modern
        // AMD CPU (CHV release build) adds ~5 ms of overhead when
        // scaling from 1 to 200 vCPUs. Given this small cost, we
        // deliberately avoid additional heuristics to estimate the
        // downtime more precisely - for now. Instead, we approximate
        // the downtime just by the transfer time of the final memory
        // delta.
        if let Some(memory_downtime) = ctx.estimated_downtime
            && memory_downtime <= send_data_migration.downtime()
        {
            debug!(
                "Precopy: Target downtime can be met: {}ms <= {}ms",
                memory_downtime.as_millis(),
                send_data_migration.downtime().as_millis()
            );
            return Ok(true);
        }

        // We check the beginning of the precopy migration and not the overall migration, and
        // this is fine: precopy takes the longest and the earlier steps are negligible.
        if ctx.migration_begin.elapsed() >= send_data_migration.timeout() {
            return match send_data_migration.timeout_strategy {
                TimeoutStrategy::Cancel => Err(MigratableError::MigrateSend(
                    MigrationSendError::PrecopyTimeout(send_data_migration.timeout()).into(),
                )),
                TimeoutStrategy::Ignore => {
                    info!(
                        "Precopy: Pausing VM, ignoring target downtime ({}ms) due to timeout ({}s): Estimated downtime: {}ms",
                        send_data_migration.downtime().as_millis(),
                        send_data_migration.timeout().as_secs(),
                        ctx.estimated_downtime
                            .unwrap_or(Duration::from_secs(0))
                            .as_millis()
                    );
                    Ok(true)
                }
            };
        }

        Ok(false)
    }

    /// Performs precopy memory migration including multiple iterations.
    ///
    /// This includes:
    /// - initial memory - VM is running
    /// - multiple memory delta transmissions - VM is running
    /// - final memory iteration - VM is paused
    ///
    /// Stores the [finalized] [`MemoryMigrationContext`] in the provided
    /// [`OngoingMigrationContext`].
    ///
    /// [finalized]: MemoryMigrationContext::finalize
    fn do_memory_migration(
        vm: &mut Vm,
        socket: &mut SocketStream,
        send_data_migration: &VmSendMigrationData,
        mem_send: &mut SendAdditionalConnections,
        ctx: &mut OngoingMigrationContext,
        cancel_migration: &AtomicBool,
    ) -> result::Result<(), MigratableError> {
        let mut mem_ctx = MemoryMigrationContext::new();

        vm.start_dirty_log()?;
        let remaining = Self::do_memory_iterations(
            vm,
            socket,
            &mut mem_ctx,
            // We bind send_data_migration to the callback
            |ctx| Self::is_precopy_converged(ctx, send_data_migration),
            mem_send,
            cancel_migration,
        )?;
        let downtime_begin = Instant::now();
        if vm.get_state() != VmState::Paused {
            vm.pause()?;
        }

        // Send last batch of dirty pages: final iteration
        {
            let iteration_begin = Instant::now();

            let final_dirty_log = vm.dirty_log()?;
            let final_table = remaining.merge(final_dirty_log);

            mem_ctx.update_metrics_before_transfer(iteration_begin, &final_table);
            let transfer_begin = Instant::now();
            mem_send.send_memory(final_table, socket, cancel_migration)?;
            let transfer_duration = transfer_begin.elapsed();
            mem_ctx.update_metrics_after_transfer(transfer_begin, transfer_duration);
            mem_ctx.iteration += 1;
        }
        mem_ctx.finalize();
        info!("Precopy complete: {mem_ctx}");
        ctx.set_vm_paused(downtime_begin, mem_ctx)
            .expect("migration context should transition to VmPaused after memory migration");

        Ok(())
    }

    /// Performs a migration.
    ///
    /// Runs after-migration cleanup only on success. Callers must handle failed
    /// migrations.
    fn send_migration(
        vm: &mut Vm,
        send_data_migration: &VmSendMigrationData,
        initial_vm_state: VmState,
        seccomp_filters: &MigrationSeccompFilters,
        vm_moved_to_destination: &mut bool,
        cancel_migration: &Arc<AtomicBool>,
    ) -> result::Result<(), MigratableError> {
        // State machine that is updated with more context as we progress.
        let mut ctx = OngoingMigrationContext::new();

        let memory_mode = send_data_migration.effective_memory_mode();

        // Set up the socket connection
        let mut socket = transport::connect_and_setup_socket(
            &send_data_migration.destination_url,
            send_data_migration.tls_dir.as_deref(),
        )?;

        // Start the migration
        transport::send_request_expect_ok(&mut socket, Request::start())?;

        // Connection and handshake established
        event!("vm", "migration-started");

        debug!("Using migration protocol {CURRENT_PROTOCOL_VERSION}");

        // Send config
        let vm_config = vm.get_config();
        #[cfg(all(feature = "kvm", target_arch = "x86_64"))]
        let common_cpuid = { vm.cpu_manager().lock().unwrap().common_cpuid() };

        // Send memory FDs
        match (&mut socket, memory_mode) {
            (SocketStream::Unix(unix_socket), MigrationMode::MemFDs) => {
                vm.send_memory_fds(unix_socket)?;
            }
            (_, MigrationMode::MemFDs) => {
                return Err(MigratableError::MigrateSend(
                    MigrationSendError::MemoryFdsWithoutUnixSocket.into(),
                ));
            }
            (_, _) => (),
        }

        let postcopy_connections = if matches!(memory_mode, MigrationMode::Postcopy) {
            send_data_migration.connections
        } else {
            VmMigrationConfig::default_postcopy_connections()
        };
        let vm_migration_config = VmMigrationConfig {
            vm_config,
            #[cfg(all(feature = "kvm", target_arch = "x86_64"))]
            common_cpuid,
            memory_manager_data: vm.memory_manager_data(),
            memory_mode,
            postcopy_connections,
        };
        transport::send_config(&mut socket, &vm_migration_config)?;

        // Let every Migratable object know about the migration being started
        // unless the source VM must be preserved.
        if !send_data_migration.preserve_source {
            vm.notify_started_migration()?;
        }

        // For postcopy, serve faults before sending State so the destination
        // can fault pages in during restore.
        let postcopy_handles = if matches!(memory_mode, MigrationMode::Postcopy) {
            let mut handles = Vec::with_capacity(send_data_migration.connections.get() as usize);
            for _ in 0..send_data_migration.connections.get() {
                let fault_stream = transport::open_fault_connection(
                    &send_data_migration.destination_url,
                    send_data_migration.tls_dir.as_deref(),
                )?;
                let guest_memory = vm.guest_memory();

                let seccomp_filters_clone = seccomp_filters.clone();
                let handle = thread::Builder::new()
                    .name("migrate-send-postcopy".to_owned())
                    .spawn(move || {
                        Self::serve_postcopy(
                            &seccomp_filters_clone.postcopy_server,
                            fault_stream,
                            guest_memory,
                        )
                    })
                    .map_err(PostcopyError::SpawnServeThread)
                    .map_err(|e| MigratableError::MigrateSend(e.into()))?;
                handles.push(handle);
            }
            Some(handles)
        } else {
            None
        };

        // Memory transfer
        match (memory_mode, &mut socket) {
            (
                MigrationMode::Precopy,
                SocketStream::Unix(_) | SocketStream::Tcp(_) | SocketStream::Tls(_),
            ) => {
                let mut mem_send = SendAdditionalConnections::new(
                    &send_data_migration.destination_url,
                    send_data_migration.connections,
                    send_data_migration.tls_dir.as_deref(),
                    &vm.guest_memory(),
                    &seccomp_filters.tcp_worker,
                    cancel_migration,
                )?;

                Self::do_memory_migration(
                    vm,
                    &mut socket,
                    send_data_migration,
                    &mut mem_send,
                    &mut ctx,
                    cancel_migration,
                )
                .inspect_err(|_| {
                    if let Err(e) = mem_send.cleanup_workers() {
                        let msg = flatten_error_chain_to_string(&e);
                        warn!("Error cleaning up migration connections: {msg}");
                    }
                })?;

                mem_send.cleanup_workers()?;
            }
            // No need for precopy: just pause VM
            (MigrationMode::MemFDs, SocketStream::Unix(_)) | (MigrationMode::Postcopy, _) => {
                let downtime_begin = Instant::now();
                if vm.get_state() != VmState::Paused {
                    vm.pause()?;
                }
                ctx.set_vm_paused(
                    downtime_begin,
                    // No memory was transferred
                    MemoryMigrationContext::empty_finalized(),
                )
                .expect(
                    "migration context should transition to VmPaused for memfds/postcopy migration",
                );
            }
            (mode, socket) => {
                return Err(MigratableError::MigrateSend(
                    MigrationSendError::UnexpectedMemoryTransfer {
                        socket: format!("{socket:?}"),
                        mode,
                    }
                    .into(),
                ));
            }
        }

        // Final cancellation check before releasing disk locks
        if cancel_migration.load(Ordering::Acquire) {
            return Err(MigratableError::Cancelled);
        }

        // We release the locks early to enable locking them on the destination host.
        // The VM is already stopped.
        // Keep the locks held if the source VM must be preserved.
        if !send_data_migration.preserve_source {
            vm.release_disk_locks()
                .map_err(|e| MigratableError::UnlockError(e.into()))?;
        }

        let (vm_snapshot, snapshot_duration) = measure_ok(|| {
            // Capture snapshot. This may have side effects, e.g. vhost-user backend inflight drain
            let snapshot = vm.snapshot()?;

            // One final memory iteration to handle side effects from snapshot.
            if matches!(memory_mode, MigrationMode::Precopy) {
                let memory_ranges = vm.dirty_log()?;
                transport::send_memory_ranges(
                    &vm.guest_memory(),
                    &memory_ranges,
                    &mut socket,
                    // Cancellation impossible at this point
                    &AtomicBool::new(false),
                )?;
            }
            Ok(snapshot)
        })?;

        let (_, send_snapshot_duration) =
            measure_ok(|| transport::send_state(&mut socket, &vm_snapshot))?;

        // Complete the migration.
        // When this returns, we know the VM was resumed (if it was running
        // before the migration) and that the receiving VMM acquired disk
        // locks again.
        let complete_req = if initial_vm_state == VmState::Running {
            Request::complete()
        } else {
            Request::complete_paused()
        };
        // The destination may already run the VM once it got this request.
        // Giving up would resume the source as well, so wait for the answer.
        // This needs a more careful investigation, see #9208.
        socket
            .set_read_timeout(None)
            .map_err(MigratableError::MigrateSocket)?;
        let (_, complete_duration) = measure_ok(|| {
            // We might lose an ACK, but this is preferable to an inconsistent
            // source VM or both VMs running. This is a known postcopy tradeoff.
            *vm_moved_to_destination = true;
            transport::send_request_expect_ok(&mut socket, complete_req)
        })?;

        let ctx = ctx
            .finalize(snapshot_duration, send_snapshot_duration, complete_duration)
            .expect("migration context should finalize after memory migration completed");

        info!(
            "Migration completed after {:.1}s with a downtime of {}ms (goal was {}ms)",
            ctx.migration_dur.as_secs_f32(),
            ctx.downtime_ctx.effective_downtime.as_millis(),
            send_data_migration.downtime().as_millis()
        );
        debug!("Downtime breakdown: {}", ctx.downtime_ctx);

        // Stop logging dirty pages
        if matches!(memory_mode, MigrationMode::Precopy) {
            vm.stop_dirty_log()?;
        }

        // Wait for the serve threads to drain every page
        if let Some(handles) = postcopy_handles {
            let mut result = Ok(());
            for handle in handles {
                let thread_result = match handle.join() {
                    Ok(thread_result) => thread_result,
                    Err(_) => Err(MigratableError::MigrateSend(
                        PostcopyError::ServeThreadPanicked.into(),
                    )),
                };
                if result.is_ok() {
                    result = thread_result;
                }
            }
            result?;
            // Signal that postcopy has drained every page to the destination.
            event!("vm", "postcopy-migration-completed");
        }

        // Let every Migratable object know about the migration being complete
        // unless the source VM must be preserved.
        if send_data_migration.preserve_source {
            Ok(())
        } else {
            vm.notify_completed_migration()
        }
    }

    /// Serve `Command::PageFault` requests from local guest memory on the fault
    /// connection until the destination closes it. Runs on its own thread.
    #[expect(
        clippy::needless_pass_by_value,
        reason = "runs on a dedicated thread and must own its arguments"
    )]
    fn serve_postcopy(
        seccomp_filter: &BpfProgram,
        mut socket: SocketStream,
        guest_memory: GuestMemory,
    ) -> result::Result<(), MigratableError> {
        // Apply the dedicated seccomp filter for this thread. It is empty when
        // seccomp is disabled (SeccompAction::Allow), in which case there is
        // nothing to apply.
        if !seccomp_filter.is_empty() {
            apply_filter(seccomp_filter)
                .map_err(PostcopyError::ApplySeccompFilter)
                .map_err(|e| MigratableError::MigrateSend(e.into()))?;
        }

        let mut buf: Vec<u8> = Vec::new();
        info!("Postcopy: source entering PageFault serve loop");

        loop {
            let req = match Request::read_from(&mut socket) {
                Ok(r) => r,
                Err(MigratableError::MigrateSocket(e))
                    if matches!(
                        e.kind(),
                        io::ErrorKind::UnexpectedEof | io::ErrorKind::BrokenPipe
                    ) =>
                {
                    info!("Postcopy: destination closed the fault connection — drain complete");
                    return Ok(());
                }
                Err(e) => return Err(e),
            };

            match req.command() {
                Command::PageFault => {
                    let range = MemoryRange::read_from(&mut socket)?;
                    let len = range.length as usize;
                    const MAX_PAGE: usize = 1 << 30; // 1 GiB
                    if len == 0 || len > MAX_PAGE {
                        return Err(MigratableError::MigrateSend(
                            PostcopyError::InvalidPageLength(len).into(),
                        ));
                    }
                    buf.resize(len, 0);
                    let mem = guest_memory.memory();
                    mem.read_slice(&mut buf[..len], GuestAddress(range.gpa))
                        .map_err(|source| PostcopyError::ReadPage {
                            gpa: range.gpa,
                            length: range.length,
                            source,
                        })
                        .map_err(|e| MigratableError::MigrateSend(e.into()))?;
                    Response::new(Status::Ok, range.length).write_to(&mut socket)?;
                    socket
                        .write_all(&buf[..len])
                        .map_err(MigratableError::MigrateSocket)?;
                }
                c => {
                    return Err(MigratableError::MigrateSend(
                        PostcopyError::UnexpectedCommand(c).into(),
                    ));
                }
            }
        }
    }

    #[cfg(all(feature = "kvm", target_arch = "x86_64"))]
    fn vm_check_cpuid_compatibility(
        &self,
        src_vm_config: &Arc<Mutex<VmConfig>>,
        src_vm_cpuid: &[x86::CpuIdEntry],
    ) -> result::Result<(), MigratableError> {
        // We check the `CPUID` compatibility of between the source vm and destination, which is
        // mostly about feature compatibility.
        let (dest_cpuid, nested) = {
            let vm_config = &src_vm_config.lock().unwrap();
            let nested = vm_config.cpus.nested;

            if vm_config.cpus.features.amx {
                // Need to enable AMX tile state components before generating common cpuid
                // as this affects what Hypervisor::get_supported_cpuid returns.
                self.hypervisor
                    .enable_amx_state_components()
                    .map_err(|e| MigratableError::MigrateReceive(e.into()))?;
            }

            let phys_bits =
                vm::physical_bits(self.hypervisor.as_ref(), vm_config.cpus.max_phys_bits);

            (
                arch::generate_common_cpuid(
                    self.hypervisor.as_ref(),
                    &arch::CpuidConfig {
                        phys_bits,
                        kvm_hyperv: vm_config.cpus.kvm_hyperv,
                        kvm_hint_realtime: vm_config.cpus.kvm_hint_realtime,
                        amx: vm_config.cpus.features.amx,
                        nested: vm_config.cpus.nested,
                        cpuid_overrides: vm_config.cpus.cpuid_overrides.clone(),
                    },
                    None,
                )
                .map_err(VmSetupError::GenerateCommonCpuid)
                .map_err(|e| MigratableError::MigrateReceive(e.into()))?,
                nested,
            )
        };
        arch::CpuidFeatureEntry::check_cpuid_compatibility(src_vm_cpuid, &dest_cpuid, nested)
            .map_err(VmSetupError::CheckCpuidCompatibility)
            .map_err(|e| MigratableError::MigrateReceive(e.into()))
    }

    fn vm_restore(
        &mut self,
        source_url: &str,
        vm_config: Arc<Mutex<VmConfig>>,
        prefault: bool,
        memory_restore_mode: MemoryRestoreMode,
        clock_restore_mode: hypervisor::SnapshotClockMode,
        num_ondemand_handlers: Option<NonZeroU32>,
    ) -> result::Result<(), VmError> {
        match &self.vm {
            VmOwnership::Owned(_) => Err(VmError::VmAlreadyCreated),
            VmOwnership::Migration { .. } => Err(VmError::VmMigrating),
            VmOwnership::None => {
                let snapshot = recv_vm_state(source_url).map_err(VmError::Restore)?;
                let vm_snapshot = get_vm_snapshot(&snapshot).map_err(VmError::Restore)?;
                check_vm_state_origin(vm_snapshot.metadata.as_ref(), &self.snapshot_metadata)
                    .map_err(VmError::Restore)?;

                #[cfg(all(feature = "kvm", target_arch = "x86_64"))]
                self.vm_check_cpuid_compatibility(&vm_config, &vm_snapshot.common_cpuid)
                    .map_err(VmError::Restore)?;

                self.vm_config = Some(Arc::clone(&vm_config));

                // Always re-populate the 'console_info' based on the new 'vm_config'
                self.console_info =
                    Some(pre_create_console_devices(self).map_err(VmError::CreateConsoleDevices)?);

                let exit_evt = self.exit_evt.try_clone().map_err(VmError::EventFdClone)?;
                let reset_evt = self.reset_evt.try_clone().map_err(VmError::EventFdClone)?;
                let guest_exit_evt = self
                    .guest_exit_evt
                    .try_clone()
                    .map_err(VmError::EventFdClone)?;
                #[cfg(feature = "guest_debug")]
                let debug_evt = self
                    .vm_debug_evt
                    .try_clone()
                    .map_err(VmError::EventFdClone)?;
                let activate_evt = self
                    .activate_evt
                    .try_clone()
                    .map_err(VmError::EventFdClone)?;

                let mut vm = Vm::new(
                    vm_config,
                    exit_evt,
                    reset_evt,
                    guest_exit_evt,
                    #[cfg(feature = "guest_debug")]
                    debug_evt,
                    &self.seccomp_action,
                    Arc::clone(&self.hypervisor),
                    activate_evt,
                    self.console_info.clone(),
                    self.console_resize_pipe.clone(),
                    Arc::clone(&self.original_termios_opt),
                    Arc::clone(&self.snapshot_metadata),
                    Some(&snapshot),
                    Some(source_url),
                    Some(prefault),
                    Some(memory_restore_mode),
                    num_ondemand_handlers,
                )?;

                {
                    let mut config = self.vm_config.as_ref().unwrap().lock().unwrap();
                    if config.landlock_enable {
                        apply_landlock(&mut config).map_err(VmError::ApplyLandlock)?;
                    }
                }

                // Now we can restore the rest of the VM.
                // PANIC: won't panic, we just checked that the VM is there.
                vm.restore(&snapshot, clock_restore_mode)?;
                self.vm = VmOwnership::Owned(vm);
                Ok(())
            }
        }
    }

    /// Handles the outcome of the migration worker thread.
    fn check_migration(&mut self) {
        #[expect(clippy::panic, reason = "only called during a migration")]
        let VmOwnership::Migration {
            migration_worker_handle,
            ..
        } = mem::replace(&mut self.vm, VmOwnership::None)
        else {
            panic!("Should only be called after a migration was started");
        };
        let MigrationWorkerResult {
            vm,
            migration_result: migration_res,
            initial_vm_state,
            config,
            vm_moved_to_destination,
        } = migration_worker_handle.join();

        let mut try_resume_vm_after_failed_migration = |mut vm: Vm| {
            if let Err(e) = vm.notify_failed_migration() {
                warn!(
                    "Failed to notify VM's components the migration was aborted: {}",
                    flatten_error_chain_to_string(&e)
                );
            }

            // A late failure may leave the VM paused.
            if initial_vm_state == VmState::Running && vm.get_state() == VmState::Paused {
                match vm.resume() {
                    Ok(_) => {
                        info!("Resumed VM successfully after failed migration");
                    }
                    Err(e) => {
                        error!(
                            "Failed resuming VM after failed migration: {}",
                            flatten_error_chain_to_string(&e)
                        );
                        self.exit_evt.write(1).unwrap();
                    }
                }
            }

            // Ensure full VM performance. The operation is idempotent.
            let _ = vm.stop_dirty_log().inspect_err(|e| {
                warn!(
                    "Failed stopping dirty log after resuming VM: {} - VM performance might be degraded",
                    flatten_error_chain_to_string(e)
                );
            });

            self.vm = VmOwnership::Owned(vm);
        };

        match migration_res {
            Ok(()) if config.preserve_source => {
                // Give the source VM back to the VMM.
                self.vm = VmOwnership::Owned(vm);
            }
            Ok(()) => {
                self.vm = VmOwnership::None;
                let mut vm = vm;

                // Since the VMM explicitly no longer owns the VM, the exit
                // event won't call the shutdown path automatically.
                vm.shutdown();

                if let Err(e) = self.exit_evt.write(1) {
                    error!("Failed exiting the VMM after migration: {e}");
                }
            }
            Err(MigratableError::Cancelled) => {
                warn!("Migration cancelled");
                try_resume_vm_after_failed_migration(vm);
            }
            Err(e) => {
                error!("Migration failed: {}", flatten_error_chain_to_string(&e));

                if matches!(config.memory_mode, MigrationMode::Postcopy) && vm_moved_to_destination
                {
                    warn!(
                        "Postcopy migration failed after the VM was already moved to the new location: recovery impossible"
                    );
                    self.vm = VmOwnership::None;
                    let mut vm = vm;
                    vm.shutdown();
                } else {
                    try_resume_vm_after_failed_migration(vm);
                }
            }
        }
    }

    fn control_loop(
        &mut self,
        api_receiver: &Receiver<ApiRequest>,
        #[cfg(feature = "guest_debug")] gdb_receiver: &Receiver<gdb::GdbRequest>,
    ) -> Result<()> {
        const EPOLL_EVENTS_LEN: usize = 100;

        let mut events = vec![epoll::Event::new(epoll::Events::empty(), 0); EPOLL_EVENTS_LEN];
        let epoll_fd = self.epoll.as_raw_fd();

        'outer: loop {
            let num_events = match epoll::wait(epoll_fd, -1, &mut events[..]) {
                Ok(res) => res,
                Err(e) => {
                    if e.kind() == io::ErrorKind::Interrupted {
                        // It's well defined from the epoll_wait() syscall
                        // documentation that the epoll loop can be interrupted
                        // before any of the requested events occurred or the
                        // timeout expired. In both those cases, epoll_wait()
                        // returns an error of type EINTR, but this should not
                        // be considered as a regular error. Instead it is more
                        // appropriate to retry, by calling into epoll_wait().
                        continue;
                    }
                    return Err(Error::Epoll(e));
                }
            };

            for event in events.iter().take(num_events) {
                let dispatch_event: EpollDispatch = event.data.into();
                match dispatch_event {
                    EpollDispatch::Unknown => {
                        let event = event.data;
                        warn!("Unknown VMM loop event: {event}");
                    }
                    EpollDispatch::Exit => {
                        info!("VMM exit event");
                        // Consume the event.
                        self.exit_evt.read().map_err(Error::EventFdRead)?;
                        // TODO: Future follow-up must resolve lifecycle handling while migrating.
                        self.vmm_shutdown().map_err(Error::VmmShutdown)?;

                        break 'outer;
                    }
                    EpollDispatch::Reset => {
                        info!("VM reset event");
                        // Consume the event.
                        self.reset_evt.read().map_err(Error::EventFdRead)?;
                        // TODO: Future follow-up must resolve lifecycle handling while migrating.
                        match self.reset_action {
                            GuestResetAction::ResetVm => {
                                self.vm_reboot().map_err(Error::VmReboot)?;
                            }
                            GuestResetAction::ExitVmm => {
                                self.vmm_shutdown().map_err(Error::VmmShutdown)?;
                                break 'outer;
                            }
                            GuestResetAction::ShutdownVm => {
                                self.vm_shutdown().map_err(Error::VmShutdown)?;
                            }
                        }
                    }
                    EpollDispatch::GuestExit => {
                        info!("VM guest exit event");
                        self.guest_exit_evt.read().map_err(Error::EventFdRead)?;
                        // TODO: Future follow-up must resolve lifecycle handling while migrating.
                        match self.shutdown_action {
                            GuestShutdownAction::ExitVmm => {
                                self.vmm_shutdown().map_err(Error::VmmShutdown)?;
                                break 'outer;
                            }
                            GuestShutdownAction::ShutdownVm => {
                                self.vm_shutdown().map_err(Error::VmShutdown)?;
                            }
                        }
                    }
                    EpollDispatch::ActivateVirtioDevices => {
                        let count = self.activate_evt.read().map_err(Error::EventFdRead)?;
                        info!("Trying to activate pending virtio devices: count = {count}");
                        match &self.vm {
                            VmOwnership::Owned(vm) => {
                                vm.activate_virtio_devices()
                                    .map_err(Error::ActivateVirtioDevices)?;
                            }
                            VmOwnership::Migration { device_manager, .. } => {
                                // If the VM (and thus the device manager) were
                                // dropped at this point, we'd have a serious
                                // programming bug.
                                let device_manager = device_manager
                                    .upgrade()
                                    .expect("DeviceManager should remain alive during a migration");
                                let device_manager = device_manager.lock().unwrap();
                                device_manager
                                    .activate_virtio_devices()
                                    .map_err(VmError::ActivateVirtioDevices)
                                    .map_err(Error::ActivateVirtioDevices)?;
                            }
                            VmOwnership::None => {}
                        }
                    }
                    EpollDispatch::Api => {
                        // Consume the events.
                        for _ in 0..self.api_evt.read().map_err(Error::EventFdRead)? {
                            // Read from the API receiver channel
                            let api_request = api_receiver.recv().map_err(Error::ApiRequestRecv)?;

                            if api_request(self)? {
                                break 'outer;
                            }
                        }
                    }
                    #[cfg(feature = "guest_debug")]
                    EpollDispatch::Debug => {
                        // Consume the events.
                        for _ in 0..self.debug_evt.read().map_err(Error::EventFdRead)? {
                            // Read from the API receiver channel
                            let gdb_request = gdb_receiver.recv().map_err(Error::GdbRequestRecv)?;

                            let response = match self.vm {
                                VmOwnership::Owned(ref mut vm) => {
                                    vm.debug_request(&gdb_request.payload, gdb_request.cpu_id)
                                }
                                VmOwnership::Migration { .. } => Err(VmError::VmMigrating),
                                VmOwnership::None => Err(VmError::VmNotRunning),
                            }
                            .map_err(gdb::Error::Vm);

                            gdb_request
                                .sender
                                .send(response)
                                .map_err(Error::GdbResponseSend)?;
                        }
                    }
                    #[cfg(not(feature = "guest_debug"))]
                    EpollDispatch::Debug => {}
                    EpollDispatch::CheckMigration => {
                        info!("VM check migration event");
                        // Consume the event.
                        self.check_migration_evt
                            .read()
                            .map_err(Error::EventFdRead)?;
                        self.check_migration();
                    }
                }
            }
        }

        // Trigger the termination of the signal_handler thread
        if let Some(signals) = self.signals.take() {
            signals.close();
        }

        // Wait for all the threads to finish
        for thread in self.threads.drain(..) {
            thread.join().map_err(Error::ThreadCleanup)?;
        }

        Ok(())
    }
}

fn apply_landlock(vm_config: &mut VmConfig) -> result::Result<(), LandlockError> {
    vm_config.apply_landlock()?;
    Ok(())
}

fn update_memory_zones(
    zone_updates: &[VmMemoryZoneUpdateData],
    vm_config: &Arc<Mutex<VmConfig>>,
) -> result::Result<(), MemoryZoneUpdateError> {
    if !zone_updates.is_empty() {
        let mut vm_config = vm_config.lock().unwrap();
        // Clone zones so we can abort if we encounter an error without leaving the VmConfig in a
        // inconsistent state.
        if vm_config.memory.zones.is_empty() {
            return Err(MemoryZoneUpdateError::NoZones);
        }
        let mut config_zones = vm_config.memory.zones.clone();

        let mut seen_zone_ids = HashSet::new();
        for zone_update in zone_updates {
            // We currently only support to move MemoryZones to different host nodes.
            if !seen_zone_ids.insert(zone_update.id.clone()) {
                return Err(MemoryZoneUpdateError::MultipleUpdates(
                    zone_update.id.clone(),
                ));
            }
            let matched_zone = config_zones
                .iter_mut()
                .find(|z| z.id == zone_update.id)
                .ok_or_else(|| MemoryZoneUpdateError::ZoneNotFound(zone_update.id.clone()))?;

            if matched_zone.shared && matched_zone.file.is_some() {
                return Err(MemoryZoneUpdateError::SharedZoneBackedByFile(
                    zone_update.id.clone(),
                ));
            }

            matched_zone.host_numa_node = Some(zone_update.host_numa_node);
        }
        // Write back updated zones after all updates were successful
        vm_config.memory.zones = config_zones;
    }
    Ok(())
}

impl RequestHandler for Vmm {
    fn vm_create(&mut self, mut config: Box<VmConfig>) -> result::Result<(), VmError> {
        match &self.vm {
            VmOwnership::Migration { .. } => return Err(VmError::VmMigrating),
            VmOwnership::Owned(_) | VmOwnership::None => {}
        }

        // We only store the passed VM config.
        // The VM will be created when being asked to boot it.
        if self.vm_config.is_some() {
            return Err(VmError::VmAlreadyCreated);
        }

        config.validate().map_err(VmError::ConfigValidation)?;

        self.vm_config = Some(Arc::new(Mutex::new(*config)));
        self.console_info =
            Some(pre_create_console_devices(self).map_err(VmError::CreateConsoleDevices)?);

        if self
            .vm_config
            .as_ref()
            .is_some_and(|config| config.lock().unwrap().landlock_enable)
        {
            let mut config = self.vm_config.as_ref().unwrap().lock().unwrap();
            apply_landlock(&mut config).map_err(VmError::ApplyLandlock)?;
        }
        Ok(())
    }

    fn vm_boot(&mut self) -> result::Result<(), VmError> {
        match &self.vm {
            VmOwnership::Owned(_) => Err(VmError::VmAlreadyCreated),
            VmOwnership::Migration { .. } => Err(VmError::VmMigrating),
            VmOwnership::None => {
                tracer::start();
                info!("Booting VM");
                event!("vm", "booting");

                let r = (|| {
                    trace_scoped!("vm_boot");
                    // If we don't have a config, we cannot boot a VM.
                    if self.vm_config.is_none() {
                        return Err(VmError::VmMissingConfig);
                    }

                    // console_info is set to None in vm_shutdown. re-populate here if empty
                    if self.console_info.is_none() {
                        self.console_info = Some(
                            pre_create_console_devices(self)
                                .map_err(VmError::CreateConsoleDevices)?,
                        );
                    }

                    // Create a new VM if we don't have one yet.
                    let exit_evt = self.exit_evt.try_clone().map_err(VmError::EventFdClone)?;
                    let reset_evt = self.reset_evt.try_clone().map_err(VmError::EventFdClone)?;
                    let guest_exit_evt = self
                        .guest_exit_evt
                        .try_clone()
                        .map_err(VmError::EventFdClone)?;
                    #[cfg(feature = "guest_debug")]
                    let vm_debug_evt = self
                        .vm_debug_evt
                        .try_clone()
                        .map_err(VmError::EventFdClone)?;
                    let activate_evt = self
                        .activate_evt
                        .try_clone()
                        .map_err(VmError::EventFdClone)?;

                    if let Some(ref vm_config) = self.vm_config {
                        let mut vm = Vm::new(
                            Arc::clone(vm_config),
                            exit_evt,
                            reset_evt,
                            guest_exit_evt,
                            #[cfg(feature = "guest_debug")]
                            vm_debug_evt,
                            &self.seccomp_action,
                            Arc::clone(&self.hypervisor),
                            activate_evt,
                            self.console_info.clone(),
                            self.console_resize_pipe.clone(),
                            Arc::clone(&self.original_termios_opt),
                            Arc::clone(&self.snapshot_metadata),
                            None,
                            None,
                            None,
                            None,
                            None,
                        )?;

                        let r = vm.boot();
                        self.vm = VmOwnership::Owned(vm);
                        r
                    } else {
                        Err(VmError::VmNotCreated)
                    }
                })();

                tracer::end();
                if r.is_ok() {
                    event!("vm", "booted");
                }
                r
            }
        }
    }

    fn vm_pause(&mut self) -> result::Result<(), VmError> {
        match self.vm {
            VmOwnership::Owned(ref mut vm) => vm.pause().map_err(VmError::Pause),
            VmOwnership::Migration { .. } => Err(VmError::VmMigrating),
            VmOwnership::None => {
                if self.vm_config.is_none() {
                    Err(VmError::VmNotCreated)
                } else {
                    Err(VmError::VmNotRunning)
                }
            }
        }
    }

    fn vm_resume(&mut self) -> result::Result<(), VmError> {
        match self.vm {
            VmOwnership::Owned(ref mut vm) => vm.resume().map_err(VmError::Resume),
            VmOwnership::Migration { .. } => Err(VmError::VmMigrating),
            VmOwnership::None => {
                if self.vm_config.is_none() {
                    Err(VmError::VmNotCreated)
                } else {
                    Err(VmError::VmNotRunning)
                }
            }
        }
    }

    fn vm_snapshot(&mut self, config: &VmSnapshotConfig) -> result::Result<(), VmError> {
        match self.vm {
            VmOwnership::Owned(ref mut vm) => {
                if vm.restoring() {
                    return Err(VmError::VmRestoring);
                }
                #[cfg(feature = "pkvm")]
                if vm.is_pkvm_enabled() {
                    return Err(VmError::Snapshot(MigratableError::Snapshot(
                        vm::MigratableVmError::SnapshotPkvm.into(),
                    )));
                }
                // Drain console_info so that FDs are not reused
                let _ = self.console_info.take();
                vm.snapshot_with_config(config)
                    .map_err(VmError::Snapshot)
                    .and_then(|snapshot| {
                        vm.send(&snapshot, &config.destination_url)
                            .map_err(VmError::SnapshotSend)
                    })
            }
            VmOwnership::Migration { .. } => Err(VmError::VmMigrating),
            VmOwnership::None => Err(VmError::VmNotRunning),
        }
    }

    fn vm_restore(&mut self, mut restore_cfg: RestoreConfig) -> result::Result<(), VmError> {
        match &self.vm {
            VmOwnership::Owned(_) => Err(VmError::VmAlreadyCreated),
            VmOwnership::Migration { .. } => Err(VmError::VmMigrating),
            VmOwnership::None => {
                if self.vm_config.is_some() {
                    return Err(VmError::VmAlreadyCreated);
                }

                let Some(source_url) = restore_cfg.source_url.as_path().to_str() else {
                    return Err(VmError::InvalidRestoreSourceUrl);
                };

                let vm_config = Arc::new(Mutex::new(
                    recv_vm_config(source_url).map_err(VmError::Restore)?,
                ));
                vm_config
                    .lock()
                    .unwrap()
                    .validate_vm_type()
                    .map_err(VmError::ConfigValidation)?;
                #[cfg(feature = "pkvm")]
                if vm_config.lock().unwrap().is_pkvm_enabled() {
                    return Err(VmError::Restore(MigratableError::Restore(
                        migration::Error::RestorePkvm.into(),
                    )));
                }
                restore_cfg
                    .validate(&vm_config.lock().unwrap().clone())
                    .map_err(VmError::ConfigValidation)?;

                vm_config
                    .lock()
                    .unwrap()
                    .update_console_outputs(
                        restore_cfg.serial.as_ref(),
                        restore_cfg.console.as_ref(),
                    )
                    .map_err(VmError::ConfigValidation)?;

                // Update VM's configurations with new fds received for restore operation.
                if !restore_cfg.external_fds.is_empty() {
                    let external_fds = mem::take(&mut restore_cfg.external_fds);
                    vm_config.lock().unwrap().update_fds(external_fds)?;
                }

                update_memory_zones(&restore_cfg.zone_updates, &vm_config).map_err(|e| {
                    error!("VM Restore failed: {}", flatten_error_chain_to_string(&e));
                    VmError::ApplyMemoryZoneUpdate(e)
                })?;

                self.vm_restore(
                    source_url,
                    vm_config,
                    restore_cfg.prefault,
                    restore_cfg.memory_restore_mode,
                    restore_cfg.clock_restore_mode,
                    restore_cfg.num_ondemand_handlers,
                )
                .and_then(|()| {
                    if restore_cfg.resume {
                        self.vm_resume()
                    } else {
                        Ok(())
                    }
                })
                .map_err(|e| {
                    error!("VM Restore failed: {}", flatten_error_chain_to_string(&e));
                    if let Err(e) = self.vm_delete() {
                        return e;
                    }
                    e
                })?;

                Ok(())
            }
        }
    }

    #[cfg(all(target_arch = "x86_64", feature = "guest_debug"))]
    fn vm_coredump(&mut self, destination_url: &str) -> result::Result<(), VmError> {
        match self.vm {
            VmOwnership::Owned(ref mut vm) => {
                vm.coredump(destination_url).map_err(VmError::Coredump)
            }
            VmOwnership::Migration { .. } => Err(VmError::VmMigrating),
            VmOwnership::None => Err(VmError::VmNotRunning),
        }
    }

    fn vm_shutdown(&mut self) -> result::Result<(), VmError> {
        if self.vm_config.is_none() {
            return Err(VmError::VmNotCreated);
        }
        let mut vm = self.vm.take_owned_or(VmError::VmNotRunning)?;
        // Drain console_info so that the FDs are not reused
        let _ = self.console_info.take();
        vm.shutdown();
        event!("vm", "shutdown");
        Ok(())
    }

    fn vm_reboot(&mut self) -> result::Result<(), VmError> {
        event!("vm", "rebooting");

        // Drop VM early to release disk locks and free other resources before
        // we reboot.
        let config = {
            let mut vm = self.vm.take_owned_or(VmError::VmNotCreated)?;
            let config = vm.get_config();
            // First we stop the current VM
            vm.shutdown();
            config
        };

        // vm.shutdown() closes all the console devices, so set console_info to None
        // so that the closed FD #s are not reused.
        let _ = self.console_info.take();

        let exit_evt = self.exit_evt.try_clone().map_err(VmError::EventFdClone)?;
        let reset_evt = self.reset_evt.try_clone().map_err(VmError::EventFdClone)?;
        let guest_exit_evt = self
            .guest_exit_evt
            .try_clone()
            .map_err(VmError::EventFdClone)?;
        #[cfg(feature = "guest_debug")]
        let debug_evt = self
            .vm_debug_evt
            .try_clone()
            .map_err(VmError::EventFdClone)?;
        let activate_evt = self
            .activate_evt
            .try_clone()
            .map_err(VmError::EventFdClone)?;

        self.console_info =
            Some(pre_create_console_devices(self).map_err(VmError::CreateConsoleDevices)?);

        // Then we create the new VM
        let mut vm = Vm::new(
            config,
            exit_evt,
            reset_evt,
            guest_exit_evt,
            #[cfg(feature = "guest_debug")]
            debug_evt,
            &self.seccomp_action,
            Arc::clone(&self.hypervisor),
            activate_evt,
            self.console_info.clone(),
            self.console_resize_pipe.clone(),
            Arc::clone(&self.original_termios_opt),
            Arc::clone(&self.snapshot_metadata),
            None,
            None,
            None,
            None,
            None,
        )?;

        // And we boot it
        vm.boot()?;

        self.vm = VmOwnership::Owned(vm);

        event!("vm", "rebooted");

        Ok(())
    }

    fn vm_info(&self) -> result::Result<VmInfoResponse, VmError> {
        // In case of a migration, we emit the old VM info, as the VM is
        // immutable during a migration.
        if let VmOwnership::Migration {
            vm_info_response, ..
        } = &self.vm
        {
            return Ok(vm_info_response.clone());
        }

        let vm_config = self.vm_config.as_ref().ok_or(VmError::VmNotCreated)?;
        let vm_config = vm_config.lock().unwrap().clone();

        let state = match &self.vm {
            VmOwnership::Owned(vm) => vm.get_state(),
            VmOwnership::None => VmState::Created,
            VmOwnership::Migration { .. } => unreachable!("migration path is handled above"),
        };

        let base_memory_actual_size =
            vm_config.memory.total_size() - vm_config.memory.hotplugged_size();
        let (memory_actual_size, device_tree) = match &self.vm {
            VmOwnership::Owned(vm) => (
                base_memory_actual_size.saturating_sub(vm.balloon_size())
                    + vm.virtio_mem_plugged_size(),
                Some(vm.device_tree().lock().unwrap().clone()),
            ),
            VmOwnership::None => (base_memory_actual_size, None),
            VmOwnership::Migration { .. } => unreachable!("migration path is handled above"),
        };

        Ok(VmInfoResponse {
            config: Box::new(vm_config),
            state,
            memory_actual_size,
            device_tree,
        })
    }

    fn vm_balloon_stats(&self) -> result::Result<BalloonStatsResponse, VmError> {
        match &self.vm {
            VmOwnership::Owned(vm) if vm.get_state() == VmState::Running => {
                let snapshot = vm.balloon_stats()?;
                Ok(BalloonStatsResponse {
                    balloon_actual: vm.balloon_size(),
                    last_update: snapshot.last_update,
                    stats: snapshot.stats,
                })
            }
            VmOwnership::Owned(_) | VmOwnership::None => Err(VmError::VmNotRunning),
            VmOwnership::Migration { .. } => Err(VmError::VmMigrating),
        }
    }

    fn vmm_ping(&self) -> VmmPingResponse {
        let VmmVersionInfo {
            build_version,
            version,
        } = self.version.clone();

        VmmPingResponse {
            build_version,
            version,
            pid: process::id() as i64,
            features: feature_list(),
        }
    }

    fn vm_delete(&mut self) -> result::Result<(), VmError> {
        if self.vm_config.is_none() {
            return Ok(());
        }

        match &self.vm {
            VmOwnership::Owned(_vm) => {
                // If a VM is booted, we first try to shut it down.
                self.vm_shutdown()?;
            }
            VmOwnership::Migration { .. } => return Err(VmError::VmMigrating),
            VmOwnership::None => {}
        }

        self.console_info = None;
        self.serial_socket_listener = None;
        self.console_socket_listener = None;
        self.serial_tcp_listener = None;
        self.console_tcp_listener = None;
        self.vm_config = None;
        event!("vm", "deleted");

        Ok(())
    }

    fn vmm_shutdown(&mut self) -> result::Result<(), VmError> {
        self.vm_delete()?;
        event!("vmm", "shutdown");
        Ok(())
    }

    fn vm_resize(
        &mut self,
        desired_vcpus: Option<u32>,
        desired_ram: Option<u64>,
        desired_balloon: Option<u64>,
    ) -> result::Result<(), VmError> {
        self.vm_config.as_ref().ok_or(VmError::VmNotCreated)?;

        {
            // Validate the configuration change in a cloned configuration
            let mut config = self.vm_config.as_ref().unwrap().lock().unwrap().clone();
            if let Some(desired_vcpus) = desired_vcpus {
                config.cpus.boot_vcpus = desired_vcpus;
            }
            if let Some(desired_ram) = desired_ram {
                // A running VM stores the hotplugged virtio-mem memory separately
                if matches!(self.vm, VmOwnership::Owned(_))
                    && config.memory.hotplug_method == HotplugMethod::VirtioMem
                {
                    config.memory.hotplugged_size = desired_ram.checked_sub(config.memory.size);
                } else {
                    config.memory.size = desired_ram;
                }
            }
            if let Some(desired_balloon) = desired_balloon
                && let Some(balloon_config) = &mut config.balloon
            {
                balloon_config.size = desired_balloon;
            }
            config.validate().map_err(VmError::ConfigValidation)?;
        }

        match self.vm {
            VmOwnership::Owned(ref mut vm) => vm
                .resize(desired_vcpus, desired_ram, desired_balloon)
                .inspect_err(|e| {
                    error!(
                        "Error when resizing VM: {}",
                        flatten_error_chain_to_string(e)
                    );
                }),
            VmOwnership::Migration { .. } => Err(VmError::VmMigrating),
            VmOwnership::None => {
                let mut config = self.vm_config.as_ref().unwrap().lock().unwrap();
                if let Some(desired_vcpus) = desired_vcpus {
                    config.cpus.boot_vcpus = desired_vcpus;
                }
                if let Some(desired_ram) = desired_ram {
                    config.memory.size = desired_ram;
                }
                if let Some(desired_balloon) = desired_balloon
                    && let Some(balloon_config) = &mut config.balloon
                {
                    balloon_config.size = desired_balloon;
                }

                Ok(())
            }
        }
    }

    fn vm_resize_disk(&mut self, id: String, desired_size: u64) -> result::Result<(), VmError> {
        self.vm_config.as_ref().ok_or(VmError::VmNotCreated)?;

        match self.vm {
            VmOwnership::Owned(ref mut vm) => vm.resize_disk(&id, desired_size),
            VmOwnership::Migration { .. } => Err(VmError::VmMigrating),
            VmOwnership::None => Err(VmError::VmNotRunning),
        }
    }

    fn vm_resize_zone(&mut self, id: String, desired_ram: u64) -> result::Result<(), VmError> {
        self.vm_config.as_ref().ok_or(VmError::VmNotCreated)?;

        {
            // Validate the configuration change in a cloned configuration
            let mut config = self.vm_config.as_ref().unwrap().lock().unwrap().clone();
            if let Some(zone) = config.memory.zones.iter_mut().find(|zone| zone.id == id) {
                // A running VM stores the hotplugged zone memory separately
                if matches!(self.vm, VmOwnership::Owned(_)) {
                    zone.hotplugged_size = desired_ram.checked_sub(zone.size);
                } else {
                    zone.size = desired_ram;
                }
            }
            config.validate().map_err(VmError::ConfigValidation)?;
        }

        match self.vm {
            VmOwnership::Owned(ref mut vm) => {
                vm.resize_zone(&id, desired_ram).inspect_err(|e| {
                    error!(
                        "Error when resizing zone: {}",
                        flatten_error_chain_to_string(e)
                    );
                })?;
                Ok(())
            }
            VmOwnership::Migration { .. } => Err(VmError::VmMigrating),
            VmOwnership::None => {
                // Update VmConfig by setting the new desired ram.
                let memory_config = &mut self.vm_config.as_ref().unwrap().lock().unwrap().memory;

                for zone in memory_config.zones.iter_mut() {
                    if zone.id == id {
                        zone.size = desired_ram;
                        return Ok(());
                    }
                }

                Err(VmError::UnknownMemoryZone(id))
            }
        }
    }

    fn vm_add_device(
        &mut self,
        device_cfg: DeviceConfig,
    ) -> result::Result<Option<Vec<u8>>, VmError> {
        self.vm_config.as_ref().ok_or(VmError::VmNotCreated)?;

        {
            // Validate the configuration change in a cloned configuration
            let mut config = self.vm_config.as_ref().unwrap().lock().unwrap().clone();
            config.devices.push(device_cfg.clone());
            config.validate().map_err(VmError::ConfigValidation)?;
        }

        match self.vm {
            VmOwnership::Owned(ref mut vm) => {
                let info = vm.add_device(device_cfg).inspect_err(|e| {
                    error!(
                        "Error when adding new device to the VM: {}",
                        flatten_error_chain_to_string(e)
                    );
                })?;
                serde_json::to_vec(&info)
                    .map(Some)
                    .map_err(VmError::SerializeJson)
            }
            VmOwnership::Migration { .. } => Err(VmError::VmMigrating),
            VmOwnership::None => {
                // Update VmConfig by adding the new device.
                let mut config = self.vm_config.as_ref().unwrap().lock().unwrap();
                config.devices.push(device_cfg);
                Ok(None)
            }
        }
    }

    fn vm_add_user_device(
        &mut self,
        device_cfg: UserDeviceConfig,
    ) -> result::Result<Option<Vec<u8>>, VmError> {
        self.vm_config.as_ref().ok_or(VmError::VmNotCreated)?;

        {
            // Validate the configuration change in a cloned configuration
            let mut config = self.vm_config.as_ref().unwrap().lock().unwrap().clone();
            config.user_devices.push(device_cfg.clone());
            config.validate().map_err(VmError::ConfigValidation)?;
        }

        match self.vm {
            VmOwnership::Owned(ref mut vm) => {
                let info = vm.add_user_device(device_cfg).inspect_err(|e| {
                    error!(
                        "Error when adding new user device to the VM: {}",
                        flatten_error_chain_to_string(e)
                    );
                })?;
                serde_json::to_vec(&info)
                    .map(Some)
                    .map_err(VmError::SerializeJson)
            }
            VmOwnership::Migration { .. } => Err(VmError::VmMigrating),
            VmOwnership::None => {
                // Update VmConfig by adding the new device.
                let mut config = self.vm_config.as_ref().unwrap().lock().unwrap();
                config.user_devices.push(device_cfg);
                Ok(None)
            }
        }
    }

    fn vm_remove_device(&mut self, id: String) -> result::Result<(), VmError> {
        match self.vm {
            VmOwnership::Owned(ref mut vm) => {
                vm.remove_device(&id).inspect_err(|e| {
                    error!(
                        "Error when removing device from the VM: {}",
                        flatten_error_chain_to_string(e)
                    );
                })?;
                Ok(())
            }
            VmOwnership::Migration { .. } => Err(VmError::VmMigrating),
            VmOwnership::None => {
                if let Some(ref config) = self.vm_config {
                    let mut config = config.lock().unwrap();
                    if config.remove_device(&id) {
                        Ok(())
                    } else {
                        Err(VmError::NoDeviceToRemove(id))
                    }
                } else {
                    Err(VmError::VmNotCreated)
                }
            }
        }
    }

    fn vm_add_disk(&mut self, disk_cfg: DiskConfig) -> result::Result<Option<Vec<u8>>, VmError> {
        self.vm_config.as_ref().ok_or(VmError::VmNotCreated)?;

        {
            // Validate the configuration change in a cloned configuration
            let mut config = self.vm_config.as_ref().unwrap().lock().unwrap().clone();
            config.disks.push(disk_cfg.clone());
            config.validate().map_err(VmError::ConfigValidation)?;
        }

        match self.vm {
            VmOwnership::Owned(ref mut vm) => {
                let info = vm.add_disk(disk_cfg).inspect_err(|e| {
                    error!(
                        "Error when adding new disk to the VM: {}",
                        flatten_error_chain_to_string(e)
                    );
                })?;
                serde_json::to_vec(&info)
                    .map(Some)
                    .map_err(VmError::SerializeJson)
            }
            VmOwnership::Migration { .. } => Err(VmError::VmMigrating),
            VmOwnership::None => {
                // Update VmConfig by adding the new device.
                let mut config = self.vm_config.as_ref().unwrap().lock().unwrap();
                config.disks.push(disk_cfg);
                Ok(None)
            }
        }
    }

    fn vm_add_fs(&mut self, fs_cfg: FsConfig) -> result::Result<Option<Vec<u8>>, VmError> {
        self.vm_config.as_ref().ok_or(VmError::VmNotCreated)?;

        {
            // Validate the configuration change in a cloned configuration
            let mut config = self.vm_config.as_ref().unwrap().lock().unwrap().clone();
            config.fs.push(fs_cfg.clone());
            config.validate().map_err(VmError::ConfigValidation)?;
        }

        match self.vm {
            VmOwnership::Owned(ref mut vm) => {
                let info = vm.add_fs(fs_cfg).inspect_err(|e| {
                    error!(
                        "Error when adding new fs to the VM: {}",
                        flatten_error_chain_to_string(e)
                    );
                })?;
                serde_json::to_vec(&info)
                    .map(Some)
                    .map_err(VmError::SerializeJson)
            }
            VmOwnership::Migration { .. } => Err(VmError::VmMigrating),
            VmOwnership::None => {
                // Update VmConfig by adding the new device.
                let mut config = self.vm_config.as_ref().unwrap().lock().unwrap();
                config.fs.push(fs_cfg);
                Ok(None)
            }
        }
    }

    fn vm_add_generic_vhost_user(
        &mut self,
        generic_vhost_user_cfg: GenericVhostUserConfig,
    ) -> result::Result<Option<Vec<u8>>, VmError> {
        self.vm_config.as_ref().ok_or(VmError::VmNotCreated)?;

        {
            // Validate the configuration change in a cloned configuration
            let mut config = self.vm_config.as_ref().unwrap().lock().unwrap().clone();
            config
                .generic_vhost_user
                .push(generic_vhost_user_cfg.clone());
            config.validate().map_err(VmError::ConfigValidation)?;
        }

        match self.vm {
            VmOwnership::Owned(ref mut vm) => {
                let info = vm
                    .add_generic_vhost_user(generic_vhost_user_cfg)
                    .inspect_err(|e| {
                        error!(
                            "Error when adding new generic vhost-user device to the VM: {}",
                            flatten_error_chain_to_string(e)
                        );
                    })?;
                serde_json::to_vec(&info)
                    .map(Some)
                    .map_err(VmError::SerializeJson)
            }
            VmOwnership::Migration { .. } => Err(VmError::VmMigrating),
            VmOwnership::None => {
                // Update VmConfig by adding the new device.
                let mut config = self.vm_config.as_ref().unwrap().lock().unwrap();
                config.generic_vhost_user.push(generic_vhost_user_cfg);
                Ok(None)
            }
        }
    }

    fn vm_add_pmem(&mut self, pmem_cfg: PmemConfig) -> result::Result<Option<Vec<u8>>, VmError> {
        self.vm_config.as_ref().ok_or(VmError::VmNotCreated)?;

        {
            // Validate the configuration change in a cloned configuration
            let mut config = self.vm_config.as_ref().unwrap().lock().unwrap().clone();
            config.pmem.push(pmem_cfg.clone());
            config.validate().map_err(VmError::ConfigValidation)?;
        }

        match self.vm {
            VmOwnership::Owned(ref mut vm) => {
                let info = vm.add_pmem(pmem_cfg).inspect_err(|e| {
                    error!(
                        "Error when adding new pmem device to the VM: {}",
                        flatten_error_chain_to_string(e)
                    );
                })?;
                serde_json::to_vec(&info)
                    .map(Some)
                    .map_err(VmError::SerializeJson)
            }
            VmOwnership::Migration { .. } => Err(VmError::VmMigrating),
            VmOwnership::None => {
                // Update VmConfig by adding the new device.
                let mut config = self.vm_config.as_ref().unwrap().lock().unwrap();
                config.pmem.push(pmem_cfg);
                Ok(None)
            }
        }
    }

    fn vm_add_net(&mut self, net_cfg: NetConfig) -> result::Result<Option<Vec<u8>>, VmError> {
        self.vm_config.as_ref().ok_or(VmError::VmNotCreated)?;

        {
            // Validate the configuration change in a cloned configuration
            let mut config = self.vm_config.as_ref().unwrap().lock().unwrap().clone();
            config.net.push(net_cfg.clone());
            config.validate().map_err(VmError::ConfigValidation)?;
        }

        match self.vm {
            VmOwnership::Owned(ref mut vm) => {
                let info = vm.add_net(net_cfg).inspect_err(|e| {
                    error!(
                        "Error when adding new network device to the VM: {}",
                        flatten_error_chain_to_string(e)
                    );
                })?;
                serde_json::to_vec(&info)
                    .map(Some)
                    .map_err(VmError::SerializeJson)
            }
            VmOwnership::Migration { .. } => Err(VmError::VmMigrating),
            VmOwnership::None => {
                // Update VmConfig by adding the new device.
                let mut config = self.vm_config.as_ref().unwrap().lock().unwrap();
                config.net.push(net_cfg);
                Ok(None)
            }
        }
    }

    fn vm_add_vdpa(&mut self, vdpa_cfg: VdpaConfig) -> result::Result<Option<Vec<u8>>, VmError> {
        self.vm_config.as_ref().ok_or(VmError::VmNotCreated)?;

        {
            // Validate the configuration change in a cloned configuration
            let mut config = self.vm_config.as_ref().unwrap().lock().unwrap().clone();
            config.vdpa.push(vdpa_cfg.clone());
            config.validate().map_err(VmError::ConfigValidation)?;
        }

        match self.vm {
            VmOwnership::Owned(ref mut vm) => {
                let info = vm.add_vdpa(vdpa_cfg).inspect_err(|e| {
                    error!(
                        "Error when adding new vDPA device to the VM: {}",
                        flatten_error_chain_to_string(e)
                    );
                })?;
                serde_json::to_vec(&info)
                    .map(Some)
                    .map_err(VmError::SerializeJson)
            }
            VmOwnership::Migration { .. } => Err(VmError::VmMigrating),
            VmOwnership::None => {
                // Update VmConfig by adding the new device.
                let mut config = self.vm_config.as_ref().unwrap().lock().unwrap();
                config.vdpa.push(vdpa_cfg);
                Ok(None)
            }
        }
    }

    fn vm_add_vsock(&mut self, vsock_cfg: VsockConfig) -> result::Result<Option<Vec<u8>>, VmError> {
        self.vm_config.as_ref().ok_or(VmError::VmNotCreated)?;

        {
            // Validate the configuration change in a cloned configuration
            let mut config = self.vm_config.as_ref().unwrap().lock().unwrap().clone();

            if config.vsock.is_some() {
                return Err(VmError::TooManyVsockDevices);
            }

            config.vsock = Some(vsock_cfg.clone());
            config.validate().map_err(VmError::ConfigValidation)?;
        }

        match self.vm {
            VmOwnership::Owned(ref mut vm) => {
                let info = vm.add_vsock(vsock_cfg).inspect_err(|e| {
                    error!(
                        "Error when adding new vsock device to the VM: {}",
                        flatten_error_chain_to_string(e)
                    );
                })?;
                serde_json::to_vec(&info)
                    .map(Some)
                    .map_err(VmError::SerializeJson)
            }
            VmOwnership::Migration { .. } => Err(VmError::VmMigrating),
            VmOwnership::None => {
                // Update VmConfig by adding the new device.
                let mut config = self.vm_config.as_ref().unwrap().lock().unwrap();
                config.vsock = Some(vsock_cfg);
                Ok(None)
            }
        }
    }

    fn vm_counters(&mut self) -> result::Result<Option<Vec<u8>>, VmError> {
        match self.vm {
            VmOwnership::Owned(ref mut vm) => {
                let info = vm.counters().inspect_err(|e| {
                    error!(
                        "Error when getting counters from the VM: {}",
                        flatten_error_chain_to_string(e)
                    );
                })?;
                serde_json::to_vec(&info)
                    .map(Some)
                    .map_err(VmError::SerializeJson)
            }
            VmOwnership::Migration { .. } => Err(VmError::VmMigrating),
            VmOwnership::None => Err(VmError::VmNotRunning),
        }
    }

    fn vm_power_button(&mut self) -> result::Result<(), VmError> {
        match self.vm {
            VmOwnership::Owned(ref mut vm) => vm.power_button(),
            VmOwnership::Migration { .. } => Err(VmError::VmMigrating),
            VmOwnership::None => {
                if self.vm_config.is_none() {
                    Err(VmError::VmNotCreated)
                } else {
                    Err(VmError::VmNotRunning)
                }
            }
        }
    }

    fn vm_nmi(&mut self) -> result::Result<(), VmError> {
        match self.vm {
            VmOwnership::Owned(ref mut vm) => vm.nmi(),
            VmOwnership::Migration { .. } => Err(VmError::VmMigrating),
            VmOwnership::None => Err(VmError::VmNotRunning),
        }
    }

    fn vm_receive_migration(
        &mut self,
        mut receive_data_migration: VmReceiveMigrationData,
    ) -> result::Result<(), MigratableError> {
        match &self.vm {
            VmOwnership::Owned(_vm) => {
                return Err(MigratableError::Conflict(
                    MigrationConflictError::VmAlreadyExists.into(),
                ));
            }
            VmOwnership::Migration { .. } => {
                return Err(MigratableError::Conflict(
                    MigrationConflictError::MigrationInProgress.into(),
                ));
            }
            VmOwnership::None => {}
        }

        receive_data_migration
            .validate()
            .map_err(MigrationReceiveError::InvalidConfig)
            .map_err(|e| MigratableError::MigrateReceive(e.into()))?;

        info!(
            "Receiving migration: receiver_url={},tls={},zone_updates={:?}",
            receive_data_migration.receiver_url,
            receive_data_migration.tls_dir.is_some(),
            receive_data_migration.zone_updates,
        );

        if receive_data_migration.receiver_url.starts_with("tcp:")
            && receive_data_migration.tls_dir.is_none()
        {
            warn!(
                "Receiving migration over unencrypted, unauthenticated TCP. Consider TLS (tls_dir=<path>)."
            );
        }

        let listener = transport::receive_migration_listener(
            &receive_data_migration.receiver_url,
            receive_data_migration.tls_dir.as_deref(),
        )?;

        if self.vm_config.is_some() {
            warn!("The existing VM config will be overwritten");
        }

        self.vm_receive_migration_protocol(listener, &mut receive_data_migration)
            .inspect(|_| {
                // Serving and resume already happened in the protocol loop.
                event!("vm", "migration-receive-finished");
            })
            .inspect_err(|e| {
                error!(
                    "Receiving migration failed: {}",
                    flatten_error_chain_to_string(e)
                );
                event!("vm", "migration-receive-failed");
                let vm = self.vm.take_owned_or(VmError::VmNotCreated);
                if let Ok(mut vm) = vm {
                    vm.shutdown();
                }
                self.vm_config = None;
            })
    }

    /// Dispatches a migration.
    ///
    /// Returns an error if the migration worker cannot be spawned. Once
    /// spawned, [`Vmm::check_migration`] will be called after the thread exits
    /// (on success, cancellation, or failure).
    fn vm_send_migration(
        &mut self,
        send_data_migration: VmSendMigrationData,
    ) -> result::Result<(), MigratableError> {
        match self.vm {
            VmOwnership::Owned(ref vm) => {
                #[cfg(feature = "pkvm")]
                if vm.is_pkvm_enabled() {
                    return Err(MigratableError::MigrateSend(
                        MigrationSendError::Pkvm.into(),
                    ));
                }
                if vm.restoring() {
                    return Err(MigratableError::Conflict(
                        MigrationConflictError::OnDemandRestoreInProgress.into(),
                    ));
                }
            }
            VmOwnership::Migration { .. } => {
                return Err(MigratableError::Conflict(
                    MigrationConflictError::MigrationInProgress.into(),
                ));
            }
            VmOwnership::None => {
                return Err(MigratableError::MigrateSend(
                    MigrationSendError::VmNotRunning.into(),
                ));
            }
        }

        send_data_migration
            .validate()
            .map_err(MigrationSendError::InvalidConfig)
            .map_err(|e| MigratableError::MigrateSend(e.into()))?;

        info!(
            "Sending migration: destination_url={},memory_mode={:?},tls={},downtime={}ms,timeout={}s,timeout_strategy={:?}",
            send_data_migration.destination_url,
            send_data_migration.effective_memory_mode(),
            send_data_migration.tls_dir.is_some(),
            send_data_migration.downtime().as_millis(),
            send_data_migration.timeout().as_secs(),
            send_data_migration.timeout_strategy
        );

        if send_data_migration.destination_url.starts_with("tcp:")
            && send_data_migration.tls_dir.is_none()
        {
            warn!(
                "Sending migration over unencrypted, unauthenticated TCP. Consider TLS (tls_dir=<path>)."
            );
        }

        {
            let vm_config = self.vm_config.as_ref().unwrap().lock().unwrap();
            #[cfg(target_arch = "aarch64")]
            if vm_config.cpus.nested {
                return Err(MigratableError::MigrateSend(
                    MigrationSendError::NestedVirtualization.into(),
                ));
            }
            if !vm_config.backed_by_shared_memory()
                && send_data_migration.effective_memory_mode() == MigrationMode::MemFDs
            {
                return Err(MigratableError::MigrateSend(
                    MigrationSendError::MemoryFdsWithoutSharedMemory.into(),
                ));
            }
            if send_data_migration.effective_memory_mode() == MigrationMode::Postcopy {
                vm_config
                    .check_postcopy_incompatible_device()
                    .map_err(|e| MigratableError::MigrateSend(e.into()))?;
            }
        }

        let vm = self
            .vm
            .as_mut()
            .ok_or_else(|| MigratableError::MigrateSend(MigrationSendError::VmNotRunning.into()))?;

        let initial_vm_state = vm.get_state();
        if initial_vm_state != VmState::Running && initial_vm_state != VmState::Paused {
            return Err(MigratableError::MigrateSend(
                MigrationSendError::VmNotRunningOrPaused(initial_vm_state).into(),
            ));
        }

        let vm_info_snapshot = self
            .vm_info()
            .map_err(MigrationSendError::QueryVmInfo)
            .map_err(|e| MigratableError::MigrateSend(e.into()))?;

        let check_migration_evt = self
            .check_migration_evt
            .try_clone()
            .map_err(MigrationSendError::CloneCheckMigrationEvent)
            .map_err(|e| MigratableError::MigrateSend(e.into()))?;

        // We are creating all seccomp filters beforehand, as:
        // - this simplifies the code (especially error propagation)
        // - the overhead is negligible
        let seccomp_filters = {
            let worker = get_seccomp_filter(&self.seccomp_action, Thread::MigrationWorker, None)
                .map_err(MigrationSendError::CreateWorkerSeccompFilter)
                .map_err(|e| MigratableError::MigrateSend(e.into()))?;

            let tcp_worker =
                get_seccomp_filter(&self.seccomp_action, Thread::MigrationTcpWorker, None)
                    .map_err(MigrationSendError::CreateTcpWorkerSeccompFilter)
                    .map_err(|e| MigratableError::MigrateSend(e.into()))?;

            // Build the seccomp filter on the parent thread so any failure aborts
            // the migration before the serve threads are spawned.
            let postcopy_server =
                get_seccomp_filter(&self.seccomp_action, Thread::MigrateSendPostcopy, None)
                    .map_err(PostcopyError::CreateSeccompFilter)
                    .map_err(|e| MigratableError::MigrateSend(e.into()))?;

            MigrationSeccompFilters {
                worker,
                tcp_worker,
                postcopy_server,
            }
        };

        // Take VM ownership. This also means that API events can no longer
        // change the VM (e.g. net device hotplug).
        let vm = self
            .vm
            .take_owned_or(VmError::VmNotRunning)
            .expect("should have VM ownership as we just checked it");

        let device_manager = Arc::downgrade(vm.device_manager());

        match MigrationWorker::spawn(
            vm,
            check_migration_evt,
            send_data_migration,
            initial_vm_state,
            seccomp_filters,
        ) {
            Ok(handle) => {
                self.vm = VmOwnership::Migration {
                    migration_worker_handle: handle,
                    vm_info_response: vm_info_snapshot,
                    device_manager,
                };
                Ok(())
            }
            Err(e) => {
                self.vm = VmOwnership::Owned(e.vm);
                Err(MigratableError::MigrateSend(e.spawn_error.into()))
            }
        }
    }

    /// Tries to cancel the currently active migration.
    ///
    /// Determining the outcome requires external observation.
    fn vm_cancel_migration(&mut self) -> result::Result<(), MigratableError> {
        let VmOwnership::Migration {
            migration_worker_handle,
            ..
        } = &self.vm
        else {
            return Err(MigratableError::Conflict(
                MigrationConflictError::NoOngoingMigration.into(),
            ));
        };

        migration_worker_handle.try_cancel_migration();

        Ok(())
    }
}

const CPU_MANAGER_SNAPSHOT_ID: &str = "cpu-manager";
const MEMORY_MANAGER_SNAPSHOT_ID: &str = "memory-manager";
const DEVICE_MANAGER_SNAPSHOT_ID: &str = "device-manager";

#[cfg(test)]
pub(crate) mod tests {
    use std::assert_matches;
    use std::path::PathBuf;

    use arch::CpuProfileConfig;

    use super::*;
    use crate::config::ValidationError;
    #[cfg(target_arch = "x86_64")]
    use crate::vm_config::DebugConsoleConfig;
    use crate::vm_config::{
        BalloonConfig, ConsoleConfig, ConsoleOutput, CoreScheduling, CpuFeatures, CpusConfig,
        DeviceConfig, MemoryConfig, MemoryZoneConfig, PayloadConfig, PciDeviceCommonConfig,
        RngConfig, SerialConfig,
    };

    fn create_dummy_vmm() -> Vmm {
        Vmm::new(
            VmmVersionInfo::new("dummy", "dummy"),
            EventFd::new(EFD_NONBLOCK).unwrap(),
            #[cfg(feature = "guest_debug")]
            EventFd::new(EFD_NONBLOCK).unwrap(),
            #[cfg(feature = "guest_debug")]
            EventFd::new(EFD_NONBLOCK).unwrap(),
            SeccompAction::Allow,
            hypervisor::new().unwrap(),
            EventFd::new(EFD_NONBLOCK).unwrap(),
            GuestShutdownAction::default(),
            GuestResetAction::default(),
        )
        .unwrap()
    }

    pub(crate) fn create_dummy_vm_config() -> Box<VmConfig> {
        Box::new(VmConfig {
            cpus: CpusConfig {
                boot_vcpus: 1,
                max_vcpus: 1,
                topology: None,
                kvm_hyperv: false,
                #[cfg(target_arch = "x86_64")]
                kvm_hint_realtime: false,
                max_phys_bits: 46,
                affinity: Box::new([]),
                features: CpuFeatures::default(),
                nested: true,
                core_scheduling: CoreScheduling::default(),
                profile: CpuProfileConfig::default(),
                #[cfg(target_arch = "x86_64")]
                cpuid_overrides: Box::new([]),
            },
            memory: MemoryConfig {
                size: 536_870_912,
                mergeable: false,
                hotplug_method: HotplugMethod::VirtioMem,
                hotplug_size: None,
                hotplugged_size: None,
                shared: true,
                hugepages: false,
                hugepage_size: None,
                prefault: false,
                reserve: None,
                zones: Box::new([]),
                thp: true,
            },
            payload: Some(PayloadConfig {
                kernel: Some(PathBuf::from("/path/to/kernel")),
                firmware: None,
                cmdline: None,
                initramfs: None,
                #[cfg(feature = "igvm")]
                igvm: None,
                #[cfg(feature = "sev_snp")]
                host_data: None,
                #[cfg(feature = "fw_cfg")]
                fw_cfg_config: None,
            }),
            rate_limit_groups: Box::new([]),
            disks: vec![],
            net: vec![],
            rng: RngConfig {
                src: PathBuf::from("/dev/urandom"),
                pci_common: PciDeviceCommonConfig::default(),
            },
            balloon: None,
            fs: vec![],
            generic_vhost_user: vec![],
            pmem: vec![],
            serial: SerialConfig {
                output: ConsoleOutput::Null,
            },
            console: ConsoleConfig {
                // Caution: Don't use `Tty` to not mess with users terminal
                output: ConsoleOutput::Off,
                pci_common: PciDeviceCommonConfig::default(),
            },
            #[cfg(target_arch = "x86_64")]
            debug_console: DebugConsoleConfig::default(),
            devices: vec![],
            user_devices: vec![],
            vdpa: vec![],
            vsock: None,
            #[cfg(feature = "pvmemcontrol")]
            pvmemcontrol: None,
            pvpanic: false,
            iommu: false,
            numa: Box::new([]),
            watchdog: false,
            rtc: None,
            #[cfg(feature = "guest_debug")]
            gdb: false,
            pci_segments: Box::new([]),
            platform: None,
            tpm: None,
            landlock_enable: false,
            landlock_rules: Box::new([]),
            #[cfg(feature = "ivshmem")]
            ivshmem: None,
        })
    }

    pub(crate) fn test_fd() -> File {
        File::open("/dev/null").unwrap()
    }

    #[test]
    fn test_update_console_outputs() {
        let file = |path: &str| ConsoleOutput::File {
            file: PathBuf::from(path),
        };
        let mut config = create_dummy_vm_config();
        config.serial.output = file("/tmp/serial-old");
        config.console.output = file("/tmp/console-old");

        // `None` must keep the output of the respective console.
        config
            .update_console_outputs(Some(&file("/tmp/serial-new")), None)
            .expect("should update only the serial console");
        assert_eq!(config.serial.output, file("/tmp/serial-new"));
        assert_eq!(config.console.output, file("/tmp/console-old"));

        config
            .update_console_outputs(None, Some(&file("/tmp/console-new")))
            .expect("should update only the virtio console");
        assert_eq!(config.serial.output, file("/tmp/serial-new"));
        assert_eq!(config.console.output, file("/tmp/console-new"));

        config
            .update_console_outputs(Some(&file("/tmp/s")), Some(&file("/tmp/c")))
            .expect("should update both consoles");
        assert_eq!(config.serial.output, file("/tmp/s"));
        assert_eq!(config.console.output, file("/tmp/c"));

        assert_eq!(
            config.update_console_outputs(None, Some(&ConsoleOutput::Null)),
            Err(ValidationError::ConsoleOutputUpdateModeMismatch(
                file("/tmp/c"),
                ConsoleOutput::Null
            ))
        );

        let tee = |first, second| ConsoleOutput::Tee {
            tee: Box::new([first, second]),
        };
        config.serial.output = tee(
            ConsoleOutput::Pty {
                file: Some(PathBuf::from("/dev/pts/1")),
            },
            file("/tmp/serial-old.log"),
        );
        let updated_tee = tee(
            ConsoleOutput::Pty { file: None },
            file("/tmp/serial-new.log"),
        );
        config
            .update_console_outputs(Some(&updated_tee), None)
            .expect("should update tee console output");
        assert_eq!(config.serial.output, updated_tee);
    }

    #[test]
    fn test_vmm_vm_create() {
        let mut vmm = create_dummy_vmm();
        let config = create_dummy_vm_config();

        assert_matches!(vmm.vm_create(config.clone()), Ok(()));
        assert_matches!(vmm.vm_create(config), Err(VmError::VmAlreadyCreated));
    }

    #[test]
    fn test_vmm_lifecycle_errors_when_vm_is_not_created() {
        let mut vmm = create_dummy_vmm();

        assert_matches!(vmm.vm_pause(), Err(VmError::VmNotCreated));
        assert_matches!(vmm.vm_resume(), Err(VmError::VmNotCreated));
        assert_matches!(vmm.vm_power_button(), Err(VmError::VmNotCreated));
        assert_matches!(vmm.vm_shutdown(), Err(VmError::VmNotCreated));

        vmm.vm_create(create_dummy_vm_config()).unwrap();

        assert_matches!(vmm.vm_pause(), Err(VmError::VmNotRunning));
        assert_matches!(vmm.vm_resume(), Err(VmError::VmNotRunning));
        assert_matches!(vmm.vm_power_button(), Err(VmError::VmNotRunning));
        assert_matches!(vmm.vm_shutdown(), Err(VmError::VmNotRunning));
    }

    #[test]
    fn test_vmm_vm_cold_add_device() {
        let mut vmm = create_dummy_vmm();
        // SAFETY: This test input contains no inherited descriptors.
        let device_config = unsafe { DeviceConfig::parse("path=/path/to/device") }.unwrap();

        assert_matches!(
            vmm.vm_add_device(device_config.clone()),
            Err(VmError::VmNotCreated)
        );

        let _ = vmm.vm_create(create_dummy_vm_config());
        assert!(
            vmm.vm_config
                .as_ref()
                .unwrap()
                .lock()
                .unwrap()
                .devices
                .is_empty()
        );

        assert!(vmm.vm_add_device(device_config.clone()).unwrap().is_none());
        assert_eq!(
            vmm.vm_config
                .as_ref()
                .unwrap()
                .lock()
                .unwrap()
                .devices
                .len(),
            1
        );
        assert_eq!(
            vmm.vm_config.as_ref().unwrap().lock().unwrap().devices[0],
            device_config
        );
    }

    #[test]
    fn test_vmm_vm_cold_add_user_device() {
        let mut vmm = create_dummy_vmm();
        let user_device_config = UserDeviceConfig::parse("socket=/path/to/socket,id=8").unwrap();

        assert_matches!(
            vmm.vm_add_user_device(user_device_config.clone()),
            Err(VmError::VmNotCreated)
        );

        let _ = vmm.vm_create(create_dummy_vm_config());
        assert!(
            vmm.vm_config
                .as_ref()
                .unwrap()
                .lock()
                .unwrap()
                .user_devices
                .is_empty()
        );

        assert!(
            vmm.vm_add_user_device(user_device_config.clone())
                .unwrap()
                .is_none()
        );
        assert_eq!(
            vmm.vm_config
                .as_ref()
                .unwrap()
                .lock()
                .unwrap()
                .user_devices
                .len(),
            1
        );
        assert_eq!(
            vmm.vm_config.as_ref().unwrap().lock().unwrap().user_devices[0],
            user_device_config
        );
    }

    #[test]
    fn test_vmm_vm_cold_resize_validates_config() {
        let mut vmm = create_dummy_vmm();
        let mut config = create_dummy_vm_config();
        config.cpus.boot_vcpus = 2;
        config.cpus.max_vcpus = 4;
        config.disks =
            vec![DiskConfig::parse("path=/path/to_file,image_type=raw,num_queues=2").unwrap()];
        config.balloon = Some(BalloonConfig::parse("size=128M").unwrap());
        let _ = vmm.vm_create(config);
        let config = vmm.vm_config.clone().unwrap();

        assert_matches!(
            vmm.vm_resize(Some(1), None, None),
            Err(VmError::ConfigValidation(ValidationError::TooManyQueues(
                2, 1
            )))
        );
        assert_eq!(config.lock().unwrap().cpus.boot_vcpus, 2);

        assert_matches!(
            vmm.vm_resize(None, None, Some(512 << 20)),
            Err(VmError::ConfigValidation(
                ValidationError::BalloonLargerThanRam(_, _)
            ))
        );
        assert_eq!(
            config.lock().unwrap().balloon.as_ref().unwrap().size,
            128 << 20
        );

        vmm.vm_resize(Some(4), None, Some(256 << 20)).unwrap();
        assert_eq!(config.lock().unwrap().cpus.boot_vcpus, 4);
        assert_eq!(
            config.lock().unwrap().balloon.as_ref().unwrap().size,
            256 << 20
        );
    }

    #[test]
    fn test_vmm_vm_cold_resize_zone_validates_config() {
        let mut vmm = create_dummy_vmm();
        let mut config = create_dummy_vm_config();
        config.memory = MemoryConfig::parse("size=0", vec!["id=mem0,size=512M"]).unwrap();
        config.balloon = Some(BalloonConfig::parse("size=256M").unwrap());
        let _ = vmm.vm_create(config);
        let config = vmm.vm_config.clone().unwrap();

        assert_matches!(
            vmm.vm_resize_zone("mem0".to_string(), 256 << 20),
            Err(VmError::ConfigValidation(
                ValidationError::BalloonLargerThanRam(_, _)
            ))
        );
        assert_eq!(config.lock().unwrap().memory.zones[0].size, 512 << 20);

        vmm.vm_resize_zone("mem0".to_string(), 1 << 30).unwrap();
        assert_eq!(config.lock().unwrap().memory.zones[0].size, 1 << 30);
    }

    #[test]
    fn test_vmm_vm_cold_add_disk() {
        let mut vmm = create_dummy_vmm();
        let disk_config = DiskConfig::parse("path=/path/to_file,image_type=raw").unwrap();

        assert_matches!(
            vmm.vm_add_disk(disk_config.clone()),
            Err(VmError::VmNotCreated)
        );

        let _ = vmm.vm_create(create_dummy_vm_config());
        assert!(
            vmm.vm_config
                .as_ref()
                .unwrap()
                .lock()
                .unwrap()
                .disks
                .is_empty()
        );

        assert!(vmm.vm_add_disk(disk_config.clone()).unwrap().is_none());
        assert_eq!(
            vmm.vm_config.as_ref().unwrap().lock().unwrap().disks.len(),
            1
        );
        assert_eq!(
            vmm.vm_config.as_ref().unwrap().lock().unwrap().disks[0],
            disk_config
        );
    }

    #[test]
    fn test_vmm_vm_cold_add_fs() {
        let mut vmm = create_dummy_vmm();
        let fs_config = FsConfig::parse("tag=mytag,socket=/tmp/sock").unwrap();

        assert_matches!(vmm.vm_add_fs(fs_config.clone()), Err(VmError::VmNotCreated));

        let _ = vmm.vm_create(create_dummy_vm_config());
        assert!(
            vmm.vm_config
                .as_ref()
                .unwrap()
                .lock()
                .unwrap()
                .fs
                .is_empty()
        );

        assert!(vmm.vm_add_fs(fs_config.clone()).unwrap().is_none());
        assert_eq!(vmm.vm_config.as_ref().unwrap().lock().unwrap().fs.len(), 1);
        assert_eq!(
            vmm.vm_config.as_ref().unwrap().lock().unwrap().fs[0],
            fs_config
        );
    }

    #[test]
    fn test_vmm_vm_cold_add_generic_vhost_user() {
        let mut vmm = create_dummy_vmm();
        let generic_vhost_user_config =
            GenericVhostUserConfig::parse("device_type=26,socket=/tmp/sock,queue_sizes=[1024]")
                .unwrap();

        assert_matches!(
            vmm.vm_add_generic_vhost_user(generic_vhost_user_config.clone()),
            Err(VmError::VmNotCreated)
        );

        let _ = vmm.vm_create(create_dummy_vm_config());
        assert!(
            vmm.vm_config
                .as_ref()
                .unwrap()
                .lock()
                .unwrap()
                .generic_vhost_user
                .is_empty()
        );

        assert!(
            vmm.vm_add_generic_vhost_user(generic_vhost_user_config.clone())
                .unwrap()
                .is_none()
        );
        assert_eq!(
            vmm.vm_config
                .as_ref()
                .unwrap()
                .lock()
                .unwrap()
                .generic_vhost_user
                .len(),
            1
        );
        assert_eq!(
            vmm.vm_config
                .as_ref()
                .unwrap()
                .lock()
                .unwrap()
                .generic_vhost_user[0],
            generic_vhost_user_config
        );
    }

    #[test]
    fn test_vmm_vm_cold_add_pmem() {
        let mut vmm = create_dummy_vmm();
        let pmem_config = PmemConfig::parse("file=/tmp/pmem,size=128M").unwrap();

        assert_matches!(
            vmm.vm_add_pmem(pmem_config.clone()),
            Err(VmError::VmNotCreated)
        );

        let _ = vmm.vm_create(create_dummy_vm_config());
        assert!(
            vmm.vm_config
                .as_ref()
                .unwrap()
                .lock()
                .unwrap()
                .pmem
                .is_empty()
        );

        assert!(vmm.vm_add_pmem(pmem_config.clone()).unwrap().is_none());
        assert_eq!(
            vmm.vm_config.as_ref().unwrap().lock().unwrap().pmem.len(),
            1
        );
        assert_eq!(
            vmm.vm_config.as_ref().unwrap().lock().unwrap().pmem[0],
            pmem_config
        );
    }

    #[test]
    fn test_vmm_vm_cold_add_net() {
        let mut vmm = create_dummy_vmm();
        // SAFETY: This test input contains no inherited descriptors.
        let net_config = unsafe {
            NetConfig::parse(
                "mac=de:ad:be:ef:12:34,host_mac=12:34:de:ad:be:ef,vhost_user=true,socket=/tmp/sock",
            )
        }
        .unwrap();

        assert_matches!(
            vmm.vm_add_net(net_config.clone()),
            Err(VmError::VmNotCreated)
        );

        let _ = vmm.vm_create(create_dummy_vm_config());
        assert!(
            vmm.vm_config
                .as_ref()
                .unwrap()
                .lock()
                .unwrap()
                .net
                .is_empty()
        );

        assert!(vmm.vm_add_net(net_config.clone()).unwrap().is_none());
        assert_eq!(vmm.vm_config.as_ref().unwrap().lock().unwrap().net.len(), 1);
        assert_eq!(
            vmm.vm_config.as_ref().unwrap().lock().unwrap().net[0],
            net_config
        );
    }

    #[test]
    fn test_vmm_vm_cold_add_vdpa() {
        let mut vmm = create_dummy_vmm();
        let vdpa_config = VdpaConfig::parse("path=/dev/vhost-vdpa,num_queues=2").unwrap();

        assert_matches!(
            vmm.vm_add_vdpa(vdpa_config.clone()),
            Err(VmError::VmNotCreated)
        );

        let _ = vmm.vm_create(create_dummy_vm_config());
        assert!(
            vmm.vm_config
                .as_ref()
                .unwrap()
                .lock()
                .unwrap()
                .vdpa
                .is_empty()
        );

        assert!(vmm.vm_add_vdpa(vdpa_config.clone()).unwrap().is_none());
        assert_eq!(
            vmm.vm_config.as_ref().unwrap().lock().unwrap().vdpa.len(),
            1
        );
        assert_eq!(
            vmm.vm_config.as_ref().unwrap().lock().unwrap().vdpa[0],
            vdpa_config
        );
    }

    #[test]
    fn test_vmm_vm_cold_add_vsock() {
        let mut vmm = create_dummy_vmm();
        let vsock_config = VsockConfig::parse("socket=/tmp/sock,cid=3,iommu=on").unwrap();

        assert_matches!(
            vmm.vm_add_vsock(vsock_config.clone()),
            Err(VmError::VmNotCreated)
        );

        let _ = vmm.vm_create(create_dummy_vm_config());
        assert!(
            vmm.vm_config
                .as_ref()
                .unwrap()
                .lock()
                .unwrap()
                .vsock
                .is_none()
        );

        assert!(vmm.vm_add_vsock(vsock_config.clone()).unwrap().is_none());
        assert_eq!(
            vmm.vm_config
                .as_ref()
                .unwrap()
                .lock()
                .unwrap()
                .vsock
                .clone()
                .unwrap(),
            vsock_config
        );
    }

    #[test]
    fn test_updates_memory_zones() {
        const NEW_NUMA_NODE1: u32 = 3;
        const NEW_NUMA_NODE2: u32 = 2;

        let mut dummy_config = create_dummy_vm_config();
        let memzone_updates = vec![
            VmMemoryZoneUpdateData {
                id: "zone1".to_string(),
                host_numa_node: NEW_NUMA_NODE1,
            },
            VmMemoryZoneUpdateData {
                id: "zone2".to_string(),
                host_numa_node: NEW_NUMA_NODE2,
            },
        ];

        // No zones configured in the original config -> Error
        dummy_config.memory.zones = Box::new([]);
        let result = update_memory_zones(
            &memzone_updates,
            &Arc::new(Mutex::new(*dummy_config.clone())),
        );
        assert_matches!(
            result,
            Err(MemoryZoneUpdateError::NoZones),
            "Expected `Err(MemoryZoneUpdateError::NoZones)` but got {result:?}"
        );

        // More zone updates than originally specified zones -> Error
        dummy_config.memory.zones = Box::new([MemoryZoneConfig {
            host_numa_node: Some(0),
            id: "zone1".to_string(),
            ..Default::default()
        }]);
        let result = update_memory_zones(
            &memzone_updates,
            &Arc::new(Mutex::new(*dummy_config.clone())),
        );
        assert_matches!(
            result,
            Err(MemoryZoneUpdateError::ZoneNotFound(ref id)) if id=="zone2",
            "Expected `Err(MemoryZoneUpdateError::ZoneNotFound(\"zone2\"))` but got {result:?}"
        );

        // The second zone update does not match -> Error
        dummy_config.memory.zones = Box::new([
            MemoryZoneConfig {
                host_numa_node: Some(0),
                id: "zone1".to_string(),
                ..Default::default()
            },
            MemoryZoneConfig {
                host_numa_node: Some(1),
                id: "zone3".to_string(),
                ..Default::default()
            },
        ]);
        let result = update_memory_zones(
            &memzone_updates,
            &Arc::new(Mutex::new(*dummy_config.clone())),
        );
        assert_matches!(
            result,
            Err(MemoryZoneUpdateError::ZoneNotFound(ref id)) if id=="zone2",
            "Expected `Err(MemoryZoneUpdateError::ZoneNotFound(\"zone2\"))` but got {result:?}"
        );

        // List contains two updates for the same memory Zone -> Error
        dummy_config.memory.zones = Box::new([
            MemoryZoneConfig {
                host_numa_node: Some(0),
                id: "zone1".to_string(),
                ..Default::default()
            },
            MemoryZoneConfig {
                host_numa_node: Some(1),
                id: "zone3".to_string(),
                ..Default::default()
            },
        ]);

        let memzone_updates = vec![
            VmMemoryZoneUpdateData {
                id: "zone1".to_string(),
                host_numa_node: NEW_NUMA_NODE1,
            },
            VmMemoryZoneUpdateData {
                id: "zone1".to_string(),
                host_numa_node: NEW_NUMA_NODE2,
            },
        ];
        let result = update_memory_zones(
            &memzone_updates,
            &Arc::new(Mutex::new(*dummy_config.clone())),
        );
        assert_matches!(
            result,
            Err(MemoryZoneUpdateError::MultipleUpdates(ref id)) if id=="zone1",
            "Expected `Err(MemoryZoneUpdateError::MultipleUpdates(\"zone1\"))` but got {result:?}"
        );

        // The update works. Result is okay and the update is written to the config
        dummy_config.memory.zones = Box::new([
            MemoryZoneConfig {
                host_numa_node: Some(0),
                id: "zone1".to_string(),
                ..Default::default()
            },
            MemoryZoneConfig {
                host_numa_node: Some(1),
                id: "zone2".to_string(),
                ..Default::default()
            },
        ]);

        let memzone_updates = vec![
            VmMemoryZoneUpdateData {
                id: "zone1".to_string(),
                host_numa_node: NEW_NUMA_NODE1,
            },
            VmMemoryZoneUpdateData {
                id: "zone2".to_string(),
                host_numa_node: NEW_NUMA_NODE2,
            },
        ];
        let dummy_config = Arc::new(Mutex::new(*dummy_config));
        let result = update_memory_zones(&memzone_updates, &dummy_config);
        assert_matches!(
            result,
            Ok(()),
            "Result should have been Ok(()) but got {result:?}"
        );
        let result_zones = dummy_config.lock().unwrap().memory.zones.clone();
        assert_eq!(
            result_zones[0].host_numa_node,
            Some(NEW_NUMA_NODE1),
            "Expected \"zone1\" to be updated to {NEW_NUMA_NODE1:?}"
        );
        assert_eq!(
            result_zones[1].host_numa_node,
            Some(NEW_NUMA_NODE2),
            "Expected \"zone2\" to be updated to {NEW_NUMA_NODE2:?}"
        );
    }
}
