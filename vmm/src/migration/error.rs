// Copyright © 2026 Cyberus Technology GmbH
//
// SPDX-License-Identifier: Apache-2.0
//

use std::io;
use std::sync::mpsc::RecvTimeoutError;
use std::time::Duration;

use thiserror::Error;
use vm_memory::GuestMemoryError;
use vm_migration::ComponentError;
use vm_migration::protocol::Command;
use vm_migration::protocol::ProtocolError;
use vm_migration::tls::TlsError;
use vmm_sys_util::errno;

use crate::MemoryZoneUpdateError;
use crate::ValidationError;
use crate::api::MigrationMode;
use crate::api::VmReceiveMigrationConfigError;
use crate::api::VmSendMigrationConfigError;
use crate::console_devices::ConsoleDeviceError;
use crate::external_fds::UpdateFdsError;
use crate::landlock::LandlockError;
use crate::memory_manager::Error as MemoryManagerError;
use crate::migration::SnapshotError;
use crate::migration::transport::ConnectionError;
use crate::migration::transport::TransportError;
use crate::migration::transport::WorkerError;
use crate::vm::Error as VmError;
use crate::vm::VmState;

/// Error of a live migration, on the sending or the receiving side.
#[derive(Debug, Error)]
pub enum MigrationError {
    #[error("Migration was cancelled")]
    Cancelled,

    #[error("The request conflicts with current state")]
    Conflict(#[source] MigrationConflictError),

    #[error("Error sending the VM")]
    Send(#[source] MigrationSendError),

    #[error("Error receiving the VM")]
    Receive(#[source] MigrationReceiveError),

    #[error("Error setting up the received VM")]
    VmSetup(#[source] VmSetupError),

    #[error("Postcopy migration failed")]
    Postcopy(#[source] PostcopyError),

    #[error("Error transferring the migration data")]
    Transport(#[source] TransportError),

    #[error("Migration connection failed")]
    Connection(#[source] ConnectionError),

    #[error("Migration worker failed")]
    Worker(#[source] WorkerError),

    #[error("Migration protocol error")]
    Protocol(#[source] ProtocolError),

    #[error("Error setting up a TLS-encrypted connection")]
    Tls(#[source] TlsError),

    #[error("Socket error")]
    Socket(#[source] io::Error),

    #[error("Error in a VM component")]
    Component(#[source] ComponentError),
}

#[derive(Debug, Error)]
pub enum MigrationConflictError {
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
pub enum MigrationSendError {
    #[error("VM is not running")]
    VmNotRunning,

    #[error("VM is not running or paused: {0:?}")]
    VmNotRunningOrPaused(VmState),

    #[error("Invalid send migration configuration")]
    InvalidConfig(#[source] VmSendMigrationConfigError),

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
        source: ProtocolError,
    },

    #[error("Error receiving the response to the memory fd for slot {slot}")]
    MemoryFdResponse {
        slot: u32,
        #[source]
        source: ProtocolError,
    },

    #[error("Error sending memory fd for slot {slot}")]
    SendMemoryFd {
        slot: u32,
        #[source]
        source: errno::Error,
    },

    #[error(
        "Unexpected memory transfer configuration: socket:{socket}, mode:{mode:?}"
    )]
    UnexpectedMemoryTransfer { socket: String, mode: MigrationMode },

    #[error("Error spawning the migration worker")]
    SpawnWorker(#[source] io::Error),

    #[error("Failed to release a disk lock")]
    ReleaseDiskLocks(#[source] VmError),
}

#[derive(Debug, Error)]
pub enum MigrationReceiveError {
    #[error("Invalid receive migration configuration")]
    InvalidConfig(#[source] VmReceiveMigrationConfigError),

    #[error("Error receiving slot from socket")]
    ReceiveMemoryFd(#[source] errno::Error),

    #[error("No memory FD received for memory slot {slot}")]
    MissingMemoryFd { slot: u32 },

    #[error(
        "Cannot receive memory FDs over a {socket} socket, only over a UNIX socket"
    )]
    UnsupportedSocketType { socket: String },

    #[error(
        "Can't handle command {command:?} in current receive state {state}"
    )]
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
        source: ProtocolError,
    },

    #[error("Migration command {command:?} failed")]
    HandleCommand {
        command: Command,
        #[source]
        source: Box<MigrationError>,
    },

    #[error("Failed to acknowledge command {command:?}")]
    AcknowledgeCommand {
        command: Command,
        #[source]
        source: ProtocolError,
    },

    #[error("Error deserialising config")]
    DeserializeConfig(#[source] serde_json::Error),

    #[error("Error deserialising snapshot")]
    DeserializeSnapshot(#[source] serde_json::Error),

    #[error("Invalid VM state")]
    InvalidState(#[source] SnapshotError),

    #[error("Incompatible VM state")]
    IncompatibleState(#[source] SnapshotError),

    #[error("Error updating the external FDs")]
    UpdateFds(#[source] UpdateFdsError),
}

#[derive(Debug, Error)]
pub enum VmSetupError {
    #[cfg(all(feature = "kvm", target_arch = "x86_64"))]
    #[error("Error enabling AMX state components")]
    EnableAmxStateComponents(#[source] hypervisor::HypervisorError),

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
pub enum PostcopyError {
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

    #[error("Postcopy migration is incompatible with the VM configuration")]
    IncompatibleConfig(#[source] ValidationError),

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
