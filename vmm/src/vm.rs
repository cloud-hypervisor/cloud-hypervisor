// Copyright © 2020, Oracle and/or its affiliates.
//
// Copyright 2018 Amazon.com, Inc. or its affiliates. All Rights Reserved.
//
// Portions Copyright 2017 The Chromium OS Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE-BSD-3-Clause file.
//
// Copyright © 2019 Intel Corporation
//
// SPDX-License-Identifier: Apache-2.0 AND BSD-3-Clause
//

use std::cmp;
use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::collections::HashMap;
#[cfg(feature = "fw_cfg")]
use std::ffi;
use std::fs::File;
use std::fs::OpenOptions;
use std::io::Seek;
use std::io::SeekFrom;
use std::io::Write;
use std::io::{self};
use std::num::NonZeroU32;
use std::ops::Deref;
use std::os::unix::net::UnixStream;
use std::panic::AssertUnwindSafe;
use std::panic::catch_unwind;
use std::path::PathBuf;
use std::process::exit;
use std::result;
use std::str;
use std::sync::Arc;
use std::sync::Mutex;
use std::thread;
#[cfg(not(target_arch = "riscv64"))]
use std::time::Instant;

use arch::EntryPoint;
use arch::NumaNode;
use arch::NumaNodes;
#[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
use arch::PciSpaceInfo;
use arch::get_host_cpu_phys_bits;
use arch::layout;
#[cfg(target_arch = "x86_64")]
use arch::layout::KVM_IDENTITY_MAP_START;
#[cfg(target_arch = "x86_64")]
use arch::layout::KVM_TSS_START;
#[cfg(not(target_arch = "x86_64"))]
use arch::uefi;
use devices::AcpiNotificationFlags;
#[cfg(feature = "fw_cfg")]
use devices::legacy::fw_cfg;
#[cfg(feature = "fw_cfg")]
use devices::legacy::fw_cfg::FwCfgItem;
use event_monitor::event;
#[cfg(all(target_arch = "aarch64", feature = "guest_debug"))]
use gdbstub_arch::aarch64::reg::AArch64CoreRegs as CoreRegs;
#[cfg(all(target_arch = "x86_64", feature = "guest_debug"))]
use gdbstub_arch::x86::reg::X86_64CoreRegs as CoreRegs;
use hypervisor::HypervisorVmConfig;
use hypervisor::HypervisorVmError;
use hypervisor::VmOps;
#[cfg(target_arch = "aarch64")]
use hypervisor::arch::aarch64::regs::AARCH64_PMU_IRQ;
#[cfg(all(feature = "kvm", target_arch = "x86_64"))]
use hypervisor::arch::x86;
#[cfg(all(feature = "kvm", feature = "sev_snp"))]
use hypervisor::kvm::BOOTLOADER_SIZE;
#[cfg(all(feature = "kvm", feature = "sev_snp"))]
use hypervisor::kvm::BOOTLOADER_START;
#[cfg(all(feature = "kvm", feature = "sev_snp"))]
use hypervisor::kvm::KVM_VMSA_PAGE_ADDRESS;
#[cfg(all(feature = "kvm", feature = "sev_snp"))]
use hypervisor::kvm::KVM_VMSA_PAGE_SIZE;
#[cfg(feature = "igvm")]
use igvm::IgvmFile;
use libc::SIGWINCH;
use libc::termios;
use linux_loader::cmdline;
use linux_loader::cmdline::Cmdline;
#[cfg(all(target_arch = "x86_64", feature = "guest_debug"))]
use linux_loader::elf;
use linux_loader::loader;
use linux_loader::loader::KernelLoader;
#[cfg(target_arch = "x86_64")]
use linux_loader::loader::bzimage::BzImage;
#[cfg(target_arch = "x86_64")]
use linux_loader::loader::elf::PvhBootCapability::PvhEntryPresent;
#[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
use linux_loader::loader::pe::Error::InvalidImageMagicNumber;
use log::debug;
use log::error;
use log::info;
use log::warn;
use seccompiler::SeccompAction;
use serde::Deserialize;
use serde::Serialize;
use thiserror::Error;
use tracer::trace_scoped;
use util::flatten_error_chain_to_string;
use vm_device::Bus;
use vm_memory::Bytes;
use vm_memory::GuestAddress;
use vm_memory::GuestAddressSpace;
use vm_memory::GuestMemoryBackend;
use vm_migration::ComponentError;
use vm_migration::Migratable;
use vm_migration::Pausable;
use vm_migration::Snapshot;
use vm_migration::Snapshottable;
use vm_migration::protocol::Command;
use vm_migration::protocol::MemoryRangeTable;
use vm_migration::protocol::Request;
use vm_migration::protocol::Response;
use vm_migration::snapshot_from_id;
use vmm_sys_util::eventfd::EventFd;
use vmm_sys_util::sock_ctrl_msg::ScmSocket;

use crate::CPU_MANAGER_SNAPSHOT_ID;
use crate::DEVICE_MANAGER_SNAPSHOT_ID;
use crate::GuestMemory;
use crate::MEMORY_MANAGER_SNAPSHOT_ID;
use crate::MemoryZoneUpdateError;
use crate::PciDeviceInfo;
use crate::acpi;
use crate::config::DEFAULT_RESTORE_PAGEFAULT_HANDLERS;
use crate::config::MemoryRestoreMode;
use crate::config::ValidationError;
use crate::config::VmSnapshotConfig;
use crate::console_devices::ConsoleDeviceError;
use crate::console_devices::ConsoleInfo;
#[cfg(all(target_arch = "x86_64", feature = "guest_debug"))]
use crate::coredump::CpuElf64Writable;
#[cfg(all(target_arch = "x86_64", feature = "guest_debug"))]
use crate::coredump::DumpState;
#[cfg(all(target_arch = "x86_64", feature = "guest_debug"))]
use crate::coredump::Elf64Writable;
#[cfg(all(target_arch = "x86_64", feature = "guest_debug"))]
use crate::coredump::GuestDebuggable;
#[cfg(all(target_arch = "x86_64", feature = "guest_debug"))]
use crate::coredump::GuestDebuggableError;
#[cfg(all(target_arch = "x86_64", feature = "guest_debug"))]
use crate::coredump::NoteDescType;
use crate::cpu;
#[cfg(feature = "sev_snp")]
use crate::cvm::sev_snp;
#[cfg(all(feature = "kvm", feature = "sev_snp", feature = "fw_cfg"))]
use crate::cvm::sev_snp::MeasuredBootInfo;
use crate::device_manager::DeviceManager;
use crate::device_manager::DeviceManagerError;
use crate::device_tree::DeviceTree;
use crate::external_fds::UpdateFdsError;
#[cfg(feature = "guest_debug")]
use crate::gdb::Debuggable;
#[cfg(feature = "guest_debug")]
use crate::gdb::DebuggableError;
#[cfg(feature = "guest_debug")]
use crate::gdb::GdbRequestPayload;
#[cfg(feature = "guest_debug")]
use crate::gdb::GdbResponsePayload;
#[cfg(feature = "igvm")]
use crate::igvm::igvm_loader;
#[cfg(feature = "igvm")]
use crate::igvm::isolation_type;
#[cfg(feature = "igvm")]
use crate::igvm::parse_igvm;
use crate::landlock::LandlockError;
use crate::memory_manager::Error as MemoryManagerError;
use crate::memory_manager::MemoryManager;
use crate::memory_manager::MemoryManagerSnapshotData;
use crate::memory_manager::MemoryRangePolicy;
use crate::migration::SNAPSHOT_CONFIG_FILE;
use crate::migration::SNAPSHOT_STATE_FILE;
use crate::migration::SnapshotError;
use crate::migration::error::MigrationSendError;
use crate::migration::error::VmSetupError;
use crate::migration::get_vm_snapshot;
#[cfg(all(target_arch = "x86_64", feature = "guest_debug"))]
use crate::migration::url_to_file;
use crate::migration::url_to_path;
use crate::vm_config::DeviceConfig;
use crate::vm_config::DiskConfig;
use crate::vm_config::FsConfig;
#[cfg(feature = "fw_cfg")]
use crate::vm_config::FwCfgConfig;
use crate::vm_config::GenericVhostUserConfig;
use crate::vm_config::HotplugMethod;
use crate::vm_config::NetConfig;
use crate::vm_config::NumaConfig;
use crate::vm_config::PayloadConfig;
use crate::vm_config::PmemConfig;
use crate::vm_config::UserDeviceConfig;
use crate::vm_config::VdpaConfig;
use crate::vm_config::VmConfig;
#[cfg(feature = "sev_snp")]
use crate::vm_config::VmType;
use crate::vm_config::VsockConfig;

/// Errors associated with VM management
#[derive(Debug, Error)]
pub enum Error {
    #[error("Cannot open kernel file {path:?}")]
    KernelFile {
        path: PathBuf,
        #[source]
        source: io::Error,
    },

    #[error("Cannot open initramfs file {path:?}")]
    InitramfsFile {
        path: PathBuf,
        #[source]
        source: io::Error,
    },

    #[error("Cannot load the kernel into memory")]
    KernelLoad(#[source] loader::Error),

    #[cfg(target_arch = "aarch64")]
    #[error("Cannot load the UEFI binary in memory")]
    UefiLoad(#[source] arch::aarch64::uefi::Error),

    #[cfg(target_arch = "riscv64")]
    #[error("Cannot load the UEFI binary in memory")]
    UefiLoad(#[source] arch::riscv64::uefi::Error),

    #[error("Cannot load the initramfs into memory")]
    InitramfsLoad(#[source] io::Error),

    #[error("Cannot determine initramfs load address")]
    InitramfsAddress(#[source] arch::Error),

    #[error("Cannot read initramfs into guest memory")]
    InitramfsRead(#[source] vm_memory::GuestMemoryError),

    #[error("Cannot load the kernel command line in memory")]
    LoadCmdLine(#[source] loader::Error),

    #[error("Failed to apply landlock config during vm_create")]
    ApplyLandlock(#[source] LandlockError),

    #[error("Cannot modify the kernel command line")]
    CmdLineInsertStr(#[source] cmdline::Error),

    #[error("Cannot create the kernel command line")]
    CmdLineCreate(#[source] cmdline::Error),

    #[error("Cannot configure system")]
    ConfigureSystem(#[source] arch::Error),

    #[error("Error from device manager")]
    DeviceManager(#[source] DeviceManagerError),

    #[error("Error initializing VM")]
    InitializeVm(#[source] hypervisor::HypervisorVmError),

    #[error("Error creating VM")]
    CreateVm(#[source] hypervisor::HypervisorError),

    #[error("No device with id {0:?} to remove")]
    NoDeviceToRemove(String),

    #[error("Cannot spawn a signal handler thread")]
    SignalHandlerSpawn(#[source] io::Error),

    #[error("VM config is missing")]
    VmMissingConfig,

    #[error("VM is not created")]
    VmNotCreated,

    #[error("VM is already created")]
    VmAlreadyCreated,

    #[error("VM is not running")]
    VmNotRunning,

    #[error("VM is currently migrating and can't be modified")]
    VmMigrating,

    #[error("VM on-demand memory restore is still in progress")]
    VmRestoring,

    #[error("Cannot clone EventFd")]
    EventFdClone(#[source] io::Error),

    #[error("Invalid VM state transition: {0:?} to {1:?}")]
    InvalidStateTransition(VmState, VmState),

    #[error("Error from CPU manager")]
    CpuManager(#[source] cpu::Error),

    #[error("Cannot pause VM")]
    Pause(#[source] ComponentError),

    #[error("Cannot resume VM")]
    Resume(#[source] ComponentError),

    #[error("Memory manager error")]
    MemoryManager(#[source] MemoryManagerError),

    #[error("Cannot snapshot VM")]
    Snapshot(#[source] ComponentError),

    #[error("Cannot restore VM")]
    Restore(#[source] ComponentError),

    #[error("Cannot send VM snapshot")]
    SnapshotSend(#[source] SnapshotError),

    #[error("Cannot read VM snapshot")]
    SnapshotRead(#[source] SnapshotError),

    #[error("Error checking the CPU compatibility of the VM snapshot")]
    CpuidCompatibility(#[source] Box<VmSetupError>),

    #[error("Invalid restore source URL")]
    InvalidRestoreSourceUrl,

    #[error("Failed to validate config")]
    ConfigValidation(#[source] ValidationError),

    #[error("Too many virtio-vsock devices")]
    TooManyVsockDevices,

    #[error("Failed serializing into JSON")]
    SerializeJson(#[source] serde_json::Error),

    #[error("Invalid NUMA configuration")]
    InvalidNumaConfig(#[source] NumaConfigError),

    #[error("Cannot create seccomp filter")]
    CreateSeccompFilter(#[source] seccompiler::Error),

    #[error("Cannot apply seccomp filter")]
    ApplySeccompFilter(#[source] seccompiler::Error),

    #[error("Unknown memory zone {0}")]
    UnknownMemoryZone(String),

    #[error("Cannot activate virtio devices")]
    ActivateVirtioDevices(#[source] DeviceManagerError),

    #[error("Error triggering power button")]
    PowerButton(#[source] DeviceManagerError),

    #[error("ELF image has no PVH entry point")]
    KernelMissingPvhHeader,

    #[error("Cannot open firmware file {path:?}")]
    FirmwareFile {
        path: PathBuf,
        #[source]
        source: io::Error,
    },

    #[cfg(feature = "sev_snp")]
    #[error("Error enabling SEV-SNP VM")]
    InitializeSevSnpVm(#[source] hypervisor::HypervisorVmError),

    #[cfg(feature = "guest_debug")]
    #[error("Error debugging VM")]
    Debug(#[source] DebuggableError),

    #[error("Error spawning kernel loading thread")]
    KernelLoadThreadSpawn(#[source] io::Error),

    #[error("Error joining kernel loading thread")]
    KernelLoadThreadJoin,

    #[cfg(all(target_arch = "x86_64", feature = "guest_debug"))]
    #[error("Error coredumping VM")]
    Coredump(#[source] GuestDebuggableError),

    #[cfg(feature = "igvm")]
    #[error("Cannot load the igvm into memory")]
    IgvmLoad(#[source] igvm_loader::Error),

    #[error("Error injecting NMI")]
    ErrorNmi(#[source] cpu::Error),

    #[error("Error resuming the VM")]
    ResumeVm(#[source] hypervisor::HypervisorVmError),

    #[error("Error creating console devices")]
    CreateConsoleDevices(#[source] ConsoleDeviceError),

    #[error("Error locking disk images: Another instance likely holds a lock")]
    LockingError(#[source] DeviceManagerError),

    #[error("Error creating ACPI tables")]
    CreatingAcpiTables(#[source] acpi::Error),

    #[cfg(feature = "fw_cfg")]
    #[error("Cannot open fw_cfg item file {path:?}")]
    AddingFwCfgItem {
        path: PathBuf,
        #[source]
        source: io::Error,
    },

    #[cfg(feature = "fw_cfg")]
    #[error("Error populating fw_cfg")]
    ErrorPopulatingFwCfg(#[source] io::Error),

    #[cfg(feature = "fw_cfg")]
    #[error("Error using fw_cfg while disabled")]
    FwCfgDisabled,

    /// Cannot apply NUMA memory zone updates
    #[error("Error applying memory zone updates")]
    ApplyMemoryZoneUpdate(#[source] MemoryZoneUpdateError),

    /// Error updating file descriptors.
    #[error("Error updating file descriptors")]
    FdUpdate(#[from] UpdateFdsError),
}
pub type Result<T> = result::Result<T, Error>;

#[derive(Debug, Error)]
enum MigratableVmError {
    #[error("Invalid transition")]
    InvalidTransition(#[source] Error),

    #[error("Error activating pending virtio devices")]
    ActivateVirtioDevices(#[source] Error),

    #[error("Could not capture guest clock")]
    CaptureGuestClock(#[source] hypervisor::HypervisorVmError),

    #[error("Could not restore guest clock")]
    RestoreGuestClock(#[source] hypervisor::HypervisorVmError),

    #[error("Could not pause the VM")]
    PauseVm(#[source] hypervisor::HypervisorVmError),

    #[error("Could not resume the VM")]
    ResumeVm(#[source] hypervisor::HypervisorVmError),

    #[cfg(target_arch = "aarch64")]
    #[error("Snapshot not supported with aarch64 nested virtualization")]
    SnapshotNestedVirtualization,

    #[error("Cannot snapshot the VM in state {0:?}, it must be paused")]
    SnapshotNotPaused(VmState),
}

/// Errors in the guest NUMA node configuration.
#[derive(Debug, Error)]
pub enum NumaConfigError {
    #[error("NUMA node {0} is defined more than once")]
    DuplicateNode(u32),

    #[error("NUMA node {node} uses unknown memory zone {zone}")]
    UnknownMemoryZone { node: u32, zone: String },

    #[error(
        "NUMA node {node} sets a distance to unknown NUMA node {destination}"
    )]
    UnknownDestination { node: u32, destination: u32 },

    #[error(
        "NUMA node {node} sets the distance to NUMA node {destination} more than once"
    )]
    DuplicateDistance { node: u32, destination: u32 },
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub enum VmState {
    Created,
    Running,
    Shutdown,
    Paused,
    BreakPoint,
}

impl VmState {
    fn valid_transition(self, new_state: VmState) -> Result<()> {
        match self {
            VmState::Created => match new_state {
                VmState::Created => {
                    Err(Error::InvalidStateTransition(self, new_state))
                }
                VmState::Running
                | VmState::Paused
                | VmState::BreakPoint
                | VmState::Shutdown => Ok(()),
            },

            VmState::Running => match new_state {
                VmState::Created | VmState::Running => {
                    Err(Error::InvalidStateTransition(self, new_state))
                }
                VmState::Paused | VmState::Shutdown | VmState::BreakPoint => {
                    Ok(())
                }
            },

            VmState::Shutdown => match new_state {
                VmState::Paused
                | VmState::Created
                | VmState::Shutdown
                | VmState::BreakPoint => {
                    Err(Error::InvalidStateTransition(self, new_state))
                }
                VmState::Running => Ok(()),
            },

            VmState::Paused => match new_state {
                VmState::Created | VmState::Paused | VmState::BreakPoint => {
                    Err(Error::InvalidStateTransition(self, new_state))
                }
                VmState::Running | VmState::Shutdown => Ok(()),
            },
            VmState::BreakPoint => match new_state {
                VmState::Created | VmState::Running => Ok(()),
                _ => Err(Error::InvalidStateTransition(self, new_state)),
            },
        }
    }
}

struct VmOpsHandler {
    memory: GuestMemory,
    #[cfg(target_arch = "x86_64")]
    io_bus: Arc<Bus>,
    mmio_bus: Arc<Bus>,
}

impl VmOps for VmOpsHandler {
    fn guest_mem_write(
        &self,
        gpa: u64,
        buf: &[u8],
    ) -> result::Result<usize, HypervisorVmError> {
        self.memory
            .memory()
            .write(buf, GuestAddress(gpa))
            .map_err(HypervisorVmError::GuestMemWrite)
    }

    fn guest_mem_read(
        &self,
        gpa: u64,
        buf: &mut [u8],
    ) -> result::Result<usize, HypervisorVmError> {
        self.memory
            .memory()
            .read(buf, GuestAddress(gpa))
            .map_err(HypervisorVmError::GuestMemRead)
    }

    fn mmio_read(
        &self,
        gpa: u64,
        data: &mut [u8],
    ) -> result::Result<(), HypervisorVmError> {
        if let Err(error) = self.mmio_bus.read(gpa, data) {
            debug!("Guest MMIO read failed: {error}");
        }
        Ok(())
    }

    fn mmio_write(
        &self,
        gpa: u64,
        data: &[u8],
    ) -> result::Result<(), HypervisorVmError> {
        match self.mmio_bus.write(gpa, data) {
            Err(error) => {
                debug!("Guest MMIO write failed: {error}");
            }
            Ok(Some(barrier)) => {
                info!("Waiting for barrier");
                barrier.wait();
                info!("Barrier released");
            }
            _ => {}
        }
        Ok(())
    }

    #[cfg(target_arch = "x86_64")]
    fn pio_read(
        &self,
        port: u64,
        data: &mut [u8],
    ) -> result::Result<(), HypervisorVmError> {
        if let Err(error) = self.io_bus.read(port, data) {
            debug!("Guest PIO read failed: {error}");
        }
        Ok(())
    }

    #[cfg(target_arch = "x86_64")]
    fn pio_write(
        &self,
        port: u64,
        data: &[u8],
    ) -> result::Result<(), HypervisorVmError> {
        match self.io_bus.write(port, data) {
            Err(error) => {
                debug!("Guest PIO write failed: {error}");
            }
            Ok(Some(barrier)) => {
                info!("Waiting for barrier");
                barrier.wait();
                info!("Barrier released");
            }
            _ => {}
        }
        Ok(())
    }
}

pub fn physical_bits(
    hypervisor: &dyn hypervisor::Hypervisor,
    max_phys_bits: u8,
) -> u8 {
    let host_phys_bits = get_host_cpu_phys_bits(hypervisor);

    cmp::min(host_phys_bits, max_phys_bits)
}

// Whether the VM configuration supports the copy-on-write restore path at
// runtime. Consumers that rely on guest RAM staying anonymous (DMA pinning,
// MADV_DONTNEED zeroing, KSM, per-zone reserve/NUMA replay) keep the eager
// copy. Shared and hugepage zones are already rejected per region.
fn is_restore_cow_supported(config: &VmConfig) -> bool {
    let mem = &config.memory;
    // vDPA dma-maps guest RAM into the vhost-vdpa IOTLB, pinning host pages the
    // same way VFIO does, so it also needs the anonymous eager-copy mapping.
    let passthrough = !config.devices.is_empty()
        || !config.user_devices.is_empty()
        || !config.vdpa.is_empty();
    // pvmemcontrol madvises guest RAM as if anonymous.
    #[cfg(feature = "pvmemcontrol")]
    let pvmemcontrol = config.pvmemcontrol.is_some();
    #[cfg(not(feature = "pvmemcontrol"))]
    let pvmemcontrol = false;
    let unsupported_zone = mem.zones.iter().any(|z| {
        z.host_numa_node.is_some()
            || z.hotplug_size.is_some()
            || z.hotplugged_size.is_some()
            || z.reserve.unwrap_or(false)
            || z.mergeable
    });
    !(passthrough
        || pvmemcontrol
        || mem.mergeable
        || mem.hotplug_size.is_some()
        || unsupported_zone)
}

/// Guest clock baseline captured for snapshot/restore, plus how it must be
/// re-established on the next resume. `mode` is runtime-only (`SnapshotRestore`
/// after restore/migration-receive, `SameHostResume` for a live same-host
/// capture) and is not serialized: it is re-derived from "was this VM built
/// from a snapshot".
#[derive(Clone, Copy)]
struct SavedClock {
    mode: hypervisor::ClockRestoreMode,
    state: hypervisor::ClockState,
}

pub struct Vm {
    initramfs: Option<File>,
    threads: Vec<thread::JoinHandle<()>>,
    device_manager: Arc<Mutex<DeviceManager>>,
    config: Arc<Mutex<VmConfig>>,
    state: VmState,
    cpu_manager: Arc<Mutex<cpu::CpuManager>>,
    memory_manager: Arc<Mutex<MemoryManager>>,
    #[cfg_attr(
        any(not(feature = "kvm"), target_arch = "aarch64"),
        allow(dead_code)
    )]
    // The hypervisor abstracted virtual machine.
    vm: Arc<dyn hypervisor::Vm>,
    saved_clock: Option<SavedClock>,
    #[cfg(not(target_arch = "riscv64"))]
    numa_nodes: NumaNodes,
    stop_on_boot: bool,
    load_payload_handle: Option<thread::JoinHandle<Result<EntryPoint>>>,
    snapshot_metadata: Arc<SnapshotMetadata>,
}

impl Drop for Vm {
    fn drop(&mut self) {
        if catch_unwind(AssertUnwindSafe(|| self.shutdown())).is_err() {
            error!("FATAL: Panic during shutdown");
            exit(1);
        }
    }
}

impl Vm {
    pub const HANDLED_SIGNALS: [i32; 1] = [SIGWINCH];

    #[expect(clippy::needless_pass_by_value)]
    #[expect(clippy::too_many_arguments)]
    pub fn new_from_memory_manager(
        config: Arc<Mutex<VmConfig>>,
        memory_manager: Arc<Mutex<MemoryManager>>,
        vm: Arc<dyn hypervisor::Vm>,
        exit_evt: EventFd,
        reset_evt: EventFd,
        guest_exit_evt: EventFd,
        #[cfg(feature = "guest_debug")] vm_debug_evt: EventFd,
        seccomp_action: &SeccompAction,
        hypervisor: Arc<dyn hypervisor::Hypervisor>,
        activate_evt: EventFd,
        #[cfg(not(target_arch = "riscv64"))] timestamp: Instant,
        console_info: Option<ConsoleInfo>,
        console_resize_pipe: Option<Arc<File>>,
        original_termios: Arc<Mutex<Option<termios>>>,
        snapshot_metadata: Arc<SnapshotMetadata>,
        snapshot: Option<&Snapshot>,
        #[cfg(feature = "igvm")] igvm_file: Option<IgvmFile>,
    ) -> Result<Self> {
        trace_scoped!("Vm::new_from_memory_manager");

        let boot_id_list = config
            .lock()
            .unwrap()
            .validate()
            .map_err(Error::ConfigValidation)?;

        #[cfg(all(feature = "kvm", feature = "mshv", feature = "sev_snp"))]
        if hypervisor.hypervisor_type() == hypervisor::HypervisorType::Mshv {
            let config = config.lock().unwrap();
            if config.is_sev_snp_enabled()
                && config.cpus.max_vcpus != config.cpus.boot_vcpus
            {
                return Err(Error::ConfigValidation(
                    ValidationError::SevSnpNoCpuHotplug,
                ));
            }
        }

        info!("Booting VM from config: {config:?}");

        // Create NUMA nodes based on NumaConfig.
        let numa_nodes = Self::create_numa_nodes(
            &config.lock().unwrap().numa,
            &memory_manager,
        )?;

        // Determine if VIRTIO_F_ACCESS_PLATFORM should be forced (e.g. for
        // SEV-SNP)
        let force_access_platform = Self::should_force_access_platform(&config);

        let stop_on_boot = Self::should_stop_on_boot(&config);

        let memory = memory_manager.lock().unwrap().guest_memory();
        let io_bus = Arc::new(Bus::new());
        let mmio_bus = Arc::new(Bus::new());

        let vm_ops: Arc<dyn VmOps> = Arc::new(VmOpsHandler {
            memory,
            #[cfg(target_arch = "x86_64")]
            io_bus: Arc::clone(&io_bus),
            mmio_bus: Arc::clone(&mmio_bus),
        });

        // Create CPU manager
        let cpu_manager = Self::create_cpu_manager(
            &config,
            Arc::clone(&vm),
            exit_evt.try_clone().map_err(Error::EventFdClone)?,
            guest_exit_evt.try_clone().map_err(Error::EventFdClone)?,
            reset_evt.try_clone().map_err(Error::EventFdClone)?,
            #[cfg(feature = "guest_debug")]
            vm_debug_evt,
            &hypervisor,
            seccomp_action.clone(),
            vm_ops,
            &numa_nodes,
        )?;

        // Create device manager
        let device_manager = Self::create_device_manager(
            io_bus,
            mmio_bus,
            Arc::clone(&vm),
            Arc::clone(&config),
            Arc::clone(&memory_manager),
            Arc::clone(&cpu_manager),
            exit_evt.try_clone().map_err(Error::EventFdClone)?,
            reset_evt,
            guest_exit_evt,
            seccomp_action.clone(),
            numa_nodes.clone(),
            &activate_evt,
            force_access_platform,
            boot_id_list,
            #[cfg(not(target_arch = "riscv64"))]
            timestamp,
            snapshot,
        )?;

        // Perform hypervisor-specific initialization
        let load_payload_handle = Self::hypervisor_specific_init(
            &vm,
            &memory_manager,
            &cpu_manager,
            &device_manager,
            &config,
            &hypervisor,
            console_info.as_ref(),
            console_resize_pipe.as_ref(),
            &original_termios,
            snapshot,
            #[cfg(feature = "igvm")]
            igvm_file,
        )?;

        let initramfs = config
            .lock()
            .unwrap()
            .payload
            .as_ref()
            .filter(|payload| payload.firmware.is_none())
            .and_then(|payload| payload.initramfs.as_deref())
            .map(|path| {
                File::open(path).map_err(|e| Error::InitramfsFile {
                    path: path.to_path_buf(),
                    source: e,
                })
            })
            .transpose()?;

        let state = if snapshot.is_some() {
            VmState::Paused
        } else {
            VmState::Created
        };

        Ok(Vm {
            initramfs,
            device_manager,
            config,
            threads: Vec::with_capacity(1),
            state,
            cpu_manager,
            memory_manager,
            vm,
            saved_clock: None,
            #[cfg(not(target_arch = "riscv64"))]
            numa_nodes,
            stop_on_boot,
            load_payload_handle,
            snapshot_metadata,
        })
    }

    /// Determine if VIRTIO_F_ACCESS_PLATFORM should be forced based on
    /// confidential computing features.
    fn should_force_access_platform(_config: &Arc<Mutex<VmConfig>>) -> bool {
        #[cfg(feature = "sev_snp")]
        {
            let config = _config.lock().unwrap();
            #[cfg(feature = "sev_snp")]
            if config.is_sev_snp_enabled() {
                return true;
            }
        }
        false
    }

    /// Determine if VM should stop on boot (for debugging).
    fn should_stop_on_boot(config: &Arc<Mutex<VmConfig>>) -> bool {
        #[cfg(feature = "guest_debug")]
        {
            config.lock().unwrap().gdb
        }
        #[cfg(not(feature = "guest_debug"))]
        {
            let _ = config;
            false
        }
    }

    /// Create and configure the CPU manager.
    #[expect(clippy::too_many_arguments)]
    fn create_cpu_manager(
        config: &Arc<Mutex<VmConfig>>,
        vm: Arc<dyn hypervisor::Vm>,
        exit_evt: EventFd,
        guest_exit_evt: EventFd,
        reset_evt: EventFd,
        #[cfg(feature = "guest_debug")] vm_debug_evt: EventFd,
        hypervisor: &Arc<dyn hypervisor::Hypervisor>,
        seccomp_action: SeccompAction,
        vm_ops: Arc<dyn VmOps>,
        numa_nodes: &NumaNodes,
    ) -> Result<Arc<Mutex<cpu::CpuManager>>> {
        #[cfg(feature = "sev_snp")]
        let sev_snp_enabled = config.lock().unwrap().is_sev_snp_enabled();
        #[cfg(feature = "igvm")]
        let igvm_enabled = config
            .lock()
            .unwrap()
            .payload
            .as_ref()
            .and_then(|p| p.igvm.as_ref())
            .is_some();

        let cpus_config = config.lock().unwrap().cpus.clone();
        let cpu_manager = cpu::CpuManager::new(
            &cpus_config,
            vm,
            exit_evt,
            guest_exit_evt,
            reset_evt,
            #[cfg(feature = "guest_debug")]
            vm_debug_evt,
            Arc::clone(hypervisor),
            seccomp_action,
            vm_ops,
            numa_nodes,
            #[cfg(feature = "sev_snp")]
            sev_snp_enabled,
            #[cfg(feature = "igvm")]
            igvm_enabled,
        )
        .map_err(Error::CpuManager)?;
        Ok(cpu_manager)
    }

    /// Create and configure the device manager.
    #[expect(clippy::too_many_arguments)]
    fn create_device_manager(
        io_bus: Arc<Bus>,
        mmio_bus: Arc<Bus>,
        vm: Arc<dyn hypervisor::Vm>,
        config: Arc<Mutex<VmConfig>>,
        memory_manager: Arc<Mutex<MemoryManager>>,
        cpu_manager: Arc<Mutex<cpu::CpuManager>>,
        exit_evt: EventFd,
        reset_evt: EventFd,
        guest_exit_evt: EventFd,
        seccomp_action: SeccompAction,
        numa_nodes: NumaNodes,
        activate_evt: &EventFd,
        force_access_platform: bool,
        boot_id_list: BTreeSet<String>,
        #[cfg(not(target_arch = "riscv64"))] timestamp: Instant,
        snapshot: Option<&Snapshot>,
    ) -> Result<Arc<Mutex<DeviceManager>>> {
        let dynamic = true;

        DeviceManager::new(
            io_bus,
            mmio_bus,
            vm,
            config,
            memory_manager,
            cpu_manager,
            exit_evt,
            reset_evt,
            guest_exit_evt,
            seccomp_action,
            numa_nodes,
            activate_evt,
            force_access_platform,
            boot_id_list,
            #[cfg(not(target_arch = "riscv64"))]
            timestamp,
            snapshot_from_id(snapshot, DEVICE_MANAGER_SNAPSHOT_ID),
            dynamic,
        )
        .map_err(Error::DeviceManager)
    }

    /// Perform hypervisor-specific initialization.
    ///
    /// This handles the different initialization sequences required by:
    /// - KVM (x86_64, aarch64, riscv64)
    /// - MSHV (x86_64, aarch64)
    /// - SEV-SNP (MSHV with confidential computing)
    #[expect(clippy::too_many_arguments)]
    fn hypervisor_specific_init(
        vm: &Arc<dyn hypervisor::Vm>,
        memory_manager: &Arc<Mutex<MemoryManager>>,
        cpu_manager: &Arc<Mutex<cpu::CpuManager>>,
        device_manager: &Arc<Mutex<DeviceManager>>,
        config: &Arc<Mutex<VmConfig>>,
        hypervisor: &Arc<dyn hypervisor::Hypervisor>,
        console_info: Option<&ConsoleInfo>,
        console_resize_pipe: Option<&Arc<File>>,
        original_termios: &Arc<Mutex<Option<termios>>>,
        snapshot: Option<&Snapshot>,
        #[cfg(feature = "igvm")] igvm_file: Option<IgvmFile>,
    ) -> Result<Option<thread::JoinHandle<Result<EntryPoint>>>> {
        #[cfg(feature = "mshv")]
        let is_mshv = matches!(
            hypervisor.hypervisor_type(),
            hypervisor::HypervisorType::Mshv
        );
        #[cfg(feature = "kvm")]
        let is_kvm = matches!(
            hypervisor.hypervisor_type(),
            hypervisor::HypervisorType::Kvm
        );

        // MSHV-specific initialization (non-aarch64)
        #[cfg(all(feature = "mshv", not(target_arch = "aarch64")))]
        if is_mshv {
            vm.init().map_err(Error::InitializeVm)?;
        }

        // SEV-SNP specific initialization
        #[cfg(feature = "sev_snp")]
        if config.lock().unwrap().vm_type() == Some(VmType::SevSnp) {
            let payload = sev_snp::start_launch(
                vm.as_ref(),
                memory_manager,
                cpu_manager,
                config,
                snapshot,
                igvm_file,
            )?;
            Self::create_boot_devices(
                vm,
                device_manager,
                console_info,
                console_resize_pipe,
                original_termios,
                snapshot,
            )?;
            #[cfg(feature = "fw_cfg")]
            Self::create_fw_cfg_if_enabled(config, device_manager, snapshot)?;
            return Ok(payload);
        }

        // MSHV initialization (create interrupt controller and devices)
        #[cfg(feature = "mshv")]
        if is_mshv {
            Self::create_boot_devices(
                vm,
                device_manager,
                console_info,
                console_resize_pipe,
                original_termios,
                snapshot,
            )?;
        }

        // Allocate address space for non-SEV-SNP guests
        memory_manager
            .lock()
            .unwrap()
            .allocate_address_space()
            .map_err(Error::MemoryManager)?;

        // Load payload asynchronously
        let load_payload_handle = if snapshot.is_none() {
            Self::load_payload_async(
                memory_manager,
                config,
                #[cfg(feature = "igvm")]
                cpu_manager,
                #[cfg(feature = "igvm")]
                igvm_file,
            )?
        } else {
            None
        };

        // Create boot vCPUs
        cpu_manager
            .lock()
            .unwrap()
            .create_boot_vcpus(snapshot_from_id(
                snapshot,
                CPU_MANAGER_SNAPSHOT_ID,
            ))
            .map_err(Error::CpuManager)?;

        // KVM-specific initialization
        #[cfg(feature = "kvm")]
        if is_kvm {
            Self::init_kvm(
                vm,
                device_manager,
                console_info.cloned(),
                console_resize_pipe.cloned(),
                Arc::clone(original_termios),
                snapshot,
            )?;
        }

        // Create fw_cfg device if configured
        #[cfg(feature = "fw_cfg")]
        Self::create_fw_cfg_if_enabled(config, device_manager, snapshot)?;

        Ok(load_payload_handle)
    }

    #[cfg(any(feature = "mshv", feature = "sev_snp"))]
    fn create_boot_devices(
        _vm: &Arc<dyn hypervisor::Vm>,
        device_manager: &Arc<Mutex<DeviceManager>>,
        console_info: Option<&ConsoleInfo>,
        console_resize_pipe: Option<&Arc<File>>,
        original_termios: &Arc<Mutex<Option<termios>>>,
        snapshot: Option<&Snapshot>,
    ) -> Result<()> {
        let dm_snapshot =
            snapshot_from_id(snapshot, DEVICE_MANAGER_SNAPSHOT_ID);
        let ic = device_manager
            .lock()
            .unwrap()
            .create_interrupt_controller(dm_snapshot)
            .map_err(Error::DeviceManager)?;

        #[cfg(target_arch = "aarch64")]
        _vm.init().map_err(Error::InitializeVm)?;

        device_manager
            .lock()
            .unwrap()
            .create_devices(
                console_info.cloned(),
                console_resize_pipe.cloned(),
                Arc::clone(original_termios),
                ic,
                dm_snapshot,
            )
            .map_err(Error::DeviceManager)?;

        Ok(())
    }

    /// Initialize KVM-specific components.
    #[cfg(feature = "kvm")]
    fn init_kvm(
        vm: &Arc<dyn hypervisor::Vm>,
        device_manager: &Arc<Mutex<DeviceManager>>,
        console_info: Option<ConsoleInfo>,
        console_resize_pipe: Option<Arc<File>>,
        original_termios: Arc<Mutex<Option<termios>>>,
        snapshot: Option<&Snapshot>,
    ) -> Result<()> {
        // For KVM, create interrupt controller after boot vcpus
        // because GIC state is restored from snapshot during vcpu creation
        let dm_snapshot =
            snapshot_from_id(snapshot, DEVICE_MANAGER_SNAPSHOT_ID);
        let ic = device_manager
            .lock()
            .unwrap()
            .create_interrupt_controller(dm_snapshot)
            .map_err(Error::DeviceManager)?;

        vm.init().map_err(Error::InitializeVm)?;

        device_manager
            .lock()
            .unwrap()
            .create_devices(
                console_info,
                console_resize_pipe,
                original_termios,
                ic,
                dm_snapshot,
            )
            .map_err(Error::DeviceManager)?;

        Ok(())
    }

    /// Create fw_cfg device if enabled in configuration.
    #[cfg(feature = "fw_cfg")]
    fn create_fw_cfg_if_enabled(
        config: &Arc<Mutex<VmConfig>>,
        device_manager: &Arc<Mutex<DeviceManager>>,
        snapshot: Option<&Snapshot>,
    ) -> Result<()> {
        let fw_cfg_enabled = config
            .lock()
            .unwrap()
            .payload
            .as_ref()
            .is_some_and(|p| p.fw_cfg_config.is_some());

        if fw_cfg_enabled {
            device_manager
                .lock()
                .unwrap()
                .create_fw_cfg_device(snapshot_from_id(
                    snapshot,
                    DEVICE_MANAGER_SNAPSHOT_ID,
                ))
                .map_err(Error::DeviceManager)?;
        }

        Ok(())
    }

    #[cfg(feature = "fw_cfg")]
    fn populate_fw_cfg(&self) -> Result<()> {
        let fw_cfg_enabled = self
            .config
            .lock()
            .unwrap()
            .payload
            .as_ref()
            .is_some_and(|p| p.fw_cfg_config.is_some());
        if !fw_cfg_enabled {
            return Ok(());
        }

        let fw_cfg_config = self
            .config
            .lock()
            .unwrap()
            .payload
            .as_ref()
            .map(|p| p.fw_cfg_config.clone())
            .unwrap_or_default()
            .ok_or(Error::VmMissingConfig)?;
        #[cfg(target_arch = "x86_64")]
        let kvm_sev_snp_enabled = {
            #[cfg(feature = "sev_snp")]
            {
                let sev_snp_enabled =
                    self.config.lock().unwrap().is_sev_snp_enabled();
                sev_snp_enabled
                    && self.cpu_manager.lock().unwrap().hypervisor_type()
                        == hypervisor::HypervisorType::Kvm
            }
            #[cfg(not(feature = "sev_snp"))]
            {
                false
            }
        };

        #[cfg(target_arch = "x86_64")]
        let boot_memory =
            self.memory_manager.lock().unwrap().boot_guest_memory();
        Self::populate_fw_cfg_items(
            &fw_cfg_config,
            &self.device_manager,
            &self.config,
            #[cfg(target_arch = "x86_64")]
            &boot_memory,
            #[cfg(target_arch = "x86_64")]
            kvm_sev_snp_enabled,
        )?;

        if fw_cfg_config.acpi_tables {
            let tpm_enabled = self.config.lock().unwrap().tpm.is_some();
            acpi::create_acpi_tables_for_fw_cfg(
                &self.device_manager.lock().unwrap(),
                &self.cpu_manager.lock().unwrap(),
                &self.memory_manager.lock().unwrap(),
                &self.numa_nodes,
                tpm_enabled,
            )
            .map_err(Error::CreatingAcpiTables)?;
        }
        Ok(())
    }

    #[cfg(feature = "fw_cfg")]
    fn populate_fw_cfg_items<
        #[cfg(target_arch = "x86_64")] M: GuestMemoryBackend,
    >(
        fw_cfg_config: &FwCfgConfig,
        device_manager: &Arc<Mutex<DeviceManager>>,
        config: &Arc<Mutex<VmConfig>>,
        #[cfg(target_arch = "x86_64")] boot_memory: &M,
        #[cfg(target_arch = "x86_64")] kvm_sev_snp_enabled: bool,
    ) -> Result<()> {
        let mut kernel_option: Option<File> = None;
        if fw_cfg_config.kernel {
            let kernel = config
                .lock()
                .unwrap()
                .payload
                .as_ref()
                .and_then(|p| p.kernel.as_deref())
                .map(|path| {
                    File::open(path).map_err(|e| Error::KernelFile {
                        path: path.to_path_buf(),
                        source: e,
                    })
                })
                .transpose()?;
            kernel_option = kernel;
        }
        let mut cmdline_option: Option<ffi::CString> = None;
        if fw_cfg_config.cmdline {
            let cmdline = Vm::generate_cmdline(
                config.lock().unwrap().payload.as_ref().unwrap(),
                #[cfg(target_arch = "aarch64")]
                device_manager,
            )?
            .as_cstring()
            .map_err(Error::CmdLineCreate)?;
            cmdline_option = Some(cmdline);
        }
        let mut initramfs_option: Option<File> = None;
        if fw_cfg_config.initramfs {
            let initramfs = config
                .lock()
                .unwrap()
                .payload
                .as_ref()
                .and_then(|p| p.initramfs.as_deref())
                .map(|path| {
                    File::open(path).map_err(|e| Error::InitramfsFile {
                        path: path.to_path_buf(),
                        source: e,
                    })
                })
                .transpose()?;
            // We measure the initramfs when running Oak Containers in SNP mode
            // (initramfs = Stage1) o/w use Stage0 to launch cloud
            // disk images
            initramfs_option = initramfs;
        }
        let mut fw_cfg_item_list = vec![];
        for fw_cfg_item in fw_cfg_config.items.item_list.clone() {
            let content = match (fw_cfg_item.string, fw_cfg_item.file) {
                (Some(string_val), None) => {
                    fw_cfg::FwCfgContent::Bytes(string_val.into_bytes())
                }
                (None, Some(file_path)) => fw_cfg::FwCfgContent::File(
                    0,
                    File::open(&file_path).map_err(|e| {
                        Error::AddingFwCfgItem {
                            path: file_path,
                            source: e,
                        }
                    })?,
                ),
                _ => unreachable!(
                    "PayloadConfig::validate() ensures either 'file' or 'string' is present"
                ),
            };
            fw_cfg_item_list.push(FwCfgItem {
                name: fw_cfg_item.name,
                content,
            });
        }

        let fw_cfg = device_manager
            .lock()
            .unwrap()
            .fw_cfg()
            .cloned()
            .ok_or(Error::FwCfgDisabled)?;

        let mut fw_cfg = fw_cfg.lock().unwrap();
        #[cfg(target_arch = "x86_64")]
        if fw_cfg_config.e820 {
            fw_cfg
                .add_e820(boot_memory, kvm_sev_snp_enabled)
                .map_err(Error::ErrorPopulatingFwCfg)?;
        }
        fw_cfg
            .populate_fw_cfg(
                kernel_option,
                initramfs_option,
                cmdline_option,
                fw_cfg_item_list,
                #[cfg(target_arch = "x86_64")]
                kvm_sev_snp_enabled,
            )
            .map_err(Error::ErrorPopulatingFwCfg)?;
        Ok(())
    }

    fn create_numa_nodes(
        configs: &[NumaConfig],
        memory_manager: &Arc<Mutex<MemoryManager>>,
    ) -> Result<NumaNodes> {
        let mm = memory_manager.lock().unwrap();
        let mm_zones = mm.memory_zones();
        let mut numa_nodes = BTreeMap::new();

        for config in configs {
            if numa_nodes.contains_key(&config.guest_numa_id) {
                return Err(Error::InvalidNumaConfig(
                    NumaConfigError::DuplicateNode(config.guest_numa_id),
                ));
            }

            let mut node = NumaNode::default();

            for memory_zone in &config.memory_zones {
                if let Some(mm_zone) = mm_zones.get(memory_zone) {
                    node.memory_regions.extend(mm_zone.regions().clone());
                    if let Some(virtiomem_zone) = mm_zone.virtio_mem_zone() {
                        node.hotplug_regions
                            .push(Arc::clone(virtiomem_zone.region()));
                    }
                    node.memory_zones.push(memory_zone.clone());
                } else {
                    return Err(Error::InvalidNumaConfig(
                        NumaConfigError::UnknownMemoryZone {
                            node: config.guest_numa_id,
                            zone: memory_zone.clone(),
                        },
                    ));
                }
            }

            node.cpus.extend(&config.cpus);
            node.pci_segments.extend(&config.pci_segments);

            for distance in &config.distances {
                let dest = distance.destination;
                let dist = distance.distance;

                if dest == config.guest_numa_id && dist != 10 {
                    warn!(
                        "Ignoring self-distance {dest}@{dist} (must be 10 per ACPI spec)"
                    );
                }

                if !configs.iter().any(|cfg| cfg.guest_numa_id == dest) {
                    return Err(Error::InvalidNumaConfig(
                        NumaConfigError::UnknownDestination {
                            node: config.guest_numa_id,
                            destination: dest,
                        },
                    ));
                }

                if node.distances.contains_key(&dest) {
                    return Err(Error::InvalidNumaConfig(
                        NumaConfigError::DuplicateDistance {
                            node: config.guest_numa_id,
                            destination: dest,
                        },
                    ));
                }

                node.distances.insert(dest, dist);
            }

            node.device_id = config.device_id.clone();

            numa_nodes.insert(config.guest_numa_id, node);
        }

        Ok(numa_nodes)
    }

    #[expect(clippy::too_many_arguments)]
    pub fn new(
        vm_config: Arc<Mutex<VmConfig>>,
        exit_evt: EventFd,
        reset_evt: EventFd,
        guest_exit_evt: EventFd,
        #[cfg(feature = "guest_debug")] vm_debug_evt: EventFd,
        seccomp_action: &SeccompAction,
        hypervisor: Arc<dyn hypervisor::Hypervisor>,
        activate_evt: EventFd,
        console_info: Option<ConsoleInfo>,
        console_resize_pipe: Option<Arc<File>>,
        original_termios: Arc<Mutex<Option<termios>>>,
        snapshot_metadata: Arc<SnapshotMetadata>,
        snapshot: Option<&Snapshot>,
        source_url: Option<&str>,
        prefault: Option<bool>,
        memory_restore_mode: Option<MemoryRestoreMode>,
        num_ondemand_handlers: Option<NonZeroU32>,
    ) -> Result<Self> {
        trace_scoped!("Vm::new");

        #[cfg(not(target_arch = "riscv64"))]
        let timestamp = Instant::now();

        #[cfg(feature = "igvm")]
        let igvm_file = {
            let config = vm_config.lock().unwrap();
            config
                .payload
                .as_ref()
                .and_then(|p| p.igvm.as_ref())
                .map(|igvm_path| {
                    parse_igvm(igvm_path, isolation_type(config.vm_type()))
                })
                .transpose()
                .map_err(Error::IgvmLoad)?
        };

        let vm = {
            #[allow(unused_mut)]
            let mut hv_config: hypervisor::HypervisorVmConfig =
                vm_config.lock().unwrap().deref().into();
            #[cfg(feature = "sev_snp")]
            {
                hv_config.cvm =
                    vm_config.lock().unwrap().vm_type().and_then(|vm_type| {
                        hypervisor::CvmConfig::new(vm_type, igvm_file.as_ref())
                    });
            }
            Self::create_hypervisor_vm(hypervisor.as_ref(), hv_config)?
        };

        let memory_manager = {
            let config = vm_config.lock().unwrap();

            #[cfg(all(feature = "kvm", target_arch = "x86_64"))]
            if config.max_apic_id() > arch::x86_64::MAX_SUPPORTED_CPUS_LEGACY {
                vm.enable_x2apic_api().unwrap();
            }

            let phys_bits =
                physical_bits(hypervisor.as_ref(), config.cpus.max_phys_bits);

            let mut memory_restore_mode =
                memory_restore_mode.unwrap_or_default();
            if memory_restore_mode == MemoryRestoreMode::CopyOnWrite
                && !is_restore_cow_supported(&config)
            {
                warn!(
                    "Restore (mode=copyonwrite): requires non-resizable private RAM without passthrough, NUMA binding or KSM, falling back to copy"
                );
                memory_restore_mode = MemoryRestoreMode::Copy;
            }

            if let Some(memory_snapshot) =
                snapshot_from_id(snapshot, MEMORY_MANAGER_SNAPSHOT_ID)
            {
                MemoryManager::new_from_snapshot(
                    memory_snapshot,
                    snapshot_from_id(snapshot, DEVICE_MANAGER_SNAPSHOT_ID),
                    Arc::clone(&vm),
                    &config.memory.clone(),
                    source_url,
                    prefault.unwrap_or(false),
                    memory_restore_mode,
                    num_ondemand_handlers
                        .unwrap_or(DEFAULT_RESTORE_PAGEFAULT_HANDLERS),
                    phys_bits,
                    &exit_evt,
                    #[cfg(feature = "sev_snp")]
                    config.is_sev_snp_enabled(),
                )
                .map_err(Error::MemoryManager)?
            } else {
                MemoryManager::new(
                    Arc::clone(&vm),
                    &config.memory.clone(),
                    None,
                    phys_bits,
                    #[cfg(feature = "sev_snp")]
                    config.is_sev_snp_enabled(),
                    None,
                    None,
                    Default::default(),
                )
                .map_err(Error::MemoryManager)?
            }
        };

        Vm::new_from_memory_manager(
            vm_config,
            memory_manager,
            vm,
            exit_evt,
            reset_evt,
            guest_exit_evt,
            #[cfg(feature = "guest_debug")]
            vm_debug_evt,
            seccomp_action,
            hypervisor,
            activate_evt,
            #[cfg(not(target_arch = "riscv64"))]
            timestamp,
            console_info,
            console_resize_pipe,
            original_termios,
            snapshot_metadata,
            snapshot,
            #[cfg(feature = "igvm")]
            igvm_file,
        )
    }

    pub fn create_hypervisor_vm(
        hypervisor: &dyn hypervisor::Hypervisor,
        config: HypervisorVmConfig,
    ) -> Result<Arc<dyn hypervisor::Vm>> {
        hypervisor
            .check_required_extensions()
            .map_err(Error::CreateVm)?;

        let vm = hypervisor.create_vm(config).map_err(Error::CreateVm)?;

        #[cfg(target_arch = "x86_64")]
        {
            vm.set_identity_map_address(KVM_IDENTITY_MAP_START.0)
                .map_err(Error::InitializeVm)?;
            vm.set_tss_address(KVM_TSS_START.0 as usize)
                .map_err(Error::InitializeVm)?;
            vm.enable_split_irq().map_err(Error::InitializeVm)?;
        }

        Ok(vm)
    }

    fn load_initramfs<M: GuestMemoryBackend>(
        &mut self,
        guest_mem: &M,
    ) -> Result<arch::InitramfsConfig> {
        let initramfs = self.initramfs.as_mut().unwrap();
        let size: usize = initramfs
            .seek(SeekFrom::End(0))
            .map_err(Error::InitramfsLoad)?
            .try_into()
            .unwrap();
        initramfs.rewind().map_err(Error::InitramfsLoad)?;

        let address = arch::initramfs_load_addr(guest_mem, size)
            .map_err(Error::InitramfsAddress)?;
        let address = GuestAddress(address);

        // TODO although the name indicates, there is no retry internally: https://github.com/rust-vmm/rust-vmm/issues/43
        // For now, we prefer to fail loudly at least.
        guest_mem
            .read_exact_volatile_from(address, initramfs, size)
            .map_err(Error::InitramfsRead)?;

        info!("Initramfs loaded: address = 0x{:x}", address.0);
        Ok(arch::InitramfsConfig { address, size })
    }

    pub fn generate_cmdline(
        payload: &PayloadConfig,
        #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
        device_manager: &Arc<Mutex<DeviceManager>>,
    ) -> Result<Cmdline> {
        let mut cmdline = Cmdline::new(arch::CMDLINE_MAX_SIZE)
            .map_err(Error::CmdLineCreate)?;
        if let Some(s) = payload.cmdline.as_ref() {
            cmdline.insert_str(s).map_err(Error::CmdLineInsertStr)?;
        }

        #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
        for entry in device_manager.lock().unwrap().cmdline_additions() {
            cmdline.insert_str(entry).map_err(Error::CmdLineInsertStr)?;
        }
        Ok(cmdline)
    }

    #[expect(clippy::needless_pass_by_value)]
    #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
    fn load_firmware(
        mut firmware: &File,
        memory_manager: Arc<Mutex<MemoryManager>>,
    ) -> Result<EntryPoint> {
        let mut memory_manager = memory_manager.lock().unwrap();
        memory_manager
            .add_uefi_flash()
            .map_err(Error::MemoryManager)?;
        uefi::load_uefi(memory_manager.uefi_flash(), &mut firmware)
            .map_err(Error::UefiLoad)?;
        Ok(EntryPoint {
            entry_addr: layout::UEFI_START,
        })
    }

    #[allow(clippy::needless_pass_by_value)]
    #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
    fn load_kernel(
        mut kernel: File,
        memory_manager: Arc<Mutex<MemoryManager>>,
    ) -> Result<EntryPoint> {
        let guest_memory =
            memory_manager.lock().as_ref().unwrap().guest_memory();
        let mem = guest_memory.memory();
        let alignment = 0x20_0000;
        // round up
        let aligned_kernel_addr =
            layout::KERNEL_START.0.div_ceil(alignment) * alignment;
        let entry_addr = {
            match loader::pe::PE::load(
                mem.deref(),
                Some(GuestAddress(aligned_kernel_addr)),
                &mut kernel,
                None,
            ) {
                Ok(entry_addr) => entry_addr.kernel_load,
                // Try to load the binary as kernel PE file at first.
                // If failed, retry to load it as UEFI binary.
                // As the UEFI binary is formatless, it must be the last option
                // to try.
                Err(loader::Error::Pe(InvalidImageMagicNumber)) => {
                    Self::load_firmware(&kernel, memory_manager)?;
                    layout::UEFI_START
                }
                Err(e) => {
                    return Err(Error::KernelLoad(e));
                }
            }
        };

        Ok(EntryPoint { entry_addr })
    }

    #[cfg(all(feature = "kvm", feature = "sev_snp"))]
    fn reserve_bootloader_regions(
        memory_manager: &Arc<Mutex<MemoryManager>>,
    ) -> Result<()> {
        let mut mm = memory_manager.lock().unwrap();
        mm.add_ram_region(BOOTLOADER_START, BOOTLOADER_SIZE)
            .map_err(Error::MemoryManager)?;
        mm.add_ram_region(KVM_VMSA_PAGE_ADDRESS, KVM_VMSA_PAGE_SIZE)
            .map_err(Error::MemoryManager)?;
        Ok(())
    }

    #[cfg(feature = "igvm")]
    #[expect(clippy::needless_pass_by_value)]
    fn load_igvm(
        igvm_file: IgvmFile,
        memory_manager: Arc<Mutex<MemoryManager>>,
        cpu_manager: Arc<Mutex<cpu::CpuManager>>,
        #[cfg(all(feature = "kvm", feature = "sev_snp", feature = "fw_cfg"))]
        measured_boot: Option<MeasuredBootInfo>,
        #[cfg(feature = "sev_snp")] host_data: &Option<String>,
    ) -> Result<EntryPoint> {
        // Only reserve bootloader/VMSA regions for KVM + SEV-SNP; other
        // hypervisors (e.g. MSHV) handle this through their own import
        // path.
        #[cfg(all(feature = "kvm", feature = "sev_snp"))]
        if cpu_manager.lock().unwrap().sev_snp_enabled()
            && cpu_manager.lock().unwrap().hypervisor_type()
                == hypervisor::HypervisorType::Kvm
        {
            Self::reserve_bootloader_regions(&memory_manager)?;
        }

        let res = igvm_loader::load_igvm(
            igvm_file,
            memory_manager,
            Arc::clone(&cpu_manager),
            "",
            #[cfg(all(
                feature = "kvm",
                feature = "sev_snp",
                feature = "fw_cfg"
            ))]
            measured_boot,
            #[cfg(feature = "sev_snp")]
            host_data,
        )
        .map_err(Error::IgvmLoad)?;

        cfg_select! {
            feature = "sev_snp" => {
                let entry_point =
                    if cpu_manager.lock().unwrap().sev_snp_enabled() {
                        EntryPoint {
                            entry_addr: vm_memory::GuestAddress(res.vmsa_gpa),
                            setup_header: None,
                        }
                    } else {
                        EntryPoint {
                            entry_addr: vm_memory::GuestAddress(res.vmsa.rip),
                            setup_header: None,
                        }
                    };
            }
            _ => {
                let entry_point = EntryPoint {
                    entry_addr: vm_memory::GuestAddress(res.vmsa.rip),
                    setup_header: None,
                };
            }
        };
        Ok(entry_point)
    }

    /// Loads the kernel or a firmware file.
    ///
    /// For x86_64, the boot path is the same.
    #[cfg(target_arch = "x86_64")]
    #[expect(clippy::needless_pass_by_value)]
    fn load_kernel(
        mut kernel: File,
        cmdline: Option<Cmdline>,
        memory_manager: Arc<Mutex<MemoryManager>>,
    ) -> Result<EntryPoint> {
        info!("Loading kernel");

        let mem = {
            let guest_memory =
                memory_manager.lock().as_ref().unwrap().guest_memory();
            guest_memory.memory()
        };

        // Try ELF binary with PVH boot.
        let entry_addr = loader::elf::Elf::load(
            mem.deref(),
            None,
            &mut kernel,
            Some(layout::HIGH_RAM_START),
        )
        // Try loading kernel as bzImage.
        .or_else(|_| {
            BzImage::load(
                mem.deref(),
                None,
                &mut kernel,
                Some(layout::HIGH_RAM_START),
            )
        })
        .map_err(Error::KernelLoad)?;

        if let Some(cmdline) = cmdline {
            loader::load_cmdline(mem.deref(), layout::CMDLINE_START, &cmdline)
                .map_err(Error::LoadCmdLine)?;
        }

        if let PvhEntryPresent(entry_addr) = entry_addr.pvh_boot_cap {
            // Use the PVH kernel entry point to boot the guest
            info!("PVH kernel loaded: entry_addr = 0x{:x}", entry_addr.0);
            Ok(EntryPoint {
                entry_addr,
                setup_header: None,
            })
        } else if entry_addr.setup_header.is_some() {
            // Use the bzImage 32bit entry point to boot the guest
            info!(
                "bzImage kernel loaded: entry_addr = 0x{:x}",
                entry_addr.kernel_load.0
            );
            Ok(EntryPoint {
                entry_addr: entry_addr.kernel_load,
                setup_header: entry_addr.setup_header,
            })
        } else {
            Err(Error::KernelMissingPvhHeader)
        }
    }

    #[cfg(target_arch = "x86_64")]
    fn load_payload(
        payload: &PayloadConfig,
        memory_manager: Arc<Mutex<MemoryManager>>,
        #[cfg(feature = "igvm")] cpu_manager: Arc<Mutex<cpu::CpuManager>>,
        #[cfg(feature = "igvm")] igvm_file: Option<IgvmFile>,
    ) -> Result<EntryPoint> {
        trace_scoped!("load_payload");
        #[cfg(feature = "igvm")]
        {
            if payload.igvm.is_some() {
                let igvm_file = igvm_file
                    .ok_or(Error::IgvmLoad(igvm_loader::Error::MissingIgvm))?;
                #[cfg(all(
                    feature = "kvm",
                    feature = "sev_snp",
                    feature = "fw_cfg"
                ))]
                let measured_boot =
                    if let (true, Some(kernel_path), Some(_cmdline)) = (
                        payload
                            .fw_cfg_config
                            .as_ref()
                            .is_some_and(|cfg| cfg.kernel && cfg.cmdline),
                        payload.kernel.as_ref(),
                        payload.cmdline.as_ref(),
                    ) {
                        let kernel = File::open(kernel_path).map_err(|e| {
                            Error::KernelFile {
                                path: kernel_path.to_path_buf(),
                                source: e,
                            }
                        })?;
                        let initramfs = if payload
                            .fw_cfg_config
                            .as_ref()
                            .is_some_and(|cfg| cfg.initramfs)
                        {
                            payload
                                .initramfs
                                .as_deref()
                                .map(|path| {
                                    File::open(path).map_err(|e| {
                                        Error::InitramfsFile {
                                            path: path.to_path_buf(),
                                            source: e,
                                        }
                                    })
                                })
                                .transpose()?
                        } else {
                            None
                        };

                        // Must byte-match the cmdline that populate_fw_cfg
                        // sends to the guest, otherwise
                        // the launch measurement will diverge.
                        let cmdline = Self::generate_cmdline(payload)?
                            .as_cstring()
                            .map_err(Error::CmdLineCreate)?;

                        Some(MeasuredBootInfo {
                            kernel,
                            initramfs,
                            cmdline,
                        })
                    } else {
                        None
                    };
                return Self::load_igvm(
                    igvm_file,
                    memory_manager,
                    cpu_manager,
                    #[cfg(all(
                        feature = "kvm",
                        feature = "sev_snp",
                        feature = "fw_cfg"
                    ))]
                    measured_boot,
                    #[cfg(feature = "sev_snp")]
                    &payload.host_data,
                );
            }
        }
        match (&payload.firmware, &payload.kernel) {
            (Some(firmware), _) => {
                let firmware =
                    File::open(firmware).map_err(|e| Error::FirmwareFile {
                        path: firmware.clone(),
                        source: e,
                    })?;
                Self::load_kernel(firmware, None, memory_manager)
            }
            (None, Some(kernel)) => {
                let kernel =
                    File::open(kernel).map_err(|e| Error::KernelFile {
                        path: kernel.to_path_buf(),
                        source: e,
                    })?;
                let cmdline = Self::generate_cmdline(payload)?;
                Self::load_kernel(kernel, Some(cmdline), memory_manager)
            }
            _ => unreachable!(
                "Unsupported boot configuration: programming error from 'PayloadConfigError::validate()'"
            ),
        }
    }

    #[allow(clippy::needless_pass_by_value)]
    #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
    fn load_payload(
        payload: &PayloadConfig,
        memory_manager: Arc<Mutex<MemoryManager>>,
    ) -> Result<EntryPoint> {
        match (&payload.firmware, &payload.kernel) {
            (Some(firmware), _) => {
                let firmware =
                    File::open(firmware).map_err(|e| Error::FirmwareFile {
                        path: firmware.clone(),
                        source: e,
                    })?;
                Self::load_firmware(&firmware, memory_manager)
            }
            (None, Some(kernel)) => {
                let kernel =
                    File::open(kernel).map_err(|e| Error::KernelFile {
                        path: kernel.to_path_buf(),
                        source: e,
                    })?;
                Self::load_kernel(kernel, memory_manager)
            }
            _ => unreachable!(
                "Unsupported boot configuration: programming error from 'PayloadConfigError::validate()'"
            ),
        }
    }

    pub(crate) fn load_payload_async(
        memory_manager: &Arc<Mutex<MemoryManager>>,
        config: &Arc<Mutex<VmConfig>>,
        #[cfg(feature = "igvm")] cpu_manager: &Arc<Mutex<cpu::CpuManager>>,
        #[cfg(feature = "igvm")] igvm_file: Option<IgvmFile>,
    ) -> Result<Option<thread::JoinHandle<Result<EntryPoint>>>> {
        config
            .lock()
            .unwrap()
            .payload
            .as_ref()
            .map(|payload| {
                let memory_manager = Arc::clone(memory_manager);
                let payload = payload.clone();
                #[cfg(feature = "igvm")]
                let cpu_manager = Arc::clone(cpu_manager);

                thread::Builder::new()
                    .name("payload_loader".into())
                    .spawn(move || {
                        Self::load_payload(
                            &payload,
                            memory_manager,
                            #[cfg(feature = "igvm")]
                            cpu_manager,
                            #[cfg(feature = "igvm")]
                            igvm_file,
                        )
                    })
                    .map_err(Error::KernelLoadThreadSpawn)
            })
            .transpose()
    }

    #[cfg(target_arch = "x86_64")]
    fn configure_system(
        &mut self,
        rsdp_addr: Option<GuestAddress>,
        entry_addr: EntryPoint,
    ) -> Result<()> {
        trace_scoped!("configure_system");
        info!("Configuring system");
        let mem = self.memory_manager.lock().unwrap().boot_guest_memory();

        let initramfs_config = match self.initramfs {
            Some(_) => Some(self.load_initramfs(&mem)?),
            None => None,
        };

        let boot_vcpus = self.cpu_manager.lock().unwrap().boot_vcpus();

        let smbios = self
            .config
            .lock()
            .unwrap()
            .platform
            .as_ref()
            .and_then(|p| p.smbios_config());

        let topology = self.cpu_manager.lock().unwrap().get_vcpu_topology();

        arch::configure_system(
            &mem,
            layout::CMDLINE_START,
            layout::CMDLINE_MAX_SIZE,
            &initramfs_config,
            boot_vcpus,
            entry_addr.setup_header,
            rsdp_addr,
            smbios.as_ref(),
            topology,
        )
        .map_err(Error::ConfigureSystem)?;
        Ok(())
    }

    #[cfg(target_arch = "aarch64")]
    fn configure_system(
        &mut self,
        rsdp_addr: Option<GuestAddress>,
        entry_addr: EntryPoint,
    ) -> Result<()> {
        let cmdline = Self::generate_cmdline(
            self.config.lock().unwrap().payload.as_ref().unwrap(),
            &self.device_manager,
        )?;
        let (vcpu_mpidrs, vcpu_topology) = {
            let cpu_manager = self.cpu_manager.lock().unwrap();
            (cpu_manager.get_mpidrs(), cpu_manager.get_vcpu_topology())
        };
        let mem = self.memory_manager.lock().unwrap().boot_guest_memory();
        let mut pci_space_info: Vec<PciSpaceInfo> = Vec::new();
        let initramfs_config = match self.initramfs {
            Some(_) => Some(self.load_initramfs(&mem)?),
            None => None,
        };

        let device_info = &self
            .device_manager
            .lock()
            .unwrap()
            .get_device_info()
            .clone();

        for pci_segment in
            self.device_manager.lock().unwrap().pci_segments().iter()
        {
            let pci_space = PciSpaceInfo {
                pci_segment_id: pci_segment.id,
                mmio_config_address: pci_segment.mmio_config_address,
                pci_device_space_start: pci_segment.start_of_mem64_area,
                pci_device_space_size: pci_segment.end_of_mem64_area
                    - pci_segment.start_of_mem64_area
                    + 1,
            };
            pci_space_info.push(pci_space);
        }

        let virtio_iommu_devices = self
            .device_manager
            .lock()
            .unwrap()
            .iommu_attached_devices()
            .as_ref()
            .map(|(v, ids)| {
                (
                    (*v).into(),
                    ids.iter().map(|id| (*id).into()).collect::<Vec<u32>>(),
                )
            });

        let vgic = self
            .device_manager
            .lock()
            .unwrap()
            .get_interrupt_controller()
            .unwrap()
            .lock()
            .unwrap()
            .get_vgic()
            .map_err(|_| {
                Error::ConfigureSystem(arch::Error::PlatformSpecific(
                    arch::aarch64::Error::SetupGic,
                ))
            })?;

        let pmu_supported = self
            .cpu_manager
            .lock()
            .unwrap()
            .init_pmu(AARCH64_PMU_IRQ)
            .map_err(|_| {
                Error::ConfigureSystem(arch::Error::PlatformSpecific(
                    arch::aarch64::Error::VcpuInitPmu,
                ))
            })?;

        let smbios = self
            .config
            .lock()
            .unwrap()
            .platform
            .as_ref()
            .and_then(|p| p.smbios_config());

        let (nested, cache_topology) = {
            let cpu_manager = self.cpu_manager.lock().unwrap();
            (cpu_manager.nested(), cpu_manager.cache_topology())
        };

        arch::configure_system(
            &mem,
            cmdline.as_cstring().unwrap().to_str().unwrap(),
            &vcpu_mpidrs,
            vcpu_topology,
            device_info,
            &initramfs_config,
            &pci_space_info,
            virtio_iommu_devices
                .as_ref()
                .map(|(v, ids)| (*v, ids.as_slice())),
            &vgic,
            &self.numa_nodes,
            cache_topology,
            pmu_supported,
            nested,
            smbios.as_ref(),
            rsdp_addr.filter(|_| entry_addr.entry_addr != layout::UEFI_START),
        )
        .map_err(Error::ConfigureSystem)?;

        Ok(())
    }

    #[cfg(target_arch = "riscv64")]
    fn configure_system(&mut self) -> Result<()> {
        let cmdline = Self::generate_cmdline(
            self.config.lock().unwrap().payload.as_ref().unwrap(),
            &self.device_manager,
        )?;
        let num_vcpu = self.cpu_manager.lock().unwrap().vcpus().len();
        let mem = self.memory_manager.lock().unwrap().boot_guest_memory();
        let mut pci_space_info: Vec<PciSpaceInfo> = Vec::new();
        let initramfs_config = match self.initramfs {
            Some(_) => Some(self.load_initramfs(&mem)?),
            None => None,
        };

        let device_info = &self
            .device_manager
            .lock()
            .unwrap()
            .get_device_info()
            .clone();

        for pci_segment in
            self.device_manager.lock().unwrap().pci_segments().iter()
        {
            let pci_space = PciSpaceInfo {
                pci_segment_id: pci_segment.id,
                mmio_config_address: pci_segment.mmio_config_address,
                pci_device_space_start: pci_segment.start_of_mem64_area,
                pci_device_space_size: pci_segment.end_of_mem64_area
                    - pci_segment.start_of_mem64_area
                    + 1,
            };
            pci_space_info.push(pci_space);
        }

        // TODO: IOMMU for riscv64 is not yet support in kernel.

        let vaia = self
            .device_manager
            .lock()
            .unwrap()
            .get_interrupt_controller()
            .unwrap()
            .lock()
            .unwrap()
            .get_vaia()
            .map_err(|_| {
                Error::ConfigureSystem(arch::Error::PlatformSpecific(
                    arch::riscv64::Error::SetupAia,
                ))
            })?;

        // TODO: PMU support for riscv64 is scheduled to next stage.

        let timebase_frequency = self
            .cpu_manager
            .lock()
            .unwrap()
            .vcpus()
            .first()
            .and_then(|vcpu| vcpu.lock().unwrap().get_timebase_frequency().ok())
            .map(|f| f as u32)
            .unwrap_or(0x989680);

        arch::configure_system(
            &mem,
            cmdline.as_cstring().unwrap().to_str().unwrap(),
            num_vcpu as u32,
            device_info,
            &initramfs_config,
            &pci_space_info,
            &vaia,
            timebase_frequency,
        )
        .map_err(Error::ConfigureSystem)?;

        Ok(())
    }

    pub fn console_resize_pipe(&self) -> Option<Arc<File>> {
        self.device_manager.lock().unwrap().console_resize_pipe()
    }

    /// Exit the process on a shutdown error.
    pub fn shutdown(&mut self) {
        if self.state == VmState::Shutdown {
            return;
        }

        if let Err(e) = self.cpu_manager.lock().unwrap().shutdown() {
            error!(
                "FATAL: Failed stopping vCPUs during shutdown: {}",
                flatten_error_chain_to_string(&e)
            );
            exit(1);
        }

        // Wait for all the threads to finish
        for thread in self.threads.drain(..) {
            if let Err(e) = thread.join() {
                error!(
                    "FATAL: Failed joining VM thread during shutdown: {e:?}"
                );
                exit(1);
            }
        }
        self.state = VmState::Shutdown;
    }

    pub fn resize(
        &mut self,
        desired_vcpus: Option<u32>,
        desired_memory: Option<u64>,
        desired_balloon: Option<u64>,
    ) -> Result<()> {
        event!("vm", "resizing");

        if let Some(desired_vcpus) = desired_vcpus {
            if self
                .cpu_manager
                .lock()
                .unwrap()
                .resize(desired_vcpus)
                .map_err(Error::CpuManager)?
            {
                self.device_manager
                    .lock()
                    .unwrap()
                    .notify_hotplug(AcpiNotificationFlags::CPU_DEVICES_CHANGED)
                    .map_err(Error::DeviceManager)?;
            }
            self.config.lock().unwrap().cpus.boot_vcpus = desired_vcpus;
        }

        if let Some(desired_memory) = desired_memory {
            let new_region = self
                .memory_manager
                .lock()
                .unwrap()
                .resize(desired_memory)
                .map_err(Error::MemoryManager)?;

            // The config lock must not be held while taking the device
            // manager lock: a vCPU ejecting a device takes them in the
            // opposite order.
            let hotplug_method =
                self.config.lock().unwrap().memory.hotplug_method;

            if new_region.is_some() && hotplug_method == HotplugMethod::Acpi {
                self.device_manager
                    .lock()
                    .unwrap()
                    .notify_hotplug(
                        AcpiNotificationFlags::MEMORY_DEVICES_CHANGED,
                    )
                    .map_err(Error::DeviceManager)?;
            }

            let memory_config = &mut self.config.lock().unwrap().memory;

            // We update the VM config regardless of the actual guest resize
            // operation result (happened or not), so that if the VM reboots
            // it will be running with the last configure memory size.
            match memory_config.hotplug_method {
                HotplugMethod::Acpi => memory_config.size = desired_memory,
                HotplugMethod::VirtioMem => {
                    if desired_memory > memory_config.size {
                        memory_config.hotplugged_size =
                            Some(desired_memory - memory_config.size);
                    } else {
                        memory_config.hotplugged_size = None;
                    }
                }
            }
        }

        if let Some(desired_balloon) = desired_balloon {
            self.device_manager
                .lock()
                .unwrap()
                .resize_balloon(desired_balloon)
                .map_err(Error::DeviceManager)?;

            // Update the configuration value for the balloon size to ensure
            // a reboot would use the right value.
            if let Some(balloon_config) =
                &mut self.config.lock().unwrap().balloon
            {
                balloon_config.size = desired_balloon;
            }
        }

        event!("vm", "resized");

        Ok(())
    }

    pub fn resize_disk(&mut self, id: &str, desired_size: u64) -> Result<()> {
        self.device_manager
            .lock()
            .unwrap()
            .resize_disk(id, desired_size)
            .map_err(Error::DeviceManager)?;

        Ok(())
    }

    pub fn resize_zone(&mut self, id: &str, desired_memory: u64) -> Result<()> {
        let memory_config = &mut self.config.lock().unwrap().memory;

        for zone in memory_config.zones.iter_mut() {
            if zone.id == id {
                self.memory_manager
                    .lock()
                    .unwrap()
                    .resize_zone(zone, desired_memory)
                    .map_err(Error::MemoryManager)?;
                // We update the memory zone config regardless of the
                // actual 'resize-zone' operation result (happened or
                // not), so that if the VM reboots it will be running
                // with the last configured memory zone size.
                zone.hotplugged_size = Some(desired_memory - zone.size);

                return Ok(());
            }
        }

        Err(Error::UnknownMemoryZone(id.to_string()))
    }

    pub fn add_device(
        &mut self,
        mut device_cfg: DeviceConfig,
    ) -> Result<PciDeviceInfo> {
        // Legacy VFIO devices aren't supported with SEV-SNP
        #[cfg(feature = "sev_snp")]
        {
            let config = self.config.lock().unwrap();
            if config.is_sev_snp_enabled()
                && !config.platform.as_ref().is_none_or(|p| p.iommufd)
            {
                return Err(Error::ConfigValidation(
                    ValidationError::SevSnpRequiresIommufd,
                ));
            }
        }

        let pci_device_info = self
            .device_manager
            .lock()
            .unwrap()
            .add_device(&mut device_cfg)
            .map_err(Error::DeviceManager)?;

        // Update VmConfig by adding the new device. This is important to
        // ensure the device would be created in case of a reboot.
        {
            let mut config = self.config.lock().unwrap();
            config.devices.push(device_cfg);
        }

        self.device_manager
            .lock()
            .unwrap()
            .notify_hotplug(AcpiNotificationFlags::PCI_DEVICES_CHANGED)
            .map_err(Error::DeviceManager)?;

        Ok(pci_device_info)
    }

    pub fn add_user_device(
        &mut self,
        mut device_cfg: UserDeviceConfig,
    ) -> Result<PciDeviceInfo> {
        let pci_device_info = self
            .device_manager
            .lock()
            .unwrap()
            .add_user_device(&mut device_cfg)
            .map_err(Error::DeviceManager)?;

        // Update VmConfig by adding the new device. This is important to
        // ensure the device would be created in case of a reboot.
        {
            let mut config = self.config.lock().unwrap();
            config.user_devices.push(device_cfg);
        }

        self.device_manager
            .lock()
            .unwrap()
            .notify_hotplug(AcpiNotificationFlags::PCI_DEVICES_CHANGED)
            .map_err(Error::DeviceManager)?;

        Ok(pci_device_info)
    }

    pub fn remove_device(&mut self, id: &str) -> Result<()> {
        let mut device_manager = self.device_manager.lock().unwrap();
        device_manager
            .remove_device(id)
            .map_err(Error::DeviceManager)?;

        device_manager
            .notify_hotplug(AcpiNotificationFlags::PCI_DEVICES_CHANGED)
            .map_err(Error::DeviceManager)?;
        Ok(())
    }

    pub fn add_disk(
        &mut self,
        mut disk_cfg: DiskConfig,
    ) -> Result<PciDeviceInfo> {
        let pci_device_info = self
            .device_manager
            .lock()
            .unwrap()
            .add_disk(&mut disk_cfg)
            .map_err(Error::DeviceManager)?;

        // Update VmConfig by adding the new device. This is important to
        // ensure the device would be created in case of a reboot.
        {
            let mut config = self.config.lock().unwrap();
            config.disks.push(disk_cfg);
        }

        self.device_manager
            .lock()
            .unwrap()
            .notify_hotplug(AcpiNotificationFlags::PCI_DEVICES_CHANGED)
            .map_err(Error::DeviceManager)?;

        Ok(pci_device_info)
    }

    pub fn add_fs(&mut self, mut fs_cfg: FsConfig) -> Result<PciDeviceInfo> {
        let pci_device_info = self
            .device_manager
            .lock()
            .unwrap()
            .add_fs(&mut fs_cfg)
            .map_err(Error::DeviceManager)?;

        // Update VmConfig by adding the new device. This is important to
        // ensure the device would be created in case of a reboot.
        {
            let mut config = self.config.lock().unwrap();
            config.fs.push(fs_cfg);
        }

        self.device_manager
            .lock()
            .unwrap()
            .notify_hotplug(AcpiNotificationFlags::PCI_DEVICES_CHANGED)
            .map_err(Error::DeviceManager)?;

        Ok(pci_device_info)
    }

    pub fn add_generic_vhost_user(
        &mut self,
        mut generic_vhost_user_cfg: GenericVhostUserConfig,
    ) -> Result<PciDeviceInfo> {
        let pci_device_info = self
            .device_manager
            .lock()
            .unwrap()
            .add_generic_vhost_user(&mut generic_vhost_user_cfg)
            .map_err(Error::DeviceManager)?;

        // Update VmConfig by adding the new device. This is important to
        // ensure the device would be created in case of a reboot.
        {
            let mut config = self.config.lock().unwrap();
            config.generic_vhost_user.push(generic_vhost_user_cfg);
        }

        self.device_manager
            .lock()
            .unwrap()
            .notify_hotplug(AcpiNotificationFlags::PCI_DEVICES_CHANGED)
            .map_err(Error::DeviceManager)?;

        Ok(pci_device_info)
    }

    pub fn add_pmem(
        &mut self,
        mut pmem_cfg: PmemConfig,
    ) -> Result<PciDeviceInfo> {
        let pci_device_info = self
            .device_manager
            .lock()
            .unwrap()
            .add_pmem(&mut pmem_cfg)
            .map_err(Error::DeviceManager)?;

        // Update VmConfig by adding the new device. This is important to
        // ensure the device would be created in case of a reboot.
        {
            let mut config = self.config.lock().unwrap();
            config.pmem.push(pmem_cfg);
        }

        self.device_manager
            .lock()
            .unwrap()
            .notify_hotplug(AcpiNotificationFlags::PCI_DEVICES_CHANGED)
            .map_err(Error::DeviceManager)?;

        Ok(pci_device_info)
    }

    pub fn add_net(&mut self, mut net_cfg: NetConfig) -> Result<PciDeviceInfo> {
        let pci_device_info = self
            .device_manager
            .lock()
            .unwrap()
            .add_net(&mut net_cfg)
            .map_err(Error::DeviceManager)?;

        // Update VmConfig by adding the new device. This is important to
        // ensure the device would be created in case of a reboot.
        {
            let mut config = self.config.lock().unwrap();
            config.net.push(net_cfg);
        }

        self.device_manager
            .lock()
            .unwrap()
            .notify_hotplug(AcpiNotificationFlags::PCI_DEVICES_CHANGED)
            .map_err(Error::DeviceManager)?;

        Ok(pci_device_info)
    }

    pub fn add_vdpa(
        &mut self,
        mut vdpa_cfg: VdpaConfig,
    ) -> Result<PciDeviceInfo> {
        // vDPA devices aren't supported with SEV-SNP
        #[cfg(feature = "sev_snp")]
        if self.config.lock().unwrap().is_sev_snp_enabled() {
            return Err(Error::ConfigValidation(ValidationError::SevSnpNoVdpa));
        }

        let pci_device_info = self
            .device_manager
            .lock()
            .unwrap()
            .add_vdpa(&mut vdpa_cfg)
            .map_err(Error::DeviceManager)?;

        // Update VmConfig by adding the new device. This is important to
        // ensure the device would be created in case of a reboot.
        {
            let mut config = self.config.lock().unwrap();
            config.vdpa.push(vdpa_cfg);
        }

        self.device_manager
            .lock()
            .unwrap()
            .notify_hotplug(AcpiNotificationFlags::PCI_DEVICES_CHANGED)
            .map_err(Error::DeviceManager)?;

        Ok(pci_device_info)
    }

    pub fn add_vsock(
        &mut self,
        mut vsock_cfg: VsockConfig,
    ) -> Result<PciDeviceInfo> {
        let pci_device_info = self
            .device_manager
            .lock()
            .unwrap()
            .add_vsock(&mut vsock_cfg)
            .map_err(Error::DeviceManager)?;

        // Update VmConfig by adding the new device. This is important to
        // ensure the device would be created in case of a reboot.
        {
            let mut config = self.config.lock().unwrap();
            config.vsock = Some(vsock_cfg);
        }

        self.device_manager
            .lock()
            .unwrap()
            .notify_hotplug(AcpiNotificationFlags::PCI_DEVICES_CHANGED)
            .map_err(Error::DeviceManager)?;

        Ok(pci_device_info)
    }

    pub fn counters(
        &self,
    ) -> Result<HashMap<String, HashMap<&'static str, serde_json::Value>>> {
        Ok(self.device_manager.lock().unwrap().counters())
    }

    // Creates ACPI tables

    #[cfg(not(target_arch = "riscv64"))]
    fn create_acpi_tables(&self) -> Result<Option<GuestAddress>> {
        let mem = self.memory_manager.lock().unwrap().guest_memory().memory();
        let tpm_enabled = self.config.lock().unwrap().tpm.is_some();
        let rsdp_addr = acpi::create_acpi_tables(
            mem.deref(),
            &self.device_manager.lock().unwrap(),
            &self.cpu_manager.lock().unwrap(),
            &self.memory_manager.lock().unwrap(),
            &self.numa_nodes,
            tpm_enabled,
        )
        .map_err(Error::CreatingAcpiTables)?;
        info!("Created ACPI tables: rsdp_addr = 0x{:x}", rsdp_addr.0);

        Ok(Some(rsdp_addr))
    }

    fn entry_point(&mut self) -> Result<Option<EntryPoint>> {
        trace_scoped!("entry_point");

        self.load_payload_handle
            .take()
            .map(|handle| {
                handle.join().map_err(|_| Error::KernelLoadThreadJoin)?
            })
            .transpose()
    }

    pub fn boot(&mut self) -> Result<()> {
        trace_scoped!("Vm::boot");
        let current_state = self.state;
        if current_state == VmState::Paused {
            return self.resume().map_err(Error::Resume);
        }

        let new_state = if self.stop_on_boot {
            VmState::BreakPoint
        } else {
            VmState::Running
        };

        current_state.valid_transition(new_state)?;

        // We acquire all advisory disk image locks here and not on device
        // creation to enable live-migration without locking issues.
        self.device_manager
            .lock()
            .unwrap()
            .try_lock_disks()
            .map_err(Error::LockingError)?;

        #[cfg(feature = "fw_cfg")]
        self.populate_fw_cfg()?;

        // Do earlier to parallelise with loading kernel
        #[cfg(target_arch = "x86_64")]
        cfg_select! {
            feature = "sev_snp" => {
                let sev_snp_enabled =
                    self.config.lock().unwrap().is_sev_snp_enabled();
                let rsdp_addr = if sev_snp_enabled {
                    // In case of SEV-SNP guest ACPI tables are provided via
                    // IGVM. So skip the creation of ACPI tables and set the
                    // rsdp addr to None.
                    None
                } else {
                    self.create_acpi_tables()?
                };
            }
            _ => {
                let rsdp_addr = self.create_acpi_tables()?;
            }
        }

        // Load kernel synchronously or if asynchronous then wait for load to
        // finish.
        let entry_point = self.entry_point()?;

        #[cfg(target_arch = "aarch64")]
        let vgic = self
            .device_manager
            .lock()
            .unwrap()
            .get_interrupt_controller()
            .unwrap()
            .lock()
            .unwrap()
            .get_vgic()
            .unwrap();

        #[cfg(target_arch = "aarch64")]
        let redist_addr = vgic.lock().unwrap().device_properties();

        // Configure the vcpus that have been created
        let vcpus = self.cpu_manager.lock().unwrap().vcpus();
        for vcpu in vcpus {
            let guest_memory =
                &self.memory_manager.lock().as_ref().unwrap().guest_memory();
            let boot_setup = entry_point.map(|e| (e, guest_memory));
            let mut vcpu = vcpu.lock().unwrap();
            self.cpu_manager
                .lock()
                .unwrap()
                .configure_vcpu(&mut vcpu, boot_setup)
                .map_err(Error::CpuManager)?;

            #[cfg(target_arch = "aarch64")]
            vcpu.set_gic_redistributor_addr(redist_addr[2], redist_addr[3])
                .map_err(Error::CpuManager)?;
        }

        #[cfg(feature = "mshv")]
        {
            self.cpu_manager
                .lock()
                .unwrap()
                .set_processors_per_socket_property()
                .ok();
        }

        // On aarch64 the ACPI tables depend on the vCPU mpidr which is only
        // available after they are configured
        #[cfg(target_arch = "aarch64")]
        let rsdp_addr = self.create_acpi_tables()?;

        #[cfg(not(target_arch = "riscv64"))]
        // Configure shared state based on loaded kernel.
        // Skip for SEV-SNP guests where system configuration is provided via
        // IGVM.
        if rsdp_addr.is_some() {
            entry_point
                .map(|entry_point| {
                    self.configure_system(rsdp_addr, entry_point)
                })
                .transpose()?;
        }

        #[cfg(target_arch = "riscv64")]
        self.configure_system().unwrap();

        // Resume the vm for MSHV
        if current_state == VmState::Created {
            self.vm.resume().map_err(Error::ResumeVm)?;
        }

        self.cpu_manager
            .lock()
            .unwrap()
            .start_boot_vcpus(new_state == VmState::BreakPoint)
            .map_err(Error::CpuManager)?;

        self.state = new_state;
        Ok(())
    }

    pub fn restore(
        &mut self,
        snapshot: &Snapshot,
        clock_restore_mode: hypervisor::SnapshotClockMode,
    ) -> Result<()> {
        event!("vm", "restoring");

        let vm_snapshot =
            get_vm_snapshot(snapshot).map_err(Error::SnapshotRead)?;
        self.saved_clock = vm_snapshot.clock.map(|state| SavedClock {
            state,
            mode: hypervisor::ClockRestoreMode::SnapshotRestore(
                clock_restore_mode,
            ),
        });

        // We acquire all advisory disk image locks again.
        self.device_manager
            .lock()
            .unwrap()
            .try_lock_disks()
            .map_err(Error::LockingError)?;

        #[cfg(feature = "fw_cfg")]
        self.populate_fw_cfg()?;

        // Any restore may be a fork, so reseed before the guest runs.
        #[cfg(not(target_arch = "riscv64"))]
        self.device_manager
            .lock()
            .unwrap()
            .regenerate_vmgenid()
            .map_err(Error::DeviceManager)?;

        // Now we can start all vCPUs from here.
        self.cpu_manager
            .lock()
            .unwrap()
            .start_restored_vcpus()
            .map_err(Error::CpuManager)?;

        event!("vm", "restored");
        Ok(())
    }

    /// Gets a thread-safe reference counted pointer to the VM configuration.
    pub fn get_config(&self) -> Arc<Mutex<VmConfig>> {
        Arc::clone(&self.config)
    }

    /// Get the VM state.
    pub fn get_state(&self) -> VmState {
        self.state
    }

    /// Gets the actual size of the balloon.
    pub fn balloon_size(&self) -> u64 {
        self.device_manager.lock().unwrap().balloon_size()
    }

    pub fn balloon_stats(
        &self,
    ) -> Result<virtio_devices::BalloonStatsSnapshot> {
        self.device_manager
            .lock()
            .unwrap()
            .balloon_stats()
            .map_err(Error::DeviceManager)
    }

    /// Get the actual size of the virtio_mem regions
    pub fn virtio_mem_plugged_size(&self) -> u64 {
        self.memory_manager
            .lock()
            .unwrap()
            .virtio_mem_plugged_size()
    }

    pub(crate) fn send_memory_fds(
        &mut self,
        socket: &mut UnixStream,
    ) -> result::Result<(), MigrationSendError> {
        for (slot, fd) in self
            .memory_manager
            .lock()
            .unwrap()
            .memory_slot_fds()
            .drain()
        {
            Request::memory_fd(size_of_val(&slot) as u64)
                .write_to(socket)
                .map_err(|source| MigrationSendError::SendMemoryFdRequest {
                    slot,
                    source,
                })?;
            socket.send_with_fd(&slot.to_le_bytes()[..], fd).map_err(
                |source| MigrationSendError::SendMemoryFd { slot, source },
            )?;

            Response::read_from(socket)
                .and_then(|response| {
                    response.ok_or_fatal_error(Command::MemoryFd)
                })
                .map_err(|source| MigrationSendError::MemoryFdResponse {
                    slot,
                    source,
                })?;
        }

        Ok(())
    }

    pub fn memory_range_table(
        &self,
        mode: MemoryRangePolicy,
    ) -> MemoryRangeTable {
        self.memory_manager.lock().unwrap().memory_range_table(mode)
    }

    pub fn guest_memory(&self) -> GuestMemory {
        self.memory_manager.lock().unwrap().guest_memory()
    }

    pub fn restoring(&self) -> bool {
        self.memory_manager.lock().unwrap().restoring()
    }

    pub fn device_tree(&self) -> Arc<Mutex<DeviceTree>> {
        self.device_manager.lock().unwrap().device_tree()
    }

    /// Release all advisory locks held for the disk images.
    ///
    /// This should only be called when the VM is stopped and the VMM supposed
    /// to shut down. A new VMM, either after a live migration or a
    /// state save/resume cycle, should then acquire all locks before the VM
    /// starts to run.
    pub fn release_disk_locks(&self) -> Result<()> {
        self.device_manager
            .lock()
            .unwrap()
            .release_disk_locks()
            .map_err(Error::LockingError)?;
        Ok(())
    }

    pub fn activate_virtio_devices(&self) -> Result<()> {
        self.device_manager
            .lock()
            .unwrap()
            .activate_virtio_devices()
            .map_err(Error::ActivateVirtioDevices)
    }

    #[cfg(target_arch = "x86_64")]
    pub fn power_button(&self) -> Result<()> {
        return self
            .device_manager
            .lock()
            .unwrap()
            .notify_power_button()
            .map_err(Error::PowerButton);
    }

    #[cfg(target_arch = "aarch64")]
    pub fn power_button(&self) -> Result<()> {
        self.device_manager
            .lock()
            .unwrap()
            .notify_power_button()
            .map_err(Error::PowerButton)
    }

    #[cfg(target_arch = "riscv64")]
    pub fn power_button(&self) -> Result<()> {
        unimplemented!()
    }

    pub fn memory_manager_data(&self) -> MemoryManagerSnapshotData {
        self.memory_manager.lock().unwrap().snapshot_data()
    }

    #[cfg(feature = "guest_debug")]
    pub fn debug_request(
        &mut self,
        gdb_request: &GdbRequestPayload,
        cpu_id: usize,
    ) -> Result<GdbResponsePayload> {
        use GdbRequestPayload::*;
        match gdb_request {
            SetSingleStep(single_step) => {
                self.set_guest_debug(cpu_id, &[], *single_step)
                    .map_err(Error::Debug)?;
            }
            SetHwBreakPoint(addrs) => {
                self.set_guest_debug(cpu_id, addrs, false)
                    .map_err(Error::Debug)?;
            }
            Pause => {
                self.debug_pause().map_err(Error::Debug)?;
            }
            Resume => {
                self.debug_resume().map_err(Error::Debug)?;
            }
            ReadRegs => {
                let regs = self.read_regs(cpu_id).map_err(Error::Debug)?;
                return Ok(GdbResponsePayload::RegValues(Box::new(regs)));
            }
            WriteRegs(regs) => {
                self.write_regs(cpu_id, regs).map_err(Error::Debug)?;
            }
            ReadMem(vaddr, len) => {
                let guest_memory =
                    self.memory_manager.lock().as_ref().unwrap().guest_memory();
                let mem = self
                    .read_mem(&guest_memory, cpu_id, *vaddr, *len)
                    .map_err(Error::Debug)?;
                return Ok(GdbResponsePayload::MemoryRegion(mem));
            }
            WriteMem(vaddr, data) => {
                let guest_memory =
                    self.memory_manager.lock().as_ref().unwrap().guest_memory();
                self.write_mem(&guest_memory, cpu_id, vaddr, data)
                    .map_err(Error::Debug)?;
            }
            ActiveVcpus => {
                let active_vcpus = self.active_vcpus();
                return Ok(GdbResponsePayload::ActiveVcpus(active_vcpus));
            }
        }
        Ok(GdbResponsePayload::CommandComplete)
    }

    #[cfg(all(target_arch = "x86_64", feature = "guest_debug"))]
    fn get_dump_state(
        &mut self,
        destination_url: &str,
    ) -> result::Result<DumpState, GuestDebuggableError> {
        let nr_cpus = self.config.lock().unwrap().cpus.boot_vcpus;
        let elf_note_size =
            self.get_note_size(NoteDescType::ElfAndVmm, nr_cpus) as isize;
        let mut elf_phdr_num = 1;
        let elf_sh_info = 0;
        let coredump_file_path = url_to_file(destination_url)?;
        let mapping_num =
            self.memory_manager.lock().unwrap().num_guest_ram_mappings();

        #[expect(clippy::panic, reason = "coredump mapping count limit")]
        if mapping_num < UINT16_MAX - 2 {
            elf_phdr_num += mapping_num as u16;
        } else {
            panic!("mapping num beyond 65535 not supported");
        }
        let coredump_file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&coredump_file_path)
            .map_err(|e| GuestDebuggableError::CreateCoredumpFile {
                path: coredump_file_path,
                source: e,
            })?;

        let mem_offset =
            self.coredump_get_mem_offset(elf_phdr_num, elf_note_size);
        let mem_data = self
            .memory_manager
            .lock()
            .unwrap()
            .coredump_memory_regions(mem_offset);

        Ok(DumpState {
            elf_note_size,
            elf_phdr_num,
            elf_sh_info,
            mem_offset,
            mem_info: Some(mem_data),
            file: Some(coredump_file),
        })
    }

    #[cfg(all(target_arch = "x86_64", feature = "guest_debug"))]
    fn coredump_get_mem_offset(&self, phdr_num: u16, note_size: isize) -> u64 {
        size_of::<elf::Elf64_Ehdr>() as u64
            + note_size as u64
            + size_of::<elf::Elf64_Phdr>() as u64 * phdr_num as u64
    }

    pub fn nmi(&self) -> Result<()> {
        return self
            .cpu_manager
            .lock()
            .unwrap()
            .nmi()
            .map_err(Error::ErrorNmi);
    }

    /// Capture the guest clock for a same-host resume (mode `SameHostResume`).
    /// `None` if the VM is not booted or the backend has no guest clock.
    fn capture_guest_clock(
        &self,
    ) -> result::Result<Option<SavedClock>, ComponentError> {
        let Some(boot_vcpu) = self.cpu_manager.lock().unwrap().boot_vcpu()
        else {
            return Ok(None);
        };
        let boot_vcpu = boot_vcpu.lock().unwrap();
        Ok(self
            .vm
            .snapshot_clock(boot_vcpu.hypervisor_vcpu())
            .map_err(MigratableVmError::CaptureGuestClock)
            .map_err(|e| ComponentError::Pause(e.into()))?
            .map(|state| SavedClock {
                mode: hypervisor::ClockRestoreMode::SameHostResume,
                state,
            }))
    }

    /// Re-establish the guest clock before the vCPUs resume. No-op if none
    /// captured.
    fn restore_guest_clock(&self) -> result::Result<(), ComponentError> {
        let Some(saved) = &self.saved_clock else {
            return Ok(());
        };
        let vcpus = self.cpu_manager.lock().unwrap().vcpus();
        let guards: Vec<_> = vcpus.iter().map(|v| v.lock().unwrap()).collect();
        let hv_vcpus: Vec<&dyn hypervisor::Vcpu> =
            guards.iter().map(|g| g.hypervisor_vcpu()).collect();
        self.vm
            .restore_clock(&hv_vcpus, &saved.state, saved.mode)
            .map_err(MigratableVmError::RestoreGuestClock)
            .map_err(|e| ComponentError::Resume(e.into()))
    }

    pub fn cpu_manager(&self) -> &Arc<Mutex<cpu::CpuManager>> {
        &self.cpu_manager
    }

    pub fn device_manager(&self) -> &Arc<Mutex<DeviceManager>> {
        &self.device_manager
    }

    /// Writes the snapshot into the directory of the `file://` URL.
    pub(crate) fn send(
        &self,
        snapshot: &Snapshot,
        destination_url: &str,
    ) -> result::Result<(), Error> {
        let dir = url_to_path(destination_url).map_err(Error::SnapshotSend)?;
        let snapshot_config_path = dir.join(SNAPSHOT_CONFIG_FILE);

        // Create the snapshot config file
        let mut snapshot_config_file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&snapshot_config_path)
            .map_err(|source| SnapshotError::CreateConfig {
                path: snapshot_config_path.clone(),
                source,
            })
            .map_err(Error::SnapshotSend)?;

        // Serialize and write the snapshot config
        let vm_config =
            serde_json::to_string(self.config.lock().unwrap().deref())
                .map_err(SnapshotError::SerializeConfig)
                .map_err(Error::SnapshotSend)?;

        snapshot_config_file
            .write_all(vm_config.as_bytes())
            .map_err(|source| SnapshotError::WriteConfig {
                path: snapshot_config_path,
                source,
            })
            .map_err(Error::SnapshotSend)?;

        let snapshot_state_path = dir.join(SNAPSHOT_STATE_FILE);

        // Create the snapshot state file
        let mut snapshot_state_file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&snapshot_state_path)
            .map_err(|source| SnapshotError::CreateState {
                path: snapshot_state_path.clone(),
                source,
            })
            .map_err(Error::SnapshotSend)?;

        // Serialize and write the snapshot state
        let vm_state = serde_json::to_vec(snapshot)
            .map_err(SnapshotError::SerializeState)
            .map_err(Error::SnapshotSend)?;

        snapshot_state_file
            .write_all(&vm_state)
            .map_err(|source| SnapshotError::WriteState {
                path: snapshot_state_path,
                source,
            })
            .map_err(Error::SnapshotSend)?;

        // Tell the memory manager to also send/write its own snapshot.
        if let Some(memory_manager_snapshot) =
            snapshot.snapshots.get(MEMORY_MANAGER_SNAPSHOT_ID)
        {
            self.memory_manager
                .lock()
                .unwrap()
                .send(&memory_manager_snapshot.clone(), &dir)
                .map_err(Error::MemoryManager)?;
        } else {
            return Err(Error::SnapshotSend(
                SnapshotError::MissingMemoryManagerSnapshot,
            ));
        }

        Ok(())
    }
}

impl Pausable for Vm {
    fn pause(&mut self) -> result::Result<(), ComponentError> {
        event!("vm", "pausing");
        let new_state = VmState::Paused;
        self.state
            .valid_transition(new_state)
            .map_err(MigratableVmError::InvalidTransition)
            .map_err(|e| ComponentError::Pause(e.into()))?;

        // Before pausing the vCPUs activate any pending virtio devices that
        // might need activation between starting the pause (or e.g. a
        // migration it's part of)
        self.activate_virtio_devices()
            .map_err(MigratableVmError::ActivateVirtioDevices)
            .map_err(|e| ComponentError::Pause(e.into()))?;

        self.cpu_manager.lock().unwrap().pause()?;

        // Capture the guest clock now that the vCPUs are quiesced.
        self.saved_clock = self.capture_guest_clock()?;

        self.device_manager.lock().unwrap().pause()?;

        self.vm
            .pause()
            .map_err(MigratableVmError::PauseVm)
            .map_err(|e| ComponentError::Pause(e.into()))?;

        self.state = new_state;

        event!("vm", "paused");
        Ok(())
    }

    fn resume(&mut self) -> result::Result<(), ComponentError> {
        event!("vm", "resuming");
        let current_state = self.get_state();
        let new_state = VmState::Running;

        self.state
            .valid_transition(new_state)
            .map_err(MigratableVmError::InvalidTransition)
            .map_err(|e| ComponentError::Resume(e.into()))?;

        // Restore the guest clock before the vCPUs start running.
        self.restore_guest_clock()?;

        if current_state == VmState::Paused {
            self.vm
                .resume()
                .map_err(MigratableVmError::ResumeVm)
                .map_err(|e| ComponentError::Resume(e.into()))?;
        }

        self.device_manager.lock().unwrap().resume()?;
        self.cpu_manager.lock().unwrap().resume()?;

        // And we're back to the Running state.
        self.state = new_state;
        event!("vm", "resumed");
        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
pub struct VmSnapshot {
    #[cfg_attr(target_arch = "x86_64", serde(flatten))]
    #[cfg_attr(
        not(target_arch = "x86_64"),
        serde(default, skip_serializing_if = "Option::is_none")
    )]
    pub clock: Option<hypervisor::ClockState>,
    #[cfg(all(feature = "kvm", target_arch = "x86_64"))]
    pub common_cpuid: Vec<x86::CpuIdEntry>,
    /// `None` for VM state from v55 and older.
    #[serde(default)]
    pub metadata: Option<SnapshotMetadata>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[cfg_attr(test, derive(Default))]
pub struct SnapshotMetadata {
    pub compat: SnapshotCompat,
    #[serde(default)]
    pub info: SnapshotInfo,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[cfg_attr(test, derive(Default))]
pub struct SnapshotCompat {
    /// Cloud Hypervisor version, e.g. "56.0.0".
    pub version: String,
    /// CPU architecture, e.g. "x86_64".
    pub arch: String,
    /// Hypervisor, e.g. "KVM".
    pub hypervisor: String,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct SnapshotInfo {
    /// Cloud Hypervisor build version, including CH_EXTRA_VERSION.
    pub build_version: String,
}

pub const VM_SNAPSHOT_ID: &str = "vm";
impl Vm {
    /// Takes a snapshot that writes guest memory in `config.mode`
    pub fn snapshot_with_config(
        &mut self,
        config: &VmSnapshotConfig,
    ) -> result::Result<Snapshot, ComponentError> {
        event!("vm", "snapshotting");

        #[cfg(target_arch = "aarch64")]
        if self.cpu_manager.lock().unwrap().nested() {
            return Err(ComponentError::Snapshot(
                MigratableVmError::SnapshotNestedVirtualization.into(),
            ));
        }

        let state = self.get_state();
        if state != VmState::Paused {
            return Err(ComponentError::Snapshot(
                MigratableVmError::SnapshotNotPaused(state).into(),
            ));
        }

        // Reuse what the CPU manager generated at VM creation from the same
        // configuration.
        #[cfg(all(feature = "kvm", target_arch = "x86_64"))]
        let common_cpuid = self.cpu_manager.lock().unwrap().common_cpuid();

        let vm_snapshot_state = VmSnapshot {
            clock: self.saved_clock.map(|saved| saved.state),
            #[cfg(all(feature = "kvm", target_arch = "x86_64"))]
            common_cpuid,
            metadata: Some(SnapshotMetadata::clone(&self.snapshot_metadata)),
        };

        let mut vm_snapshot = Snapshot::new_from_state(&vm_snapshot_state)?;

        let (id, snapshot) = {
            let mut cpu_manager = self.cpu_manager.lock().unwrap();
            (cpu_manager.id(), cpu_manager.snapshot()?)
        };
        vm_snapshot.add_snapshot(id, snapshot);
        let (id, snapshot) = {
            let mut memory_manager = self.memory_manager.lock().unwrap();
            (
                memory_manager.id(),
                memory_manager.snapshot_with_mode(config.mode)?,
            )
        };
        vm_snapshot.add_snapshot(id, snapshot);
        let (id, snapshot) = {
            let mut device_manager = self.device_manager.lock().unwrap();
            (device_manager.id(), device_manager.snapshot()?)
        };
        vm_snapshot.add_snapshot(id, snapshot);

        event!("vm", "snapshotted");
        Ok(vm_snapshot)
    }
}

impl Snapshottable for Vm {
    fn id(&self) -> String {
        VM_SNAPSHOT_ID.to_string()
    }

    fn snapshot(&mut self) -> result::Result<Snapshot, ComponentError> {
        self.snapshot_with_config(&VmSnapshotConfig::default())
    }
}

impl Migratable for Vm {
    fn start_dirty_log(&mut self) -> result::Result<(), ComponentError> {
        self.memory_manager.lock().unwrap().start_dirty_log()?;
        self.device_manager.lock().unwrap().start_dirty_log()
    }

    fn stop_dirty_log(&mut self) -> result::Result<(), ComponentError> {
        self.memory_manager.lock().unwrap().stop_dirty_log()?;
        self.device_manager.lock().unwrap().stop_dirty_log()
    }

    fn dirty_log(
        &mut self,
    ) -> result::Result<MemoryRangeTable, ComponentError> {
        // memory manager reports by far the most dirty ranges: extend into it
        let mut table = self.memory_manager.lock().unwrap().dirty_log()?;
        table.extend(self.device_manager.lock().unwrap().dirty_log()?);
        Ok(table)
    }

    fn notify_started_migration(
        &mut self,
    ) -> result::Result<(), ComponentError> {
        self.memory_manager
            .lock()
            .unwrap()
            .notify_started_migration()?;
        self.device_manager
            .lock()
            .unwrap()
            .notify_started_migration()
    }

    fn notify_failed_migration(
        &mut self,
    ) -> result::Result<(), ComponentError> {
        self.memory_manager
            .lock()
            .unwrap()
            .notify_failed_migration()?;
        self.device_manager
            .lock()
            .unwrap()
            .notify_failed_migration()
    }

    fn notify_completed_migration(
        &mut self,
    ) -> result::Result<(), ComponentError> {
        self.memory_manager
            .lock()
            .unwrap()
            .notify_completed_migration()?;
        self.device_manager
            .lock()
            .unwrap()
            .notify_completed_migration()
    }
}

#[cfg(feature = "guest_debug")]
impl Debuggable for Vm {
    fn set_guest_debug(
        &self,
        cpu_id: usize,
        addrs: &[GuestAddress],
        singlestep: bool,
    ) -> result::Result<(), DebuggableError> {
        self.cpu_manager
            .lock()
            .unwrap()
            .set_guest_debug(cpu_id, addrs, singlestep)
    }

    fn debug_pause(&mut self) -> result::Result<(), DebuggableError> {
        if self.state == VmState::Running {
            self.pause().map_err(DebuggableError::Pause)?;
        }

        self.state = VmState::BreakPoint;
        Ok(())
    }

    fn debug_resume(&mut self) -> result::Result<(), DebuggableError> {
        if self.state == VmState::BreakPoint {
            self.resume().map_err(DebuggableError::Pause)?;
        }

        Ok(())
    }

    fn read_regs(
        &self,
        cpu_id: usize,
    ) -> result::Result<CoreRegs, DebuggableError> {
        self.cpu_manager.lock().unwrap().read_regs(cpu_id)
    }

    fn write_regs(
        &self,
        cpu_id: usize,
        regs: &CoreRegs,
    ) -> result::Result<(), DebuggableError> {
        self.cpu_manager.lock().unwrap().write_regs(cpu_id, regs)
    }

    fn read_mem(
        &self,
        guest_memory: &GuestMemory,
        cpu_id: usize,
        vaddr: GuestAddress,
        len: usize,
    ) -> result::Result<Vec<u8>, DebuggableError> {
        self.cpu_manager.lock().unwrap().read_mem(
            guest_memory,
            cpu_id,
            vaddr,
            len,
        )
    }

    fn write_mem(
        &self,
        guest_memory: &GuestMemory,
        cpu_id: usize,
        vaddr: &GuestAddress,
        data: &[u8],
    ) -> result::Result<(), DebuggableError> {
        self.cpu_manager.lock().unwrap().write_mem(
            guest_memory,
            cpu_id,
            vaddr,
            data,
        )
    }

    fn active_vcpus(&self) -> usize {
        let cpu_manager = self.cpu_manager.lock().unwrap();
        let active_vcpus = cpu_manager.active_vcpus();
        if active_vcpus > 0 {
            active_vcpus
        } else {
            // The VM is not booted yet. Report boot_vcpus() instead.
            cpu_manager.boot_vcpus() as usize
        }
    }
}

#[cfg(feature = "guest_debug")]
pub const UINT16_MAX: u32 = 65535;

#[cfg(all(target_arch = "x86_64", feature = "guest_debug"))]
impl Elf64Writable for Vm {}

#[cfg(all(target_arch = "x86_64", feature = "guest_debug"))]
impl GuestDebuggable for Vm {
    fn coredump(
        &mut self,
        destination_url: &str,
    ) -> result::Result<(), GuestDebuggableError> {
        event!("vm", "coredumping");

        let mut resume = false;

        match self.get_state() {
            VmState::Running => {
                self.pause().map_err(GuestDebuggableError::Pause)?;
                resume = true;
            }
            VmState::Paused => {}
            state => {
                return Err(GuestDebuggableError::InvalidVmState(state));
            }
        }

        let coredump_state = self.get_dump_state(destination_url)?;

        self.write_header(&coredump_state)?;
        self.write_note(&coredump_state)?;
        self.write_loads(&coredump_state)?;

        {
            let mut cpu_manager = self.cpu_manager.lock().unwrap();
            cpu_manager.cpu_write_elf64_note(&coredump_state)?;
            cpu_manager.cpu_write_vmm_note(&coredump_state)?;
        }

        self.memory_manager
            .lock()
            .unwrap()
            .coredump_iterate_save_mem(&coredump_state)?;

        if resume {
            self.resume().map_err(GuestDebuggableError::Resume)?;
        }

        Ok(())
    }
}

#[cfg(all(feature = "kvm", target_arch = "x86_64"))]
#[cfg(test)]
mod tests {
    use super::*;

    fn test_vm_state_transitions(state: VmState) {
        match state {
            VmState::Created => {
                // Check the transitions from Created
                state.valid_transition(VmState::Created).unwrap_err();
                state.valid_transition(VmState::Running).unwrap();
                state.valid_transition(VmState::Shutdown).unwrap();
                state.valid_transition(VmState::Paused).unwrap();
                state.valid_transition(VmState::BreakPoint).unwrap();
            }
            VmState::Running => {
                // Check the transitions from Running
                state.valid_transition(VmState::Created).unwrap_err();
                state.valid_transition(VmState::Running).unwrap_err();
                state.valid_transition(VmState::Shutdown).unwrap();
                state.valid_transition(VmState::Paused).unwrap();
                state.valid_transition(VmState::BreakPoint).unwrap();
            }
            VmState::Shutdown => {
                // Check the transitions from Shutdown
                state.valid_transition(VmState::Created).unwrap_err();
                state.valid_transition(VmState::Running).unwrap();
                state.valid_transition(VmState::Shutdown).unwrap_err();
                state.valid_transition(VmState::Paused).unwrap_err();
                state.valid_transition(VmState::BreakPoint).unwrap_err();
            }
            VmState::Paused => {
                // Check the transitions from Paused
                state.valid_transition(VmState::Created).unwrap_err();
                state.valid_transition(VmState::Running).unwrap();
                state.valid_transition(VmState::Shutdown).unwrap();
                state.valid_transition(VmState::Paused).unwrap_err();
                state.valid_transition(VmState::BreakPoint).unwrap_err();
            }
            VmState::BreakPoint => {
                // Check the transitions from Breakpoint
                state.valid_transition(VmState::Created).unwrap();
                state.valid_transition(VmState::Running).unwrap();
                state.valid_transition(VmState::Shutdown).unwrap_err();
                state.valid_transition(VmState::Paused).unwrap_err();
                state.valid_transition(VmState::BreakPoint).unwrap_err();
            }
        }
    }

    #[test]
    fn test_vm_created_transitions() {
        test_vm_state_transitions(VmState::Created);
    }

    #[test]
    fn test_vm_running_transitions() {
        test_vm_state_transitions(VmState::Running);
    }

    #[test]
    fn test_vm_shutdown_transitions() {
        test_vm_state_transitions(VmState::Shutdown);
    }

    #[test]
    fn test_vm_paused_transitions() {
        test_vm_state_transitions(VmState::Paused);
    }

    #[test]
    pub(crate) fn test_vm() {
        use std::sync::atomic::AtomicU32;

        use hypervisor::VmExit;
        use vm_allocator::GuestMemory;
        use vm_allocator::GuestRegion;
        use vm_allocator::MemorySlotAllocator;
        // This example based on https://lwn.net/Articles/658511/
        let code = [
            0xba, 0xf8, 0x03, /* mov $0x3f8, %dx */
            0x00, 0xd8, /* add %bl, %al */
            0x04, b'0', /* add $'0', %al */
            0xee, /* out %al, (%dx) */
            0xb0, b'\n', /* mov $'\n', %al */
            0xee,  /* out %al, (%dx) */
            0xf4,  /* hlt */
        ];

        let mem_size = 0x1000;
        let load_addr = GuestAddress(0x1000);

        let hv = hypervisor::new().unwrap();
        let vm = hv
            .create_vm(HypervisorVmConfig::default())
            .expect("new VM creation failed");

        let slot_allocator = Arc::new(MemorySlotAllocator::new(
            Arc::new(AtomicU32::new(0)),
            Arc::new(Mutex::new(Vec::new())),
        ));
        let region = GuestRegion::from_mmap(
            vm_memory::MmapRegion::new(mem_size).unwrap(),
            load_addr,
            Arc::clone(&vm),
            slot_allocator,
            false,
            false,
            false,
            hypervisor::MemoryVisibility::Shared,
        )
        .unwrap();
        let mem = GuestMemory::from_regions(vec![region]).unwrap().memory();
        mem.write_slice(&code, load_addr)
            .expect("Writing code to memory failed");
        for region in mem.iter() {
            region.register().expect("Cannot configure guest memory");
        }

        let mut vcpu = vm
            .create_vcpu(0, None, Default::default())
            .expect("new Vcpu failed");

        let mut vcpu_sregs = vcpu.get_sregs().expect("get sregs failed");
        vcpu_sregs.cs.base = 0;
        vcpu_sregs.cs.selector = 0;
        vcpu.set_sregs(&vcpu_sregs).expect("set sregs failed");

        let mut vcpu_regs = vcpu.get_regs().expect("get regs failed");
        vcpu_regs.set_rip(0x1000);
        vcpu_regs.set_rax(2);
        vcpu_regs.set_rbx(3);
        vcpu_regs.set_rflags(2);
        vcpu.set_regs(&vcpu_regs).expect("set regs failed");

        loop {
            match vcpu.run().expect("run failed") {
                VmExit::Reset => {
                    println!("HLT");
                    break;
                }
                VmExit::Ignore => {}
                r => panic!("unexpected exit reason: {r:?}"),
            }
        }
    }
}

#[cfg(target_arch = "aarch64")]
#[cfg(test)]
mod tests {
    use arch::DeviceType;
    use arch::MmioDeviceInfo;
    use devices::gic::Gic;
    use vm_allocator::GuestMemory;

    use super::*;

    const LEN: u64 = 4096;

    #[test]
    fn test_create_fdt_with_devices() {
        let regions = vec![(
            arch::aarch64::layout::RAM_START,
            (arch::aarch64::layout::FDT_MAX_SIZE + 0x1000) as usize,
        )];
        let mem = GuestMemory::from_ranges(&regions)
            .expect("Cannot initialize memory")
            .memory();

        let dev_info: HashMap<(DeviceType, String), MmioDeviceInfo> = [
            (
                (DeviceType::Serial, DeviceType::Serial.to_string()),
                MmioDeviceInfo {
                    addr: 0x00,
                    len: LEN,
                    irq: 33,
                },
            ),
            (
                (DeviceType::Virtio(1), "virtio".to_string()),
                MmioDeviceInfo {
                    addr: LEN,
                    len: LEN,
                    irq: 34,
                },
            ),
            (
                (DeviceType::Rtc, "rtc".to_string()),
                MmioDeviceInfo {
                    addr: 2 * LEN,
                    len: LEN,
                    irq: 35,
                },
            ),
        ]
        .iter()
        .cloned()
        .collect();

        let hv = hypervisor::new().unwrap();
        let vm = hv.create_vm(HypervisorVmConfig::default()).unwrap();
        let _ = vm.create_vcpu(0, None).unwrap();
        let vgic_config = Gic::create_config(1, None).unwrap();
        let gic = vm.create_vgic(&vgic_config).expect("Cannot create gic");
        arch::aarch64::fdt::create_fdt(
            &*mem,
            "console=tty0",
            &[0],
            None,
            &dev_info,
            &gic,
            &None,
            &Vec::new(),
            &BTreeMap::new(),
            None,
            None,
            true,
            false,
            None,
        )
        .unwrap();
    }
}
