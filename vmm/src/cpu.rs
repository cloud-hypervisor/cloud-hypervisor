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
use std::hint;
use std::io;
#[cfg(all(target_arch = "x86_64", feature = "guest_debug"))]
use std::io::Write;
use std::os::unix::thread::JoinHandleExt;
use std::panic;
use std::result;
use std::sync::Arc;
use std::sync::Barrier;
use std::sync::Condvar;
use std::sync::Mutex;
use std::sync::OnceLock;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;
use std::thread;
use std::time;

use acpi_tables::Aml;
use acpi_tables::aml;
#[cfg(target_arch = "aarch64")]
use acpi_tables::pptt::CacheNodeBuilder;
#[cfg(target_arch = "aarch64")]
use acpi_tables::pptt::CacheType;
#[cfg(target_arch = "aarch64")]
use acpi_tables::pptt::PPTT;
#[cfg(target_arch = "aarch64")]
use acpi_tables::pptt::ProcessorNode;
use acpi_tables::sdt::Sdt;
use arch::EntryPoint;
use arch::NumaNodes;
#[cfg(target_arch = "aarch64")]
use arch::aarch64::cache::CacheTopologyInfo;
#[cfg(target_arch = "aarch64")]
use arch::aarch64::cache::read_cache_topology;
use arch::layout;
#[cfg(target_arch = "x86_64")]
use arch::x86_64::cpu_profile::CpuProfile;
#[cfg(target_arch = "x86_64")]
use arch::x86_64::cpu_profile::CpuProfileLoadError;
use devices::interrupt_controller::InterruptController;
#[cfg(all(target_arch = "aarch64", feature = "guest_debug"))]
use gdbstub_arch::aarch64::reg::AArch64CoreRegs as CoreRegs;
#[cfg(all(target_arch = "x86_64", feature = "guest_debug"))]
use gdbstub_arch::x86::reg::X86_64CoreRegs as CoreRegs;
#[cfg(all(target_arch = "x86_64", feature = "guest_debug"))]
use gdbstub_arch::x86::reg::X86SegmentRegs;
use hypervisor::CpuState;
#[cfg(target_arch = "x86_64")]
use hypervisor::CpuVendor;
use hypervisor::HypervisorCpuError;
#[cfg(feature = "kvm")]
use hypervisor::HypervisorType;
#[cfg(feature = "guest_debug")]
use hypervisor::StandardRegisters;
use hypervisor::VmExit;
use hypervisor::VmOps;
#[cfg(target_arch = "aarch64")]
use hypervisor::arch::aarch64::ExtendedReg;
#[cfg(target_arch = "aarch64")]
use hypervisor::arch::aarch64::gic::Vgic;
#[cfg(target_arch = "aarch64")]
use hypervisor::arch::aarch64::mpidr_from_vcpu_id;
#[cfg(target_arch = "aarch64")]
use hypervisor::arch::aarch64::regs::AARCH64_GIC_MAINT_IRQ;
#[cfg(target_arch = "aarch64")]
use hypervisor::arch::aarch64::regs::AARCH64_PMU_IRQ;
#[cfg(all(target_arch = "aarch64", feature = "guest_debug"))]
use hypervisor::arch::aarch64::regs::ID_AA64MMFR0_EL1;
#[cfg(target_arch = "aarch64")]
use hypervisor::arch::aarch64::regs::MPIDR_EL1;
#[cfg(all(target_arch = "aarch64", feature = "guest_debug"))]
use hypervisor::arch::aarch64::regs::TCR_EL1;
#[cfg(all(target_arch = "aarch64", feature = "guest_debug"))]
use hypervisor::arch::aarch64::regs::TTBR1_EL1;
#[cfg(target_arch = "x86_64")]
use hypervisor::arch::x86::CpuIdEntry;
#[cfg(all(target_arch = "x86_64", feature = "guest_debug"))]
use hypervisor::arch::x86::MsrEntry;
#[cfg(all(target_arch = "x86_64", feature = "guest_debug"))]
use hypervisor::arch::x86::SpecialRegisters;
#[cfg(target_arch = "x86_64")]
use hypervisor::arch::x86::VcpuMsrConfigUpdate;
#[cfg(all(target_arch = "x86_64", feature = "guest_debug"))]
use hypervisor::arch::x86::msr_index;
#[cfg(all(target_arch = "aarch64", feature = "kvm"))]
use hypervisor::kvm::Cap;
#[cfg(all(target_arch = "aarch64", feature = "kvm"))]
use hypervisor::kvm::KvmVm;
#[cfg(feature = "mshv")]
use hypervisor::mshv;
#[cfg(feature = "sev_snp")]
use igvm::snp_defs;
use libc::c_void;
use libc::siginfo_t;
use log::debug;
use log::error;
use log::info;
use log::warn;
use seccompiler::BpfProgram;
use seccompiler::SeccompAction;
use seccompiler::apply_filter;
use serde::Deserialize;
use serde::Serialize;
use thiserror::Error;
use tracer::trace_scoped;
use util::cpu_set;
use util::flatten_error_chain_to_string;
use vm_device::BusDevice;
#[cfg(feature = "guest_debug")]
use vm_memory::Bytes;
use vm_memory::GuestAddress;
#[cfg(feature = "guest_debug")]
use vm_memory::GuestAddressSpace;
#[cfg(all(target_arch = "aarch64", feature = "guest_debug"))]
use vm_memory::GuestMemoryError;
use vm_migration::ComponentError;
use vm_migration::Migratable;
use vm_migration::Pausable;
use vm_migration::Snapshot;
use vm_migration::SnapshotData;
use vm_migration::Snapshottable;
use vm_migration::snapshot_from_id;
use vmm_sys_util::eventfd::EventFd;
use vmm_sys_util::signal::SIGRTMIN;
use vmm_sys_util::signal::register_signal_handler;
use zerocopy::FromBytes;
use zerocopy::Immutable;
use zerocopy::IntoBytes;

use crate::CPU_MANAGER_SNAPSHOT_ID;
use crate::GuestMemory;
#[cfg(target_arch = "x86_64")]
use crate::acpi;
#[cfg(all(target_arch = "x86_64", feature = "guest_debug"))]
use crate::coredump::COREDUMP_NAME_SIZE;
#[cfg(all(target_arch = "x86_64", feature = "guest_debug"))]
use crate::coredump::CpuElf64Writable;
#[cfg(all(target_arch = "x86_64", feature = "guest_debug"))]
use crate::coredump::CpuSegment;
#[cfg(all(target_arch = "x86_64", feature = "guest_debug"))]
use crate::coredump::CpuState as DumpCpusState;
#[cfg(all(target_arch = "x86_64", feature = "guest_debug"))]
use crate::coredump::DumpState;
#[cfg(all(target_arch = "x86_64", feature = "guest_debug"))]
use crate::coredump::Elf64NoteHeader;
#[cfg(all(target_arch = "x86_64", feature = "guest_debug"))]
use crate::coredump::Elf64Writable;
#[cfg(all(target_arch = "x86_64", feature = "guest_debug"))]
use crate::coredump::GuestDebuggableError;
#[cfg(all(target_arch = "x86_64", feature = "guest_debug"))]
use crate::coredump::NT_PRSTATUS;
#[cfg(all(target_arch = "x86_64", feature = "guest_debug"))]
use crate::coredump::NoteDescType;
#[cfg(all(target_arch = "x86_64", feature = "guest_debug"))]
use crate::coredump::X86_64ElfPrStatus;
#[cfg(all(target_arch = "x86_64", feature = "guest_debug"))]
use crate::coredump::X86_64UserRegs;
#[cfg(feature = "guest_debug")]
use crate::gdb::Debuggable;
#[cfg(feature = "guest_debug")]
use crate::gdb::DebuggableError;
#[cfg(feature = "guest_debug")]
use crate::gdb::get_raw_tid;
#[cfg(all(feature = "sev_snp", feature = "mshv"))]
use crate::igvm::HV_PAGE_SIZE;
use crate::seccomp_filters::Thread;
use crate::seccomp_filters::get_seccomp_filter;
#[cfg(target_arch = "x86_64")]
use crate::vm::physical_bits;
use crate::vm_config::CoreScheduling;
use crate::vm_config::CpusConfig;

#[cfg(all(target_arch = "aarch64", feature = "guest_debug"))]
/// Extract the specified bits of a 64-bit integer.
/// For example, to extrace 2 bits from offset 1 (zero based) of `6u64`,
/// following expression should return 3 (`0b11`):
/// `extract_bits_64!(0b0000_0110u64, 1, 2)`
macro_rules! extract_bits_64 {
    ($value: tt, $offset: tt, $length: tt) => {
        ($value >> $offset) & (!0u64 >> (64 - $length))
    };
}

#[cfg(all(target_arch = "aarch64", feature = "guest_debug"))]
macro_rules! extract_bits_64_without_offset {
    ($value: tt, $length: tt) => {
        $value & (!0u64 >> (64 - $length))
    };
}

pub const CPU_MANAGER_ACPI_SIZE: usize = 0xc;

// On large servers, the thread overhead outgrows the benefit, especially on
// loaded hosts. These values are a sweet spot on developer laptops and servers.
const VCPU_SERIALIZE_MAX_THREADS: usize = 32;
const VCPU_SERIALIZE_MIN_CHUNKS_PER_THREAD: usize = 4;

#[derive(Debug, Error)]
pub enum Error {
    #[error("Error creating vCPU")]
    VcpuCreate(#[source] hypervisor::HypervisorVmError),

    #[cfg(target_arch = "aarch64")]
    #[error("Error reading the host cache topology")]
    ReadCacheTopology(#[source] arch::aarch64::cache::Error),

    #[error("Error restoring vCPU state")]
    VcpuRestore(#[source] ComponentError),

    #[error("Error loading CPU manager state from snapshot")]
    LoadState(#[source] ComponentError),

    #[error("Error running vCPU")]
    VcpuRun(#[source] hypervisor::HypervisorCpuError),

    #[error("Error spawning vCPU thread")]
    VcpuSpawn(#[source] io::Error),

    #[error("Error generating common CPUID")]
    CommonCpuId(#[source] arch::Error),

    #[cfg(target_arch = "x86_64")]
    #[error("Error loading CPU profile")]
    LoadCpuProfile(#[source] CpuProfileLoadError),

    #[error("Error configuring vCPU")]
    VcpuConfiguration(#[source] arch::Error),

    #[error("Still pending removed vCPU")]
    VcpuPendingRemovedVcpu,

    #[cfg(target_arch = "aarch64")]
    #[error("Error fetching preferred target")]
    VcpuArmPreferredTarget(#[source] hypervisor::HypervisorVmError),

    #[cfg(target_arch = "aarch64")]
    #[error("Error setting vCPU processor features")]
    VcpuSetProcessorFeatures(#[source] hypervisor::HypervisorCpuError),

    #[cfg(target_arch = "aarch64")]
    #[error("Error initialising vCPU")]
    VcpuArmInit(#[source] hypervisor::HypervisorCpuError),

    #[cfg(target_arch = "aarch64")]
    #[error("Error finalising vCPU")]
    VcpuArmFinalize(#[source] hypervisor::HypervisorCpuError),

    #[cfg(target_arch = "aarch64")]
    #[error("Error setting pre-finalize registers")]
    VcpuSetPreFinalizeRegs(#[source] hypervisor::HypervisorCpuError),

    #[cfg(target_arch = "aarch64")]
    #[error("Error initialising GICR base address")]
    VcpuSetGicrBaseAddr(#[source] hypervisor::HypervisorCpuError),

    #[error("Failed to join on vCPU threads")]
    ThreadCleanup,

    #[error("Timeout when waiting for signal to be acknowledged")]
    SignalAcknowledgeTimeout,

    #[cfg(target_arch = "x86_64")]
    #[error("Error injecting NMI")]
    InjectNmi(#[source] hypervisor::HypervisorCpuError),

    #[error("Error adding CpuManager to MMIO bus")]
    BusError(#[source] vm_device::BusError),

    #[error("Requested zero vCPUs")]
    DesiredVCpuCountIsZero,

    #[error("Requested vCPUs exceed maximum")]
    DesiredVCpuCountExceedsMax,

    #[error("Cannot create seccomp filter")]
    CreateSeccompFilter(#[source] seccompiler::Error),

    #[error("Cannot apply seccomp filter")]
    ApplySeccompFilter(#[source] seccompiler::Error),

    #[error("Error starting vCPU after restore")]
    StartRestoreVcpu(#[source] Box<Error>),

    #[cfg(target_arch = "aarch64")]
    #[error("Error initializing PMU")]
    InitPmu(#[source] hypervisor::HypervisorCpuError),

    #[cfg(feature = "guest_debug")]
    #[error("Error during CPU debug")]
    CpuDebug(#[source] hypervisor::HypervisorCpuError),

    #[cfg(feature = "guest_debug")]
    #[error("Error translating virtual address")]
    TranslateVirtualAddress(#[source] hypervisor::HypervisorCpuError),

    #[cfg(all(target_arch = "aarch64", feature = "guest_debug"))]
    #[error("Unsupported physical address range {0}")]
    UnsupportedPaRange(u64),

    #[cfg(all(target_arch = "aarch64", feature = "guest_debug"))]
    #[error("Error reading translation table descriptor at {address:#x}")]
    ReadTranslationTable {
        address: u64,
        #[source]
        source: GuestMemoryError,
    },

    #[cfg(target_arch = "x86_64")]
    #[error("Error setting up AMX")]
    AmxEnable(#[source] hypervisor::HypervisorError),

    #[error("Maximum number of vCPUs {0} exceeds host limit {1}")]
    MaximumVcpusExceeded(u32, u32),

    #[cfg(feature = "sev_snp")]
    #[error("Failed to set sev control register")]
    SetSevControlRegister(#[source] hypervisor::HypervisorCpuError),
    #[cfg(feature = "sev_snp")]
    #[error("Failed to set up SEV-SNP vCPU registers")]
    SetupSevSnpRegs(#[source] hypervisor::HypervisorCpuError),

    #[cfg(feature = "mshv")]
    #[error("Failed to set partition property")]
    SetPartitionProperty(#[source] mshv::mshv_ioctls::MshvError),

    #[error("Error enabling core scheduling")]
    CoreScheduling(#[source] io::Error),

    #[error("Error generating MSR configuration update")]
    MsrConfigurationUpdate(#[source] arch::Error),

    #[error("Cannot clone EventFd")]
    EventFdClone(#[source] io::Error),
}
pub type Result<T> = result::Result<T, Error>;

#[derive(Debug, Error)]
enum MigratableCpuError {
    #[error("Could not get the state of vCPU {vcpu_id}")]
    GetVcpuState {
        vcpu_id: u32,
        #[source]
        source: HypervisorCpuError,
    },

    #[error("Could not get the state of vCPU {vcpu_id} from the snapshot")]
    LoadVcpuState {
        vcpu_id: u32,
        #[source]
        source: ComponentError,
    },

    #[cfg(target_arch = "aarch64")]
    #[error("Could not finalize the state of vCPU {vcpu_id}")]
    FinalizeVcpu {
        vcpu_id: u32,
        #[source]
        source: Error,
    },

    #[error("Error signalling vCPUs")]
    SignalVcpus(#[source] Error),

    #[error("Could not set the state of vCPU {vcpu_id}")]
    SetVcpuState {
        vcpu_id: u32,
        #[source]
        source: HypervisorCpuError,
    },

    #[cfg(all(feature = "kvm", target_arch = "x86_64"))]
    #[error("Could not notify guest it has been paused")]
    NotifyGuestClockPaused(#[source] HypervisorCpuError),
}

const PR_SCHED_CORE: libc::c_int = 62;
const PR_SCHED_CORE_GET: libc::c_int = 0;
const PR_SCHED_CORE_CREATE: libc::c_int = 1;
const PR_SCHED_CORE_SHARE_FROM: libc::c_int = 3;
const PR_SCHED_CORE_SCOPE_THREAD: libc::c_int = 0;

/// Create a new unique core scheduling cookie for the current thread.
/// Silently succeeds on kernels that don't support PR_SCHED_CORE.
fn core_scheduling_create() -> Result<()> {
    // SAFETY: prctl with PR_SCHED_CORE_CREATE on the current thread (pid=0).
    // All arguments are valid constants. We check the return value.
    let ret = unsafe {
        libc::prctl(
            PR_SCHED_CORE,
            PR_SCHED_CORE_CREATE,
            0,
            PR_SCHED_CORE_SCOPE_THREAD,
            0,
        )
    };
    if ret == -1 {
        let err = io::Error::last_os_error();
        // EINVAL: kernel < 5.14 where PR_SCHED_CORE is unknown.
        // ENODEV: CONFIG_SCHED_CORE is enabled but SMT is not present/enabled,
        //         so core scheduling is not applicable.
        // Both mean core scheduling is unavailable; silently ignore.
        match err.raw_os_error() {
            Some(libc::EINVAL) => {
                warn!(
                    "Kernel lacks CONFIG_SCHED_CORE support - no SMT isolation"
                );
            }
            Some(libc::ENODEV) => {}
            _ => return Err(Error::CoreScheduling(err)),
        }
    }
    Ok(())
}

/// Copy the core scheduling cookie from the thread identified by `tid`
/// to the current thread, placing both in the same scheduling group.
/// Silently succeeds on kernels that don't support PR_SCHED_CORE.
fn core_scheduling_share_from(tid: i32) -> Result<()> {
    // SAFETY: prctl with PR_SCHED_CORE_SHARE_FROM targeting tid.
    // All arguments are valid. We check the return value.
    let ret = unsafe {
        libc::prctl(
            PR_SCHED_CORE,
            PR_SCHED_CORE_SHARE_FROM,
            tid,
            PR_SCHED_CORE_SCOPE_THREAD,
            0,
        )
    };
    if ret == -1 {
        let err = io::Error::last_os_error();
        match err.raw_os_error() {
            Some(libc::EINVAL) | Some(libc::ENODEV) => {}
            _ => return Err(Error::CoreScheduling(err)),
        }
    }
    Ok(())
}

/// Read the core scheduling cookie of the current thread.
/// Returns 0 if no cookie is set or the kernel doesn't support PR_SCHED_CORE.
fn core_scheduling_cookie() -> u64 {
    let mut cookie: u64 = 0;
    // SAFETY: PR_SCHED_CORE_GET with pid=0 reads the current thread's cookie
    // into the provided pointer. We pass a valid mutable reference.
    let ret = unsafe {
        libc::prctl(
            PR_SCHED_CORE,
            PR_SCHED_CORE_GET,
            0,
            PR_SCHED_CORE_SCOPE_THREAD,
            &raw mut cookie,
        )
    };
    if ret == -1 {
        return 0;
    }
    cookie
}

#[cfg(target_arch = "x86_64")]
#[repr(C, packed)]
#[derive(IntoBytes, Immutable, FromBytes)]
struct LocalX2Apic {
    pub r#type: u8,
    pub length: u8,
    pub _reserved: u16,
    pub apic_id: u32,
    pub flags: u32,
    pub processor_id: u32,
}

#[cfg(target_arch = "x86_64")]
#[repr(C, packed)]
#[derive(Default, IntoBytes, Immutable, FromBytes)]
struct Ioapic {
    pub r#type: u8,
    pub length: u8,
    pub ioapic_id: u8,
    _reserved: u8,
    pub apic_address: u32,
    pub gsi_base: u32,
}

#[cfg(target_arch = "aarch64")]
#[repr(C, packed)]
#[derive(IntoBytes, Immutable, FromBytes)]
struct GicC {
    pub r#type: u8,
    pub length: u8,
    pub reserved0: u16,
    pub cpu_interface_number: u32,
    pub uid: u32,
    pub flags: u32,
    pub parking_version: u32,
    pub performance_interrupt: u32,
    pub parked_address: u64,
    pub base_address: u64,
    pub gicv_base_address: u64,
    pub gich_base_address: u64,
    pub vgic_interrupt: u32,
    pub gicr_base_address: u64,
    pub mpidr: u64,
    pub proc_power_effi_class: u8,
    pub reserved1: u8,
    pub spe_overflow_interrupt: u16,
}

#[cfg(target_arch = "aarch64")]
#[repr(C, packed)]
#[derive(IntoBytes, Immutable, FromBytes)]
struct GicD {
    pub r#type: u8,
    pub length: u8,
    pub reserved0: u16,
    pub gic_id: u32,
    pub base_address: u64,
    pub global_irq_base: u32,
    pub version: u8,
    pub reserved1: [u8; 3],
}

#[cfg(target_arch = "aarch64")]
#[repr(C, packed)]
#[derive(IntoBytes, Immutable, FromBytes)]
struct GicMsiFrame {
    pub r#type: u8,
    pub length: u8,
    pub reserved0: u16,
    pub msi_frame_id: u32,
    pub base_address: u64,
    pub flags: u32,
    pub spi_count: u16,
    pub spi_base: u16,
}

#[cfg(target_arch = "aarch64")]
#[repr(C, packed)]
#[derive(IntoBytes, Immutable, FromBytes)]
struct GicR {
    pub r#type: u8,
    pub length: u8,
    pub reserved: u16,
    pub base_address: u64,
    pub range_length: u32,
}

#[cfg(target_arch = "aarch64")]
#[repr(C, packed)]
#[derive(IntoBytes, Immutable, FromBytes)]
struct GicIts {
    pub r#type: u8,
    pub length: u8,
    pub reserved0: u16,
    pub translation_id: u32,
    pub base_address: u64,
    pub reserved1: u32,
}

#[cfg(target_arch = "riscv64")]
#[repr(C, packed)]
#[derive(IntoBytes, Immutable, FromBytes)]
struct Imsic {
    pub r#type: u8,
    pub length: u8,
    pub version: u8,
    pub reserved: u8,
    pub flags: u32,
    /// Number of supervisor mode Interrupt Identities
    pub n_supervisor_int_id: u16,
    /// Number of guest mode Interrupt Identities
    pub n_guest_int_id: u16,
    pub geust_index_bits: u8,
    pub hart_index_bits: u8,
    pub group_index_bits: u8,
    pub group_index_shift: u8,
}

#[cfg(target_arch = "riscv64")]
#[repr(C, packed)]
#[derive(IntoBytes, Immutable, FromBytes)]
struct Aplic {
    pub r#type: u8,
    pub length: u8,
    pub version: u8,
    pub aplic_id: u8,
    pub flags: u32,
    pub hardware_id: u64,
    /// Number of Interrupt Delivery Control (IDC) structures
    pub n_idc: u16,
    /// Total External Interrupt Sources Supported
    pub n_external_inc_sources: u16,
    /// Global System Interrupt Base
    pub gsi_inc_base: u32,
    pub aplic_addr: u64,
    pub aplic_size: u32,
}

#[cfg(target_arch = "x86_64")]
#[repr(C, packed)]
#[derive(Default, IntoBytes, Immutable, FromBytes)]
struct InterruptSourceOverride {
    pub r#type: u8,
    pub length: u8,
    pub bus: u8,
    pub source: u8,
    pub gsi: u32,
    pub flags: u16,
}

#[cfg(all(target_arch = "x86_64", feature = "guest_debug"))]
macro_rules! round_up {
    ($n:expr,$d:expr) => {
        (($n / ($d + 1)) + 1) * $d
    };
}

/// A wrapper around creating and using a kvm-based VCPU.
pub struct Vcpu {
    // The hypervisor abstracted CPU.
    vcpu: Box<dyn hypervisor::Vcpu>,
    id: u32,
    #[cfg_attr(
        not(all(target_arch = "aarch64", feature = "kvm")),
        expect(unused)
    )]
    vm: Arc<dyn hypervisor::Vm>,
    #[cfg(target_arch = "x86_64")]
    vendor: CpuVendor,
}

impl Vcpu {
    /// Borrow the underlying hypervisor vCPU, for guest-clock capture/restore
    /// because the aarch64 counter is per-vCPU state
    pub fn hypervisor_vcpu(&self) -> &dyn hypervisor::Vcpu {
        self.vcpu.as_ref()
    }

    /// Constructs a new VCPU for `vm`.
    ///
    /// # Arguments
    ///
    /// * `id` - Represents the CPU number between [0, max vcpus).
    /// * `vm` - The virtual machine this vcpu will get attached to.
    /// * `vm_ops` - Optional object for exit handling.
    /// * `cpu_vendor` - CPU vendor as reported by __cpuid(0x0)
    /// * `msr_config_update` - An optional update to MSR configuration.
    pub fn new(
        id: u32,
        apic_id: u32,
        vm: Arc<dyn hypervisor::Vm>,
        vm_ops: Option<Arc<dyn VmOps>>,
        #[cfg(target_arch = "x86_64")] cpu_vendor: CpuVendor,
        #[cfg(target_arch = "x86_64")] msr_config_update: Option<
            VcpuMsrConfigUpdate,
        >,
    ) -> Result<Self> {
        let vcpu = vm
            .create_vcpu(
                apic_id,
                vm_ops,
                #[cfg(target_arch = "x86_64")]
                msr_config_update,
            )
            .map_err(Error::VcpuCreate)?;
        // Initially the cpuid per vCPU is the one supported by this VM.
        Ok(Vcpu {
            vcpu,
            id,
            vm,
            #[cfg(target_arch = "x86_64")]
            vendor: cpu_vendor,
        })
    }

    /// Configures a vcpu and should be called once per vcpu when created.
    ///
    /// # Arguments
    ///
    /// * `kernel_entry_point` - Kernel entry point address in guest memory and
    ///   boot protocol used.
    /// * `guest_memory` - Guest memory.
    /// * `cpuid` - (x86_64) CpuId, wrapper over the `kvm_cpuid2` structure.
    pub fn configure(
        &mut self,
        boot_setup: Option<(EntryPoint, &GuestMemory)>,
        #[cfg(target_arch = "aarch64")] nested: bool,
        #[cfg(target_arch = "x86_64")] cpuid: Vec<CpuIdEntry>,
        #[cfg(target_arch = "x86_64")] kvm_hyperv: bool,
        #[cfg(target_arch = "x86_64")] topology: (u16, u16, u16, u16),
        #[cfg(target_arch = "x86_64")] nested: bool,
        #[cfg(feature = "igvm")] igvm_enabled: bool,
    ) -> Result<()> {
        #[cfg(target_arch = "aarch64")]
        {
            self.finalize(&[])?;
            arch::configure_vcpu(
                self.vcpu.as_ref(),
                self.id,
                boot_setup,
                nested,
            )
            .map_err(Error::VcpuConfiguration)?;
        }
        #[cfg(target_arch = "riscv64")]
        arch::configure_vcpu(self.vcpu.as_ref(), self.id, boot_setup)
            .map_err(Error::VcpuConfiguration)?;
        info!("Configuring vCPU: cpu_id = {}", self.id);
        #[cfg(target_arch = "x86_64")]
        {
            // When IGVM is enabled, skip standard register setup here — the
            // IGVM loader populates vCPU registers from the VMSA
            // via set_sev_control_register (currently KVM-specific;
            // MSHV handles this through its own import path).
            // igvm_enabled is kept as an explicit flag rather than derived from
            // sev_snp state because IGVM could theoretically be
            // used independently of SEV-SNP.
            cfg_select! {
                feature = "igvm" => {
                    let setup_registers = !igvm_enabled;
                }
                _ => {
                    let setup_registers = true;
                }
            }
            arch::configure_vcpu(
                self.vcpu.as_ref(),
                self.id,
                boot_setup,
                cpuid,
                kvm_hyperv,
                self.vendor,
                topology,
                nested,
                setup_registers,
            )
            .map_err(Error::VcpuConfiguration)?;
        }

        Ok(())
    }

    /// Initializes an aarch64 specific vcpu for booting Linux.
    #[cfg(target_arch = "aarch64")]
    pub fn init(&self, vm: &dyn hypervisor::Vm, nested: bool) -> Result<()> {
        let mut kvi = self.vcpu.create_vcpu_init();

        vm.get_preferred_target(&mut kvi)
            .map_err(Error::VcpuArmPreferredTarget)?;

        self.vcpu
            .vcpu_set_processor_features(vm, &mut kvi, self.id, nested)
            .map_err(Error::VcpuSetProcessorFeatures)?;

        self.vcpu.vcpu_init(&kvi).map_err(Error::VcpuArmInit)?;

        Ok(())
    }

    /// Panics if the MPIDR derived from the vCPU id has drifted away from the
    /// one the hypervisor actually gives the guest.
    #[cfg(target_arch = "aarch64")]
    fn verify_mpidr(&self) {
        let id = self.id as u64;
        let derived = mpidr_from_vcpu_id(id);
        let actual = self.vcpu.get_sys_reg(MPIDR_EL1).unwrap();

        assert_eq!(
            derived, actual,
            "vCPU {id} MPIDR mismatch: mpidr_from_vcpu_id() ({derived:#x}) no longer matches \
             the hypervisor's affinity assignment ({actual:#x})"
        );
    }

    /// Finalizes SVE on the vCPU if the host supports it.
    /// Must be called after init() and before any register access.
    #[cfg(target_arch = "aarch64")]
    pub fn finalize_sve(&self) -> Result<()> {
        use std::arch::is_aarch64_feature_detected;
        #[allow(clippy::nonminimal_bool)]
        let sve_supported = is_aarch64_feature_detected!("sve")
            || is_aarch64_feature_detected!("sve2");
        #[cfg(feature = "kvm")]
        let sve_supported = sve_supported
            && self
                .vm
                .as_any()
                .downcast_ref::<KvmVm>()
                .is_none_or(|vm| vm.check_extension(Cap::ArmSve));
        if sve_supported {
            let finalized_features = self.vcpu.vcpu_get_finalized_features();
            self.vcpu
                .vcpu_finalize(finalized_features)
                .map_err(Error::VcpuArmFinalize)?;
        }
        Ok(())
    }

    #[cfg(target_arch = "aarch64")]
    fn finalize(&self, pre_finalize_regs: &[ExtendedReg]) -> Result<()> {
        self.vcpu
            .set_pre_finalize_regs(pre_finalize_regs)
            .map_err(Error::VcpuSetPreFinalizeRegs)?;
        self.finalize_sve()?;
        self.verify_mpidr();
        Ok(())
    }

    /// Runs the VCPU until it exits, returning the reason.
    ///
    /// Note that the state of the VCPU and associated VM must be setup first
    /// for this to do anything useful.
    pub fn run(&mut self) -> result::Result<VmExit, HypervisorCpuError> {
        self.vcpu.run()
    }

    #[cfg(target_arch = "riscv64")]
    pub fn get_timebase_frequency(
        &self,
    ) -> result::Result<u64, hypervisor::HypervisorCpuError> {
        self.vcpu.get_timebase_frequency()
    }

    #[cfg(feature = "sev_snp")]
    pub fn set_sev_control_register(&self, vmsa_pfn: u64) -> Result<()> {
        self.vcpu
            .set_sev_control_register(vmsa_pfn)
            .map_err(Error::SetSevControlRegister)
    }

    #[cfg(feature = "sev_snp")]
    pub fn setup_sev_snp_regs(
        &self,
        vmsa: snp_defs::SevVmsa,
        nested: bool,
    ) -> Result<()> {
        self.vcpu
            .setup_sev_snp_regs(vmsa, nested)
            .map_err(Error::SetupSevSnpRegs)
    }

    /// Sets the vCPU's GIC redistributor base address.
    #[cfg(target_arch = "aarch64")]
    pub fn set_gic_redistributor_addr(
        &self,
        base_redist_addr: u64,
        redist_size: u64,
    ) -> Result<()> {
        let gicr_base =
            base_redist_addr + (layout::GIC_V3_REDIST_SIZE * self.id as u64);
        assert!(
            gicr_base + layout::GIC_V3_REDIST_SIZE
                <= base_redist_addr + redist_size
        );
        self.vcpu
            .set_gic_redistributor_addr(gicr_base)
            .map_err(Error::VcpuSetGicrBaseAddr)?;
        Ok(())
    }
}

impl Pausable for Vcpu {}
impl Snapshottable for Vcpu {
    fn id(&self) -> String {
        self.id.to_string()
    }

    fn snapshot(&mut self) -> result::Result<Snapshot, ComponentError> {
        let saved_state = self
            .vcpu
            .state()
            .map_err(|source| MigratableCpuError::GetVcpuState {
                vcpu_id: self.id,
                source,
            })
            .map_err(|e| ComponentError::Snapshot(e.into()))?;

        Ok(Snapshot::from_data(SnapshotData::new_from_state(
            &saved_state,
        )?))
    }
}

impl Vcpu {
    fn restore(
        &self,
        snapshot: &Snapshot,
    ) -> result::Result<(), ComponentError> {
        let state: CpuState = snapshot
            .to_state()
            .map_err(|source| MigratableCpuError::LoadVcpuState {
                vcpu_id: self.id,
                source,
            })
            .map_err(|e| ComponentError::Restore(e.into()))?;

        #[cfg(target_arch = "aarch64")]
        self.finalize(state.pre_finalize_regs())
            .map_err(|source| MigratableCpuError::FinalizeVcpu {
                vcpu_id: self.id,
                source,
            })
            .map_err(|e| ComponentError::Restore(e.into()))?;

        self.vcpu
            .set_state(&state)
            .map_err(|source| MigratableCpuError::SetVcpuState {
                vcpu_id: self.id,
                source,
            })
            .map_err(|e| ComponentError::Restore(e.into()))
    }
}

/// Performs a parallel mapping into a vec by chunking the input slice and
/// distributing the chunks over the threads.
fn parallel_map<T: Sync, R: Send, E: Send>(
    items: &[T],
    f: impl Fn(&T) -> result::Result<R, E> + Sync,
    max_threads: usize,
    min_items_per_thread: usize,
) -> result::Result<Vec<R>, E> {
    let max_threads = thread::available_parallelism()
        .map_or(1, |val| val.get())
        .min(max_threads);
    let chunk_size =
        items.len().div_ceil(max_threads).max(min_items_per_thread);

    let mut chunks = items.chunks(chunk_size);
    let Some(host_chunk) = chunks.next_back() else {
        return Ok(Vec::new());
    };

    thread::scope(|scope| {
        let handles = chunks
            .map(|chunk| {
                scope.spawn(|| chunk.iter().map(&f).collect::<Vec<_>>())
            })
            .collect::<Vec<_>>();

        let mut results = Vec::with_capacity(items.len());
        for handle in handles {
            results.extend(handle.join().unwrap());
        }

        results.extend(host_chunk.iter().map(&f));
        results.into_iter().collect()
    })
}

pub struct CpuManager {
    config: CpusConfig,
    #[cfg_attr(target_arch = "aarch64", allow(dead_code))]
    interrupt_controller: Option<Arc<Mutex<dyn InterruptController>>>,
    #[cfg(target_arch = "x86_64")]
    cpuid: Vec<CpuIdEntry>,
    #[cfg(target_arch = "x86_64")]
    msr_config_update: Option<VcpuMsrConfigUpdate>,
    #[cfg(target_arch = "aarch64")]
    cache_topology: Option<CacheTopologyInfo>,
    #[cfg_attr(target_arch = "aarch64", allow(dead_code))]
    vm: Arc<dyn hypervisor::Vm>,
    vcpus_kill_signalled: Arc<AtomicBool>,
    vcpus_pause_signalled: Arc<AtomicBool>,
    exit_evt: EventFd,
    guest_exit_evt: EventFd,
    #[cfg_attr(target_arch = "aarch64", allow(dead_code))]
    reset_evt: EventFd,
    #[cfg(feature = "guest_debug")]
    vm_debug_evt: EventFd,
    // Shared with AcpiCpuHotplugController
    vcpu_states: Arc<Mutex<Vec<VcpuState>>>,
    vcpus: Vec<Arc<Mutex<Vcpu>>>,
    state: Option<CpuManagerState>,
    seccomp_action: SeccompAction,
    vm_ops: Arc<dyn VmOps>,
    #[cfg_attr(target_arch = "aarch64", allow(dead_code))]
    acpi_address: Option<GuestAddress>,
    proximity_domain_per_cpu: BTreeMap<u32, u32>,
    affinity: BTreeMap<u32, Box<[usize]>>,
    dynamic: bool,
    hypervisor: Arc<dyn hypervisor::Hypervisor>,
    #[cfg(feature = "sev_snp")]
    sev_snp_enabled: bool,
    // TID of the core scheduling group leader or error from vCPU0
    core_scheduling_group_leader: Arc<OnceLock<result::Result<i32, ()>>>,
    #[cfg(feature = "igvm")]
    igvm_enabled: bool,
}

#[derive(Serialize, Deserialize)]
struct CpuManagerState {
    active_vcpus: Vec<bool>,
}

/// A flag the vCPU thread sets to acknowledge a request of the CPU Manager.
///
/// Waiting on it blocks on a condition variable, so the CPU Manager wakes up
/// as soon as the vCPU thread changes the flag instead of polling with sleeps.
#[derive(Default)]
struct VcpuAck {
    value: Mutex<bool>,
    changed: Condvar,
}

impl VcpuAck {
    fn set(&self, value: bool) {
        *self.value.lock().unwrap() = value;
        self.changed.notify_all();
    }

    /// Waits until the flag equals `value`.
    fn wait(&self, value: bool) {
        let guard = self.value.lock().unwrap();
        let _guard = self
            .changed
            .wait_while(guard, |current| *current != value)
            .unwrap();
    }

    /// Waits until the flag equals `value` or `timeout` elapsed. Returns
    /// whether the flag equals `value`.
    fn wait_timeout(&self, value: bool, timeout: time::Duration) -> bool {
        let guard = self.value.lock().unwrap();
        let (_guard, result) = self
            .changed
            .wait_timeout_while(guard, timeout, |current| *current != value)
            .unwrap();
        !result.timed_out()
    }
}

/// Management structure for a vCPU (thread).
#[derive(Default)]
struct VcpuState {
    inserting: bool,
    removing: bool,
    pending_removal: Arc<AtomicBool>,
    /// Handle to the vCPU thread.
    handle: Option<thread::JoinHandle<()>>,
    /// Instructs the thread to exit the run-vCPU loop.
    kill: Arc<AtomicBool>,
    /// Used to ACK interruption from the run vCPU loop to the CPU Manager.
    vcpu_run_interrupted: Arc<VcpuAck>,
    /// Used to ACK state changes from the run vCPU loop to the CPU Manager.
    paused: Arc<VcpuAck>,
}

impl VcpuState {
    fn active(&self) -> bool {
        self.handle.is_some()
    }

    /// Sends a signal to the underlying thread.
    ///
    /// Please call [`Self::wait_until_signal_acknowledged`] afterward to block
    /// until the vCPU thread has acknowledged the signal.
    ///
    /// If the thread is in KVM_RUN (or MSHV_RUN_VP or equivalent), this kicks
    /// the thread out of kernel space. If the thread is in user-space, the
    /// thread will just handle the event eventually. If the thread is in
    /// user-space but about to enter kernel-space, the user-space signal
    /// handler will make sure that the next kernel entry of the given
    /// vCPU thread immediately exits to handle the event in user-space.
    fn signal_thread(&self) {
        if let Some(handle) = self.handle.as_ref() {
            // SAFETY: FFI call with correct arguments
            unsafe {
                libc::pthread_kill(handle.as_pthread_t() as _, SIGRTMIN());
            }
        }
    }

    /// Blocks until the vCPU thread has acknowledged the signal. It retries to
    /// send the signal every 10ms. Times out after 1000ms.
    ///
    /// This is the counterpart of [`Self::signal_thread`].
    fn wait_until_signal_acknowledged(&self) -> Result<()> {
        if let Some(_handle) = self.handle.as_ref() {
            for attempt in 1..=100 {
                if self
                    .vcpu_run_interrupted
                    .wait_timeout(true, time::Duration::from_millis(10))
                {
                    return Ok(());
                }
                if attempt < 100 {
                    let ms = attempt * 10;
                    warn!(
                        "vCPU thread did not respond in {ms}ms to signal - retrying"
                    );
                    self.signal_thread();
                }
            }
            return Err(Error::SignalAcknowledgeTimeout);
        }
        Ok(())
    }

    fn join_thread(&mut self) -> Result<()> {
        if let Some(handle) = self.handle.take() {
            handle.join().map_err(|_| Error::ThreadCleanup)?;
        }

        Ok(())
    }

    fn unpark_thread(&self) {
        if let Some(handle) = self.handle.as_ref() {
            handle.thread().unpark();
        }
    }
}

impl CpuManager {
    #[expect(clippy::too_many_arguments)]
    pub fn new(
        config: &CpusConfig,
        vm: Arc<dyn hypervisor::Vm>,
        exit_evt: EventFd,
        guest_exit_evt: EventFd,
        reset_evt: EventFd,
        #[cfg(feature = "guest_debug")] vm_debug_evt: EventFd,
        hypervisor: Arc<dyn hypervisor::Hypervisor>,
        seccomp_action: SeccompAction,
        vm_ops: Arc<dyn VmOps>,
        numa_nodes: &NumaNodes,
        #[cfg(feature = "sev_snp")] sev_snp_enabled: bool,
        #[cfg(feature = "igvm")] igvm_enabled: bool,
    ) -> Result<Arc<Mutex<CpuManager>>> {
        if config.max_vcpus > hypervisor.get_max_vcpus() {
            return Err(Error::MaximumVcpusExceeded(
                config.max_vcpus,
                hypervisor.get_max_vcpus(),
            ));
        }

        let max_vcpus = usize::try_from(config.max_vcpus).unwrap();
        let mut vcpu_states = Vec::with_capacity(max_vcpus);
        vcpu_states.resize_with(max_vcpus, VcpuState::default);
        let vcpu_states = Arc::new(Mutex::new(vcpu_states));

        #[cfg(target_arch = "x86_64")]
        if config.features.amx {
            hypervisor
                .enable_amx_state_components()
                .map_err(Error::AmxEnable)?;
        }

        #[cfg(all(target_arch = "x86_64", feature = "mshv"))]
        if config.kvm_hint_realtime
            && hypervisor.hypervisor_type() == hypervisor::HypervisorType::Mshv
        {
            warn!(
                "kvm_hint_realtime is only supported with KVM and will be ignored"
            );
        }

        let proximity_domain_per_cpu: BTreeMap<u32, u32> = {
            let mut cpu_list = Vec::new();
            for (proximity_domain, numa_node) in numa_nodes.iter() {
                for cpu in numa_node.cpus.iter() {
                    cpu_list.push((*cpu, *proximity_domain));
                }
            }
            cpu_list
        }
        .into_iter()
        .collect();

        let affinity = config
            .affinity
            .iter()
            .map(|a| (a.vcpu, a.host_cpus.clone()))
            .collect();

        let dynamic = true;

        #[cfg(target_arch = "x86_64")]
        let cpu_profile_data = match &config.profile {
            arch::CpuProfileConfig::Host => None,
            arch::CpuProfileConfig::File(path) => Some(
                CpuProfile::from_file(path).map_err(Error::LoadCpuProfile)?,
            ),
        };

        #[cfg(target_arch = "x86_64")]
        let cpuid = {
            let phys_bits =
                physical_bits(hypervisor.as_ref(), config.max_phys_bits);
            arch::generate_common_cpuid(
                hypervisor.as_ref(),
                &arch::CpuidConfig {
                    phys_bits,
                    kvm_hyperv: config.kvm_hyperv,
                    kvm_hint_realtime: config.kvm_hint_realtime,
                    amx: config.features.amx,
                    nested: config.nested,
                    cpuid_overrides: config.cpuid_overrides.clone(),
                },
                cpu_profile_data.as_ref(),
            )
            .map_err(Error::CommonCpuId)?
        };

        #[cfg(target_arch = "x86_64")]
        let msr_config_update = arch::x86_64::generate_required_msr_updates(
            hypervisor.as_ref(),
            cpu_profile_data.as_ref(),
            config.kvm_hyperv,
            config.nested,
        )
        .map_err(Error::MsrConfigurationUpdate)?;

        #[cfg(target_arch = "aarch64")]
        let cache_topology =
            read_cache_topology().map_err(Error::ReadCacheTopology)?;

        Ok(Arc::new(Mutex::new(CpuManager {
            config: config.clone(),
            interrupt_controller: None,
            #[cfg(target_arch = "x86_64")]
            cpuid,
            #[cfg(target_arch = "x86_64")]
            msr_config_update,
            #[cfg(target_arch = "aarch64")]
            cache_topology,
            vm,
            vcpus_kill_signalled: Arc::new(AtomicBool::new(false)),
            vcpus_pause_signalled: Arc::new(AtomicBool::new(false)),
            vcpu_states,
            exit_evt,
            guest_exit_evt,
            reset_evt,
            #[cfg(feature = "guest_debug")]
            vm_debug_evt,
            vcpus: Vec::with_capacity(max_vcpus),
            state: None,
            seccomp_action,
            vm_ops,
            acpi_address: None,
            proximity_domain_per_cpu,
            affinity,
            dynamic,
            hypervisor,
            #[cfg(feature = "sev_snp")]
            sev_snp_enabled,
            core_scheduling_group_leader: Arc::new(OnceLock::new()),
            #[cfg(feature = "igvm")]
            igvm_enabled,
        })))
    }

    fn create_vcpu(&mut self, cpu_id: u32) -> Result<Arc<Mutex<Vcpu>>> {
        debug!("Creating vCPU: cpu_id = {cpu_id}");

        #[cfg(target_arch = "x86_64")]
        let topology = self.get_vcpu_topology();
        #[cfg(target_arch = "x86_64")]
        let x2apic_id = arch::x86_64::get_x2apic_id(cpu_id, topology);
        #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
        let x2apic_id = cpu_id;

        let vcpu = Vcpu::new(
            cpu_id,
            x2apic_id,
            Arc::clone(&self.vm),
            Some(Arc::clone(&self.vm_ops)),
            #[cfg(target_arch = "x86_64")]
            self.hypervisor.get_cpu_vendor(),
            #[cfg(target_arch = "x86_64")]
            self.msr_config_update.clone(),
        )?;

        #[cfg(target_arch = "aarch64")]
        vcpu.init(self.vm.as_ref(), self.config.nested)?;

        let vcpu = Arc::new(Mutex::new(vcpu));

        // Adding vCPU to the CpuManager's vCPU list.
        self.vcpus.push(Arc::clone(&vcpu));

        Ok(vcpu)
    }

    pub fn configure_vcpu(
        &self,
        vcpu: &mut Vcpu,
        boot_setup: Option<(EntryPoint, &GuestMemory)>,
    ) -> Result<()> {
        #[cfg(all(feature = "sev_snp", feature = "mshv"))]
        if self.sev_snp_enabled
            && self.hypervisor_type() == hypervisor::HypervisorType::Mshv
        {
            if let Some((kernel_entry_point, _)) = boot_setup {
                vcpu.set_sev_control_register(
                    kernel_entry_point.entry_addr.0 / HV_PAGE_SIZE,
                )?;
            }

            // Traditional way to configure vcpu doesn't work for SEV-SNP
            // guests. All the vCPU configuration for SEV-SNP guest
            // is provided via VMSA.
            return Ok(());
        }

        #[cfg(target_arch = "x86_64")]
        assert!(!self.cpuid.is_empty());

        #[cfg(target_arch = "x86_64")]
        let topology = self.config.topology.clone().map_or_else(
            || {
                (
                    1_u16,
                    u16::try_from(self.boot_vcpus()).unwrap(),
                    1_u16,
                    1_u16,
                )
            },
            |t| {
                (
                    t.threads_per_core,
                    t.cores_per_die,
                    t.dies_per_package,
                    t.packages,
                )
            },
        );
        #[cfg(target_arch = "x86_64")]
        vcpu.configure(
            boot_setup,
            self.cpuid.clone(),
            self.config.kvm_hyperv,
            topology,
            self.config.nested,
            #[cfg(feature = "igvm")]
            self.igvm_enabled,
        )?;

        #[cfg(target_arch = "aarch64")]
        vcpu.configure(boot_setup, self.config.nested)?;

        #[cfg(target_arch = "riscv64")]
        vcpu.configure(boot_setup)?;

        Ok(())
    }

    #[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
    pub fn nested(&self) -> bool {
        self.config.nested
    }

    #[cfg(target_arch = "aarch64")]
    pub fn cache_topology(&self) -> Option<CacheTopologyInfo> {
        self.cache_topology
    }

    #[cfg(target_arch = "x86_64")]
    pub fn kvm_hyperv(&self) -> bool {
        self.config.kvm_hyperv
    }

    /// Only create new vCPUs if there aren't any inactive ones to reuse
    fn create_vcpus(
        &mut self,
        desired_vcpus: u32,
        snapshot: Option<&Snapshot>,
    ) -> Result<Vec<Arc<Mutex<Vcpu>>>> {
        let mut vcpus: Vec<Arc<Mutex<Vcpu>>> = vec![];
        info!(
            "Request to create new vCPUs: desired = {}, max = {}, allocated = {}, present = {}",
            desired_vcpus,
            self.config.max_vcpus,
            self.vcpus.len(),
            self.present_vcpus()
        );

        if desired_vcpus > self.config.max_vcpus {
            return Err(Error::DesiredVCpuCountExceedsMax);
        }

        // Only create vCPUs in excess of all the allocated vCPUs.
        for cpu_id in self.vcpus.len() as u32..desired_vcpus {
            vcpus.push(self.create_vcpu(cpu_id)?);
        }

        if let Some(snapshot) = snapshot {
            parallel_map(
                &vcpus,
                |vcpu| {
                    let vcpu = vcpu.lock().unwrap();
                    match snapshot_from_id(Some(snapshot), &vcpu.id()) {
                        Some(snapshot) => vcpu.restore(snapshot),
                        None => Ok(()),
                    }
                },
                VCPU_SERIALIZE_MAX_THREADS,
                VCPU_SERIALIZE_MIN_CHUNKS_PER_THREAD,
            )
            .map_err(Error::VcpuRestore)?;
        }

        #[cfg(target_arch = "x86_64")]
        if snapshot.is_some() {
            Self::synchronize_tsc_offsets(&vcpus);
        }

        Ok(vcpus)
    }

    // Synchronize TSC offsets (mitigates each vCPU being restored at a slightly
    // different time) and allows the TSC masterclock to engage.
    #[cfg(target_arch = "x86_64")]
    fn synchronize_tsc_offsets(vcpus: &[Arc<Mutex<Vcpu>>]) {
        let Some(reference) = vcpus.first() else {
            return;
        };
        let offset = match reference.lock().unwrap().vcpu.tsc_offset() {
            Ok(Some(offset)) => offset,
            Ok(None) => return,
            Err(e) => {
                warn!("Could not read vCPU TSC offset for resync: {e}");
                return;
            }
        };
        for vcpu in vcpus {
            if let Err(e) = vcpu.lock().unwrap().vcpu.set_tsc_offset(offset) {
                warn!("Could not synchronize vCPU TSC offset: {e}");
            }
        }
    }

    #[cfg(target_arch = "aarch64")]
    pub fn init_pmu(&self, irq: u32) -> Result<bool> {
        for cpu in self.vcpus.iter() {
            let cpu = cpu.lock().unwrap();
            // Check if PMU attr is available, if not, log the information.
            if cpu.vcpu.has_pmu_support() {
                cpu.vcpu.init_pmu(irq).map_err(Error::InitPmu)?;
            } else {
                debug!(
                    "PMU attribute is not supported in vCPU{}, skip PMU init!",
                    cpu.id
                );
                return Ok(false);
            }
        }

        Ok(true)
    }

    pub fn vcpus(&self) -> Vec<Arc<Mutex<Vcpu>>> {
        self.vcpus.clone()
    }

    fn start_vcpu(
        &mut self,
        vcpu: Arc<Mutex<Vcpu>>,
        vcpu_id: u32,
        vcpu_thread_barrier: Arc<Barrier>,
        vcpu_seccomp_filter: Arc<BpfProgram>,
        inserting: bool,
    ) -> Result<()> {
        let reset_evt =
            self.reset_evt.try_clone().map_err(Error::EventFdClone)?;
        let exit_evt =
            self.exit_evt.try_clone().map_err(Error::EventFdClone)?;
        let guest_exit_evt = self
            .guest_exit_evt
            .try_clone()
            .map_err(Error::EventFdClone)?;

        #[cfg(feature = "kvm")]
        let hypervisor_type = self.hypervisor_type();
        #[cfg(feature = "guest_debug")]
        let vm_debug_evt =
            self.vm_debug_evt.try_clone().map_err(Error::EventFdClone)?;
        let panic_exit_evt =
            self.exit_evt.try_clone().map_err(Error::EventFdClone)?;
        let vcpus_kill_signalled = Arc::clone(&self.vcpus_kill_signalled);
        let vcpus_pause_signalled = Arc::clone(&self.vcpus_pause_signalled);

        let mut vcpu_states = self.vcpu_states.lock().unwrap();

        let vcpu_kill =
            Arc::clone(&vcpu_states[usize::try_from(vcpu_id).unwrap()].kill);
        let vcpu_run_interrupted = Arc::clone(
            &vcpu_states[usize::try_from(vcpu_id).unwrap()]
                .vcpu_run_interrupted,
        );
        let panic_vcpu_run_interrupted = Arc::clone(&vcpu_run_interrupted);
        let vcpu_paused =
            Arc::clone(&vcpu_states[usize::try_from(vcpu_id).unwrap()].paused);

        let cpuset = self.affinity.get(&vcpu_id).and_then(|host_cpus| {
            cpu_set::from_cpus(host_cpus.iter().copied())
        });

        let core_scheduling = self.config.core_scheduling;
        let core_scheduling_group_leader =
            Arc::clone(&self.core_scheduling_group_leader);

        #[cfg(target_arch = "x86_64")]
        let interrupt_controller_clone =
            self.interrupt_controller.as_ref().cloned();

        debug!("Starting vCPU: cpu_id = {vcpu_id}");

        let handle = Some(
            thread::Builder::new()
                .name(format!("vcpu{vcpu_id}"))
                .spawn(move || {
                    if let Some(cpuset) = cpuset.as_ref()
                        && let Err(e) = cpu_set::set_thread_affinity(cpuset)
                    {
                        error!("Failed scheduling the vCPU {vcpu_id} on the expected CPU set: {e}");
                        return;
                    }

                    // Set up core scheduling before seccomp locks down prctl.
                    match core_scheduling {
                        CoreScheduling::Vcpu => {
                            // Each vCPU gets its own unique cookie
                            if let Err(e) = core_scheduling_create() {
                                error!("Failed to enable core scheduling for vCPU {vcpu_id}: {e}");
                                return;
                            }
                        }
                        CoreScheduling::Vm => {
                            // vCPU 0 creates a cookie and all others share it.
                            // vCPU 0 cannot be removed, so it is still there to
                            // share from when more vCPUs are hotplugged.
                            if vcpu_id == 0 {
                                if let Err(e) = core_scheduling_create() {
                                    error!("Failed to create core scheduling cookie: {e}");
                                    // This will force the loop in the other threads to break out
                                    let _ = core_scheduling_group_leader.set(Err(()));
                                    return;
                                }
                                // Signal that the cookie is ready by storing real TID
                                // SAFETY: gettid() is always safe to call.
                                let _ =
                                    core_scheduling_group_leader.set(Ok(unsafe { libc::gettid() }));
                            } else {
                                // Wait for the leader to finish creating the cookie
                                let leader_tid = loop {
                                    match core_scheduling_group_leader.get() {
                                        None => hint::spin_loop(),
                                        Some(Err(())) => return,
                                        Some(Ok(tid)) => break *tid,
                                    }
                                };
                                if let Err(e) = core_scheduling_share_from(leader_tid) {
                                    error!(
                                        "Failed to share core scheduling cookie \
                                         to vCPU {vcpu_id}: {e}"
                                    );
                                    return;
                                }
                            }
                        }
                        CoreScheduling::Off => {}
                    }

                    if core_scheduling != CoreScheduling::Off {
                        info!(
                            "vCPU {vcpu_id}: core scheduling cookie = {:#x}",
                            core_scheduling_cookie()
                        );
                    }

                    // Apply seccomp filter for vcpu thread.
                    if !vcpu_seccomp_filter.is_empty()
                        && let Err(e) =
                            apply_filter(&vcpu_seccomp_filter).map_err(Error::ApplySeccompFilter)
                    {
                        error!(
                            "Error applying seccomp filter: {}",
                            flatten_error_chain_to_string(&e)
                        );
                        return;
                    }

                    extern "C" fn handle_signal(_: i32, _: *mut siginfo_t, _: *mut c_void) {}
                    // This uses an async signal safe handler to kill the vcpu handles.
                    register_signal_handler(SIGRTMIN(), handle_signal)
                        .expect("Failed to register vcpu signal handler");
                    // Block until all CPUs are ready.
                    vcpu_thread_barrier.wait();

                    panic::catch_unwind(move || {
                        loop {
                            // If we are being told to pause, we park the thread
                            // until the pause boolean is toggled.
                            // The resume operation is responsible for toggling
                            // the boolean and unpark the thread.
                            // We enter a loop because park() could spuriously
                            // return. We will then park() again unless the
                            // pause boolean has been toggled.

                            // Need to use Ordering::SeqCst as we have multiple
                            // loads and stores to different atomics and we need
                            // to see them in a consistent order in all threads

                            if vcpus_pause_signalled.load(Ordering::SeqCst) {
                                // As a pause can be caused by PIO & MMIO exits then we need to ensure they are
                                // completed by returning to KVM_RUN. From the kernel docs:
                                //
                                // For KVM_EXIT_IO, KVM_EXIT_MMIO, KVM_EXIT_OSI, KVM_EXIT_PAPR, KVM_EXIT_XEN,
                                // KVM_EXIT_EPR, KVM_EXIT_X86_RDMSR and KVM_EXIT_X86_WRMSR the corresponding
                                // operations are complete (and guest state is consistent) only after userspace
                                // has re-entered the kernel with KVM_RUN.  The kernel side will first finish
                                // incomplete operations and then check for pending signals.
                                // The pending state of the operation is not preserved in state which is
                                // visible to userspace, thus userspace should ensure that the operation is
                                // completed before performing a live migration.  Userspace can re-enter the
                                // guest with an unmasked signal pending or with the immediate_exit field set
                                // to complete pending operations without allowing any further instructions
                                // to be executed.

                                #[cfg(feature = "kvm")]
                                if matches!(hypervisor_type, HypervisorType::Kvm) {
                                    let mut lock = vcpu.lock().unwrap();
                                    lock.vcpu.set_immediate_exit(true);
                                    if !matches!(lock.run(), Ok(VmExit::Ignore)) {
                                        error!("Unexpected VM exit on \"immediate_exit\" run");
                                        break;
                                    }
                                    lock.vcpu.set_immediate_exit(false);
                                }

                                vcpu_paused.set(true);
                                vcpu_run_interrupted.set(true);
                                while vcpus_pause_signalled.load(Ordering::SeqCst) {
                                    thread::park();
                                }
                                vcpu_run_interrupted.set(false);
                                vcpu_paused.set(false);
                            }

                            // We've been told to terminate
                            if vcpus_kill_signalled.load(Ordering::SeqCst)
                                || vcpu_kill.load(Ordering::SeqCst)
                            {
                                vcpu_run_interrupted.set(true);
                                break;
                            }

                            let mut vcpu = vcpu.lock().unwrap();
                            // vcpu.run() returns false on a triple-fault so trigger a reset
                            match vcpu.run() {
                                Ok(run) => match run {
                                    #[cfg(feature = "kvm")]
                                    VmExit::Debug => {
                                        info!("VmExit::Debug");
                                        #[cfg(feature = "guest_debug")]
                                        {
                                            vcpus_pause_signalled.store(true, Ordering::SeqCst);
                                            let raw_tid = get_raw_tid(vcpu_id as usize);
                                            vm_debug_evt.write(raw_tid as u64).unwrap();
                                        }
                                    }
                                    #[cfg(target_arch = "x86_64")]
                                    VmExit::IoapicEoi(vector) => {
                                        if let Some(interrupt_controller) =
                                            &interrupt_controller_clone
                                        {
                                            interrupt_controller
                                                .lock()
                                                .unwrap()
                                                .end_of_interrupt(vector);
                                        }
                                    }
                                    VmExit::Ignore => {}
                                    VmExit::Hyperv => {}
                                    VmExit::Reset => {
                                        info!("VmExit::Reset");
                                        vcpu_run_interrupted.set(true);
                                        reset_evt.write(1).unwrap();
                                        break;
                                    }
                                    VmExit::Shutdown => {
                                        info!("VmExit::Shutdown");
                                        vcpu_run_interrupted.set(true);
                                        guest_exit_evt.write(1).unwrap();
                                        break;
                                    }
                                },

                                Err(e) => {
                                    error!(
                                        "VCPU generated error: {}",
                                        flatten_error_chain_to_string(&Error::VcpuRun(e))
                                    );
                                    vcpu_run_interrupted.set(true);
                                    exit_evt.write(1).unwrap();
                                    break;
                                }
                            }

                            // We've been told to terminate
                            if vcpus_kill_signalled.load(Ordering::SeqCst)
                                || vcpu_kill.load(Ordering::SeqCst)
                            {
                                vcpu_run_interrupted.set(true);
                                break;
                            }
                        }
                    })
                    .or_else(|_| {
                        panic_vcpu_run_interrupted.set(true);
                        error!("vCPU thread panicked");
                        panic_exit_evt.write(1)
                    })
                    .ok();
                })
                .map_err(Error::VcpuSpawn)?,
        );

        // On hot plug calls into this function entry_point is None. It is for
        // those hotplug CPU additions that we need to set the inserting flag.
        vcpu_states[usize::try_from(vcpu_id).unwrap()].handle = handle;
        vcpu_states[usize::try_from(vcpu_id).unwrap()].inserting = inserting;

        Ok(())
    }

    /// Start up as many vCPUs threads as needed to reach `desired_vcpus`
    fn activate_vcpus(
        &mut self,
        desired_vcpus: u32,
        inserting: bool,
        paused: Option<bool>,
    ) -> Result<()> {
        if desired_vcpus > self.config.max_vcpus {
            return Err(Error::DesiredVCpuCountExceedsMax);
        }

        let present_vcpus = self.present_vcpus();
        let vcpu_thread_barrier = Arc::new(Barrier::new(
            (desired_vcpus - present_vcpus + 1) as usize,
        ));

        if let Some(paused) = paused {
            self.vcpus_pause_signalled.store(paused, Ordering::SeqCst);
        }

        info!(
            "Starting vCPUs: desired = {}, allocated = {}, present = {}, paused = {}",
            desired_vcpus,
            self.vcpus.len(),
            present_vcpus,
            self.vcpus_pause_signalled.load(Ordering::SeqCst)
        );

        if present_vcpus < desired_vcpus {
            let vcpu_seccomp_filter = Arc::new(
                get_seccomp_filter(
                    &self.seccomp_action,
                    Thread::Vcpu,
                    Some(self.hypervisor_type()),
                )
                .map_err(Error::CreateSeccompFilter)?,
            );

            // This reuses any inactive vCPUs as well as any that were newly
            // created
            for vcpu_id in present_vcpus..desired_vcpus {
                let vcpu = Arc::clone(&self.vcpus[vcpu_id as usize]);
                self.start_vcpu(
                    vcpu,
                    vcpu_id,
                    Arc::clone(&vcpu_thread_barrier),
                    Arc::clone(&vcpu_seccomp_filter),
                    inserting,
                )?;
            }
        }

        // Unblock all CPU threads.
        vcpu_thread_barrier.wait();
        Ok(())
    }

    fn mark_vcpus_for_removal(&mut self, desired_vcpus: u32) {
        let mut vcpu_states = self.vcpu_states.lock().unwrap();
        let present_vcpus = Self::active_vcpus(&vcpu_states);

        // Mark vCPUs for removal, actual removal happens on ejection
        for cpu_id in desired_vcpus..present_vcpus {
            vcpu_states[usize::try_from(cpu_id).unwrap()].removing = true;
            vcpu_states[usize::try_from(cpu_id).unwrap()]
                .pending_removal
                .store(true, Ordering::SeqCst);
        }
    }

    pub fn check_pending_removed_vcpu(&mut self) -> bool {
        for state in self.vcpu_states.lock().unwrap().iter() {
            if state.active() && state.pending_removal.load(Ordering::SeqCst) {
                return true;
            }
        }
        false
    }

    pub fn create_boot_vcpus(
        &mut self,
        snapshot: Option<&Snapshot>,
    ) -> Result<Vec<Arc<Mutex<Vcpu>>>> {
        trace_scoped!("create_boot_vcpus");

        self.state = snapshot
            .filter(|snapshot| snapshot.snapshot_data.is_some())
            .map(Snapshot::to_state)
            .transpose()
            .map_err(Error::LoadState)?;
        let num_vcpus = self
            .state
            .as_ref()
            .map_or(self.boot_vcpus(), |state| state.active_vcpus.len() as u32);
        #[cfg(all(feature = "kvm", feature = "sev_snp"))]
        let num_vcpus = if self.sev_snp_enabled
            && self.hypervisor_type() == HypervisorType::Kvm
        {
            // Create all SEV-SNP vCPUs before SNP_LAUNCH_FINISH.
            self.max_vcpus()
        } else {
            num_vcpus
        };

        self.create_vcpus(num_vcpus, snapshot)
    }

    // Starts all the vCPUs that the VM is booting with. Blocks until all vCPUs
    // are running.
    pub fn start_boot_vcpus(&mut self, paused: bool) -> Result<()> {
        self.activate_vcpus(self.boot_vcpus(), false, Some(paused))
    }

    #[cfg(feature = "mshv")]
    pub fn set_processors_per_socket_property(&self) -> Result<()> {
        if let Some(mshv_vm) = self.vm.as_any().downcast_ref::<mshv::MshvVm>() {
            let threads_per_core =
                if let Some(ref topology) = self.config.topology {
                    topology.threads_per_core as u64
                } else {
                    1u64
                };

            mshv_vm
                .set_partition_property(
                    mshv::HV_PARTITION_PROPERTY_PROCESSORS_PER_SOCKET,
                    threads_per_core,
                )
                .map_err(Error::SetPartitionProperty)?;
        }
        Ok(())
    }

    pub fn start_restored_vcpus(&mut self) -> Result<()> {
        if let Some(state) = self.state.take() {
            self.vcpus_pause_signalled.store(true, Ordering::SeqCst);
            let active_vcpus =
                state.active_vcpus.iter().filter(|&&active| active).count();
            let barrier = Arc::new(Barrier::new(active_vcpus + 1));
            let seccomp_filter = Arc::new(
                get_seccomp_filter(
                    &self.seccomp_action,
                    Thread::Vcpu,
                    Some(self.hypervisor.hypervisor_type()),
                )
                .map_err(Error::CreateSeccompFilter)?,
            );

            for (id, active) in state.active_vcpus.into_iter().enumerate() {
                if active {
                    let inserting =
                        self.vcpu_states.lock().unwrap()[id].inserting;
                    self.start_vcpu(
                        Arc::clone(&self.vcpus[id]),
                        id as u32,
                        Arc::clone(&barrier),
                        Arc::clone(&seccomp_filter),
                        inserting,
                    )?;
                }
            }
            barrier.wait();
            return Ok(());
        }

        self.activate_vcpus(self.vcpus.len() as u32, false, Some(true))
            .map_err(|e| Error::StartRestoreVcpu(Box::new(e)))?;

        Ok(())
    }

    pub fn resize(&mut self, desired_vcpus: u32) -> Result<bool> {
        if desired_vcpus.cmp(&self.present_vcpus()) == cmp::Ordering::Equal {
            return Ok(false);
        }

        if !self.dynamic {
            return Ok(false);
        }

        if desired_vcpus < 1 {
            return Err(Error::DesiredVCpuCountIsZero);
        }

        if self.check_pending_removed_vcpu() {
            return Err(Error::VcpuPendingRemovedVcpu);
        }

        match desired_vcpus.cmp(&self.present_vcpus()) {
            cmp::Ordering::Greater => {
                let vcpus = self.create_vcpus(desired_vcpus, None)?;
                for vcpu in vcpus {
                    let mut vcpu = vcpu.lock().unwrap();
                    self.configure_vcpu(&mut vcpu, None)?;
                }
                self.activate_vcpus(desired_vcpus, true, None)?;
                Ok(true)
            }
            cmp::Ordering::Less => {
                self.mark_vcpus_for_removal(desired_vcpus);
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    /// Signals all vCPU threads and waits for them to ACK the interruption.
    ///
    /// Calls [`VcpuState::signal_thread`] and
    /// [`VcpuState::wait_until_signal_acknowledged`] for each vCPU.
    fn signal_vcpus(&mut self) -> Result<()> {
        let vcpu_count = self.vcpu_states.lock().unwrap().len();

        // Splitting this into two loops reduced the time to pause many vCPUs
        // massively. Example: 254 vCPUs. >254ms -> ~4ms.
        //
        // Do not hold `vcpu_states` across the wait phase. A vCPU can handle
        // the kick in userspace while servicing MMIO on the ACPI CPU hotplug
        // device, and that path also takes `vcpu_states`. Holding the mutex
        // here while waiting would deadlock pause against that MMIO access.
        for cpu_id in 0..vcpu_count {
            let vcpu_states = self.vcpu_states.lock().unwrap();
            vcpu_states[cpu_id].signal_thread();
        }
        for cpu_id in 0..vcpu_count {
            let vcpu_states = self.vcpu_states.lock().unwrap();
            vcpu_states[cpu_id].wait_until_signal_acknowledged()?;
        }

        Ok(())
    }

    pub fn shutdown(&mut self) -> Result<()> {
        // Tell the vCPUs to stop themselves next time they go through the loop
        self.vcpus_kill_signalled.store(true, Ordering::SeqCst);

        // Toggle the vCPUs pause boolean
        self.vcpus_pause_signalled.store(false, Ordering::SeqCst);

        // Unpark all the VCPU threads.
        for state in self.vcpu_states.lock().unwrap().iter() {
            state.unpark_thread();
        }

        self.signal_vcpus()?;

        // Wait for all the threads to finish. This removes the state from the
        // vector.
        for mut state in self.vcpu_states.lock().unwrap().drain(..) {
            state.join_thread()?;
        }

        Ok(())
    }

    pub fn boot_vcpus(&self) -> u32 {
        self.config.boot_vcpus
    }

    pub fn max_vcpus(&self) -> u32 {
        self.config.max_vcpus
    }

    #[cfg(target_arch = "x86_64")]
    pub fn common_cpuid(&self) -> Vec<CpuIdEntry> {
        assert!(!self.cpuid.is_empty());
        self.cpuid.clone()
    }

    /// Locks the vCPU states and calls [`Self::active_vcpus`].
    fn present_vcpus(&self) -> u32 {
        let lock = self.vcpu_states.lock().unwrap();
        Self::active_vcpus(&lock)
    }

    /// Counts the number of active vCPUs (running vCPU threads).
    fn active_vcpus(vcpu_states: &[VcpuState]) -> u32 {
        vcpu_states
            .iter()
            .fold(0, |acc, state| acc + state.active() as u32)
    }

    #[cfg(target_arch = "aarch64")]
    pub fn get_mpidrs(&self) -> Vec<u64> {
        (0..self.vcpus.len() as u64)
            .map(mpidr_from_vcpu_id)
            .collect()
    }

    /// The boot vCPU (vCPU 0), or `None` before the vCPUs are created.
    pub fn boot_vcpu(&self) -> Option<Arc<Mutex<Vcpu>>> {
        self.vcpus.first().cloned()
    }

    pub fn get_vcpu_topology(&self) -> Option<(u16, u16, u16, u16)> {
        self.config.topology.clone().map(|t| {
            (
                t.threads_per_core,
                t.cores_per_die,
                t.dies_per_package,
                t.packages,
            )
        })
    }

    #[allow(clippy::needless_pass_by_value)]
    pub fn create_madt(
        &self,
        #[cfg(target_arch = "aarch64")] vgic: Arc<Mutex<dyn Vgic>>,
    ) -> Sdt {
        use crate::acpi;
        // This is also checked in the commandline parsing.
        assert!(self.config.boot_vcpus <= self.config.max_vcpus);

        let mut madt = Sdt::new(*b"APIC", 44, 5, *b"CLOUDH", *b"CHMADT  ", 1);
        #[cfg(target_arch = "x86_64")]
        {
            madt.write(36, layout::APIC_START.0);

            for cpu in 0..self.config.max_vcpus {
                let x2apic_id =
                    arch::x86_64::get_x2apic_id(cpu, self.get_vcpu_topology());

                let lapic = LocalX2Apic {
                    r#type: acpi::ACPI_X2APIC_PROCESSOR,
                    length: 16,
                    processor_id: cpu,
                    apic_id: x2apic_id,
                    flags: if cpu < self.config.boot_vcpus {
                        1 << MADT_CPU_ENABLE_FLAG
                    } else {
                        1 << MADT_CPU_ONLINE_CAPABLE_FLAG
                    },
                    _reserved: 0,
                };
                madt.append(lapic);
            }

            madt.append(Ioapic {
                r#type: acpi::ACPI_APIC_IO,
                length: 12,
                ioapic_id: 0,
                apic_address: layout::IOAPIC_START.0 as u32,
                gsi_base: 0,
                ..Default::default()
            });

            madt.append(InterruptSourceOverride {
                r#type: acpi::ACPI_APIC_XRUPT_OVERRIDE,
                length: 10,
                bus: 0,
                source: 4,
                gsi: 4,
                flags: 0,
            });
        }

        #[cfg(target_arch = "aarch64")]
        {
            use arch::layout::GIC_V2M_COMPATIBLE;
            use arch::layout::GICV2M_SPI_BASE;
            use arch::layout::GICV2M_SPI_NUM;

            /* Notes:
             * Ignore Local Interrupt Controller Address at byte offset 36 of
             * MADT table.
             */

            let pmu_supported = self
                .vcpus
                .iter()
                .all(|vcpu| vcpu.lock().unwrap().vcpu.has_pmu_support());

            // See section 5.2.12.14 GIC CPU Interface (GICC) Structure in ACPI
            // spec.
            for cpu in 0..self.config.boot_vcpus {
                let mpidr = mpidr_from_vcpu_id(cpu as u64);
                /* ARMv8 MPIDR format:
                     Bits [63:40] Must be zero
                     Bits [39:32] Aff3 : Match Aff3 of target processor MPIDR
                     Bits [31:24] Must be zero
                     Bits [23:16] Aff2 : Match Aff2 of target processor MPIDR
                     Bits [15:8] Aff1 : Match Aff1 of target processor MPIDR
                     Bits [7:0] Aff0 : Match Aff0 of target processor MPIDR
                */
                let mpidr_mask = 0xff_00ff_ffff;
                let gicc = GicC {
                    r#type: acpi::ACPI_APIC_GENERIC_CPU_INTERFACE,
                    length: 80,
                    reserved0: 0,
                    cpu_interface_number: cpu,
                    uid: cpu,
                    flags: 1,
                    parking_version: 0,
                    performance_interrupt: if pmu_supported {
                        AARCH64_PMU_IRQ
                    } else {
                        0
                    },
                    parked_address: 0,
                    base_address: 0,
                    gicv_base_address: 0,
                    gich_base_address: 0,
                    vgic_interrupt: if self.nested() {
                        AARCH64_GIC_MAINT_IRQ
                    } else {
                        0
                    },
                    gicr_base_address: 0,
                    mpidr: mpidr & mpidr_mask,
                    proc_power_effi_class: 0,
                    reserved1: 0,
                    spe_overflow_interrupt: 0,
                };

                madt.append(gicc);
            }
            let vgic_config = vgic.lock().unwrap().config();

            // GIC Distributor structure. See section 5.2.12.15 in ACPI spec.
            let gicd = GicD {
                r#type: acpi::ACPI_APIC_GENERIC_DISTRIBUTOR,
                length: 24,
                reserved0: 0,
                gic_id: 0,
                base_address: vgic_config.dist_addr,
                global_irq_base: 0,
                version: 3,
                reserved1: [0; 3],
            };
            madt.append(gicd);

            // See 5.2.12.17 GIC Redistributor (GICR) Structure in ACPI spec.
            let gicr = GicR {
                r#type: acpi::ACPI_APIC_GENERIC_REDISTRIBUTOR,
                length: 16,
                reserved: 0,
                base_address: vgic_config.redists_addr,
                range_length: vgic_config.redists_size as u32,
            };
            madt.append(gicr);

            if vgic.lock().unwrap().msi_compatibility() == GIC_V2M_COMPATIBLE {
                // See 5.2.12.16 GIC MSI Frame Structure in ACPI spec.
                let gic_msi_frame = GicMsiFrame {
                    r#type: acpi::ACPI_APIC_GIC_MSI_FRAME,
                    length: 24,
                    reserved0: 0,
                    msi_frame_id: 0,
                    base_address: vgic_config.msi_addr,
                    flags: 1,
                    spi_count: GICV2M_SPI_NUM as u16,
                    spi_base: GICV2M_SPI_BASE as u16,
                };
                madt.append(gic_msi_frame);
            } else {
                // See 5.2.12.18 GIC Interrupt Translation Service (ITS)
                // Structure in ACPI spec.
                let gicits = GicIts {
                    r#type: acpi::ACPI_APIC_GENERIC_TRANSLATOR,
                    length: 20,
                    reserved0: 0,
                    translation_id: 0,
                    base_address: vgic_config.msi_addr,
                    reserved1: 0,
                };
                madt.append(gicits);
            }

            madt.update_checksum();
        }

        #[cfg(target_arch = "riscv64")]
        {
            /* Notes:
             * Ignore Local Interrupt Controller Address at byte offset 36 of
             * MADT table.
             */

            let mut hart_index_bits = 0;
            while (1 << hart_index_bits) < self.config.boot_vcpus {
                hart_index_bits += 1;
            }

            // See section 5.2.12.28. RISC-V Incoming MSI Controller (IMSIC)
            // Structure in ACPI spec.
            let imsic = Imsic {
                r#type: acpi::ACPI_RISC_V_IMSIC,
                length: 16,
                version: 1,
                reserved: 0,
                flags: 0,
                n_supervisor_int_id: arch::riscv64::CLOUDHV_IRQCHIP_NUM_MSIS,
                n_guest_int_id: arch::riscv64::CLOUDHV_IRQCHIP_NUM_MSIS,
                geust_index_bits: 1,
                hart_index_bits,
                group_index_bits: 1,
                // IMSIC_MMIO_GROUP_MIN_SHIFT
                group_index_shift: 24,
            };
            madt.append(imsic);

            // See section 5.2.12.29. RISC-V Advanced Platform Level Interrupt
            // Controller (APLIC) Structure in ACPI spec.
            let aplic = Aplic {
                r#type: acpi::ACPI_RISC_V_APLIC,
                length: 36,
                version: 1,
                aplic_id: 0,
                flags: 0,
                hardware_id: 0,
                n_idc: 0,
                n_external_inc_sources:
                    arch::riscv64::CLOUDHV_IRQCHIP_NUM_SOURCES as u16,
                gsi_inc_base: arch::layout::IRQ_BASE,
                aplic_addr: arch::layout::APLIC_START.0,
                aplic_size: arch::layout::APLIC_SIZE as u32,
            };
            madt.append(aplic);

            madt.update_checksum();
        }

        madt
    }

    #[cfg(target_arch = "aarch64")]
    pub fn create_pptt(&self) -> PPTT {
        let mut cpus = 0;
        let mut uid = 0;
        // If topology is not specified, the default setting is:
        // 1 package, multiple cores, 1 thread per core
        // This is also the behavior when PPTT is missing.
        let (threads_per_core, cores_per_die, dies_per_package, packages) =
            self.get_vcpu_topology().unwrap_or((
                1,
                u16::try_from(self.max_vcpus()).unwrap(),
                1,
                1,
            ));
        let cores_per_package = cores_per_die * dies_per_package;

        // Add cache info.
        let CacheTopologyInfo {
            l1_d_cache_size,
            l1_d_cache_line_size,
            l1_d_cache_sets,
            l1_i_cache_size,
            l1_i_cache_line_size,
            l1_i_cache_sets,
            l2_cache_size,
            l2_cache_line_size,
            l2_cache_sets,
            l3_cache_size,
            l3_cache_line_size,
            l3_cache_sets,
            ..
        } = self.cache_topology.unwrap_or_default();

        let mut pptt = PPTT::new(*b"CLOUDH", *b"CHPPTT  ", 1);

        let l3_cache_handle = if l3_cache_size != 0 {
            let l3_cache_node = CacheNodeBuilder::default()
                .cache_type(CacheType::Unified)
                .sets(l3_cache_sets)
                .size(l3_cache_size)
                .line_size(l3_cache_line_size as u16)
                .to_node();
            Some(pptt.add_cache(l3_cache_node))
        } else {
            None
        };

        let l2_cache_handle = if l2_cache_size != 0 {
            let l2_cache_node = CacheNodeBuilder::default()
                .cache_type(CacheType::Unified)
                .sets(l2_cache_sets)
                .size(l2_cache_size)
                .line_size(l2_cache_line_size as u16)
                .to_node();
            Some(pptt.add_cache(l2_cache_node))
        } else {
            None
        };

        let l1d_cache_handle = if l1_d_cache_size != 0 {
            let mut l1d_cache_node = CacheNodeBuilder::default()
                .cache_type(CacheType::Data)
                .sets(l1_d_cache_sets)
                .size(l1_d_cache_size)
                .line_size(l1_d_cache_line_size as u16);

            if let Some(ref l2_cache_handle) = l2_cache_handle {
                l1d_cache_node = l1d_cache_node.next_level(l2_cache_handle);
            }

            Some(pptt.add_cache(l1d_cache_node.to_node()))
        } else {
            None
        };

        let l1i_cache_handle = if l1_i_cache_size != 0 {
            let mut l1i_cache_node = CacheNodeBuilder::default()
                .cache_type(CacheType::Instruction)
                .sets(l1_i_cache_sets)
                .size(l1_i_cache_size)
                .line_size(l1_i_cache_line_size as u16);

            if let Some(ref l2_cache_handle) = l2_cache_handle {
                l1i_cache_node = l1i_cache_node.next_level(l2_cache_handle);
            }

            Some(pptt.add_cache(l1i_cache_node.to_node()))
        } else {
            None
        };

        for cluster_idx in 0..packages {
            if cpus < self.config.boot_vcpus as usize {
                let mut cluster_hierarchy_node =
                    ProcessorNode::new(None, cluster_idx as u32).valid();
                if let Some(ref l3_cache_handle) = l3_cache_handle {
                    cluster_hierarchy_node =
                        cluster_hierarchy_node.add_cache(l3_cache_handle);
                }

                let cluster_handle = pptt.add_processor(cluster_hierarchy_node);

                for core_idx in 0..cores_per_package {
                    if threads_per_core > 1 {
                        let core_hierarchy_node = ProcessorNode::new(
                            Some(&cluster_handle),
                            core_idx as u32,
                        )
                        .valid();
                        let core_handle =
                            pptt.add_processor(core_hierarchy_node);

                        for _thread_idx in 0..threads_per_core {
                            let mut thread_hierarchy_node = ProcessorNode::new(
                                Some(&core_handle),
                                uid as u32,
                            )
                            .valid()
                            .thread()
                            .leaf();

                            if let Some(ref l1d_cache_handle) = l1d_cache_handle
                            {
                                thread_hierarchy_node = thread_hierarchy_node
                                    .add_cache(l1d_cache_handle);
                            }

                            if let Some(ref l1i_cache_handle) = l1i_cache_handle
                            {
                                thread_hierarchy_node = thread_hierarchy_node
                                    .add_cache(l1i_cache_handle);
                            }

                            pptt.add_processor(thread_hierarchy_node);
                            uid += 1;
                        }
                    } else {
                        let mut thread_hierarchy_node = ProcessorNode::new(
                            Some(&cluster_handle),
                            uid as u32,
                        )
                        .valid()
                        .leaf();

                        if let Some(ref l1d_cache_handle) = l1d_cache_handle {
                            thread_hierarchy_node = thread_hierarchy_node
                                .add_cache(l1d_cache_handle);
                        }

                        if let Some(ref l1i_cache_handle) = l1i_cache_handle {
                            thread_hierarchy_node = thread_hierarchy_node
                                .add_cache(l1i_cache_handle);
                        }

                        pptt.add_processor(thread_hierarchy_node);
                        uid += 1;
                    }
                }
                cpus += (cores_per_package * threads_per_core) as usize;
            }
        }

        pptt
    }

    #[cfg(all(target_arch = "x86_64", feature = "guest_debug"))]
    fn create_standard_regs(&self, cpu_id: u8) -> StandardRegisters {
        self.vcpus[usize::from(cpu_id)]
            .lock()
            .unwrap()
            .vcpu
            .create_standard_regs()
    }

    #[cfg(feature = "guest_debug")]
    fn get_regs(&self, cpu_id: u8) -> Result<StandardRegisters> {
        self.vcpus[usize::from(cpu_id)]
            .lock()
            .unwrap()
            .vcpu
            .get_regs()
            .map_err(Error::CpuDebug)
    }

    #[cfg(feature = "guest_debug")]
    fn set_regs(&self, cpu_id: u8, regs: &StandardRegisters) -> Result<()> {
        self.vcpus[usize::from(cpu_id)]
            .lock()
            .unwrap()
            .vcpu
            .set_regs(regs)
            .map_err(Error::CpuDebug)
    }

    #[cfg(all(target_arch = "x86_64", feature = "guest_debug"))]
    fn get_sregs(&self, cpu_id: u8) -> Result<SpecialRegisters> {
        self.vcpus[usize::from(cpu_id)]
            .lock()
            .unwrap()
            .vcpu
            .get_sregs()
            .map_err(Error::CpuDebug)
    }

    #[cfg(all(target_arch = "x86_64", feature = "guest_debug"))]
    fn set_sregs(&self, cpu_id: u8, sregs: &SpecialRegisters) -> Result<()> {
        self.vcpus[usize::from(cpu_id)]
            .lock()
            .unwrap()
            .vcpu
            .set_sregs(sregs)
            .map_err(Error::CpuDebug)
    }

    #[cfg(all(target_arch = "x86_64", feature = "guest_debug"))]
    fn translate_gva(
        &self,
        _guest_memory: &GuestMemory,
        cpu_id: u8,
        gva: u64,
    ) -> Result<u64> {
        let (gpa, _) = self.vcpus[usize::from(cpu_id)]
            .lock()
            .unwrap()
            .vcpu
            .translate_gva(gva, /* flags: unused */ 0)
            .map_err(Error::TranslateVirtualAddress)?;
        Ok(gpa)
    }

    /// On AArch64, `translate_gva` API is not provided by KVM. We implemented
    /// it in VMM by walking through translation tables.
    ///
    /// Address translation is big topic, here we only focus the scenario that
    /// happens in VMM while debugging kernel. This `translate_gva`
    /// implementation is restricted to:
    /// - Exception Level 1
    /// - Translate high address range only (kernel space)
    ///
    /// This implementation supports following Arm-v8a features related to
    /// address translation:
    /// - FEAT_LPA
    /// - FEAT_LVA
    /// - FEAT_LPA2
    #[cfg(all(target_arch = "aarch64", feature = "guest_debug"))]
    fn translate_gva(
        &self,
        guest_memory: &GuestMemory,
        cpu_id: u8,
        gva: u64,
    ) -> Result<u64> {
        let (tcr_el1, ttbr1_el1, id_aa64mmfr0_el1): (u64, u64, u64) = {
            let vcpu = self.vcpus[usize::from(cpu_id)].lock().unwrap();
            (
                vcpu.vcpu
                    .get_sys_reg(TCR_EL1)
                    .map_err(Error::TranslateVirtualAddress)?,
                vcpu.vcpu
                    .get_sys_reg(TTBR1_EL1)
                    .map_err(Error::TranslateVirtualAddress)?,
                vcpu.vcpu
                    .get_sys_reg(ID_AA64MMFR0_EL1)
                    .map_err(Error::TranslateVirtualAddress)?,
            )
        };

        // Bit 55 of the VA determines the range, high (0xFFFxxx...)
        // or low (0x000xxx...).
        let high_range = extract_bits_64!(gva, 55, 1);
        if high_range == 0 {
            info!("VA (0x{gva:x}) range is not supported!");
            return Ok(gva);
        }

        // High range size offset
        let tsz = extract_bits_64!(tcr_el1, 16, 6);
        // Granule size
        let tg = extract_bits_64!(tcr_el1, 30, 2);
        // Indication of 48-bits (0) or 52-bits (1) for FEAT_LPA2
        let ds = extract_bits_64!(tcr_el1, 59, 1);

        if tsz == 0 {
            info!("VA translation is not ready!");
            return Ok(gva);
        }

        // VA size is determined by TCR_BL1.T1SZ
        let va_size = 64 - tsz;
        // Number of bits in VA consumed in each level of translation
        let stride = match tg {
            3 => 13, // 64KB granule size
            1 => 11, // 16KB granule size
            _ => 9,  // 4KB, default
        };
        // Starting level of walking
        let mut level = 4 - (va_size - 4) / stride;

        // PA or IPA size is determined
        let tcr_ips = extract_bits_64!(tcr_el1, 32, 3);
        let pa_range = extract_bits_64_without_offset!(id_aa64mmfr0_el1, 4);
        // The IPA size in TCR_BL1 and PA Range in ID_AA64MMFR0_EL1 should
        // match. To be safe, we use the minimum value if they are
        // different.
        let pa_range = cmp::min(tcr_ips, pa_range);
        // PA size in bits
        let pa_size = match pa_range {
            0 => 32,
            1 => 36,
            2 => 40,
            3 => 42,
            4 => 44,
            5 => 48,
            6 => 52,
            _ => {
                return Err(Error::UnsupportedPaRange(pa_range));
            }
        };

        let indexmask_grainsize = (!0u64) >> (64 - (stride + 3));
        let mut indexmask =
            (!0u64) >> (64 - (va_size - (stride * (4 - level))));
        // If FEAT_LPA2 is present, the translation table descriptor holds
        // 50 bits of the table address of next level.
        // Otherwise, it is 48 bits.
        let descaddrmask = if ds == 1 {
            !0u64 >> (64 - 50) // mask with 50 least significant bits
        } else {
            !0u64 >> (64 - 48) // mask with 48 least significant bits
        };
        let descaddrmask = descaddrmask & !indexmask_grainsize;

        // Translation table base address
        let mut descaddr: u64 = extract_bits_64_without_offset!(ttbr1_el1, 48);
        // In the case of FEAT_LPA and FEAT_LPA2, the initial translation table
        // address bits [48:51] comes from TTBR1_EL1 bits [2:5].
        if pa_size == 52 {
            descaddr |= extract_bits_64!(ttbr1_el1, 2, 4) << 48;
        }

        // Loop through tables of each level
        loop {
            // Table offset for current level
            let table_offset: u64 = (gva >> (stride * (4 - level))) & indexmask;
            descaddr |= table_offset;
            descaddr &= !7u64;

            let mut buf = [0; 8];
            guest_memory
                .memory()
                .read(&mut buf, GuestAddress(descaddr))
                .map_err(|source| Error::ReadTranslationTable {
                    address: descaddr,
                    source,
                })?;
            let descriptor = u64::from_le_bytes(buf);

            descaddr = descriptor & descaddrmask;
            // In the case of FEAT_LPA, the next-level translation table address
            // bits [48:51] comes from bits [12:15] of the current descriptor.
            // For FEAT_LPA2, the next-level translation table address
            // bits [50:51] comes from bits [8:9] of the current descriptor,
            // bits [48:49] comes from bits [48:49] of the descriptor which was
            // handled previously.
            if pa_size == 52 {
                if ds == 1 {
                    // FEAT_LPA2
                    descaddr |= extract_bits_64!(descriptor, 8, 2) << 50;
                } else {
                    // FEAT_LPA
                    descaddr |= extract_bits_64!(descriptor, 12, 4) << 48;
                }
            }

            if (descriptor & 2) != 0 && (level < 3) {
                // This is a table entry. Go down to next level.
                level += 1;
                indexmask = indexmask_grainsize;
                continue;
            }

            break;
        }

        // We have reached either:
        // - a page entry at level 3 or
        // - a block entry at level 1 or 2
        let page_size = 1u64 << ((stride * (4 - level)) + 3);
        descaddr &= !(page_size - 1);
        descaddr |= gva & (page_size - 1);

        Ok(descaddr)
    }

    pub(crate) fn set_acpi_address(&mut self, acpi_address: GuestAddress) {
        self.acpi_address = Some(acpi_address);
    }

    pub(crate) fn set_interrupt_controller(
        &mut self,
        interrupt_controller: Arc<Mutex<dyn InterruptController>>,
    ) {
        self.interrupt_controller = Some(interrupt_controller);
    }

    pub(crate) fn vcpus_kill_signalled(&self) -> &Arc<AtomicBool> {
        &self.vcpus_kill_signalled
    }

    #[cfg(all(feature = "igvm", feature = "mshv"))]
    pub(crate) fn get_cpuid_leaf(
        &self,
        cpu_id: u8,
        eax: u32,
        ecx: u32,
        xfem: u64,
        xss: u64,
    ) -> Result<[u32; 4]> {
        let leaf_info = self.vcpus[usize::from(cpu_id)]
            .lock()
            .unwrap()
            .vcpu
            .get_cpuid_values(eax, ecx, xfem, xss)
            .unwrap();
        Ok(leaf_info)
    }

    #[cfg(feature = "sev_snp")]
    pub(crate) fn sev_snp_enabled(&self) -> bool {
        self.sev_snp_enabled
    }

    pub(crate) fn hypervisor_type(&self) -> hypervisor::HypervisorType {
        self.hypervisor.hypervisor_type()
    }

    /// Parks all vCPU threads. On error, the pause request is withdrawn and
    /// the vCPUs keep running.
    fn pause_vcpus(&mut self) -> Result<()> {
        // Tell the vCPUs to pause themselves next time they exit
        self.vcpus_pause_signalled.store(true, Ordering::SeqCst);

        if let Err(e) = self.signal_vcpus() {
            self.resume_vcpus();
            return Err(e);
        }

        // The vCPU thread will change its paused state before parking, wait
        // here for each activated vCPU change their state to ensure
        // they have parked.
        for state in self.vcpu_states.lock().unwrap().iter() {
            if state.active() {
                // wait for vCPU to update state
                state.paused.wait(true);
            }
        }

        Ok(())
    }

    fn resume_vcpus(&mut self) {
        // Ensure that vCPUs keep running after being unpark() in
        // their run vCPU loop.
        self.vcpus_pause_signalled.store(false, Ordering::SeqCst);

        let vcpu_states = self.vcpu_states.lock().unwrap();

        // Unpark all the vCPU threads.
        // Step 1/2: signal each thread
        for state in vcpu_states.iter() {
            state.unpark_thread();
        }
        // Step 2/2: wait for state ACK
        for state in vcpu_states.iter() {
            // wait for vCPU to update state
            state.paused.wait(false);
        }
    }

    pub(crate) fn nmi(&mut self) -> Result<()> {
        #[cfg(target_arch = "x86_64")]
        {
            let already_paused =
                self.vcpus_pause_signalled.load(Ordering::SeqCst);

            if !already_paused {
                self.pause_vcpus()?;
            }

            let result = self
                .vcpus
                .iter()
                .zip(self.vcpu_states.lock().unwrap().iter())
                .filter(|(_, state)| state.active())
                .try_for_each(|(vcpu, _)| {
                    vcpu.lock().unwrap().vcpu.nmi().map_err(Error::InjectNmi)
                });

            if !already_paused {
                self.resume_vcpus();
            }

            result
        }
        #[cfg(not(target_arch = "x86_64"))]
        Ok(())
    }
}

struct Cpu {
    cpu_id: u32,
    proximity_domain: u32,
    dynamic: bool,
    #[cfg(target_arch = "x86_64")]
    topology: Option<(u16, u16, u16, u16)>,
}

#[cfg(target_arch = "x86_64")]
const MADT_CPU_ENABLE_FLAG: usize = 0;

#[cfg(target_arch = "x86_64")]
const MADT_CPU_ONLINE_CAPABLE_FLAG: usize = 1;

impl Cpu {
    #[cfg(target_arch = "x86_64")]
    fn generate_mat(&self) -> Vec<u8> {
        let x2apic_id = arch::x86_64::get_x2apic_id(self.cpu_id, self.topology);

        LocalX2Apic {
            r#type: acpi::ACPI_X2APIC_PROCESSOR,
            length: 16,
            processor_id: self.cpu_id,
            apic_id: x2apic_id,
            flags: 1 << MADT_CPU_ENABLE_FLAG,
            _reserved: 0,
        }
        .as_bytes()
        .to_vec()
    }
}

impl Aml for Cpu {
    fn to_aml_bytes(&self, sink: &mut dyn acpi_tables::AmlSink) {
        #[cfg(target_arch = "x86_64")]
        let mat_data: Vec<u8> = self.generate_mat();
        #[allow(clippy::if_same_then_else)]
        if self.dynamic {
            aml::Device::new(
                format!("C{:03X}", self.cpu_id).as_str().into(),
                vec![
                    &aml::Name::new("_HID".into(), &"ACPI0007"),
                    &aml::Name::new("_UID".into(), &self.cpu_id),
                    // Currently, AArch64 cannot support following fields.
                    /*
                    _STA return value:
                    Bit [0] – Set if the device is present.
                    Bit [1] – Set if the device is enabled and decoding its resources.
                    Bit [2] – Set if the device should be shown in the UI.
                    Bit [3] – Set if the device is functioning properly (cleared if device failed its diagnostics).
                    Bit [4] – Set if the battery is present.
                    Bits [31:5] – Reserved (must be cleared).
                    */
                    #[cfg(target_arch = "x86_64")]
                    &aml::Method::new(
                        "_STA".into(),
                        0,
                        false,
                        // Call into CSTA method which will interrogate device
                        vec![&aml::Return::new(&aml::MethodCall::new(
                            "CSTA".into(),
                            vec![&self.cpu_id],
                        ))],
                    ),
                    &aml::Method::new(
                        "_PXM".into(),
                        0,
                        false,
                        vec![&aml::Return::new(&self.proximity_domain)],
                    ),
                    // The Linux kernel expects every CPU device to have a _MAT
                    // entry containing the LAPIC for this
                    // processor with the enabled bit set
                    // even it if is disabled in the MADT (non-boot CPU)
                    #[cfg(target_arch = "x86_64")]
                    &aml::Name::new(
                        "_MAT".into(),
                        &aml::BufferData::new(mat_data),
                    ),
                    // Trigger CPU ejection
                    #[cfg(target_arch = "x86_64")]
                    &aml::Method::new(
                        "_EJ0".into(),
                        1,
                        false,
                        // Call into CEJ0 method which will actually eject
                        // device
                        vec![&aml::MethodCall::new(
                            "CEJ0".into(),
                            vec![&self.cpu_id],
                        )],
                    ),
                ],
            )
            .to_aml_bytes(sink);
        } else {
            aml::Device::new(
                format!("C{:03X}", self.cpu_id).as_str().into(),
                vec![
                    &aml::Name::new("_HID".into(), &"ACPI0007"),
                    &aml::Name::new("_UID".into(), &self.cpu_id),
                    #[cfg(target_arch = "x86_64")]
                    &aml::Method::new(
                        "_STA".into(),
                        0,
                        false,
                        // Mark CPU present see CSTA implementation
                        vec![&aml::Return::new(&0xfu8)],
                    ),
                    &aml::Method::new(
                        "_PXM".into(),
                        0,
                        false,
                        vec![&aml::Return::new(&self.proximity_domain)],
                    ),
                    // The Linux kernel expects every CPU device to have a _MAT
                    // entry containing the LAPIC for this
                    // processor with the enabled bit set
                    // even it if is disabled in the MADT (non-boot CPU)
                    #[cfg(target_arch = "x86_64")]
                    &aml::Name::new(
                        "_MAT".into(),
                        &aml::BufferData::new(mat_data),
                    ),
                ],
            )
            .to_aml_bytes(sink);
        }
    }
}

struct CpuNotify {
    cpu_id: u32,
}

impl Aml for CpuNotify {
    fn to_aml_bytes(&self, sink: &mut dyn acpi_tables::AmlSink) {
        let object = aml::Path::new(&format!("C{:03X}", self.cpu_id));
        aml::If::new(
            &aml::Equal::new(&aml::Arg(0), &self.cpu_id),
            vec![&aml::Notify::new(&object, &aml::Arg(1))],
        )
        .to_aml_bytes(sink);
    }
}

struct CpuMethods {
    max_vcpus: u32,
    dynamic: bool,
}

impl Aml for CpuMethods {
    fn to_aml_bytes(&self, sink: &mut dyn acpi_tables::AmlSink) {
        if self.dynamic {
            // CPU status method
            aml::Method::new(
                "CSTA".into(),
                1,
                true,
                vec![
                    // Take lock defined above
                    &aml::Acquire::new("\\_SB_.PRES.CPLK".into(), 0xffff),
                    // Write CPU number (in first argument) to I/O port via
                    // field
                    &aml::Store::new(
                        &aml::Path::new("\\_SB_.PRES.CSEL"),
                        &aml::Arg(0),
                    ),
                    &aml::Store::new(&aml::Local(0), &aml::ZERO),
                    // Check if CPEN bit is set, if so make the local variable
                    // 0xf (see _STA for details of meaning)
                    &aml::If::new(
                        &aml::Equal::new(
                            &aml::Path::new("\\_SB_.PRES.CPEN"),
                            &aml::ONE,
                        ),
                        vec![&aml::Store::new(&aml::Local(0), &0xfu8)],
                    ),
                    // Release lock
                    &aml::Release::new("\\_SB_.PRES.CPLK".into()),
                    // Return 0 or 0xf
                    &aml::Return::new(&aml::Local(0)),
                ],
            )
            .to_aml_bytes(sink);

            let mut cpu_notifies = Vec::new();
            for cpu_id in 0..self.max_vcpus {
                cpu_notifies.push(CpuNotify { cpu_id });
            }

            let mut cpu_notifies_refs: Vec<&dyn Aml> = Vec::new();
            for cpu_id in 0..self.max_vcpus {
                cpu_notifies_refs
                    .push(&cpu_notifies[usize::try_from(cpu_id).unwrap()]);
            }

            aml::Method::new("CTFY".into(), 2, true, cpu_notifies_refs)
                .to_aml_bytes(sink);

            aml::Method::new(
                "CEJ0".into(),
                1,
                true,
                vec![
                    &aml::Acquire::new("\\_SB_.PRES.CPLK".into(), 0xffff),
                    // Write CPU number (in first argument) to I/O port via
                    // field
                    &aml::Store::new(
                        &aml::Path::new("\\_SB_.PRES.CSEL"),
                        &aml::Arg(0),
                    ),
                    // Set CEJ0 bit
                    &aml::Store::new(
                        &aml::Path::new("\\_SB_.PRES.CEJ0"),
                        &aml::ONE,
                    ),
                    &aml::Release::new("\\_SB_.PRES.CPLK".into()),
                ],
            )
            .to_aml_bytes(sink);

            aml::Method::new(
                "CSCN".into(),
                0,
                true,
                vec![
                    // Take lock defined above
                    &aml::Acquire::new("\\_SB_.PRES.CPLK".into(), 0xffff),
                    &aml::Store::new(&aml::Local(0), &aml::ZERO),
                    &aml::While::new(
                        &aml::LessThan::new(&aml::Local(0), &self.max_vcpus),
                        vec![
                            // Write CPU number (in first argument) to I/O port
                            // via field
                            &aml::Store::new(
                                &aml::Path::new("\\_SB_.PRES.CSEL"),
                                &aml::Local(0),
                            ),
                            // Check if CINS bit is set
                            &aml::If::new(
                                &aml::Equal::new(
                                    &aml::Path::new("\\_SB_.PRES.CINS"),
                                    &aml::ONE,
                                ),
                                // Notify device if it is
                                vec![
                                    &aml::MethodCall::new(
                                        "CTFY".into(),
                                        vec![&aml::Local(0), &aml::ONE],
                                    ),
                                    // Reset CINS bit
                                    &aml::Store::new(
                                        &aml::Path::new("\\_SB_.PRES.CINS"),
                                        &aml::ONE,
                                    ),
                                ],
                            ),
                            // Check if CRMV bit is set
                            &aml::If::new(
                                &aml::Equal::new(
                                    &aml::Path::new("\\_SB_.PRES.CRMV"),
                                    &aml::ONE,
                                ),
                                // Notify device if it is (with the eject
                                // constant 0x3)
                                vec![
                                    &aml::MethodCall::new(
                                        "CTFY".into(),
                                        vec![&aml::Local(0), &3u8],
                                    ),
                                    // Reset CRMV bit
                                    &aml::Store::new(
                                        &aml::Path::new("\\_SB_.PRES.CRMV"),
                                        &aml::ONE,
                                    ),
                                ],
                            ),
                            &aml::Add::new(
                                &aml::Local(0),
                                &aml::Local(0),
                                &aml::ONE,
                            ),
                        ],
                    ),
                    // Release lock
                    &aml::Release::new("\\_SB_.PRES.CPLK".into()),
                ],
            )
            .to_aml_bytes(sink);
        } else {
            aml::Method::new("CSCN".into(), 0, true, vec![]).to_aml_bytes(sink);
        }
    }
}

impl Aml for CpuManager {
    fn to_aml_bytes(&self, sink: &mut dyn acpi_tables::AmlSink) {
        #[cfg(target_arch = "x86_64")]
        if let Some(acpi_address) = self.acpi_address {
            // CPU hotplug controller
            aml::Device::new(
                "_SB_.PRES".into(),
                vec![
                    &aml::Name::new(
                        "_HID".into(),
                        &aml::EISAName::new("PNP0A06"),
                    ),
                    &aml::Name::new("_UID".into(), &"CPU Hotplug Controller"),
                    // Mutex to protect concurrent access as we write to choose
                    // CPU and then read back status
                    &aml::Mutex::new("CPLK".into(), 0),
                    &aml::Name::new(
                        "_CRS".into(),
                        &aml::ResourceTemplate::new(vec![
                            &aml::AddressSpace::new_memory(
                                aml::AddressSpaceCacheable::NotCacheable,
                                true,
                                acpi_address.0,
                                acpi_address.0 + CPU_MANAGER_ACPI_SIZE as u64
                                    - 1,
                                None,
                            ),
                        ]),
                    ),
                    // OpRegion and Fields map MMIO range into individual field
                    // values
                    &aml::OpRegion::new(
                        "PRST".into(),
                        aml::OpRegionSpace::SystemMemory,
                        &(acpi_address.0 as usize),
                        &CPU_MANAGER_ACPI_SIZE,
                    ),
                    &aml::Field::new(
                        "PRST".into(),
                        aml::FieldAccessType::Byte,
                        aml::FieldLockRule::NoLock,
                        aml::FieldUpdateRule::WriteAsZeroes,
                        vec![
                            aml::FieldEntry::Reserved(32),
                            aml::FieldEntry::Named(*b"CPEN", 1),
                            aml::FieldEntry::Named(*b"CINS", 1),
                            aml::FieldEntry::Named(*b"CRMV", 1),
                            aml::FieldEntry::Named(*b"CEJ0", 1),
                            aml::FieldEntry::Reserved(4),
                            aml::FieldEntry::Named(*b"CCMD", 8),
                        ],
                    ),
                    &aml::Field::new(
                        "PRST".into(),
                        aml::FieldAccessType::DWord,
                        aml::FieldLockRule::NoLock,
                        aml::FieldUpdateRule::Preserve,
                        vec![
                            aml::FieldEntry::Named(*b"CSEL", 32),
                            aml::FieldEntry::Reserved(32),
                            aml::FieldEntry::Named(*b"CDAT", 32),
                        ],
                    ),
                ],
            )
            .to_aml_bytes(sink);
        }

        // CPU devices
        let hid = aml::Name::new("_HID".into(), &"ACPI0010");
        let uid = aml::Name::new("_CID".into(), &aml::EISAName::new("PNP0A05"));
        // Bundle methods together under a common object
        let methods = CpuMethods {
            max_vcpus: self.config.max_vcpus,
            dynamic: self.dynamic,
        };
        let mut cpu_data_inner: Vec<&dyn Aml> = vec![&hid, &uid, &methods];

        #[cfg(target_arch = "x86_64")]
        let topology = self.get_vcpu_topology();
        let mut cpu_devices = Vec::new();
        for cpu_id in 0..self.config.max_vcpus {
            let proximity_domain =
                *self.proximity_domain_per_cpu.get(&cpu_id).unwrap_or(&0);
            let cpu_device = Cpu {
                cpu_id,
                proximity_domain,
                dynamic: self.dynamic,
                #[cfg(target_arch = "x86_64")]
                topology,
            };

            cpu_devices.push(cpu_device);
        }

        for cpu_device in cpu_devices.iter() {
            cpu_data_inner.push(cpu_device);
        }

        aml::Device::new("_SB_.CPUS".into(), cpu_data_inner).to_aml_bytes(sink);
    }
}

impl Pausable for CpuManager {
    fn pause(&mut self) -> result::Result<(), ComponentError> {
        self.pause_vcpus()
            .map_err(MigratableCpuError::SignalVcpus)
            .map_err(|e| ComponentError::Pause(e.into()))
    }

    fn resume(&mut self) -> result::Result<(), ComponentError> {
        // Notify all guests (including Hyper-V / Windows) that the clock was
        // paused.  KVM_KVMCLOCK_CTRL updates internal KVM state that affects
        // both pvclock (Linux) and the Hyper-V TSC reference page, so it must
        // be called unconditionally. Doing it on resume also covers a VM
        // restored from a snapshot, which never runs after its pause.
        #[cfg(all(feature = "kvm", target_arch = "x86_64"))]
        for vcpu in self.vcpus.iter() {
            let vcpu = vcpu.lock().unwrap();
            vcpu.vcpu
                .notify_guest_clock_paused()
                .map_err(MigratableCpuError::NotifyGuestClockPaused)
                .map_err(|e| ComponentError::Resume(e.into()))?;
        }

        self.resume_vcpus();
        Ok(())
    }
}

impl Snapshottable for CpuManager {
    fn id(&self) -> String {
        CPU_MANAGER_SNAPSHOT_ID.to_string()
    }

    fn snapshot(&mut self) -> result::Result<Snapshot, ComponentError> {
        let snapshots = parallel_map(
            &self.vcpus,
            |vcpu| {
                let mut vcpu = vcpu.lock().unwrap();
                Ok((vcpu.id(), vcpu.snapshot()?))
            },
            VCPU_SERIALIZE_MAX_THREADS,
            VCPU_SERIALIZE_MIN_CHUNKS_PER_THREAD,
        )?;

        let state = CpuManagerState {
            active_vcpus: self
                .vcpu_states
                .lock()
                .unwrap()
                .iter()
                .take(self.vcpus.len())
                .map(VcpuState::active)
                .collect(),
        };
        // The CpuManager snapshot is a collection of all vCPUs snapshots.
        let mut cpu_manager_snapshot = Snapshot::new_from_state(&state)?;
        for (id, snapshot) in snapshots {
            cpu_manager_snapshot.add_snapshot(id, snapshot);
        }

        Ok(cpu_manager_snapshot)
    }
}

impl Migratable for CpuManager {}

#[cfg(feature = "guest_debug")]
impl Debuggable for CpuManager {
    #[cfg(feature = "kvm")]
    fn set_guest_debug(
        &self,
        cpu_id: usize,
        addrs: &[GuestAddress],
        singlestep: bool,
    ) -> result::Result<(), DebuggableError> {
        self.vcpus[cpu_id]
            .lock()
            .unwrap()
            .vcpu
            .set_guest_debug(addrs, singlestep)
            .map_err(DebuggableError::SetDebug)
    }

    fn debug_pause(&mut self) -> result::Result<(), DebuggableError> {
        Ok(())
    }

    fn debug_resume(&mut self) -> result::Result<(), DebuggableError> {
        Ok(())
    }

    #[cfg(target_arch = "x86_64")]
    fn read_regs(
        &self,
        cpu_id: usize,
    ) -> result::Result<CoreRegs, DebuggableError> {
        // General registers: RAX, RBX, RCX, RDX, RSI, RDI, RBP, RSP, r8-r15
        let gregs = self
            .get_regs(cpu_id as u8)
            .map_err(DebuggableError::ReadRegs)?;
        let regs = [
            gregs.get_rax(),
            gregs.get_rbx(),
            gregs.get_rcx(),
            gregs.get_rdx(),
            gregs.get_rsi(),
            gregs.get_rdi(),
            gregs.get_rbp(),
            gregs.get_rsp(),
            gregs.get_r8(),
            gregs.get_r9(),
            gregs.get_r10(),
            gregs.get_r11(),
            gregs.get_r12(),
            gregs.get_r13(),
            gregs.get_r14(),
            gregs.get_r15(),
        ];

        // GDB exposes 32-bit eflags instead of 64-bit rflags.
        // https://sourceware.org/git/?p=binutils-gdb.git;a=blob;f=gdb/features/i386/64bit-core.xml
        let eflags = gregs.get_rflags() as u32;
        let rip = gregs.get_rip();

        // Segment registers: CS, SS, DS, ES, FS, GS
        let sregs = self
            .get_sregs(cpu_id as u8)
            .map_err(DebuggableError::ReadRegs)?;
        let segments = X86SegmentRegs {
            cs: sregs.cs.selector as u32,
            ss: sregs.ss.selector as u32,
            ds: sregs.ds.selector as u32,
            es: sregs.es.selector as u32,
            fs: sregs.fs.selector as u32,
            gs: sregs.gs.selector as u32,
        };

        // TODO: Add other registers

        Ok(CoreRegs {
            regs,
            eflags,
            rip,
            segments,
            ..Default::default()
        })
    }

    #[cfg(target_arch = "aarch64")]
    fn read_regs(
        &self,
        cpu_id: usize,
    ) -> result::Result<CoreRegs, DebuggableError> {
        let gregs = self
            .get_regs(cpu_id as u8)
            .map_err(DebuggableError::ReadRegs)?;
        Ok(CoreRegs {
            x: gregs.get_regs(),
            sp: gregs.get_sp(),
            pc: gregs.get_pc(),
            ..Default::default()
        })
    }

    #[cfg(target_arch = "x86_64")]
    fn write_regs(
        &self,
        cpu_id: usize,
        regs: &CoreRegs,
    ) -> result::Result<(), DebuggableError> {
        let orig_gregs = self
            .get_regs(cpu_id as u8)
            .map_err(DebuggableError::ReadRegs)?;
        let mut gregs = self.create_standard_regs(cpu_id as u8);
        gregs.set_rax(regs.regs[0]);
        gregs.set_rbx(regs.regs[1]);
        gregs.set_rcx(regs.regs[2]);
        gregs.set_rdx(regs.regs[3]);
        gregs.set_rsi(regs.regs[4]);
        gregs.set_rdi(regs.regs[5]);
        gregs.set_rbp(regs.regs[6]);
        gregs.set_rsp(regs.regs[7]);
        gregs.set_r8(regs.regs[8]);
        gregs.set_r9(regs.regs[9]);
        gregs.set_r10(regs.regs[10]);
        gregs.set_r11(regs.regs[11]);
        gregs.set_r12(regs.regs[12]);
        gregs.set_r13(regs.regs[13]);
        gregs.set_r14(regs.regs[14]);
        gregs.set_r15(regs.regs[15]);
        gregs.set_rip(regs.rip);
        // Update the lower 32-bit of rflags.
        gregs.set_rflags(
            (orig_gregs.get_rflags() & !(u32::MAX as u64))
                | (regs.eflags as u64),
        );

        self.set_regs(cpu_id as u8, &gregs)
            .map_err(DebuggableError::WriteRegs)?;

        // Segment registers: CS, SS, DS, ES, FS, GS
        // Since GDB care only selectors, we call get_sregs() first.
        let mut sregs = self
            .get_sregs(cpu_id as u8)
            .map_err(DebuggableError::ReadRegs)?;
        sregs.cs.selector = regs.segments.cs as u16;
        sregs.ss.selector = regs.segments.ss as u16;
        sregs.ds.selector = regs.segments.ds as u16;
        sregs.es.selector = regs.segments.es as u16;
        sregs.fs.selector = regs.segments.fs as u16;
        sregs.gs.selector = regs.segments.gs as u16;

        self.set_sregs(cpu_id as u8, &sregs)
            .map_err(DebuggableError::WriteRegs)?;

        // TODO: Add other registers

        Ok(())
    }

    #[cfg(target_arch = "aarch64")]
    fn write_regs(
        &self,
        cpu_id: usize,
        regs: &CoreRegs,
    ) -> result::Result<(), DebuggableError> {
        let mut gregs = self
            .get_regs(cpu_id as u8)
            .map_err(DebuggableError::ReadRegs)?;

        gregs.set_regs(regs.x);
        gregs.set_sp(regs.sp);
        gregs.set_pc(regs.pc);

        self.set_regs(cpu_id as u8, &gregs)
            .map_err(DebuggableError::WriteRegs)?;

        Ok(())
    }

    fn read_mem(
        &self,
        guest_memory: &GuestMemory,
        cpu_id: usize,
        vaddr: GuestAddress,
        len: usize,
    ) -> result::Result<Vec<u8>, DebuggableError> {
        let mut buf = vec![0; len];
        let mut total_read = 0_u64;

        while total_read < len as u64 {
            let gaddr = vaddr.0 + total_read;
            let paddr =
                match self.translate_gva(guest_memory, cpu_id as u8, gaddr) {
                    Ok(paddr) => paddr,
                    Err(_) if gaddr == u64::MIN => gaddr, /* Silently return */
                    // GVA as GPA if
                    // GVA == 0.
                    Err(e) => return Err(DebuggableError::TranslateGva(e)),
                };
            let psize = arch::PAGE_SIZE as u64;
            let read_len = cmp::min(
                len as u64 - total_read,
                psize - (paddr & (psize - 1)),
            );
            guest_memory
                .memory()
                .read(
                    &mut buf[total_read as usize
                        ..total_read as usize + read_len as usize],
                    GuestAddress(paddr),
                )
                .map_err(DebuggableError::ReadMem)?;
            total_read += read_len;
        }
        Ok(buf)
    }

    fn write_mem(
        &self,
        guest_memory: &GuestMemory,
        cpu_id: usize,
        vaddr: &GuestAddress,
        data: &[u8],
    ) -> result::Result<(), DebuggableError> {
        let mut total_written = 0_u64;

        while total_written < data.len() as u64 {
            let gaddr = vaddr.0 + total_written;
            let paddr =
                match self.translate_gva(guest_memory, cpu_id as u8, gaddr) {
                    Ok(paddr) => paddr,
                    Err(_) if gaddr == u64::MIN => gaddr, /* Silently return */
                    // GVA as GPA if
                    // GVA == 0.
                    Err(e) => return Err(DebuggableError::TranslateGva(e)),
                };
            let psize = arch::PAGE_SIZE as u64;
            let write_len = cmp::min(
                data.len() as u64 - total_written,
                psize - (paddr & (psize - 1)),
            );
            guest_memory
                .memory()
                .write(
                    &data[total_written as usize
                        ..total_written as usize + write_len as usize],
                    GuestAddress(paddr),
                )
                .map_err(DebuggableError::WriteMem)?;
            total_written += write_len;
        }
        Ok(())
    }

    fn active_vcpus(&self) -> usize {
        self.present_vcpus() as usize
    }
}

#[cfg(all(target_arch = "x86_64", feature = "guest_debug"))]
impl Elf64Writable for CpuManager {}

#[cfg(all(target_arch = "x86_64", feature = "guest_debug"))]
impl CpuElf64Writable for CpuManager {
    fn cpu_write_elf64_note(
        &mut self,
        dump_state: &DumpState,
    ) -> result::Result<(), GuestDebuggableError> {
        let mut coredump_file = dump_state.file.as_ref().unwrap();
        for vcpu in &self.vcpus {
            let note_size = self.get_note_size(NoteDescType::Elf, 1);
            let mut pos: usize = 0;
            let mut buf = vec![0; note_size as usize];
            let descsz = size_of::<X86_64ElfPrStatus>();
            let vcpu_id = vcpu.lock().unwrap().id;

            let note = Elf64NoteHeader {
                n_namesz: COREDUMP_NAME_SIZE,
                n_descsz: descsz as u32,
                n_type: NT_PRSTATUS,
            };

            let bytes: &[u8] = note.as_bytes();
            buf.splice(0.., bytes.to_vec());
            pos += round_up!(size_of::<Elf64NoteHeader>(), 4);
            buf.resize(pos + 4, 0);
            buf.splice(pos.., "CORE".to_string().into_bytes());

            pos += round_up!(COREDUMP_NAME_SIZE as usize, 4);
            buf.resize(pos + 32 + 4, 0);
            let pid = vcpu_id as u64;
            let bytes: &[u8] = pid.as_bytes();
            buf.splice(pos + 32.., bytes.to_vec()); /* pr_pid */

            pos += descsz - size_of::<X86_64UserRegs>() - size_of::<u64>();

            let orig_rax: u64 = 0;
            let gregs = self.vcpus[usize::try_from(vcpu_id).unwrap()]
                .lock()
                .unwrap()
                .vcpu
                .get_regs()
                .map_err(|e| GuestDebuggableError::GetRegs {
                    vcpu_id,
                    source: e,
                })?;

            let regs1 = [
                gregs.get_r15(),
                gregs.get_r14(),
                gregs.get_r13(),
                gregs.get_r12(),
                gregs.get_rbp(),
                gregs.get_rbx(),
                gregs.get_r11(),
                gregs.get_r10(),
            ];
            let regs2 = [
                gregs.get_r9(),
                gregs.get_r8(),
                gregs.get_rax(),
                gregs.get_rcx(),
                gregs.get_rdx(),
                gregs.get_rsi(),
                gregs.get_rdi(),
                orig_rax,
            ];

            let sregs = self.vcpus[usize::try_from(vcpu_id).unwrap()]
                .lock()
                .unwrap()
                .vcpu
                .get_sregs()
                .map_err(|e| GuestDebuggableError::GetSregs {
                    vcpu_id,
                    source: e,
                })?;

            debug!(
                "rip 0x{:x} rsp 0x{:x} gs 0x{:x} cs 0x{:x} ss 0x{:x} ds 0x{:x}",
                gregs.get_rip(),
                gregs.get_rsp(),
                sregs.gs.base,
                sregs.cs.selector,
                sregs.ss.selector,
                sregs.ds.selector,
            );

            let regs = X86_64UserRegs {
                regs1,
                regs2,
                rip: gregs.get_rip(),
                cs: sregs.cs.selector as u64,
                eflags: gregs.get_rflags(),
                rsp: gregs.get_rsp(),
                ss: sregs.ss.selector as u64,
                fs_base: sregs.fs.base,
                gs_base: sregs.gs.base,
                ds: sregs.ds.selector as u64,
                es: sregs.es.selector as u64,
                fs: sregs.fs.selector as u64,
                gs: sregs.gs.selector as u64,
            };

            // let bytes: &[u8] = unsafe { any_as_u8_slice(&regs) };
            let bytes: &[u8] = regs.as_bytes();
            buf.resize(note_size as usize, 0);
            buf.splice(pos.., bytes.to_vec());
            buf.resize(note_size as usize, 0);

            coredump_file
                .write_all(&buf)
                .map_err(GuestDebuggableError::CoredumpFile)?;
        }

        Ok(())
    }

    fn cpu_write_vmm_note(
        &mut self,
        dump_state: &DumpState,
    ) -> result::Result<(), GuestDebuggableError> {
        let mut coredump_file = dump_state.file.as_ref().unwrap();
        for vcpu in &self.vcpus {
            let note_size = self.get_note_size(NoteDescType::Vmm, 1);
            let mut pos: usize = 0;
            let mut buf = vec![0; note_size as usize];
            let descsz = size_of::<DumpCpusState>();
            let vcpu_id = vcpu.lock().unwrap().id;

            let note = Elf64NoteHeader {
                n_namesz: COREDUMP_NAME_SIZE,
                n_descsz: descsz as u32,
                n_type: 0,
            };

            let bytes: &[u8] = note.as_bytes();
            buf.splice(0.., bytes.to_vec());
            pos += round_up!(size_of::<Elf64NoteHeader>(), 4);

            buf.resize(pos + 4, 0);
            buf.splice(pos.., "QEMU".to_string().into_bytes());

            pos += round_up!(COREDUMP_NAME_SIZE as usize, 4);

            let gregs = self.vcpus[usize::try_from(vcpu_id).unwrap()]
                .lock()
                .unwrap()
                .vcpu
                .get_regs()
                .map_err(|e| GuestDebuggableError::GetRegs {
                    vcpu_id,
                    source: e,
                })?;

            let regs1 = [
                gregs.get_rax(),
                gregs.get_rbx(),
                gregs.get_rcx(),
                gregs.get_rdx(),
                gregs.get_rsi(),
                gregs.get_rdi(),
                gregs.get_rsp(),
                gregs.get_rbp(),
            ];

            let regs2 = [
                gregs.get_r8(),
                gregs.get_r9(),
                gregs.get_r10(),
                gregs.get_r11(),
                gregs.get_r12(),
                gregs.get_r13(),
                gregs.get_r14(),
                gregs.get_r15(),
            ];

            let sregs = self.vcpus[usize::try_from(vcpu_id).unwrap()]
                .lock()
                .unwrap()
                .vcpu
                .get_sregs()
                .map_err(|e| GuestDebuggableError::GetSregs {
                    vcpu_id,
                    source: e,
                })?;

            let mut msrs = vec![MsrEntry {
                index: msr_index::MSR_KERNEL_GS_BASE,
                ..Default::default()
            }];

            self.vcpus[vcpu_id as usize]
                .lock()
                .unwrap()
                .vcpu
                .get_msrs(&mut msrs)
                .map_err(|e| GuestDebuggableError::GetMsrs {
                    vcpu_id,
                    source: e,
                })?;
            let kernel_gs_base = msrs[0].data;

            let cs = CpuSegment::new(sregs.cs);
            let ds = CpuSegment::new(sregs.ds);
            let es = CpuSegment::new(sregs.es);
            let fs = CpuSegment::new(sregs.fs);
            let gs = CpuSegment::new(sregs.gs);
            let ss = CpuSegment::new(sregs.ss);
            let ldt = CpuSegment::new(sregs.ldt);
            let tr = CpuSegment::new(sregs.tr);
            let gdt = CpuSegment::new_from_table(sregs.gdt);
            let idt = CpuSegment::new_from_table(sregs.idt);
            let cr = [sregs.cr0, sregs.cr8, sregs.cr2, sregs.cr3, sregs.cr4];
            let regs = DumpCpusState {
                version: 1,
                size: size_of::<DumpCpusState>() as u32,
                regs1,
                regs2,
                rip: gregs.get_rip(),
                rflags: gregs.get_rflags(),
                cs,
                ds,
                es,
                fs,
                gs,
                ss,
                ldt,
                tr,
                gdt,
                idt,
                cr,
                kernel_gs_base,
            };

            let bytes: &[u8] = regs.as_bytes();
            buf.resize(note_size as usize, 0);
            buf.splice(pos.., bytes.to_vec());
            buf.resize(note_size as usize, 0);

            coredump_file
                .write_all(&buf)
                .map_err(GuestDebuggableError::CoredumpFile)?;
        }

        Ok(())
    }
}

pub(crate) const ACPI_CPU_HOTPLUG_CONTROLLER_SNAPSHOT_ID: &str =
    "__acpi_cpu_hotplug_controller";

#[derive(Serialize, Deserialize)]
struct AcpiCpuHotplugSlotState {
    inserting: bool,
    removing: bool,
    pending_removal: bool,
}

#[derive(Default, Serialize, Deserialize)]
pub struct AcpiCpuHotplugControllerState {
    selected_cpu: u32,
    hotplug_slots: Vec<AcpiCpuHotplugSlotState>,
}

/// MMIO-accessible controller for handling ACPI hotplug and unplug events.
///
/// Shares state about the vCPUs with the [`CpuManager`].
pub struct AcpiCpuHotplugController {
    /// The currently selected CPU by the guest.
    selected_cpu: u32,
    /// Shared vCPU state with [`CpuManager`].
    vcpu_states: Arc<Mutex<Vec<VcpuState>>>,
    /// Maximum number of vCPUS of the VM.
    max_vcpus: u32,
}

impl AcpiCpuHotplugController {
    const CPU_ENABLE_FLAG: usize = 0;
    const CPU_INSERTING_FLAG: usize = 1;
    const CPU_REMOVING_FLAG: usize = 2;
    const CPU_EJECT_FLAG: usize = 3;

    const CPU_SELECTION_OFFSET: u64 = 0;
    const CPU_STATUS_OFFSET: u64 = 4;

    /// Creates a new [`AcpiCpuHotplugController`].
    pub fn new(
        cpu_manager: &CpuManager,
        state: Option<AcpiCpuHotplugControllerState>,
    ) -> AcpiCpuHotplugController {
        let state = state.unwrap_or_default();
        for (vcpu, slot) in cpu_manager
            .vcpu_states
            .lock()
            .unwrap()
            .iter_mut()
            .zip(state.hotplug_slots)
        {
            vcpu.inserting = slot.inserting;
            vcpu.removing = slot.removing;
            vcpu.pending_removal
                .store(slot.pending_removal, Ordering::SeqCst);
        }
        Self {
            max_vcpus: cpu_manager.config.max_vcpus,
            selected_cpu: state.selected_cpu,
            vcpu_states: Arc::clone(&cpu_manager.vcpu_states),
        }
    }

    /// Removes a vCPU from the guest.
    ///
    /// The corresponding vCPU thread will be gracefully stopped and joined.
    fn remove_vcpu(cpu_id: u32, state: &mut VcpuState) -> Result<()> {
        info!("Removing vCPU: cpu_id = {cpu_id}");
        state.kill.store(true, Ordering::SeqCst);
        state.signal_thread();
        state.wait_until_signal_acknowledged()?;
        state.join_thread()?;
        state.handle = None;

        // Once the thread has exited, clear the "kill" so that it can reused
        state.kill.store(false, Ordering::SeqCst);
        state.pending_removal.store(false, Ordering::SeqCst);

        Ok(())
    }
}

impl Snapshottable for AcpiCpuHotplugController {
    fn id(&self) -> String {
        ACPI_CPU_HOTPLUG_CONTROLLER_SNAPSHOT_ID.to_string()
    }

    fn snapshot(&mut self) -> result::Result<Snapshot, ComponentError> {
        Snapshot::new_from_state(&AcpiCpuHotplugControllerState {
            selected_cpu: self.selected_cpu,
            hotplug_slots: self
                .vcpu_states
                .lock()
                .unwrap()
                .iter()
                .map(|vcpu| AcpiCpuHotplugSlotState {
                    inserting: vcpu.inserting,
                    removing: vcpu.removing,
                    pending_removal: vcpu
                        .pending_removal
                        .load(Ordering::SeqCst),
                })
                .collect(),
        })
    }
}

impl Pausable for AcpiCpuHotplugController {}
impl Migratable for AcpiCpuHotplugController {}

impl BusDevice for AcpiCpuHotplugController {
    fn read(&mut self, _base: u64, offset: u64, data: &mut [u8]) {
        let vcpu_states = self.vcpu_states.lock().unwrap();

        match offset {
            Self::CPU_SELECTION_OFFSET => {
                if data.len() != size_of::<u32>() {
                    warn!(
                        "Invalid sized read of CPU selection register: {}",
                        data.len()
                    );
                    return;
                }
                data.copy_from_slice(&self.selected_cpu.to_le_bytes());
            }
            Self::CPU_STATUS_OFFSET => {
                if data.len() != 1 {
                    debug!(
                        "Invalid sized read of CPU status register: {}",
                        data.len()
                    );
                    return;
                }
                if self.selected_cpu < self.max_vcpus {
                    let state = &vcpu_states
                        [usize::try_from(self.selected_cpu).unwrap()];
                    if state.active() {
                        data[0] |= 1 << Self::CPU_ENABLE_FLAG;
                    }
                    if state.inserting {
                        data[0] |= 1 << Self::CPU_INSERTING_FLAG;
                    }
                    if state.removing {
                        data[0] |= 1 << Self::CPU_REMOVING_FLAG;
                    }
                } else {
                    debug!("Out of range vCPU id: {}", self.selected_cpu);
                }
            }
            _ => {
                debug!(
                    "Unexpected offset for accessing CPU manager device: {offset:#x}"
                );
            }
        }
    }

    fn write(
        &mut self,
        _base: u64,
        offset: u64,
        data: &[u8],
    ) -> Option<Arc<Barrier>> {
        match offset {
            Self::CPU_SELECTION_OFFSET => {
                if data.len() != size_of::<u32>() {
                    debug!(
                        "Invalid sized write of CPU selection register: {}",
                        data.len()
                    );
                    return None;
                }
                self.selected_cpu =
                    u32::from_le_bytes(*data.as_array().unwrap());
            }
            Self::CPU_STATUS_OFFSET => {
                if data.len() != 1 {
                    debug!(
                        "Invalid sized write of CPU status register: {}",
                        data.len()
                    );
                    return None;
                }
                if self.selected_cpu < self.max_vcpus {
                    // This structure is not shared with the vCPU thread,
                    // therefore, holding the lock for the
                    // entire function doesn't cause any deadlock.
                    let mut vcpu_states = self.vcpu_states.lock().unwrap();
                    let state = &mut vcpu_states
                        [usize::try_from(self.selected_cpu).unwrap()];
                    // These flags are mutually exclusively written by the AML
                    // code
                    if (data[0] & (1 << Self::CPU_INSERTING_FLAG)
                        == 1 << Self::CPU_INSERTING_FLAG)
                        && state.inserting
                    {
                        state.inserting = false;
                    } else if (data[0] & (1 << Self::CPU_REMOVING_FLAG)
                        == 1 << Self::CPU_REMOVING_FLAG)
                        && state.removing
                    {
                        state.removing = false;
                    } else if data[0] & (1 << Self::CPU_EJECT_FLAG)
                        == 1 << Self::CPU_EJECT_FLAG
                    {
                        // Only allow the guest to eject vCPUs we expect to be
                        // ejected (also deny boot
                        // vcpu).
                        if self.selected_cpu == 0 {
                            warn!(
                                "Ignoring guest request to eject the boot vCPU (CPU 0)"
                            );
                        } else if state.pending_removal.load(Ordering::SeqCst) {
                            if let Err(e) =
                                Self::remove_vcpu(self.selected_cpu, state)
                            {
                                error!(
                                    "Error removing vCPU: {}",
                                    flatten_error_chain_to_string(&e)
                                );
                            }
                        } else {
                            warn!(
                                "Ignoring guest request to eject vCPU {} not marked for \
                                 removal by the VMM",
                                self.selected_cpu
                            );
                        }
                    }
                } else {
                    debug!("Out of range vCPU id: {}", self.selected_cpu);
                }
            }
            _ => {
                debug!(
                    "Unexpected offset for accessing CPU manager device: {offset:#x}"
                );
            }
        }
        None
    }
}

#[cfg(all(feature = "kvm", target_arch = "x86_64"))]
#[cfg(test)]
mod tests {
    use std::assert_matches;
    use std::convert::Infallible;
    use std::io;

    use arch::layout;
    use arch::layout::BOOT_STACK_POINTER;
    use arch::layout::ZERO_PAGE_START;
    use arch::x86_64::interrupts::*;
    use arch::x86_64::regs::*;
    use hypervisor::HypervisorVmConfig;
    use hypervisor::StandardRegisters;
    use hypervisor::arch::x86::FpuState;
    use hypervisor::arch::x86::LapicState;
    use linux_loader::loader::bootparam::setup_header;
    use vm_migration::ComponentError;

    use crate::cpu::parallel_map;

    #[test]
    fn cpu_hotplug_controller_restore() {
        use hypervisor::HypervisorVmError;

        use super::*;

        struct TestVmOps;
        impl VmOps for TestVmOps {
            fn guest_mem_write(
                &self,
                _gpa: u64,
                _buf: &[u8],
            ) -> result::Result<usize, HypervisorVmError> {
                unreachable!()
            }
            fn guest_mem_read(
                &self,
                _gpa: u64,
                _buf: &mut [u8],
            ) -> result::Result<usize, HypervisorVmError> {
                unreachable!()
            }
            fn mmio_read(
                &self,
                _gpa: u64,
                _data: &mut [u8],
            ) -> result::Result<(), HypervisorVmError> {
                unreachable!()
            }
            fn mmio_write(
                &self,
                _gpa: u64,
                _data: &[u8],
            ) -> result::Result<(), HypervisorVmError> {
                unreachable!()
            }
            fn pio_read(
                &self,
                _port: u64,
                _data: &mut [u8],
            ) -> result::Result<(), HypervisorVmError> {
                unreachable!()
            }
            fn pio_write(
                &self,
                _port: u64,
                _data: &[u8],
            ) -> result::Result<(), HypervisorVmError> {
                unreachable!()
            }
        }

        let hypervisor = hypervisor::new().unwrap();
        let vm = hypervisor.create_vm(HypervisorVmConfig::default()).unwrap();
        vm.create_irq_chip().unwrap();
        let event = EventFd::new(libc::EFD_NONBLOCK).unwrap();
        let cpu_manager = CpuManager::new(
            &CpusConfig {
                boot_vcpus: 1,
                max_vcpus: 3,
                ..Default::default()
            },
            vm,
            event.try_clone().unwrap(),
            event.try_clone().unwrap(),
            event.try_clone().unwrap(),
            #[cfg(feature = "guest_debug")]
            event.try_clone().unwrap(),
            hypervisor,
            SeccompAction::Allow,
            Arc::new(TestVmOps),
            &Default::default(),
            #[cfg(feature = "sev_snp")]
            false,
            #[cfg(feature = "igvm")]
            false,
        )
        .unwrap();
        let mut cpu_manager = cpu_manager.lock().unwrap();
        {
            let mut vcpus = cpu_manager.vcpu_states.lock().unwrap();
            vcpus[0].inserting = true;
            vcpus[1].inserting = true;
            vcpus[1].removing = true;
            vcpus[1].pending_removal.store(true, Ordering::SeqCst);
        }
        let mut controller = AcpiCpuHotplugController::new(&cpu_manager, None);
        controller.write(
            0,
            AcpiCpuHotplugController::CPU_SELECTION_OFFSET,
            &1u32.to_le_bytes(),
        );
        controller.write(
            0,
            AcpiCpuHotplugController::CPU_STATUS_OFFSET,
            &[1 << AcpiCpuHotplugController::CPU_INSERTING_FLAG],
        );
        let snapshot = controller.snapshot().unwrap();
        drop(controller);
        for vcpu in cpu_manager.vcpu_states.lock().unwrap().iter_mut() {
            *vcpu = VcpuState::default();
        }

        let mut restored = AcpiCpuHotplugController::new(
            &cpu_manager,
            Some(snapshot.to_state().unwrap()),
        );
        let mut selected = [0; 4];
        restored.read(
            0,
            AcpiCpuHotplugController::CPU_SELECTION_OFFSET,
            &mut selected,
        );
        assert_eq!(u32::from_le_bytes(selected), 1);
        let mut status = [0];
        restored.read(
            0,
            AcpiCpuHotplugController::CPU_STATUS_OFFSET,
            &mut status,
        );
        assert_eq!(status, [1 << AcpiCpuHotplugController::CPU_REMOVING_FLAG]);
        assert!(
            cpu_manager.vcpu_states.lock().unwrap()[1]
                .pending_removal
                .load(Ordering::SeqCst)
        );
        restored.write(
            0,
            AcpiCpuHotplugController::CPU_STATUS_OFFSET,
            &[1 << AcpiCpuHotplugController::CPU_REMOVING_FLAG],
        );
        assert!(!cpu_manager.vcpu_states.lock().unwrap()[1].removing);
        restored.write(
            0,
            AcpiCpuHotplugController::CPU_STATUS_OFFSET,
            &[1 << AcpiCpuHotplugController::CPU_EJECT_FLAG],
        );
        assert!(
            !cpu_manager.vcpu_states.lock().unwrap()[1]
                .pending_removal
                .load(Ordering::SeqCst)
        );
        restored.write(
            0,
            AcpiCpuHotplugController::CPU_SELECTION_OFFSET,
            &0u32.to_le_bytes(),
        );
        status[0] = 0;
        restored.read(
            0,
            AcpiCpuHotplugController::CPU_STATUS_OFFSET,
            &mut status,
        );
        assert_eq!(status, [1 << AcpiCpuHotplugController::CPU_INSERTING_FLAG]);
        let snapshot = Snapshot::new_from_state(&CpuManagerState {
            active_vcpus: vec![true, false, true],
        })
        .unwrap();
        let vcpus = cpu_manager.create_boot_vcpus(Some(&snapshot)).unwrap();
        assert_eq!(vcpus.len(), 3);
        for vcpu in &vcpus {
            cpu_manager
                .configure_vcpu(&mut vcpu.lock().unwrap(), None)
                .unwrap();
        }
        cpu_manager.start_restored_vcpus().unwrap();
        let result = panic::catch_unwind(panic::AssertUnwindSafe(|| {
            cpu_manager.pause().unwrap();
            let vcpus = cpu_manager.vcpu_states.lock().unwrap();
            assert!(vcpus[0].active());
            assert!(!vcpus[1].active());
            assert!(vcpus[2].active());
            assert!(vcpus[0].inserting);
            assert!(!vcpus[2].inserting);
            drop(vcpus);
            let saved: CpuManagerState =
                cpu_manager.snapshot().unwrap().to_state().unwrap();
            assert_eq!(saved.active_vcpus, [true, false, true]);
        }));
        cpu_manager.shutdown().unwrap();
        result.unwrap();
    }

    #[test]
    fn test_parallel_map() {
        let items = (0..100).collect::<Vec<u32>>();
        let doubled = items.iter().map(|i| i * 2).collect::<Vec<_>>();
        assert_eq!(
            parallel_map::<_, _, Infallible>(&items, |i| Ok(i * 2), 10, 7)
                .unwrap(),
            doubled
        );

        // The first error in vCPU order wins, as with a sequential map.
        let result = parallel_map(
            &items,
            |&i| match i % 30 {
                29 => Err(ComponentError::Snapshot(
                    io::Error::other(i.to_string()).into(),
                )),
                _ => Ok(i),
            },
            10,
            7,
        );
        assert_matches!(result, Err(ComponentError::Snapshot(e)) if e.to_string() == "29");
        assert!(
            parallel_map::<_, _, Infallible>(&[], |&i: &u32| Ok(i), 10, 7)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn test_setlint() {
        let hv = hypervisor::new().unwrap();
        let vm = hv
            .create_vm(HypervisorVmConfig::default())
            .expect("new VM fd creation failed");
        hv.check_required_extensions().unwrap();
        // Calling get_lapic will fail if there is no irqchip before hand.
        vm.create_irq_chip().unwrap();
        let vcpu = vm.create_vcpu(0, None, Default::default()).unwrap();
        let klapic_before: LapicState = vcpu.get_lapic().unwrap();

        // Compute the value that is expected to represent LVT0 and LVT1.
        let lint0 = klapic_before.get_klapic_reg(APIC_LVT0);
        let lint1 = klapic_before.get_klapic_reg(APIC_LVT1);
        let lint0_mode_expected =
            set_apic_delivery_mode(lint0, APIC_MODE_EXTINT);
        let lint1_mode_expected = set_apic_delivery_mode(lint1, APIC_MODE_NMI);

        set_lint(vcpu.as_ref()).unwrap();

        // Compute the value that represents LVT0 and LVT1 after set_lint.
        let klapic_actual: LapicState = vcpu.get_lapic().unwrap();
        let lint0_mode_actual = klapic_actual.get_klapic_reg(APIC_LVT0);
        let lint1_mode_actual = klapic_actual.get_klapic_reg(APIC_LVT1);
        assert_eq!(lint0_mode_expected, lint0_mode_actual);
        assert_eq!(lint1_mode_expected, lint1_mode_actual);
    }

    #[test]
    fn test_setup_fpu() {
        let hv = hypervisor::new().unwrap();
        let vm = hv
            .create_vm(HypervisorVmConfig::default())
            .expect("new VM fd creation failed");
        let vcpu = vm.create_vcpu(0, None, Default::default()).unwrap();
        setup_fpu(vcpu.as_ref()).unwrap();

        let expected_fpu: FpuState = FpuState {
            fcw: 0x37f,
            mxcsr: 0x1f80,
            ..Default::default()
        };
        let actual_fpu: FpuState = vcpu.get_fpu().unwrap();
        // TODO: auto-generate kvm related structures with PartialEq on.
        assert_eq!(expected_fpu.fcw, actual_fpu.fcw);
        // Setting the mxcsr register from FpuState inside setup_fpu does not
        // influence anything. See 'kvm_arch_vcpu_ioctl_set_fpu' from
        // arch/x86/kvm/x86.c. The mxcsr will stay 0 and the assert
        // below fails. Decide whether or not we should remove it at
        // all. assert!(expected_fpu.mxcsr == actual_fpu.mxcsr);
    }

    #[test]
    fn test_setup_msrs() {
        use hypervisor::arch::x86::MsrEntry;
        use hypervisor::arch::x86::msr_index;

        let hv = hypervisor::new().unwrap();
        let vm = hv
            .create_vm(HypervisorVmConfig::default())
            .expect("new VM fd creation failed");
        let vcpu = vm.create_vcpu(0, None, Default::default()).unwrap();
        setup_msrs(vcpu.as_ref()).unwrap();

        // This test will check against the last MSR entry configured (the tenth
        // one). See create_msr_entries for details.
        let mut msrs = vec![MsrEntry {
            index: msr_index::MSR_IA32_MISC_ENABLE,
            ..Default::default()
        }];

        // get_msrs returns the number of msrs that it succeed in reading. We
        // only want to read 1 in this test case scenario.
        let read_msrs = vcpu.get_msrs(&mut msrs).unwrap();
        assert_eq!(read_msrs, 1);

        // Official entries that were setup when we did setup_msrs. We need to
        // assert that the tenth one (i.e the one with index
        // msr_index::MSR_IA32_MISC_ENABLE has the data we expect.
        let entry_vec = vcpu.boot_msr_entries();
        assert_eq!(entry_vec[9], msrs.as_slice()[0]);
    }

    #[test]
    fn test_setup_regs_for_pvh() {
        let hv = hypervisor::new().unwrap();
        let vm = hv
            .create_vm(HypervisorVmConfig::default())
            .expect("new VM fd creation failed");
        let vcpu = vm.create_vcpu(0, None, Default::default()).unwrap();

        let mut expected_regs: StandardRegisters = vcpu.create_standard_regs();
        expected_regs.set_rflags(0x0000000000000002u64);
        expected_regs.set_rbx(layout::PVH_INFO_START.0);
        expected_regs.set_rip(1);

        setup_regs(
            vcpu.as_ref(),
            arch::EntryPoint {
                entry_addr: vm_memory::GuestAddress(expected_regs.get_rip()),
                setup_header: None,
            },
        )
        .unwrap();

        let actual_regs: StandardRegisters = vcpu.get_regs().unwrap();
        assert_eq!(actual_regs, expected_regs);
    }

    #[test]
    fn test_setup_regs_for_bzimage() {
        let hv = hypervisor::new().unwrap();
        let vm = hv
            .create_vm(HypervisorVmConfig::default())
            .expect("new VM fd creation failed");
        let vcpu = vm.create_vcpu(0, None, Default::default()).unwrap();

        let mut expected_regs: StandardRegisters = vcpu.create_standard_regs();
        expected_regs.set_rflags(0x0000000000000002u64);
        expected_regs.set_rip(1);
        expected_regs.set_rsp(BOOT_STACK_POINTER.0);
        expected_regs.set_rsi(ZERO_PAGE_START.0);

        setup_regs(
            vcpu.as_ref(),
            arch::EntryPoint {
                entry_addr: vm_memory::GuestAddress(expected_regs.get_rip()),
                setup_header: Some(setup_header {
                    ..Default::default()
                }),
            },
        )
        .unwrap();

        let actual_regs: StandardRegisters = vcpu.get_regs().unwrap();
        assert_eq!(actual_regs, expected_regs);
    }
}

#[cfg(target_arch = "aarch64")]
#[cfg(test)]
mod tests {
    use std::error::Error as StdError;
    #[cfg(feature = "kvm")]
    use std::mem::offset_of;
    use std::sync::Arc;

    use arch::layout;
    use hypervisor::HypervisorCpuError;
    use hypervisor::HypervisorVmConfig;
    use hypervisor::arch::aarch64::mpidr_from_vcpu_id;
    use hypervisor::arch::aarch64::regs::MPIDR_EL1;
    #[cfg(feature = "kvm")]
    use hypervisor::arm64_core_reg_id;
    #[cfg(feature = "kvm")]
    use hypervisor::kvm::aarch64::is_system_register;
    #[cfg(feature = "kvm")]
    use hypervisor::kvm::kvm_bindings::KVM_REG_ARM_CORE;
    #[cfg(feature = "kvm")]
    use hypervisor::kvm::kvm_bindings::KVM_REG_ARM64;
    #[cfg(feature = "kvm")]
    use hypervisor::kvm::kvm_bindings::KVM_REG_ARM64_SYSREG;
    #[cfg(feature = "kvm")]
    use hypervisor::kvm::kvm_bindings::KVM_REG_SIZE_U64;
    #[cfg(feature = "kvm")]
    use hypervisor::kvm::kvm_bindings::user_pt_regs;
    use vmm_sys_util::errno;

    use super::Vcpu;

    #[test]
    fn test_setup_regs() {
        let hv = hypervisor::new().unwrap();
        let vm = hv.create_vm(HypervisorVmConfig::default()).unwrap();
        let vcpu = vm.create_vcpu(0, None).unwrap();

        // Must fail when vcpu is not initialized yet.
        vcpu.setup_regs(0, 0x0, layout::FDT_START.0, false)
            .unwrap_err();

        let mut kvi = vcpu.create_vcpu_init();
        vm.get_preferred_target(&mut kvi).unwrap();
        vcpu.vcpu_init(&kvi).unwrap();

        vcpu.setup_regs(0, 0x0, layout::FDT_START.0, false).unwrap();
    }

    #[test]
    fn test_read_mpidr() {
        let hv = hypervisor::new().unwrap();
        let vm = hv.create_vm(HypervisorVmConfig::default()).unwrap();
        let vcpu = vm.create_vcpu(0, None).unwrap();
        let mut kvi = vcpu.create_vcpu_init();
        vm.get_preferred_target(&mut kvi).unwrap();

        // Must fail when vcpu is not initialized yet.
        vcpu.get_sys_reg(MPIDR_EL1).unwrap_err();

        vcpu.vcpu_init(&kvi).unwrap();
        assert_eq!(vcpu.get_sys_reg(MPIDR_EL1).unwrap(), 0x80000000);
    }

    #[test]
    fn test_get_mpidr() {
        let hv = hypervisor::new().unwrap();
        let vm = hv.create_vm(HypervisorVmConfig::default()).unwrap();

        // Bit 31 is RES1, Aff0 holds the low 4 bits of the vCPU id, and Aff1
        // takes over past 16 vCPUs.
        for (id, expected) in [
            (0, 0x8000_0000),
            (1, 0x8000_0001),
            (15, 0x8000_000f),
            (16, 0x8000_0100),
            (17, 0x8000_0101),
            (255, 0x8000_0f0f),
        ] {
            let vcpu = Vcpu::new(id, id, Arc::clone(&vm), None).unwrap();
            assert_eq!(mpidr_from_vcpu_id(id as u64), expected, "vCPU {id}");

            // Must be what the hypervisor itself calculates.
            vcpu.init(vm.as_ref(), false).unwrap();
            vcpu.finalize_sve().unwrap();
            vcpu.verify_mpidr();
        }
    }

    #[cfg(feature = "kvm")]
    #[test]
    fn test_is_system_register() {
        let offset = offset_of!(user_pt_regs, pc);
        let regid = arm64_core_reg_id!(KVM_REG_SIZE_U64, offset);
        assert!(!is_system_register(regid));
        let regid =
            KVM_REG_ARM64 | KVM_REG_SIZE_U64 | KVM_REG_ARM64_SYSREG as u64;
        assert!(is_system_register(regid));
    }

    #[test]
    fn test_save_restore_core_regs() {
        let hv = hypervisor::new().unwrap();
        let vm = hv.create_vm(HypervisorVmConfig::default()).unwrap();
        let vcpu = vm.create_vcpu(0, None).unwrap();
        let mut kvi = vcpu.create_vcpu_init();
        vm.get_preferred_target(&mut kvi).unwrap();

        fn hypervisor_cpu_error_to_raw_os_error(
            error: &(dyn StdError + Send + Sync + 'static),
        ) -> libc::c_int {
            error
                .downcast_ref::<errno::Error>()
                .unwrap_or_else(|| {
                    panic!("should be io::Error but is: {error:?}")
                })
                .errno() as libc::c_int
        }

        // test get_regs
        {
            let error = vcpu
                .get_regs()
                .expect_err("should fail as vCPU is not initialized");
            let io_error_raw = if let HypervisorCpuError::GetAarchCoreRegister(
                error,
            ) = error
            {
                hypervisor_cpu_error_to_raw_os_error(&*error)
            } else {
                panic!(
                    "get_regs() must fail with error HypervisorCpuError::GetAarchCoreRegister"
                );
            };
            assert_eq!(io_error_raw, libc::ENOEXEC);
        }

        // test set_regs
        let mut state = vcpu.create_standard_regs();
        {
            let error = vcpu
                .set_regs(&state)
                .expect_err("should fail as vCPU is not initialized");
            let io_error_raw = if let HypervisorCpuError::SetAarchCoreRegister(
                error,
            ) = error
            {
                hypervisor_cpu_error_to_raw_os_error(&*error)
            } else {
                panic!(
                    "set_regs() must fail with error HypervisorCpuError::SetAarchCoreRegister"
                );
            };
            assert_eq!(io_error_raw, libc::ENOEXEC);
        }

        vcpu.vcpu_init(&kvi).unwrap();
        state = vcpu.get_regs().unwrap();
        assert_eq!(state.get_pstate(), 0x3C5);

        vcpu.set_regs(&state).unwrap();
    }

    #[test]
    fn test_get_set_mpstate() {
        let hv = hypervisor::new().unwrap();
        let vm = hv.create_vm(HypervisorVmConfig::default()).unwrap();
        let vcpu = vm.create_vcpu(0, None).unwrap();
        let mut kvi = vcpu.create_vcpu_init();
        vm.get_preferred_target(&mut kvi).unwrap();

        let state = vcpu.get_mp_state().unwrap();
        vcpu.set_mp_state(state).unwrap();
    }
}
