// Copyright © 2024 Institute of Software, CAS. All rights reserved.
//
// Copyright © 2019 Intel Corporation
//
// SPDX-License-Identifier: Apache-2.0 OR BSD-3-Clause
//
// Copyright © 2020, Microsoft Corporation
//
// Copyright 2018-2019 CrowdStrike, Inc.
//
//

use std::error::Error as StdError;
use std::result;

#[cfg(feature = "sev_snp")]
use igvm::snp_defs::SevVmsa;
use thiserror::Error;
#[cfg(not(target_arch = "riscv64"))]
use vm_memory::GuestAddress;

use crate::CpuState;
use crate::HypervisorType;
use crate::MpState;
#[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
use crate::RegList;
use crate::StandardRegisters;
#[cfg(target_arch = "aarch64")]
use crate::VcpuInit;
#[cfg(target_arch = "aarch64")]
use crate::arch::aarch64::ExtendedReg;
#[cfg(target_arch = "x86_64")]
use crate::arch::x86::CpuIdEntry;
#[cfg(target_arch = "x86_64")]
use crate::arch::x86::FpuState;
#[cfg(target_arch = "x86_64")]
use crate::arch::x86::LapicState;
#[cfg(target_arch = "x86_64")]
use crate::arch::x86::MsrEntry;
#[cfg(target_arch = "x86_64")]
use crate::arch::x86::SpecialRegisters;
#[cfg(all(feature = "kvm", feature = "sev_snp"))]
use crate::kvm::GpaRangeValidationError;

#[cfg(target_arch = "x86_64")]
#[derive(
    Copy,
    Clone,
    Debug,
    Default,
    Eq,
    PartialEq,
    serde::Deserialize,
    serde::Serialize,
)]
pub enum CpuVendor {
    #[default]
    Unknown,
    Intel,
    AMD,
}

#[derive(Error, Debug)]
/// Enum for CPU error
pub enum HypervisorCpuError {
    /// Setting standard registers error
    #[error("Failed to set standard register")]
    SetStandardRegs(#[source] Box<dyn StdError + Send + Sync>),
    /// Setting standard registers error
    #[error("Failed to get standard registers")]
    GetStandardRegs(#[source] Box<dyn StdError + Send + Sync>),
    /// Setting special register error
    #[error("Failed to set special registers")]
    SetSpecialRegs(#[source] Box<dyn StdError + Send + Sync>),
    /// Getting standard register error
    #[error("Failed to get special registers")]
    GetSpecialRegs(#[source] Box<dyn StdError + Send + Sync>),
    /// Setting floating point registers error
    #[error("Failed to set floating point registers")]
    SetFloatingPointRegs(#[source] Box<dyn StdError + Send + Sync>),
    /// Getting floating point register error
    #[error("Failed to get floating points registers")]
    GetFloatingPointRegs(#[source] Box<dyn StdError + Send + Sync>),
    /// Setting Cpuid error
    #[error("Failed to set Cpuid")]
    SetCpuid(#[source] Box<dyn StdError + Send + Sync>),
    /// Getting Cpuid error
    #[error("Failed to get Cpuid")]
    GetCpuid(#[source] Box<dyn StdError + Send + Sync>),
    /// Setting lapic state error
    #[error("Failed to set Lapic state")]
    SetLapicState(#[source] Box<dyn StdError + Send + Sync>),
    /// Getting Lapic state error
    #[error("Failed to get Lapic state")]
    GetlapicState(#[source] Box<dyn StdError + Send + Sync>),
    /// Setting MSR entries error
    #[error("Failed to set Msr entries")]
    SetMsrEntries(#[source] Box<dyn StdError + Send + Sync>),
    /// Restoring required feature MSR
    #[error(
        "Failed to restore required feature MSRs: {}",
        .msrs
            .iter()
            .map(|(index, value)| format!("{index:#x}={value:#x}"))
            .collect::<Vec<_>>()
            .join(", ")
    )]
    RestoreFeatureMsr { msrs: Vec<(u32, u64)> },
    /// Getting Msr entries error
    #[error("Failed to get Msr entries")]
    GetMsrEntries(#[source] Box<dyn StdError + Send + Sync>),
    /// Setting multi-processing  state error
    #[error("Failed to set MP state")]
    SetMpState(#[source] Box<dyn StdError + Send + Sync>),
    /// Getting multi-processing  state error
    #[error("Failed to get MP state")]
    GetMpState(#[source] Box<dyn StdError + Send + Sync>),
    /// Setting Saved Processor Extended States error
    #[cfg(feature = "kvm")]
    #[error("Failed to set Saved Processor Extended States")]
    SetXsaveState(#[source] Box<dyn StdError + Send + Sync>),
    /// Getting Saved Processor Extended States error
    #[cfg(feature = "kvm")]
    #[error("Failed to get Saved Processor Extended States")]
    GetXsaveState(#[source] Box<dyn StdError + Send + Sync>),
    /// Getting the VP state components error
    #[cfg(feature = "mshv")]
    #[error("Failed to get VP State Components")]
    GetAllVpStateComponents(#[source] Box<dyn StdError + Send + Sync>),
    /// Setting the VP state components error
    #[cfg(feature = "mshv")]
    #[error("Failed to set VP State Components")]
    SetAllVpStateComponents(#[source] Box<dyn StdError + Send + Sync>),
    /// Setting Extended Control Registers error
    #[error("Failed to set Extended Control Registers")]
    SetXcsr(#[source] Box<dyn StdError + Send + Sync>),
    /// Getting Extended Control Registers error
    #[error("Failed to get Extended Control Registers")]
    GetXcsr(#[source] Box<dyn StdError + Send + Sync>),
    /// Running Vcpu error
    #[error("Failed to run vcpu")]
    RunVcpu(#[source] Box<dyn StdError + Send + Sync>),
    /// Getting Vcpu events error
    #[error("Failed to get Vcpu events")]
    GetVcpuEvents(#[source] Box<dyn StdError + Send + Sync>),
    /// Setting Vcpu events error
    #[error("Failed to set Vcpu events")]
    SetVcpuEvents(#[source] Box<dyn StdError + Send + Sync>),
    /// Vcpu Init error
    #[error("Failed to init vcpu")]
    VcpuInit(#[source] Box<dyn StdError + Send + Sync>),
    /// Vcpu Finalize error
    #[error("Failed to finalize vcpu")]
    VcpuFinalize(#[source] Box<dyn StdError + Send + Sync>),
    /// Setting one reg error
    #[error("Failed to set one reg")]
    SetRegister(#[source] Box<dyn StdError + Send + Sync>),
    /// Getting one reg error
    #[error("Failed to get one reg")]
    GetRegister(#[source] Box<dyn StdError + Send + Sync>),
    /// Getting guest clock paused error
    #[error("Failed to notify guest its clock was paused")]
    NotifyGuestClockPaused(#[source] Box<dyn StdError + Send + Sync>),
    /// Setting debug register error
    #[error("Failed to set debug registers")]
    SetDebugRegs(#[source] Box<dyn StdError + Send + Sync>),
    /// Setting debug registers is not implemented by the hypervisor
    #[cfg(not(target_arch = "riscv64"))]
    #[error("Setting debug registers is not implemented")]
    SetDebugRegsUnimplemented,
    /// Getting debug register error
    #[error("Failed to get debug registers")]
    GetDebugRegs(#[source] Box<dyn StdError + Send + Sync>),
    /// Setting misc register error
    #[error("Failed to set misc registers")]
    SetMiscRegs(#[source] Box<dyn StdError + Send + Sync>),
    /// Getting misc register error
    #[error("Failed to get misc registers")]
    GetMiscRegs(#[source] Box<dyn StdError + Send + Sync>),
    /// Enabling HyperV SynIC error
    #[error("Failed to enable HyperV SynIC")]
    EnableHyperVSyncIc(#[source] Box<dyn StdError + Send + Sync>),
    /// Getting AArch64 core register error
    #[error("Failed to get aarch64 core register")]
    GetAarchCoreRegister(#[source] Box<dyn StdError + Send + Sync>),
    /// Setting AArch64 core register error
    #[error("Failed to set aarch64 core register")]
    SetAarchCoreRegister(#[source] Box<dyn StdError + Send + Sync>),
    /// Getting extended register error
    #[error("Failed to get extended register {id:#x}")]
    GetExtendedRegister {
        id: u64,
        #[source]
        source: Box<dyn StdError + Send + Sync>,
    },
    /// Setting extended register error
    #[error("Failed to set extended register {id:#x}")]
    SetExtendedRegister {
        id: u64,
        #[source]
        source: Box<dyn StdError + Send + Sync>,
    },
    /// Getting RISC-V 64-bit core register error
    #[error("Failed to get riscv64 core register")]
    GetRiscvCoreRegister(#[source] Box<dyn StdError + Send + Sync>),
    /// Setting RISC-V 64-bit core register error
    #[error("Failed to set riscv64 core register")]
    SetRiscvCoreRegister(#[source] Box<dyn StdError + Send + Sync>),
    /// Getting registers list error
    #[error("Failed to retrieve list of registers")]
    GetRegList(#[source] Box<dyn StdError + Send + Sync>),
    /// Getting AArch64 system or RISC-V 64-bit non-core register error
    #[error("Failed to get system register {id:#x}")]
    GetSysRegister {
        id: u64,
        #[source]
        source: Box<dyn StdError + Send + Sync>,
    },
    /// Setting AArch64 system or RISC-V 64-bit non-core register error
    #[error("Failed to set system register {id:#x}")]
    SetSysRegister {
        id: u64,
        #[source]
        source: Box<dyn StdError + Send + Sync>,
    },
    /// GVA translation error
    #[error("Failed to translate GVA")]
    TranslateVirtualAddress(#[source] Box<dyn StdError + Send + Sync>),
    #[cfg(target_arch = "aarch64")]
    /// Failed to initialize PMU
    #[error("Failed to initialize PMU")]
    InitializePmu(#[source] Box<dyn StdError + Send + Sync>),
    #[cfg(target_arch = "x86_64")]
    /// Error getting TSC frequency
    #[error("Failed to get TSC frequency")]
    GetTscKhz(#[source] Box<dyn StdError + Send + Sync>),
    /// Error setting TSC frequency
    #[error("Failed to set TSC frequency")]
    SetTscKhz(#[source] Box<dyn StdError + Send + Sync>),
    #[cfg(target_arch = "x86_64")]
    /// Error getting TSC offset
    #[error("Failed to get TSC offset")]
    GetTscOffset(#[source] Box<dyn StdError + Send + Sync>),
    #[cfg(target_arch = "x86_64")]
    /// Error setting TSC offset
    #[error("Failed to set TSC offset")]
    SetTscOffset(#[source] Box<dyn StdError + Send + Sync>),
    /// Error writing value at given GPA
    #[error("Failed to write to GPA")]
    GpaWrite(#[source] Box<dyn StdError + Send + Sync>),
    /// Error getting CPUID leaf
    #[error("Failed to get CPUID entries")]
    GetCpuidVales(#[source] Box<dyn StdError + Send + Sync>),
    /// Setting SEV control register error
    #[cfg(feature = "sev_snp")]
    #[error("Failed to set sev control register")]
    SetSevControlRegister(#[source] Box<dyn StdError + Send + Sync>),
    /// Unsupported SysReg registers
    #[cfg(target_arch = "aarch64")]
    #[error("Unsupported SysReg registers: {0}")]
    UnsupportedSysReg(u32),
    /// Error injecting NMI
    #[error("Failed to inject NMI")]
    Nmi(#[source] Box<dyn StdError + Send + Sync>),
    #[error("Failed to get nested guest state")]
    GetNestedState(#[source] Box<dyn StdError + Send + Sync>),
    #[error("Failed to set nested guest state")]
    SetNestedState(#[source] Box<dyn StdError + Send + Sync>),
    /// Error returned if validating the guest GPA range when serving
    /// KVM_HC_MAP_GPA_RANGE fails.
    #[cfg(all(feature = "kvm", feature = "sev_snp"))]
    #[error("Failed to validate the guest address range")]
    HcMapGpaRange(#[source] GpaRangeValidationError),
}

#[derive(Debug)]
pub enum VmExit {
    #[cfg(target_arch = "x86_64")]
    IoapicEoi(u8 /* vector */),
    Ignore,
    Reset,
    Shutdown,
    Hyperv,
    #[cfg(feature = "kvm")]
    Debug,
}

/// Result type for returning from a function
pub(crate) type Result<T> = result::Result<T, HypervisorCpuError>;
/// Trait to represent a generic Vcpu
pub trait Vcpu: Send + Sync {
    /// Returns StandardRegisters with default value set
    fn create_standard_regs(&self) -> StandardRegisters {
        unimplemented!();
    }
    /// Returns the vCPU general purpose registers.
    fn get_regs(&self) -> Result<StandardRegisters>;
    /// Sets the vCPU general purpose registers.
    fn set_regs(&self, regs: &StandardRegisters) -> Result<()>;
    #[cfg(target_arch = "x86_64")]
    /// Returns the vCPU special registers.
    fn get_sregs(&self) -> Result<SpecialRegisters>;
    #[cfg(target_arch = "x86_64")]
    /// Sets the vCPU special registers
    fn set_sregs(&self, sregs: &SpecialRegisters) -> Result<()>;
    #[cfg(target_arch = "x86_64")]
    /// Returns the floating point state (FPU) from the vCPU.
    fn get_fpu(&self) -> Result<FpuState>;
    #[cfg(target_arch = "x86_64")]
    /// Set the floating point state (FPU) of a vCPU
    fn set_fpu(&self, fpu: &FpuState) -> Result<()>;
    #[cfg(target_arch = "x86_64")]
    /// X86 specific call to setup the CPUID registers.
    fn set_cpuid2(&self, cpuid: &[CpuIdEntry]) -> Result<()>;
    #[cfg(target_arch = "x86_64")]
    /// X86 specific call to enable HyperV SynIC
    fn enable_hyperv_synic(&self) -> Result<()>;
    #[cfg(target_arch = "x86_64")]
    /// X86 specific call to retrieve the CPUID registers.
    fn get_cpuid2(&self, num_entries: usize) -> Result<Vec<CpuIdEntry>>;
    #[cfg(target_arch = "x86_64")]
    /// Returns the state of the LAPIC (Local Advanced Programmable Interrupt
    /// Controller).
    fn get_lapic(&self) -> Result<LapicState>;
    #[cfg(target_arch = "x86_64")]
    /// Sets the state of the LAPIC (Local Advanced Programmable Interrupt
    /// Controller).
    fn set_lapic(&self, lapic: &LapicState) -> Result<()>;
    #[cfg(target_arch = "x86_64")]
    /// Returns the model-specific registers (MSR) for this vCPU.
    fn get_msrs(&self, msrs: &mut Vec<MsrEntry>) -> Result<usize>;
    #[cfg(target_arch = "x86_64")]
    /// Setup the model-specific registers (MSR) for this vCPU.
    fn set_msrs(&self, msrs: &[MsrEntry]) -> Result<usize>;
    /// Returns the vcpu's current "multiprocessing state".
    fn get_mp_state(&self) -> Result<MpState>;
    /// Sets the vcpu's current "multiprocessing state".
    fn set_mp_state(&self, mp_state: MpState) -> Result<()>;
    #[cfg(target_arch = "x86_64")]
    /// Let the guest know that it has been paused, which prevents from
    /// potential soft lockups when being resumed.
    fn notify_guest_clock_paused(&self) -> Result<()> {
        Ok(())
    }
    /// Sets debug registers to set hardware breakpoints and/or enable single
    /// step.
    #[cfg(not(target_arch = "riscv64"))]
    fn set_guest_debug(
        &self,
        _addrs: &[GuestAddress],
        _singlestep: bool,
    ) -> Result<()> {
        Err(HypervisorCpuError::SetDebugRegsUnimplemented)
    }
    /// Sets the type of CPU to be exposed to the guest and optional features.
    #[cfg(target_arch = "aarch64")]
    fn vcpu_init(&self, kvi: &VcpuInit) -> Result<()>;

    #[cfg(target_arch = "aarch64")]
    fn vcpu_finalize(&self, feature: i32) -> Result<()>;
    /// Sets pre-finalize registers (e.g. SVE VLS).
    /// Must be called after vcpu_init and before vcpu_finalize.
    #[cfg(target_arch = "aarch64")]
    fn set_pre_finalize_regs(&self, _regs: &[ExtendedReg]) -> Result<()> {
        Ok(())
    }
    /// Gets the features that have been finalized for a given CPU.
    #[cfg(target_arch = "aarch64")]
    fn vcpu_get_finalized_features(&self) -> i32;
    /// Sets processor features for a given CPU.
    #[cfg(target_arch = "aarch64")]
    fn vcpu_set_processor_features(
        &self,
        vm: &dyn crate::Vm,
        kvi: &mut VcpuInit,
        id: u32,
        nested: bool,
    ) -> Result<()>;
    /// Returns VcpuInit with default value set
    #[cfg(target_arch = "aarch64")]
    fn create_vcpu_init(&self) -> VcpuInit;
    /// Gets a list of the guest registers that are supported for the
    /// KVM_GET_ONE_REG/KVM_SET_ONE_REG calls.
    #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
    fn get_reg_list(&self, reg_list: &mut RegList) -> Result<()>;
    /// Gets the value of a system register
    #[cfg(target_arch = "aarch64")]
    fn get_sys_reg(&self, sys_reg: u32) -> Result<u64>;
    /// Gets the guest virtual counter (`CNTVCT_EL0`) via
    /// `KVM_REG_ARM_TIMER_CNT`.
    #[cfg(all(target_arch = "aarch64", feature = "kvm"))]
    fn get_cntvct(&self) -> Result<u64>;
    /// Sets the guest virtual counter (`CNTVCT_EL0`).
    #[cfg(all(target_arch = "aarch64", feature = "kvm"))]
    fn set_cntvct(&self, val: u64) -> Result<()>;
    /// Get the timebase frequency (timer frequency in Hz) on RISC-V 64-bit.
    /// This is the frequency at which the RISC-V `time` CSR increments.
    #[cfg(target_arch = "riscv64")]
    fn get_timebase_frequency(&self) -> Result<u64> {
        Ok(0)
    }
    /// Configure core registers for a given CPU.
    #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
    fn setup_regs(
        &self,
        cpu_id: u32,
        boot_ip: u64,
        fdt_start: u64,
        #[cfg(target_arch = "aarch64")] nested: bool,
    ) -> Result<()>;
    /// Check if the CPU supports PMU
    #[cfg(target_arch = "aarch64")]
    fn has_pmu_support(&self) -> bool;
    /// Initialize PMU
    #[cfg(target_arch = "aarch64")]
    fn init_pmu(&self, irq: u32) -> Result<()>;
    /// Retrieve the vCPU state.
    /// This function is necessary to snapshot the VM
    fn state(&self) -> Result<CpuState>;
    /// Set the vCPU state.
    /// This function is required when restoring the VM
    fn set_state(&self, state: &CpuState) -> Result<()>;
    /// Triggers the running of the current virtual CPU returning an exit
    /// reason.
    fn run(&mut self) -> result::Result<VmExit, HypervisorCpuError>;
    #[cfg(target_arch = "x86_64")]
    /// Translate guest virtual address to guest physical address
    fn translate_gva(&self, gva: u64, flags: u64) -> Result<(u64, u32)>;
    /// Set the "immediate_exit" state
    fn set_immediate_exit(&mut self, _exit: bool) {}
    #[cfg(target_arch = "x86_64")]
    /// Return the list of initial MSR entries for a VCPU
    fn boot_msr_entries(&self) -> Vec<MsrEntry>;

    #[cfg(target_arch = "x86_64")]
    /// Get the frequency of the TSC if available
    fn tsc_khz(&self) -> Result<Option<u32>> {
        Ok(None)
    }
    #[cfg(target_arch = "x86_64")]
    /// Set the frequency of the TSC if available
    fn set_tsc_khz(&self, _freq: u32) -> Result<()> {
        Ok(())
    }
    #[cfg(target_arch = "x86_64")]
    /// Read the vCPU's TSC offset, or `None` when the hypervisor does not
    /// expose it.
    fn tsc_offset(&self) -> Result<Option<u64>> {
        Ok(None)
    }
    #[cfg(target_arch = "x86_64")]
    /// Set the vCPU's TSC offset if available.
    fn set_tsc_offset(&self, _offset: u64) -> Result<()> {
        Ok(())
    }
    #[cfg(target_arch = "x86_64")]
    /// X86 specific call to retrieve cpuid leaf
    fn get_cpuid_values(
        &self,
        _function: u32,
        _index: u32,
        _xfem: u64,
        _xss: u64,
    ) -> Result<[u32; 4]> {
        unimplemented!()
    }
    #[cfg(feature = "sev_snp")]
    fn set_sev_control_register(&self, _vmsa_pfn: u64) -> Result<()> {
        unimplemented!()
    }
    #[cfg(feature = "sev_snp")]
    fn setup_sev_snp_regs(&self, _vmsa: SevVmsa, _nested: bool) -> Result<()> {
        unimplemented!()
    }

    /// Sets the value of GIC redistributor address
    #[cfg(target_arch = "aarch64")]
    fn set_gic_redistributor_addr(&self, _gicr_base_addr: u64) -> Result<()> {
        Ok(())
    }
    #[cfg(target_arch = "x86_64")]
    /// Trigger NMI interrupt
    fn nmi(&self) -> Result<()>;

    /// The type of the hypervisor backing this vCPU
    fn hypervisor_type(&self) -> HypervisorType;
}
