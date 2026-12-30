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

use std::any::Any;
use std::collections::HashMap;
#[cfg(feature = "sev_snp")]
use std::error::Error as StdError;
use std::fs;
use std::io;
#[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
use std::mem::offset_of;
#[cfg(feature = "sev_snp")]
use std::num;
use std::os::fd::FromRawFd;
use std::os::fd::OwnedFd;
use std::os::unix::io::AsRawFd;
#[cfg(feature = "sev_snp")]
use std::process;
use std::result;
use std::sync::Arc;
#[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
use std::sync::Mutex;
#[cfg(feature = "sev_snp")]
use std::sync::OnceLock;
use std::sync::RwLock;
#[cfg(target_arch = "x86_64")]
use std::sync::atomic::AtomicBool;
#[cfg(target_arch = "x86_64")]
use std::sync::atomic::Ordering;
#[cfg(target_arch = "aarch64")]
use std::time::SystemTime;
#[cfg(target_arch = "aarch64")]
use std::time::UNIX_EPOCH;

#[cfg(feature = "sev_snp")]
use igvm::snp_defs::SevSelector;
#[cfg(feature = "sev_snp")]
use igvm::snp_defs::SevVmsa;
use kvm_bindings::fam_wrappers::KvmIrqRouting;
use kvm_bindings::kvm_create_guest_memfd;
use kvm_ioctls::IoEventAddress as KvmIoEventAddress;
use kvm_ioctls::NoDatamatch;
use kvm_ioctls::VcpuFd;
use kvm_ioctls::VmFd;
#[cfg(feature = "sev_snp")]
use log::debug;
#[cfg(target_arch = "x86_64")]
use log::warn;
use vmm_sys_util::eventfd::EventFd;

#[cfg(target_arch = "aarch64")]
pub use crate::aarch64::ExtendedReg;
#[cfg(target_arch = "aarch64")]
pub use crate::aarch64::KVM_ARM64_SVE_VLS_REGID;
#[cfg(target_arch = "aarch64")]
pub use crate::aarch64::PRE_FINALIZE_IDS;
#[cfg(target_arch = "aarch64")]
pub use crate::aarch64::VcpuKvmState;
#[cfg(target_arch = "aarch64")]
pub use crate::aarch64::check_required_kvm_extensions;
#[cfg(target_arch = "aarch64")]
use crate::aarch64::gic::KvmGicV3Its;
#[cfg(target_arch = "aarch64")]
pub use crate::aarch64::is_sve_register;
#[cfg(target_arch = "aarch64")]
pub use crate::aarch64::is_system_register;
#[cfg(target_arch = "aarch64")]
pub use crate::aarch64::reg_size;
#[cfg(target_arch = "aarch64")]
use crate::arch::aarch64::gic::Vgic;
#[cfg(target_arch = "aarch64")]
use crate::arch::aarch64::gic::VgicConfig;
#[cfg(target_arch = "riscv64")]
use crate::arch::riscv64::aia::Vaia;
#[cfg(target_arch = "riscv64")]
use crate::arch::riscv64::aia::VaiaConfig;
#[cfg(target_arch = "aarch64")]
use crate::arm64_core_reg_id;
#[cfg(target_arch = "riscv64")]
pub use crate::riscv64::VcpuKvmState;
#[cfg(target_arch = "riscv64")]
pub use crate::riscv64::aia::AiaImsicsState as AiaState;
#[cfg(target_arch = "riscv64")]
use crate::riscv64::aia::KvmAiaImsics;
#[cfg(target_arch = "riscv64")]
pub use crate::riscv64::check_required_kvm_extensions;
#[cfg(target_arch = "riscv64")]
pub use crate::riscv64::is_non_core_register;
#[cfg(target_arch = "riscv64")]
use crate::riscv64_reg_id;
// x86_64 dependencies
#[cfg(target_arch = "x86_64")]
pub mod x86_64;
#[cfg(target_arch = "x86_64")]
use kvm_bindings::KVM_CAP_EXCEPTION_PAYLOAD;
#[cfg(target_arch = "x86_64")]
use kvm_bindings::KVM_CAP_HYPERV_SYNIC;
#[cfg(target_arch = "x86_64")]
use kvm_bindings::KVM_CAP_SPLIT_IRQCHIP;
#[cfg(target_arch = "x86_64")]
use kvm_bindings::KVM_CAP_X2APIC_API;
#[cfg(target_arch = "x86_64")]
use kvm_bindings::KVM_GUESTDBG_USE_HW_BP;
#[cfg(target_arch = "x86_64")]
use kvm_bindings::KVM_REG_GUEST_SSP;
#[cfg(target_arch = "x86_64")]
use kvm_bindings::KVM_X2APIC_API_DISABLE_BROADCAST_QUIRK;
#[cfg(target_arch = "x86_64")]
use kvm_bindings::KVM_X2APIC_API_USE_32BIT_IDS;
#[cfg(target_arch = "x86_64")]
use kvm_bindings::MsrList;
#[cfg(target_arch = "x86_64")]
use kvm_bindings::kvm_enable_cap;
#[cfg(target_arch = "x86_64")]
use kvm_bindings::kvm_msr_entry;
#[cfg(target_arch = "x86_64")]
use kvm_bindings::kvm_x86_reg_kvm;
#[cfg(target_arch = "x86_64")]
pub use x86_64::CpuId;
#[cfg(target_arch = "x86_64")]
pub use x86_64::ExtendedControlRegisters;
#[cfg(target_arch = "x86_64")]
pub use x86_64::MsrEntries;
#[cfg(target_arch = "x86_64")]
pub use x86_64::VcpuKvmState;
#[cfg(target_arch = "x86_64")]
use x86_64::check_required_kvm_extensions;
#[cfg(all(target_arch = "x86_64", feature = "sev_snp"))]
use x86_64::check_required_sev_snp_extensions;

#[cfg(target_arch = "x86_64")]
use crate::ClockData;
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
use crate::ClockRestoreMode;
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
use crate::ClockState;
use crate::CpuState;
#[cfg(all(target_arch = "x86_64", feature = "sev_snp"))]
use crate::CvmConfig;
use crate::HypervisorType;
use crate::HypervisorVmConfig;
use crate::InterruptSourceConfig;
use crate::IoEventAddress;
use crate::IrqRoutingEntry;
use crate::MpState;
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
use crate::SnapshotClockMode;
use crate::StandardRegisters;
use crate::VmOps;
#[cfg(target_arch = "x86_64")]
use crate::arch::x86::CpuIdEntry;
#[cfg(target_arch = "x86_64")]
use crate::arch::x86::FpuState;
#[cfg(target_arch = "x86_64")]
use crate::arch::x86::LapicState;
#[cfg(target_arch = "x86_64")]
use crate::arch::x86::MTRR_ENABLE;
#[cfg(target_arch = "x86_64")]
use crate::arch::x86::MTRR_MEM_TYPE_WB;
#[cfg(target_arch = "x86_64")]
use crate::arch::x86::MTRR_MSR_INDICES;
#[cfg(target_arch = "x86_64")]
use crate::arch::x86::MsrEntry;
#[cfg(target_arch = "x86_64")]
use crate::arch::x86::NUM_IOAPIC_PINS;
#[cfg(target_arch = "x86_64")]
use crate::arch::x86::SpecialRegisters;
#[cfg(target_arch = "x86_64")]
use crate::arch::x86::VcpuMsrConfigUpdate;
#[cfg(target_arch = "x86_64")]
use crate::arch::x86::XsaveState;
#[cfg(target_arch = "x86_64")]
use crate::arch::x86::msr_index;
use crate::cpu;
use crate::hypervisor;
use crate::vm;
// aarch64 dependencies
#[cfg(target_arch = "aarch64")]
pub mod aarch64;
// riscv64 dependencies
#[cfg(target_arch = "riscv64")]
pub mod riscv64;

pub use kvm_bindings::KVM_GUESTDBG_ENABLE;
pub use kvm_bindings::KVM_GUESTDBG_SINGLESTEP;
#[cfg(target_arch = "aarch64")]
use kvm_bindings::KVM_GUESTDBG_USE_HW;
pub use kvm_bindings::KVM_IRQ_ROUTING_IRQCHIP;
pub use kvm_bindings::KVM_IRQ_ROUTING_MSI;
pub use kvm_bindings::KVM_MEM_GUEST_MEMFD;
pub use kvm_bindings::KVM_MEM_LOG_DIRTY_PAGES;
pub use kvm_bindings::KVM_MEM_READONLY;
pub use kvm_bindings::KVM_MSI_VALID_DEVID;
#[cfg(target_arch = "aarch64")]
use kvm_bindings::KVM_REG_ARM_COPROC_MASK;
#[cfg(target_arch = "aarch64")]
use kvm_bindings::KVM_REG_ARM_CORE;
#[cfg(target_arch = "aarch64")]
use kvm_bindings::KVM_REG_ARM64;
#[cfg(target_arch = "aarch64")]
use kvm_bindings::KVM_REG_ARM64_SYSREG;
#[cfg(target_arch = "aarch64")]
use kvm_bindings::KVM_REG_ARM64_SYSREG_CRM_MASK;
#[cfg(target_arch = "aarch64")]
use kvm_bindings::KVM_REG_ARM64_SYSREG_CRM_SHIFT;
#[cfg(target_arch = "aarch64")]
use kvm_bindings::KVM_REG_ARM64_SYSREG_CRN_MASK;
#[cfg(target_arch = "aarch64")]
use kvm_bindings::KVM_REG_ARM64_SYSREG_CRN_SHIFT;
#[cfg(target_arch = "aarch64")]
use kvm_bindings::KVM_REG_ARM64_SYSREG_OP0_MASK;
#[cfg(target_arch = "aarch64")]
use kvm_bindings::KVM_REG_ARM64_SYSREG_OP0_SHIFT;
#[cfg(target_arch = "aarch64")]
use kvm_bindings::KVM_REG_ARM64_SYSREG_OP1_MASK;
#[cfg(target_arch = "aarch64")]
use kvm_bindings::KVM_REG_ARM64_SYSREG_OP1_SHIFT;
#[cfg(target_arch = "aarch64")]
use kvm_bindings::KVM_REG_ARM64_SYSREG_OP2_MASK;
#[cfg(target_arch = "riscv64")]
use kvm_bindings::KVM_REG_RISCV_CORE;
#[cfg(target_arch = "riscv64")]
use kvm_bindings::KVM_REG_RISCV_TIMER;
#[cfg(target_arch = "aarch64")]
use kvm_bindings::KVM_REG_SIZE_U32;
#[cfg(target_arch = "aarch64")]
use kvm_bindings::KVM_REG_SIZE_U64;
#[cfg(target_arch = "aarch64")]
use kvm_bindings::KVM_REG_SIZE_U128;
#[cfg(target_arch = "x86_64")]
use kvm_bindings::KVM_STATE_NESTED_FORMAT_SVM;
#[cfg(target_arch = "x86_64")]
use kvm_bindings::KVM_STATE_NESTED_FORMAT_VMX;
#[cfg(target_arch = "x86_64")]
use kvm_bindings::KVM_STATE_NESTED_GIF_SET;
#[cfg(target_arch = "x86_64")]
use kvm_bindings::KVM_X86_DEFAULT_VM;
#[cfg(target_arch = "x86_64")]
use kvm_bindings::Xsave as xsave2;
pub use kvm_bindings::kvm_clock_data;
pub use kvm_bindings::kvm_create_device;
pub use kvm_bindings::kvm_create_device as CreateDevice;
pub use kvm_bindings::kvm_device_attr as DeviceAttr;
pub use kvm_bindings::kvm_device_type_KVM_DEV_TYPE_VFIO;
pub use kvm_bindings::kvm_guest_debug;
pub use kvm_bindings::kvm_irq_routing;
pub use kvm_bindings::kvm_irq_routing_entry;
pub use kvm_bindings::kvm_mp_state;
#[cfg(target_arch = "x86_64")]
use kvm_bindings::kvm_nested_state;
#[cfg(target_arch = "aarch64")]
use kvm_bindings::kvm_regs;
#[cfg(target_arch = "riscv64")]
use kvm_bindings::kvm_riscv_core;
pub use kvm_bindings::kvm_run;
pub use kvm_bindings::kvm_userspace_memory_region2;
/// Export generically-named wrappers of kvm-bindings for Unix-based
/// platforms
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub use kvm_bindings::kvm_vcpu_events as VcpuEvents;
#[cfg(target_arch = "x86_64")]
use kvm_bindings::kvm_xsave2;
#[cfg(target_arch = "x86_64")]
use kvm_bindings::nested::KvmNestedStateBuffer;
#[cfg(target_arch = "aarch64")]
use kvm_bindings::user_pt_regs;
pub use kvm_bindings::{self};
pub use kvm_ioctls::Cap;
pub use kvm_ioctls::Kvm;
pub use kvm_ioctls::VcpuExit;
pub use kvm_ioctls::{self};
use log::error;
use thiserror::Error;
use vfio_ioctls::VfioDeviceFd;
#[cfg(target_arch = "x86_64")]
use vmm_sys_util::fam::FamStruct;
#[cfg(target_arch = "x86_64")]
use vmm_sys_util::fam::{self};
#[cfg(target_arch = "x86_64")]
use vmm_sys_util::ioctl::ioctl_with_ref;
#[cfg(target_arch = "x86_64")]
use vmm_sys_util::ioctl_io_nr;
#[cfg(target_arch = "x86_64")]
use vmm_sys_util::ioctl_iow_nr;

#[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
use crate::RegList;
#[cfg(target_arch = "aarch64")]
use crate::TimerState;
#[cfg(target_arch = "aarch64")]
use crate::arch::aarch64::get_cntfrq;
#[cfg(target_arch = "aarch64")]
use crate::arch::aarch64::regs;

// `KVM_REG_ARM_TIMER_CNT`, the timer-counter firmware register the kernel
// defines as `ARM64_SYS_REG(3, 3, 14, 3, 2)`. kvm-bindings exposes no constant
// for it, so build the id the way the kernel's `ARM64_SYS_REG` macro would. The
// kernel pins the EL0 virtual-timer reg encodings by value (CVAL/CNT were
// historically swapped), so CNT must be exactly op0=3, op1=3, crn=14, crm=3,
// op2=2.
#[cfg(target_arch = "aarch64")]
const KVM_REG_ARM_TIMER_CNT: u64 = KVM_REG_ARM64
    | KVM_REG_SIZE_U64
    | KVM_REG_ARM64_SYSREG as u64
    | ((3_u64 << KVM_REG_ARM64_SYSREG_OP0_SHIFT)
        & KVM_REG_ARM64_SYSREG_OP0_MASK as u64)
    | ((3_u64 << KVM_REG_ARM64_SYSREG_OP1_SHIFT)
        & KVM_REG_ARM64_SYSREG_OP1_MASK as u64)
    | ((14_u64 << KVM_REG_ARM64_SYSREG_CRN_SHIFT)
        & KVM_REG_ARM64_SYSREG_CRN_MASK as u64)
    | ((3_u64 << KVM_REG_ARM64_SYSREG_CRM_SHIFT)
        & KVM_REG_ARM64_SYSREG_CRM_MASK as u64)
    | (2_u64 & KVM_REG_ARM64_SYSREG_OP2_MASK as u64);

#[cfg(target_arch = "aarch64")]
const NANOS_PER_SECOND: u128 = 1_000_000_000;

#[cfg(target_arch = "aarch64")]
const KVM_CAP_ARM_EL2: u32 = 240;

#[cfg(target_arch = "x86_64")]
const INVALID_GPA: u64 = u64::MAX;

#[cfg(target_arch = "x86_64")]
ioctl_io_nr!(KVM_NMI, kvm_bindings::KVMIO, 0x9a);
// kvm-ioctls only exposes the vCPU device-attribute ioctls for aarch64.
#[cfg(target_arch = "x86_64")]
ioctl_iow_nr!(
    KVM_SET_DEVICE_ATTR,
    kvm_bindings::KVMIO,
    0xe1,
    kvm_bindings::kvm_device_attr
);
#[cfg(target_arch = "x86_64")]
ioctl_iow_nr!(
    KVM_GET_DEVICE_ATTR,
    kvm_bindings::KVMIO,
    0xe2,
    kvm_bindings::kvm_device_attr
);
#[cfg(target_arch = "x86_64")]
const SHSTK_ECX_BIT: u8 = 7; // CET shadow stack, CPUID leaf 7 subleaf 0 ECX

#[cfg(feature = "sev_snp")]
use igvm_defs::PAGE_SIZE_4K;
#[cfg(feature = "sev_snp")]
use kvm_bindings::KVM_MEMORY_ATTRIBUTE_PRIVATE;
#[cfg(feature = "sev_snp")]
use kvm_bindings::KVM_X86_SNP_VM;
#[cfg(feature = "sev_snp")]
use kvm_bindings::kvm_memory_attributes;
#[cfg(feature = "sev_snp")]
use kvm_bindings::kvm_segment as Segment;
use vm_memory::GuestAddress;
#[cfg(feature = "sev_snp")]
use x86_64::sev;

// https://docs.kernel.org/virt/kvm/x86/hypercalls.html#kvm-hc-map-gpa-range
#[cfg(feature = "sev_snp")]
const KVM_HC_MAP_GPA_RANGE: u64 = 12;
#[cfg(feature = "sev_snp")]
const KVM_HC_MAP_GPA_RANGE_MASK: u64 = 1 << KVM_HC_MAP_GPA_RANGE;

// Hardcoded GPA of a bootloader and VMSA page for KVM
// TODO: Derive these from the IGVM file's PageData/SnpVpContext directives
// instead of using fixed constants, to support arbitrary bootloader layouts.
pub const BOOTLOADER_START: GuestAddress = GuestAddress(0xffc0_0000);
pub const BOOTLOADER_SIZE: usize = 0x40_0000; // 4 MiB
pub const KVM_VMSA_PAGE_ADDRESS: GuestAddress = GuestAddress(0xffff_ffff_f000);
pub const KVM_VMSA_PAGE_SIZE: usize = 0x1000; // 4 KiB

#[cfg(feature = "sev_snp")]
#[bitfield_struct::bitfield(u32)]
#[derive(PartialEq, Eq)]
/// AMD VMCB segment attributes
/// linux/arch/x86/include/asm/svm.h
pub struct SegAccess {
    #[bits(4)]
    pub seg_type: u8,
    pub s_code_data: bool,
    #[bits(2)]
    pub priv_level: u8,
    pub present: bool,
    pub available: bool,
    pub l_64bit: bool,
    pub db_size_32: bool,
    pub granularity: bool,
    #[bits(20)]
    _reserved: u32,
}

#[cfg(feature = "sev_snp")]
fn make_segment(sev_selector: SevSelector) -> Segment {
    let flags = SegAccess::from_bits(sev_selector.attrib.into());
    Segment {
        base: sev_selector.base,
        limit: sev_selector.limit,
        selector: sev_selector.selector,
        type_: flags.seg_type(),
        s: flags.s_code_data() as u8,
        dpl: flags.priv_level(),
        present: flags.present() as u8,
        avl: flags.available() as u8,
        db: flags.db_size_32() as u8,
        g: flags.granularity() as u8,
        l: flags.l_64bit() as u8,
        unusable: 0,
        ..Default::default()
    }
}

impl From<kvm_mp_state> for MpState {
    fn from(s: kvm_mp_state) -> Self {
        MpState::Kvm(s)
    }
}

impl From<MpState> for kvm_mp_state {
    fn from(ms: MpState) -> Self {
        match ms {
            MpState::Kvm(s) => s,
            /* Needed in case other hypervisors are enabled */
            #[allow(unreachable_patterns)]
            #[expect(clippy::panic, reason = "mixed hypervisor backends")]
            _ => panic!("CpuState is not valid"),
        }
    }
}

impl From<kvm_ioctls::IoEventAddress> for IoEventAddress {
    fn from(a: kvm_ioctls::IoEventAddress) -> Self {
        match a {
            kvm_ioctls::IoEventAddress::Pio(x) => Self::Pio(x),
            kvm_ioctls::IoEventAddress::Mmio(x) => Self::Mmio(x),
        }
    }
}

impl From<IoEventAddress> for kvm_ioctls::IoEventAddress {
    fn from(a: IoEventAddress) -> Self {
        match a {
            IoEventAddress::Pio(x) => Self::Pio(x),
            IoEventAddress::Mmio(x) => Self::Mmio(x),
        }
    }
}

impl From<VcpuKvmState> for CpuState {
    fn from(s: VcpuKvmState) -> Self {
        CpuState::Kvm(s)
    }
}

impl From<CpuState> for VcpuKvmState {
    fn from(s: CpuState) -> Self {
        match s {
            CpuState::Kvm(s) => s,
            /* Needed in case other hypervisors are enabled */
            #[allow(unreachable_patterns)]
            #[expect(clippy::panic, reason = "mixed hypervisor backends")]
            _ => panic!("CpuState is not valid"),
        }
    }
}

#[cfg(target_arch = "x86_64")]
impl From<kvm_clock_data> for ClockData {
    fn from(d: kvm_clock_data) -> Self {
        ClockData::Kvm(d)
    }
}

#[cfg(target_arch = "x86_64")]
impl From<ClockData> for kvm_clock_data {
    fn from(ms: ClockData) -> Self {
        match ms {
            ClockData::Kvm(s) => s,
            /* Needed in case other hypervisors are enabled */
            #[allow(unreachable_patterns)]
            #[expect(clippy::panic, reason = "mixed hypervisor backends")]
            _ => panic!("CpuState is not valid"),
        }
    }
}

impl From<kvm_bindings::kvm_one_reg> for crate::Register {
    fn from(s: kvm_bindings::kvm_one_reg) -> Self {
        crate::Register::Kvm(s)
    }
}

impl From<crate::Register> for kvm_bindings::kvm_one_reg {
    fn from(e: crate::Register) -> Self {
        match e {
            crate::Register::Kvm(e) => e,
            /* Needed in case other hypervisors are enabled */
            #[allow(unreachable_patterns)]
            #[expect(clippy::panic, reason = "mixed hypervisor backends")]
            _ => panic!("Register is not valid"),
        }
    }
}

#[cfg(target_arch = "aarch64")]
impl From<kvm_bindings::kvm_vcpu_init> for crate::VcpuInit {
    fn from(s: kvm_bindings::kvm_vcpu_init) -> Self {
        crate::VcpuInit::Kvm(s)
    }
}

#[cfg(target_arch = "aarch64")]
impl From<crate::VcpuInit> for kvm_bindings::kvm_vcpu_init {
    fn from(e: crate::VcpuInit) -> Self {
        match e {
            crate::VcpuInit::Kvm(e) => e,
            /* Needed in case other hypervisors are enabled */
            #[allow(unreachable_patterns)]
            #[expect(clippy::panic, reason = "mixed hypervisor backends")]
            _ => panic!("VcpuInit is not valid"),
        }
    }
}

#[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
impl From<kvm_bindings::RegList> for crate::RegList {
    fn from(s: kvm_bindings::RegList) -> Self {
        crate::RegList::Kvm(s)
    }
}

#[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
impl From<crate::RegList> for kvm_bindings::RegList {
    fn from(e: crate::RegList) -> Self {
        match e {
            crate::RegList::Kvm(e) => e,
            /* Needed in case other hypervisors are enabled */
            #[allow(unreachable_patterns)]
            #[expect(clippy::panic, reason = "mixed hypervisor backends")]
            _ => panic!("RegList is not valid"),
        }
    }
}

#[cfg(not(target_arch = "riscv64"))]
impl From<kvm_bindings::kvm_regs> for crate::StandardRegisters {
    fn from(s: kvm_bindings::kvm_regs) -> Self {
        crate::StandardRegisters::Kvm(s)
    }
}

#[cfg(not(target_arch = "riscv64"))]
impl From<crate::StandardRegisters> for kvm_bindings::kvm_regs {
    fn from(e: crate::StandardRegisters) -> Self {
        match e {
            crate::StandardRegisters::Kvm(e) => e,
            /* Needed in case other hypervisors are enabled */
            #[allow(unreachable_patterns)]
            #[expect(clippy::panic, reason = "mixed hypervisor backends")]
            _ => panic!("StandardRegisters are not valid"),
        }
    }
}

#[cfg(target_arch = "riscv64")]
impl From<kvm_bindings::kvm_riscv_core> for crate::StandardRegisters {
    fn from(s: kvm_bindings::kvm_riscv_core) -> Self {
        crate::StandardRegisters::Kvm(s)
    }
}

#[cfg(target_arch = "riscv64")]
impl From<crate::StandardRegisters> for kvm_bindings::kvm_riscv_core {
    fn from(e: crate::StandardRegisters) -> Self {
        match e {
            crate::StandardRegisters::Kvm(e) => e,
            /* Needed in case other hypervisors are enabled */
            #[allow(unreachable_patterns)]
            #[expect(clippy::panic, reason = "mixed hypervisor backends")]
            _ => panic!("StandardRegisters are not valid"),
        }
    }
}

impl From<kvm_irq_routing_entry> for IrqRoutingEntry {
    fn from(s: kvm_irq_routing_entry) -> Self {
        IrqRoutingEntry::Kvm(s)
    }
}

impl From<IrqRoutingEntry> for kvm_irq_routing_entry {
    fn from(e: IrqRoutingEntry) -> Self {
        match e {
            IrqRoutingEntry::Kvm(e) => e,
            /* Needed in case other hypervisors are enabled */
            #[allow(unreachable_patterns)]
            #[expect(clippy::panic, reason = "mixed hypervisor backends")]
            _ => panic!("IrqRoutingEntry is not valid"),
        }
    }
}

struct KvmMemorySlot {
    #[cfg_attr(not(feature = "sev_snp"), expect(dead_code))]
    guest_memfd: OwnedFd,
    #[cfg_attr(not(feature = "sev_snp"), expect(dead_code))]
    guest_phys_addr: u64,
    #[cfg_attr(not(feature = "sev_snp"), expect(dead_code))]
    memory_size: u64,
    #[cfg_attr(not(feature = "sev_snp"), expect(dead_code))]
    userspace_addr: u64,
}

fn device_type_name(device_type: u32) -> &'static str {
    match device_type {
        kvm_bindings::kvm_device_type_KVM_DEV_TYPE_VFIO => "VFIO",
        kvm_bindings::kvm_device_type_KVM_DEV_TYPE_ARM_VGIC_V3 => "GICv3",
        kvm_bindings::kvm_device_type_KVM_DEV_TYPE_ARM_VGIC_ITS => "GIC ITS",
        kvm_bindings::kvm_device_type_KVM_DEV_TYPE_RISCV_AIA => "AIA",
        _ => "unknown",
    }
}

/// Wrapper over KVM VM ioctls.
pub struct KvmVm {
    fd: Arc<VmFd>,
    #[cfg(target_arch = "x86_64")]
    msrs: Vec<MsrEntry>,
    #[cfg(feature = "sev_snp")]
    sev_fd: Option<x86_64::sev::SevFd>,
    #[cfg(feature = "sev_snp")]
    snp_guest_policy: OnceLock<u64>,
    memory_slots: Option<Arc<RwLock<HashMap<u32, KvmMemorySlot>>>>,
    #[cfg(feature = "sev_snp")]
    memory_conversion_handler:
        Arc<OnceLock<Arc<dyn vm::MemoryConversionHandler>>>,
}

impl KvmVm {
    // SAFETY: The arguments must identify a live slot registered for dirty
    // logging.
    unsafe fn set_dirty_log_region(
        &self,
        slot: u32,
        base_gpa: u64,
        memory_size: u64,
        userspace_addr: *mut u8,
        enable: bool,
    ) -> Result<(), kvm_ioctls::Error> {
        // Logging is only supported for writable slots without a guest_memfd.
        let region = kvm_userspace_memory_region2 {
            slot,
            guest_phys_addr: base_gpa,
            memory_size,
            userspace_addr: userspace_addr as u64,
            flags: if enable { KVM_MEM_LOG_DIRTY_PAGES } else { 0 },
            ..Default::default()
        };
        // SAFETY: The caller supplies the existing slot and keeps its mapping
        // alive.
        unsafe { self.fd.set_user_memory_region2(region) }
    }

    /// Creates an emulated device in the kernel.
    ///
    /// See the documentation for `KVM_CREATE_DEVICE`.
    fn create_device(
        &self,
        device: &mut CreateDevice,
    ) -> vm::Result<vfio_ioctls::VfioDeviceFd> {
        let device_fd = self.fd.create_device(device).map_err(|e| {
            vm::HypervisorVmError::CreateDevice {
                name: device_type_name(device.type_),
                device_type: device.type_,
                source: e.into(),
            }
        })?;
        Ok(VfioDeviceFd::new_from_kvm(device_fd))
    }
    /// Checks if a particular `Cap` is available.
    pub fn check_extension(&self, c: Cap) -> bool {
        self.fd.check_extension(c)
    }

    #[cfg(target_arch = "x86_64")]
    /// Translates the MSI extended destination ID bits according to the logic
    /// found in the Linux kernel's KVM MSI handling in
    /// kvm_msi_to_lapic_irq()/x86_msi_msg_get_destid(): https://github.com/torvalds/linux/blob/3957a5720157264dcc41415fbec7c51c4000fc2d/arch/x86/kvm/irq.c#L266
    /// https://github.com/torvalds/linux/blob/3957a5720157264dcc41415fbec7c51c4000fc2d/arch/x86/kernel/apic/apic.c#L2306
    ///
    /// This function moves bits [11, 5] from `address_lo` to bits [46, 40] in
    /// the combined 64-bit address, but only if the Remappable Format (RF)
    /// bit (bit 4) in `address_lo` is not set and `address_hi` is zero.
    ///
    /// The function is roughly equivalent to `uint64_t
    /// kvm_swizzle_msi_ext_dest_id(uint64_t address)` in qemu/target/i386/
    /// kvm/kvm.c: https://github.com/qemu/qemu/blob/88f72048d2f5835a1b9eaba690c7861393aef283/target/i386/kvm/kvm.c#L6258
    fn translate_msi_ext_dest_id(
        mut address_lo: u32,
        mut address_hi: u32,
    ) -> (u32, u32) {
        // Mask for extracting the RF (Remappable Format) bit from address_lo.
        // In the MSI specification, this is bit 4. See
        // VT-d spec section "Interrupt Requests in Remappable Format"
        const REMAPPABLE_FORMAT_BIT_MASK: u32 = 0x10;
        let remappable_format_bit_is_set =
            (address_lo & REMAPPABLE_FORMAT_BIT_MASK) != 0;

        // Only perform the bit swizzling if the RF bit is unset and the upper
        // 32 bits of the address are all zero. This identifies the legacy
        // format.
        if address_hi == 0 && !remappable_format_bit_is_set {
            // "Move" the bits [11,5] to bits [46,40]. This is a shift of 35
            // bits, but since address is already split up into lo
            // and hi, it's only a shift of 3 (35 - 32) within hi.
            // "Move" via getting the bits via mask, zeroing out that range, and
            // then ORing them back in at the correct location. The
            // destination was already checked to be all zeroes.
            const EXT_ID_MASK: u32 = 0xfe0;
            const EXT_ID_SHIFT: u32 = 3;
            let ext_id = address_lo & EXT_ID_MASK;
            address_lo &= !EXT_ID_MASK;
            address_hi |= ext_id << EXT_ID_SHIFT;
        }

        (address_lo, address_hi)
    }

    #[cfg(not(target_arch = "x86_64"))]
    fn translate_msi_ext_dest_id(
        address_lo: u32,
        address_hi: u32,
    ) -> (u32, u32) {
        (address_lo, address_hi)
    }
}

/// Implementation of Vm trait for KVM
///
/// # Examples
///
/// ```
/// # use hypervisor::kvm::KvmHypervisor;
/// # use hypervisor::HypervisorVmConfig;
/// # use std::sync::Arc;
/// let kvm = KvmHypervisor::new().unwrap();
/// let hypervisor = Arc::new(kvm);
/// let vm = hypervisor.create_vm(HypervisorVmConfig::default()).expect("new VM fd creation failed");
/// ```
impl vm::Vm for KvmVm {
    #[cfg(feature = "sev_snp")]
    fn register_memory_conversion_handler(
        &self,
        handler: Arc<dyn vm::MemoryConversionHandler>,
    ) {
        self.memory_conversion_handler
            .set(handler)
            .ok()
            .expect("Memory conversion handler already registered");
    }

    #[cfg(feature = "sev_snp")]
    fn sev_snp_init(
        &self,
        guest_policy: igvm_defs::SnpPolicy,
    ) -> vm::Result<()> {
        self.sev_fd
            .as_ref()
            .unwrap()
            .launch_start(&self.fd, guest_policy)
            .map_err(|e| vm::HypervisorVmError::InitializeSevSnp(e.into()))?;
        self.snp_guest_policy
            .set(guest_policy.into_bits())
            .expect("sev_snp_init called more than once");
        Ok(())
    }

    #[cfg(feature = "sev_snp")]
    fn import_isolated_pages(
        &self,
        page_type: u32,
        page_size: u32,
        // host page frame numbers
        pfns: &[u64],
        uaddrs: &[u64],
    ) -> vm::Result<()> {
        if pfns.is_empty() {
            return Ok(());
        }
        assert_eq!(pfns.len(), uaddrs.len());
        for i in 0..pfns.len() {
            self.fd
                .set_memory_attributes(kvm_memory_attributes {
                    address: pfns[i] << sev::GPA_METADATA_SHIFT_OFFSET,
                    size: page_size as u64,
                    attributes: kvm_bindings::KVM_MEMORY_ATTRIBUTE_PRIVATE
                        as u64,
                    // Flags must be zero o/w error (flags aren't being used
                    // here yet)
                    flags: 0,
                })
                .map_err(|e| {
                    vm::HypervisorVmError::ImportIsolatedPages(e.into())
                })?;
            self.sev_fd
                .as_ref()
                .unwrap()
                .launch_update(
                    &self.fd,
                    uaddrs[i],
                    page_size as u64,
                    pfns[i],
                    page_type,
                )
                .map_err(|e| {
                    vm::HypervisorVmError::ImportIsolatedPages(e.into())
                })?;
        }

        Ok(())
    }

    #[cfg(feature = "sev_snp")]
    fn complete_isolated_import(
        &self,
        snp_id_block: igvm_defs::IGVM_VHS_SNP_ID_BLOCK,
        host_data: [u8; 32],
        id_block_enabled: u8,
        auth_key_enabled: u8,
    ) -> vm::Result<()> {
        let guest_policy = *self
            .snp_guest_policy
            .get()
            .expect("complete_isolated_import called before sev_snp_init");
        self.sev_fd
            .as_ref()
            .unwrap()
            .launch_finish(
                &self.fd,
                &snp_id_block,
                host_data,
                id_block_enabled,
                auth_key_enabled,
                guest_policy,
            )
            .map_err(|e| {
                vm::HypervisorVmError::CompleteIsolatedImport(e.into())
            })
    }

    #[cfg(target_arch = "x86_64")]
    /// Sets the address of the one-page region in the VM's address space.
    fn set_identity_map_address(&self, address: u64) -> vm::Result<()> {
        self.fd
            .set_identity_map_address(address)
            .map_err(|e| vm::HypervisorVmError::SetIdentityMapAddress(e.into()))
    }

    #[cfg(target_arch = "x86_64")]
    /// Sets the address of the three-page region in the VM's address space.
    fn set_tss_address(&self, offset: usize) -> vm::Result<()> {
        self.fd
            .set_tss_address(offset)
            .map_err(|e| vm::HypervisorVmError::SetTssAddress(e.into()))
    }

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    /// Creates an in-kernel interrupt controller.
    fn create_irq_chip(&self) -> vm::Result<()> {
        self.fd
            .create_irq_chip()
            .map_err(|e| vm::HypervisorVmError::CreateIrq(e.into()))
    }

    /// Registers an event that will, when signaled, trigger the `gsi` IRQ.
    fn register_irqfd(&self, fd: &EventFd, gsi: u32) -> vm::Result<()> {
        self.fd.register_irqfd(fd, gsi).map_err(|e| {
            vm::HypervisorVmError::RegisterIrqFd {
                gsi,
                source: e.into(),
            }
        })
    }

    /// Unregisters an event that will, when signaled, trigger the `gsi` IRQ.
    fn unregister_irqfd(&self, fd: &EventFd, gsi: u32) -> vm::Result<()> {
        self.fd.unregister_irqfd(fd, gsi).map_err(|e| {
            vm::HypervisorVmError::UnregisterIrqFd {
                gsi,
                source: e.into(),
            }
        })
    }

    /// Creates a VcpuFd object from a vcpu RawFd.
    fn create_vcpu(
        &self,
        id: u32,
        vm_ops: Option<Arc<dyn VmOps>>,
        #[cfg(target_arch = "x86_64")] msr_config_update: Option<
            VcpuMsrConfigUpdate,
        >,
    ) -> vm::Result<Box<dyn cpu::Vcpu>> {
        let fd = self.fd.create_vcpu(id as u64).map_err(|e| {
            vm::HypervisorVmError::CreateVcpu {
                id,
                source: e.into(),
            }
        })?;

        #[cfg(all(target_arch = "x86_64", feature = "sev_snp"))]
        if self.sev_fd.is_some() && id != 0 {
            // SEV-SNP APs must start HALTED to support onlining and hotplug.
            fd.set_mp_state(kvm_bindings::kvm_mp_state {
                mp_state: kvm_bindings::KVM_MP_STATE_HALTED,
            })
            .map_err(|e| vm::HypervisorVmError::CreateVcpu {
                id,
                source: e.into(),
            })?;
        }

        #[cfg(target_arch = "riscv64")]
        {
            // KVM defaults sstateen0 to zero for new RISC-V vCPUs. When AIA is
            // exposed, Linux accesses supervisor AIA CSRs during IMSIC init;
            // leave all state enabled so those CSR accesses do not trap as
            // illegal instructions in the guest.
            let sstateen0 = u64::MAX;
            let sstateen0_id = kvm_bindings::KVM_REG_RISCV as u64
                | u64::from(kvm_bindings::KVM_REG_SIZE_U64)
                | u64::from(kvm_bindings::KVM_REG_RISCV_CSR)
                | u64::from(kvm_bindings::KVM_REG_RISCV_CSR_SMSTATEEN);
            fd.set_one_reg(sstateen0_id, &sstateen0.to_le_bytes())
                .map_err(|e| vm::HypervisorVmError::CreateVcpu {
                    id,
                    source: KvmError::EnableSstateen0(e).into(),
                })?;
        }

        #[cfg(target_arch = "x86_64")]
        let (feature_msrs, msrs) = msr_config_update.map_or_else(
            || (Vec::new(), self.msrs.clone()),
            |update| {
                (
                    update.feature_msrs,
                    update
                        .snapshottable_msr_indices
                        .into_iter()
                        .map(|index| MsrEntry { index, data: 0 })
                        .collect(),
                )
            },
        );

        #[cfg(target_arch = "x86_64")]
        // Safety: `xsave_size` will not change after vcpu creation because:
        // 1. `xsave_size` depends on cpuid
        // 2. The only factor that affects cpuid is xsave permission, obtained
        //    via
        // `ARCH_GET_XCOMP_GUEST_PERM`
        // 3. This permission is already acquired before vcpu creation
        // Therefore, cpuid remains unchanged after vcpu creation, and so does
        // `xsave_size`.
        //
        // First vCPU allocation locks the permissions of
        // `ARCH_GET_XCOMP_GUEST_PERM`.
        let xsave_size = {
            let size = self.fd.check_extension_int(Cap::Xsave2);
            if size < 0 {
                return Err(vm::HypervisorVmError::CheckXsave2(
                    io::Error::last_os_error().into(),
                ));
            }
            let min_size = size_of::<kvm_bindings::kvm_xsave>() as i32;
            if size < min_size {
                return Err(vm::HypervisorVmError::CreateVcpu {
                    id,
                    source: KvmError::Xsave2SizeTooSmall { size, min_size }
                        .into(),
                });
            }
            size
        };
        let vcpu = KvmVcpu {
            fd,
            #[cfg(target_arch = "x86_64")]
            msrs,
            #[cfg(target_arch = "x86_64")]
            feature_msrs,
            vm_ops,
            #[cfg(target_arch = "x86_64")]
            hyperv_synic: AtomicBool::new(false),
            #[cfg(target_arch = "x86_64")]
            xsave_size,
            #[cfg(target_arch = "x86_64")]
            has_xcrs: self.check_extension(Cap::Xcrs),
            #[cfg(target_arch = "x86_64")]
            vm_fd: Arc::clone(&self.fd),
            #[cfg(feature = "sev_snp")]
            memory_slots: self.memory_slots.clone(),
            #[cfg(feature = "sev_snp")]
            memory_conversion_handler: Arc::clone(
                &self.memory_conversion_handler,
            ),
        };
        Ok(Box::new(vcpu))
    }

    #[cfg(target_arch = "aarch64")]
    /// Creates a virtual GIC device.
    fn create_vgic(
        &self,
        config: &VgicConfig,
    ) -> vm::Result<Arc<Mutex<dyn Vgic>>> {
        let gic_device = KvmGicV3Its::new(self, config)
            .map_err(|e| vm::HypervisorVmError::CreateVgic(e.into()))?;
        Ok(Arc::new(Mutex::new(gic_device)))
    }

    #[cfg(target_arch = "riscv64")]
    /// Creates a virtual AIA device.
    fn create_vaia(
        &self,
        config: &VaiaConfig,
    ) -> vm::Result<Arc<Mutex<dyn Vaia>>> {
        let aia_device = KvmAiaImsics::new(self, config)
            .map_err(|e| vm::HypervisorVmError::CreateVaia(e.into()))?;
        Ok(Arc::new(Mutex::new(aia_device)))
    }

    /// Registers an event to be signaled whenever a certain address is written
    /// to.
    fn register_ioevent(
        &self,
        fd: &EventFd,
        addr: &IoEventAddress,
        datamatch: Option<vm::DataMatch>,
    ) -> vm::Result<()> {
        if let Some(dm) = datamatch {
            match dm {
                vm::DataMatch::DataMatch32(kvm_dm32) => self
                    .fd
                    .register_ioevent(
                        fd,
                        &KvmIoEventAddress::from(*addr),
                        kvm_dm32,
                    )
                    .map_err(|e| vm::HypervisorVmError::RegisterIoEvent {
                        addr: *addr,
                        source: e.into(),
                    }),
                vm::DataMatch::DataMatch64(kvm_dm64) => self
                    .fd
                    .register_ioevent(
                        fd,
                        &KvmIoEventAddress::from(*addr),
                        kvm_dm64,
                    )
                    .map_err(|e| vm::HypervisorVmError::RegisterIoEvent {
                        addr: *addr,
                        source: e.into(),
                    }),
            }
        } else {
            self.fd
                .register_ioevent(
                    fd,
                    &KvmIoEventAddress::from(*addr),
                    NoDatamatch,
                )
                .map_err(|e| vm::HypervisorVmError::RegisterIoEvent {
                    addr: *addr,
                    source: e.into(),
                })
        }
    }

    /// Unregisters an event from a certain address it has been previously
    /// registered to.
    fn unregister_ioevent(
        &self,
        fd: &EventFd,
        addr: &IoEventAddress,
    ) -> vm::Result<()> {
        self.fd
            .unregister_ioevent(
                fd,
                &KvmIoEventAddress::from(*addr),
                NoDatamatch,
            )
            .map_err(|e| vm::HypervisorVmError::UnregisterIoEvent {
                addr: *addr,
                source: e.into(),
            })
    }

    /// Constructs a routing entry
    fn make_routing_entry(
        &self,
        gsi: u32,
        config: &InterruptSourceConfig,
    ) -> IrqRoutingEntry {
        match &config {
            InterruptSourceConfig::MsiIrq(cfg) => {
                let mut kvm_route = kvm_irq_routing_entry {
                    gsi,
                    type_: KVM_IRQ_ROUTING_MSI,
                    ..Default::default()
                };

                let (address_lo, address_hi) = Self::translate_msi_ext_dest_id(
                    cfg.low_addr,
                    cfg.high_addr,
                );

                kvm_route.u.msi.address_lo = address_lo;
                kvm_route.u.msi.address_hi = address_hi;

                kvm_route.u.msi.data = cfg.data;

                if self.check_extension(Cap::MsiDevid) {
                    // On AArch64, there is limitation on the range of the
                    // 'devid', it cannot be greater than
                    // 65536 (the max of u16).
                    //
                    // BDF cannot be used directly, because 'segment' is in high
                    // 16 bits. The layout of the u32 BDF is:
                    // |---- 16 bits ----|-- 8 bits --|-- 5 bits --|-- 3 bits --|
                    // |      segment    |     bus    |   device   |  function  |
                    //
                    // Now that we support 1 bus only in a segment, we can build
                    // a 'devid' by replacing the 'bus' bits
                    // with the low 8 bits of
                    // 'segment' data.
                    // This way we can resolve the range checking problem and
                    // give different `devid` to all the
                    // devices. Limitation is that at
                    // most 256 segments can be supported.
                    //
                    let modified_devid =
                        ((cfg.devid & 0x00ff_0000) >> 8) | cfg.devid & 0xff;

                    kvm_route.flags = KVM_MSI_VALID_DEVID;
                    kvm_route.u.msi.__bindgen_anon_1.devid = modified_devid;
                }
                kvm_route.into()
            }
            InterruptSourceConfig::LegacyIrq(cfg) => {
                let mut kvm_route = kvm_irq_routing_entry {
                    gsi,
                    type_: KVM_IRQ_ROUTING_IRQCHIP,
                    ..Default::default()
                };
                kvm_route.u.irqchip.irqchip = cfg.irqchip;
                kvm_route.u.irqchip.pin = cfg.pin;

                kvm_route.into()
            }
        }
    }

    /// Sets the GSI routing table entries, overwriting any previously set
    /// entries, as per the `KVM_SET_GSI_ROUTING` ioctl.
    fn set_gsi_routing(&self, entries: &[IrqRoutingEntry]) -> vm::Result<()> {
        let entries: Vec<kvm_irq_routing_entry> = entries
            .iter()
            .map(|entry| match entry {
                IrqRoutingEntry::Kvm(e) => *e,
                #[allow(unreachable_patterns)]
                #[expect(clippy::panic, reason = "mixed hypervisor backends")]
                _ => panic!("IrqRoutingEntry type is wrong"),
            })
            .collect();

        let irq_routing = KvmIrqRouting::from_entries(&entries).unwrap();

        self.fd
            .set_gsi_routing(&irq_routing)
            .map_err(|e| vm::HypervisorVmError::SetGsiRouting(e.into()))
    }

    /// Creates a guest physical memory region.
    ///
    /// # Safety
    ///
    /// `userspace_addr` must point to `memory_size` bytes of memory
    /// that will stay mapped until a successful call to
    /// `remove_user_memory_region().`  Freeing them with `munmap()`
    /// before then will cause undefined guest behavior but at least
    /// should not cause undefined behavior in the host.  In theory,
    /// at least.
    unsafe fn create_user_memory_region(
        &self,
        slot: u32,
        guest_phys_addr: u64,
        memory_size: usize,
        userspace_addr: *mut u8,
        readonly: bool,
        log_dirty_pages: bool,
        visibility: vm::MemoryVisibility,
    ) -> vm::Result<()> {
        let mut flags = 0;
        if readonly {
            flags |= KVM_MEM_READONLY;
        }
        const _: () = assert!(size_of::<usize>() <= size_of::<u64>());

        // Create a per-region guest_memfd when supported.
        // Each region gets its own fd sized exactly to memory_size
        let guest_memfd = if self
            .memory_slots
            .as_ref()
            .filter(|_| visibility == vm::MemoryVisibility::Private)
            .is_some()
        {
            if log_dirty_pages {
                return Err(vm::HypervisorVmError::DirtyLogWithPrivateMemory {
                    slot,
                });
            }
            flags |= KVM_MEM_GUEST_MEMFD;
            // SAFETY: Safe because guest regions are guaranteed not to overlap.
            let fd = unsafe {
                OwnedFd::from_raw_fd(
                    self.fd
                        .create_guest_memfd(kvm_create_guest_memfd {
                            size: memory_size as u64,
                            ..Default::default()
                        })
                        .map_err(|e| {
                            vm::HypervisorVmError::CreateUserMemory {
                                slot,
                                guest_phys_addr,
                                size: memory_size as u64,
                                source: e.into(),
                            }
                        })?,
                )
            };
            Some(fd)
        } else {
            None
        };

        let region = kvm_userspace_memory_region2 {
            slot,
            flags,
            guest_phys_addr,
            memory_size: memory_size as u64,
            userspace_addr: userspace_addr as usize as u64,
            guest_memfd: guest_memfd
                .as_ref()
                .map_or(0, |fd| fd.as_raw_fd() as u32),
            // Each guest_memfd is per-region and sized to memory_size,
            // so the region's data always starts at offset 0.
            guest_memfd_offset: 0,
            ..Default::default()
        };
        if log_dirty_pages && (region.flags & KVM_MEM_READONLY) != 0 {
            return Err(vm::HypervisorVmError::DirtyLogWithReadOnlyMemory {
                slot,
            });
        }

        // SAFETY: Safe because guest regions are guaranteed not to overlap.
        unsafe {
            self.fd.set_user_memory_region2(region).map_err(|e| {
                vm::HypervisorVmError::CreateUserMemory {
                    slot,
                    guest_phys_addr,
                    size: memory_size as u64,
                    source: e.into(),
                }
            })?;
        }

        #[cfg(feature = "sev_snp")]
        if visibility == vm::MemoryVisibility::Private
            && self.memory_slots.is_some()
            && let Err(e) =
                self.fd.set_memory_attributes(kvm_memory_attributes {
                    address: region.guest_phys_addr,
                    size: region.memory_size,
                    attributes: KVM_MEMORY_ATTRIBUTE_PRIVATE as u64,
                    flags: 0,
                })
        {
            let removed = kvm_userspace_memory_region2 {
                memory_size: 0,
                ..region
            };
            // SAFETY: the region was installed above and its backing is still
            // alive.
            if let Err(rollback) =
                unsafe { self.fd.set_user_memory_region2(removed) }
            {
                error!(
                    "FATAL: Failed to roll back memory slot {slot}: {rollback}"
                );
                process::exit(1);
            }
            return Err(vm::HypervisorVmError::CreateUserMemory {
                slot,
                guest_phys_addr,
                size: memory_size as u64,
                source: e.into(),
            });
        }
        if let Some(fd) = guest_memfd {
            self.memory_slots.as_ref().unwrap().write().unwrap().insert(
                slot,
                KvmMemorySlot {
                    guest_memfd: fd,
                    guest_phys_addr,
                    memory_size: memory_size as u64,
                    userspace_addr: userspace_addr as usize as u64,
                },
            );
        }

        Ok(())
    }

    /// Removes a guest physical memory region.
    ///
    /// # Safety
    ///
    /// `userspace_addr` must point to `memory_size` bytes of memory,
    /// and `add_user_memory_region()` must have been successfully called.
    unsafe fn remove_user_memory_region(
        &self,
        slot: u32,
        guest_phys_addr: u64,
        memory_size: usize,
        userspace_addr: *mut u8,
        _readonly: bool,
    ) -> vm::Result<()> {
        const _: () = assert!(size_of::<usize>() <= size_of::<u64>());

        let mut region = kvm_userspace_memory_region2 {
            slot,
            guest_phys_addr,
            memory_size: memory_size as u64,
            userspace_addr: userspace_addr as usize as u64,
            flags: 0,
            ..Default::default()
        };

        // Setting the size to 0 means "remove"
        region.memory_size = 0;
        // SAFETY: Safe because guest regions are guaranteed not to overlap.
        unsafe {
            self.fd.set_user_memory_region2(region).map_err(|e| {
                vm::HypervisorVmError::RemoveUserMemory {
                    slot,
                    guest_phys_addr,
                    size: memory_size as u64,
                    source: e.into(),
                }
            })?;
        }

        // Close the per-region guest_memfd if one was created for this slot
        if let Some(slots) = &self.memory_slots {
            slots.write().unwrap().remove(&slot);
        }

        Ok(())
    }

    /// Returns the preferred CPU target type which can be emulated by KVM on
    /// underlying host.
    #[cfg(target_arch = "aarch64")]
    fn get_preferred_target(
        &self,
        kvi: &mut crate::VcpuInit,
    ) -> vm::Result<()> {
        let mut kvm_kvi: kvm_bindings::kvm_vcpu_init = (*kvi).into();
        self.fd
            .get_preferred_target(&mut kvm_kvi)
            .map_err(|e| vm::HypervisorVmError::GetPreferredTarget(e.into()))?;
        *kvi = kvm_kvi.into();
        Ok(())
    }

    #[cfg(target_arch = "x86_64")]
    fn enable_split_irq(&self) -> vm::Result<()> {
        // Create split irqchip
        // Only the local APIC is emulated in kernel, both PICs and IOAPIC
        // are not.
        let mut cap = kvm_enable_cap {
            cap: KVM_CAP_SPLIT_IRQCHIP,
            ..Default::default()
        };
        cap.args[0] = NUM_IOAPIC_PINS as u64;
        self.fd
            .enable_cap(&cap)
            .map_err(|e| vm::HypervisorVmError::EnableSplitIrq(e.into()))?;
        Ok(())
    }

    #[cfg(target_arch = "x86_64")]
    fn enable_x2apic_api(&self) -> vm::Result<()> {
        // From https://docs.kernel.org/virt/kvm/api.html:
        // On x86, kvm_msi::address_hi is ignored unless the
        // KVM_X2APIC_API_USE_32BIT_IDS feature of KVM_CAP_X2APIC_API
        // capability is enabled. If it is enabled, address_hi bits 31-8
        // provide bits 31-8 of the destination id. Bits 7-0 of address_hi must
        // be zero.

        // Thus KVM_X2APIC_API_USE_32BIT_IDS in combination with
        // KVM_FEATURE_MSI_EXT_DEST_ID allows the guest to target
        // interrupts to cpus with APIC IDs > 254.

        let mut cap = kvm_enable_cap {
            cap: KVM_CAP_X2APIC_API,
            ..Default::default()
        };
        cap.args[0] = (KVM_X2APIC_API_USE_32BIT_IDS
            | KVM_X2APIC_API_DISABLE_BROADCAST_QUIRK)
            as u64;
        self.fd
            .enable_cap(&cap)
            .map_err(|e| vm::HypervisorVmError::EnableX2ApicApi(e.into()))?;
        Ok(())
    }

    /// Retrieve guest clock.
    #[cfg(target_arch = "x86_64")]
    fn get_clock(&self) -> vm::Result<ClockData> {
        Ok(self
            .fd
            .get_clock()
            .map_err(|e| vm::HypervisorVmError::GetClock(e.into()))?
            .into())
    }

    /// Set guest clock.
    #[cfg(target_arch = "x86_64")]
    fn set_clock(&self, data: &ClockData) -> vm::Result<()> {
        let data = (*data).into();
        self.fd
            .set_clock(&data)
            .map_err(|e| vm::HypervisorVmError::SetClock(e.into()))
    }

    /// Capture kvmclock (filling realtime) for snapshot/migration.
    #[cfg(target_arch = "x86_64")]
    fn snapshot_clock(
        &self,
        boot_vcpu: &dyn cpu::Vcpu,
    ) -> vm::Result<Option<ClockState>> {
        let data = self.get_clock()?.with_realtime_filled();
        let mut msrs = vec![MsrEntry {
            index: msr_index::MSR_IA32_TSC,
            data: 0,
        }];
        boot_vcpu
            .get_msrs(&mut msrs)
            .map_err(|e| vm::HypervisorVmError::GetClock(e.into()))?;
        Ok(Some(ClockState {
            data,
            tsc: Some(msrs[0].data),
        }))
    }

    /// Capture the guest virtual counter and host wall clock for
    /// snapshot/migration. The vCPUs must be paused.
    #[cfg(target_arch = "aarch64")]
    fn snapshot_clock(
        &self,
        boot_vcpu: &dyn cpu::Vcpu,
    ) -> vm::Result<Option<ClockState>> {
        // cntvct and the host wall clock must be sampled back-to-back; cntfrq
        // is static, so read it last.
        let cntvct = boot_vcpu
            .get_cntvct()
            .map_err(|e| vm::HypervisorVmError::CaptureTimerState(e.into()))?;
        let host_realtime_ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| vm::HypervisorVmError::CaptureTimerState(e.into()))?
            .as_nanos() as u64;
        Ok(Some(TimerState {
            cntvct,
            host_realtime_ns,
            cntfrq: get_cntfrq(),
        }))
    }

    /// Restore kvmclock before the vCPUs resume.
    #[cfg(target_arch = "x86_64")]
    fn restore_clock(
        &self,
        vcpus: &[&dyn cpu::Vcpu],
        state: &ClockState,
        mode: ClockRestoreMode,
    ) -> vm::Result<()> {
        if mode
            == ClockRestoreMode::SnapshotRestore(SnapshotClockMode::Preserve)
        {
            // KVM_SET_CLOCK adds elapsed wall time when KVM_CLOCK_REALTIME is
            // set.
            let mut data = kvm_clock_data::from(state.data);
            data.flags &= !kvm_bindings::KVM_CLOCK_REALTIME;
            return self.set_clock(&data.into());
        }
        self.set_clock(&state.data)?;
        if mode != ClockRestoreMode::SnapshotRestore(SnapshotClockMode::Advance)
            || !state.data.has_realtime()
        {
            return Ok(());
        }
        if let (Some(tsc), Some(vcpu)) = (state.tsc, vcpus.first()) {
            let saved_clock = kvm_clock_data::from(state.data);
            let clock = kvm_clock_data::from(self.get_clock()?);
            let (Some(khz), Some(offset)) = (
                vcpu.tsc_khz()
                    .map_err(|e| vm::HypervisorVmError::SetClock(e.into()))?,
                vcpu.tsc_offset()
                    .map_err(|e| vm::HypervisorVmError::SetClock(e.into()))?,
            ) else {
                return Ok(());
            };
            let ticks =
                (u128::from(clock.clock.saturating_sub(saved_clock.clock))
                    * u128::from(khz)
                    / 1_000_000) as u64;
            let mut msrs = vec![MsrEntry {
                index: msr_index::MSR_IA32_TSC,
                data: 0,
            }];
            vcpu.get_msrs(&mut msrs)
                .map_err(|e| vm::HypervisorVmError::SetClock(e.into()))?;
            let delta = tsc.wrapping_add(ticks).wrapping_sub(msrs[0].data);
            if delta as i64 > 0 {
                for vcpu in vcpus {
                    vcpu.set_tsc_offset(offset.wrapping_add(delta)).map_err(
                        |e| vm::HypervisorVmError::SetClock(e.into()),
                    )?;
                }
            }
        }
        for vcpu in vcpus {
            let mut msrs = vec![
                MsrEntry {
                    index: msr_index::MSR_IA32_TSC,
                    data: 0,
                },
                MsrEntry {
                    index: msr_index::MSR_IA32_TSC_DEADLINE,
                    data: 0,
                },
            ];
            vcpu.get_msrs(&mut msrs)
                .map_err(|e| vm::HypervisorVmError::SetClock(e.into()))?;
            if msrs[1].data != 0 {
                if state.tsc.is_none() && msrs[1].data > msrs[0].data {
                    msrs[1].data = msrs[0].data;
                }
                vcpu.set_msrs(&msrs[1..])
                    .map_err(|e| vm::HypervisorVmError::SetClock(e.into()))?;
            }
        }
        Ok(())
    }

    /// Same-host resume leaves the counter running. Restore or migration may
    /// advance the guest wall clock.
    #[cfg(target_arch = "aarch64")]
    fn restore_clock(
        &self,
        vcpus: &[&dyn cpu::Vcpu],
        saved: &ClockState,
        mode: ClockRestoreMode,
    ) -> vm::Result<()> {
        let ClockRestoreMode::SnapshotRestore(clock_mode) = mode else {
            return Ok(());
        };
        // KVM does not rescale the counter frequency across hosts (unlike x86
        // TSC), so a differing destination frequency would scale the elapsed
        // ticks incorrectly. Reject rather than corrupt the guest clock.
        let host_cntfrq = get_cntfrq();
        if host_cntfrq != saved.cntfrq {
            return Err(vm::HypervisorVmError::CntfrqMismatch {
                saved: saved.cntfrq,
                host: host_cntfrq,
            });
        }
        let target = match clock_mode {
            SnapshotClockMode::Preserve => saved.cntvct,
            SnapshotClockMode::Advance => {
                let now_ns = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_err(|e| {
                        vm::HypervisorVmError::RestoreTimerState(e.into())
                    })?
                    .as_nanos() as u64;
                let elapsed_ns = now_ns.saturating_sub(saved.host_realtime_ns);
                let elapsed_ticks = (elapsed_ns as u128 * saved.cntfrq as u128
                    / NANOS_PER_SECOND)
                    as u64;
                saved.cntvct.wrapping_add(elapsed_ticks)
            }
        };
        // KVM shares the vtimer offset across the VM, so one write advances
        // every vCPU.
        vcpus[0]
            .set_cntvct(target)
            .map_err(|e| vm::HypervisorVmError::RestoreTimerState(e.into()))
    }

    /// Create a device that is used for passthrough
    fn create_passthrough_device(&self) -> vm::Result<VfioDeviceFd> {
        let mut vfio_dev = kvm_create_device {
            type_: kvm_device_type_KVM_DEV_TYPE_VFIO,
            fd: 0,
            flags: 0,
        };

        self.create_device(&mut vfio_dev).map_err(|e| {
            vm::HypervisorVmError::CreatePassthroughDevice(e.into())
        })
    }

    unsafe fn start_dirty_log_region(
        &self,
        slot: u32,
        base_gpa: u64,
        memory_size: u64,
        userspace_addr: *mut u8,
    ) -> vm::Result<()> {
        // SAFETY: The caller supplies a live slot registered for logging.
        unsafe {
            self.set_dirty_log_region(
                slot,
                base_gpa,
                memory_size,
                userspace_addr,
                true,
            )
        }
        .map_err(|e| vm::HypervisorVmError::StartDirtyLog(e.into()))
    }

    unsafe fn stop_dirty_log_region(
        &self,
        slot: u32,
        base_gpa: u64,
        memory_size: u64,
        userspace_addr: *mut u8,
    ) -> vm::Result<()> {
        // SAFETY: The caller supplies a live slot registered for logging.
        unsafe {
            self.set_dirty_log_region(
                slot,
                base_gpa,
                memory_size,
                userspace_addr,
                false,
            )
        }
        .map_err(|e| vm::HypervisorVmError::StopDirtyLog(e.into()))
    }

    /// Get dirty pages bitmap (one bit per page)
    fn get_dirty_log(
        &self,
        slot: u32,
        _base_gpa: u64,
        memory_size: u64,
    ) -> vm::Result<Vec<u64>> {
        self.fd
            .get_dirty_log(slot, memory_size as usize)
            .map_err(|e| vm::HypervisorVmError::GetDirtyLog(e.into()))
    }

    /// Downcast to the underlying KvmVm type
    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// Wrapper over KVM system ioctls.
pub struct KvmHypervisor {
    kvm: Kvm,
}

impl KvmHypervisor {
    #[cfg(target_arch = "x86_64")]
    /// Retrieve the list of MSRs supported by the hypervisor.
    fn get_msr_list(&self) -> hypervisor::Result<MsrList> {
        let mut indices = self
            .kvm
            .get_msr_index_list()
            .map_err(|e| hypervisor::HypervisorError::GetMsrList(e.into()))?
            .as_slice()
            .to_vec();

        // KVM_GET_MSR_INDEX_LIST does not include MTRR MSRs, but firmware may
        // update them before an early boot snapshot.
        indices.extend(MTRR_MSR_INDICES);

        let mut msr_list = MsrList::new(indices.len())
            .map_err(|e| hypervisor::HypervisorError::GetMsrList(e.into()))?;
        msr_list.as_mut_slice().copy_from_slice(&indices);

        Ok(msr_list)
    }
}

/// Enum for KVM related error
#[derive(Debug, Error)]
pub enum KvmError {
    #[error("{0:?} is not supported")]
    CapabilityMissing(Cap),
    #[cfg(feature = "sev_snp")]
    #[error("Failed to check capability {cap:?}")]
    CheckCapability {
        cap: Cap,
        #[source]
        source: io::Error,
    },
    #[cfg(feature = "sev_snp")]
    #[error(
        "Memory attributes {0:#b} do not include required private attribute ({KVM_MEMORY_ATTRIBUTE_PRIVATE:#b})"
    )]
    MemoryAttributePrivateMissing(u32),
    #[cfg(feature = "sev_snp")]
    #[error(
        "Exit hypercall mask {0:#x} lacks KVM_HC_MAP_GPA_RANGE ({KVM_HC_MAP_GPA_RANGE_MASK:#x})"
    )]
    ExitHypercallMapGpaRangeMissing(u32),
    #[error("Failed to open /dev/kvm")]
    OpenKvm(#[source] kvm_ioctls::Error),
    #[cfg(target_arch = "riscv64")]
    #[error("Failed to enable RISC-V sstateen0")]
    EnableSstateen0(#[source] kvm_ioctls::Error),
    #[cfg(target_arch = "x86_64")]
    #[error(
        "KVM_CAP_XSAVE2 reports {size} bytes, less than the {min_size} bytes of kvm_xsave"
    )]
    Xsave2SizeTooSmall { size: i32, min_size: i32 },
    #[cfg(target_arch = "x86_64")]
    #[error("Failed to create CpuId")]
    CreateCpuId(#[source] fam::Error),
    #[cfg(target_arch = "x86_64")]
    #[error("Invalid GVA {0:#x}")]
    InvalidGva(u64),
    #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
    #[error(
        "Unexpected system event with type {event_type:#x}, flags {flags:#x?}"
    )]
    UnexpectedSystemEvent { event_type: u32, flags: Vec<u64> },
    #[cfg(feature = "sev_snp")]
    #[error("Unknown memory fault exit flags {0:#x}")]
    UnknownMemoryFaultFlags(u64),
    #[error("Unexpected exit reason on vCPU run: {0}")]
    UnexpectedExit(String),
    #[cfg(target_arch = "aarch64")]
    #[error("Unsupported register family")]
    UnsupportedRegisterFamily,
    #[cfg(feature = "sev_snp")]
    #[error("KVM_SET_MSRS did not set EFER")]
    SetEfer,
    #[cfg(feature = "sev_snp")]
    #[error(
        "Failed to convert {size:#x} bytes at {gpa:#x} to {}",
        if *.to_shared { "shared" } else { "private" }
    )]
    ConvertMemory {
        gpa: u64,
        size: u64,
        to_shared: bool,
        #[source]
        source: Box<dyn StdError + Send + Sync>,
    },
}

pub type KvmResult<T> = result::Result<T, KvmError>;

impl KvmHypervisor {
    /// Create a hypervisor based on Kvm
    #[expect(clippy::new_ret_no_self)]
    pub fn new() -> hypervisor::Result<Arc<dyn hypervisor::Hypervisor>> {
        let kvm_obj = Kvm::new().map_err(|e| {
            hypervisor::HypervisorError::HypervisorCreate {
                backend: HypervisorType::Kvm,
                source: KvmError::OpenKvm(e).into(),
            }
        })?;
        let api_version = kvm_obj.get_api_version();

        if api_version != kvm_bindings::KVM_API_VERSION as i32 {
            return Err(hypervisor::HypervisorError::IncompatibleApiVersion);
        }

        Ok(Arc::new(KvmHypervisor { kvm: kvm_obj }))
    }

    /// Check if the hypervisor is available
    pub fn is_available() -> hypervisor::Result<bool> {
        match fs::metadata("/dev/kvm") {
            Ok(_) => Ok(true),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(err) => {
                Err(hypervisor::HypervisorError::HypervisorAvailableCheck(
                    err.into(),
                ))
            }
        }
    }
}

/// Implementation of Hypervisor trait for KVM
///
/// # Examples
///
/// ```
/// # use hypervisor::kvm::KvmHypervisor;
/// # use hypervisor::HypervisorVmConfig;
/// # use std::sync::Arc;
/// let kvm = KvmHypervisor::new().unwrap();
/// let hypervisor = Arc::new(kvm);
/// let vm = hypervisor.create_vm(HypervisorVmConfig::default()).expect("new VM fd creation failed");
/// ```
impl hypervisor::Hypervisor for KvmHypervisor {
    /// Returns the type of the hypervisor
    fn hypervisor_type(&self) -> HypervisorType {
        HypervisorType::Kvm
    }

    /// Create a KVM vm object of a specific VM type and return the object as Vm
    /// trait object
    ///
    /// # Examples
    ///
    /// ```
    /// # use hypervisor::kvm::KvmHypervisor;
    /// # use hypervisor::kvm::KvmVm;
    /// # use hypervisor::HypervisorVmConfig;
    /// let hypervisor = KvmHypervisor::new().unwrap();
    /// let vm = hypervisor.create_vm(HypervisorVmConfig::default()).unwrap();
    /// ```
    fn create_vm(
        &self,
        _config: HypervisorVmConfig,
    ) -> hypervisor::Result<Arc<dyn vm::Vm>> {
        let fd: VmFd;

        #[allow(unused_mut)]
        #[allow(unused_assignments)]
        let mut vm_type: u64 = 0; // Create with default platform type

        // When KVM supports Cap::ArmVmIPASize, it is better to get the IPA
        // size from the host and use that when creating the VM, which may
        // avoid unnecessary VM creation failures.
        #[cfg(target_arch = "aarch64")]
        if self.kvm.check_extension(Cap::ArmVmIPASize) {
            vm_type = self.kvm.get_host_ipa_limit().try_into().unwrap();
        }

        #[cfg(target_arch = "x86_64")]
        {
            vm_type = match _config.cvm {
                None => KVM_X86_DEFAULT_VM.into(),
                #[cfg(feature = "sev_snp")]
                Some(CvmConfig::SevSnp { .. }) => KVM_X86_SNP_VM.into(),
            };
        }

        loop {
            match self.kvm.create_vm_with_type(vm_type) {
                Ok(res) => fd = res,
                Err(e) => {
                    if e.errno() == libc::EINTR {
                        // If the error returned is EINTR, which means the
                        // ioctl has been interrupted, we have to retry as
                        // this can't be considered as a regular error.
                        continue;
                    }
                    return Err(hypervisor::HypervisorError::VmCreate(
                        e.into(),
                    ));
                }
            }
            break;
        }

        #[cfg(target_arch = "aarch64")]
        if _config.nested
            && fd.check_extension_raw(KVM_CAP_ARM_EL2 as libc::c_ulong) <= 0
        {
            return Err(
                hypervisor::HypervisorError::NestedVirtualizationNotSupported,
            );
        }

        #[cfg(target_arch = "x86_64")]
        {
            if _config.nested {
                if !fd.check_extension(Cap::NestedState) {
                    return Err(
                        hypervisor::HypervisorError::NestedStateNotSupported,
                    );
                }
                if fd.check_extension_raw(
                    KVM_CAP_EXCEPTION_PAYLOAD as libc::c_ulong,
                ) <= 0
                {
                    return Err(hypervisor::HypervisorError::NestedExceptionPayloadNotSupported);
                }

                let cap = kvm_enable_cap {
                    cap: KVM_CAP_EXCEPTION_PAYLOAD,
                    args: [1, 0, 0, 0],
                    ..Default::default()
                };
                fd.enable_cap(&cap).map_err(|e| {
                    hypervisor::HypervisorError::EnableExceptionPayload(
                        e.into(),
                    )
                })?;
            }

            let msr_list = self.get_msr_list()?;
            let num_msrs = msr_list.as_fam_struct_ref().nmsrs as usize;
            let mut msrs = vec![
                MsrEntry {
                    ..Default::default()
                };
                num_msrs
            ];
            let indices = msr_list.as_slice();
            for (pos, index) in indices.iter().enumerate() {
                msrs[pos].index = *index;
            }

            #[allow(unused_mut)]
            let mut memory_slots = None;
            #[cfg(feature = "sev_snp")]
            if matches!(_config.cvm, Some(CvmConfig::SevSnp { .. })) {
                check_required_sev_snp_extensions(&fd).map_err(|e| {
                    hypervisor::HypervisorError::CheckExtensions(e.into())
                })?;
                memory_slots = Some(Arc::new(RwLock::new(HashMap::new())));
            }

            #[cfg(feature = "sev_snp")]
            let sev_fd = {
                if let Some(CvmConfig::SevSnp { vmsa_features }) = _config.cvm {
                    let cap = kvm_bindings::kvm_enable_cap {
                        cap: kvm_bindings::KVM_CAP_EXIT_HYPERCALL,
                        args: [KVM_HC_MAP_GPA_RANGE_MASK, 0, 0, 0],
                        ..Default::default()
                    };
                    fd.enable_cap(&cap).map_err(|e| {
                        hypervisor::HypervisorError::VmCreate(e.into())
                    })?;
                    let sev_dev =
                        x86_64::sev::SevFd::new("/dev/sev").map_err(|e| {
                            hypervisor::HypervisorError::OpenSevDevice(e.into())
                        })?;
                    sev_dev.init2(&fd, vmsa_features).map_err(|e| {
                        hypervisor::HypervisorError::VmCreate(e.into())
                    })?;
                    Some(sev_dev)
                } else {
                    None
                }
            };

            Ok(Arc::new(KvmVm {
                fd: Arc::new(fd),
                msrs,
                #[cfg(feature = "sev_snp")]
                sev_fd,
                #[cfg(feature = "sev_snp")]
                snp_guest_policy: OnceLock::new(),
                memory_slots,
                #[cfg(feature = "sev_snp")]
                memory_conversion_handler: Arc::new(OnceLock::new()),
            }))
        }

        #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
        {
            Ok(Arc::new(KvmVm {
                fd: Arc::new(fd),
                memory_slots: None,
            }))
        }
    }

    fn check_required_extensions(&self) -> hypervisor::Result<()> {
        check_required_kvm_extensions(&self.kvm)
            .map_err(|e| hypervisor::HypervisorError::CheckExtensions(e.into()))
    }

    #[cfg(target_arch = "x86_64")]
    /// X86 specific call to get the system supported CPUID values.
    fn get_supported_cpuid(&self) -> hypervisor::Result<Vec<CpuIdEntry>> {
        let kvm_cpuid = self
            .kvm
            .get_supported_cpuid(kvm_bindings::KVM_MAX_CPUID_ENTRIES)
            .map_err(|e| hypervisor::HypervisorError::GetCpuId(e.into()))?;

        let v = kvm_cpuid.as_slice().iter().map(|e| (*e).into()).collect();

        Ok(v)
    }

    #[cfg(target_arch = "x86_64")]
    fn get_feature_msrs(&self) -> hypervisor::Result<Vec<MsrEntry>> {
        let list = self.kvm.get_msr_feature_index_list().map_err(|e| {
            hypervisor::HypervisorError::GetFeatureMsrs(e.into())
        })?;

        let kvm_msrs: Vec<kvm_msr_entry> = list
            .as_slice()
            .iter()
            .copied()
            .map(|index| kvm_msr_entry {
                index,
                ..Default::default()
            })
            .collect();

        let mut kvm_msrs = MsrEntries::from_entries(&kvm_msrs).unwrap();

        let num_feature_msrs =
            self.kvm.get_msrs(&mut kvm_msrs).map_err(|e| {
                hypervisor::HypervisorError::GetFeatureMsrs(e.into())
            })?;

        if list.as_slice().len() == num_feature_msrs {
            Ok(kvm_msrs
                .as_slice()
                .iter()
                .copied()
                .map(MsrEntry::from)
                .collect())
        } else {
            Err(hypervisor::HypervisorError::GetFeatureMsrsPartial)
        }
    }

    #[cfg(target_arch = "x86_64")]
    fn get_msr_index_list(&self) -> hypervisor::Result<Vec<u32>> {
        self.get_msr_list().map(|list| list.as_slice().to_vec())
    }

    #[cfg(target_arch = "aarch64")]
    /// Retrieve AArch64 host maximum IPA size supported by KVM.
    fn get_host_ipa_limit(&self) -> i32 {
        self.kvm.get_host_ipa_limit()
    }

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    /// Get the number of supported hardware breakpoints
    fn get_guest_debug_hw_bps(&self) -> usize {
        #[cfg(target_arch = "x86_64")]
        {
            4
        }
        #[cfg(target_arch = "aarch64")]
        {
            self.kvm.get_guest_debug_hw_bps() as usize
        }
    }

    /// Get maximum number of vCPUs
    fn get_max_vcpus(&self) -> u32 {
        self.kvm.get_max_vcpus().min(u32::MAX as usize) as u32
    }
}

#[derive(Error, Debug)]
/// Enum for GPA range validation errors.
pub enum GpaRangeValidationError {
    /// Zero sized are illegal and cannot be validated.
    #[error("Encountered a zero-sized range for {0:#x}")]
    ZeroSizedRange(u64),
    /// The provided GPA is not page-aligned.
    #[error("GPA {0:#x} not page-aligned")]
    GpaNotPageAligned(u64),
    /// The calculated memory range size overflows 64 bit.
    #[error(
        "GPA range size overflows 64 bits: GPA: {gpa:#x} Num pages: {num_pages:#x}"
    )]
    RangeSizeOverflows { gpa: u64, num_pages: u64 },
    /// The calculated memory range's end address overflows 64 bit.
    #[error(
        "GPA range end overflows 64 bits: GPA: {gpa:#x} Num pages: {num_pages:#x}"
    )]
    RangeEndOverflows { gpa: u64, num_pages: u64 },
    /// The range mixes MMIO memory and guest RAM.
    #[error(
        "The GPA range mixes MMIO memory and guest RAM: GPA: {gpa:#x} Num pages: {num_pages:#x}"
    )]
    MmioAndRamMixed { gpa: u64, num_pages: u64 },
    /// The hypervisor doesn't use a supported backend.
    #[error("GPA range verification requires guest_memfd backend")]
    UnsupportedMemoryBackend,
}

#[cfg(feature = "sev_snp")]
#[derive(Error, Debug)]
enum MapGpaRangeError {
    #[error(transparent)]
    InvalidRange(#[from] GpaRangeValidationError),
    #[error(
        "Cannot convert {num_pages} pages at {gpa:#x} without guest_memfd backing to private"
    )]
    ConvertToPrivateWithoutGuestMemfd { gpa: u64, num_pages: u64 },
    #[error(
        "Failed to set memory attributes {attributes:#x} for {size:#x} bytes at {address:#x}"
    )]
    SetMemoryAttributes {
        address: u64,
        size: u64,
        attributes: u64,
        #[source]
        source: kvm_ioctls::Error,
    },
    #[error(transparent)]
    MemoryConversion(#[from] cpu::HypervisorCpuError),
}

/// Vcpu struct for KVM
pub struct KvmVcpu {
    fd: VcpuFd,
    #[cfg(target_arch = "x86_64")]
    msrs: Vec<MsrEntry>,
    #[cfg(target_arch = "x86_64")]
    feature_msrs: Vec<MsrEntry>,
    vm_ops: Option<Arc<dyn vm::VmOps>>,
    #[cfg(target_arch = "x86_64")]
    hyperv_synic: AtomicBool,
    #[cfg(target_arch = "x86_64")]
    xsave_size: i32,
    #[cfg(target_arch = "x86_64")]
    has_xcrs: bool,
    #[cfg(target_arch = "x86_64")]
    vm_fd: Arc<VmFd>,
    #[cfg(feature = "sev_snp")]
    memory_slots: Option<Arc<RwLock<HashMap<u32, KvmMemorySlot>>>>,
    #[cfg(feature = "sev_snp")]
    memory_conversion_handler:
        Arc<OnceLock<Arc<dyn vm::MemoryConversionHandler>>>,
}

#[cfg(feature = "sev_snp")]
impl KvmVcpu {
    /// Returns the range size in bytes if guest_memfd slots cover it fully.
    /// Returns None if no slot overlaps the range. Rejects partial overlap.
    fn validate_gpa_range(
        memory_slots: &Option<Arc<RwLock<HashMap<u32, KvmMemorySlot>>>>,
        gpa: u64,
        num_pages: u64,
    ) -> Result<Option<u64>, GpaRangeValidationError> {
        if num_pages == 0 {
            return Err(GpaRangeValidationError::ZeroSizedRange(gpa));
        }
        if !gpa.is_multiple_of(PAGE_SIZE_4K) {
            return Err(GpaRangeValidationError::GpaNotPageAligned(gpa));
        }
        let size = num_pages.checked_mul(PAGE_SIZE_4K).ok_or(
            GpaRangeValidationError::RangeSizeOverflows { gpa, num_pages },
        )?;
        let end = gpa.checked_add(size).ok_or(
            GpaRangeValidationError::RangeEndOverflows { gpa, num_pages },
        )?;
        if let Some(slots) = memory_slots {
            let slots = slots.read().unwrap();
            // Memory slots do not overlap, so their intersections must cover
            // the range.
            let covered: u64 = slots
                .values()
                .map(|slot| {
                    let start = gpa.max(slot.guest_phys_addr);
                    let end = end.min(slot.guest_phys_addr + slot.memory_size);
                    end.saturating_sub(start)
                })
                .sum();
            match covered {
                n if n == size => Ok(Some(size)),
                0 => Ok(None),
                _ => Err(GpaRangeValidationError::MmioAndRamMixed {
                    gpa,
                    num_pages,
                }),
            }
        } else {
            Err(GpaRangeValidationError::UnsupportedMemoryBackend)
        }
    }

    fn handle_map_gpa_range(
        vm_fd: &VmFd,
        memory_slots: &Option<Arc<RwLock<HashMap<u32, KvmMemorySlot>>>>,
        memory_conversion_handler: &OnceLock<
            Arc<dyn vm::MemoryConversionHandler>,
        >,
        address: u64,
        num_pages: u64,
        attributes: u64,
    ) -> Result<(), MapGpaRangeError> {
        // The hypercall page count is always in 4 KiB units.
        let validated =
            Self::validate_gpa_range(memory_slots, address, num_pages)?;
        // bit 4 = private attribute encoding
        const PRIVATE_ENCODING_BITMASK: u64 = 0b10000;
        debug!(
            "KVM_HC_MAP_GPA_RANGE: address={address:#x}, pages={num_pages}, \
             attributes={attributes:#x}"
        );
        let set_private_attr = if attributes & PRIVATE_ENCODING_BITMASK > 0 {
            KVM_MEMORY_ATTRIBUTE_PRIVATE as u64
        } else {
            // The only attribute available is private, otherwise 0.
            // https://docs.kernel.org/virt/kvm/api.html#kvm-set-memory-attributes
            0u64
        };
        let Some(size) = validated else {
            // Converting a shared MMIO region to shared is a no-op, otherwise
            // it is illegal.
            if set_private_attr != 0 {
                return Err(
                    MapGpaRangeError::ConvertToPrivateWithoutGuestMemfd {
                        gpa: address,
                        num_pages,
                    },
                );
            }
            return Ok(());
        };
        let mem_attributes = kvm_memory_attributes {
            address,
            size,
            attributes: set_private_attr,
            ..Default::default()
        };
        vm_fd
            .set_memory_attributes(mem_attributes)
            .map_err(|source| MapGpaRangeError::SetMemoryAttributes {
                address,
                size,
                attributes: set_private_attr,
                source,
            })?;

        if set_private_attr == 0 {
            Self::punch_holes_in_guest_memfd(memory_slots, address, size);
        }

        Self::notify_memory_conversion_handler(
            memory_conversion_handler,
            address,
            size,
            set_private_attr == 0,
        )?;

        if set_private_attr != 0 {
            Self::discard_shared_mapping(memory_slots, address, size);
        }
        Ok(())
    }

    fn notify_memory_conversion_handler(
        memory_conversion_handler: &OnceLock<
            Arc<dyn vm::MemoryConversionHandler>,
        >,
        gpa: u64,
        size: u64,
        to_shared: bool,
    ) -> cpu::Result<()> {
        if let Some(handler) = memory_conversion_handler.get() {
            handler
                .handle_conversion(gpa, size, to_shared)
                .map_err(|e| KvmError::ConvertMemory {
                    gpa,
                    size,
                    to_shared,
                    source: e,
                })
                .map_err(|e| cpu::HypervisorCpuError::RunVcpu(e.into()))?;
        }
        Ok(())
    }

    fn punch_holes_in_guest_memfd(
        memory_slots: &Option<Arc<RwLock<HashMap<u32, KvmMemorySlot>>>>,
        gpa: u64,
        size: u64,
    ) {
        let Some(slots) = memory_slots else {
            return;
        };
        let slots = slots.read().unwrap();
        let req_end = gpa.saturating_add(size);

        for slot in slots.values() {
            let slot_end =
                slot.guest_phys_addr.saturating_add(slot.memory_size);
            if gpa >= slot_end || req_end <= slot.guest_phys_addr {
                continue;
            }

            let overlap_start = gpa.max(slot.guest_phys_addr);
            let overlap_end = req_end.min(slot_end);
            let offset = overlap_start - slot.guest_phys_addr;
            let len = overlap_end - overlap_start;

            // SAFETY: fd is valid, offset and len are within the slot's range.
            let ret = unsafe {
                libc::fallocate(
                    slot.guest_memfd.as_raw_fd(),
                    libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE,
                    offset as libc::off_t,
                    len as libc::off_t,
                )
            };
            if ret != 0 {
                error!(
                    "Error punching hole in the guest_memfd: gpa={gpa:#x} offset={offset:#x} len={len:#x}: {}",
                    io::Error::last_os_error()
                );
            }
        }
    }

    /// Discard the stale *shared* mapping for `[gpa, gpa + size)`.
    fn discard_shared_mapping(
        memory_slots: &Option<Arc<RwLock<HashMap<u32, KvmMemorySlot>>>>,
        gpa: u64,
        size: u64,
    ) {
        let Some(slots) = memory_slots else {
            return;
        };
        let slots = slots.read().unwrap();
        let req_end = gpa.saturating_add(size);

        for slot in slots.values() {
            let slot_end =
                slot.guest_phys_addr.saturating_add(slot.memory_size);
            if gpa >= slot_end || req_end <= slot.guest_phys_addr {
                continue;
            }

            let overlap_start = gpa.max(slot.guest_phys_addr);
            let overlap_end = req_end.min(slot_end);
            let offset = overlap_start - slot.guest_phys_addr;
            let len = overlap_end - overlap_start;

            let addr = (slot.userspace_addr as usize + offset as usize)
                as *mut libc::c_void;

            // MADV_REMOVE frees the backing store for shmem/memfd/hugetlb
            // (shared=on, hugepages). So fall back to MADV_DONTNEED
            // if MADV_REMOVE is rejected for default anonymous
            // backing.
            //
            // SAFETY: [userspace_addr + offset, + len) lies within the slot's
            // range.
            let mut ret =
                unsafe { libc::madvise(addr, len as usize, libc::MADV_REMOVE) };
            if ret != 0 {
                // SAFETY: [userspace_addr + offset, + len) lies within the
                // slot's range.
                ret = unsafe {
                    libc::madvise(addr, len as usize, libc::MADV_DONTNEED)
                };
            }
            if ret != 0 {
                error!(
                    "Error discarding shared backing: gpa={gpa:#x} offset={offset:#x} len={len:#x}: {}",
                    io::Error::last_os_error()
                );
            }
        }
    }
}

#[cfg(target_arch = "x86_64")]
impl KvmVcpu {
    /// Device attribute selecting the vCPU's L1 TSC offset, `addr` pointing at
    /// the caller's `u64` buffer.
    fn tsc_offset_attr(addr: u64) -> DeviceAttr {
        DeviceAttr {
            group: kvm_bindings::KVM_VCPU_TSC_CTRL,
            attr: u64::from(kvm_bindings::KVM_VCPU_TSC_OFFSET),
            addr,
            flags: 0,
        }
    }
}

/// Implementation of Vcpu trait for KVM
///
/// # Examples
///
/// ```
/// # use hypervisor::kvm::KvmHypervisor;
/// # use hypervisor::HypervisorVmConfig;
/// # use std::sync::Arc;
/// let kvm = KvmHypervisor::new().unwrap();
/// let hypervisor = Arc::new(kvm);
/// let vm = hypervisor.create_vm(HypervisorVmConfig::default()).expect("new VM fd creation failed");
/// let vcpu = vm.create_vcpu(0, None, #[cfg(target_arch = "x86_64")] Default::default()).unwrap();
/// ```
impl cpu::Vcpu for KvmVcpu {
    /// Returns StandardRegisters with default value set
    fn create_standard_regs(&self) -> StandardRegisters {
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        {
            kvm_bindings::kvm_regs::default().into()
        }
        #[cfg(target_arch = "riscv64")]
        {
            kvm_bindings::kvm_riscv_core::default().into()
        }
    }
    #[cfg(target_arch = "x86_64")]
    /// Returns the vCPU general purpose registers.
    fn get_regs(&self) -> cpu::Result<StandardRegisters> {
        Ok(self
            .fd
            .get_regs()
            .map_err(|e| cpu::HypervisorCpuError::GetStandardRegs(e.into()))?
            .into())
    }

    /// Returns the vCPU general purpose registers.
    /// The `KVM_GET_REGS` ioctl is not available on AArch64, `KVM_GET_ONE_REG`
    /// is used to get registers one by one.
    #[cfg(target_arch = "aarch64")]
    fn get_regs(&self) -> cpu::Result<StandardRegisters> {
        let mut state = kvm_regs::default();
        let mut off = offset_of!(user_pt_regs, regs);
        // There are 31 user_pt_regs:
        // https://elixir.bootlin.com/linux/v4.14.174/source/arch/arm64/include/uapi/asm/ptrace.h#L72
        // These actually are the general-purpose registers of the Armv8-a
        // architecture (i.e x0-x30 if used as a 64bit register or w0-30 when
        // used as a 32bit register).
        for reg in &mut state.regs.regs {
            let mut bytes = [0_u8; 8];
            self.fd
                .get_one_reg(
                    arm64_core_reg_id!(KVM_REG_SIZE_U64, off),
                    &mut bytes,
                )
                .map_err(|e| {
                    cpu::HypervisorCpuError::GetAarchCoreRegister(e.into())
                })?;
            *reg = u64::from_le_bytes(bytes);
            off += size_of::<u64>();
        }

        // We are now entering the "Other register" section of the ARMv8-a
        // architecture. First one, stack pointer.
        let off = offset_of!(user_pt_regs, sp);
        let mut bytes = [0_u8; 8];
        self.fd
            .get_one_reg(arm64_core_reg_id!(KVM_REG_SIZE_U64, off), &mut bytes)
            .map_err(|e| {
                cpu::HypervisorCpuError::GetAarchCoreRegister(e.into())
            })?;
        state.regs.sp = u64::from_le_bytes(bytes);

        // Second one, the program counter.
        let off = offset_of!(user_pt_regs, pc);
        let mut bytes = [0_u8; 8];
        self.fd
            .get_one_reg(arm64_core_reg_id!(KVM_REG_SIZE_U64, off), &mut bytes)
            .map_err(|e| {
                cpu::HypervisorCpuError::GetAarchCoreRegister(e.into())
            })?;
        state.regs.pc = u64::from_le_bytes(bytes);

        // Next is the processor state.
        let off = offset_of!(user_pt_regs, pstate);
        let mut bytes = [0_u8; 8];
        self.fd
            .get_one_reg(arm64_core_reg_id!(KVM_REG_SIZE_U64, off), &mut bytes)
            .map_err(|e| {
                cpu::HypervisorCpuError::GetAarchCoreRegister(e.into())
            })?;
        state.regs.pstate = u64::from_le_bytes(bytes);

        // The stack pointer associated with EL1
        let off = offset_of!(kvm_regs, sp_el1);
        let mut bytes = [0_u8; 8];
        self.fd
            .get_one_reg(arm64_core_reg_id!(KVM_REG_SIZE_U64, off), &mut bytes)
            .map_err(|e| {
                cpu::HypervisorCpuError::GetAarchCoreRegister(e.into())
            })?;
        state.sp_el1 = u64::from_le_bytes(bytes);

        // Exception Link Register for EL1, when taking an exception to EL1,
        // this register holds the address to which to return
        // afterwards.
        let off = offset_of!(kvm_regs, elr_el1);
        let mut bytes = [0_u8; 8];
        self.fd
            .get_one_reg(arm64_core_reg_id!(KVM_REG_SIZE_U64, off), &mut bytes)
            .map_err(|e| {
                cpu::HypervisorCpuError::GetAarchCoreRegister(e.into())
            })?;
        state.elr_el1 = u64::from_le_bytes(bytes);

        // Saved Program Status Registers, there are 5 of them used in the
        // kernel.
        let mut off = offset_of!(kvm_regs, spsr);
        for spsr in &mut state.spsr {
            let mut bytes = [0_u8; 8];
            self.fd
                .get_one_reg(
                    arm64_core_reg_id!(KVM_REG_SIZE_U64, off),
                    &mut bytes,
                )
                .map_err(|e| {
                    cpu::HypervisorCpuError::GetAarchCoreRegister(e.into())
                })?;
            *spsr = u64::from_le_bytes(bytes);
            off += size_of::<u64>();
        }

        Ok(state.into())
    }

    #[cfg(target_arch = "riscv64")]
    /// Returns the RISC-V vCPU core registers.
    /// The `KVM_GET_REGS` ioctl is not available on RISC-V 64-bit,
    /// `KVM_GET_ONE_REG` is used to get registers one by one.
    fn get_regs(&self) -> cpu::Result<StandardRegisters> {
        let mut state = kvm_riscv_core::default();

        /// Macro used to extract RISC-V register data from KVM Vcpu according
        /// to `$reg_name` provided to `state`.
        macro_rules! riscv64_get_one_reg_from_vcpu {
            (mode) => {
                let off = offset_of!(kvm_riscv_core, mode);
                let mut bytes = [0_u8; 8];
                self.fd
                    .get_one_reg(
                        riscv64_reg_id!(KVM_REG_RISCV_CORE, off),
                        &mut bytes,
                    )
                    .map_err(|e| {
                        cpu::HypervisorCpuError::GetRiscvCoreRegister(e.into())
                    })?;
                state.mode = u64::from_le_bytes(bytes);
            };
            ($reg_name:ident) => {
                let off = offset_of!(kvm_riscv_core, regs.$reg_name);
                let mut bytes = [0_u8; 8];
                self.fd
                    .get_one_reg(
                        riscv64_reg_id!(KVM_REG_RISCV_CORE, off),
                        &mut bytes,
                    )
                    .map_err(|e| {
                        cpu::HypervisorCpuError::GetRiscvCoreRegister(e.into())
                    })?;
                state.regs.$reg_name = u64::from_le_bytes(bytes);
            };
        }

        riscv64_get_one_reg_from_vcpu!(pc);
        riscv64_get_one_reg_from_vcpu!(ra);
        riscv64_get_one_reg_from_vcpu!(sp);
        riscv64_get_one_reg_from_vcpu!(gp);
        riscv64_get_one_reg_from_vcpu!(tp);
        riscv64_get_one_reg_from_vcpu!(t0);
        riscv64_get_one_reg_from_vcpu!(t1);
        riscv64_get_one_reg_from_vcpu!(t2);
        riscv64_get_one_reg_from_vcpu!(s0);
        riscv64_get_one_reg_from_vcpu!(s1);
        riscv64_get_one_reg_from_vcpu!(a0);
        riscv64_get_one_reg_from_vcpu!(a1);
        riscv64_get_one_reg_from_vcpu!(a2);
        riscv64_get_one_reg_from_vcpu!(a3);
        riscv64_get_one_reg_from_vcpu!(a4);
        riscv64_get_one_reg_from_vcpu!(a5);
        riscv64_get_one_reg_from_vcpu!(a6);
        riscv64_get_one_reg_from_vcpu!(a7);
        riscv64_get_one_reg_from_vcpu!(s2);
        riscv64_get_one_reg_from_vcpu!(s3);
        riscv64_get_one_reg_from_vcpu!(s4);
        riscv64_get_one_reg_from_vcpu!(s5);
        riscv64_get_one_reg_from_vcpu!(s6);
        riscv64_get_one_reg_from_vcpu!(s7);
        riscv64_get_one_reg_from_vcpu!(s8);
        riscv64_get_one_reg_from_vcpu!(s9);
        riscv64_get_one_reg_from_vcpu!(s10);
        riscv64_get_one_reg_from_vcpu!(s11);
        riscv64_get_one_reg_from_vcpu!(t3);
        riscv64_get_one_reg_from_vcpu!(t4);
        riscv64_get_one_reg_from_vcpu!(t5);
        riscv64_get_one_reg_from_vcpu!(t6);
        riscv64_get_one_reg_from_vcpu!(mode);

        Ok(state.into())
    }

    #[cfg(target_arch = "x86_64")]
    /// Sets the vCPU general purpose registers using the `KVM_SET_REGS` ioctl.
    fn set_regs(&self, regs: &StandardRegisters) -> cpu::Result<()> {
        let regs = (*regs).into();
        self.fd
            .set_regs(&regs)
            .map_err(|e| cpu::HypervisorCpuError::SetStandardRegs(e.into()))
    }

    /// Sets the vCPU general purpose registers.
    /// The `KVM_SET_REGS` ioctl is not available on AArch64, `KVM_SET_ONE_REG`
    /// is used to set registers one by one.
    #[cfg(target_arch = "aarch64")]
    fn set_regs(&self, state: &StandardRegisters) -> cpu::Result<()> {
        // The function follows the exact identical order from `state`. Look
        // there for some additional info on registers.
        let kvm_regs_state: kvm_regs = (*state).into();
        let mut off = offset_of!(user_pt_regs, regs);
        for reg in &kvm_regs_state.regs.regs {
            self.fd
                .set_one_reg(
                    arm64_core_reg_id!(KVM_REG_SIZE_U64, off),
                    &reg.to_le_bytes(),
                )
                .map_err(|e| {
                    cpu::HypervisorCpuError::SetAarchCoreRegister(e.into())
                })?;
            off += size_of::<u64>();
        }

        let off = offset_of!(user_pt_regs, sp);
        self.fd
            .set_one_reg(
                arm64_core_reg_id!(KVM_REG_SIZE_U64, off),
                &kvm_regs_state.regs.sp.to_le_bytes(),
            )
            .map_err(|e| {
                cpu::HypervisorCpuError::SetAarchCoreRegister(e.into())
            })?;

        let off = offset_of!(user_pt_regs, pc);
        self.fd
            .set_one_reg(
                arm64_core_reg_id!(KVM_REG_SIZE_U64, off),
                &kvm_regs_state.regs.pc.to_le_bytes(),
            )
            .map_err(|e| {
                cpu::HypervisorCpuError::SetAarchCoreRegister(e.into())
            })?;

        let off = offset_of!(user_pt_regs, pstate);
        self.fd
            .set_one_reg(
                arm64_core_reg_id!(KVM_REG_SIZE_U64, off),
                &kvm_regs_state.regs.pstate.to_le_bytes(),
            )
            .map_err(|e| {
                cpu::HypervisorCpuError::SetAarchCoreRegister(e.into())
            })?;

        let off = offset_of!(kvm_regs, sp_el1);
        self.fd
            .set_one_reg(
                arm64_core_reg_id!(KVM_REG_SIZE_U64, off),
                &kvm_regs_state.sp_el1.to_le_bytes(),
            )
            .map_err(|e| {
                cpu::HypervisorCpuError::SetAarchCoreRegister(e.into())
            })?;

        let off = offset_of!(kvm_regs, elr_el1);
        self.fd
            .set_one_reg(
                arm64_core_reg_id!(KVM_REG_SIZE_U64, off),
                &kvm_regs_state.elr_el1.to_le_bytes(),
            )
            .map_err(|e| {
                cpu::HypervisorCpuError::SetAarchCoreRegister(e.into())
            })?;

        let mut off = offset_of!(kvm_regs, spsr);
        for spsr in &kvm_regs_state.spsr {
            self.fd
                .set_one_reg(
                    arm64_core_reg_id!(KVM_REG_SIZE_U64, off),
                    &spsr.to_le_bytes(),
                )
                .map_err(|e| {
                    cpu::HypervisorCpuError::SetAarchCoreRegister(e.into())
                })?;
            off += size_of::<u64>();
        }

        Ok(())
    }

    #[cfg(target_arch = "riscv64")]
    /// Sets the RISC-V vCPU core registers.
    /// The `KVM_SET_REGS` ioctl is not available on RISC-V 64-bit,
    /// `KVM_SET_ONE_REG` is used to set registers one by one.
    fn set_regs(&self, state: &StandardRegisters) -> cpu::Result<()> {
        // The function follows the exact identical order from `state`. Look
        // there for some additional info on registers.
        let kvm_regs_state: kvm_riscv_core = (*state).into();

        /// Macro used to set value of specific RISC-V `$reg_name` stored in
        /// `state` to KVM Vcpu.
        macro_rules! riscv64_set_one_reg_to_vcpu {
            (mode) => {
                let off = offset_of!(kvm_riscv_core, mode);
                self.fd
                    .set_one_reg(
                        riscv64_reg_id!(KVM_REG_RISCV_CORE, off),
                        &kvm_regs_state.mode.to_le_bytes(),
                    )
                    .map_err(|e| {
                        cpu::HypervisorCpuError::SetRiscvCoreRegister(e.into())
                    })?;
            };
            ($reg_name:ident) => {
                let off = offset_of!(kvm_riscv_core, regs.$reg_name);
                self.fd
                    .set_one_reg(
                        riscv64_reg_id!(KVM_REG_RISCV_CORE, off),
                        &kvm_regs_state.regs.$reg_name.to_le_bytes(),
                    )
                    .map_err(|e| {
                        cpu::HypervisorCpuError::SetRiscvCoreRegister(e.into())
                    })?;
            };
        }

        riscv64_set_one_reg_to_vcpu!(pc);
        riscv64_set_one_reg_to_vcpu!(ra);
        riscv64_set_one_reg_to_vcpu!(sp);
        riscv64_set_one_reg_to_vcpu!(gp);
        riscv64_set_one_reg_to_vcpu!(tp);
        riscv64_set_one_reg_to_vcpu!(t0);
        riscv64_set_one_reg_to_vcpu!(t1);
        riscv64_set_one_reg_to_vcpu!(t2);
        riscv64_set_one_reg_to_vcpu!(s0);
        riscv64_set_one_reg_to_vcpu!(s1);
        riscv64_set_one_reg_to_vcpu!(a0);
        riscv64_set_one_reg_to_vcpu!(a1);
        riscv64_set_one_reg_to_vcpu!(a2);
        riscv64_set_one_reg_to_vcpu!(a3);
        riscv64_set_one_reg_to_vcpu!(a4);
        riscv64_set_one_reg_to_vcpu!(a5);
        riscv64_set_one_reg_to_vcpu!(a6);
        riscv64_set_one_reg_to_vcpu!(a7);
        riscv64_set_one_reg_to_vcpu!(s2);
        riscv64_set_one_reg_to_vcpu!(s3);
        riscv64_set_one_reg_to_vcpu!(s4);
        riscv64_set_one_reg_to_vcpu!(s5);
        riscv64_set_one_reg_to_vcpu!(s6);
        riscv64_set_one_reg_to_vcpu!(s7);
        riscv64_set_one_reg_to_vcpu!(s8);
        riscv64_set_one_reg_to_vcpu!(s9);
        riscv64_set_one_reg_to_vcpu!(s10);
        riscv64_set_one_reg_to_vcpu!(s11);
        riscv64_set_one_reg_to_vcpu!(t3);
        riscv64_set_one_reg_to_vcpu!(t4);
        riscv64_set_one_reg_to_vcpu!(t5);
        riscv64_set_one_reg_to_vcpu!(t6);
        riscv64_set_one_reg_to_vcpu!(mode);

        Ok(())
    }

    #[cfg(target_arch = "x86_64")]
    /// Returns the vCPU special registers.
    fn get_sregs(&self) -> cpu::Result<SpecialRegisters> {
        Ok(self
            .fd
            .get_sregs()
            .map_err(|e| cpu::HypervisorCpuError::GetSpecialRegs(e.into()))?
            .into())
    }

    #[cfg(target_arch = "x86_64")]
    /// Sets the vCPU special registers using the `KVM_SET_SREGS` ioctl.
    fn set_sregs(&self, sregs: &SpecialRegisters) -> cpu::Result<()> {
        let sregs = (*sregs).into();
        self.fd
            .set_sregs(&sregs)
            .map_err(|e| cpu::HypervisorCpuError::SetSpecialRegs(e.into()))
    }

    #[cfg(target_arch = "x86_64")]
    /// Returns the floating point state (FPU) from the vCPU.
    fn get_fpu(&self) -> cpu::Result<FpuState> {
        Ok(self
            .fd
            .get_fpu()
            .map_err(|e| {
                cpu::HypervisorCpuError::GetFloatingPointRegs(e.into())
            })?
            .into())
    }

    #[cfg(target_arch = "x86_64")]
    /// Set the floating point state (FPU) of a vCPU using the `KVM_SET_FPU`
    /// ioctl.
    fn set_fpu(&self, fpu: &FpuState) -> cpu::Result<()> {
        let fpu: kvm_bindings::kvm_fpu = (*fpu).clone().into();
        self.fd.set_fpu(&fpu).map_err(|e| {
            cpu::HypervisorCpuError::SetFloatingPointRegs(e.into())
        })
    }

    #[cfg(target_arch = "x86_64")]
    /// X86 specific call to setup the CPUID registers.
    fn set_cpuid2(&self, cpuid: &[CpuIdEntry]) -> cpu::Result<()> {
        let cpuid: Vec<kvm_bindings::kvm_cpuid_entry2> =
            cpuid.iter().map(|e| (*e).into()).collect();
        let kvm_cpuid = <CpuId>::from_entries(&cpuid)
            .map_err(KvmError::CreateCpuId)
            .map_err(|e| cpu::HypervisorCpuError::SetCpuid(e.into()))?;

        self.fd
            .set_cpuid2(&kvm_cpuid)
            .map_err(|e| cpu::HypervisorCpuError::SetCpuid(e.into()))
    }

    #[cfg(target_arch = "x86_64")]
    /// X86 specific call to enable HyperV SynIC
    fn enable_hyperv_synic(&self) -> cpu::Result<()> {
        // Update the information about Hyper-V SynIC being enabled and
        // emulated as it will influence later which MSRs should be saved.
        self.hyperv_synic.store(true, Ordering::Release);

        let cap = kvm_enable_cap {
            cap: KVM_CAP_HYPERV_SYNIC,
            ..Default::default()
        };
        self.fd
            .enable_cap(&cap)
            .map_err(|e| cpu::HypervisorCpuError::EnableHyperVSyncIc(e.into()))
    }

    /// X86 specific call to retrieve the CPUID registers.
    #[cfg(target_arch = "x86_64")]
    fn get_cpuid2(&self, num_entries: usize) -> cpu::Result<Vec<CpuIdEntry>> {
        let kvm_cpuid = self
            .fd
            .get_cpuid2(num_entries)
            .map_err(|e| cpu::HypervisorCpuError::GetCpuid(e.into()))?;

        let v = kvm_cpuid.as_slice().iter().map(|e| (*e).into()).collect();

        Ok(v)
    }

    #[cfg(target_arch = "x86_64")]
    /// Returns the state of the LAPIC (Local Advanced Programmable Interrupt
    /// Controller).
    fn get_lapic(&self) -> cpu::Result<LapicState> {
        Ok(self
            .fd
            .get_lapic()
            .map_err(|e| cpu::HypervisorCpuError::GetlapicState(e.into()))?
            .into())
    }

    #[cfg(target_arch = "x86_64")]
    /// Sets the state of the LAPIC (Local Advanced Programmable Interrupt
    /// Controller).
    fn set_lapic(&self, klapic: &LapicState) -> cpu::Result<()> {
        let klapic: kvm_bindings::kvm_lapic_state = (*klapic).clone().into();
        self.fd
            .set_lapic(&klapic)
            .map_err(|e| cpu::HypervisorCpuError::SetLapicState(e.into()))
    }

    #[cfg(target_arch = "x86_64")]
    /// Returns the model-specific registers (MSR) for this vCPU.
    fn get_msrs(&self, msrs: &mut Vec<MsrEntry>) -> cpu::Result<usize> {
        let kvm_msrs: Vec<kvm_msr_entry> =
            msrs.iter().map(|e| (*e).into()).collect();
        let mut kvm_msrs = MsrEntries::from_entries(&kvm_msrs).unwrap();
        let succ = self
            .fd
            .get_msrs(&mut kvm_msrs)
            .map_err(|e| cpu::HypervisorCpuError::GetMsrEntries(e.into()))?;

        msrs[..succ].copy_from_slice(
            &kvm_msrs.as_slice()[..succ]
                .iter()
                .map(|e| (*e).into())
                .collect::<Vec<MsrEntry>>(),
        );

        Ok(succ)
    }

    #[cfg(target_arch = "x86_64")]
    /// Setup the model-specific registers (MSR) for this vCPU.
    /// Returns the number of MSR entries actually written.
    fn set_msrs(&self, msrs: &[MsrEntry]) -> cpu::Result<usize> {
        let kvm_msrs: Vec<kvm_msr_entry> =
            msrs.iter().map(|e| (*e).into()).collect();
        let kvm_msrs = MsrEntries::from_entries(&kvm_msrs).unwrap();
        self.fd
            .set_msrs(&kvm_msrs)
            .map_err(|e| cpu::HypervisorCpuError::SetMsrEntries(e.into()))
    }

    /// Returns the vcpu's current "multiprocessing state".
    fn get_mp_state(&self) -> cpu::Result<MpState> {
        Ok(self
            .fd
            .get_mp_state()
            .map_err(|e| cpu::HypervisorCpuError::GetMpState(e.into()))?
            .into())
    }

    /// Sets the vcpu's current "multiprocessing state".
    fn set_mp_state(&self, mp_state: MpState) -> cpu::Result<()> {
        self.fd
            .set_mp_state(mp_state.into())
            .map_err(|e| cpu::HypervisorCpuError::SetMpState(e.into()))
    }

    #[cfg(target_arch = "x86_64")]
    /// Translates guest virtual address to guest physical address using the
    /// `KVM_TRANSLATE` ioctl.
    fn translate_gva(&self, gva: u64, _flags: u64) -> cpu::Result<(u64, u32)> {
        let tr = self.fd.translate_gva(gva).map_err(|e| {
            cpu::HypervisorCpuError::TranslateVirtualAddress(e.into())
        })?;
        // tr.valid is set if the GVA is mapped to valid GPA.
        match tr.valid {
            0 => Err(cpu::HypervisorCpuError::TranslateVirtualAddress(
                KvmError::InvalidGva(gva).into(),
            )),
            _ => Ok((tr.physical_address, 0)),
        }
    }

    /// Triggers the running of the current virtual CPU returning an exit
    /// reason.
    fn run(&mut self) -> result::Result<cpu::VmExit, cpu::HypervisorCpuError> {
        match self.fd.run() {
            Ok(run) => match run {
                #[cfg(target_arch = "x86_64")]
                VcpuExit::IoIn(addr, data) => {
                    if let Some(vm_ops) = &self.vm_ops {
                        return vm_ops
                            .pio_read(addr.into(), data)
                            .map(|_| cpu::VmExit::Ignore)
                            .map_err(|e| {
                                cpu::HypervisorCpuError::RunVcpu(e.into())
                            });
                    }

                    Ok(cpu::VmExit::Ignore)
                }
                #[cfg(target_arch = "x86_64")]
                VcpuExit::IoOut(addr, data) => {
                    if let Some(vm_ops) = &self.vm_ops {
                        return vm_ops
                            .pio_write(addr.into(), data)
                            .map(|_| cpu::VmExit::Ignore)
                            .map_err(|e| {
                                cpu::HypervisorCpuError::RunVcpu(e.into())
                            });
                    }

                    Ok(cpu::VmExit::Ignore)
                }
                #[cfg(target_arch = "x86_64")]
                VcpuExit::IoapicEoi(vector) => {
                    Ok(cpu::VmExit::IoapicEoi(vector))
                }
                #[cfg(target_arch = "x86_64")]
                VcpuExit::Shutdown => {
                    error!("Guest likely triple-faulted");
                    Ok(cpu::VmExit::Reset)
                }
                // Practically unlikely, as KVM emulates the LAPIC and therefore
                // HLT
                VcpuExit::Hlt => {
                    error!(
                        "Received a HLT exit but KVM should handle this in kernel space"
                    );
                    Ok(cpu::VmExit::Reset)
                }

                #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
                VcpuExit::SystemEvent(event_type, flags) => {
                    use kvm_bindings::KVM_SYSTEM_EVENT_RESET;
                    use kvm_bindings::KVM_SYSTEM_EVENT_SHUTDOWN;
                    if event_type == KVM_SYSTEM_EVENT_RESET {
                        Ok(cpu::VmExit::Reset)
                    } else if event_type == KVM_SYSTEM_EVENT_SHUTDOWN {
                        Ok(cpu::VmExit::Shutdown)
                    } else {
                        Err(cpu::HypervisorCpuError::RunVcpu(
                            KvmError::UnexpectedSystemEvent {
                                event_type,
                                flags: flags.to_vec(),
                            }
                            .into(),
                        ))
                    }
                }

                VcpuExit::MmioRead(addr, data) => {
                    if let Some(vm_ops) = &self.vm_ops {
                        return vm_ops
                            .mmio_read(addr, data)
                            .map(|_| cpu::VmExit::Ignore)
                            .map_err(|e| {
                                cpu::HypervisorCpuError::RunVcpu(e.into())
                            });
                    }

                    Ok(cpu::VmExit::Ignore)
                }
                VcpuExit::MmioWrite(addr, data) => {
                    if let Some(vm_ops) = &self.vm_ops {
                        return vm_ops
                            .mmio_write(addr, data)
                            .map(|_| cpu::VmExit::Ignore)
                            .map_err(|e| {
                                cpu::HypervisorCpuError::RunVcpu(e.into())
                            });
                    }

                    Ok(cpu::VmExit::Ignore)
                }
                VcpuExit::Hyperv => Ok(cpu::VmExit::Hyperv),
                VcpuExit::Debug(_) => Ok(cpu::VmExit::Debug),
                #[cfg(feature = "sev_snp")]
                VcpuExit::Hypercall(hypercall) => match hypercall.nr {
                    KVM_HC_MAP_GPA_RANGE => {
                        *hypercall.ret = match Self::handle_map_gpa_range(
                            &self.vm_fd,
                            &self.memory_slots,
                            &self.memory_conversion_handler,
                            hypercall.args[0],
                            hypercall.args[1],
                            hypercall.args[2],
                        ) {
                            Ok(()) => 0,
                            Err(MapGpaRangeError::InvalidRange(
                                err @ GpaRangeValidationError::UnsupportedMemoryBackend,
                            )) => return Err(cpu::HypervisorCpuError::HcMapGpaRange(err)),
                            Err(MapGpaRangeError::MemoryConversion(err)) => return Err(err),
                            Err(
                                ref err @ MapGpaRangeError::SetMemoryAttributes {
                                    ref source, ..
                                },
                            ) => {
                                warn!("KVM_HC_MAP_GPA_RANGE: {err}: {source}");
                                libc::EINVAL as u64
                            }
                            Err(err) => {
                                debug!("KVM_HC_MAP_GPA_RANGE: {err}");
                                libc::EINVAL as u64
                            }
                        };
                        Ok(cpu::VmExit::Ignore)
                    }
                    nr => Err(cpu::HypervisorCpuError::RunVcpu(
                        KvmError::UnexpectedExit(format!("Hypercall({nr:#x})"))
                            .into(),
                    )),
                },

                #[cfg(feature = "sev_snp")]
                VcpuExit::MemoryFault { flags, gpa, size } => {
                    debug!(
                        "VcpuExit::MemoryFault: flags={flags:#x}, gpa={gpa:#x}, size={size:#x}"
                    );

                    const KVM_MEMORY_EXIT_FLAG_PRIVATE: u64 =
                        kvm_bindings::KVM_MEMORY_EXIT_FLAG_PRIVATE as u64;

                    if flags & !KVM_MEMORY_EXIT_FLAG_PRIVATE != 0 {
                        return Err(cpu::HypervisorCpuError::RunVcpu(
                            KvmError::UnknownMemoryFaultFlags(flags).into(),
                        ));
                    }

                    let attributes =
                        if flags & KVM_MEMORY_EXIT_FLAG_PRIVATE != 0 {
                            KVM_MEMORY_ATTRIBUTE_PRIVATE as u64
                        } else {
                            // the only attribute available is private, o/w 0
                            // https://docs.kernel.org/virt/kvm/api.html#kvm-set-memory-attributes
                            0u64
                        };

                    self.vm_fd
                        .set_memory_attributes(kvm_memory_attributes {
                            address: gpa,
                            size,
                            attributes,
                            flags: 0,
                        })
                        .map_err(|e| {
                            cpu::HypervisorCpuError::RunVcpu(e.into())
                        })?;

                    if attributes == 0 {
                        Self::punch_holes_in_guest_memfd(
                            &self.memory_slots,
                            gpa,
                            size,
                        );
                    }

                    Self::notify_memory_conversion_handler(
                        &self.memory_conversion_handler,
                        gpa,
                        size,
                        attributes == 0,
                    )?;

                    if attributes != 0 {
                        Self::discard_shared_mapping(
                            &self.memory_slots,
                            gpa,
                            size,
                        );
                    }

                    Ok(cpu::VmExit::Ignore)
                }

                r => Err(cpu::HypervisorCpuError::RunVcpu(
                    KvmError::UnexpectedExit(format!("{r:?}")).into(),
                )),
            },

            Err(e) => match e.errno() {
                libc::EAGAIN | libc::EINTR => Ok(cpu::VmExit::Ignore),
                _ => Err(cpu::HypervisorCpuError::RunVcpu(e.into())),
            },
        }
    }

    #[cfg(target_arch = "x86_64")]
    /// Let the guest know that it has been paused, which prevents from
    /// potential soft lockups when being resumed.
    fn notify_guest_clock_paused(&self) -> cpu::Result<()> {
        if let Err(e) = self.fd.kvmclock_ctrl() {
            // Linux kernel returns -EINVAL if the PV clock isn't yet
            // initialised which could be because we're still in
            // firmware or the guest doesn't use KVM clock.
            if e.errno() != libc::EINVAL {
                return Err(cpu::HypervisorCpuError::NotifyGuestClockPaused(
                    e.into(),
                ));
            }
        }

        Ok(())
    }

    #[cfg(not(target_arch = "riscv64"))]
    /// Sets debug registers to set hardware breakpoints and/or enable single
    /// step.
    fn set_guest_debug(
        &self,
        addrs: &[vm_memory::GuestAddress],
        singlestep: bool,
    ) -> cpu::Result<()> {
        let mut dbg = kvm_guest_debug {
            #[cfg(target_arch = "x86_64")]
            control: KVM_GUESTDBG_ENABLE | KVM_GUESTDBG_USE_HW_BP,
            #[cfg(target_arch = "aarch64")]
            control: KVM_GUESTDBG_ENABLE | KVM_GUESTDBG_USE_HW,
            ..Default::default()
        };
        if singlestep {
            dbg.control |= KVM_GUESTDBG_SINGLESTEP;
        }

        // Set the debug registers.
        // Here we assume that the number of addresses do not exceed what
        // `Hypervisor::get_guest_debug_hw_bps()` specifies.
        #[cfg(target_arch = "x86_64")]
        {
            // Set bits 9 and 10.
            // bit 9: GE (global exact breakpoint enable) flag.
            // bit 10: always 1.
            dbg.arch.debugreg[7] = 0x0600;

            for (i, addr) in addrs.iter().enumerate() {
                dbg.arch.debugreg[i] = addr.0;
                // Set global breakpoint enable flag
                dbg.arch.debugreg[7] |= 2 << (i * 2);
            }
        }
        #[cfg(target_arch = "aarch64")]
        {
            for (i, addr) in addrs.iter().enumerate() {
                // DBGBCR_EL1 (Debug Breakpoint Control Registers, D13.3.2):
                // bit 0: 1 (Enabled)
                // bit 1~2: 0b11 (PMC = EL1/EL0)
                // bit 5~8: 0b1111 (BAS = AArch64)
                // others: 0
                dbg.arch.dbg_bcr[i] = 0b1u64 | 0b110u64 | 0b1_1110_0000u64;
                // DBGBVR_EL1 (Debug Breakpoint Value Registers, D13.3.3):
                // bit 2~52: VA[2:52]
                dbg.arch.dbg_bvr[i] = (!0u64 >> 11) & addr.0;
            }
        }
        self.fd
            .set_guest_debug(&dbg)
            .map_err(|e| cpu::HypervisorCpuError::SetDebugRegs(e.into()))
    }

    #[cfg(target_arch = "aarch64")]
    fn vcpu_get_finalized_features(&self) -> i32 {
        kvm_bindings::KVM_ARM_VCPU_SVE as i32
    }

    #[cfg(target_arch = "aarch64")]
    fn vcpu_set_processor_features(
        &self,
        vm: &dyn crate::Vm,
        kvi: &mut crate::VcpuInit,
        id: u32,
        nested: bool,
    ) -> cpu::Result<()> {
        use std::arch::is_aarch64_feature_detected;
        #[allow(clippy::nonminimal_bool)]
        let sve_supported = is_aarch64_feature_detected!("sve")
            || is_aarch64_feature_detected!("sve2");

        let mut kvm_kvi: kvm_bindings::kvm_vcpu_init = (*kvi).into();

        // We already checked that the capability is supported.
        kvm_kvi.features[0] |= 1 << kvm_bindings::KVM_ARM_VCPU_PSCI_0_2;
        if nested {
            kvm_kvi.features[0] |= 1 << kvm_bindings::KVM_ARM_VCPU_HAS_EL2;
        }
        if vm
            .as_any()
            .downcast_ref::<KvmVm>()
            .unwrap()
            .check_extension(Cap::ArmPmuV3)
        {
            kvm_kvi.features[0] |= 1 << kvm_bindings::KVM_ARM_VCPU_PMU_V3;
        }

        if sve_supported
            && vm
                .as_any()
                .downcast_ref::<KvmVm>()
                .unwrap()
                .check_extension(Cap::ArmSve)
        {
            kvm_kvi.features[0] |= 1 << kvm_bindings::KVM_ARM_VCPU_SVE;
        }

        // Non-boot cpus are powered off initially.
        if id > 0 {
            kvm_kvi.features[0] |= 1 << kvm_bindings::KVM_ARM_VCPU_POWER_OFF;
        }

        *kvi = kvm_kvi.into();

        Ok(())
    }

    /// Return VcpuInit with default value set
    #[cfg(target_arch = "aarch64")]
    fn create_vcpu_init(&self) -> crate::VcpuInit {
        kvm_bindings::kvm_vcpu_init::default().into()
    }

    #[cfg(target_arch = "aarch64")]
    fn vcpu_init(&self, kvi: &crate::VcpuInit) -> cpu::Result<()> {
        let kvm_kvi: kvm_bindings::kvm_vcpu_init = (*kvi).into();
        self.fd
            .vcpu_init(&kvm_kvi)
            .map_err(|e| cpu::HypervisorCpuError::VcpuInit(e.into()))
    }

    #[cfg(target_arch = "aarch64")]
    fn vcpu_finalize(&self, feature: i32) -> cpu::Result<()> {
        self.fd
            .vcpu_finalize(&feature)
            .map_err(|e| cpu::HypervisorCpuError::VcpuFinalize(e.into()))
    }

    #[cfg(target_arch = "aarch64")]
    fn set_pre_finalize_regs(&self, regs: &[ExtendedReg]) -> cpu::Result<()> {
        for reg in regs {
            self.fd.set_one_reg(reg.id, &reg.data).map_err(|e| {
                cpu::HypervisorCpuError::SetExtendedRegister {
                    id: reg.id,
                    source: e.into(),
                }
            })?;
        }
        Ok(())
    }

    #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
    /// Gets a list of the guest registers that are supported for the
    /// KVM_GET_ONE_REG/KVM_SET_ONE_REG calls.
    fn get_reg_list(&self, reg_list: &mut RegList) -> cpu::Result<()> {
        let mut kvm_reg_list: kvm_bindings::RegList = reg_list.clone().into();
        self.fd.get_reg_list(&mut kvm_reg_list).map_err(
            |e: kvm_ioctls::Error| {
                cpu::HypervisorCpuError::GetRegList(e.into())
            },
        )?;
        *reg_list = kvm_reg_list.into();
        Ok(())
    }

    /// Gets the value of a system register
    #[cfg(target_arch = "aarch64")]
    fn get_sys_reg(&self, sys_reg: u32) -> cpu::Result<u64> {
        //
        // Arm Architecture Reference Manual defines the encoding of
        // AArch64 system registers, see
        // https://developer.arm.com/documentation/ddi0487 (chapter D12).
        // While KVM defines another ID for each AArch64 system register,
        // which is used in calling `KVM_G/SET_ONE_REG` to access a system
        // register of a guest.
        // A mapping exists between the Arm standard encoding and the KVM ID.
        // This function takes the standard u32 ID as input parameter, converts
        // it to the corresponding KVM ID, and call `KVM_GET_ONE_REG` API to
        // get the value of the system parameter.
        //
        let id: u64 = KVM_REG_ARM64
            | KVM_REG_SIZE_U64
            | KVM_REG_ARM64_SYSREG as u64
            | ((((sys_reg) >> 5)
                & (KVM_REG_ARM64_SYSREG_OP0_MASK
                    | KVM_REG_ARM64_SYSREG_OP1_MASK
                    | KVM_REG_ARM64_SYSREG_CRN_MASK
                    | KVM_REG_ARM64_SYSREG_CRM_MASK
                    | KVM_REG_ARM64_SYSREG_OP2_MASK)) as u64);
        let mut bytes = [0_u8; 8];
        self.fd.get_one_reg(id, &mut bytes).map_err(|e| {
            cpu::HypervisorCpuError::GetSysRegister {
                id,
                source: e.into(),
            }
        })?;
        Ok(u64::from_le_bytes(bytes))
    }

    /// Gets the guest virtual counter via `KVM_REG_ARM_TIMER_CNT`.
    #[cfg(target_arch = "aarch64")]
    fn get_cntvct(&self) -> cpu::Result<u64> {
        let mut bytes = [0_u8; 8];
        self.fd
            .get_one_reg(KVM_REG_ARM_TIMER_CNT, &mut bytes)
            .map_err(|e| cpu::HypervisorCpuError::GetSysRegister {
                id: KVM_REG_ARM_TIMER_CNT,
                source: e.into(),
            })?;
        Ok(u64::from_le_bytes(bytes))
    }

    /// Sets the guest virtual counter via `KVM_REG_ARM_TIMER_CNT`.
    #[cfg(target_arch = "aarch64")]
    fn set_cntvct(&self, val: u64) -> cpu::Result<()> {
        self.fd
            .set_one_reg(KVM_REG_ARM_TIMER_CNT, &val.to_le_bytes())
            .map_err(|e| cpu::HypervisorCpuError::SetSysRegister {
                id: KVM_REG_ARM_TIMER_CNT,
                source: e.into(),
            })?;
        Ok(())
    }

    #[cfg(target_arch = "riscv64")]
    fn get_timebase_frequency(&self) -> cpu::Result<u64> {
        use kvm_bindings::kvm_riscv_timer;
        let freq_offset = offset_of!(kvm_riscv_timer, frequency);
        let id = riscv64_reg_id!(KVM_REG_RISCV_TIMER, freq_offset);
        let mut freq_bytes = [0u8; 8];
        self.fd.get_one_reg(id, &mut freq_bytes).map_err(|e| {
            cpu::HypervisorCpuError::GetSysRegister {
                id,
                source: e.into(),
            }
        })?;
        Ok(u64::from_le_bytes(freq_bytes))
    }

    /// Configure core registers for a given CPU.
    #[cfg(target_arch = "aarch64")]
    fn setup_regs(
        &self,
        cpu_id: u32,
        boot_ip: u64,
        fdt_start: u64,
        nested: bool,
    ) -> cpu::Result<()> {
        // Get the register index of the PSTATE (Processor State) register.
        let pstate = offset_of!(kvm_regs, regs.pstate);
        let pstate_value = if nested {
            regs::PSTATE_FAULT_BITS_64_EL2H
        } else {
            regs::PSTATE_FAULT_BITS_64_EL1H
        };
        self.fd
            .set_one_reg(
                arm64_core_reg_id!(KVM_REG_SIZE_U64, pstate),
                &pstate_value.to_le_bytes(),
            )
            .map_err(|e| {
                cpu::HypervisorCpuError::SetAarchCoreRegister(e.into())
            })?;

        // Other vCPUs are powered off initially awaiting PSCI wakeup.
        if cpu_id == 0 {
            // Setting the PC (Processor Counter) to the current program address
            // (kernel address).
            let pc = offset_of!(kvm_regs, regs.pc);
            self.fd
                .set_one_reg(
                    arm64_core_reg_id!(KVM_REG_SIZE_U64, pc),
                    &boot_ip.to_le_bytes(),
                )
                .map_err(|e| {
                    cpu::HypervisorCpuError::SetAarchCoreRegister(e.into())
                })?;

            // Last mandatory thing to set -> the address pointing to the FDT
            // (also called DTB). "The device tree blob (dtb) must
            // be placed on an 8-byte boundary and must not exceed 2 megabytes in size." -> https://www.kernel.org/doc/Documentation/arm64/booting.txt.
            // We are choosing to place it the end of DRAM. See `get_fdt_addr`.
            let regs0 = offset_of!(kvm_regs, regs.regs);
            self.fd
                .set_one_reg(
                    arm64_core_reg_id!(KVM_REG_SIZE_U64, regs0),
                    &fdt_start.to_le_bytes(),
                )
                .map_err(|e| {
                    cpu::HypervisorCpuError::SetAarchCoreRegister(e.into())
                })?;
        }
        Ok(())
    }

    #[cfg(target_arch = "riscv64")]
    /// Configure registers for a given RISC-V CPU.
    fn setup_regs(
        &self,
        cpu_id: u32,
        boot_ip: u64,
        fdt_start: u64,
    ) -> cpu::Result<()> {
        // Setting the A0 () to the hartid of this CPU.
        let a0 = offset_of!(kvm_riscv_core, regs.a0);
        self.fd
            .set_one_reg(
                riscv64_reg_id!(KVM_REG_RISCV_CORE, a0),
                &u64::from(cpu_id).to_le_bytes(),
            )
            .map_err(|e| {
                cpu::HypervisorCpuError::SetRiscvCoreRegister(e.into())
            })?;

        // Setting the PC (Processor Counter) to the current program address
        // (kernel address).
        let pc = offset_of!(kvm_riscv_core, regs.pc);
        self.fd
            .set_one_reg(
                riscv64_reg_id!(KVM_REG_RISCV_CORE, pc),
                &boot_ip.to_le_bytes(),
            )
            .map_err(|e| {
                cpu::HypervisorCpuError::SetRiscvCoreRegister(e.into())
            })?;

        // Last mandatory thing to set -> the address pointing to the FDT (also
        // called DTB).
        //
        // In an earlier version of https://www.kernel.org/doc/Documentation/arch/riscv/boot.rst:
        // "The device tree blob (dtb) must be placed on an 8-byte boundary and
        // must not exceed 64 kilobytes in size."
        let a1 = offset_of!(kvm_riscv_core, regs.a1);
        self.fd
            .set_one_reg(
                riscv64_reg_id!(KVM_REG_RISCV_CORE, a1),
                &fdt_start.to_le_bytes(),
            )
            .map_err(|e| {
                cpu::HypervisorCpuError::SetRiscvCoreRegister(e.into())
            })?;

        Ok(())
    }

    #[cfg(target_arch = "x86_64")]
    /// Get the current CPU state
    ///
    /// Ordering requirements:
    ///
    /// KVM_GET_MP_STATE calls kvm_apic_accept_events(), which might modify
    /// vCPU/LAPIC state. As such, it must be done before most everything
    /// else, otherwise we cannot restore everything and expect it to work.
    ///
    /// KVM_GET_VCPU_EVENTS/KVM_SET_VCPU_EVENTS is unsafe if other vCPUs are
    /// still running.
    ///
    /// KVM_GET_LAPIC may change state of LAPIC before returning it.
    ///
    /// GET_VCPU_EVENTS should probably be last to save. The code looks as
    /// it might as well be affected by internal state modifications of the
    /// GET ioctls.
    ///
    /// SREGS saves/restores a pending interrupt, similar to what
    /// VCPU_EVENTS also does.
    ///
    /// GET_MSRS requires a prepopulated data structure to do something
    /// meaningful. For SET_MSRS it will then contain good data.
    ///
    /// # Example
    ///
    /// ```rust
    /// # use hypervisor::kvm::KvmHypervisor;
    /// # use std::sync::Arc;
    /// # use hypervisor::HypervisorVmConfig;
    /// let kvm = KvmHypervisor::new().unwrap();
    /// let hv = Arc::new(kvm);
    /// let vm = hv.create_vm(HypervisorVmConfig::default()).expect("new VM fd creation failed");
    /// vm.enable_split_irq().unwrap();
    /// let vcpu = vm.create_vcpu(0, None, Default::default()).unwrap();
    /// let state = vcpu.state().unwrap();
    /// ```
    fn state(&self) -> cpu::Result<CpuState> {
        let cpuid = self.get_cpuid2(kvm_bindings::KVM_MAX_CPUID_ENTRIES)?;
        let mp_state = self.get_mp_state()?.into();
        let regs = self.get_regs()?;
        let sregs = self.get_sregs()?;
        let xsave = self.get_xsave2()?;
        let xcrs: ExtendedControlRegisters = if self.has_xcrs {
            self.get_xcrs()?
        } else {
            Default::default()
        };
        let lapic_state = self.get_lapic()?;
        let fpu = self.get_fpu()?;
        let nested_state = self.nested_state()?;

        // Try to get all MSRs based on the list previously retrieved from KVM.
        // If the number of MSRs obtained from GET_MSRS is different from the
        // expected amount, we fallback onto a slower method by getting MSRs
        // by chunks. This is the only way to make sure we try to get as many
        // MSRs as possible, even if some MSRs are not supported.
        let mut msr_entries = self.msrs.clone();

        // Save extra MSRs if the Hyper-V synthetic interrupt controller is
        // emulated.
        let hyperv_synic = self.hyperv_synic.load(Ordering::Acquire);
        if hyperv_synic {
            let hyperv_synic_msrs = vec![
                0x40000020, 0x40000021, 0x40000080, 0x40000081, 0x40000082,
                0x40000083, 0x40000084, 0x40000090, 0x40000091, 0x40000092,
                0x40000093, 0x40000094, 0x40000095, 0x40000096, 0x40000097,
                0x40000098, 0x40000099, 0x4000009a, 0x4000009b, 0x4000009c,
                0x4000009d, 0x4000009e, 0x4000009f, 0x400000b0, 0x400000b1,
                0x400000b2, 0x400000b3, 0x400000b4, 0x400000b5, 0x400000b6,
                0x400000b7,
            ];
            for index in hyperv_synic_msrs {
                let msr = kvm_msr_entry {
                    index,
                    ..Default::default()
                };
                msr_entries.push(msr.into());
            }
        }

        let expected_num_msrs = msr_entries.len();
        let num_msrs = self.get_msrs(&mut msr_entries)?;
        let msrs = if num_msrs == expected_num_msrs {
            msr_entries
        } else {
            let mut faulty_msr_index = num_msrs;
            let mut msr_entries_tmp = msr_entries[..faulty_msr_index].to_vec();

            loop {
                warn!(
                    "Detected faulty MSR 0x{:x} while getting MSRs",
                    msr_entries[faulty_msr_index].index
                );

                // Skip the first bad MSR
                let start_pos = faulty_msr_index + 1;

                let mut sub_msr_entries = msr_entries[start_pos..].to_vec();
                let num_msrs = self.get_msrs(&mut sub_msr_entries)?;

                msr_entries_tmp.extend(&sub_msr_entries[..num_msrs]);

                if num_msrs == sub_msr_entries.len() {
                    break;
                }

                faulty_msr_index = start_pos + num_msrs;
            }

            msr_entries_tmp
        };

        let vcpu_events = self.get_vcpu_events()?;
        let tsc_khz = self.tsc_khz()?;
        let guest_has_shstk = cpuid.iter().any(|e| {
            e.function == 7 && e.index == 0 && e.ecx & (1 << SHSTK_ECX_BIT) != 0
        });
        // A vCPU paused in user mode keeps its live SSP here, not in
        // MSR_IA32_PL3_SSP.
        let guest_ssp = if guest_has_shstk {
            let mut ssp = [0_u8; 8];
            self.fd
                .get_one_reg(kvm_x86_reg_kvm(KVM_REG_GUEST_SSP), &mut ssp)
                .map_err(|e| cpu::HypervisorCpuError::GetRegister(e.into()))?;
            Some(u64::from_le_bytes(ssp))
        } else {
            None
        };

        Ok(VcpuKvmState {
            cpuid,
            msrs,
            vcpu_events,
            regs: regs.into(),
            sregs: sregs.into(),
            fpu,
            lapic_state,
            xsave,
            xcrs,
            mp_state,
            tsc_khz,
            nested_state,
            hyperv_synic,
            guest_ssp,
        }
        .into())
    }

    /// Get the current AArch64 CPU state
    #[cfg(target_arch = "aarch64")]
    fn state(&self) -> cpu::Result<CpuState> {
        let mut state = VcpuKvmState {
            mp_state: self.get_mp_state()?.into(),
            ..Default::default()
        };

        // Get core registers
        state.core_regs = self.get_regs()?.into();

        // Call KVM_GET_REG_LIST to get all registers available to the guest.
        // ARM64_REGS_MAX in kvm-bindings caps this at 500.
        let mut reg_list = kvm_bindings::RegList::new(500).unwrap();
        self.fd
            .get_reg_list(&mut reg_list)
            .map_err(|e| cpu::HypervisorCpuError::GetRegList(e.into()))?;

        let mut sys_regs: Vec<kvm_bindings::kvm_one_reg> = Vec::new();
        let mut pre_finalize_regs: Vec<ExtendedReg> = Vec::new();
        let mut extended_regs: Vec<ExtendedReg> = Vec::new();
        let mut has_sve = false;

        for regid in reg_list.as_slice().iter().copied() {
            if (regid & KVM_REG_ARM_COPROC_MASK as u64)
                == KVM_REG_ARM_CORE as u64
            {
                // Handled by get_regs() above.
            } else if is_system_register(regid) {
                let mut bytes = [0_u8; 8];
                self.fd.get_one_reg(regid, &mut bytes).map_err(|e| {
                    cpu::HypervisorCpuError::GetSysRegister {
                        id: regid,
                        source: e.into(),
                    }
                })?;
                sys_regs.push(kvm_bindings::kvm_one_reg {
                    id: regid,
                    addr: u64::from_le_bytes(bytes),
                });
            } else if is_sve_register(regid) {
                let size = reg_size(regid);
                let mut bytes = vec![0u8; size];
                self.fd.get_one_reg(regid, &mut bytes).map_err(|e| {
                    cpu::HypervisorCpuError::GetExtendedRegister {
                        id: regid,
                        source: e.into(),
                    }
                })?;
                has_sve = true;
                let reg = ExtendedReg {
                    id: regid,
                    data: bytes,
                };
                if PRE_FINALIZE_IDS.contains(&regid) {
                    pre_finalize_regs.push(reg);
                } else {
                    extended_regs.push(reg);
                }
            } else {
                return Err(cpu::HypervisorCpuError::GetExtendedRegister {
                    id: regid,
                    source: KvmError::UnsupportedRegisterFamily.into(),
                });
            }
        }

        if !has_sve {
            self.get_fpsimd_regs(&mut state.core_regs)?;
        }

        state.sys_regs = sys_regs;
        state.pre_finalize_regs = pre_finalize_regs;
        state.extended_regs = extended_regs;

        Ok(state.into())
    }

    #[cfg(target_arch = "riscv64")]
    /// Get the current RISC-V 64-bit CPU state
    fn state(&self) -> cpu::Result<CpuState> {
        let mut state = VcpuKvmState {
            mp_state: self.get_mp_state()?.into(),
            ..Default::default()
        };
        // Get core registers
        state.core_regs = self.get_regs()?.into();

        // Get non-core register
        // Call KVM_GET_REG_LIST to get all registers available to the guest.
        // For RISC-V 64-bit there are around 200 registers.
        let mut sys_regs: Vec<kvm_bindings::kvm_one_reg> = Vec::new();
        let mut reg_list = kvm_bindings::RegList::new(200).unwrap();
        self.fd
            .get_reg_list(&mut reg_list)
            .map_err(|e| cpu::HypervisorCpuError::GetRegList(e.into()))?;

        // At this point reg_list should contain:
        // - core registers
        // - config registers
        // - timer registers
        // - control and status registers
        // - AIA control and status registers
        // - smstateen control and status registers
        // - sbi_sta control and status registers.
        //
        // The register list contains the number of registers and their ids. We
        // will be needing to call KVM_GET_ONE_REG on each id in order to save
        // all of them. We carve out from the list the core registers which are
        // represented in the kernel by `kvm_riscv_core` structure and for which
        // we can calculate the id based on the offset in the structure.
        reg_list.retain(|regid| is_non_core_register(*regid));

        // Now, for the rest of the registers left in the previously fetched
        // register list, we are simply calling KVM_GET_ONE_REG.
        let indices = reg_list.as_slice();
        for index in indices.iter() {
            let mut bytes = [0_u8; 8];
            self.fd.get_one_reg(*index, &mut bytes).map_err(|e| {
                cpu::HypervisorCpuError::GetSysRegister {
                    id: *index,
                    source: e.into(),
                }
            })?;
            sys_regs.push(kvm_bindings::kvm_one_reg {
                id: *index,
                addr: u64::from_le_bytes(bytes),
            });
        }

        state.non_core_regs = sys_regs;

        Ok(state.into())
    }

    #[cfg(target_arch = "x86_64")]
    /// Restore the previously saved CPU state
    ///
    /// Ordering requirements:
    ///
    /// KVM_GET_VCPU_EVENTS/KVM_SET_VCPU_EVENTS is unsafe if other vCPUs are
    /// still running.
    ///
    /// Some SET ioctls (like set_mp_state) depend on kvm_vcpu_is_bsp(), so
    /// if we ever change the BSP, we have to do that before restoring anything.
    /// The same seems to be true for CPUID stuff.
    ///
    /// SREGS saves/restores a pending interrupt, similar to what
    /// VCPU_EVENTS also does.
    ///
    /// SET_REGS clears pending exceptions unconditionally, thus, it must be
    /// done before SET_VCPU_EVENTS, which restores it.
    ///
    /// SET_LAPIC must come after SET_SREGS, because the latter restores
    /// the apic base msr.
    ///
    /// SET_LAPIC must come before SET_MSRS, because the TSC deadline MSR
    /// only restores successfully, when the LAPIC is correctly configured.
    ///
    /// Arguments: CpuState
    /// # Example
    ///
    /// ```rust
    /// # use hypervisor::kvm::KvmHypervisor;
    /// # use hypervisor::HypervisorVmConfig;
    /// # use std::sync::Arc;
    /// let kvm = KvmHypervisor::new().unwrap();
    /// let hv = Arc::new(kvm);
    /// let vm = hv.create_vm(HypervisorVmConfig::default()).expect("new VM fd creation failed");
    /// vm.enable_split_irq().unwrap();
    /// let vcpu = vm.create_vcpu(0, None, Default::default()).unwrap();
    /// let state = vcpu.state().unwrap();
    /// vcpu.set_state(&state).unwrap();
    /// ```
    fn set_state(&self, state: &CpuState) -> cpu::Result<()> {
        let state: VcpuKvmState = state.clone().into();
        self.set_cpuid2(&state.cpuid)?;
        self.set_mp_state(state.mp_state.into())?;
        self.set_regs(&state.regs.into())?;
        self.set_sregs(&state.sregs.into())?;
        self.set_xsave2(&state.xsave)?;
        if self.has_xcrs {
            self.set_xcrs(&state.xcrs)?;
        }
        self.set_lapic(&state.lapic_state)?;
        self.set_fpu(&state.fpu)?;

        if let Some(freq) = state.tsc_khz {
            self.set_tsc_khz(freq)?;
        }

        if state.hyperv_synic {
            self.enable_hyperv_synic()?;
        }

        // Try to set all MSRs previously stored.
        // If the number of MSRs set from SET_MSRS is different from the
        // expected amount, we fallback onto a slower method by setting MSRs
        // by chunks. This is the only way to make sure we try to set as many
        // MSRs as possible, even if some MSRs are not supported.
        let expected_num_msrs = state.msrs.len();
        let num_msrs = self.set_msrs(&state.msrs)?;
        if num_msrs != expected_num_msrs {
            let mut faulty_msr_index = num_msrs;
            let mut failed_feature_msrs = Vec::new();
            loop {
                let msr_address = state.msrs[faulty_msr_index].index;
                warn!(
                    "Detected faulty MSR {msr_address:#x} while setting MSRs"
                );

                if self.feature_msrs.iter().any(|msr| msr.index == msr_address)
                {
                    failed_feature_msrs
                        .push((msr_address, state.msrs[faulty_msr_index].data));
                }

                // Skip the first bad MSR
                let start_pos = faulty_msr_index + 1;

                let sub_msr_entries = &state.msrs[start_pos..];

                let num_msrs = self.set_msrs(sub_msr_entries)?;

                if num_msrs == sub_msr_entries.len() {
                    break;
                }

                faulty_msr_index = start_pos + num_msrs;
            }
            if !failed_feature_msrs.is_empty() {
                return Err(cpu::HypervisorCpuError::RestoreFeatureMsr {
                    msrs: failed_feature_msrs,
                });
            }
        }

        if let Some(nested_state) = state.nested_state {
            self.set_nested_state(&nested_state)?;
        }

        if let Some(ssp) = state.guest_ssp {
            self.fd
                .set_one_reg(
                    kvm_x86_reg_kvm(KVM_REG_GUEST_SSP),
                    &ssp.to_le_bytes(),
                )
                .map_err(|e| cpu::HypervisorCpuError::SetRegister(e.into()))?;
        }

        self.set_vcpu_events(&state.vcpu_events)?;

        Ok(())
    }

    /// Restore the previously saved AArch64 CPU state
    #[cfg(target_arch = "aarch64")]
    fn set_state(&self, state: &CpuState) -> cpu::Result<()> {
        let state: VcpuKvmState = state.clone().into();

        // Set core registers
        self.set_regs(&state.core_regs.into())?;

        let mut has_sve = state
            .pre_finalize_regs
            .iter()
            .any(|r| is_sve_register(r.id));
        for reg in &state.extended_regs {
            has_sve |= is_sve_register(reg.id);
            self.fd.set_one_reg(reg.id, &reg.data).map_err(|e| {
                cpu::HypervisorCpuError::SetExtendedRegister {
                    id: reg.id,
                    source: e.into(),
                }
            })?;
        }
        if !has_sve {
            self.set_fpsimd_regs(&state.core_regs)?;
        }

        // Set system registers
        for reg in &state.sys_regs {
            self.fd
                .set_one_reg(reg.id, &reg.addr.to_le_bytes())
                .map_err(|e| cpu::HypervisorCpuError::SetSysRegister {
                    id: reg.id,
                    source: e.into(),
                })?;
        }

        self.set_mp_state(state.mp_state.into())?;

        Ok(())
    }

    #[cfg(target_arch = "riscv64")]
    /// Restore the previously saved RISC-V 64-bit CPU state
    fn set_state(&self, state: &CpuState) -> cpu::Result<()> {
        let state: VcpuKvmState = state.clone().into();
        // Set core registers
        self.set_regs(&state.core_regs.into())?;
        // Set system registers
        for reg in &state.non_core_regs {
            self.fd
                .set_one_reg(reg.id, &reg.addr.to_le_bytes())
                .map_err(|e| cpu::HypervisorCpuError::SetSysRegister {
                    id: reg.id,
                    source: e.into(),
                })?;
        }

        self.set_mp_state(state.mp_state.into())?;

        Ok(())
    }

    /// Set the "immediate_exit" state
    fn set_immediate_exit(&mut self, exit: bool) {
        self.fd.set_kvm_immediate_exit(exit.into());
    }

    #[cfg(target_arch = "x86_64")]
    /// Return the list of initial MSR entries for a VCPU
    fn boot_msr_entries(&self) -> Vec<MsrEntry> {
        let mut boot_entries = self.feature_msrs.clone();

        boot_entries.extend([
            msr!(msr_index::MSR_IA32_SYSENTER_CS),
            msr!(msr_index::MSR_IA32_SYSENTER_ESP),
            msr!(msr_index::MSR_IA32_SYSENTER_EIP),
            msr!(msr_index::MSR_STAR),
            msr!(msr_index::MSR_CSTAR),
            msr!(msr_index::MSR_LSTAR),
            msr!(msr_index::MSR_KERNEL_GS_BASE),
            msr!(msr_index::MSR_SYSCALL_MASK),
            msr!(msr_index::MSR_IA32_TSC),
            msr_data!(
                msr_index::MSR_IA32_MISC_ENABLE,
                msr_index::MSR_IA32_MISC_ENABLE_FAST_STRING as u64
            ),
            msr_data!(
                msr_index::MSR_MTRRdefType,
                MTRR_ENABLE | MTRR_MEM_TYPE_WB
            ),
        ]);

        boot_entries
    }

    #[cfg(target_arch = "aarch64")]
    fn has_pmu_support(&self) -> bool {
        let cpu_attr = kvm_bindings::kvm_device_attr {
            group: kvm_bindings::KVM_ARM_VCPU_PMU_V3_CTRL,
            attr: u64::from(kvm_bindings::KVM_ARM_VCPU_PMU_V3_INIT),
            addr: 0x0,
            flags: 0,
        };
        self.fd.has_device_attr(&cpu_attr).is_ok()
    }

    #[cfg(target_arch = "aarch64")]
    fn init_pmu(&self, irq: u32) -> cpu::Result<()> {
        let cpu_attr = kvm_bindings::kvm_device_attr {
            group: kvm_bindings::KVM_ARM_VCPU_PMU_V3_CTRL,
            attr: u64::from(kvm_bindings::KVM_ARM_VCPU_PMU_V3_INIT),
            addr: 0x0,
            flags: 0,
        };
        let cpu_attr_irq = kvm_bindings::kvm_device_attr {
            group: kvm_bindings::KVM_ARM_VCPU_PMU_V3_CTRL,
            attr: u64::from(kvm_bindings::KVM_ARM_VCPU_PMU_V3_IRQ),
            addr: &raw const irq as u64,
            flags: 0,
        };
        self.fd
            .set_device_attr(&cpu_attr_irq)
            .map_err(|e| cpu::HypervisorCpuError::InitializePmu(e.into()))?;
        self.fd
            .set_device_attr(&cpu_attr)
            .map_err(|e| cpu::HypervisorCpuError::InitializePmu(e.into()))
    }

    #[cfg(target_arch = "x86_64")]
    /// Get the frequency of the TSC if available
    fn tsc_khz(&self) -> cpu::Result<Option<u32>> {
        match self.fd.get_tsc_khz() {
            Err(e) => {
                if e.errno() == libc::EIO {
                    Ok(None)
                } else {
                    Err(cpu::HypervisorCpuError::GetTscKhz(e.into()))
                }
            }
            Ok(v) => Ok(Some(v)),
        }
    }

    #[cfg(target_arch = "x86_64")]
    /// Set the frequency of the TSC if available
    fn set_tsc_khz(&self, freq: u32) -> cpu::Result<()> {
        match self.fd.set_tsc_khz(freq) {
            Err(e) => {
                if e.errno() == libc::EIO {
                    Ok(())
                } else {
                    Err(cpu::HypervisorCpuError::SetTscKhz(e.into()))
                }
            }
            Ok(_) => Ok(()),
        }
    }

    #[cfg(target_arch = "x86_64")]
    /// Read the vCPU's L1 TSC offset.
    fn tsc_offset(&self) -> cpu::Result<Option<u64>> {
        let mut offset = 0u64;
        let attr = Self::tsc_offset_attr(&raw mut offset as u64);
        // SAFETY: FFI call; `attr.addr` points to `offset`, filled in by the
        // kernel.
        let ret =
            unsafe { ioctl_with_ref(&self.fd, KVM_GET_DEVICE_ATTR(), &attr) };
        if ret < 0 {
            return Err(cpu::HypervisorCpuError::GetTscOffset(
                io::Error::last_os_error().into(),
            ));
        }
        Ok(Some(offset))
    }

    #[cfg(target_arch = "x86_64")]
    /// Set the vCPU's L1 TSC offset.
    fn set_tsc_offset(&self, offset: u64) -> cpu::Result<()> {
        let attr = Self::tsc_offset_attr(&raw const offset as u64);
        // SAFETY: FFI call; `attr.addr` points to `offset`, read by the kernel.
        let ret =
            unsafe { ioctl_with_ref(&self.fd, KVM_SET_DEVICE_ATTR(), &attr) };
        if ret < 0 {
            return Err(cpu::HypervisorCpuError::SetTscOffset(
                io::Error::last_os_error().into(),
            ));
        }
        Ok(())
    }

    #[cfg(target_arch = "x86_64")]
    /// Trigger NMI interrupt
    fn nmi(&self) -> cpu::Result<()> {
        match self.fd.nmi() {
            Err(e) => {
                if e.errno() == libc::EIO {
                    Ok(())
                } else {
                    Err(cpu::HypervisorCpuError::Nmi(e.into()))
                }
            }
            Ok(_) => Ok(()),
        }
    }

    #[cfg(feature = "sev_snp")]
    fn setup_sev_snp_regs(
        &self,
        vmsa: SevVmsa,
        nested: bool,
    ) -> cpu::Result<()> {
        let mut sregs =
            self.fd.get_sregs().map_err(|e: kvm_ioctls::Error| {
                cpu::HypervisorCpuError::GetSpecialRegs(e.into())
            })?;
        sregs.cs = make_segment(vmsa.cs);
        sregs.ds = make_segment(vmsa.ds);
        sregs.es = make_segment(vmsa.es);
        sregs.fs = make_segment(vmsa.fs);
        sregs.gs = make_segment(vmsa.gs);
        sregs.ss = make_segment(vmsa.ss);
        sregs.tr = make_segment(vmsa.tr);
        sregs.ldt = make_segment(vmsa.ldtr);

        sregs.cr0 = vmsa.cr0;
        sregs.cr4 = vmsa.cr4;
        sregs.cr3 = vmsa.cr3;
        let svme = u64::from(msr_index::EFER_SVME);
        // Guest CPUID is configured later, so KVM_SET_SREGS rejects SVME even
        // for nested guests. Restore it through KVM_SET_MSRS below.
        sregs.efer = vmsa.efer & !svme;

        sregs.idt.base = vmsa.idtr.base;
        sregs.idt.limit =
            vmsa.idtr
                .limit
                .try_into()
                .map_err(|e: num::TryFromIntError| {
                    cpu::HypervisorCpuError::SetSpecialRegs(e.into())
                })?;
        sregs.gdt.base = vmsa.gdtr.base;
        sregs.gdt.limit =
            vmsa.gdtr
                .limit
                .try_into()
                .map_err(|e: num::TryFromIntError| {
                    cpu::HypervisorCpuError::SetSpecialRegs(e.into())
                })?;
        self.fd.set_sregs(&sregs).map_err(|e: kvm_ioctls::Error| {
            cpu::HypervisorCpuError::SetSpecialRegs(e.into())
        })?;

        if nested && vmsa.efer & svme != 0 {
            let efer_entry = MsrEntry {
                index: msr_index::MSR_EFER,
                data: vmsa.efer,
            };
            if self.set_msrs(&[efer_entry])? != 1 {
                return Err(cpu::HypervisorCpuError::SetMsrEntries(
                    KvmError::SetEfer.into(),
                ));
            }
        }

        let mut regs = self.fd.get_regs().map_err(|e: kvm_ioctls::Error| {
            cpu::HypervisorCpuError::GetRegister(e.into())
        })?;
        regs.rip = vmsa.rip;
        regs.rdx = vmsa.rdx;
        regs.rflags = vmsa.rflags;
        regs.rsp = vmsa.rsp;
        regs.rax = vmsa.rax;
        regs.rbx = vmsa.rbx;
        regs.rcx = vmsa.rcx;
        regs.rbp = vmsa.rbp;
        regs.rsi = vmsa.rsi;
        regs.rdi = vmsa.rdi;
        regs.r8 = vmsa.r8;
        regs.r9 = vmsa.r9;
        regs.r10 = vmsa.r10;
        regs.r11 = vmsa.r11;
        regs.r12 = vmsa.r12;
        regs.r13 = vmsa.r13;
        regs.r14 = vmsa.r14;
        regs.r15 = vmsa.r15;

        self.fd.set_regs(&regs).map_err(|e: kvm_ioctls::Error| {
            cpu::HypervisorCpuError::SetRegister(e.into())
        })?;

        Ok(())
    }

    fn hypervisor_type(&self) -> HypervisorType {
        HypervisorType::Kvm
    }
}

#[cfg(target_arch = "aarch64")]
impl KvmVcpu {
    fn get_fpsimd_regs(&self, regs: &mut kvm_regs) -> cpu::Result<()> {
        // Floating point registers are stored in the user_fpsimd_state in the
        // kernel: https://elixir.bootlin.com/linux/v4.9.62/source/arch/arm64/include/uapi/asm/kvm.h#L53
        let mut off = offset_of!(kvm_regs, fp_regs.vregs);
        for vreg in &mut regs.fp_regs.vregs {
            let mut bytes = [0_u8; 16];
            self.fd
                .get_one_reg(
                    arm64_core_reg_id!(KVM_REG_SIZE_U128, off),
                    &mut bytes,
                )
                .map_err(|e| {
                    cpu::HypervisorCpuError::GetAarchCoreRegister(e.into())
                })?;
            *vreg = u128::from_le_bytes(bytes);
            off += size_of::<u128>();
        }

        // Floating-point Status Register
        let off = offset_of!(kvm_regs, fp_regs.fpsr);
        let mut bytes = [0_u8; 4];
        self.fd
            .get_one_reg(arm64_core_reg_id!(KVM_REG_SIZE_U32, off), &mut bytes)
            .map_err(|e| {
                cpu::HypervisorCpuError::GetAarchCoreRegister(e.into())
            })?;
        regs.fp_regs.fpsr = u32::from_le_bytes(bytes);

        // Floating-point Control Register
        let off = offset_of!(kvm_regs, fp_regs.fpcr);
        let mut bytes = [0_u8; 4];
        self.fd
            .get_one_reg(arm64_core_reg_id!(KVM_REG_SIZE_U32, off), &mut bytes)
            .map_err(|e| {
                cpu::HypervisorCpuError::GetAarchCoreRegister(e.into())
            })?;
        regs.fp_regs.fpcr = u32::from_le_bytes(bytes);

        Ok(())
    }

    fn set_fpsimd_regs(&self, regs: &kvm_regs) -> cpu::Result<()> {
        // Floating point registers are stored in the user_fpsimd_state in the
        // kernel: https://elixir.bootlin.com/linux/v4.9.62/source/arch/arm64/include/uapi/asm/kvm.h#L53
        let mut off = offset_of!(kvm_regs, fp_regs.vregs);
        for vreg in &regs.fp_regs.vregs {
            self.fd
                .set_one_reg(
                    arm64_core_reg_id!(KVM_REG_SIZE_U128, off),
                    &vreg.to_le_bytes(),
                )
                .map_err(|e| {
                    cpu::HypervisorCpuError::SetAarchCoreRegister(e.into())
                })?;
            off += size_of::<u128>();
        }

        // Floating-point Status Register
        let off = offset_of!(kvm_regs, fp_regs.fpsr);
        self.fd
            .set_one_reg(
                arm64_core_reg_id!(KVM_REG_SIZE_U32, off),
                &regs.fp_regs.fpsr.to_le_bytes(),
            )
            .map_err(|e| {
                cpu::HypervisorCpuError::SetAarchCoreRegister(e.into())
            })?;

        // Floating-point Control Register
        let off = offset_of!(kvm_regs, fp_regs.fpcr);
        self.fd
            .set_one_reg(
                arm64_core_reg_id!(KVM_REG_SIZE_U32, off),
                &regs.fp_regs.fpcr.to_le_bytes(),
            )
            .map_err(|e| {
                cpu::HypervisorCpuError::SetAarchCoreRegister(e.into())
            })?;

        Ok(())
    }
}

impl KvmVcpu {
    #[cfg(target_arch = "x86_64")]
    /// X86 specific call that returns the vcpu's current "xsave struct" using
    /// the extended xsave2 interface which supports larger state buffers
    /// (>4KB) for features like Intel AMX.
    ///
    /// This method requires KVM_CAP_XSAVE2 capability and uses KVM_GET_XSAVE2
    /// ioctl. The xsave parameter must be allocated with sufficient size
    /// based on the value returned by KVM_CHECK_EXTENSION(KVM_CAP_XSAVE2).
    pub fn get_xsave2(&self) -> cpu::Result<XsaveState> {
        assert!(
            self.xsave_size > 0,
            "'xsave_size' must be initialized via 'KVM_CAP_XSAVE2' first"
        );
        let fam_size = (self.xsave_size as usize
            - size_of::<kvm_bindings::kvm_xsave>())
        .div_ceil(size_of::<<kvm_xsave2 as FamStruct>::Entry>());
        let mut xsave = xsave2::new(fam_size)
            .map_err(|e| cpu::HypervisorCpuError::GetXsaveState(e.into()))?;
        // SAFETY: The caller guarantees that xsave is allocated with enough
        // space
        unsafe {
            self.fd.get_xsave2(&mut xsave).map_err(|e| {
                cpu::HypervisorCpuError::GetXsaveState(e.into())
            })?;
        }
        Ok((&xsave).into())
    }

    #[cfg(target_arch = "x86_64")]
    /// X86 specific call that sets the vcpu's current "xsave struct" using the
    /// extended xsave2 interface which supports larger state buffers (>4KB)
    /// for features like Intel AMX.
    ///
    /// This method uses KVM_SET_XSAVE ioctl but with extended buffer support
    /// when KVM_CAP_XSAVE2 is available.
    pub fn set_xsave2(&self, xsave_state: &XsaveState) -> cpu::Result<()> {
        assert!(
            self.xsave_size > 0,
            "'xsave_size' must be initialized via 'KVM_CAP_XSAVE2' first"
        );
        let xsave = xsave_state
            .to_xsave2()
            .map_err(|e| cpu::HypervisorCpuError::SetXsaveState(e.into()))?;
        // SAFETY: The caller guarantees that xsave contains valid data
        unsafe {
            self.fd
                .set_xsave2(&xsave)
                .map_err(|e| cpu::HypervisorCpuError::SetXsaveState(e.into()))
        }
    }

    #[cfg(target_arch = "x86_64")]
    /// X86 specific call that returns the vcpu's current "xcrs".
    fn get_xcrs(&self) -> cpu::Result<ExtendedControlRegisters> {
        self.fd
            .get_xcrs()
            .map_err(|e| cpu::HypervisorCpuError::GetXcsr(e.into()))
    }

    #[cfg(target_arch = "x86_64")]
    /// X86 specific call that sets the vcpu's current "xcrs".
    fn set_xcrs(&self, xcrs: &ExtendedControlRegisters) -> cpu::Result<()> {
        self.fd
            .set_xcrs(xcrs)
            .map_err(|e| cpu::HypervisorCpuError::SetXcsr(e.into()))
    }

    #[cfg(target_arch = "x86_64")]
    /// Returns currently pending exceptions, interrupts, and NMIs as well as
    /// related states of the vcpu.
    fn get_vcpu_events(&self) -> cpu::Result<VcpuEvents> {
        self.fd
            .get_vcpu_events()
            .map_err(|e| cpu::HypervisorCpuError::GetVcpuEvents(e.into()))
    }

    #[cfg(target_arch = "x86_64")]
    /// Sets pending exceptions, interrupts, and NMIs as well as related states
    /// of the vcpu.
    fn set_vcpu_events(&self, events: &VcpuEvents) -> cpu::Result<()> {
        self.fd
            .set_vcpu_events(events)
            .map_err(|e| cpu::HypervisorCpuError::SetVcpuEvents(e.into()))
    }

    /// Get the state of the nested guest from the current vCPU,
    /// if there is any.
    #[cfg(target_arch = "x86_64")]
    fn nested_state(&self) -> cpu::Result<Option<KvmNestedStateBuffer>> {
        if !self.vm_fd.check_extension(Cap::NestedState) {
            return Ok(None);
        }

        let mut buffer = KvmNestedStateBuffer::empty();

        self.fd
            .nested_state(&mut buffer)
            .map_err(|e| cpu::HypervisorCpuError::GetNestedState(e.into()))?;

        let has_payload = buffer.size as usize > size_of::<kvm_nested_state>();
        let header_has_state = match u32::from(buffer.format) {
            KVM_STATE_NESTED_FORMAT_VMX => {
                // SAFETY: every bit pattern is valid for the VMX header.
                let vmxon_pa = unsafe { buffer.hdr.vmx.vmxon_pa };
                vmxon_pa != INVALID_GPA
            }
            KVM_STATE_NESTED_FORMAT_SVM => {
                u32::from(buffer.flags) & KVM_STATE_NESTED_GIF_SET == 0
            }
            _ => false,
        };

        Ok((has_payload || header_has_state).then_some(buffer))
    }

    /// Sets the state of the nested guest for the current vCPU.
    #[cfg(target_arch = "x86_64")]
    fn set_nested_state(
        &self,
        state: &KvmNestedStateBuffer,
    ) -> cpu::Result<()> {
        self.fd
            .set_nested_state(state)
            .map_err(|e| cpu::HypervisorCpuError::SetNestedState(e.into()))
    }
}

#[cfg(test)]
mod tests {
    #[cfg(target_arch = "x86_64")]
    use super::*;

    #[cfg(target_arch = "x86_64")]
    struct TscDeadlineVm {
        vm: Arc<dyn vm::Vm>,
        vcpu: Box<dyn cpu::Vcpu>,
        tsc_hz: u64,
    }

    #[cfg(target_arch = "x86_64")]
    impl TscDeadlineVm {
        fn new() -> Self {
            let hypervisor = KvmHypervisor::new().unwrap();
            let vm =
                hypervisor.create_vm(HypervisorVmConfig::default()).unwrap();
            vm.enable_split_irq().unwrap();
            let vcpu = vm.create_vcpu(0, None, Default::default()).unwrap();
            let mut cpuid = hypervisor.get_supported_cpuid().unwrap();
            for entry in cpuid.iter_mut().filter(|entry| entry.function == 1) {
                entry.ecx |= 1 << 24;
            }
            vcpu.set_cpuid2(&cpuid).unwrap();
            let mut lapic = vcpu.get_lapic().unwrap();
            lapic.set_klapic_reg(0xf0, 0x1ff);
            lapic.set_klapic_reg(0x320, 0x400f0);
            vcpu.set_lapic(&lapic).unwrap();
            let tsc_hz = u64::from(vcpu.tsc_khz().unwrap().unwrap()) * 1000;
            Self { vm, vcpu, tsc_hz }
        }

        fn read_msr(&self, index: u32) -> u64 {
            let mut msrs = vec![MsrEntry { index, data: 0 }];
            assert_eq!(self.vcpu.get_msrs(&mut msrs).unwrap(), 1);
            msrs[0].data
        }

        fn arm_deadline_after_secs(&self, seconds: u64) -> u64 {
            let deadline =
                self.read_msr(msr_index::MSR_IA32_TSC) + seconds * self.tsc_hz;
            assert_eq!(
                self.vcpu
                    .set_msrs(&[MsrEntry {
                        index: msr_index::MSR_IA32_TSC_DEADLINE,
                        data: deadline,
                    }])
                    .unwrap(),
                1
            );
            assert_eq!(
                self.read_msr(msr_index::MSR_IA32_TSC_DEADLINE),
                deadline
            );
            deadline
        }

        fn clock_state_with_gap(&self, seconds: u64) -> ClockState {
            let mut state =
                self.vm.snapshot_clock(self.vcpu.as_ref()).unwrap().unwrap();
            assert!(state.data.has_realtime());
            let mut data = kvm_clock_data::from(state.data);
            data.realtime -= seconds * 1_000_000_000;
            state.data = data.into();
            state
        }

        fn restore_clock(&self, state: &ClockState) {
            self.vm
                .restore_clock(
                    &[self.vcpu.as_ref()],
                    state,
                    ClockRestoreMode::SnapshotRestore(
                        SnapshotClockMode::Advance,
                    ),
                )
                .unwrap();
        }
    }

    #[test]
    #[cfg(target_arch = "x86_64")]
    fn test_tsc_offset_round_trip() {
        use super::*;

        let hypervisor = KvmHypervisor::new().unwrap();
        let vm = hypervisor.create_vm(HypervisorVmConfig::default()).unwrap();
        let vcpu = vm.create_vcpu(0, None, Default::default()).unwrap();

        let offset = vcpu.tsc_offset().unwrap().unwrap();
        let target = offset.wrapping_add(1_000_000);
        vcpu.set_tsc_offset(target).unwrap();
        assert_eq!(vcpu.tsc_offset().unwrap(), Some(target));
        vcpu.set_tsc_offset(offset).unwrap();
        assert_eq!(vcpu.tsc_offset().unwrap(), Some(offset));
    }

    #[test]
    #[cfg(target_arch = "x86_64")]
    fn test_restore_clock_preserve() {
        let vm = TscDeadlineVm::new();
        let state = vm.clock_state_with_gap(3600);
        let deadline = vm.arm_deadline_after_secs(1800);
        vm.vm
            .restore_clock(
                &[vm.vcpu.as_ref()],
                &state,
                ClockRestoreMode::SnapshotRestore(SnapshotClockMode::Preserve),
            )
            .unwrap();
        let saved = kvm_clock_data::from(state.data).clock;
        let restored = kvm_clock_data::from(vm.vm.get_clock().unwrap()).clock;
        assert!((saved..saved + 1_800_000_000_000).contains(&restored));
        assert!(vm.read_msr(msr_index::MSR_IA32_TSC) < deadline);
        assert_eq!(vm.read_msr(msr_index::MSR_IA32_TSC_DEADLINE), deadline);
    }

    #[test]
    #[cfg(target_arch = "x86_64")]
    fn test_restore_clock_rearms_tsc_deadline() {
        let vm = TscDeadlineVm::new();
        let mut state = vm.clock_state_with_gap(10);
        let deadline = vm.arm_deadline_after_secs(100);

        vm.restore_clock(&state);
        assert_eq!(vm.read_msr(msr_index::MSR_IA32_TSC_DEADLINE), deadline);
        let tsc = vm.read_msr(msr_index::MSR_IA32_TSC);
        assert!(tsc >= state.tsc.unwrap() + 10 * vm.tsc_hz);
        assert!(tsc < deadline);

        state.tsc = None;
        let offset = vm.vcpu.tsc_offset().unwrap();
        vm.restore_clock(&state);
        assert_eq!(vm.vcpu.tsc_offset().unwrap(), offset);
        assert!(
            vm.read_msr(msr_index::MSR_IA32_TSC_DEADLINE)
                <= vm.read_msr(msr_index::MSR_IA32_TSC)
        );
    }

    #[test]
    #[cfg(feature = "sev_snp")]
    fn test_validate_gpa_range() {
        use super::*;

        let mut slots = Some(Arc::new(RwLock::new(
            [
                (0, 0x1000, 0x2000),
                (1, 0x3000, 0x1000),
                (2, 0x5000, 0x2000),
            ]
            .into_iter()
            .map(|(id, guest_phys_addr, memory_size)| {
                (
                    id,
                    KvmMemorySlot {
                        guest_memfd: fs::File::open("/dev/null")
                            .unwrap()
                            .into(),
                        guest_phys_addr,
                        memory_size,
                        userspace_addr: 0,
                    },
                )
            })
            .collect(),
        )));

        assert_eq!(KvmVcpu::validate_gpa_range(&slots, 0x0, 1).unwrap(), None);
        assert_eq!(
            KvmVcpu::validate_gpa_range(&slots, 0x1000, 1).unwrap(),
            Some(0x1000)
        );
        assert_eq!(
            KvmVcpu::validate_gpa_range(&slots, 0x1000, 3).unwrap(),
            Some(0x3000)
        );
        assert_eq!(
            KvmVcpu::validate_gpa_range(&slots, 0x5000, 1).unwrap(),
            Some(0x1000)
        );
        assert_eq!(
            KvmVcpu::validate_gpa_range(&slots, 0x6000, 1).unwrap(),
            Some(0x1000)
        );

        for (gpa_input, num_pages_input) in
            [(0x6000, 2), (0x3000, 2), (0x3000, 3)]
        {
            let result =
                KvmVcpu::validate_gpa_range(&slots, gpa_input, num_pages_input);
            assert!(
                matches!(result, Err(GpaRangeValidationError::MmioAndRamMixed{gpa, num_pages}) if gpa == gpa_input && num_pages == num_pages_input),
                "Got {result:?}, GPA {gpa_input:x?}, num_pages: {num_pages_input:x?}"
            );
        }

        for (gpa_input, num_pages_input) in [(0x1001, 1), (0x1fff, 1)] {
            let result =
                KvmVcpu::validate_gpa_range(&slots, gpa_input, num_pages_input);
            assert!(
                matches!(result, Err(GpaRangeValidationError::GpaNotPageAligned(gpa)) if gpa == gpa_input),
                "Got {result:?}"
            );
        }

        let result = KvmVcpu::validate_gpa_range(&slots, 0x1000, 0);
        assert!(
            matches!(result, Err(GpaRangeValidationError::ZeroSizedRange(gpa)) if gpa == 0x1000),
            "Got {result:?}"
        );

        let result = KvmVcpu::validate_gpa_range(
            &slots,
            0x1000,
            u64::MAX / PAGE_SIZE_4K + 1,
        );
        assert!(
            matches!(result, Err(GpaRangeValidationError::RangeSizeOverflows { gpa, num_pages }) if gpa == 0x1000 && num_pages == u64::MAX / PAGE_SIZE_4K + 1),
            "Got {result:?}"
        );

        let result =
            KvmVcpu::validate_gpa_range(&slots, u64::MAX - PAGE_SIZE_4K + 1, 1);
        assert!(
            matches!(result, Err(GpaRangeValidationError::RangeEndOverflows { gpa, num_pages }) if gpa == u64::MAX - PAGE_SIZE_4K + 1 && num_pages == 1),
            "Got {result:?}"
        );

        slots = None;
        let result = KvmVcpu::validate_gpa_range(&slots, 0x1000, 1);
        assert!(
            matches!(
                result,
                Err(GpaRangeValidationError::UnsupportedMemoryBackend)
            ),
            "Got {result:?}"
        );
    }

    #[test]
    #[cfg(target_arch = "riscv64")]
    fn test_get_and_set_regs() {
        use super::*;

        let kvm = KvmHypervisor::new().unwrap();
        let hypervisor = Arc::new(kvm);
        let vm = hypervisor
            .create_vm(HypervisorVmConfig::default())
            .expect("new VM fd creation failed");
        let vcpu0 = vm.create_vcpu(0, None).unwrap();

        let core_regs = StandardRegisters::from(kvm_riscv_core {
            regs: kvm_bindings::user_regs_struct {
                pc: 0x00,
                ra: 0x01,
                sp: 0x02,
                gp: 0x03,
                tp: 0x04,
                t0: 0x05,
                t1: 0x06,
                t2: 0x07,
                s0: 0x08,
                s1: 0x09,
                a0: 0x0a,
                a1: 0x0b,
                a2: 0x0c,
                a3: 0x0d,
                a4: 0x0e,
                a5: 0x0f,
                a6: 0x10,
                a7: 0x11,
                s2: 0x12,
                s3: 0x13,
                s4: 0x14,
                s5: 0x15,
                s6: 0x16,
                s7: 0x17,
                s8: 0x18,
                s9: 0x19,
                s10: 0x1a,
                s11: 0x1b,
                t3: 0x1c,
                t4: 0x1d,
                t5: 0x1e,
                t6: 0x1f,
            },
            mode: 0x00,
        });

        vcpu0.set_regs(&core_regs).unwrap();
        assert_eq!(vcpu0.get_regs().unwrap(), core_regs);
    }
}
