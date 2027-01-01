// Copyright © 2019 Intel Corporation
//
// SPDX-License-Identifier: Apache-2.0 OR BSD-3-Clause
//
// Copyright © 2020, Microsoft Corporation
//
// Copyright 2018-2019 CrowdStrike, Inc.
//
//

#[cfg(feature = "sev_snp")]
use std::io;

/// Export generically-named wrappers of kvm-bindings for Unix-based
/// platforms
pub use kvm_bindings::CpuId;
/// Export generically-named wrappers of kvm-bindings for Unix-based
/// platforms
pub use kvm_bindings::KVM_CPUID_FLAG_SIGNIFCANT_INDEX;
#[cfg(feature = "sev_snp")]
use kvm_bindings::KVM_MEMORY_ATTRIBUTE_PRIVATE;
/// Export generically-named wrappers of kvm-bindings for Unix-based
/// platforms
pub use kvm_bindings::MsrList;
/// Export generically-named wrappers of kvm-bindings for Unix-based
/// platforms
pub use kvm_bindings::Msrs as MsrEntries;
/// Export generically-named wrappers of kvm-bindings for Unix-based
/// platforms
pub use kvm_bindings::Xsave as xsave2;
/// Export generically-named wrappers of kvm-bindings for Unix-based
/// platforms
pub use kvm_bindings::kvm_cpuid_entry2;
/// Export generically-named wrappers of kvm-bindings for Unix-based
/// platforms
pub use kvm_bindings::kvm_dtable;
/// Export generically-named wrappers of kvm-bindings for Unix-based
/// platforms
pub use kvm_bindings::kvm_fpu;
/// Export generically-named wrappers of kvm-bindings for Unix-based
/// platforms
pub use kvm_bindings::kvm_lapic_state;
/// Export generically-named wrappers of kvm-bindings for Unix-based
/// platforms
pub use kvm_bindings::kvm_mp_state as MpState;
/// Export generically-named wrappers of kvm-bindings for Unix-based
/// platforms
pub use kvm_bindings::kvm_msr_entry;
/// Export generically-named wrappers of kvm-bindings for Unix-based
/// platforms
pub use kvm_bindings::kvm_regs;
/// Export generically-named wrappers of kvm-bindings for Unix-based
/// platforms
pub use kvm_bindings::kvm_segment;
/// Export generically-named wrappers of kvm-bindings for Unix-based
/// platforms
pub use kvm_bindings::kvm_sregs;
/// Export generically-named wrappers of kvm-bindings for Unix-based
/// platforms
pub use kvm_bindings::kvm_vcpu_events as VcpuEvents;
/// Export generically-named wrappers of kvm-bindings for Unix-based
/// platforms
pub use kvm_bindings::kvm_xcrs as ExtendedControlRegisters;
use kvm_bindings::nested::KvmNestedStateBuffer;
#[cfg(feature = "sev_snp")]
use kvm_ioctls::VmFd;
use serde::Deserialize;
use serde::Serialize;
use vmm_sys_util::fam;

use crate::arch::x86::CPUID_FLAG_VALID_INDEX;
use crate::arch::x86::CpuIdEntry;
use crate::arch::x86::DescriptorTable;
use crate::arch::x86::FpuState;
use crate::arch::x86::LapicState;
use crate::arch::x86::MsrEntry;
use crate::arch::x86::SegmentRegister;
use crate::arch::x86::SpecialRegisters;
use crate::arch::x86::XsaveState;
use crate::kvm::Cap;
#[cfg(feature = "sev_snp")]
use crate::kvm::KVM_HC_MAP_GPA_RANGE_MASK;
use crate::kvm::Kvm;
use crate::kvm::KvmError;
use crate::kvm::KvmResult;

#[cfg(feature = "sev_snp")]
pub(crate) mod sev;

macro_rules! check_extension {
    ($kvm:expr, $cap:expr) => {
        if !$kvm.check_extension($cap) {
            return Err(KvmError::CapabilityMissing($cap));
        }
    };
}

/// Check KVM extension for Linux
pub fn check_required_kvm_extensions(kvm: &Kvm) -> KvmResult<()> {
    // DeviceCtrl, EnableCap, and SetGuestDebug are also required, but some
    // kernels have the features implemented without the capability flags.
    check_extension!(kvm, Cap::AdjustClock);
    check_extension!(kvm, Cap::ExtCpuid);
    check_extension!(kvm, Cap::GetTscKhz);
    check_extension!(kvm, Cap::ImmediateExit);
    check_extension!(kvm, Cap::Ioeventfd);
    check_extension!(kvm, Cap::Irqchip);
    check_extension!(kvm, Cap::Irqfd);
    check_extension!(kvm, Cap::IrqRouting);
    check_extension!(kvm, Cap::MpState);
    check_extension!(kvm, Cap::SetIdentityMapAddr);
    check_extension!(kvm, Cap::SetTssAddr);
    check_extension!(kvm, Cap::SplitIrqchip);
    check_extension!(kvm, Cap::TscDeadlineTimer);
    check_extension!(kvm, Cap::UserMemory2);
    check_extension!(kvm, Cap::UserNmi);
    check_extension!(kvm, Cap::VcpuEvents);
    check_extension!(kvm, Cap::Xsave2);
    Ok(())
}

#[cfg(feature = "sev_snp")]
/// Check KVM extensions required for SEV-SNP.
pub fn check_required_sev_snp_extensions(vm: &VmFd) -> KvmResult<()> {
    check_extension!(vm, Cap::GuestMemfd);
    // MEMORY_ATTRIBUTES is a bit mask and requires special handling.
    let check_result = vm.check_extension_int(Cap::MemoryAttributes);
    if check_result <= 0 {
        return Err(KvmError::CapabilityMissing(Cap::MemoryAttributes));
    }
    let memory_attributes = check_result as u32;
    if memory_attributes & KVM_MEMORY_ATTRIBUTE_PRIVATE == 0 {
        return Err(KvmError::MemoryAttributePrivateMissing(memory_attributes));
    }
    let exit_hypercall = vm.check_extension_int(Cap::ExitHypercall);
    if exit_hypercall < 0 {
        return Err(KvmError::CheckCapability {
            cap: Cap::ExitHypercall,
            source: io::Error::last_os_error(),
        });
    }
    if exit_hypercall == 0 {
        return Err(KvmError::CapabilityMissing(Cap::ExitHypercall));
    }
    let exit_hypercall = exit_hypercall as u32;
    if exit_hypercall & KVM_HC_MAP_GPA_RANGE_MASK as u32 == 0 {
        return Err(KvmError::ExitHypercallMapGpaRangeMissing(exit_hypercall));
    }
    Ok(())
}

#[derive(Clone, Serialize, Deserialize)]
pub struct VcpuKvmState {
    pub cpuid: Vec<CpuIdEntry>,
    pub msrs: Vec<MsrEntry>,
    pub vcpu_events: VcpuEvents,
    pub regs: kvm_regs,
    pub sregs: kvm_sregs,
    pub fpu: FpuState,
    pub lapic_state: LapicState,
    pub xsave: XsaveState,
    pub xcrs: ExtendedControlRegisters,
    pub mp_state: MpState,
    pub tsc_khz: Option<u32>,
    // Option to prevent useless 8K (de)serialization when no nested
    // state exists.
    pub nested_state: Option<KvmNestedStateBuffer>,
    #[serde(default)]
    pub hyperv_synic: bool,
    #[serde(default)]
    pub guest_ssp: Option<u64>,
}

impl From<SegmentRegister> for kvm_segment {
    fn from(s: SegmentRegister) -> Self {
        Self {
            base: s.base,
            limit: s.limit,
            selector: s.selector,
            type_: s.type_,
            present: s.present,
            dpl: s.dpl,
            db: s.db,
            s: s.s,
            l: s.l,
            g: s.g,
            avl: s.avl,
            unusable: s.unusable,
            ..Default::default()
        }
    }
}

impl From<kvm_segment> for SegmentRegister {
    fn from(s: kvm_segment) -> Self {
        Self {
            base: s.base,
            limit: s.limit,
            selector: s.selector,
            type_: s.type_,
            present: s.present,
            dpl: s.dpl,
            db: s.db,
            s: s.s,
            l: s.l,
            g: s.g,
            avl: s.avl,
            unusable: s.unusable,
        }
    }
}

impl From<DescriptorTable> for kvm_dtable {
    fn from(dt: DescriptorTable) -> Self {
        Self {
            base: dt.base,
            limit: dt.limit,
            ..Default::default()
        }
    }
}

impl From<kvm_dtable> for DescriptorTable {
    fn from(dt: kvm_dtable) -> Self {
        Self {
            base: dt.base,
            limit: dt.limit,
        }
    }
}

impl From<SpecialRegisters> for kvm_sregs {
    fn from(s: SpecialRegisters) -> Self {
        Self {
            cs: s.cs.into(),
            ds: s.ds.into(),
            es: s.es.into(),
            fs: s.fs.into(),
            gs: s.gs.into(),
            ss: s.ss.into(),
            tr: s.tr.into(),
            ldt: s.ldt.into(),
            gdt: s.gdt.into(),
            idt: s.idt.into(),
            cr0: s.cr0,
            cr2: s.cr2,
            cr3: s.cr3,
            cr4: s.cr4,
            cr8: s.cr8,
            efer: s.efer,
            apic_base: s.apic_base,
            interrupt_bitmap: s.interrupt_bitmap,
        }
    }
}

impl From<kvm_sregs> for SpecialRegisters {
    fn from(s: kvm_sregs) -> Self {
        Self {
            cs: s.cs.into(),
            ds: s.ds.into(),
            es: s.es.into(),
            fs: s.fs.into(),
            gs: s.gs.into(),
            ss: s.ss.into(),
            tr: s.tr.into(),
            ldt: s.ldt.into(),
            gdt: s.gdt.into(),
            idt: s.idt.into(),
            cr0: s.cr0,
            cr2: s.cr2,
            cr3: s.cr3,
            cr4: s.cr4,
            cr8: s.cr8,
            efer: s.efer,
            apic_base: s.apic_base,
            interrupt_bitmap: s.interrupt_bitmap,
        }
    }
}

impl From<CpuIdEntry> for kvm_cpuid_entry2 {
    fn from(e: CpuIdEntry) -> Self {
        let flags = if e.flags & CPUID_FLAG_VALID_INDEX != 0 {
            KVM_CPUID_FLAG_SIGNIFCANT_INDEX
        } else {
            0
        };
        Self {
            function: e.function,
            index: e.index,
            flags,
            eax: e.eax,
            ebx: e.ebx,
            ecx: e.ecx,
            edx: e.edx,
            ..Default::default()
        }
    }
}

impl From<kvm_cpuid_entry2> for CpuIdEntry {
    fn from(e: kvm_cpuid_entry2) -> Self {
        let flags = if e.flags & KVM_CPUID_FLAG_SIGNIFCANT_INDEX != 0 {
            CPUID_FLAG_VALID_INDEX
        } else {
            0
        };
        Self {
            function: e.function,
            index: e.index,
            flags,
            eax: e.eax,
            ebx: e.ebx,
            ecx: e.ecx,
            edx: e.edx,
        }
    }
}

impl From<kvm_fpu> for FpuState {
    fn from(s: kvm_fpu) -> Self {
        Self {
            fpr: s.fpr,
            fcw: s.fcw,
            fsw: s.fsw,
            ftwx: s.ftwx,
            last_opcode: s.last_opcode,
            last_ip: s.last_ip,
            last_dp: s.last_dp,
            xmm: s.xmm,
            mxcsr: s.mxcsr,
        }
    }
}

impl From<FpuState> for kvm_fpu {
    fn from(s: FpuState) -> Self {
        Self {
            fpr: s.fpr,
            fcw: s.fcw,
            fsw: s.fsw,
            ftwx: s.ftwx,
            last_opcode: s.last_opcode,
            last_ip: s.last_ip,
            last_dp: s.last_dp,
            xmm: s.xmm,
            mxcsr: s.mxcsr,
            ..Default::default()
        }
    }
}

impl From<LapicState> for kvm_lapic_state {
    fn from(s: LapicState) -> Self {
        Self { regs: s.regs }
    }
}

impl From<kvm_lapic_state> for LapicState {
    fn from(s: kvm_lapic_state) -> Self {
        Self { regs: s.regs }
    }
}

impl From<kvm_msr_entry> for MsrEntry {
    fn from(e: kvm_msr_entry) -> Self {
        Self {
            index: e.index,
            data: e.data,
        }
    }
}

impl From<MsrEntry> for kvm_msr_entry {
    fn from(e: MsrEntry) -> Self {
        Self {
            index: e.index,
            data: e.data,
            ..Default::default()
        }
    }
}

impl From<&xsave2> for XsaveState {
    fn from(xsave: &xsave2) -> Self {
        // SAFETY: `xsave` is a valid reference with properly initialized FAM
        // structure.
        let region = unsafe {
            let ptr = xsave.as_fam_struct_ptr();
            (*ptr).xsave.region
        };
        Self {
            region,
            extra: xsave.as_slice().to_vec(),
        }
    }
}

impl XsaveState {
    pub fn to_xsave2(&self) -> Result<xsave2, fam::Error> {
        let mut xsave = xsave2::new(self.extra.len())?;
        // SAFETY: `xsave` was just created via `Xsave::new()` with valid
        // allocated memory.
        unsafe {
            let ptr = xsave.as_mut_fam_struct_ptr();
            (*ptr).xsave.region = self.region;
        }
        let extra_slice = xsave.as_mut_slice();
        extra_slice.copy_from_slice(&self.extra);
        Ok(xsave)
    }
}
