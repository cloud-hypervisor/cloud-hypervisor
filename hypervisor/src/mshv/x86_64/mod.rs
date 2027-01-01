// Copyright © 2019 Intel Corporation
//
// SPDX-License-Identifier: Apache-2.0 OR BSD-3-Clause
//
// Copyright © 2020, Microsoft Corporation
//
// Copyright 2018-2019 CrowdStrike, Inc.
//
//
use std::fmt;

use serde::Deserialize;
use serde::Serialize;

use crate::arch::x86::CpuIdEntry;
use crate::arch::x86::DescriptorTable;
use crate::arch::x86::FpuState;
use crate::arch::x86::LapicState;
use crate::arch::x86::MsrEntry;
use crate::arch::x86::SegmentRegister;
use crate::arch::x86::SpecialRegisters;

pub mod emulator;
pub mod io_port;

/// Export generically-named wrappers of mshv_bindings for Unix-based
/// platforms
pub use mshv_bindings::AllVpStateComponents;
/// Export generically-named wrappers of mshv_bindings for Unix-based
/// platforms
pub use mshv_bindings::CpuId;
/// Export generically-named wrappers of mshv_bindings for Unix-based
/// platforms
pub use mshv_bindings::DebugRegisters;
/// Export generically-named wrappers of mshv_bindings for Unix-based
/// platforms
pub use mshv_bindings::FloatingPointUnit;
/// Export generically-named wrappers of mshv_bindings for Unix-based
/// platforms
pub use mshv_bindings::LapicState as MshvLapicState;
/// Export generically-named wrappers of mshv_bindings for Unix-based
/// platforms
pub use mshv_bindings::MiscRegs as MiscRegisters;
/// Export generically-named wrappers of mshv_bindings for Unix-based
/// platforms
pub use mshv_bindings::MsrList;
/// Export generically-named wrappers of mshv_bindings for Unix-based
/// platforms
pub use mshv_bindings::Msrs as MsrEntries;
/// Export generically-named wrappers of mshv_bindings for Unix-based
/// platforms
pub use mshv_bindings::Msrs;
/// Export generically-named wrappers of mshv_bindings for Unix-based
/// platforms
pub use mshv_bindings::SegmentRegister as MshvSegmentRegister;
/// Export generically-named wrappers of mshv_bindings for Unix-based
/// platforms
pub use mshv_bindings::SpecialRegisters as MshvSpecialRegisters;
/// Export generically-named wrappers of mshv_bindings for Unix-based
/// platforms
pub use mshv_bindings::StandardRegisters as MshvStandardRegisters;
/// Export generically-named wrappers of mshv_bindings for Unix-based
/// platforms
pub use mshv_bindings::SuspendRegisters;
/// Export generically-named wrappers of mshv_bindings for Unix-based
/// platforms
pub use mshv_bindings::TableRegister;
/// Export generically-named wrappers of mshv_bindings for Unix-based
/// platforms
pub use mshv_bindings::VcpuEvents;
/// Export generically-named wrappers of mshv_bindings for Unix-based
/// platforms
pub use mshv_bindings::XSave as Xsave;
/// Export generically-named wrappers of mshv_bindings for Unix-based
/// platforms
pub use mshv_bindings::Xcrs as ExtendedControlRegisters;
/// Export generically-named wrappers of mshv_bindings for Unix-based
/// platforms
pub use mshv_bindings::hv_cpuid_entry;
/// Export generically-named wrappers of mshv_bindings for Unix-based
/// platforms
pub use mshv_bindings::mshv_user_mem_region as MemoryRegion;
/// Export generically-named wrappers of mshv_bindings for Unix-based
/// platforms
pub use mshv_bindings::msr_entry;

#[derive(Clone, Serialize, Deserialize)]
pub struct VcpuMshvState {
    pub msrs: Vec<MsrEntry>,
    pub vcpu_events: VcpuEvents,
    pub regs: MshvStandardRegisters,
    pub sregs: MshvSpecialRegisters,
    pub fpu: FpuState,
    pub xcrs: ExtendedControlRegisters,
    pub dbg: DebugRegisters,
    pub misc: MiscRegisters,
    pub vp_states: AllVpStateComponents,
}

#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize,
)]
pub struct MshvClockData {
    /// Partition reference time, in 100 ns units.
    pub ref_time: u64,
    /// Host `CLOCK_REALTIME` in nanoseconds when `ref_time` was captured, or 0
    /// if not recorded (snapshots taken before this field existed).
    #[serde(default)]
    pub host_realtime_ns: u64,
}

impl MshvClockData {
    /// Returns the clock advanced by the host wall time elapsed between
    /// `host_realtime_ns` and `now_ns`. Unchanged if no capture time was
    /// recorded or the host clock went backwards.
    #[must_use]
    pub fn advanced_to(self, now_ns: u64) -> Self {
        if self.host_realtime_ns == 0 {
            return self;
        }
        let elapsed_ns = now_ns.saturating_sub(self.host_realtime_ns);
        Self {
            ref_time: self.ref_time.wrapping_add(elapsed_ns / 100),
            ..self
        }
    }
}

impl fmt::Display for VcpuMshvState {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let expected_num_msrs = self.msrs.len();
        let mut msr_entries = vec![[0; 2]; expected_num_msrs];

        for (i, entry) in self.msrs.iter().enumerate() {
            msr_entries[i][1] = entry.data;
            msr_entries[i][0] = entry.index as u64;
        }
        write!(
            f,
            "Number of MSRs: {}: MSRs: {:#010X?}, -- VCPU Events: {:?} -- Standard registers: {:?} Special Registers: {:?} ---- Floating Point Unit: {:?} --- Extended Control Register: {:?} --- DBG: {:?} --- VP States: {:?}",
            msr_entries.len(),
            msr_entries,
            self.vcpu_events,
            self.regs,
            self.sregs,
            self.fpu,
            self.xcrs,
            self.dbg,
            self.vp_states,
        )
    }
}

impl From<SegmentRegister> for MshvSegmentRegister {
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

impl From<MshvSegmentRegister> for SegmentRegister {
    fn from(s: MshvSegmentRegister) -> Self {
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

impl From<DescriptorTable> for TableRegister {
    fn from(dt: DescriptorTable) -> Self {
        Self {
            base: dt.base,
            limit: dt.limit,
        }
    }
}

impl From<TableRegister> for DescriptorTable {
    fn from(dt: TableRegister) -> Self {
        Self {
            base: dt.base,
            limit: dt.limit,
        }
    }
}

impl From<SpecialRegisters> for MshvSpecialRegisters {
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

impl From<MshvSpecialRegisters> for SpecialRegisters {
    fn from(s: MshvSpecialRegisters) -> Self {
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

impl From<CpuIdEntry> for hv_cpuid_entry {
    fn from(e: CpuIdEntry) -> Self {
        Self {
            function: e.function,
            index: e.index,
            flags: e.flags,
            eax: e.eax,
            ebx: e.ebx,
            ecx: e.ecx,
            edx: e.edx,
            ..Default::default()
        }
    }
}

impl From<hv_cpuid_entry> for CpuIdEntry {
    fn from(e: hv_cpuid_entry) -> Self {
        Self {
            function: e.function,
            index: e.index,
            flags: e.flags,
            eax: e.eax,
            ebx: e.ebx,
            ecx: e.ecx,
            edx: e.edx,
        }
    }
}

impl From<FloatingPointUnit> for FpuState {
    fn from(s: FloatingPointUnit) -> Self {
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

impl From<FpuState> for FloatingPointUnit {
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

impl From<LapicState> for MshvLapicState {
    fn from(s: LapicState) -> Self {
        Self { regs: s.regs }
    }
}

impl From<MshvLapicState> for LapicState {
    fn from(s: MshvLapicState) -> Self {
        Self { regs: s.regs }
    }
}

impl From<msr_entry> for MsrEntry {
    fn from(e: msr_entry) -> Self {
        Self {
            index: e.index,
            data: e.data,
        }
    }
}

impl From<MsrEntry> for msr_entry {
    fn from(e: MsrEntry) -> Self {
        Self {
            index: e.index,
            data: e.data,
            ..Default::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_clock_advanced_to_adds_elapsed_100ns_units() {
        let clock = MshvClockData {
            ref_time: 1_000,
            host_realtime_ns: 5_000_000_000,
        };
        // 300 s elapsed is 3_000_000_000 units of 100 ns; a sub-100 ns
        // remainder is dropped.
        let advanced = clock.advanced_to(305_000_000_099);
        assert_eq!(advanced.ref_time, 1_000 + 3_000_000_000);
        assert_eq!(advanced.host_realtime_ns, clock.host_realtime_ns);
    }

    #[test]
    fn test_clock_advanced_to_ignores_host_clock_going_backwards() {
        let clock = MshvClockData {
            ref_time: 1_000,
            host_realtime_ns: 5_000_000_000,
        };
        assert_eq!(clock.advanced_to(4_000_000_000), clock);
    }

    #[test]
    fn test_clock_advanced_to_without_capture_time_is_unchanged() {
        let clock = MshvClockData {
            ref_time: 1_000,
            host_realtime_ns: 0,
        };
        assert_eq!(clock.advanced_to(u64::MAX), clock);
    }

    #[test]
    fn test_clock_data_from_snapshot_without_host_realtime() {
        let clock: MshvClockData =
            serde_json::from_str(r#"{"ref_time":42}"#).unwrap();
        assert_eq!(
            clock,
            MshvClockData {
                ref_time: 42,
                host_realtime_ns: 0,
            }
        );
    }
}
