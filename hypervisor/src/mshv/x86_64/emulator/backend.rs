// Copyright © 2026 The Cloud Hypervisor Authors. All rights reserved.
//
// SPDX-License-Identifier: Apache-2.0

use mshv_bindings::hv_vp_register_page;

use crate::StandardRegisters;
use crate::arch::x86::SpecialRegisters;
use crate::cpu::Vcpu;
use crate::cpu::{self};
use crate::mshv::MshvVcpu;
use crate::vm;

/// The subset of vCPU operations needed by the x86 emulator. Keep this
/// interface private so the device-free harness can replace just the host I/O.
///
/// # Safety
/// A returned VP register page must stay valid for reads and writes during
/// emulation. The vCPU must not be running or accessed concurrently.
pub unsafe trait EmulatorVcpu {
    fn vp_index(&self) -> u8;
    fn vp_reg_page(&self) -> Option<*mut hv_vp_register_page>;
    fn vm_ops(&self) -> Option<&dyn vm::VmOps>;
    fn translate_gva(&self, gva: u64, flags: u64) -> cpu::Result<(u64, u32)>;
    fn get_regs(&self) -> cpu::Result<StandardRegisters>;
    fn set_regs(&self, regs: &StandardRegisters) -> cpu::Result<()>;
    fn get_sregs(&self) -> cpu::Result<SpecialRegisters>;
    fn set_sregs(&self, regs: &SpecialRegisters) -> cpu::Result<()>;
}

// SAFETY: The fd owns the mapped page for the lifetime of the vCPU. Emulation
// takes place synchronously on the vCPU thread while handling a VM exit.
unsafe impl EmulatorVcpu for MshvVcpu {
    fn vp_index(&self) -> u8 {
        self.vp_index
    }

    fn vp_reg_page(&self) -> Option<*mut hv_vp_register_page> {
        self.fd.get_vp_reg_page().map(|page| page.0)
    }

    fn vm_ops(&self) -> Option<&dyn vm::VmOps> {
        self.vm_ops.as_deref()
    }

    fn translate_gva(&self, gva: u64, flags: u64) -> cpu::Result<(u64, u32)> {
        Vcpu::translate_gva(self, gva, flags)
    }

    fn get_regs(&self) -> cpu::Result<StandardRegisters> {
        Vcpu::get_regs(self)
    }

    fn set_regs(&self, regs: &StandardRegisters) -> cpu::Result<()> {
        Vcpu::set_regs(self, regs)
    }

    fn get_sregs(&self) -> cpu::Result<SpecialRegisters> {
        Vcpu::get_sregs(self)
    }

    fn set_sregs(&self, regs: &SpecialRegisters) -> cpu::Result<()> {
        Vcpu::set_sregs(self, regs)
    }
}
