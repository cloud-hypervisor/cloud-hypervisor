// Copyright © 2026 The Cloud Hypervisor Authors. All rights reserved.
//
// SPDX-License-Identifier: Apache-2.0

//! Device-free backend for replaying the x86emul inputs through the MSHV
//! adapter.

use std::array;
use std::cell::Cell;
use std::ops::Range;
use std::sync::Mutex;

use iced_x86::Code;
use iced_x86::Decoder;
use iced_x86::DecoderOptions;
use iced_x86::Instruction;
use iced_x86::OpKind;
use vm_memory::GuestAddress;
use vm_memory::GuestMemoryError;

use super::*;
use crate::StandardRegisters as Regs;
use crate::arch::emulator::EmulationError;
use crate::arch::x86::SpecialRegisters as Sregs;
use crate::arch::x86::emulator::Emulator;
use crate::cpu::HypervisorCpuError;
use crate::cpu::{self};
use crate::vm::HypervisorVmError;
use crate::vm::{self};

const PAGE: usize = HV_HYP_PAGE_SIZE as usize;

// The high nibble of the input selector chooses a simulated host response.
const MMIO: u8 = 1;
const NO_VM_OPS: u8 = 2;
const MMIO_ERROR: u8 = 3;
const TRANSLATE_ERROR: u8 = 4;
const UNMAPPED: u8 = 5;
const SECOND_PAGE_ERROR: u8 = 6;
const GET_REGS_ERROR: u8 = 7;
const SET_REGS_ERROR: u8 = 8;
const GET_SREGS_ERROR: u8 = 9;
const SET_SREGS_ERROR: u8 = 10;

struct Backing {
    bytes: [u8; 2 * PAGE],
    // Keep full GPAs: different guest pages can alias the small backing store.
    transfers: Vec<(u64, usize)>,
}

struct Memory {
    response: u8,
    backing: Mutex<Backing>,
}

impl Memory {
    fn read(&self, gpa: u64, data: &mut [u8], mmio: bool) -> vm::Result<()> {
        if !self.accepts(mmio) {
            return Err(HypervisorVmError::GuestMemRead(
                GuestMemoryError::InvalidGuestAddress(GuestAddress(gpa)),
            ));
        }
        let mut ram = self.backing.lock().unwrap();
        ram.transfers.push((gpa, data.len()));
        data.copy_from_slice(&ram.bytes[Self::range(gpa, data.len())]);
        Ok(())
    }

    fn write(&self, gpa: u64, data: &[u8], mmio: bool) -> vm::Result<()> {
        if !self.accepts(mmio) {
            return Err(HypervisorVmError::GuestMemWrite(
                GuestMemoryError::InvalidGuestAddress(GuestAddress(gpa)),
            ));
        }
        let mut ram = self.backing.lock().unwrap();
        ram.transfers.push((gpa, data.len()));
        ram.bytes[Self::range(gpa, data.len())].copy_from_slice(data);
        Ok(())
    }

    fn accepts(&self, mmio: bool) -> bool {
        self.response != MMIO_ERROR && (self.response == MMIO) == mmio
    }

    fn range(gpa: u64, len: usize) -> Range<usize> {
        let start = gpa as usize % (2 * PAGE);
        assert!(start % PAGE + len <= PAGE);
        start..start + len
    }
}

impl vm::VmOps for Memory {
    fn guest_mem_read(&self, gpa: u64, data: &mut [u8]) -> vm::Result<usize> {
        self.read(gpa, data, false)?;
        Ok(data.len())
    }

    fn guest_mem_write(&self, gpa: u64, data: &[u8]) -> vm::Result<usize> {
        self.write(gpa, data, false)?;
        Ok(data.len())
    }

    fn mmio_read(&self, gpa: u64, data: &mut [u8]) -> vm::Result<()> {
        self.read(gpa, data, true)
    }

    fn mmio_write(&self, gpa: u64, data: &[u8]) -> vm::Result<()> {
        self.write(gpa, data, true)
    }

    fn pio_read(&self, _: u64, _: &mut [u8]) -> vm::Result<()> {
        unreachable!()
    }

    fn pio_write(&self, _: u64, _: &[u8]) -> vm::Result<()> {
        unreachable!()
    }
}

struct Cpu {
    regs: Cell<Regs>,
    sregs: Cell<Sregs>,
    page: Option<Cell<hv_vp_register_page>>,
    memory: Memory,
    gva: u64,
}

fn register_page(regs: Sregs) -> hv_vp_register_page {
    let regs: SpecialRegisters = regs.into();
    let mut page = hv_vp_register_page {
        cr0: regs.cr0,
        efer: regs.efer,
        ..Default::default()
    };
    // The VP page stores segments in architectural segment-register order.
    page.__bindgen_anon_3.segment_registers = [
        regs.es.into(),
        regs.cs.into(),
        regs.ss.into(),
        regs.ds.into(),
        regs.fs.into(),
        regs.gs.into(),
    ];
    page
}

// SAFETY: Each replay owns its page. It is accessed only through the adapter
// on this thread and the CPU outlives the context borrowing it.
unsafe impl EmulatorVcpu for Cpu {
    fn vp_index(&self) -> u8 {
        0
    }

    fn vp_reg_page(&self) -> Option<*mut hv_vp_register_page> {
        self.page.as_ref().map(Cell::as_ptr)
    }

    fn vm_ops(&self) -> Option<&dyn vm::VmOps> {
        (self.memory.response != NO_VM_OPS).then_some(&self.memory)
    }

    fn translate_gva(&self, gva: u64, _flags: u64) -> cpu::Result<(u64, u32)> {
        let page = gva / PAGE as u64;
        match self.memory.response {
            TRANSLATE_ERROR => {
                Err(HypervisorCpuError::TranslateVirtualAddress(
                    "mock translation".into(),
                ))
            }
            UNMAPPED => Ok((0, 1)),
            SECOND_PAGE_ERROR if page != self.gva / PAGE as u64 => Ok((0, 1)),
            _ => Ok((page * PAGE as u64, 0)),
        }
    }

    fn get_regs(&self) -> cpu::Result<Regs> {
        if self.memory.response == GET_REGS_ERROR {
            return Err(HypervisorCpuError::GetStandardRegs(
                "mock get_regs".into(),
            ));
        }
        Ok(self.regs.get())
    }

    fn set_regs(&self, regs: &Regs) -> cpu::Result<()> {
        if self.memory.response == SET_REGS_ERROR {
            return Err(HypervisorCpuError::SetStandardRegs(
                "mock set_regs".into(),
            ));
        }
        self.regs.set(*regs);
        Ok(())
    }

    fn get_sregs(&self) -> cpu::Result<Sregs> {
        if self.memory.response == GET_SREGS_ERROR {
            return Err(HypervisorCpuError::GetSpecialRegs(
                "mock get_sregs".into(),
            ));
        }
        Ok(self.sregs.get())
    }

    fn set_sregs(&self, regs: &Sregs) -> cpu::Result<()> {
        if self.memory.response == SET_SREGS_ERROR {
            return Err(HypervisorCpuError::SetSpecialRegs(
                "mock set_sregs".into(),
            ));
        }
        if let Some(page) = &self.page {
            page.set(register_page(*regs));
        }
        self.sregs.set(*regs);
        Ok(())
    }
}

// Predict each completed transfer from the input, independently of the
// adapter's translation flags and page splitting. On a second-page error the
// first transfer still takes effect. Reads and writes can use different GPAs.
fn check_memory(
    ctx: &mut MshvEmulatorContext<'_, Cpu>,
    selector: u8,
    len: usize,
) {
    let cpu = ctx.vcpu;
    let gva = cpu.gva;
    let response = cpu.memory.response;
    let mut expected = cpu.memory.backing.lock().unwrap().bytes;
    for write in [false, true] {
        let mut data = [0; 2 * PAGE + 1];
        let data = &mut data[..len];
        let result = if write {
            for (i, byte) in data.iter_mut().enumerate() {
                *byte = !(i as u8).wrapping_mul(31);
            }
            ctx.write_memory(gva, data)
        } else {
            ctx.read_memory(gva, data)
        };
        let mut ram = cpu.memory.backing.lock().unwrap();
        let first = (PAGE - gva as usize % PAGE).min(len);
        let cached = selector & 4 != 0
            && (selector & 3 == 1 || (!write && selector & 3 == 0));
        let translation_error = matches!(response, TRANSLATE_ERROR | UNMAPPED);
        let mut completed = 0;
        if len == 0 {
            result.unwrap();
        } else if len > first + PAGE
            || gva.checked_add(len as u64 - 1).is_none()
        {
            assert!(matches!(result, Err(PlatformError::InvalidAddress(_))));
        } else if matches!(response, NO_VM_OPS | MMIO_ERROR) {
            assert!(matches!(
                (write, result),
                (true, Err(PlatformError::MemoryWriteFailure(_)))
                    | (false, Err(PlatformError::MemoryReadFailure(_)))
            ));
        } else if translation_error && !cached {
            assert!(matches!(
                result,
                Err(PlatformError::TranslateVirtualAddress(_))
            ));
        } else if len > first
            && (translation_error || response == SECOND_PAGE_ERROR)
        {
            assert!(matches!(
                result,
                Err(PlatformError::TranslateVirtualAddress(_))
            ));
            completed = first;
        } else {
            result.unwrap();
            completed = len;
        }

        let mut offset = 0;
        for (gpa, size) in ram.transfers.drain(..) {
            assert!(offset < completed);
            let address = if offset == 0 && cached {
                let page = cpu.regs.get().get_r9() / PAGE as u64;
                page * PAGE as u64 + gva % PAGE as u64
            } else {
                gva + offset as u64
            };
            assert_eq!(gpa, address);
            assert_eq!(size, if offset == 0 { first } else { len - first });
            let start = address as usize % expected.len();
            let chunk = &data[offset..offset + size];
            if write {
                expected[start..start + size].copy_from_slice(chunk);
            } else {
                assert_eq!(&expected[start..start + size], chunk);
            }
            offset += size;
        }
        assert_eq!(offset, completed);
        assert_eq!(ram.bytes, expected);
    }
}

// A dispatched instruction can still reference a register not supported by
// the platform (e.g. RIP as a memory base), or span the end of the GVA space.
fn unsupported_operand(
    old: &EmulatorCpuState,
    insn: &Instruction,
    error: &EmulationError,
) -> bool {
    let EmulationError::EmulationError(handler) = error else {
        return false;
    };
    let cause = handler
        .source()
        .and_then(|e| e.downcast_ref::<EmulationError>());
    match cause {
        Some(EmulationError::PlatformEmulationError(
            PlatformError::InvalidRegister(_),
        )) => [
            insn.op0_register(),
            insn.op1_register(),
            insn.memory_base(),
            insn.memory_index(),
        ]
        .into_iter()
        .any(|reg| reg != Register::None && old.read_reg(reg).is_err()),
        Some(EmulationError::PlatformEmulationError(
            PlatformError::InvalidAddress(e),
        )) => {
            matches!(e.downcast_ref::<Error>(), Some(Error::InvalidEmulatorMemoryAccess { gva, len })
                if u64::MAX - gva < len.saturating_sub(1) as u64)
        }
        _ => false,
    }
}

fn check_instruction(
    ctx: &mut MshvEmulatorContext<'_, Cpu>,
    old: &EmulatorCpuState,
    bytes: &[u8; 16],
    count: usize,
) {
    let cpu = ctx.vcpu;
    let response = cpu.memory.response;
    // Populate the fetch window after the data probe, which can alias RIP.
    let start = old.ip() as usize % (2 * PAGE);
    cpu.memory.backing.lock().unwrap().bytes[start..start + bytes.len()]
        .copy_from_slice(bytes);
    if count == 0 && matches!(response, 0 | MMIO) {
        let mut fetched = [0; 16];
        ctx.fetch(old.ip(), &mut fetched).unwrap();
        assert_eq!(&fetched, bytes);
    }
    let insn = intercept_instruction_bytes(bytes, count);
    assert_eq!(insn.is_ok(), count <= bytes.len());
    let Ok(insn) = insn else { return };
    let decoded = Decoder::new(64, bytes, DecoderOptions::NONE).decode();
    let new = match Emulator::new(ctx).emulate_insn_stream(old, insn, Some(1)) {
        Ok(new) => new,
        Err(e) => {
            assert!(
                matches!(
                    response,
                    NO_VM_OPS
                        | MMIO_ERROR
                        | TRANSLATE_ERROR
                        | UNMAPPED
                        | SECOND_PAGE_ERROR
                ) || !Emulator::<EmulatorCpuState>::supports_code(
                    decoded.code()
                ) || unsupported_operand(old, &decoded, &e),
                "Unexpected error for {decoded:?}: {e}"
            );
            return;
        }
    };
    assert_eq!(new.ip(), old.ip() + decoded.len() as u64);
    match decoded.code() {
        Code::Mov_r8_imm8
        | Code::Mov_r16_imm16
        | Code::Mov_r32_imm32
        | Code::Mov_r64_imm64 => {
            assert_eq!(
                new.read_reg(decoded.op0_register()).unwrap(),
                decoded.immediate(1)
            );
        }
        Code::Mov_rm64_r64 if decoded.op0_kind() == OpKind::Register => {
            assert_eq!(
                new.read_reg(decoded.op0_register()).unwrap(),
                old.read_reg(decoded.op1_register()).unwrap()
            );
        }
        _ => {}
    }
    let update = ctx.update_cpu_state(0, old, &new);
    if response == SET_REGS_ERROR {
        assert!(matches!(update, Err(PlatformError::SetCpuStateFailure(_))));
        assert_eq!(cpu.regs.get(), old.regs);
    } else {
        update.unwrap();
        assert_eq!(cpu.regs.get(), new.regs);
    }
}

/// Replay one normalized x86emul state. R8–R11 supply the two addresses,
/// length and intercept byte count without changing the existing input format.
pub fn replay(state: &EmulatorCpuState, bytes: &[u8; 16], selector: u8) {
    let gva = state.regs.get_r8();
    let gpa = state.regs.get_r9();
    let len = state.regs.get_r10() as usize % (2 * PAGE + 2);
    let count = state.regs.get_r11() as u8 as usize;
    let cpu = Cpu {
        regs: Cell::new(state.regs),
        sregs: Cell::new(state.sregs),
        page: (selector & 8 != 0)
            .then(|| Cell::new(register_page(state.sregs))),
        memory: Memory {
            response: selector >> 4,
            backing: Mutex::new(Backing {
                bytes: array::from_fn(|i| (i ^ (i >> 8)) as u8),
                transfers: Vec::with_capacity(2),
            }),
        },
        gva,
    };
    let mut ctx = MshvEmulatorContext {
        vcpu: &cpu,
        mapping: (selector & 4 != 0).then_some((gva, gpa)),
        mapping_flags: intercept_translate_flags(selector & 3),
    };
    check_memory(&mut ctx, selector, len);

    ctx.cpu_state(1).unwrap_err();
    ctx.set_cpu_state(1, state.clone()).unwrap_err();
    ctx.update_cpu_state(1, state, state).unwrap_err();
    let response = cpu.memory.response;
    let set = ctx.set_cpu_state(0, state.clone());
    if matches!(response, SET_REGS_ERROR | SET_SREGS_ERROR) {
        assert!(matches!(set, Err(PlatformError::SetCpuStateFailure(_))));
    } else {
        set.unwrap();
    }
    let get = ctx.cpu_state(0);
    if response == GET_REGS_ERROR
        || (response == GET_SREGS_ERROR && cpu.page.is_none())
    {
        assert!(matches!(get, Err(PlatformError::GetCpuStateFailure(_))));
        return;
    }
    let old = get.unwrap();
    assert_eq!(old.regs, state.regs);
    assert_eq!(old.mode().unwrap(), state.mode().unwrap());
    for reg in [
        Register::CS,
        Register::DS,
        Register::ES,
        Register::SS,
        Register::FS,
        Register::GS,
    ] {
        assert_eq!(
            old.read_segment(reg).unwrap(),
            state.read_segment(reg).unwrap()
        );
    }

    check_instruction(&mut ctx, &old, bytes, count);

    let mut new = old.clone();
    new.sregs.ds.base ^= 1;
    let update = ctx.update_cpu_state(0, &old, &new);
    let failed = response == SET_REGS_ERROR
        || (response == SET_SREGS_ERROR && cpu.page.is_none());
    if failed {
        assert!(matches!(update, Err(PlatformError::SetCpuStateFailure(_))));
    } else {
        update.unwrap();
    }
    let expected = if failed { &old } else { &new };
    assert_eq!(
        ctx.cpu_state(0).unwrap().sregs.ds.base,
        expected.sregs.ds.base
    );
    if let Some(page) = &cpu.page {
        let dirty = page.get().dirty & (1 << HV_X64_REGISTER_CLASS_SEGMENT);
        assert_eq!(dirty != 0, !failed);
    }
}
