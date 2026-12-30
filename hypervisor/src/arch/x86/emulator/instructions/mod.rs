//
// Copyright © 2020 Intel Corporation
//
// SPDX-License-Identifier: Apache-2.0
//

use iced_x86::*;

use crate::arch::emulator::EmulationError;
use crate::arch::emulator::PlatformEmulator;
use crate::arch::emulator::PlatformError;
use crate::arch::x86::emulator::CpuStateManager;
use crate::arch::x86::emulator::Error;
use crate::arch::x86::regs::DF;

pub(super) mod cmp;
#[cfg(fuzzing)]
pub(super) mod fuzz;
pub(super) mod mov;
pub(super) mod movs;
pub(super) mod or;
pub(super) mod stos;

pub fn string_op_repeat_count(has_rep_prefix: bool, rcx: u64) -> u64 {
    if has_rep_prefix { rcx } else { 1 }
}

pub fn string_op_backwards(rflags: u64) -> bool {
    (rflags & DF) != 0
}

pub fn advance_string_op_index(index: u64, len: usize, backwards: bool) -> u64 {
    if backwards {
        index.wrapping_sub(len as u64)
    } else {
        index.wrapping_add(len as u64)
    }
}

fn get_op<T: CpuStateManager>(
    insn: &Instruction,
    op_index: u32,
    op_size: usize,
    state: &T,
    platform: &dyn PlatformEmulator<CpuState = T>,
) -> Result<u64, PlatformError> {
    if insn.op_count() < op_index + 1 {
        return Err(PlatformError::InvalidOperand(
            Error::InvalidOperandIndex(op_index).into(),
        ));
    }

    if !matches!(op_size, 1 | 2 | 4 | 8) {
        return Err(PlatformError::InvalidOperand(
            Error::InvalidOperandSize(op_size).into(),
        ));
    }

    let value = match insn
        .try_op_kind(op_index)
        .map_err(|e| PlatformError::InvalidOperand(e.into()))?
    {
        OpKind::Register => state.read_reg(
            insn.try_op_register(op_index)
                .map_err(|e| PlatformError::InvalidOperand(e.into()))?,
        )?,
        OpKind::Memory => {
            let addr = memory_operand_address(insn, state, false)?;
            let mut memory: [u8; 8] = [0; 8];
            platform.read_memory(addr, &mut memory[0..op_size])?;
            <u64>::from_le_bytes(memory)
        }
        OpKind::Immediate8 => insn.immediate8() as u64,
        OpKind::Immediate8to16 => insn.immediate8to16() as u64,
        OpKind::Immediate8to32 => insn.immediate8to32() as u64,
        OpKind::Immediate8to64 => insn.immediate8to64() as u64,
        OpKind::Immediate16 => insn.immediate16() as u64,
        OpKind::Immediate32 => insn.immediate32() as u64,
        OpKind::Immediate32to64 => insn.immediate32to64() as u64,
        OpKind::Immediate64 => insn.immediate64(),
        k => {
            return Err(PlatformError::InvalidOperand(
                Error::UnsupportedOperandKind(k).into(),
            ));
        }
    };

    Ok(value)
}

fn set_op<T: CpuStateManager>(
    insn: &Instruction,
    op_index: u32,
    op_size: usize,
    state: &mut T,
    platform: &mut dyn PlatformEmulator<CpuState = T>,
    value: u64,
) -> Result<(), PlatformError> {
    if insn.op_count() < op_index + 1 {
        return Err(PlatformError::InvalidOperand(
            Error::InvalidOperandIndex(op_index).into(),
        ));
    }

    if !matches!(op_size, 1 | 2 | 4 | 8) {
        return Err(PlatformError::InvalidOperand(
            Error::InvalidOperandSize(op_size).into(),
        ));
    }

    match insn
        .try_op_kind(op_index)
        .map_err(|e| PlatformError::InvalidOperand(e.into()))?
    {
        OpKind::Register => state.write_reg(
            insn.try_op_register(op_index)
                .map_err(|e| PlatformError::InvalidOperand(e.into()))?,
            value,
        )?,
        OpKind::Memory => {
            let addr = memory_operand_address(insn, state, true)?;
            platform.write_memory(addr, &value.to_le_bytes()[..op_size])?;
        }
        k => {
            return Err(PlatformError::InvalidOperand(
                Error::UnsupportedOperandKind(k).into(),
            ));
        }
    }

    Ok(())
}

// Returns the linear a.k.a. virtual address for a memory operand.
fn memory_operand_address<T: CpuStateManager>(
    insn: &Instruction,
    state: &T,
    write: bool,
) -> Result<u64, PlatformError> {
    let mut address: u64 = 0;

    if insn.memory_base() != iced_x86::Register::None {
        let base: u64 = state.read_reg(insn.memory_base())?;
        address = address.wrapping_add(base);
    }

    if insn.memory_index() != iced_x86::Register::None {
        let mut index: u64 = state.read_reg(insn.memory_index())?;
        index = index.wrapping_mul(insn.memory_index_scale() as u64);

        address = address.wrapping_add(index);
    }

    address = address.wrapping_add(insn.memory_displacement64());

    // Translate to a linear address.
    state.linearize(insn.memory_segment(), address, write)
}

pub(super) trait InstructionHandler<T: CpuStateManager> {
    fn emulate(
        &self,
        insn: &Instruction,
        state: &mut T,
        platform: &mut dyn PlatformEmulator<CpuState = T>,
    ) -> Result<(), EmulationError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_string_op_repeat_count() {
        assert_eq!(string_op_repeat_count(false, 0), 1);
        assert_eq!(string_op_repeat_count(false, 7), 1);
        assert_eq!(string_op_repeat_count(true, 7), 7);
        assert_eq!(string_op_repeat_count(true, 0), 0);
    }

    #[test]
    fn test_string_op_backwards() {
        assert!(!string_op_backwards(0));
        assert!(string_op_backwards(DF));
    }

    #[test]
    fn test_advance_string_op_index() {
        assert_eq!(advance_string_op_index(0x1000, 4, false), 0x1004);
        assert_eq!(advance_string_op_index(0x1000, 4, true), 0xffc);
    }
}
