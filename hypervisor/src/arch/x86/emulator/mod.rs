//
// Copyright © 2020 Intel Corporation
//
// SPDX-License-Identifier: Apache-2.0
//

use iced_x86::*;
use log::debug;
use thiserror::Error;

use crate::StandardRegisters;
use crate::arch::emulator::EmulationError;
use crate::arch::emulator::EmulationResult;
use crate::arch::emulator::PlatformEmulator;
use crate::arch::emulator::PlatformError;
use crate::arch::x86::SegmentRegister;
use crate::arch::x86::SpecialRegisters;
use crate::arch::x86::emulator::instructions::*;
use crate::arch::x86::regs::CR0_PE;
use crate::arch::x86::regs::EFER_LMA;
use crate::arch::x86::segment_type_expand_down;
use crate::arch::x86::segment_type_ro;

#[macro_use]
mod instructions;
pub use instructions::advance_string_op_index;
#[cfg(fuzzing)]
pub use instructions::fuzz::check_operands;
pub use instructions::string_op_backwards;
pub use instructions::string_op_repeat_count;

#[derive(Debug, Error)]
enum Error {
    #[error(
        "Logical address {logical_addr:#x} cannot be linearized with segment {segment:#x?}"
    )]
    LinearizeOverflow {
        logical_addr: u64,
        segment: SegmentRegister,
    },

    #[error("Cannot write to read-only segment {0:?}")]
    WriteToReadOnlySegment(Register),

    #[error("Address {logical_addr:#x} is off limits {limit:#x} (expand down)")]
    OffLimitsExpandDown { logical_addr: u64, limit: u32 },

    #[error("Address {logical_addr:#x} is off limits {limit:#x}")]
    OffLimits { logical_addr: u64, limit: u32 },

    #[error("CPU mode {0:?} cannot linearize addresses")]
    LinearizeUnsupportedMode(CpuMode),

    #[error("Cannot read register {0:?}")]
    ReadRegister(Register),

    #[error("Cannot write register {0:?}")]
    WriteRegister(Register),

    #[error("{0:?} is not a segment register")]
    NotSegmentRegister(Register),

    #[error("Unsupported segment register {0:?}")]
    UnsupportedSegmentRegister(Register),

    #[error("Protection must be enabled in long mode")]
    LongModeWithoutProtection,

    #[error("Invalid operand index {0}")]
    InvalidOperandIndex(u32),

    #[error("Invalid operand size {0}")]
    InvalidOperandSize(usize),

    #[error("Unsupported operand kind {0:?}")]
    UnsupportedOperandKind(OpKind),

    #[error("Failed to decode fetched instruction {0:?}")]
    DecodeFetchedInstruction(Code),

    #[error("No handler for {code:?} in {insn_stream:x?}")]
    NoHandler { code: Code, insn_stream: Vec<u8> },

    #[error("Failed to emulate {code:?} {insn_stream:x?}")]
    Emulate {
        code: Code,
        insn_stream: Vec<u8>,
        #[source]
        source: EmulationError,
    },
}

/// x86 CPU modes
#[derive(Debug, PartialEq, Eq)]
pub enum CpuMode {
    /// Real mode
    Real,

    /// Virtual 8086 mode
    Virtual8086,

    /// 16-bit protected mode
    Protected16,

    /// 32-bit protected mode
    Protected,

    /// 64-bit mode, a.k.a. long mode
    Long,
}

/// CpuStateManager manages an x86 CPU state.
///
/// Instruction emulation handlers get a mutable reference to
/// a `CpuStateManager` implementation, representing the current state of the
/// CPU they have to emulate an instruction stream against. Usually those
/// handlers will modify the CPU state by modifying `CpuState` and it is up to
/// the handler caller to commit those changes back by invoking a
/// `PlatformEmulator` implementation `set_state()` method.
pub trait CpuStateManager: Clone {
    /// Reads a CPU register.
    ///
    /// # Arguments
    ///
    /// * `reg` - A general purpose, control or debug register.
    fn read_reg(&self, reg: Register) -> Result<u64, PlatformError>;

    /// Write to a CPU register.
    ///
    /// # Arguments
    ///
    /// * `reg` - A general purpose, control or debug register.
    /// * `val` - The value to load.
    fn write_reg(
        &mut self,
        reg: Register,
        val: u64,
    ) -> Result<(), PlatformError>;

    /// Reads a segment register.
    ///
    /// # Arguments
    ///
    /// * `reg` - A segment register.
    fn read_segment(
        &self,
        reg: Register,
    ) -> Result<SegmentRegister, PlatformError>;

    /// Write to a segment register.
    ///
    /// # Arguments
    ///
    /// * `reg` - A segment register.
    /// * `segment_reg` - The segment register value to load.
    fn write_segment(
        &mut self,
        reg: Register,
        segment_reg: SegmentRegister,
    ) -> Result<(), PlatformError>;

    /// Get the CPU instruction pointer.
    fn ip(&self) -> u64;

    /// Set the CPU instruction pointer.
    ///
    /// # Arguments
    ///
    /// * `ip` - The CPU instruction pointer.
    fn set_ip(&mut self, ip: u64);

    /// Get the CPU Extended Feature Enable Register.
    fn efer(&self) -> u64;

    /// Get the CPU flags.
    fn flags(&self) -> u64;

    /// Set the CPU flags.
    ///
    /// # Arguments
    ///
    /// * `flags` - The CPU flags
    fn set_flags(&mut self, flags: u64);

    /// Get the CPU mode.
    fn mode(&self) -> Result<CpuMode, PlatformError>;

    /// Translate a logical (segmented) address into a linear (virtual) one.
    ///
    /// # Arguments
    ///
    /// * `segment` - Which segment to use for linearization
    /// * `logical_addr` - The logical address to be translated
    fn linearize(
        &self,
        segment: Register,
        logical_addr: u64,
        write: bool,
    ) -> Result<u64, PlatformError> {
        let segment_register = self.read_segment(segment)?;
        let mode = self.mode()?;

        match mode {
            CpuMode::Long => {
                // TODO Check that we got a canonical address.
                Ok(logical_addr.checked_add(segment_register.base).ok_or_else(
                    || {
                        PlatformError::InvalidAddress(
                            Error::LinearizeOverflow {
                                logical_addr,
                                segment: segment_register,
                            }
                            .into(),
                        )
                    },
                )?)
            }

            CpuMode::Protected | CpuMode::Real => {
                let segment_type = segment_register.segment_type();

                // Must not write to a read-only segment.
                if segment_type_ro(segment_type) && write {
                    return Err(PlatformError::InvalidAddress(
                        Error::WriteToReadOnlySegment(segment).into(),
                    ));
                }

                let logical_addr = logical_addr & 0xffff_ffffu64;
                let mut segment_limit: u32 =
                    if segment_register.granularity() != 0 {
                        (segment_register.limit << 12) | 0xfff
                    } else {
                        segment_register.limit
                    };

                // Expand-down segment
                if segment_type_expand_down(segment_type) {
                    if logical_addr <= segment_limit.into() {
                        return Err(PlatformError::InvalidAddress(
                            Error::OffLimitsExpandDown {
                                logical_addr,
                                limit: segment_limit,
                            }
                            .into(),
                        ));
                    }

                    if segment_register.db() != 0 {
                        segment_limit = 0xffffffff;
                    } else {
                        segment_limit = 0xffff;
                    }
                }

                if logical_addr > segment_limit.into() {
                    return Err(PlatformError::InvalidAddress(
                        Error::OffLimits {
                            logical_addr,
                            limit: segment_limit,
                        }
                        .into(),
                    ));
                }

                Ok(logical_addr.wrapping_add(segment_register.base))
            }

            _ => Err(PlatformError::UnsupportedCpuMode(
                Error::LinearizeUnsupportedMode(mode).into(),
            )),
        }
    }
}

const REGISTER_MASK_64: u64 = 0xffff_ffff_ffff_ffffu64;
const REGISTER_MASK_32: u64 = 0xffff_ffffu64;
const REGISTER_MASK_16: u64 = 0xffffu64;
const REGISTER_MASK_8: u64 = 0xffu64;

macro_rules! set_reg {
    ($reg:expr, $mask:expr, $value:expr) => {
        $reg = ($reg & $mask) | $value
    };
}

#[derive(Clone, Debug)]
/// A minimal, emulated CPU state.
///
/// Hypervisors needing x86 emulation can choose to either use their own
/// CPU state structures and implement the CpuStateManager interface for it,
/// or use `EmulatorCpuState`. The latter implies creating a new state
/// `EmulatorCpuState` instance for each platform `cpu_state()` call, which
/// might be less efficient.
pub struct EmulatorCpuState {
    pub regs: StandardRegisters,
    pub sregs: SpecialRegisters,
}

impl CpuStateManager for EmulatorCpuState {
    fn read_reg(&self, reg: Register) -> Result<u64, PlatformError> {
        let mut reg_value: u64 = match reg {
            Register::RAX
            | Register::EAX
            | Register::AX
            | Register::AL
            | Register::AH => self.regs.get_rax(),
            Register::RBX
            | Register::EBX
            | Register::BX
            | Register::BL
            | Register::BH => self.regs.get_rbx(),
            Register::RCX
            | Register::ECX
            | Register::CX
            | Register::CL
            | Register::CH => self.regs.get_rcx(),
            Register::RDX
            | Register::EDX
            | Register::DX
            | Register::DL
            | Register::DH => self.regs.get_rdx(),
            Register::RSP | Register::ESP | Register::SP => self.regs.get_rsp(),
            Register::RBP | Register::EBP | Register::BP => self.regs.get_rbp(),
            Register::RSI | Register::ESI | Register::SI | Register::SIL => {
                self.regs.get_rsi()
            }
            Register::RDI | Register::EDI | Register::DI | Register::DIL => {
                self.regs.get_rdi()
            }
            Register::R8 | Register::R8D | Register::R8W | Register::R8L => {
                self.regs.get_r8()
            }
            Register::R9 | Register::R9D | Register::R9W | Register::R9L => {
                self.regs.get_r9()
            }
            Register::R10
            | Register::R10D
            | Register::R10W
            | Register::R10L => self.regs.get_r10(),
            Register::R11
            | Register::R11D
            | Register::R11W
            | Register::R11L => self.regs.get_r11(),
            Register::R12
            | Register::R12D
            | Register::R12W
            | Register::R12L => self.regs.get_r12(),
            Register::R13
            | Register::R13D
            | Register::R13W
            | Register::R13L => self.regs.get_r13(),
            Register::R14
            | Register::R14D
            | Register::R14W
            | Register::R14L => self.regs.get_r14(),
            Register::R15
            | Register::R15D
            | Register::R15W
            | Register::R15L => self.regs.get_r15(),
            Register::CR0 => self.sregs.cr0,
            Register::CR2 => self.sregs.cr2,
            Register::CR3 => self.sregs.cr3,
            Register::CR4 => self.sregs.cr4,
            Register::CR8 => self.sregs.cr8,

            r => {
                return Err(PlatformError::InvalidRegister(
                    Error::ReadRegister(r).into(),
                ));
            }
        };

        reg_value = if reg.is_gpr64() || reg.is_cr() {
            reg_value
        } else if reg.is_gpr32() {
            reg_value & REGISTER_MASK_32
        } else if reg.is_gpr16() {
            reg_value & REGISTER_MASK_16
        } else if reg.is_gpr8() {
            if reg == Register::AH
                || reg == Register::BH
                || reg == Register::CH
                || reg == Register::DH
            {
                (reg_value >> 8) & REGISTER_MASK_8
            } else {
                reg_value & REGISTER_MASK_8
            }
        } else {
            return Err(PlatformError::InvalidRegister(
                Error::ReadRegister(reg).into(),
            ));
        };

        debug!("Register read: {reg_value:#x} from {reg:?}");

        Ok(reg_value)
    }

    fn write_reg(
        &mut self,
        reg: Register,
        val: u64,
    ) -> Result<(), PlatformError> {
        debug!("Register write: {val:#x} to {reg:?}");

        // SDM Vol 1 - 3.4.1.1
        //
        // 8-bit and 16-bit operands generate an 8-bit or 16-bit result.
        // The upper 56 bits or 48 bits (respectively) of the destination
        // general-purpose register are not modified by the operation.
        let (reg_value, mask): (u64, u64) = if reg.is_gpr64() || reg.is_cr() {
            (val, !REGISTER_MASK_64)
        } else if reg.is_gpr32() {
            (val & REGISTER_MASK_32, !REGISTER_MASK_64)
        } else if reg.is_gpr16() {
            (val & REGISTER_MASK_16, !REGISTER_MASK_16)
        } else if reg.is_gpr8() {
            if reg == Register::AH
                || reg == Register::BH
                || reg == Register::CH
                || reg == Register::DH
            {
                ((val & REGISTER_MASK_8) << 8, !(REGISTER_MASK_8 << 8))
            } else {
                (val & REGISTER_MASK_8, !REGISTER_MASK_8)
            }
        } else {
            return Err(PlatformError::InvalidRegister(
                Error::WriteRegister(reg).into(),
            ));
        };

        match reg {
            Register::RAX
            | Register::EAX
            | Register::AX
            | Register::AL
            | Register::AH => {
                self.regs.set_rax((self.regs.get_rax() & mask) | reg_value);
            }
            Register::RBX
            | Register::EBX
            | Register::BX
            | Register::BL
            | Register::BH => {
                self.regs.set_rbx((self.regs.get_rbx() & mask) | reg_value);
            }
            Register::RCX
            | Register::ECX
            | Register::CX
            | Register::CL
            | Register::CH => {
                self.regs.set_rcx((self.regs.get_rcx() & mask) | reg_value);
            }
            Register::RDX
            | Register::EDX
            | Register::DX
            | Register::DL
            | Register::DH => {
                self.regs.set_rdx((self.regs.get_rdx() & mask) | reg_value);
            }
            Register::RSP | Register::ESP | Register::SP => {
                self.regs.set_rsp((self.regs.get_rsp() & mask) | reg_value);
            }
            Register::RBP | Register::EBP | Register::BP => {
                self.regs.set_rbp((self.regs.get_rbp() & mask) | reg_value);
            }
            Register::RSI | Register::ESI | Register::SI | Register::SIL => {
                self.regs.set_rsi((self.regs.get_rsi() & mask) | reg_value);
            }
            Register::RDI | Register::EDI | Register::DI | Register::DIL => {
                self.regs.set_rdi((self.regs.get_rdi() & mask) | reg_value);
            }
            Register::R8 | Register::R8D | Register::R8W | Register::R8L => {
                self.regs.set_r8((self.regs.get_r8() & mask) | reg_value);
            }
            Register::R9 | Register::R9D | Register::R9W | Register::R9L => {
                self.regs.set_r9((self.regs.get_r9() & mask) | reg_value);
            }
            Register::R10
            | Register::R10D
            | Register::R10W
            | Register::R10L => {
                self.regs.set_r10((self.regs.get_r10() & mask) | reg_value);
            }
            Register::R11
            | Register::R11D
            | Register::R11W
            | Register::R11L => {
                self.regs.set_r11((self.regs.get_r11() & mask) | reg_value);
            }
            Register::R12
            | Register::R12D
            | Register::R12W
            | Register::R12L => {
                self.regs.set_r12((self.regs.get_r12() & mask) | reg_value);
            }
            Register::R13
            | Register::R13D
            | Register::R13W
            | Register::R13L => {
                self.regs.set_r13((self.regs.get_r13() & mask) | reg_value);
            }
            Register::R14
            | Register::R14D
            | Register::R14W
            | Register::R14L => {
                self.regs.set_r14((self.regs.get_r14() & mask) | reg_value);
            }
            Register::R15
            | Register::R15D
            | Register::R15W
            | Register::R15L => {
                self.regs.set_r15((self.regs.get_r15() & mask) | reg_value);
            }
            Register::CR0 => set_reg!(self.sregs.cr0, mask, reg_value),
            Register::CR2 => set_reg!(self.sregs.cr2, mask, reg_value),
            Register::CR3 => set_reg!(self.sregs.cr3, mask, reg_value),
            Register::CR4 => set_reg!(self.sregs.cr4, mask, reg_value),
            Register::CR8 => set_reg!(self.sregs.cr8, mask, reg_value),
            _ => {
                return Err(PlatformError::InvalidRegister(
                    Error::WriteRegister(reg).into(),
                ));
            }
        }

        Ok(())
    }

    fn read_segment(
        &self,
        reg: Register,
    ) -> Result<SegmentRegister, PlatformError> {
        if !reg.is_segment_register() {
            return Err(PlatformError::InvalidRegister(
                Error::NotSegmentRegister(reg).into(),
            ));
        }

        match reg {
            Register::CS => Ok(self.sregs.cs),
            Register::DS => Ok(self.sregs.ds),
            Register::ES => Ok(self.sregs.es),
            Register::FS => Ok(self.sregs.fs),
            Register::GS => Ok(self.sregs.gs),
            Register::SS => Ok(self.sregs.ss),
            r => Err(PlatformError::InvalidRegister(
                Error::UnsupportedSegmentRegister(r).into(),
            )),
        }
    }

    fn write_segment(
        &mut self,
        reg: Register,
        segment_register: SegmentRegister,
    ) -> Result<(), PlatformError> {
        if !reg.is_segment_register() {
            return Err(PlatformError::InvalidRegister(
                Error::NotSegmentRegister(reg).into(),
            ));
        }

        match reg {
            Register::CS => self.sregs.cs = segment_register,
            Register::DS => self.sregs.ds = segment_register,
            Register::ES => self.sregs.es = segment_register,
            Register::FS => self.sregs.fs = segment_register,
            Register::GS => self.sregs.gs = segment_register,
            Register::SS => self.sregs.ss = segment_register,
            r => {
                return Err(PlatformError::InvalidRegister(
                    Error::UnsupportedSegmentRegister(r).into(),
                ));
            }
        }

        Ok(())
    }

    fn ip(&self) -> u64 {
        self.regs.get_rip()
    }

    fn set_ip(&mut self, ip: u64) {
        self.regs.set_rip(ip);
    }

    fn efer(&self) -> u64 {
        self.sregs.efer
    }

    fn flags(&self) -> u64 {
        self.regs.get_rflags()
    }

    fn set_flags(&mut self, flags: u64) {
        self.regs.set_rflags(flags);
    }

    fn mode(&self) -> Result<CpuMode, PlatformError> {
        let efer = self.efer();
        let cr0 = self.read_reg(Register::CR0)?;
        let mut mode = CpuMode::Real;

        if (cr0 & CR0_PE) == CR0_PE {
            mode = CpuMode::Protected;
        }

        if (efer & EFER_LMA) == EFER_LMA {
            if mode != CpuMode::Protected {
                return Err(PlatformError::InvalidState(
                    Error::LongModeWithoutProtection.into(),
                ));
            }

            mode = CpuMode::Long;
        }

        Ok(mode)
    }
}

pub struct Emulator<'a, T: CpuStateManager> {
    platform: &'a mut dyn PlatformEmulator<CpuState = T>,
}

// Reduce repetition, see its invocation in get_handler().
macro_rules! gen_handler_match {
    ($value: ident, $( ($module:ident, $code:ident) ),* ) => {
        match $value {
            $(
                Code::$code => Some(Box::new($module::$code)),
            )*
            _ => None,
        }
    };
}

impl<T: CpuStateManager> Emulator<'_, T> {
    pub fn new(
        platform: &mut dyn PlatformEmulator<CpuState = T>,
    ) -> Emulator<'_, T> {
        Emulator { platform }
    }

    fn get_handler(code: Code) -> Option<Box<dyn InstructionHandler<T>>> {
        let handler: Option<Box<dyn InstructionHandler<T>>> = gen_handler_match!(
            code,
            // CMP
            (cmp, Cmp_rm32_r32),
            (cmp, Cmp_rm8_r8),
            (cmp, Cmp_rm32_imm8),
            (cmp, Cmp_rm64_r64),
            (cmp, Cmp_r8_rm8),
            (cmp, Cmp_r16_rm16),
            (cmp, Cmp_r32_rm32),
            (cmp, Cmp_r64_rm64),
            // MOV
            (mov, Mov_r8_rm8),
            (mov, Mov_r8_imm8),
            (mov, Mov_r16_imm16),
            (mov, Mov_r16_rm16),
            (mov, Mov_r32_imm32),
            (mov, Mov_r32_rm32),
            (mov, Mov_r64_imm64),
            (mov, Mov_r64_rm64),
            (mov, Mov_rm8_imm8),
            (mov, Mov_rm8_r8),
            (mov, Mov_rm16_imm16),
            (mov, Mov_rm16_r16),
            (mov, Mov_rm32_imm32),
            (mov, Mov_rm32_r32),
            (mov, Mov_rm64_imm32),
            (mov, Mov_rm64_r64),
            // MOVZX
            (mov, Movzx_r16_rm8),
            (mov, Movzx_r32_rm8),
            (mov, Movzx_r64_rm8),
            (mov, Movzx_r32_rm16),
            (mov, Movzx_r64_rm16),
            // MOV MOFFS
            (mov, Mov_moffs16_AX),
            (mov, Mov_AX_moffs16),
            (mov, Mov_moffs32_EAX),
            (mov, Mov_EAX_moffs32),
            (mov, Mov_moffs64_RAX),
            (mov, Mov_RAX_moffs64),
            // MOVS
            (movs, Movsq_m64_m64),
            (movs, Movsd_m32_m32),
            (movs, Movsw_m16_m16),
            (movs, Movsb_m8_m8),
            // OR
            (or, Or_rm8_r8),
            // STOS
            (stos, Stosb_m8_AL),
            (stos, Stosw_m16_AX),
            (stos, Stosd_m32_EAX),
            (stos, Stosq_m64_RAX)
        );

        handler
    }

    pub fn emulate_insn_stream(
        &mut self,
        old_state: &T,
        insn_stream: &[u8],
        num_insn: Option<usize>,
    ) -> EmulationResult<T> {
        let mut state = old_state.clone();
        let mut decoder = Decoder::new(64, insn_stream, DecoderOptions::NONE);
        let mut insn = Instruction::default();
        let mut num_insn_emulated: usize = 0;
        let mut fetched_insn_stream: [u8; 16] = [0; 16];
        let mut last_decoded_ip: u64 = state.ip();
        let mut stop_emulation: bool = false;

        decoder.set_ip(state.ip());

        while !stop_emulation {
            decoder.decode_out(&mut insn);

            if decoder.last_error() == DecoderError::NoMoreBytes {
                // The decoder is missing some bytes to decode the current
                // instruction, for example because the instruction stream
                // crosses a page boundary.
                // We fetch 16 more bytes from the instruction segment,
                // decode and emulate the failing instruction and terminate
                // the emulation loop.
                debug!(
                    "Fetching {} bytes from {:#x}",
                    fetched_insn_stream.len(),
                    last_decoded_ip
                );

                // fetched_insn_stream is 16 bytes long, enough to contain
                // any complete x86 instruction.
                self.platform
                    .fetch(last_decoded_ip, &mut fetched_insn_stream)
                    .map_err(EmulationError::PlatformEmulationError)?;

                debug!("Fetched {fetched_insn_stream:x?}");

                // Once we have the new stream, we must create a new decoder
                // and emulate one last instruction from the last decoded IP.
                decoder = Decoder::new(
                    64,
                    &fetched_insn_stream,
                    DecoderOptions::NONE,
                );
                decoder.set_ip(last_decoded_ip);
                decoder.decode_out(&mut insn);
                if decoder.last_error() != DecoderError::None {
                    return Err(EmulationError::InstructionFetchingError(
                        Error::DecodeFetchedInstruction(insn.code()).into(),
                    ));
                }
            }

            // Emulate the decoded instruction
            Emulator::get_handler(insn.code())
                .ok_or_else(|| {
                    EmulationError::UnsupportedInstruction(
                        Error::NoHandler {
                            code: insn.code(),
                            insn_stream: insn_stream.to_vec(),
                        }
                        .into(),
                    )
                })?
                .emulate(&insn, &mut state, self.platform)
                .map_err(|source| Error::Emulate {
                    code: insn.code(),
                    insn_stream: insn_stream.to_vec(),
                    source,
                })
                .map_err(|e| EmulationError::EmulationError(e.into()))?;

            last_decoded_ip = decoder.ip();
            num_insn_emulated += 1;

            if let Some(num_insn) = num_insn
                && num_insn_emulated >= num_insn
            {
                // Exit the decoding loop, do not decode the next instruction.
                stop_emulation = true;
            }
        }

        state.set_ip(decoder.ip());
        Ok(state)
    }

    /// Emulate all instructions from the instructions stream.
    pub fn emulate(
        &mut self,
        cpu_id: usize,
        insn_stream: &[u8],
    ) -> EmulationResult<T> {
        let state = self
            .platform
            .cpu_state(cpu_id)
            .map_err(EmulationError::PlatformEmulationError)?;
        self.emulate_insn_stream(&state, insn_stream, None)
    }

    /// Only emulate the first instruction from the stream.
    ///
    /// This is useful for cases where we get readahead instruction stream
    /// but implicitly must only emulate the first instruction, and then return
    /// to the guest.
    pub fn emulate_first_insn(
        &mut self,
        cpu_id: usize,
        insn_stream: &[u8],
    ) -> EmulationResult<T> {
        let state = self
            .platform
            .cpu_state(cpu_id)
            .map_err(EmulationError::PlatformEmulationError)?;
        self.emulate_insn_stream(&state, insn_stream, Some(1))
    }
}

#[cfg(test)]
mod mock_vmm {
    use std::sync::Arc;
    use std::sync::Mutex;

    use super::*;
    use crate::StandardRegisters;
    use crate::arch::x86::emulator::EmulatorCpuState as CpuState;
    use crate::arch::x86::gdt::gdt_entry;
    use crate::arch::x86::gdt::segment_from_gdt;

    #[derive(Debug, Clone)]
    pub(super) struct MockVmm {
        memory: Vec<u8>,
        state: Arc<Mutex<CpuState>>,
    }

    pub(super) type MockResult = Result<(), EmulationError>;

    impl MockVmm {
        pub(super) fn new(
            ip: u64,
            regs: Vec<(Register, u64)>,
            memory: Option<(u64, &[u8])>,
        ) -> MockVmm {
            let _ = env_logger::try_init();
            let cs_reg = segment_from_gdt(gdt_entry(0xc09b, 0, 0xffffffff), 1);
            let ds_reg = segment_from_gdt(gdt_entry(0xc093, 0, 0xffffffff), 2);
            let es_reg = segment_from_gdt(gdt_entry(0xc093, 0, 0xffffffff), 3);
            cfg_select! {
                feature = "kvm" => {
                    let std_regs: StandardRegisters =
                        kvm_bindings::kvm_regs::default().into();
                }
                feature = "mshv_emulator" => {
                    let std_regs = StandardRegisters::Mshv(Default::default());
                }
                _ => {
                    panic!("Unsupported hypervisor type!")
                }
            };
            let mut initial_state = CpuState {
                regs: std_regs,
                sregs: SpecialRegisters::default(),
            };
            initial_state.set_ip(ip);
            initial_state.write_segment(Register::CS, cs_reg).unwrap();
            initial_state.write_segment(Register::DS, ds_reg).unwrap();
            initial_state.write_segment(Register::ES, es_reg).unwrap();
            for (reg, value) in regs {
                initial_state.write_reg(reg, value).unwrap();
            }

            let mut vmm = MockVmm {
                memory: vec![0; 8192],
                state: Arc::new(Mutex::new(initial_state)),
            };

            if let Some(mem) = memory {
                vmm.write_memory(mem.0, mem.1).unwrap();
            }

            vmm
        }

        pub(super) fn emulate_insn(
            &mut self,
            cpu_id: usize,
            insn: &[u8],
            num_insn: Option<usize>,
        ) -> MockResult {
            let state = self
                .cpu_state(cpu_id)
                .map_err(EmulationError::PlatformEmulationError)?;
            let ip = state.ip();
            let mut emulator = Emulator::new(self);

            let new_state =
                emulator.emulate_insn_stream(&state, insn, num_insn)?;
            if num_insn.is_none() {
                assert_eq!(ip + insn.len() as u64, new_state.ip());
            }

            self.set_cpu_state(cpu_id, new_state).unwrap();

            Ok(())
        }

        pub(super) fn emulate_first_insn(
            &mut self,
            cpu_id: usize,
            insn: &[u8],
        ) -> MockResult {
            self.emulate_insn(cpu_id, insn, Some(1))
        }
    }

    impl PlatformEmulator for MockVmm {
        type CpuState = CpuState;

        fn read_memory(
            &self,
            gva: u64,
            data: &mut [u8],
        ) -> Result<(), PlatformError> {
            debug!(
                "Memory read {} bytes from [{:#x} -> {:#x}]",
                data.len(),
                gva,
                gva + data.len() as u64 - 1
            );
            data.copy_from_slice(
                &self.memory[gva as usize..gva as usize + data.len()],
            );
            Ok(())
        }

        fn write_memory(
            &mut self,
            gva: u64,
            data: &[u8],
        ) -> Result<(), PlatformError> {
            debug!(
                "Memory write {} bytes at [{:#x} -> {:#x}]",
                data.len(),
                gva,
                gva + data.len() as u64 - 1
            );
            self.memory[gva as usize..gva as usize + data.len()]
                .copy_from_slice(data);

            Ok(())
        }

        fn cpu_state(&self, _cpu_id: usize) -> Result<CpuState, PlatformError> {
            Ok(self.state.lock().unwrap().clone())
        }

        fn set_cpu_state(
            &self,
            _cpu_id: usize,
            state: Self::CpuState,
        ) -> Result<(), PlatformError> {
            *self.state.lock().unwrap() = state;
            Ok(())
        }

        fn fetch(
            &self,
            ip: u64,
            instruction_bytes: &mut [u8],
        ) -> Result<(), PlatformError> {
            let rip = self.state.lock().unwrap().linearize(
                Register::CS,
                ip,
                false,
            )?;
            self.read_memory(rip, instruction_bytes)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arch::x86::emulator::mock_vmm::*;

    #[test]
    // Emulate executing an empty stream. Instructions should be fetched from
    // memory.
    //
    // mov rax, 0x1000
    // mov rbx, qword ptr [rax+10h]
    fn test_empty_instruction_stream() {
        let target_rax: u64 = 0x1000;
        let target_rbx: u64 = 0x1234567812345678;
        let ip: u64 = 0x1000;
        let cpu_id = 0;
        let memory = [
            // Code at IP
            0x48, 0xc7, 0xc0, 0x00, 0x10, 0x00, 0x00, // mov rax, 0x1000
            0x48, 0x8b, 0x58, 0x10, // mov rbx, qword ptr [rax+10h]
            // Padding
            0x00, 0x00, 0x00, 0x00, 0x00, // Padding is all zeroes
            // Data at IP + 0x10 (0x1234567812345678 in LE)
            0x78, 0x56, 0x34, 0x12, 0x78, 0x56, 0x34, 0x12,
        ];

        let mut vmm = MockVmm::new(ip, vec![], Some((ip, &memory)));
        vmm.emulate_insn(cpu_id, &[], Some(2)).unwrap();

        let rax: u64 = vmm
            .cpu_state(cpu_id)
            .unwrap()
            .read_reg(Register::RAX)
            .unwrap();
        assert_eq!(rax, target_rax);

        let rbx: u64 = vmm
            .cpu_state(cpu_id)
            .unwrap()
            .read_reg(Register::RBX)
            .unwrap();
        assert_eq!(rbx, target_rbx);
    }

    #[test]
    // Emulate executing an empty stream. Instructions should be fetched from
    // memory. The emulation should abort.
    //
    // mov rax, 0x1000
    // mov rbx, qword ptr [rax+10h]
    // ... garbage ...
    fn test_empty_instruction_stream_bad() {
        let ip: u64 = 0x1000;
        let cpu_id = 0;
        let memory = [
            // Code at IP
            0x48, 0xc7, 0xc0, 0x00, 0x10, 0x00, 0x00, // mov rax, 0x1000
            0x48, 0x8b, 0x58, 0x10, // mov rbx, qword ptr [rax+10h]
            // Padding
            0xff, 0xff, 0xff, 0xff, 0xff, // Garbage
            // Data at IP + 0x10 (0x1234567812345678 in LE)
            0x78, 0x56, 0x34, 0x12, 0x78, 0x56, 0x34, 0x12,
        ];

        let mut vmm = MockVmm::new(ip, vec![], Some((ip, &memory)));
        vmm.emulate_insn(cpu_id, &[], None).unwrap_err();
    }

    #[test]
    // Emulate truncated instruction stream, which should cause a fetch.
    //
    // mov rax, 0x1000
    // mov rbx, qword ptr [rax+10h]
    // Test with a first instruction truncated.
    fn test_fetch_first_instruction() {
        let target_rax: u64 = 0x1000;
        let ip: u64 = 0x1000;
        let cpu_id = 0;
        let memory = [
            // Code at IP
            0x48, 0xc7, 0xc0, 0x00, 0x10, 0x00, 0x00, // mov rax, 0x1000
            0x48, 0x8b, 0x58, 0x10, // mov rbx, qword ptr [rax+10h]
            // Padding
            0x00, 0x00, 0x00, 0x00, 0x00, // Padding is all zeroes
            // Data at IP + 0x10 (0x1234567812345678 in LE)
            0x78, 0x56, 0x34, 0x12, 0x78, 0x56, 0x34, 0x12,
        ];
        let insn = [
            // First instruction is truncated
            0x48, 0xc7, 0xc0,
            0x00, // mov rax, 0x1000 -- Missing bytes: 0x00, 0x10, 0x00, 0x00,
        ];

        let mut vmm = MockVmm::new(ip, vec![], Some((ip, &memory)));
        vmm.emulate_insn(cpu_id, &insn, Some(2)).unwrap();

        let rax: u64 = vmm
            .cpu_state(cpu_id)
            .unwrap()
            .read_reg(Register::RAX)
            .unwrap();
        assert_eq!(rax, target_rax);
    }

    #[test]
    // Emulate truncated instruction stream, which should cause a fetch.
    //
    // mov rax, 0x1000
    // mov rbx, qword ptr [rax+10h]
    // Test with a 2nd instruction truncated.
    fn test_fetch_second_instruction() {
        let target_rax: u64 = 0x1234567812345678;
        let ip: u64 = 0x1000;
        let cpu_id = 0;
        let memory = [
            // Code at IP
            0x48, 0xc7, 0xc0, 0x00, 0x10, 0x00, 0x00, // mov rax, 0x1000
            0x48, 0x8b, 0x58, 0x10, // mov rbx, qword ptr [rax+10h]
            // Padding
            0x00, 0x00, 0x00, 0x00, 0x00, // Padding is all zeroes
            // Data at IP + 0x10 (0x1234567812345678 in LE)
            0x78, 0x56, 0x34, 0x12, 0x78, 0x56, 0x34, 0x12,
        ];
        let insn = [
            0x48, 0xc7, 0xc0, 0x00, 0x10, 0x00, 0x00, // mov rax, 0x1000
            0x48,
            0x8b, /* Truncated mov rbx, qword ptr [rax+10h] -- missing
                   * [0x58, 0x10] */
        ];

        let mut vmm = MockVmm::new(ip, vec![], Some((ip, &memory)));
        vmm.emulate_insn(cpu_id, &insn, Some(2)).unwrap();

        let rbx: u64 = vmm
            .cpu_state(cpu_id)
            .unwrap()
            .read_reg(Register::RBX)
            .unwrap();
        assert_eq!(rbx, target_rax);
    }

    #[test]
    // Emulate only one instruction.
    //
    // mov rax, 0x1000
    // mov rbx, qword ptr [rax+10h]
    // The emulation should stop after the first instruction.
    fn test_emulate_one_instruction() {
        let target_rax: u64 = 0x1000;
        let ip: u64 = 0x1000;
        let cpu_id = 0;
        let memory = [
            // Code at IP
            0x48, 0xc7, 0xc0, 0x00, 0x10, 0x00, 0x00, // mov rax, 0x1000
            0x48, 0x8b, 0x58, 0x10, // mov rbx, qword ptr [rax+10h]
            // Padding
            0x00, 0x00, 0x00, 0x00, 0x00, // Padding is all zeroes
            // Data at IP + 0x10 (0x1234567812345678 in LE)
            0x78, 0x56, 0x34, 0x12, 0x78, 0x56, 0x34, 0x12,
        ];
        let insn = [
            0x48, 0xc7, 0xc0, 0x00, 0x10, 0x00, 0x00, // mov rax, 0x1000
            0x48, 0x8b, 0x58, 0x10, // mov rbx, qword ptr [rax+10h]
        ];

        let mut vmm = MockVmm::new(ip, vec![], Some((ip, &memory)));
        vmm.emulate_insn(cpu_id, &insn, Some(1)).unwrap();

        let new_ip: u64 = vmm.cpu_state(cpu_id).unwrap().ip();
        assert_eq!(new_ip, ip + 0x7 /* length of mov rax,0x1000 */);

        let rax: u64 = vmm
            .cpu_state(cpu_id)
            .unwrap()
            .read_reg(Register::RAX)
            .unwrap();
        assert_eq!(rax, target_rax);

        // The second instruction is not executed so RBX should be zero.
        let rbx: u64 = vmm
            .cpu_state(cpu_id)
            .unwrap()
            .read_reg(Register::RBX)
            .unwrap();
        assert_eq!(rbx, 0);
    }

    #[test]
    // Emulate truncated instruction stream, which should cause a fetch.
    //
    // mov rax, 0x1000
    // Test with a first instruction truncated and a bad fetched instruction.
    // Verify that the instruction emulation returns an error.
    fn test_fetch_bad_insn() {
        let ip: u64 = 0x1000;
        let cpu_id = 0;
        let memory = [
            // Code at IP
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff,
        ];
        let insn = [
            // First instruction is truncated
            0x48, 0xc7, 0xc0,
            0x00, // mov rax, 0x1000 -- Missing bytes: 0x00, 0x10, 0x00, 0x00,
        ];

        let mut vmm = MockVmm::new(ip, vec![], Some((ip, &memory)));
        vmm.emulate_first_insn(cpu_id, &insn).unwrap_err();
    }

    fn data_segment(type_: u8, limit: u32, db: u8) -> SegmentRegister {
        SegmentRegister {
            base: 0x1_0000,
            limit,
            selector: 0x10,
            type_,
            present: 1,
            dpl: 0,
            db,
            s: 1,
            l: 0,
            g: 0,
            avl: 0,
            unusable: 0,
        }
    }

    #[test]
    fn test_linearize_read_only_segment() {
        let vmm = MockVmm::new(0, vec![(Register::CR0, CR0_PE)], None);
        let mut state = vmm.cpu_state(0).unwrap();

        // Read-only, accessed data segment (type 1): reads are fine, writes
        // are not.
        state
            .write_segment(Register::DS, data_segment(0x1, 0xffff, 1))
            .unwrap();
        assert_eq!(
            state.linearize(Register::DS, 0x10, false).unwrap(),
            0x1_0010
        );
        state.linearize(Register::DS, 0x10, true).unwrap_err();

        // Read/write, accessed data segment (type 3): writes are fine.
        state
            .write_segment(Register::DS, data_segment(0x3, 0xffff, 1))
            .unwrap();
        assert_eq!(
            state.linearize(Register::DS, 0x10, true).unwrap(),
            0x1_0010
        );
    }

    #[test]
    fn test_linearize_expand_down_segment() {
        let vmm = MockVmm::new(0, vec![(Register::CR0, CR0_PE)], None);
        let mut state = vmm.cpu_state(0).unwrap();

        // Read/write, expand-down, accessed data segment (type 7) with a
        // 32-bit upper bound: the valid offsets are limit + 1 to 0xffff_ffff.
        state
            .write_segment(Register::DS, data_segment(0x7, 0xfff, 1))
            .unwrap();
        state.linearize(Register::DS, 0x0, true).unwrap_err();
        state.linearize(Register::DS, 0xfff, true).unwrap_err();
        assert_eq!(
            state.linearize(Register::DS, 0x1000, true).unwrap(),
            0x1_1000
        );
        assert_eq!(
            state.linearize(Register::DS, 0xffff_ffff, true).unwrap(),
            0x1_0000 + 0xffff_ffff
        );

        // With a 16-bit upper bound the offset cannot exceed 0xffff.
        state
            .write_segment(Register::DS, data_segment(0x7, 0xfff, 0))
            .unwrap();
        assert_eq!(
            state.linearize(Register::DS, 0xffff, true).unwrap(),
            0x1_ffff
        );
        state.linearize(Register::DS, 0x1_0000, true).unwrap_err();
    }
}
