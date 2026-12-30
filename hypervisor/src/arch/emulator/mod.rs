//
// Copyright © 2020 Intel Corporation
//
// SPDX-License-Identifier: Apache-2.0
//

use std::error::Error as StdError;
use std::result;

use thiserror::Error;

#[derive(Error, Debug)]
pub enum PlatformError {
    #[error("Invalid address")]
    InvalidAddress(#[source] Box<dyn StdError + Send + Sync>),

    #[error("Invalid register")]
    InvalidRegister(#[source] Box<dyn StdError + Send + Sync>),

    #[error("Invalid state")]
    InvalidState(#[source] Box<dyn StdError + Send + Sync>),

    #[error("Memory read failure")]
    MemoryReadFailure(#[source] Box<dyn StdError + Send + Sync>),

    #[error("Memory write failure")]
    MemoryWriteFailure(#[source] Box<dyn StdError + Send + Sync>),

    #[error("Get CPU state failure")]
    GetCpuStateFailure(#[source] Box<dyn StdError + Send + Sync>),

    #[error("Set CPU state failure")]
    SetCpuStateFailure(#[source] Box<dyn StdError + Send + Sync>),

    #[error("Translate virtual address")]
    TranslateVirtualAddress(#[source] Box<dyn StdError + Send + Sync>),

    #[error("Unsupported CPU Mode")]
    UnsupportedCpuMode(#[source] Box<dyn StdError + Send + Sync>),

    #[error("Invalid instruction operand")]
    InvalidOperand(#[source] Box<dyn StdError + Send + Sync>),
}

#[derive(Error, Debug)]
pub enum EmulationError {
    #[error("Unsupported instruction")]
    UnsupportedInstruction(#[source] Box<dyn StdError + Send + Sync>),

    #[error("Invalid operand")]
    InvalidOperand(#[source] Box<dyn StdError + Send + Sync>),

    #[error("Instruction fetching error")]
    InstructionFetchingError(#[source] Box<dyn StdError + Send + Sync>),

    #[error("Platform emulation error")]
    PlatformEmulationError(#[source] PlatformError),

    #[error(transparent)]
    EmulationError(#[from] Box<dyn StdError + Send + Sync>),
}

/// The PlatformEmulator trait emulates a guest platform.
/// It's mostly a guest resources (memory and CPU state) getter and setter.
///
/// A CpuState is an architecture specific type, representing a CPU state.
/// The emulator and its instruction handlers modify a given CPU state and
/// eventually ask the platform to commit it back through `set_cpu_state`.
pub trait PlatformEmulator {
    type CpuState: Clone;

    /// Read guest memory into a u8 slice.
    ///
    /// # Arguments
    ///
    /// * `gva` - Guest virtual address to read from.
    /// * `data` - Data slice to read into.
    fn read_memory(
        &self,
        gva: u64,
        data: &mut [u8],
    ) -> Result<(), PlatformError>;

    /// Write a u8 slice into guest memory.
    ///
    /// # Arguments
    ///
    /// * `gva` - Guest virtual address to write into.
    /// * `data` - Data slice to be written.
    fn write_memory(
        &mut self,
        gva: u64,
        data: &[u8],
    ) -> Result<(), PlatformError>;

    /// Get a CPU state from the guest.
    ///
    /// # Arguments
    ///
    /// * `cpu_id` - Logical CPU ID.
    fn cpu_state(&self, cpu_id: usize)
    -> Result<Self::CpuState, PlatformError>;

    /// Set a guest CPU state.
    ///
    /// # Arguments
    ///
    /// * `cpu_id` - Logical CPU ID.
    /// * `state` - State to set the CPU into.
    fn set_cpu_state(
        &self,
        cpu_id: usize,
        state: Self::CpuState,
    ) -> Result<(), PlatformError>;

    /// Fetch instruction bytes from memory.
    ///
    /// # Arguments
    ///
    /// * `ip` - Instruction pointer virtual address to start fetching
    ///   instructions from.
    fn fetch(
        &self,
        ip: u64,
        instruction_bytes: &mut [u8],
    ) -> Result<(), PlatformError>;
}

pub type EmulationResult<S> = result::Result<S, EmulationError>;
