// Copyright © 2026 The Cloud Hypervisor Authors. All rights reserved.
//
// SPDX-License-Identifier: Apache-2.0

use super::*;
#[cfg(feature = "mshv")]
use crate::arch::x86::emulator::Emulator;

#[cfg(feature = "mshv")]
impl<T: CpuStateManager> Emulator<'_, T> {
    pub(crate) fn supports_code(code: Code) -> bool {
        Self::get_handler(code).is_some()
    }
}

/// Check operand contracts that the instruction dispatcher normally enforces.
pub fn check_operands<T: CpuStateManager>(
    platform: &mut dyn PlatformEmulator<CpuState = T>,
) {
    let mut state = platform.cpu_state(0).unwrap();
    let decode =
        |bytes: &[u8]| Decoder::new(64, bytes, DecoderOptions::NONE).decode();
    let cmp = decode(&[0x48, 0x39, 0xd8]); // cmp rax, rbx

    // String operands are handled separately, not by get_op and set_op.
    let movsb = decode(&[0xa4]);
    for (insn, index, size) in [(&cmp, 2, 8), (&cmp, 0, 3), (&movsb, 0, 1)] {
        assert!(matches!(
            get_op(insn, index, size, &state, platform),
            Err(PlatformError::InvalidOperand(_))
        ));
        assert!(matches!(
            set_op(insn, index, size, &mut state, platform, 0),
            Err(PlatformError::InvalidOperand(_))
        ));
    }
}
