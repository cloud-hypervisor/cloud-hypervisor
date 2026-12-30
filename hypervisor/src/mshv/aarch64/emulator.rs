// SPDX-License-Identifier: Apache-2.0 OR BSD-3-Clause
//
// Copyright © 2025, Microsoft Corporation
//

use crate::StandardRegisters;
use crate::arch::aarch64::regs::EsrEl2;
use crate::arch::aarch64::regs::ExceptionClass;
use crate::arch::aarch64::regs::IssDataAbort;
use crate::arch::emulator::PlatformError;
use crate::cpu::Vcpu;
use crate::mshv::Error;
use crate::mshv::MshvVcpu;
use crate::vm;

pub struct MshvEmulatorContext<'a> {
    pub vcpu: &'a MshvVcpu,
    pub map: (u64, u64), /* Initial GVA to GPA mapping provided by the
                          * hypervisor */
    pub syndrome: u64,
    pub instruction_bytes: [u8; 4],
    pub instruction_byte_count: u8,
    pub interruption_pending: bool,
    pub pc: u64,
}

pub struct Emulator<'a> {
    pub context: MshvEmulatorContext<'a>,
}

fn decode_syndrome(syndrome: u64) -> Option<(IssDataAbort, bool)> {
    let esr_el2 = EsrEl2::from(syndrome);
    if !matches!(
        ExceptionClass(esr_el2.ec()),
        ExceptionClass::DATA_ABORT | ExceptionClass::DATA_ABORT_LOWER
    ) {
        return None;
    }

    let iss = IssDataAbort::from(esr_el2.iss());
    // ISS[12:11] also identifies atomic, cache-zero, and LS64 accesses.
    if !iss.isv()
        || iss.s1ptw()
        || iss.cm()
        || iss.ea()
        || iss.fnv()
        || iss.vncr()
        || iss.set() != 0
    {
        return None;
    }
    Some((iss, esr_el2.il()))
}

fn emulate_mmio_access(
    iss: IssDataAbort,
    il: bool,
    gpa: u64,
    regs: &mut StandardRegisters,
    vm_ops: Option<&dyn vm::VmOps>,
) -> Result<(), PlatformError> {
    let pc = regs.get_pc();
    let next_pc = pc.checked_add(if il { 4 } else { 2 }).ok_or_else(|| {
        PlatformError::InvalidAddress(Error::InvalidEmulatorPc(pc).into())
    })?;
    let vm_ops = vm_ops.ok_or_else(|| {
        if iss.wnr() {
            PlatformError::MemoryWriteFailure(
                Error::MissingEmulatorVmOps.into(),
            )
        } else {
            PlatformError::MemoryReadFailure(Error::MissingEmulatorVmOps.into())
        }
    })?;

    let len = 1usize << iss.sas();
    let reg_index = iss.srt() as usize;
    let mut gprs = regs.get_regs();

    if iss.wnr() {
        let value = if reg_index == 31 { 0 } else { gprs[reg_index] };
        let data = value.to_ne_bytes();
        vm_ops
            .mmio_write(gpa, &data[..len])
            .map_err(|e| PlatformError::MemoryWriteFailure(e.into()))?;
    } else {
        let mut data = [0_u8; 8];
        vm_ops
            .mmio_read(gpa, &mut data[..len])
            .map_err(|e| PlatformError::MemoryReadFailure(e.into()))?;

        let mut value = u64::from_ne_bytes(data);
        if iss.sse() {
            let shift = 64 - len * 8;
            value = ((value as i64) << shift >> shift) as u64;
        }
        if !iss.sf() {
            value &= u32::MAX as u64;
        }
        if reg_index != 31 {
            gprs[reg_index] = value;
        }
    }

    regs.set_regs(gprs);
    regs.set_pc(next_pc);
    Ok(())
}

impl<'a> Emulator<'a> {
    /// Create a new emulator instance.
    pub fn new(context: MshvEmulatorContext<'a>) -> Self {
        Emulator { context }
    }

    /// Decode & emulate the instruction using the syndrome register.
    pub fn emulate_with_syndrome(&mut self) -> Result<bool, PlatformError> {
        let Some((iss, il)) = decode_syndrome(self.context.syndrome) else {
            return Ok(false);
        };

        let mut regs = self
            .context
            .vcpu
            .get_regs()
            .map_err(|e| PlatformError::GetCpuStateFailure(e.into()))?;
        emulate_mmio_access(
            iss,
            il,
            self.context.map.1,
            &mut regs,
            self.context.vcpu.vm_ops.as_deref(),
        )?;

        self.context
            .vcpu
            .set_regs(&regs)
            .map_err(|e| PlatformError::SetCpuStateFailure(e.into()))?;

        Ok(true)
    }

    /// Emulate the instruction.
    pub fn emulate(&mut self) -> Result<(), PlatformError> {
        match self.emulate_with_syndrome() {
            Ok(true) => Ok(()),
            Ok(false) => {
                Err(PlatformError::InvalidState(Error::DecodeSyndrome.into()))
            }
            Err(e) => Err(e),
        }
        // TODO: Add support for instruction decoding in case of failure from
        // decode_with_syndrome. This will require aarch64 instruction emulator
        // implementation like x86_64.
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::sync::atomic::AtomicUsize;
    use std::sync::atomic::Ordering;

    use super::*;

    #[derive(Default)]
    struct TestVmOps {
        read_data: [u8; 8],
        reads: AtomicUsize,
        writes: Mutex<Vec<u8>>,
    }

    impl vm::VmOps for TestVmOps {
        fn guest_mem_write(&self, _gpa: u64, _buf: &[u8]) -> vm::Result<usize> {
            unreachable!()
        }

        fn guest_mem_read(
            &self,
            _gpa: u64,
            _buf: &mut [u8],
        ) -> vm::Result<usize> {
            unreachable!()
        }

        fn mmio_read(&self, _gpa: u64, data: &mut [u8]) -> vm::Result<()> {
            self.reads.fetch_add(1, Ordering::Relaxed);
            data.copy_from_slice(&self.read_data[..data.len()]);
            Ok(())
        }

        fn mmio_write(&self, _gpa: u64, data: &[u8]) -> vm::Result<()> {
            self.writes.lock().unwrap().extend_from_slice(data);
            Ok(())
        }
    }

    fn regs_with_pc(pc: u64) -> StandardRegisters {
        let mut regs = StandardRegisters::Mshv(Default::default());
        regs.set_pc(pc);
        regs
    }

    #[test]
    fn test_decode_syndrome() {
        let iss = IssDataAbort::from(0).with_isv(true);
        let syndrome = |iss: IssDataAbort| {
            u64::from(
                EsrEl2::from(0)
                    .with_ec(ExceptionClass::DATA_ABORT_LOWER.0)
                    .with_il(true)
                    .with_iss(iss.into()),
            )
        };
        assert!(decode_syndrome(syndrome(iss)).is_some());
        assert!(decode_syndrome(syndrome(iss.with_isv(false))).is_none());
        assert!(decode_syndrome(syndrome(iss.with_s1ptw(true))).is_none());
        assert!(decode_syndrome(syndrome(iss.with_cm(true))).is_none());
        assert!(decode_syndrome(syndrome(iss.with_ea(true))).is_none());
        assert!(decode_syndrome(syndrome(iss.with_fnv(true))).is_none());
        assert!(decode_syndrome(syndrome(iss.with_vncr(true))).is_none());
        for access_type in 1..=3 {
            assert!(
                decode_syndrome(syndrome(iss.with_set(access_type))).is_none()
            );
        }
        assert!(
            decode_syndrome(u64::from(EsrEl2::from(0).with_iss(iss.into())))
                .is_none()
        );
    }

    #[test]
    fn test_zero_register_mmio() {
        let iss = IssDataAbort::from(0)
            .with_isv(true)
            .with_sas(2)
            .with_srt(31);
        let ops = TestVmOps {
            read_data: [0x5a; 8],
            ..Default::default()
        };
        let mut regs = regs_with_pc(0x1000);

        emulate_mmio_access(iss, true, 0x2000, &mut regs, Some(&ops)).unwrap();
        assert_eq!(ops.reads.load(Ordering::Relaxed), 1);
        assert_eq!(regs.get_regs(), [0; 31]);
        assert_eq!(regs.get_pc(), 0x1004);

        emulate_mmio_access(
            iss.with_wnr(true),
            true,
            0x2000,
            &mut regs,
            Some(&ops),
        )
        .unwrap();
        assert_eq!(ops.writes.lock().unwrap().as_slice(), &[0; 4]);
        assert_eq!(regs.get_pc(), 0x1008);
    }

    #[test]
    fn test_sign_extended_mmio_loads() {
        let iss = IssDataAbort::from(0)
            .with_isv(true)
            .with_sse(true)
            .with_sas(0);
        let ops = TestVmOps {
            read_data: [0x80, 0, 0, 0, 0, 0, 0, 0],
            ..Default::default()
        };
        let mut regs = regs_with_pc(0x1000);

        emulate_mmio_access(iss, true, 0x2000, &mut regs, Some(&ops)).unwrap();
        assert_eq!(regs.get_regs()[0], 0xffff_ff80);

        emulate_mmio_access(
            iss.with_sf(true).with_srt(1),
            false,
            0x2000,
            &mut regs,
            Some(&ops),
        )
        .unwrap();
        assert_eq!(regs.get_regs()[1], 0xffff_ffff_ffff_ff80);
        assert_eq!(regs.get_pc(), 0x1006);
    }

    #[test]
    fn test_missing_vm_ops() {
        let iss = IssDataAbort::from(0).with_isv(true);
        let mut regs = regs_with_pc(0x1000);

        assert!(matches!(
            emulate_mmio_access(iss, true, 0x2000, &mut regs, None),
            Err(PlatformError::MemoryReadFailure(_))
        ));
        assert!(matches!(
            emulate_mmio_access(
                iss.with_wnr(true),
                true,
                0x2000,
                &mut regs,
                None
            ),
            Err(PlatformError::MemoryWriteFailure(_))
        ));
        assert_eq!(regs.get_pc(), 0x1000);
    }

    #[test]
    fn test_pc_overflow_precedes_mmio() {
        let iss = IssDataAbort::from(0).with_isv(true).with_wnr(true);
        let ops = TestVmOps::default();
        let mut regs = regs_with_pc(u64::MAX - 1);

        assert!(matches!(
            emulate_mmio_access(iss, true, 0x2000, &mut regs, Some(&ops)),
            Err(PlatformError::InvalidAddress(_))
        ));
        assert!(ops.writes.lock().unwrap().is_empty());
        assert_eq!(regs.get_pc(), u64::MAX - 1);
    }
}
