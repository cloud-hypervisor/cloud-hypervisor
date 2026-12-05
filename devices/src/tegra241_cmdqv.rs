// Copyright (c) 2026 Crusoe Energy Systems LLC
//
// SPDX-License-Identifier: Apache-2.0

use std::iter;
use std::sync::Arc;

use log::{debug, error, warn};
use thiserror::Error as ThisError;
use vm_device::interrupt::InterruptSourceGroup;

use crate::iommu::{HwQueueGuard, PhysicalIommu};
use crate::{read_le_u32, write_le_u32};

// Five 64 KiB pages: config (global and VINTF0), VCMDQ page0 and page1,
// then VINTF0's LVCMDQ page0 and page1, which alias the VCMDQ pages.
pub(crate) const TEGRA241_CMDQV_MMIO_SIZE: u64 = 0x5_0000;
// VCMDQ page0, and its VI_VCMDQ alias, are where the host VINTF page is mapped.
pub(crate) const VCMDQ_PAGE0: u64 = 0x1_0000;
pub(crate) const VCMDQ_PAGE0_SIZE: u64 = 0x1_0000;
const VCMDQ_PAGE1: u64 = 0x2_0000;
pub(crate) const VI_VCMDQ_PAGE0: u64 = 0x3_0000;
const VI_VCMDQ_PAGE1: u64 = 0x4_0000;

// global config page registers
const CONFIG: u64 = 0x0000;
const PARAM: u64 = 0x0004;
const STATUS: u64 = 0x0008;
const VI_ERR_MAP: u64 = 0x0014;
const VI_ERR_MAP_1: u64 = 0x0018;
const VI_INT_MASK: u64 = 0x001c;
const VI_INT_MASK_1: u64 = 0x0020;
const CMDQ_ERR_MAP: u64 = 0x0024;
const CMDQ_ERR_MAP_3: u64 = 0x0030;
const CMDQ_ALLOC_MAP: u64 = 0x0200;
const CMDQ_ALLOC_MAP_127: u64 = 0x03fc;

// config page VINTF0 block
pub(crate) const VINTF0_CONFIG: u64 = 0x1000;
const VINTF0_STATUS: u64 = 0x1004;
const VINTF0_SID_MATCH: u64 = 0x1040;
const VINTF0_SID_REPLACE_15: u64 = 0x10bc;
pub(crate) const VINTF0_LVCMDQ_ERR_MAP: u64 = 0x10c0;
const VINTF0_LVCMDQ_ERR_MAP_3: u64 = 0x10cc;

// Per-VCMDQ register stride in page0 and page1
const VCMDQ_STRIDE: u64 = 0x80;

// VCMDQ registers in page1
const VCMDQ_BASE: u64 = 0x00;
const VCMDQ_BASE_HI: u64 = 0x04;
const VCMDQ_CONS_INDX_BASE: u64 = 0x08;
const VCMDQ_CONS_INDX_BASE_HI: u64 = 0x0c;

const CONFIG_CMDQV_EN: u32 = 1 << 0;
pub(crate) const PARAM_VER: u32 = 1;
const PARAM_NUM_VCMDQ_LOG2_SHIFT: u32 = 4;
const PARAM_NUM_SID_PER_VM_LOG2_SHIFT: u32 = 12;
const STATUS_CMDQV_ENABLED: u32 = 1 << 0;
const VI_ERR_MAP_VINTF0: u32 = 1 << 0;
const CMDQ_ALLOC_MAP_ALLOC: u32 = 1 << 0;
const CMDQ_ALLOC_MAP_LVCMDQ_SHIFT: u32 = 1;
// VINTF, LVCMDQ and ALLOC
const CMDQ_ALLOC_MAP_MASK: u32 = 0x1f_80ff;
pub(crate) const VINTF_EN: u32 = 1 << 0;
const VINTF_HYP_OWN: u32 = 1 << 17;
const VINTF_STATUS_ENABLE_OK: u32 = 1 << 0;
const VCMDQ_BASE_ADDR_MASK: u64 = 0x0000_ffff_ffff_ffe0;
const VCMDQ_BASE_LOG2SIZE_MASK: u64 = 0x1f;
const VCMDQ_ENTRY_SIZE: u64 = 16;

const MAX_VCMDQS_LOG2: u8 = 7;
// The VINTF has 16 SID_MATCH and SID_REPLACE registers.
const MAX_SIDS_LOG2: u8 = 4;

#[derive(Debug, ThisError)]
enum Error {
    #[error("Unsupported access width: {0}")]
    AccessWidth(usize),
    #[error("Unaligned access")]
    Unaligned,
    #[error("Unknown register offset: {0:#x}")]
    UnknownOffset(u64),
    #[error("Write to read-only register at offset {0:#x}")]
    ReadOnly(u64),
}

/// The hardware queue backing a VCMDQ.
#[derive(Default)]
enum HwQueueState {
    #[default]
    None,
    Allocated {
        base: u64,
        // Dropping it frees the queue.
        _handle: Box<dyn HwQueueGuard>,
    },
    /// Don't retry until BASE changes or the VCMDQ is set up again.
    Failed(u64),
}

#[derive(Default)]
struct Vcmdq {
    alloc_map: u32,
    base: u64,
    cons_indx_base: u64,
    hw_queue: HwQueueState,
}

/// NVIDIA Tegra241 CMDQV extends an SMMUv3 with command queues the
/// hardware reads directly.
pub struct Tegra241Cmdqv {
    config: u32,
    param: u32,
    status: u32,
    vi_err_map: [u32; 2],
    vi_int_mask: [u32; 2],
    cmdq_err_map: [u32; 4],
    vintf_config: u32,
    vintf_lvcmdq_err_map: [u32; 4],
    vcmdqs: Vec<Vcmdq>,

    interrupt: Arc<dyn InterruptSourceGroup>,
    // Advertised through the SMMUv3's IDR1.CMDQS; the CMDQV has no register
    // for it.
    max_queue_size: u64,
}

impl Tegra241Cmdqv {
    pub fn new(
        interrupt: Arc<dyn InterruptSourceGroup>,
        num_vcmdqs_log2: u8,
        num_sids_log2: u8,
        max_queue_size: u64,
    ) -> Self {
        let num_vcmdqs_log2 = num_vcmdqs_log2.min(MAX_VCMDQS_LOG2);
        let num_sids_log2 = num_sids_log2.min(MAX_SIDS_LOG2);

        Tegra241Cmdqv {
            config: CONFIG_CMDQV_EN,
            param: PARAM_VER
                | (u32::from(num_vcmdqs_log2) << PARAM_NUM_VCMDQ_LOG2_SHIFT)
                | (u32::from(num_sids_log2) << PARAM_NUM_SID_PER_VM_LOG2_SHIFT),
            status: STATUS_CMDQV_ENABLED,
            vi_err_map: [0; 2],
            vi_int_mask: [0; 2],
            cmdq_err_map: [0; 4],
            vintf_config: 0,
            vintf_lvcmdq_err_map: [0; 4],
            vcmdqs: iter::repeat_with(Vcmdq::default)
                .take(1 << num_vcmdqs_log2)
                .collect(),
            interrupt,
            max_queue_size,
        }
    }

    /// Largest VCMDQ the host allows: the hardware reads a VCMDQ by host
    /// physical address, so it must be contiguous there.
    pub fn max_queue_size(&self) -> u64 {
        self.max_queue_size
    }

    /// Reports host VCMDQ errors, one bit per VCMDQ. Bits of VCMDQs the guest
    /// does not have, and errors after the guest disabled the VINTF, are
    /// dropped.
    pub fn report_vcmdq_errors(&mut self, lvcmdq_err_map: [u64; 2]) {
        if self.config & CONFIG_CMDQV_EN == 0 || self.vintf_config & VINTF_EN == 0 {
            return;
        }
        let map = (u128::from(lvcmdq_err_map[1]) << 64 | u128::from(lvcmdq_err_map[0]))
            & (u128::MAX >> (128 - self.vcmdqs.len()));
        if map == 0 {
            return;
        }

        let lvcmdq_err_map = [map as u64, (map >> 64) as u64];
        let words = [
            lvcmdq_err_map[0] as u32,
            (lvcmdq_err_map[0] >> 32) as u32,
            lvcmdq_err_map[1] as u32,
            (lvcmdq_err_map[1] >> 32) as u32,
        ];
        // The maps keep the last report until the VINTF or the CMDQV is
        // disabled. The guest finds live errors in each VCMDQ's page0
        // (CONS.ERR).
        self.vintf_lvcmdq_err_map = words;
        self.cmdq_err_map = words;
        self.vi_err_map[0] |= VI_ERR_MAP_VINTF0;
        debug!(
            "Tegra241 CMDQV: VCMDQ errors {:#x}_{:#x}",
            lvcmdq_err_map[1], lvcmdq_err_map[0]
        );

        if self.vi_int_mask[0] & VI_ERR_MAP_VINTF0 == 0 {
            self.raise_interrupt();
        }
    }

    fn raise_interrupt(&self) {
        if let Err(e) = self.interrupt.trigger(0) {
            error!("Tegra241 CMDQV: failed to raise interrupt: {e}");
        }
    }

    fn clear_error_maps(&mut self) {
        self.vi_err_map = [0; 2];
        self.cmdq_err_map = [0; 4];
        self.vintf_lvcmdq_err_map = [0; 4];
    }

    fn vcmdq_ready(&self, index: usize) -> bool {
        let vcmdq = &self.vcmdqs[index];
        vcmdq.base & VCMDQ_BASE_ADDR_MASK != 0
            // With a single VINTF, CMDQ n must be LVCMDQ n of VINTF0.
            && vcmdq.alloc_map & CMDQ_ALLOC_MAP_MASK
                == ((index as u32) << CMDQ_ALLOC_MAP_LVCMDQ_SHIFT | CMDQ_ALLOC_MAP_ALLOC)
            && self.config & CONFIG_CMDQV_EN != 0
            && self.vintf_config & VINTF_EN != 0
    }

    /// The host maps VCMDQs in order, so a VCMDQ needs all those below it.
    fn hw_queue_wanted(&self, index: usize) -> bool {
        (0..=index).all(|i| self.vcmdq_ready(i))
    }

    fn hw_queue_stale(&self, index: usize) -> bool {
        match &self.vcmdqs[index].hw_queue {
            HwQueueState::Allocated { base, .. } | HwQueueState::Failed(base) => {
                *base != self.vcmdqs[index].base || !self.hw_queue_wanted(index)
            }
            HwQueueState::None => {
                self.hw_queue_wanted(index)
                    && (index == 0
                        || matches!(
                            self.vcmdqs[index - 1].hw_queue,
                            HwQueueState::Allocated { .. }
                        ))
            }
        }
    }

    /// Each hardware queue depends on the one below it: free from the top,
    /// then allocate from the bottom.
    fn update_hw_queues(&mut self, backend: &dyn PhysicalIommu) {
        let Some(first) = (0..self.vcmdqs.len()).find(|&index| self.hw_queue_stale(index)) else {
            return;
        };

        for index in (first..self.vcmdqs.len()).rev() {
            if matches!(self.vcmdqs[index].hw_queue, HwQueueState::Allocated { .. })
                || self.hw_queue_stale(index)
            {
                self.vcmdqs[index].hw_queue = HwQueueState::None;
            }
        }
        for index in first..self.vcmdqs.len() {
            if !self.hw_queue_wanted(index)
                || matches!(self.vcmdqs[index].hw_queue, HwQueueState::Failed(_))
                || !self.allocate_hw_queue(index, backend)
            {
                break;
            }
        }
    }

    fn allocate_hw_queue(&mut self, index: usize, backend: &dyn PhysicalIommu) -> bool {
        let base = self.vcmdqs[index].base;
        let addr = base & VCMDQ_BASE_ADDR_MASK;
        let size = VCMDQ_ENTRY_SIZE << (base & VCMDQ_BASE_LOG2SIZE_MASK);
        // The host pins the whole queue before checking its size.
        if size > self.max_queue_size {
            warn!("Tegra241 CMDQV: VCMDQ{index} of {size:#x} bytes is too large");
            self.vcmdqs[index].hw_queue = HwQueueState::Failed(base);
            return false;
        }
        match backend.allocate_hw_queue(index as u32, addr, size) {
            Ok(hw_queue) => {
                debug!("Tegra241 CMDQV: VCMDQ{index} at {addr:#x}, size {size:#x}");
                self.vcmdqs[index].hw_queue = HwQueueState::Allocated {
                    base,
                    _handle: hw_queue,
                };
                true
            }
            Err(e) => {
                warn!("Tegra241 CMDQV: failed to allocate VCMDQ{index}: {e}");
                self.vcmdqs[index].hw_queue = HwQueueState::Failed(base);
                false
            }
        }
    }

    /// Splits a page1 offset, or its VI_VCMDQ alias, into a VCMDQ and a register.
    fn vcmdq_page1_reg(&self, offset: u64) -> Option<(usize, u64)> {
        let offset = match offset {
            VCMDQ_PAGE1..VI_VCMDQ_PAGE0 => offset - VCMDQ_PAGE1,
            VI_VCMDQ_PAGE1..TEGRA241_CMDQV_MMIO_SIZE => offset - VI_VCMDQ_PAGE1,
            _ => return None,
        };
        let index = (offset / VCMDQ_STRIDE) as usize;

        (index < self.vcmdqs.len()).then_some((index, offset % VCMDQ_STRIDE))
    }

    fn read_reg(&self, offset: u64) -> Result<u32, Error> {
        let word = |start: u64| ((offset - start) / 4) as usize;

        let value = match offset {
            CONFIG => self.config,
            PARAM => self.param,
            STATUS => self.status,
            VI_ERR_MAP..=VI_ERR_MAP_1 => self.vi_err_map[word(VI_ERR_MAP)],
            VI_INT_MASK..=VI_INT_MASK_1 => self.vi_int_mask[word(VI_INT_MASK)],
            CMDQ_ERR_MAP..=CMDQ_ERR_MAP_3 => self.cmdq_err_map[word(CMDQ_ERR_MAP)],
            CMDQ_ALLOC_MAP..=CMDQ_ALLOC_MAP_127 => self
                .vcmdqs
                .get(word(CMDQ_ALLOC_MAP))
                .map_or(0, |vcmdq| vcmdq.alloc_map),
            VINTF0_CONFIG => self.vintf_config,
            VINTF0_STATUS => {
                if self.config & CONFIG_CMDQV_EN != 0 && self.vintf_config & VINTF_EN != 0 {
                    VINTF_STATUS_ENABLE_OK
                } else {
                    0
                }
            }
            // The host maps the guest's StreamIDs; Linux only clears these.
            VINTF0_SID_MATCH..=VINTF0_SID_REPLACE_15 => 0,
            VINTF0_LVCMDQ_ERR_MAP..=VINTF0_LVCMDQ_ERR_MAP_3 => {
                self.vintf_lvcmdq_err_map[word(VINTF0_LVCMDQ_ERR_MAP)]
            }
            _ => {
                let (index, reg) = self
                    .vcmdq_page1_reg(offset)
                    .ok_or(Error::UnknownOffset(offset))?;
                let vcmdq = &self.vcmdqs[index];
                match reg {
                    VCMDQ_BASE => vcmdq.base as u32,
                    VCMDQ_BASE_HI => (vcmdq.base >> 32) as u32,
                    VCMDQ_CONS_INDX_BASE => vcmdq.cons_indx_base as u32,
                    VCMDQ_CONS_INDX_BASE_HI => (vcmdq.cons_indx_base >> 32) as u32,
                    _ => return Err(Error::UnknownOffset(offset)),
                }
            }
        };

        Ok(value)
    }

    fn write_reg(&mut self, offset: u64, value: u32) -> Result<(), Error> {
        fn set_low(reg: &mut u64, value: u32) {
            *reg = (*reg & 0xffff_ffff_0000_0000) | u64::from(value);
        }

        fn set_high(reg: &mut u64, value: u32) {
            *reg = (*reg & 0xffff_ffff) | (u64::from(value) << 32);
        }

        match offset {
            CONFIG => {
                self.config = value;
                if value & CONFIG_CMDQV_EN != 0 {
                    self.status |= STATUS_CMDQV_ENABLED;
                } else {
                    self.status &= !STATUS_CMDQV_ENABLED;
                    self.vintf_config = 0;
                    for vcmdq in &mut self.vcmdqs {
                        vcmdq.alloc_map = 0;
                        vcmdq.base = 0;
                        vcmdq.cons_indx_base = 0;
                    }
                    self.clear_error_maps();
                }
            }
            VI_INT_MASK..=VI_INT_MASK_1 => {
                let word = ((offset - VI_INT_MASK) / 4) as usize;
                let unmasked = self.vi_int_mask[word] & !value;
                self.vi_int_mask[word] = value;

                if word == 0 && unmasked & self.vi_err_map[0] & VI_ERR_MAP_VINTF0 != 0 {
                    self.raise_interrupt();
                }
            }
            CMDQ_ALLOC_MAP..=CMDQ_ALLOC_MAP_127 => {
                let index = ((offset - CMDQ_ALLOC_MAP) / 4) as usize;
                self.vcmdqs
                    .get_mut(index)
                    .ok_or(Error::UnknownOffset(offset))?
                    .alloc_map = value;
            }
            VINTF0_CONFIG => {
                // The VINTF is owned by the host.
                self.vintf_config = value & !VINTF_HYP_OWN;
                if value & VINTF_EN == 0 {
                    self.clear_error_maps();
                }
            }
            VINTF0_SID_MATCH..=VINTF0_SID_REPLACE_15 => {}
            PARAM
            | STATUS
            | VI_ERR_MAP..=VI_ERR_MAP_1
            | CMDQ_ERR_MAP..=CMDQ_ERR_MAP_3
            | VINTF0_STATUS
            | VINTF0_LVCMDQ_ERR_MAP..=VINTF0_LVCMDQ_ERR_MAP_3 => {
                return Err(Error::ReadOnly(offset));
            }
            _ => {
                let (index, reg) = self
                    .vcmdq_page1_reg(offset)
                    .ok_or(Error::UnknownOffset(offset))?;
                let vcmdq = &mut self.vcmdqs[index];
                match reg {
                    VCMDQ_BASE => set_low(&mut vcmdq.base, value),
                    VCMDQ_BASE_HI => set_high(&mut vcmdq.base, value),
                    VCMDQ_CONS_INDX_BASE => set_low(&mut vcmdq.cons_indx_base, value),
                    VCMDQ_CONS_INDX_BASE_HI => set_high(&mut vcmdq.cons_indx_base, value),
                    _ => return Err(Error::UnknownOffset(offset)),
                }
            }
        }

        Ok(())
    }

    fn check_access(offset: u64, len: usize) -> Result<(), Error> {
        if len != 4 && len != 8 {
            return Err(Error::AccessWidth(len));
        }
        if !offset.is_multiple_of(len as u64) {
            return Err(Error::Unaligned);
        }

        Ok(())
    }

    pub fn read(&self, offset: u64, data: &mut [u8]) {
        if let Err(e) = Self::check_access(offset, data.len()) {
            debug!("Tegra241 CMDQV read at {offset:#x}: {e}");
            return;
        }

        for (offset, chunk) in (offset..).step_by(4).zip(data.chunks_mut(4)) {
            let value = self.read_reg(offset).unwrap_or_else(|e| {
                debug!("Tegra241 CMDQV read at {offset:#x}: {e}");
                0
            });
            write_le_u32(chunk, value);
        }
    }

    pub fn write(&mut self, offset: u64, data: &[u8], backend: &dyn PhysicalIommu) {
        if let Err(e) = Self::check_access(offset, data.len()) {
            debug!("Tegra241 CMDQV write at {offset:#x}: {e}");
            return;
        }

        for (offset, chunk) in (offset..).step_by(4).zip(data.chunks(4)) {
            if let Err(e) = self.write_reg(offset, read_le_u32(chunk)) {
                debug!("Tegra241 CMDQV write at {offset:#x}: {e}");
            }
        }
        self.update_hw_queues(backend);
    }
}

impl Drop for Tegra241Cmdqv {
    fn drop(&mut self) {
        // Each hardware queue depends on the one below it.
        while self.vcmdqs.pop().is_some() {}
    }
}

#[cfg(test)]
pub(crate) mod test_util {
    use std::io;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use vm_device::interrupt::{InterruptIndex, InterruptSourceConfig, InterruptSourceGroup};
    use vmm_sys_util::eventfd::EventFd;

    #[derive(Default)]
    pub(crate) struct CountingInterrupt(pub(crate) AtomicUsize);

    impl InterruptSourceGroup for CountingInterrupt {
        fn trigger(&self, _index: InterruptIndex) -> io::Result<()> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }

        fn notifier(&self, _index: InterruptIndex) -> io::Result<Option<EventFd>> {
            Ok(None)
        }

        fn update(
            &self,
            _index: InterruptIndex,
            _config: InterruptSourceConfig,
            _masked: bool,
            _set_gsi: bool,
        ) -> io::Result<()> {
            Ok(())
        }

        fn set_gsi(&self) -> io::Result<()> {
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::{io, mem};

    use super::test_util::CountingInterrupt;
    use super::*;
    use crate::iommu::{Error as IommuError, HwInfo, Invalidation, TableEntry};
    use crate::{read_le_u64, write_le_u64};

    type Calls = Arc<Mutex<Vec<(u32, Option<u64>)>>>;

    /// Records hardware queue calls as (index, Some(addr)) or (index, None),
    /// failing allocations of the queues from `fail_from` up.
    struct QueueBackend {
        calls: Calls,
        fail_from: AtomicU32,
    }

    struct Queue {
        index: u32,
        calls: Calls,
    }

    impl HwQueueGuard for Queue {}

    impl Drop for Queue {
        fn drop(&mut self) {
            self.calls.lock().unwrap().push((self.index, None));
        }
    }

    impl QueueBackend {
        fn take(&self) -> Vec<(u32, Option<u64>)> {
            mem::take(&mut self.calls.lock().unwrap())
        }
    }

    impl PhysicalIommu for QueueBackend {
        fn hw_info(&self) -> Result<HwInfo, IommuError> {
            Ok(HwInfo::Smmuv3 {
                idr: [0; 6],
                ats_supported: false,
            })
        }

        fn install_table_entry(
            &self,
            _device_id: u32,
            _entry: TableEntry,
        ) -> Result<(), IommuError> {
            Ok(())
        }

        fn set_passthrough(&self, _device_id: u32) -> Result<(), IommuError> {
            Ok(())
        }

        fn set_blocking(&self, _device_id: u32) -> Result<(), IommuError> {
            Ok(())
        }

        fn invalidate(&self, _invalidation: Invalidation) -> Result<(), IommuError> {
            Ok(())
        }

        fn allocate_hw_queue(
            &self,
            index: u32,
            addr: u64,
            _size: u64,
        ) -> Result<Box<dyn HwQueueGuard>, IommuError> {
            self.calls.lock().unwrap().push((index, Some(addr)));
            if index >= self.fail_from.load(Ordering::SeqCst) {
                return Err(IommuError::Backend(io::Error::other("busy")));
            }
            Ok(Box::new(Queue {
                index,
                calls: Arc::clone(&self.calls),
            }))
        }
    }

    // A 64 KiB queue at 0x8000_0000, and one at 0x8001_0000.
    const BASE0: u64 = 0x8000_0000 | 12;
    const BASE1: u64 = 0x8001_0000 | 12;

    struct Fixture {
        cmdqv: Tegra241Cmdqv,
        interrupt: Arc<CountingInterrupt>,
        backend: QueueBackend,
    }

    impl Fixture {
        fn with(num_vcmdqs_log2: u8, num_sids_log2: u8) -> Self {
            let interrupt = Arc::new(CountingInterrupt::default());
            let cmdqv = Tegra241Cmdqv::new(
                Arc::clone(&interrupt) as Arc<dyn InterruptSourceGroup>,
                num_vcmdqs_log2,
                num_sids_log2,
                0x1_0000,
            );
            let backend = QueueBackend {
                calls: Arc::default(),
                fail_from: AtomicU32::new(u32::MAX),
            };
            Fixture {
                cmdqv,
                interrupt,
                backend,
            }
        }

        // 2 VCMDQs, 16 SIDs
        fn new() -> Self {
            Self::with(1, 4)
        }

        // The VINTF enabled and both VCMDQs assigned to it.
        fn enabled() -> Self {
            let mut fx = Self::new();
            fx.enable();
            fx
        }

        fn enable(&mut self) {
            self.write(VINTF0_CONFIG, u64::from(VINTF_EN), 4);
            for index in 0..2 {
                let alloc = (index << CMDQ_ALLOC_MAP_LVCMDQ_SHIFT) | 1;
                self.write(CMDQ_ALLOC_MAP + index * 4, alloc, 4);
            }
        }

        fn read(&self, offset: u64, len: usize) -> u64 {
            let mut data = [0u8; 8];
            self.cmdqv.read(offset, &mut data[..len]);
            read_le_u64(&data)
        }

        fn write(&mut self, offset: u64, value: u64, len: usize) {
            let mut data = [0u8; 8];
            write_le_u64(&mut data, value);
            self.cmdqv.write(offset, &data[..len], &self.backend);
        }

        fn calls(&self) -> Vec<(u32, Option<u64>)> {
            self.backend.take()
        }

        fn interrupts(&self) -> usize {
            self.interrupt.0.load(Ordering::SeqCst)
        }
    }

    #[test]
    fn test_param_reports_the_host_limits() {
        let mut fx = Fixture::new();
        // Version 1, 2 VCMDQs, 16 SIDs
        assert_eq!(fx.read(PARAM, 4), 0x4011);
        fx.write(PARAM, 0, 4);
        assert_eq!(fx.read(PARAM, 4), 0x4011);
        // At most 128 VCMDQs and 16 SIDs
        assert_eq!(Fixture::with(9, 5).read(PARAM, 4), 0x4071);
    }

    #[test]
    fn test_vintf_is_host_owned_and_needs_the_cmdqv() {
        let mut fx = Fixture::new();
        fx.write(CONFIG, 0, 4);
        fx.write(VINTF0_CONFIG, u64::from(VINTF_EN | VINTF_HYP_OWN), 4);
        assert_eq!(fx.read(VINTF0_CONFIG, 4), u64::from(VINTF_EN));
        assert_eq!(fx.read(VINTF0_STATUS, 4), 0);

        fx.write(CONFIG, u64::from(CONFIG_CMDQV_EN), 4);
        assert_eq!(fx.read(VINTF0_STATUS, 4), u64::from(VINTF_STATUS_ENABLE_OK));
    }

    #[test]
    fn test_register_accesses() {
        let mut fx = Fixture::new();
        let base1 = VCMDQ_PAGE1 + VCMDQ_STRIDE;
        fx.write(base1 + VCMDQ_BASE, 0x2345_6789, 4);
        fx.write(base1 + VCMDQ_BASE_HI, 0x1, 4);
        assert_eq!(fx.read(base1 + VCMDQ_BASE, 8), 0x1_2345_6789);
        // The VI_VCMDQ alias reaches the same registers.
        let alias1 = VI_VCMDQ_PAGE1 + VCMDQ_STRIDE;
        fx.write(alias1 + VCMDQ_CONS_INDX_BASE, 0xab_cdef_0000, 8);
        assert_eq!(fx.read(base1 + VCMDQ_CONS_INDX_BASE, 8), 0xab_cdef_0000);
        // Only two VCMDQs exist.
        let base2 = VCMDQ_PAGE1 + 2 * VCMDQ_STRIDE;
        fx.write(base2 + VCMDQ_BASE, 0x1000, 4);
        assert_eq!(fx.read(base2 + VCMDQ_BASE, 4), 0);

        // The host maps the guest's StreamIDs.
        fx.write(VINTF0_SID_MATCH, 0x1234, 4);
        assert_eq!(fx.read(VINTF0_SID_MATCH, 4), 0);
        // A known register next to an unknown one still reads back.
        assert_eq!(fx.read(STATUS, 8), u64::from(STATUS_CMDQV_ENABLED));
        // Unaligned accesses are ignored.
        fx.write(VCMDQ_PAGE1 + VCMDQ_BASE_HI, 0x1234, 8);
        assert_eq!(fx.read(VCMDQ_PAGE1 + VCMDQ_BASE, 8), 0);
        assert_eq!(fx.read(base1 + VCMDQ_BASE_HI, 8), 0);
    }

    #[test]
    fn test_hw_queues_follow_the_vcmdqs() {
        let mut fx = Fixture::enabled();
        // LOG2SIZE alone, at address 0, is not a queue.
        fx.write(VCMDQ_PAGE1, 12, 8);
        assert_eq!(fx.calls(), []);
        // Nor does a queue larger than the host allows reach it.
        fx.write(VCMDQ_PAGE1, BASE0 + 1, 8);
        assert_eq!(fx.calls(), []);

        // VCMDQ1 waits for VCMDQ0.
        fx.write(VCMDQ_PAGE1 + VCMDQ_STRIDE, BASE1, 8);
        assert_eq!(fx.calls(), []);
        fx.write(VCMDQ_PAGE1, BASE0, 8);
        assert_eq!(fx.calls(), [(0, Some(0x8000_0000)), (1, Some(0x8001_0000))]);

        // Moving VCMDQ0 frees both from the top before reallocating.
        fx.write(VCMDQ_PAGE1, BASE0 + 0x2_0000, 8);
        assert_eq!(
            fx.calls(),
            [
                (1, None),
                (0, None),
                (0, Some(0x8002_0000)),
                (1, Some(0x8001_0000))
            ]
        );

        drop(fx.cmdqv);
        assert_eq!(fx.backend.take(), [(1, None), (0, None)]);
    }

    #[test]
    fn test_vcmdq_needs_its_own_lvcmdq() {
        let mut fx = Fixture::new();
        fx.write(VINTF0_CONFIG, u64::from(VINTF_EN), 4);
        // CMDQ0 assigned as LVCMDQ1 of VINTF0
        fx.write(CMDQ_ALLOC_MAP, (1 << CMDQ_ALLOC_MAP_LVCMDQ_SHIFT) | 1, 4);
        fx.write(VCMDQ_PAGE1, BASE0, 8);
        assert_eq!(fx.calls(), []);

        fx.write(CMDQ_ALLOC_MAP, 1, 4);
        assert_eq!(fx.calls(), [(0, Some(0x8000_0000))]);
    }

    #[test]
    fn test_failed_allocation_waits_for_a_new_setup() {
        let mut fx = Fixture::enabled();
        fx.backend.fail_from.store(1, Ordering::SeqCst);
        fx.write(VCMDQ_PAGE1, BASE0, 8);
        fx.write(VCMDQ_PAGE1 + VCMDQ_STRIDE, BASE1, 8);
        assert_eq!(fx.calls(), [(0, Some(0x8000_0000)), (1, Some(0x8001_0000))]);

        // Writing the same BASE does not retry VCMDQ1.
        fx.backend.fail_from.store(u32::MAX, Ordering::SeqCst);
        fx.write(VCMDQ_PAGE1 + VCMDQ_STRIDE, BASE1, 8);
        assert_eq!(fx.calls(), []);

        // Setting the VINTF up again does.
        fx.write(VINTF0_CONFIG, 0, 4);
        fx.write(VINTF0_CONFIG, u64::from(VINTF_EN), 4);
        assert_eq!(
            fx.calls(),
            [(0, None), (0, Some(0x8000_0000)), (1, Some(0x8001_0000))]
        );

        // So does a new BASE.
        fx.backend.fail_from.store(1, Ordering::SeqCst);
        fx.write(VCMDQ_PAGE1 + VCMDQ_STRIDE, BASE1 + 0x2_0000, 8);
        assert_eq!(fx.calls(), [(1, None), (1, Some(0x8003_0000))]);
        fx.backend.fail_from.store(u32::MAX, Ordering::SeqCst);
        fx.write(VCMDQ_PAGE1 + VCMDQ_STRIDE, BASE1, 8);
        assert_eq!(fx.calls(), [(1, Some(0x8001_0000))]);
    }

    #[test]
    fn test_vcmdq_errors_reach_the_maps_and_interrupt() {
        let mut fx = Fixture::enabled();
        // Bits of VCMDQs the guest does not have are dropped.
        fx.cmdqv.report_vcmdq_errors([!0b01, u64::MAX]);
        assert_eq!(fx.read(VINTF0_LVCMDQ_ERR_MAP, 8), 0b10);
        assert_eq!(fx.read(VINTF0_LVCMDQ_ERR_MAP + 8, 8), 0);
        assert_eq!(fx.read(CMDQ_ERR_MAP, 4), 0b10);
        assert_eq!(fx.read(VI_ERR_MAP, 4), u64::from(VI_ERR_MAP_VINTF0));
        assert_eq!(fx.interrupts(), 1);
        fx.cmdqv.report_vcmdq_errors([1 << 2, 0]);
        assert_eq!(fx.interrupts(), 1);

        // While masked, the error waits for unmasking.
        fx.write(VI_INT_MASK, u64::from(VI_ERR_MAP_VINTF0), 4);
        fx.cmdqv.report_vcmdq_errors([1, 0]);
        assert_eq!(fx.interrupts(), 1);
        fx.write(VI_INT_MASK, 0, 4);
        assert_eq!(fx.interrupts(), 2);
        fx.write(VI_INT_MASK, 0, 4);
        assert_eq!(fx.interrupts(), 2);
    }

    #[test]
    fn test_disabling_the_vintf_clears_and_drops_errors() {
        let mut fx = Fixture::enabled();
        fx.cmdqv.report_vcmdq_errors([0b10, 0]);
        fx.write(VINTF0_CONFIG, 0, 4);
        assert_eq!(fx.read(VINTF0_LVCMDQ_ERR_MAP, 8), 0);
        assert_eq!(fx.read(CMDQ_ERR_MAP, 4), 0);
        assert_eq!(fx.read(VI_ERR_MAP, 4), 0);

        fx.cmdqv.report_vcmdq_errors([0b10, 0]);
        assert_eq!(fx.read(VINTF0_LVCMDQ_ERR_MAP, 8), 0);
        assert_eq!(fx.interrupts(), 1);
    }

    #[test]
    fn test_disabling_the_cmdqv_resets_the_vintf_and_vcmdqs() {
        let mut fx = Fixture::enabled();
        fx.write(VCMDQ_PAGE1, BASE0, 8);
        fx.write(VCMDQ_PAGE1 + VCMDQ_STRIDE, BASE1, 8);
        fx.write(VCMDQ_PAGE1 + VCMDQ_CONS_INDX_BASE, 0x9000_0000, 8);
        fx.calls();

        // The CONFIG half of a 64-bit write lands although PARAM is read-only.
        fx.write(CONFIG, 0, 8);
        assert_eq!(fx.calls(), [(1, None), (0, None)]);
        assert_eq!(fx.read(STATUS, 4), 0);
        assert_eq!(fx.read(VINTF0_CONFIG, 8), 0);
        assert_eq!(fx.read(CMDQ_ALLOC_MAP, 8), 0);
        assert_eq!(fx.read(VCMDQ_PAGE1 + VCMDQ_BASE, 8), 0);
        assert_eq!(fx.read(VCMDQ_PAGE1 + VCMDQ_CONS_INDX_BASE, 8), 0);

        // Enabling it again waits for the guest to set the VCMDQs up.
        fx.write(CONFIG, u64::from(CONFIG_CMDQV_EN), 4);
        fx.enable();
        assert_eq!(fx.calls(), []);
        fx.write(VCMDQ_PAGE1, BASE0, 8);
        fx.write(VCMDQ_PAGE1 + VCMDQ_STRIDE, BASE1, 8);
        assert_eq!(fx.calls(), [(0, Some(0x8000_0000)), (1, Some(0x8001_0000))]);
    }
}
