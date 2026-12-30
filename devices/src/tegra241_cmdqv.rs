// Copyright (c) 2026 Crusoe Energy Systems LLC
//
// SPDX-License-Identifier: Apache-2.0

use std::iter;
use std::sync::Arc;

use log::debug;
use log::warn;
use vm_device::interrupt::InterruptSourceGroup;

use crate::iommu::HwQueueGuard;
use crate::iommu::PhysicalIommu;
use crate::smmuv3::Error;

// Five 64 KiB pages: config (global and VINTF0), the global VCMDQ page0 and
// page1, then VINTF0's LVCMDQ page0 and page1.
pub(crate) const TEGRA241_CMDQV_MMIO_SIZE: u64 = 0x5_0000;
pub(crate) const VINTF0_LVCMDQ_PAGE0: u64 = 0x3_0000;
const VINTF0_LVCMDQ_PAGE1: u64 = 0x4_0000;

// Global config page registers
const CONFIG: u64 = 0x0000;
const PARAM: u64 = 0x0004;
const STATUS: u64 = 0x0008;
const VINTF_ERR_MAP: u64 = 0x0014;
const VINTF_ERR_MAP_ENTRIES: usize = 2;
const VINTF_ERR_MAP_LAST_ENTRY: u64 =
    last_entry(VINTF_ERR_MAP, VINTF_ERR_MAP_ENTRIES);
const VINTF_INT_MASK: u64 = 0x001c;
const VINTF_INT_MASK_ENTRIES: usize = 2;
const VINTF_INT_MASK_LAST_ENTRY: u64 =
    last_entry(VINTF_INT_MASK, VINTF_INT_MASK_ENTRIES);
const CMDQ_ERR_MAP: u64 = 0x0024;
const CMDQ_ERR_MAP_ENTRIES: usize = 4;
const CMDQ_ERR_MAP_LAST_ENTRY: u64 =
    last_entry(CMDQ_ERR_MAP, CMDQ_ERR_MAP_ENTRIES);
const CMDQ_ALLOC: u64 = 0x0200;
const CMDQ_ALLOC_LAST_ENTRY: u64 = last_entry(CMDQ_ALLOC, 1 << MAX_VCMDQS_LOG2);

// Config page VINTF0 block
const VINTF0_CONFIG: u64 = 0x1000;
const VINTF0_STATUS: u64 = 0x1004;
const VINTF0_SID_MATCH: u64 = 0x1040;
const VINTF0_SID_REPLACE: u64 = 0x1080;
const VINTF0_SID_REPLACE_LAST_ENTRY: u64 =
    last_entry(VINTF0_SID_REPLACE, 1 << MAX_SIDS_LOG2);
const VINTF0_LVCMDQ_ERR_MAP: u64 = 0x10c0;
// Two 64-bit registers
pub(crate) const VINTF0_LVCMDQ_ERR_MAP_ENTRIES: usize = 2;
const VINTF0_LVCMDQ_ERR_MAP_LAST_ENTRY: u64 =
    last_entry(VINTF0_LVCMDQ_ERR_MAP, 2 * VINTF0_LVCMDQ_ERR_MAP_ENTRIES);

// Per-VCMDQ register stride in page0 and page1
const VCMDQ_STRIDE: u64 = 0x80;

// VCMDQ registers in page1
const VCMDQ_BASE: u64 = 0x00;
const VCMDQ_BASE_HI: u64 = 0x04;
const VCMDQ_CONS_INDX_BASE: u64 = 0x08;
const VCMDQ_CONS_INDX_BASE_HI: u64 = 0x0c;

const CMDQV_EN: u32 = 1 << 0;
pub(crate) const CMDQV_VER_1: u32 = 1;
const CMDQV_NUM_VCMDQ_LOG2_SHIFT: u32 = 4;
const CMDQV_NUM_SID_PER_VM_LOG2_SHIFT: u32 = 12;
const CMDQV_ENABLED: u32 = 1 << 0;
const VINTF_ERR_MAP_VINTF0: u32 = 1 << 0;
const CMDQV_CMDQ_ALLOCATED: u32 = 1 << 0;
const CMDQV_CMDQ_ALLOC_LVCMDQ_SHIFT: u32 = 1;
// VINTF, LVCMDQ and ALLOCATED
const CMDQ_ALLOC_WRITE_MASK: u32 = 0x1f_80ff;
const VINTF_EN: u32 = 1 << 0;
const VINTF_ENABLED: u32 = 1 << 0;
const VCMDQ_ADDR: u64 = 0x0000_ffff_ffff_ffe0;
const VCMDQ_LOG2SIZE: u64 = 0x1f;
const VCMDQ_BASE_WRITE_MASK: u64 = VCMDQ_ADDR | VCMDQ_LOG2SIZE;
const VCMDQ_ENTRY_SIZE: u64 = 16;

const MAX_VCMDQS_LOG2: u8 = 7;
// The VINTF has 16 SID_MATCH and SID_REPLACE registers.
const MAX_SIDS_LOG2: u8 = 4;

const REG_SIZE: u64 = 4;

const fn last_entry(first: u64, count: usize) -> u64 {
    first + (count as u64 - 1) * REG_SIZE
}

#[derive(Clone, Copy)]
pub struct HostCmdqvInfo {
    pub num_vcmdqs_log2: u8,
    pub num_sids_log2: u8,
}

#[derive(Default)]
enum HwQueueState {
    #[default]
    Free,
    Allocated {
        base: u64,
        _guard: Box<dyn HwQueueGuard>,
    },
    Failed(u64),
}

#[derive(Default)]
struct Vcmdq {
    alloc: u32,
    base: u64,
    cons_indx_base: u64,
    hw_queue: HwQueueState,
}

/// NVIDIA Tegra241 CMDQV extension of an SMMUv3
pub struct Tegra241Cmdqv {
    config: u32,
    param: u32,
    status: u32,
    vintf_err_map: [u32; VINTF_ERR_MAP_ENTRIES],
    cmdq_err_map: [u32; CMDQ_ERR_MAP_ENTRIES],
    vintf_config: u32,
    vintf_lvcmdq_err_map: [u64; VINTF0_LVCMDQ_ERR_MAP_ENTRIES],
    vcmdqs: Vec<Vcmdq>,
    max_queue_size: u64,
    backend: Arc<dyn PhysicalIommu>,
    error_interrupt: Arc<dyn InterruptSourceGroup>,
}

impl Tegra241Cmdqv {
    pub fn new(
        backend: Arc<dyn PhysicalIommu>,
        error_interrupt: Arc<dyn InterruptSourceGroup>,
        host: HostCmdqvInfo,
    ) -> Self {
        let num_vcmdqs_log2 = host.num_vcmdqs_log2.min(MAX_VCMDQS_LOG2);
        let num_sids_log2 = host.num_sids_log2.min(MAX_SIDS_LOG2);

        Tegra241Cmdqv {
            config: CMDQV_EN,
            param: CMDQV_VER_1
                | (u32::from(num_vcmdqs_log2) << CMDQV_NUM_VCMDQ_LOG2_SHIFT)
                | (u32::from(num_sids_log2) << CMDQV_NUM_SID_PER_VM_LOG2_SHIFT),
            status: CMDQV_ENABLED,
            vintf_err_map: [0; VINTF_ERR_MAP_ENTRIES],
            cmdq_err_map: [0; CMDQ_ERR_MAP_ENTRIES],
            vintf_config: 0,
            vintf_lvcmdq_err_map: [0; VINTF0_LVCMDQ_ERR_MAP_ENTRIES],
            vcmdqs: iter::repeat_with(Vcmdq::default)
                .take(1 << num_vcmdqs_log2)
                .collect(),
            max_queue_size: 0,
            backend,
            error_interrupt,
        }
    }

    pub fn set_max_queue_size(&mut self, size: u64) {
        self.max_queue_size = size;
    }

    pub fn report_vcmdq_errors(
        &mut self,
        lvcmdq_err_map: [u64; VINTF0_LVCMDQ_ERR_MAP_ENTRIES],
    ) {
        if self.config & CMDQV_EN == 0 || self.vintf_config & VINTF_EN == 0 {
            return;
        }
        let map = (u128::from(lvcmdq_err_map[1]) << 64
            | u128::from(lvcmdq_err_map[0]))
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
        self.vintf_lvcmdq_err_map = lvcmdq_err_map;
        self.cmdq_err_map = words;
        self.vintf_err_map[0] |= VINTF_ERR_MAP_VINTF0;
        debug!("Tegra241 CMDQV VCMDQ errors {map:#x}");

        if let Err(e) = self.error_interrupt.trigger(0) {
            warn!("Tegra241 CMDQV failed to raise interrupt: {e}");
        }
    }

    fn clear_error_maps(&mut self) {
        self.vintf_err_map = [0; VINTF_ERR_MAP_ENTRIES];
        self.cmdq_err_map = [0; CMDQ_ERR_MAP_ENTRIES];
        self.vintf_lvcmdq_err_map = [0; VINTF0_LVCMDQ_ERR_MAP_ENTRIES];
    }

    fn vcmdq_ready(&self, index: usize) -> bool {
        let vcmdq = &self.vcmdqs[index];
        vcmdq.base & VCMDQ_ADDR != 0
            && vcmdq.alloc
                == ((index as u32) << CMDQV_CMDQ_ALLOC_LVCMDQ_SHIFT
                    | CMDQV_CMDQ_ALLOCATED)
            && self.config & CMDQV_EN != 0
            && self.vintf_config & VINTF_EN != 0
    }

    fn wanted_base(&self, index: usize) -> Option<u64> {
        (0..=index)
            .all(|i| self.vcmdq_ready(i))
            .then_some(self.vcmdqs[index].base)
    }

    fn first_hw_queue_to_update(&self) -> Option<usize> {
        for index in 0..self.vcmdqs.len() {
            match (&self.vcmdqs[index].hw_queue, self.wanted_base(index)) {
                (HwQueueState::Allocated { base, .. }, Some(wanted))
                    if *base == wanted => {}
                (HwQueueState::Failed(base), Some(wanted))
                    if *base == wanted =>
                {
                    return None;
                }
                (HwQueueState::Free, None) => return None,
                // To be freed, allocated or both.
                _ => return Some(index),
            }
        }
        None
    }

    /// Make the hardware queues read the VCMDQs the guest set up. The
    /// hardware requires allocating them in ascending order and freeing them
    /// in descending order.
    fn update_hw_queues(&mut self) {
        let Some(first) = self.first_hw_queue_to_update() else {
            return;
        };

        for vcmdq in self.vcmdqs[first..].iter_mut().rev() {
            vcmdq.hw_queue = HwQueueState::Free;
        }

        for index in first..self.vcmdqs.len() {
            let Some(base) = self.wanted_base(index) else {
                break;
            };
            let hw_queue = self.allocate_hw_queue(index, base);
            let allocated = matches!(hw_queue, HwQueueState::Allocated { .. });
            self.vcmdqs[index].hw_queue = hw_queue;
            if !allocated {
                break;
            }
        }
    }

    fn allocate_hw_queue(&self, index: usize, base: u64) -> HwQueueState {
        let addr = base & VCMDQ_ADDR;
        let size = VCMDQ_ENTRY_SIZE << (base & VCMDQ_LOG2SIZE);

        if size > self.max_queue_size {
            debug!(
                "Tegra241 CMDQV VCMDQ{index} of {size:#x} bytes is too large"
            );
            return HwQueueState::Failed(base);
        }

        match self.backend.allocate_hw_queue(index as u32, addr, size) {
            Ok(guard) => {
                debug!(
                    "Tegra241 CMDQV VCMDQ{index} at {addr:#x}, size {size:#x}"
                );
                HwQueueState::Allocated {
                    base,
                    _guard: guard,
                }
            }
            Err(e) => {
                debug!("Tegra241 CMDQV failed to allocate VCMDQ{index}: {e}");
                HwQueueState::Failed(base)
            }
        }
    }

    fn vcmdq_page1_reg(&self, offset: u64) -> Option<(usize, u64)> {
        let offset = offset.checked_sub(VINTF0_LVCMDQ_PAGE1)?;
        let index = (offset / VCMDQ_STRIDE) as usize;

        (index < self.vcmdqs.len()).then_some((index, offset % VCMDQ_STRIDE))
    }

    fn check_access(offset: u64, len: usize) -> Result<(), Error> {
        if len != 4 && len != 8 {
            return Err(Error::AccessWidth(len));
        }
        if !offset.is_multiple_of(len as u64) {
            return Err(Error::UnknownOffset(offset));
        }

        Ok(())
    }

    pub fn read_reg(&self, offset: u64, len: usize) -> Result<u64, Error> {
        Self::check_access(offset, len)?;
        let word = |start: u64| ((offset - start) / REG_SIZE) as usize;

        let value = match offset {
            CONFIG => u64::from(self.config),
            PARAM => u64::from(self.param),
            STATUS => u64::from(self.status),
            VINTF_ERR_MAP..=VINTF_ERR_MAP_LAST_ENTRY => {
                u64::from(self.vintf_err_map[word(VINTF_ERR_MAP)])
            }
            VINTF_INT_MASK..=VINTF_INT_MASK_LAST_ENTRY => 0,
            CMDQ_ERR_MAP..=CMDQ_ERR_MAP_LAST_ENTRY => {
                u64::from(self.cmdq_err_map[word(CMDQ_ERR_MAP)])
            }
            CMDQ_ALLOC..=CMDQ_ALLOC_LAST_ENTRY => self
                .vcmdqs
                .get(word(CMDQ_ALLOC))
                .map_or(0, |vcmdq| u64::from(vcmdq.alloc)),
            VINTF0_CONFIG => u64::from(self.vintf_config),
            VINTF0_STATUS => {
                if self.config & CMDQV_EN != 0
                    && self.vintf_config & VINTF_EN != 0
                {
                    u64::from(VINTF_ENABLED)
                } else {
                    0
                }
            }
            VINTF0_SID_MATCH..=VINTF0_SID_REPLACE_LAST_ENTRY => 0,
            VINTF0_LVCMDQ_ERR_MAP..=VINTF0_LVCMDQ_ERR_MAP_LAST_ENTRY => {
                let map =
                    self.vintf_lvcmdq_err_map[word(VINTF0_LVCMDQ_ERR_MAP) / 2];
                if offset.is_multiple_of(8) {
                    map
                } else {
                    map >> 32
                }
            }
            _ => {
                let (index, reg) = self
                    .vcmdq_page1_reg(offset)
                    .ok_or(Error::UnknownOffset(offset))?;
                let vcmdq = &self.vcmdqs[index];
                match reg {
                    VCMDQ_BASE => vcmdq.base,
                    VCMDQ_BASE_HI => vcmdq.base >> 32,
                    VCMDQ_CONS_INDX_BASE => vcmdq.cons_indx_base,
                    VCMDQ_CONS_INDX_BASE_HI => vcmdq.cons_indx_base >> 32,
                    _ => return Err(Error::UnknownOffset(offset)),
                }
            }
        };

        Ok(value)
    }

    pub fn write_reg(
        &mut self,
        offset: u64,
        value: u64,
        len: usize,
    ) -> Result<(), Error> {
        fn merge_low(cur: u64, value: u64, len: usize) -> u64 {
            if len == 8 {
                return value;
            }
            (cur & 0xffff_ffff_0000_0000) | (value & 0xffff_ffff)
        }

        fn merge_high(cur: u64, value: u64) -> u64 {
            (cur & 0xffff_ffff) | (value << 32)
        }

        Self::check_access(offset, len)?;

        match offset {
            CONFIG => {
                self.config = value as u32 & CMDQV_EN;
                if self.config & CMDQV_EN != 0 {
                    self.status |= CMDQV_ENABLED;
                } else {
                    self.status &= !CMDQV_ENABLED;
                    self.vintf_config = 0;
                    for vcmdq in &mut self.vcmdqs {
                        vcmdq.alloc = 0;
                        vcmdq.base = 0;
                        vcmdq.cons_indx_base = 0;
                    }
                    self.clear_error_maps();
                }
                self.update_hw_queues();
            }
            CMDQ_ALLOC..=CMDQ_ALLOC_LAST_ENTRY => {
                let index = ((offset - CMDQ_ALLOC) / REG_SIZE) as usize;
                self.vcmdqs
                    .get_mut(index)
                    .ok_or(Error::UnknownOffset(offset))?
                    .alloc = value as u32 & CMDQ_ALLOC_WRITE_MASK;
                self.update_hw_queues();
            }
            VINTF0_CONFIG => {
                // HYP_OWN stays clear, as the host owns the VINTF.
                self.vintf_config = value as u32 & VINTF_EN;
                if self.vintf_config & VINTF_EN == 0 {
                    self.clear_error_maps();
                }
                self.update_hw_queues();
            }
            VINTF_INT_MASK..=VINTF_INT_MASK_LAST_ENTRY
            | VINTF0_SID_MATCH..=VINTF0_SID_REPLACE_LAST_ENTRY => {}
            _ => {
                let (index, reg) = self
                    .vcmdq_page1_reg(offset)
                    .ok_or(Error::UnknownOffset(offset))?;
                let vcmdq = &mut self.vcmdqs[index];
                match reg {
                    VCMDQ_BASE => {
                        vcmdq.base = merge_low(vcmdq.base, value, len)
                            & VCMDQ_BASE_WRITE_MASK;
                    }
                    VCMDQ_BASE_HI => {
                        vcmdq.base = merge_high(vcmdq.base, value)
                            & VCMDQ_BASE_WRITE_MASK;
                    }
                    VCMDQ_CONS_INDX_BASE => {
                        vcmdq.cons_indx_base =
                            merge_low(vcmdq.cons_indx_base, value, len);
                    }
                    VCMDQ_CONS_INDX_BASE_HI => {
                        vcmdq.cons_indx_base =
                            merge_high(vcmdq.cons_indx_base, value);
                    }
                    _ => return Err(Error::UnknownOffset(offset)),
                }
                if matches!(reg, VCMDQ_BASE | VCMDQ_BASE_HI) {
                    self.update_hw_queues();
                }
            }
        }

        Ok(())
    }
}

impl Drop for Tegra241Cmdqv {
    fn drop(&mut self) {
        // Each hardware queue depends on the one below it.
        while self.vcmdqs.pop().is_some() {}
    }
}

#[cfg(test)]
mod tests {
    use std::assert_matches;
    use std::io;
    use std::mem;
    use std::sync::Mutex;
    use std::sync::atomic::AtomicU32;
    use std::sync::atomic::AtomicUsize;
    use std::sync::atomic::Ordering;

    use vm_device::interrupt::InterruptIndex;
    use vm_device::interrupt::InterruptSourceConfig;
    use vmm_sys_util::eventfd::EventFd;

    use super::*;
    use crate::iommu::Error as IommuError;
    use crate::iommu::HwInfo;
    use crate::iommu::Invalidation;
    use crate::iommu::TableEntry;

    #[derive(Default)]
    struct CountingInterrupt(AtomicUsize);

    impl InterruptSourceGroup for CountingInterrupt {
        fn trigger(&self, _index: InterruptIndex) -> io::Result<()> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }

        fn notifier(
            &self,
            _index: InterruptIndex,
        ) -> io::Result<Option<EventFd>> {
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

        fn invalidate(
            &self,
            _invalidation: Invalidation,
        ) -> Result<(), IommuError> {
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

    const VINTF_HYP_OWN: u32 = 1 << 17;

    // A 64 KiB queue at 0x8000_0000, and one at 0x8001_0000.
    const BASE0: u64 = 0x8000_0000 | 12;
    const BASE1: u64 = 0x8001_0000 | 12;

    struct Fixture {
        cmdqv: Tegra241Cmdqv,
        interrupt: Arc<CountingInterrupt>,
        backend: Arc<QueueBackend>,
    }

    impl Fixture {
        // 2 VCMDQs, 16 SIDs
        fn new() -> Self {
            let interrupt = Arc::new(CountingInterrupt::default());
            let backend = Arc::new(QueueBackend {
                calls: Arc::default(),
                fail_from: AtomicU32::new(u32::MAX),
            });
            let mut cmdqv = Tegra241Cmdqv::new(
                Arc::clone(&backend) as Arc<dyn PhysicalIommu>,
                Arc::clone(&interrupt) as Arc<dyn InterruptSourceGroup>,
                HostCmdqvInfo {
                    num_vcmdqs_log2: 1,
                    num_sids_log2: 4,
                },
            );
            cmdqv.set_max_queue_size(0x1_0000);
            Fixture {
                cmdqv,
                interrupt,
                backend,
            }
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
                let alloc = (index << CMDQV_CMDQ_ALLOC_LVCMDQ_SHIFT)
                    | CMDQV_CMDQ_ALLOCATED;
                self.write(
                    CMDQ_ALLOC + u64::from(index) * REG_SIZE,
                    u64::from(alloc),
                    4,
                );
            }
        }

        fn read(&self, offset: u64, len: usize) -> u64 {
            self.cmdqv.read_reg(offset, len).unwrap()
        }

        fn write(&mut self, offset: u64, value: u64, len: usize) {
            self.cmdqv.write_reg(offset, value, len).unwrap();
        }

        fn calls(&self) -> Vec<(u32, Option<u64>)> {
            self.backend.take()
        }

        fn interrupts(&self) -> usize {
            self.interrupt.0.load(Ordering::SeqCst)
        }
    }

    #[test]
    fn test_vintf_is_host_owned_and_needs_the_cmdqv() {
        let mut fx = Fixture::new();
        fx.write(CONFIG, 0, 4);
        fx.write(VINTF0_CONFIG, u64::from(VINTF_EN | VINTF_HYP_OWN), 4);
        assert_eq!(fx.read(VINTF0_CONFIG, 4), u64::from(VINTF_EN));
        assert_eq!(fx.read(VINTF0_STATUS, 4), 0);

        fx.write(CONFIG, u64::from(CMDQV_EN), 4);
        assert_eq!(fx.read(VINTF0_STATUS, 4), u64::from(VINTF_ENABLED));
    }

    #[test]
    fn test_register_accesses() {
        let mut fx = Fixture::new();
        let base1 = VINTF0_LVCMDQ_PAGE1 + VCMDQ_STRIDE;
        fx.write(base1 + VCMDQ_BASE, 0x2345_6789, 4);
        fx.write(base1 + VCMDQ_BASE_HI, 0x1, 4);
        assert_eq!(fx.read(base1 + VCMDQ_BASE, 8), 0x1_2345_6789);
        fx.write(base1 + VCMDQ_CONS_INDX_BASE, 0xab_cdef_0000, 8);
        assert_eq!(fx.read(base1 + VCMDQ_CONS_INDX_BASE, 8), 0xab_cdef_0000);
        // Only two VCMDQs exist.
        let base2 = VINTF0_LVCMDQ_PAGE1 + 2 * VCMDQ_STRIDE;
        assert_matches!(
            fx.cmdqv.write_reg(base2 + VCMDQ_BASE, 0x1000, 4),
            Err(Error::UnknownOffset(_))
        );
        assert_matches!(
            fx.cmdqv.read_reg(base2 + VCMDQ_BASE, 4),
            Err(Error::UnknownOffset(_))
        );

        // The host maps the guest's StreamIDs.
        fx.write(VINTF0_SID_MATCH, 0x1234, 4);
        assert_eq!(fx.read(VINTF0_SID_MATCH, 4), 0);
        // A 64-bit access to a 32-bit register covers only that register.
        assert_eq!(fx.read(CONFIG, 8), u64::from(CMDQV_EN));
        // Unaligned and odd-sized accesses are rejected.
        assert_matches!(
            fx.cmdqv.write_reg(base1 + VCMDQ_BASE_HI, 0x1234, 8),
            Err(Error::UnknownOffset(_))
        );
        assert_eq!(fx.read(base1 + VCMDQ_BASE, 8), 0x1_2345_6789);
        assert_matches!(
            fx.cmdqv.read_reg(base1 + VCMDQ_BASE_HI, 8),
            Err(Error::UnknownOffset(_))
        );
        assert_matches!(
            fx.cmdqv.read_reg(CONFIG, 2),
            Err(Error::AccessWidth(2))
        );
    }

    #[test]
    fn test_hw_queues_follow_the_vcmdqs() {
        let mut fx = Fixture::enabled();
        // LOG2SIZE alone, at address 0, is not a queue.
        fx.write(VINTF0_LVCMDQ_PAGE1, 12, 8);
        assert_eq!(fx.calls(), []);
        // Nor does a queue larger than the host allows reach it.
        fx.write(VINTF0_LVCMDQ_PAGE1, BASE0 + 1, 8);
        assert_eq!(fx.calls(), []);

        // VCMDQ1 waits for VCMDQ0.
        fx.write(VINTF0_LVCMDQ_PAGE1 + VCMDQ_STRIDE, BASE1, 8);
        assert_eq!(fx.calls(), []);
        fx.write(VINTF0_LVCMDQ_PAGE1, BASE0, 8);
        assert_eq!(
            fx.calls(),
            [(0, Some(0x8000_0000)), (1, Some(0x8001_0000))]
        );

        // Moving VCMDQ0 frees both from the top before reallocating.
        fx.write(VINTF0_LVCMDQ_PAGE1, BASE0 + 0x2_0000, 8);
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
        let alloc = (1 << CMDQV_CMDQ_ALLOC_LVCMDQ_SHIFT) | CMDQV_CMDQ_ALLOCATED;
        fx.write(CMDQ_ALLOC, u64::from(alloc), 4);
        fx.write(VINTF0_LVCMDQ_PAGE1, BASE0, 8);
        assert_eq!(fx.calls(), []);

        fx.write(CMDQ_ALLOC, u64::from(CMDQV_CMDQ_ALLOCATED), 4);
        assert_eq!(fx.calls(), [(0, Some(0x8000_0000))]);
    }

    #[test]
    fn test_failed_allocation_waits_for_a_new_setup() {
        let mut fx = Fixture::enabled();
        fx.backend.fail_from.store(1, Ordering::SeqCst);
        fx.write(VINTF0_LVCMDQ_PAGE1, BASE0, 8);
        fx.write(VINTF0_LVCMDQ_PAGE1 + VCMDQ_STRIDE, BASE1, 8);
        assert_eq!(
            fx.calls(),
            [(0, Some(0x8000_0000)), (1, Some(0x8001_0000))]
        );

        // Writing the same BASE does not retry VCMDQ1.
        fx.backend.fail_from.store(u32::MAX, Ordering::SeqCst);
        fx.write(VINTF0_LVCMDQ_PAGE1 + VCMDQ_STRIDE, BASE1, 8);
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
        fx.write(VINTF0_LVCMDQ_PAGE1 + VCMDQ_STRIDE, BASE1 + 0x2_0000, 8);
        assert_eq!(fx.calls(), [(1, None), (1, Some(0x8003_0000))]);
        fx.backend.fail_from.store(u32::MAX, Ordering::SeqCst);
        fx.write(VINTF0_LVCMDQ_PAGE1 + VCMDQ_STRIDE, BASE1, 8);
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
        assert_eq!(fx.read(VINTF_ERR_MAP, 4), u64::from(VINTF_ERR_MAP_VINTF0));
        assert_eq!(fx.interrupts(), 1);
        fx.cmdqv.report_vcmdq_errors([1 << 2, 0]);
        assert_eq!(fx.interrupts(), 1);
    }

    #[test]
    fn test_disabling_the_vintf_clears_and_drops_errors() {
        let mut fx = Fixture::enabled();
        fx.cmdqv.report_vcmdq_errors([0b10, 0]);
        fx.write(VINTF0_CONFIG, 0, 4);
        assert_eq!(fx.read(VINTF0_LVCMDQ_ERR_MAP, 8), 0);
        assert_eq!(fx.read(CMDQ_ERR_MAP, 4), 0);
        assert_eq!(fx.read(VINTF_ERR_MAP, 4), 0);

        fx.cmdqv.report_vcmdq_errors([0b10, 0]);
        assert_eq!(fx.read(VINTF0_LVCMDQ_ERR_MAP, 8), 0);
        assert_eq!(fx.interrupts(), 1);
    }

    #[test]
    fn test_disabling_the_cmdqv_resets_the_vintf_and_vcmdqs() {
        let mut fx = Fixture::enabled();
        fx.write(VINTF0_LVCMDQ_PAGE1, BASE0, 8);
        fx.write(VINTF0_LVCMDQ_PAGE1 + VCMDQ_STRIDE, BASE1, 8);
        fx.write(VINTF0_LVCMDQ_PAGE1 + VCMDQ_CONS_INDX_BASE, 0x9000_0000, 8);
        fx.calls();

        fx.write(CONFIG, 0, 4);
        assert_eq!(fx.calls(), [(1, None), (0, None)]);
        assert_eq!(fx.read(STATUS, 4), 0);
        assert_eq!(fx.read(VINTF0_CONFIG, 8), 0);
        assert_eq!(fx.read(CMDQ_ALLOC, 8), 0);
        assert_eq!(fx.read(VINTF0_LVCMDQ_PAGE1 + VCMDQ_BASE, 8), 0);
        assert_eq!(fx.read(VINTF0_LVCMDQ_PAGE1 + VCMDQ_CONS_INDX_BASE, 8), 0);

        // Enabling it again waits for the guest to set the VCMDQs up.
        fx.write(CONFIG, u64::from(CMDQV_EN), 4);
        fx.enable();
        assert_eq!(fx.calls(), []);
        fx.write(VINTF0_LVCMDQ_PAGE1, BASE0, 8);
        fx.write(VINTF0_LVCMDQ_PAGE1 + VCMDQ_STRIDE, BASE1, 8);
        assert_eq!(
            fx.calls(),
            [(0, Some(0x8000_0000)), (1, Some(0x8001_0000))]
        );
    }
}
