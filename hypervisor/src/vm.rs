// Copyright © 2024 Institute of Software, CAS. All rights reserved.
//
// Copyright © 2019 Intel Corporation
//
// SPDX-License-Identifier: Apache-2.0 OR BSD-3-Clause
//
// Copyright © 2020, Microsoft Corporation
//
// Copyright 2018-2019 CrowdStrike, Inc.
//
//

use std::any::Any;
use std::error::Error as StdError;
#[cfg(feature = "sev_snp")]
use std::io;
use std::result;
use std::sync::Arc;
#[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
use std::sync::Mutex;

#[cfg(feature = "sev_snp")]
use igvm_defs::IGVM_VHS_SNP_ID_BLOCK;
#[cfg(feature = "sev_snp")]
use igvm_defs::SnpPolicy;
use thiserror::Error;
use vm_memory::GuestMemoryError;
use vmm_sys_util::eventfd::EventFd;

#[cfg(target_arch = "x86_64")]
use crate::ClockData;
use crate::ClockRestoreMode;
use crate::ClockState;
use crate::IoEventAddress;
use crate::IrqRoutingEntry;
#[cfg(target_arch = "aarch64")]
use crate::arch::aarch64::gic::Vgic;
#[cfg(target_arch = "aarch64")]
use crate::arch::aarch64::gic::VgicConfig;
#[cfg(target_arch = "riscv64")]
use crate::arch::riscv64::aia::Vaia;
#[cfg(target_arch = "riscv64")]
use crate::arch::riscv64::aia::VaiaConfig;
#[cfg(target_arch = "x86_64")]
use crate::arch::x86::VcpuMsrConfigUpdate;
use crate::cpu::Vcpu;

/// I/O events data matches (32 or 64 bits).
#[derive(Debug)]
pub enum DataMatch {
    DataMatch32(u32),
    DataMatch64(u64),
}

impl From<DataMatch> for u64 {
    fn from(dm: DataMatch) -> u64 {
        match dm {
            DataMatch::DataMatch32(dm) => dm.into(),
            DataMatch::DataMatch64(dm) => dm,
        }
    }
}

#[derive(Error, Debug)]
/// Enum for VM error
pub enum HypervisorVmError {
    /// Create Vcpu error
    #[error("Failed to create vCPU {id}")]
    CreateVcpu {
        id: u32,
        #[source]
        source: Box<dyn StdError + Send + Sync>,
    },
    /// Identity map address error
    #[error("Failed to set identity map address")]
    SetIdentityMapAddress(#[source] Box<dyn StdError + Send + Sync>),
    /// TSS address error
    #[error("Failed to set TSS address")]
    SetTssAddress(#[source] Box<dyn StdError + Send + Sync>),
    /// Create interrupt controller error
    #[error("Failed to create interrupt controller")]
    CreateIrq(#[source] Box<dyn StdError + Send + Sync>),
    /// Register interrupt event error
    #[error("Failed to register interrupt event for GSI {gsi}")]
    RegisterIrqFd {
        gsi: u32,
        #[source]
        source: Box<dyn StdError + Send + Sync>,
    },
    /// Un register interrupt event error
    #[error("Failed to unregister interrupt event for GSI {gsi}")]
    UnregisterIrqFd {
        gsi: u32,
        #[source]
        source: Box<dyn StdError + Send + Sync>,
    },
    /// Register IO event error
    #[error("Failed to register IO event at {addr}")]
    RegisterIoEvent {
        addr: IoEventAddress,
        #[source]
        source: Box<dyn StdError + Send + Sync>,
    },
    /// Unregister IO event error
    #[error("Failed to unregister IO event at {addr}")]
    UnregisterIoEvent {
        addr: IoEventAddress,
        #[source]
        source: Box<dyn StdError + Send + Sync>,
    },
    /// Set GSI routing error
    #[error("Failed to set GSI routing")]
    SetGsiRouting(#[source] Box<dyn StdError + Send + Sync>),
    /// Create user memory error
    #[error(
        "Failed to create user memory slot {slot} at {guest_phys_addr:#x} with size {size:#x}"
    )]
    CreateUserMemory {
        slot: u32,
        guest_phys_addr: u64,
        size: u64,
        #[source]
        source: Box<dyn StdError + Send + Sync>,
    },
    /// Dirty page logging was requested for private memory
    #[error(
        "Memory slot {slot} cannot use dirty page logging with private memory"
    )]
    DirtyLogWithPrivateMemory { slot: u32 },
    /// Dirty page logging was requested for read-only memory
    #[error(
        "Memory slot {slot} cannot use dirty page logging with read-only memory"
    )]
    DirtyLogWithReadOnlyMemory { slot: u32 },
    /// Remove user memory region error
    #[error(
        "Failed to remove user memory slot {slot} at {guest_phys_addr:#x} with size {size:#x}"
    )]
    RemoveUserMemory {
        slot: u32,
        guest_phys_addr: u64,
        size: u64,
        #[source]
        source: Box<dyn StdError + Send + Sync>,
    },
    /// Create device error
    #[error("Failed to create {name} device (type {device_type})")]
    CreateDevice {
        name: &'static str,
        device_type: u32,
        #[source]
        source: Box<dyn StdError + Send + Sync>,
    },
    /// Get preferred target error
    #[error("Failed to get preferred target")]
    GetPreferredTarget(#[source] Box<dyn StdError + Send + Sync>),
    /// Enable split Irq error
    #[error("Failed to enable split Irq")]
    EnableSplitIrq(#[source] Box<dyn StdError + Send + Sync>),
    /// Enable x2apic API error
    #[error("Failed to enable x2apic API")]
    EnableX2ApicApi(#[source] Box<dyn StdError + Send + Sync>),
    /// Get clock error
    #[error("Failed to get clock")]
    GetClock(#[source] Box<dyn StdError + Send + Sync>),
    /// Set clock error
    #[error("Failed to set clock")]
    SetClock(#[source] Box<dyn StdError + Send + Sync>),
    /// Capture guest timer state error (aarch64)
    #[cfg(all(target_arch = "aarch64", feature = "kvm"))]
    #[error("Failed to capture the guest timer state")]
    CaptureTimerState(#[source] Box<dyn StdError + Send + Sync>),
    /// Restore guest timer state error (aarch64)
    #[cfg(all(target_arch = "aarch64", feature = "kvm"))]
    #[error("Failed to restore the guest timer state")]
    RestoreTimerState(#[source] Box<dyn StdError + Send + Sync>),
    /// Counter frequency mismatch on restore (aarch64)
    #[cfg(all(target_arch = "aarch64", feature = "kvm"))]
    #[error(
        "Saved counter frequency ({saved} Hz) != host ({host} Hz); refusing to advance guest counter"
    )]
    CntfrqMismatch { saved: u64, host: u64 },
    /// Create passthrough device
    #[error("Failed to create passthrough device")]
    CreatePassthroughDevice(#[source] Box<dyn StdError + Send + Sync>),
    /// Write to Guest memory
    #[error("Failed to write to guest memory")]
    GuestMemWrite(#[source] GuestMemoryError),
    /// Read Guest memory
    #[error("Failed to read guest memory")]
    GuestMemRead(#[source] GuestMemoryError),
    /// Start dirty log error
    #[error("Failed to start dirty log")]
    StartDirtyLog(#[source] Box<dyn StdError + Send + Sync>),
    /// Stop dirty log error
    #[error("Failed to stop dirty log")]
    StopDirtyLog(#[source] Box<dyn StdError + Send + Sync>),
    /// Get dirty log error
    #[error("Failed to get dirty log")]
    GetDirtyLog(#[source] Box<dyn StdError + Send + Sync>),

    #[cfg(feature = "sev_snp")]
    /// Error initializing SEV-SNP on the VM
    #[error("Failed to initialize SEV-SNP")]
    InitializeSevSnp(#[source] Box<dyn StdError + Send + Sync>),

    /// Create Vgic error
    #[error("Failed to create Vgic")]
    CreateVgic(#[source] Box<dyn StdError + Send + Sync>),
    /// Create Vaia error
    #[error("Failed to create Vaia")]
    CreateVaia(#[source] Box<dyn StdError + Send + Sync>),
    /// Import isolated pages error
    #[error("Failed to import isolated pages")]
    ImportIsolatedPages(#[source] Box<dyn StdError + Send + Sync>),
    /// Failed to complete isolated import
    #[error("Failed to complete isolated import")]
    CompleteIsolatedImport(#[source] Box<dyn StdError + Send + Sync>),
    /// Failed to set VM property
    #[error("Failed to set VM property")]
    SetVmProperty(#[source] Box<dyn StdError + Send + Sync>),
    /// Modify GPA host access error
    #[cfg(feature = "sev_snp")]
    #[error("Failed to modify GPA host access")]
    ModifyGpaHostAccess(#[source] Box<dyn StdError + Send + Sync>),
    /// Failed to map the GHCB page of a vCPU
    #[cfg(feature = "sev_snp")]
    #[error("Failed to map the GHCB page of vCPU {id}")]
    MmapToRoot {
        id: u32,
        #[source]
        source: io::Error,
    },
    /// Failed to initialize VM
    #[error("Failed to initialize VM")]
    InitializeVm(#[source] Box<dyn StdError + Send + Sync>),
    /// Failed to check the xsave2 capability
    #[error("Failed to check the xsave2 capability")]
    CheckXsave2(#[source] Box<dyn StdError + Send + Sync>),
    #[cfg(all(target_arch = "x86_64", feature = "mshv"))]
    /// Failed to retrieve list of MSRs.
    #[error("Failed to get the list of supported MSRs")]
    GetMsrList(#[source] Box<dyn StdError + Send + Sync>),
}
/// Result type for returning from a function
pub(crate) type Result<T> = result::Result<T, HypervisorVmError>;

/// Configuration data for legacy interrupts.
///
/// On x86 platforms, legacy interrupts means those interrupts routed through
/// PICs or IOAPICs.
#[derive(Copy, Clone, Debug)]
pub struct LegacyIrqSourceConfig {
    pub irqchip: u32,
    pub pin: u32,
}

/// Configuration data for MSI/MSI-X interrupts.
///
/// On x86 platforms, these interrupts are vectors delivered directly to the
/// LAPIC.
#[derive(Copy, Clone, Debug, Default)]
pub struct MsiIrqSourceConfig {
    /// High address to delivery message signaled interrupt.
    pub high_addr: u32,
    /// Low address to delivery message signaled interrupt.
    pub low_addr: u32,
    /// Data to write to delivery message signaled interrupt.
    pub data: u32,
    /// Unique ID of the device to delivery message signaled interrupt.
    pub devid: u32,
}

/// Configuration data for an interrupt source.
#[derive(Copy, Clone, Debug)]
pub enum InterruptSourceConfig {
    /// Configuration data for Legacy interrupts.
    LegacyIrq(LegacyIrqSourceConfig),
    /// Configuration data for PciMsi, PciMsix and generic MSI interrupts.
    MsiIrq(MsiIrqSourceConfig),
}

/// Handler invoked when a confidential VM converts guest memory between shared
/// and private states.
pub trait MemoryConversionHandler: Send + Sync {
    /// Handles conversion of `[gpa, gpa + size)` to shared or private memory.
    fn handle_conversion(
        &self,
        gpa: u64,
        size: u64,
        to_shared: bool,
    ) -> result::Result<(), Box<dyn StdError + Send + Sync>>;
}

/// Whether guest memory is shared or private from the host
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum MemoryVisibility {
    /// Host-visible guest RAM.
    Shared,
    /// Confidential guest RAM (guest_memfd).
    Private,
}

/// Trait to represent a Vm
///
/// This crate provides a hypervisor-agnostic interfaces for Vm
pub trait Vm: Send + Sync + Any {
    #[cfg(target_arch = "x86_64")]
    /// Sets the address of the one-page region in the VM's address space.
    fn set_identity_map_address(&self, address: u64) -> Result<()>;
    #[cfg(target_arch = "x86_64")]
    /// Sets the address of the three-page region in the VM's address space.
    fn set_tss_address(&self, offset: usize) -> Result<()>;
    #[cfg(not(target_arch = "riscv64"))]
    /// Creates an in-kernel interrupt controller.
    fn create_irq_chip(&self) -> Result<()>;
    /// Registers an event that will, when signaled, trigger the `gsi` IRQ.
    fn register_irqfd(&self, fd: &EventFd, gsi: u32) -> Result<()>;
    /// Unregister an event that will, when signaled, trigger the `gsi` IRQ.
    fn unregister_irqfd(&self, fd: &EventFd, gsi: u32) -> Result<()>;
    /// Creates a new KVM vCPU file descriptor and maps the memory corresponding
    fn create_vcpu(
        &self,
        id: u32,
        vm_ops: Option<Arc<dyn VmOps>>,
        #[cfg(target_arch = "x86_64")] msr_config_update: Option<
            VcpuMsrConfigUpdate,
        >,
    ) -> Result<Box<dyn Vcpu>>;
    #[cfg(target_arch = "aarch64")]
    fn create_vgic(&self, config: &VgicConfig) -> Result<Arc<Mutex<dyn Vgic>>>;
    #[cfg(target_arch = "riscv64")]
    fn create_vaia(&self, config: &VaiaConfig) -> Result<Arc<Mutex<dyn Vaia>>>;

    /// Registers an event to be signaled whenever a certain address is written
    /// to.
    fn register_ioevent(
        &self,
        fd: &EventFd,
        addr: &IoEventAddress,
        datamatch: Option<DataMatch>,
    ) -> Result<()>;
    /// Unregister an event from a certain address it has been previously
    /// registered to.
    fn unregister_ioevent(
        &self,
        fd: &EventFd,
        addr: &IoEventAddress,
    ) -> Result<()>;
    /// Construct a routing entry
    fn make_routing_entry(
        &self,
        gsi: u32,
        config: &InterruptSourceConfig,
    ) -> IrqRoutingEntry;
    /// Sets the GSI routing table entries, overwriting any previously set
    fn set_gsi_routing(&self, entries: &[IrqRoutingEntry]) -> Result<()>;
    /// Creates a guest physical memory slot.
    ///
    /// # Safety
    ///
    /// `[userspace_addr, userspace_addr + memory_size)` must be valid memory,
    /// and that address range must remain valid until
    /// [`Vm::remove_user_memory_region`] is called.
    #[expect(clippy::too_many_arguments)]
    unsafe fn create_user_memory_region(
        &self,
        slot: u32,
        guest_phys_addr: u64,
        memory_size: usize,
        userspace_addr: *mut u8,
        readonly: bool,
        log_dirty_pages: bool,
        visibility: MemoryVisibility,
    ) -> Result<()>;
    /// Removes a guest physical memory slot.
    ///
    /// # Safety
    ///
    /// `[userspace_addr, userspace_addr + memory_size)` must be valid memory,
    unsafe fn remove_user_memory_region(
        &self,
        slot: u32,
        guest_phys_addr: u64,
        memory_size: usize,
        userspace_addr: *mut u8,
        readonly: bool,
    ) -> Result<()>;
    /// Returns the preferred CPU target type which can be emulated by KVM on
    /// underlying host.
    #[cfg(target_arch = "aarch64")]
    fn get_preferred_target(&self, kvi: &mut crate::VcpuInit) -> Result<()>;
    /// Enable split Irq capability
    #[cfg(target_arch = "x86_64")]
    fn enable_split_irq(&self) -> Result<()>;
    /// Retrieve guest clock.
    #[cfg(target_arch = "x86_64")]
    fn get_clock(&self) -> Result<ClockData>;
    /// Set guest clock.
    #[cfg(target_arch = "x86_64")]
    fn set_clock(&self, data: &ClockData) -> Result<()>;
    /// Capture the guest clock for snapshot/migration while the VM is paused.
    /// `Ok(None)` means this backend has no clock to preserve. `boot_vcpu` is
    /// the boot vCPU, used by backends whose clock is per-vCPU state (e.g
    /// the aarch64 counter);
    fn snapshot_clock(
        &self,
        _boot_vcpu: &dyn Vcpu,
    ) -> Result<Option<ClockState>> {
        Ok(None)
    }
    /// Re-establish the guest clock before the vCPUs resume. On snapshot
    /// restore or incoming migration, the restore mode determines whether
    /// to advance it.
    fn restore_clock(
        &self,
        _vcpus: &[&dyn Vcpu],
        _state: &ClockState,
        _mode: ClockRestoreMode,
    ) -> Result<()> {
        Ok(())
    }
    /// Create a device that is used for passthrough
    fn create_passthrough_device(&self) -> Result<vfio_ioctls::VfioDeviceFd>;
    /// Start dirty logging for one registered region.
    ///
    /// # Safety
    /// The arguments must match the live mapping registered in `slot`. Keep
    /// the mapping valid until slot removal, as for
    /// `create_user_memory_region`. KVM requires the region to have been
    /// registered with `log_dirty_pages`.
    unsafe fn start_dirty_log_region(
        &self,
        slot: u32,
        base_gpa: u64,
        memory_size: u64,
        userspace_addr: *mut u8,
    ) -> Result<()>;
    /// End the dirty logging session for one registered region.
    ///
    /// # Safety
    /// The same slot and mapping requirements as `start_dirty_log_region`
    /// apply.
    unsafe fn stop_dirty_log_region(
        &self,
        slot: u32,
        base_gpa: u64,
        memory_size: u64,
        userspace_addr: *mut u8,
    ) -> Result<()>;
    /// Get dirty pages bitmap
    fn get_dirty_log(
        &self,
        slot: u32,
        base_gpa: u64,
        memory_size: u64,
    ) -> Result<Vec<u64>>;
    #[cfg(feature = "sev_snp")]
    /// Initialize SEV-SNP on this VM
    fn sev_snp_init(&self, guest_policy: SnpPolicy) -> Result<()>;
    /// Downcast to the underlying hypervisor VM type
    fn as_any(&self) -> &dyn Any;
    /// Import the isolated pages
    #[cfg(feature = "sev_snp")]
    fn import_isolated_pages(
        &self,
        _page_type: u32,
        _page_size: u32,
        _pages: &[u64],
        _uaddrs: &[u64],
    ) -> Result<()> {
        unimplemented!()
    }
    /// Complete the isolated import
    #[cfg(feature = "sev_snp")]
    fn complete_isolated_import(
        &self,
        _snp_id_block: IGVM_VHS_SNP_ID_BLOCK,
        _host_data: [u8; 32],
        _id_block_enabled: u8,
        _auth_key_enabled: u8,
    ) -> Result<()> {
        unimplemented!()
    }

    /// Register a handler invoked on guest-memory shared/private conversions.
    fn register_memory_conversion_handler(
        &self,
        _handler: Arc<dyn MemoryConversionHandler>,
    ) {
        unimplemented!(
            "memory conversion handlers are only supported on the KVM backend"
        )
    }

    /// Initialize the VM
    fn init(&self) -> Result<()> {
        Ok(())
    }
    /// Pause the VM
    fn pause(&self) -> Result<()> {
        Ok(())
    }

    /// Resume the VM
    fn resume(&self) -> Result<()> {
        Ok(())
    }

    #[cfg(feature = "sev_snp")]
    fn gain_page_access(&self, _gpa: u64, _size: u32) -> Result<()> {
        Ok(())
    }

    #[cfg(all(feature = "kvm", target_arch = "x86_64"))]
    fn enable_x2apic_api(&self) -> Result<()> {
        unimplemented!("x2Apic is only supported on KVM/Linux hosts")
    }
}

pub trait VmOps: Send + Sync {
    fn guest_mem_write(&self, gpa: u64, buf: &[u8]) -> Result<usize>;
    fn guest_mem_read(&self, gpa: u64, buf: &mut [u8]) -> Result<usize>;
    fn mmio_read(&self, gpa: u64, data: &mut [u8]) -> Result<()>;
    fn mmio_write(&self, gpa: u64, data: &[u8]) -> Result<()>;
    #[cfg(target_arch = "x86_64")]
    fn pio_read(&self, port: u64, data: &mut [u8]) -> Result<()>;
    #[cfg(target_arch = "x86_64")]
    fn pio_write(&self, port: u64, data: &[u8]) -> Result<()>;
}
