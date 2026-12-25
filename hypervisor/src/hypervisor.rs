// Copyright © 2019 Intel Corporation
//
// SPDX-License-Identifier: Apache-2.0 OR BSD-3-Clause
//
// Copyright © 2020, Microsoft Corporation
//
// Copyright 2018-2019 CrowdStrike, Inc.
//
//
#[cfg(target_arch = "x86_64")]
use std::arch::x86_64;
use std::error::Error as StdError;
use std::result;
use std::sync::Arc;

use thiserror::Error;

#[cfg(target_arch = "x86_64")]
use crate::arch::x86::{
    AmxGuestSupportError, CpuIdEntry, MsrEntry, amx_supported, request_guest_amx_support,
};
#[cfg(target_arch = "x86_64")]
use crate::cpu::CpuVendor;
use crate::vm::Vm;
use crate::{HypervisorType, HypervisorVmConfig};

#[derive(Error, Debug)]
pub enum HypervisorError {
    /// Hypervisor availability check error
    #[error("Failed to check availability of the hypervisor")]
    HypervisorAvailableCheck(#[source] Box<dyn StdError + Send + Sync>),
    /// hypervisor creation error
    #[error("Failed to create the {backend} hypervisor backend")]
    HypervisorCreate {
        backend: HypervisorType,
        #[source]
        source: Box<dyn StdError + Send + Sync>,
    },
    /// No hypervisor device node exists
    #[error("No hypervisor device found, checked {device_nodes}")]
    NoHypervisorDevice { device_nodes: String },
    /// Vm creation failure
    #[error("Failed to create Vm")]
    VmCreate(#[source] Box<dyn StdError + Send + Sync>),
    /// CpuId error
    #[error("Failed to get cpuid")]
    GetCpuId(#[source] Box<dyn StdError + Send + Sync>),
    /// Failed to retrieve list of MSRs.
    #[error("Failed to get the list of supported MSRs")]
    GetMsrList(#[source] Box<dyn StdError + Send + Sync>),
    /// API version is not compatible
    #[error("Incompatible API version")]
    IncompatibleApiVersion,
    /// Checking extensions failed
    #[error("Host KVM lacks a required capability")]
    CheckExtensions(#[source] Box<dyn StdError + Send + Sync>),
    /// Failed to check the exit hypercall capability
    #[error("Failed to check the exit hypercall capability")]
    CheckExitHypercall(#[source] Box<dyn StdError + Send + Sync>),
    /// KVM cannot save and restore nested vCPU state
    #[cfg(target_arch = "x86_64")]
    #[error("Nested virtualization (--cpus nested=on) requires KVM nested state support")]
    NestedStateNotSupported,
    /// KVM cannot preserve nested exception payloads
    #[cfg(target_arch = "x86_64")]
    #[error("Nested virtualization (--cpus nested=on) requires KVM exception payload support")]
    NestedExceptionPayloadNotSupported,
    /// Failed to enable KVM exception payload support
    #[cfg(target_arch = "x86_64")]
    #[error("Failed to enable KVM exception payload support")]
    EnableExceptionPayload(#[source] Box<dyn StdError + Send + Sync>),
    /// Failed to set partition property
    #[error("Failed to set partition property")]
    SetPartitionProperty(#[source] Box<dyn StdError + Send + Sync>),

    /// The attempt to enable AMX tile state components failed
    #[cfg(target_arch = "x86_64")]
    #[error("Failed to enable AMX tile state components")]
    CouldNotEnableAmxStateComponents(#[source] AmxGuestSupportError),
    /// Failed to open the SEV device
    #[error("Failed to open /dev/sev")]
    OpenSevDevice(#[source] Box<dyn StdError + Send + Sync>),
    /// Unable to read the requested feature MSRs
    #[error("Failed to get feature MSRs")]
    GetFeatureMsrs(#[source] Box<dyn StdError + Send + Sync>),
    /// Unable to read all feature MSRs advertised by the Hypervisor
    #[error("Unable to read all feature MSRs")]
    GetFeatureMsrsPartial,
    #[cfg(target_arch = "aarch64")]
    ///
    /// Nested virtualization requested but not supported
    ///
    #[error("Nested virtualization (--cpus nested=on) is not supported by the host")]
    NestedVirtualizationNotSupported,
    #[cfg(all(target_arch = "aarch64", feature = "pkvm"))]
    ///
    /// Protected KVM requested on a hypervisor backend that does not support it
    ///
    #[error("Protected KVM is not supported by this hypervisor")]
    PkvmNotSupported,
}

/// Result type for returning from a function
pub(crate) type Result<T> = result::Result<T, HypervisorError>;

/// Trait to represent a Hypervisor
///
/// This crate provides a hypervisor-agnostic interfaces
pub trait Hypervisor: Send + Sync {
    /// Returns the type of the hypervisor
    fn hypervisor_type(&self) -> HypervisorType;
    /// Create a Vm using the underlying hypervisor
    /// Return a hypervisor-agnostic Vm trait object
    fn create_vm(&self, config: HypervisorVmConfig) -> Result<Arc<dyn Vm>>;
    #[cfg(target_arch = "x86_64")]
    /// Get the supported CpuID
    fn get_supported_cpuid(&self) -> Result<Vec<CpuIdEntry>>;
    #[cfg(target_arch = "x86_64")]
    /// Get feature MSRs supported by the hardware and hypervisor
    fn get_feature_msrs(&self) -> Result<Vec<MsrEntry>>;
    #[cfg(target_arch = "x86_64")]
    /// Get the MSR indices supported by the hardware and hypervisor
    fn get_msr_index_list(&self) -> Result<Vec<u32>>;
    /// Check particular extensions if any
    fn check_required_extensions(&self) -> Result<()> {
        Ok(())
    }
    #[cfg(target_arch = "aarch64")]
    /// Retrieve AArch64 host maximum IPA size supported by KVM
    fn get_host_ipa_limit(&self) -> i32;
    /// Get the number of supported hardware breakpoints
    fn get_guest_debug_hw_bps(&self) -> usize {
        unimplemented!()
    }

    /// Get maximum number of vCPUs
    fn get_max_vcpus(&self) -> u32;
    #[cfg(target_arch = "x86_64")]
    /// Determine CPU vendor
    fn get_cpu_vendor(&self) -> CpuVendor {
        let leaf = x86_64::__cpuid(0x0);

        if leaf.ebx == 0x756e_6547 && leaf.ecx == 0x6c65_746e && leaf.edx == 0x4965_6e69 {
            // Vendor string GenuineIntel
            CpuVendor::Intel
        } else if leaf.ebx == 0x6874_7541 && leaf.ecx == 0x444d_4163 && leaf.edx == 0x6974_6e65 {
            // Vendor string AuthenticAMD
            CpuVendor::AMD
        } else {
            // Not known yet, the corresponding manufacturer manual should contain the
            // necessary info. See also https://wiki.osdev.org/CPUID#CPU_Vendor_ID_String
            CpuVendor::default()
        }
    }

    /// This function enables the AMX related TILECFG and TILEDATA state components for guests.
    ///
    /// # Background
    /// AMX uses a concept of tiles which are small 2D blocks of data stored in registers on the CPU,
    /// where the TILECFG state component defines the shape and size of each tile (rows and columns),
    /// and the TILEDATA state component holds the actual elements of these tiles used by matrix operations.
    #[cfg(target_arch = "x86_64")]
    fn enable_amx_state_components(&self) -> Result<()> {
        let cpu_vendor = self.get_cpu_vendor();
        amx_supported(cpu_vendor).map_err(HypervisorError::CouldNotEnableAmxStateComponents)?;
        request_guest_amx_support().map_err(HypervisorError::CouldNotEnableAmxStateComponents)
    }
}
