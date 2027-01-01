// Copyright © 2020, Oracle and/or its affiliates.
//
// Copyright 2018 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
//
// Portions Copyright 2017 The Chromium OS Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE-BSD-3-Clause file.

pub mod cpu_profile;
pub mod interrupts;
pub mod layout;
pub mod regs;

mod arch_capabilities_checks;
mod helpers;
mod hyperv_msrs;
mod mpspec;
mod mptable;

use std::arch::x86_64;

use helpers::deserialize_u32_hex;
use helpers::serialize_u32_hex;
use hypervisor::CpuVendor;
use hypervisor::HypervisorCpuError;
use hypervisor::HypervisorError;
use hypervisor::arch::x86::CPUID_FLAG_VALID_INDEX;
use hypervisor::arch::x86::CpuIdEntry;
use hypervisor::arch::x86::VcpuMsrConfigUpdate;
use linux_loader::loader::bootparam::boot_params;
use linux_loader::loader::bootparam::setup_header;
use linux_loader::loader::elf::start_info::hvm_memmap_table_entry;
use linux_loader::loader::elf::start_info::hvm_modlist_entry;
use linux_loader::loader::elf::start_info::hvm_start_info;
use log::debug;
use log::error;
use log::info;
use thiserror::Error;
use vm_memory::Address;
use vm_memory::Bytes;
use vm_memory::GuestAddress;
use vm_memory::GuestAddressSpace;
use vm_memory::GuestMemoryBackend;
use vm_memory::GuestMemoryRegion;

use crate::GuestMemory;
use crate::InitramfsConfig;
use crate::RegionType;
use crate::smbios;
use crate::smbios::SmbiosConfig;
use crate::x86_64::cpu_profile::CpuProfile;
use crate::x86_64::cpu_profile::cpuid_adjustments::MissingCpuidEntriesError;

// While modern architectures support more than 255 CPUs via x2APIC,
// legacy devices such as mptable support at most 254 CPUs.
pub const MAX_SUPPORTED_CPUS_LEGACY: u32 = 254;

// CPUID feature bits
#[cfg(feature = "kvm")]
const TSC_DEADLINE_TIMER_ECX_BIT: u8 = 24; // tsc deadline timer ecx bit.
const HYPERVISOR_ECX_BIT: u8 = 31; // Hypervisor ecx bit.
const VMX_ECX_BIT: u8 = 5; // VMX for Intel
const SVM_ECX_BIT: u8 = 2; // SVM for AMD
const MTRR_EDX_BIT: u8 = 12; // Hypervisor ecx bit.
const INVARIANT_TSC_EDX_BIT: u8 = 8; // Invariant TSC bit on 0x8000_0007 EDX
// FDP_EXCPTN_ONLY (bit 6) and ZERO_FCS_FDS (bit 13) on 0x7 sub-leaf 0 EBX.
// A set bit means that an x87 feature is absent. See
// Documentation/virt/kvm/x86/errata.rst in Linux.
const X87_DEFEATURES_EBX_MASK: u32 = (1 << 6) | (1 << 13);
const RTM_EBX_BIT: u8 = 11; // RTM (TSX) bit on 0x7 sub-leaf 0 EBX
const AMX_BF16: u8 = 22; // AMX tile computation on bfloat16 numbers
const AMX_TILE: u8 = 24; // AMX tile load/store instructions
const AMX_INT8: u8 = 25; // AMX tile computation on 8-bit integers

const AMX_FP16: u8 = 21; // AMX tile computation on fp16 numbers
const AMX_COMPLEX: u8 = 8; // AMX tile computation on complex numbers

const AMX_TILECFG_BIT: u8 = 17; // AMX tile cfg state component bit
const AMX_TILEDATA_BIT: u8 = 18; // AMX tile data state component bit

const EFER_LMSLE_UNSUPPORTED_BIT: u8 = 20;

// Cache descriptor fields in EAX of the CPUID 0x4 (Intel) and
// 0x8000001d (AMD) subleaves. The core IDs field exists on 0x4 only.
const CACHE_TYPE_MASK: u32 = 0x1f;
const CACHE_SHARING_SHIFT: u32 = 14;
const CACHE_SHARING_MASK: u32 = 0xfff;
const CACHE_CORE_IDS_SHIFT: u32 = 26;
const CACHE_CORE_IDS_MASK: u32 = 0x3f;

// KVM feature bits
const KVM_FEATURE_MSI_EXT_DEST_ID: u8 = 15;

// KVM hint bits (EDX of leaf 0x4000_0001)
const KVM_HINTS_REALTIME: u8 = 0;

const SVM_FEATURES_LEAF: u32 = 0x8000_000a;
const EXTENDED_FEATURE_IDENTIFICATION2_LEAF: u32 = 0x8000_0021;

pub const _NSIG: i32 = 65;

#[derive(Debug, Copy, Clone)]
/// Specifies the entry point address where the guest must start
/// executing code, as well as which of the supported boot protocols
/// is to be used to configure the guest initial state.
pub struct EntryPoint {
    /// Address in guest memory where the guest must start execution
    pub entry_addr: GuestAddress,
    /// This field is used for bzImage to fill the zero page
    pub setup_header: Option<setup_header>,
}

const E820_RAM: u32 = 1;
const E820_RESERVED: u32 = 2;

pub struct CpuidConfig {
    pub phys_bits: u8,
    pub kvm_hyperv: bool,
    pub kvm_hint_realtime: bool,
    pub amx: bool,
    pub nested: bool,
    pub cpuid_overrides: Box<[CpuidOverride]>,
}

#[derive(Debug, Error)]
pub enum Error {
    /// Error writing MP table to memory.
    #[error("Error writing MP table to memory")]
    MpTableSetup(#[source] mptable::Error),

    /// Error configuring the general purpose registers
    #[error("Error configuring the general purpose registers")]
    RegsConfiguration(#[source] regs::Error),

    /// Error configuring the special registers
    #[error("Error configuring the special registers")]
    SregsConfiguration(#[source] regs::Error),

    /// Error configuring the floating point related registers
    #[error("Error configuring the floating point related registers")]
    FpuConfiguration(#[source] regs::Error),

    /// Error configuring the MSR registers
    #[error("Error configuring the MSR registers")]
    MsrsConfiguration(#[source] regs::Error),

    /// Failed to set supported CPUs.
    #[error("Failed to set supported CPUs")]
    SetSupportedCpusFailed(#[source] HypervisorCpuError),

    /// Cannot set the local interruption due to bad configuration.
    #[error("Cannot set the local interruption due to bad configuration")]
    LocalIntConfiguration(#[source] HypervisorCpuError),

    /// Error setting up SMBIOS table
    #[error("Error setting up SMBIOS table")]
    SmbiosSetup(#[source] smbios::Error),

    /// Error getting supported CPUID through the hypervisor (kvm/mshv) API
    #[error("Error getting supported CPUID through the hypervisor API")]
    CpuidGetSupported(#[source] HypervisorError),

    /// The source and destination CPUID are not compatible
    #[error(
        "Detected incompatible CPUID entries, see the error log for details"
    )]
    CpuidCheckCompatibility,

    /// Error checking if CPUID is compatible with profile
    #[error(
        "The selected CPU profile cannot be utilized because the host's CPUID entries are not compatible with the profile"
    )]
    CpuProfileCpuidIncompatibility,

    /// Error when trying to apply a CPU profile because a necessary CPUID entry
    /// was not found
    #[error(
        "The selected CPU profile cannot be utilized because a necessary CPUID entry was not found"
    )]
    MissingExpectedCpuidEntry(#[source] MissingCpuidEntriesError),

    /// Error when trying to apply a CPU profile because a necessary MSR was not
    /// found.
    ///
    /// We encourage functions returning this variant to log all missing MSRs
    /// for debugging purposes.
    #[error(
        "The selected CPU profile cannot be utilized because a necessary MSR was not found"
    )]
    CpuProfileMissingMsr,

    /// Error checking if the host's feature MSRs are compatible with the CPU
    /// Profile
    #[error(
        "The selected CPU profile cannot be utilized because its IA32_ARCH_CAPABILITIES value {profile:#x} is not compatible with the host value {host:#x}"
    )]
    CpuProfileMsrIncompatibility { profile: u64, host: u64 },

    /// Error when trying to apply a CPU profile because the MSR index list
    /// could not be obtained
    #[error(
        "The selected CPU profile could not be utilized: failed to obtain MSR index list"
    )]
    CpuProfileMsrIndexList(#[source] HypervisorError),

    /// Error when trying to apply a CPU profile because the feature MSRs could
    /// not be obtained from the hypervisor.
    #[error(
        "The selected CPU profile could not be utilized: failed to obtain feature MSRs"
    )]
    CpuProfileFeatureMsrs(#[source] HypervisorError),

    #[error("Custom CPU profiles are not supported by {0}")]
    CpuProfileUnsupportedHypervisor(hypervisor::HypervisorType),

    // Error writing EBDA address
    #[error("Error writing EBDA address")]
    EbdaSetup(#[source] vm_memory::GuestMemoryError),

    // Error getting CPU TSC frequency
    #[error("Error getting CPU TSC frequency")]
    GetTscFrequency(#[source] HypervisorCpuError),

    /// Failed to configure E820 map for bzImage
    #[error("Failed to configure E820 map for bzImage")]
    E820Configuration,
}

pub fn get_x2apic_id(
    cpu_id: u32,
    topology: Option<(u16, u16, u16, u16)>,
) -> u32 {
    if let Some(t) = topology {
        let thread_mask_width = u16::BITS - (t.0 - 1).leading_zeros();
        let core_mask_width = u16::BITS - (t.1 - 1).leading_zeros();
        let die_mask_width = u16::BITS - (t.2 - 1).leading_zeros();

        let thread_id = cpu_id % (t.0 as u32);
        let core_id = cpu_id / (t.0 as u32) % (t.1 as u32);
        let die_id = cpu_id / ((t.0 * t.1) as u32) % (t.2 as u32);
        let socket_id = cpu_id / ((t.0 * t.1 * t.2) as u32);

        return thread_id
            | (core_id << thread_mask_width)
            | (die_id << (thread_mask_width + core_mask_width))
            | (socket_id
                << (thread_mask_width + core_mask_width + die_mask_width));
    }

    cpu_id
}

pub fn get_max_x2apic_id(topology: (u16, u16, u16, u16)) -> u32 {
    get_x2apic_id(
        (topology.0 as u32
            * topology.1 as u32
            * topology.2 as u32
            * topology.3 as u32)
            - 1,
        Some(topology),
    )
}

#[derive(
    Copy, Clone, Debug, PartialEq, Eq, serde::Deserialize, serde::Serialize,
)]
pub enum CpuidReg {
    EAX,
    EBX,
    ECX,
    EDX,
}

pub struct CpuidPatch {
    pub function: u32,
    pub index: u32,
    pub flags_bit: Option<u8>,
    pub eax_bit: Option<u8>,
    pub ebx_bit: Option<u8>,
    pub ecx_bit: Option<u8>,
    pub edx_bit: Option<u8>,
}

impl CpuidPatch {
    pub fn get_cpuid_reg(
        cpuid: &[CpuIdEntry],
        function: u32,
        index: Option<u32>,
        reg: CpuidReg,
    ) -> Option<u32> {
        for entry in cpuid.iter() {
            if entry.function == function
                && (index.is_none() || index.unwrap() == entry.index)
            {
                return match reg {
                    CpuidReg::EAX => Some(entry.eax),
                    CpuidReg::EBX => Some(entry.ebx),
                    CpuidReg::ECX => Some(entry.ecx),
                    CpuidReg::EDX => Some(entry.edx),
                };
            }
        }

        None
    }

    pub fn set_cpuid_reg(
        cpuid: &mut Vec<CpuIdEntry>,
        function: u32,
        index: Option<u32>,
        reg: CpuidReg,
        value: u32,
    ) {
        let mut entry_found = false;
        for entry in cpuid.iter_mut() {
            if entry.function == function
                && (index.is_none() || index.unwrap() == entry.index)
            {
                entry_found = true;
                match reg {
                    CpuidReg::EAX => {
                        entry.eax = value;
                    }
                    CpuidReg::EBX => {
                        entry.ebx = value;
                    }
                    CpuidReg::ECX => {
                        entry.ecx = value;
                    }
                    CpuidReg::EDX => {
                        entry.edx = value;
                    }
                }
            }
        }

        if entry_found {
            return;
        }

        // Entry not found, so let's add it.
        if let Some(index) = index {
            let mut entry = CpuIdEntry {
                function,
                index,
                flags: CPUID_FLAG_VALID_INDEX,
                ..Default::default()
            };
            match reg {
                CpuidReg::EAX => {
                    entry.eax = value;
                }
                CpuidReg::EBX => {
                    entry.ebx = value;
                }
                CpuidReg::ECX => {
                    entry.ecx = value;
                }
                CpuidReg::EDX => {
                    entry.edx = value;
                }
            }

            cpuid.push(entry);
        }
    }

    pub fn patch_cpuid(cpuid: &mut [CpuIdEntry], patches: &[CpuidPatch]) {
        for entry in cpuid {
            for patch in patches.iter() {
                if entry.function == patch.function
                    && entry.index == patch.index
                {
                    if let Some(flags_bit) = patch.flags_bit {
                        entry.flags |= 1 << flags_bit;
                    }
                    if let Some(eax_bit) = patch.eax_bit {
                        entry.eax |= 1 << eax_bit;
                    }
                    if let Some(ebx_bit) = patch.ebx_bit {
                        entry.ebx |= 1 << ebx_bit;
                    }
                    if let Some(ecx_bit) = patch.ecx_bit {
                        entry.ecx |= 1 << ecx_bit;
                    }
                    if let Some(edx_bit) = patch.edx_bit {
                        entry.edx |= 1 << edx_bit;
                    }
                }
            }
        }
    }

    pub fn is_feature_enabled(
        cpuid: &[CpuIdEntry],
        function: u32,
        index: u32,
        reg: CpuidReg,
        feature_bit: usize,
    ) -> bool {
        let mask = 1 << feature_bit;

        for entry in cpuid {
            if entry.function == function && entry.index == index {
                let reg_val = match reg {
                    CpuidReg::EAX => entry.eax,
                    CpuidReg::EBX => entry.ebx,
                    CpuidReg::ECX => entry.ecx,
                    CpuidReg::EDX => entry.edx,
                };

                return (reg_val & mask) == mask;
            }
        }

        false
    }
}

/// Replaces all four registers of a CPUID leaf and subleaf.
#[derive(
    Copy, Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize,
)]
pub struct CpuidOverride {
    #[serde(
        serialize_with = "serialize_u32_hex",
        deserialize_with = "deserialize_u32_hex"
    )]
    pub leaf: u32,
    #[serde(
        serialize_with = "serialize_u32_hex",
        deserialize_with = "deserialize_u32_hex"
    )]
    pub subleaf: u32,
    #[serde(
        serialize_with = "serialize_u32_hex",
        deserialize_with = "deserialize_u32_hex"
    )]
    pub eax: u32,
    #[serde(
        serialize_with = "serialize_u32_hex",
        deserialize_with = "deserialize_u32_hex"
    )]
    pub ebx: u32,
    #[serde(
        serialize_with = "serialize_u32_hex",
        deserialize_with = "deserialize_u32_hex"
    )]
    pub ecx: u32,
    #[serde(
        serialize_with = "serialize_u32_hex",
        deserialize_with = "deserialize_u32_hex"
    )]
    pub edx: u32,
}

fn apply_cpuid_overrides(
    cpuid: &mut Vec<CpuIdEntry>,
    overrides: &[CpuidOverride],
) {
    for over in overrides {
        let mut found = false;
        for entry in cpuid.iter_mut() {
            if entry.function == over.leaf && entry.index == over.subleaf {
                entry.eax = over.eax;
                entry.ebx = over.ebx;
                entry.ecx = over.ecx;
                entry.edx = over.edx;
                found = true;
            }
        }

        if !found {
            cpuid.push(CpuIdEntry {
                function: over.leaf,
                index: over.subleaf,
                flags: CPUID_FLAG_VALID_INDEX,
                eax: over.eax,
                ebx: over.ebx,
                ecx: over.ecx,
                edx: over.edx,
            });
        }
    }
}

#[derive(Debug)]
enum CpuidCompatibleCheck {
    BitwiseSubset, // bitwise subset
    Equal,         // equal in value
    NumNotGreater, // smaller or equal as a number
}

pub struct CpuidFeatureEntry {
    function: u32,
    index: u32,
    feature_reg: CpuidReg,
    compatible_check: CpuidCompatibleCheck,
}

impl CpuidFeatureEntry {
    fn checked_feature_entry_list() -> Vec<CpuidFeatureEntry> {
        vec![
            // The following list includes all hardware features bits from
            // the CPUID Wiki Page: https://en.wikipedia.org/wiki/CPUID
            // Leaf 0x1, ECX/EDX, feature bits
            CpuidFeatureEntry {
                function: 1,
                index: 0,
                feature_reg: CpuidReg::ECX,
                compatible_check: CpuidCompatibleCheck::BitwiseSubset,
            },
            CpuidFeatureEntry {
                function: 1,
                index: 0,
                feature_reg: CpuidReg::EDX,
                compatible_check: CpuidCompatibleCheck::BitwiseSubset,
            },
            // Leaf 0x7, EAX/EBX/ECX/EDX, extended features
            CpuidFeatureEntry {
                function: 7,
                index: 0,
                feature_reg: CpuidReg::EAX,
                compatible_check: CpuidCompatibleCheck::NumNotGreater,
            },
            CpuidFeatureEntry {
                function: 7,
                index: 0,
                feature_reg: CpuidReg::EBX,
                compatible_check: CpuidCompatibleCheck::BitwiseSubset,
            },
            CpuidFeatureEntry {
                function: 7,
                index: 0,
                feature_reg: CpuidReg::ECX,
                compatible_check: CpuidCompatibleCheck::BitwiseSubset,
            },
            CpuidFeatureEntry {
                function: 7,
                index: 0,
                feature_reg: CpuidReg::EDX,
                compatible_check: CpuidCompatibleCheck::BitwiseSubset,
            },
            // Leaf 0x7 subleaf 0x1, EAX, extended features
            CpuidFeatureEntry {
                function: 7,
                index: 1,
                feature_reg: CpuidReg::EAX,
                compatible_check: CpuidCompatibleCheck::BitwiseSubset,
            },
            CpuidFeatureEntry {
                function: 7,
                index: 1,
                feature_reg: CpuidReg::ECX,
                compatible_check: CpuidCompatibleCheck::BitwiseSubset,
            },
            CpuidFeatureEntry {
                function: 7,
                index: 1,
                feature_reg: CpuidReg::EDX,
                compatible_check: CpuidCompatibleCheck::BitwiseSubset,
            },
            CpuidFeatureEntry {
                function: 7,
                index: 2,
                feature_reg: CpuidReg::EDX,
                compatible_check: CpuidCompatibleCheck::BitwiseSubset,
            },
            CpuidFeatureEntry {
                function: 0xd,
                index: 0,
                feature_reg: CpuidReg::EAX,
                compatible_check: CpuidCompatibleCheck::BitwiseSubset,
            },
            CpuidFeatureEntry {
                function: 0xd,
                index: 0,
                feature_reg: CpuidReg::EDX,
                compatible_check: CpuidCompatibleCheck::BitwiseSubset,
            },
            CpuidFeatureEntry {
                function: 0xd,
                index: 1,
                feature_reg: CpuidReg::EAX,
                compatible_check: CpuidCompatibleCheck::BitwiseSubset,
            },
            CpuidFeatureEntry {
                function: 0xd,
                index: 1,
                feature_reg: CpuidReg::ECX,
                compatible_check: CpuidCompatibleCheck::BitwiseSubset,
            },
            CpuidFeatureEntry {
                function: 0xd,
                index: 1,
                feature_reg: CpuidReg::EDX,
                compatible_check: CpuidCompatibleCheck::BitwiseSubset,
            },
            CpuidFeatureEntry {
                function: 0x1d,
                index: 0,
                feature_reg: CpuidReg::EAX,
                compatible_check: CpuidCompatibleCheck::NumNotGreater,
            },
            CpuidFeatureEntry {
                function: 0x1e,
                index: 0,
                feature_reg: CpuidReg::EAX,
                compatible_check: CpuidCompatibleCheck::NumNotGreater,
            },
            CpuidFeatureEntry {
                function: 0x1e,
                index: 1,
                feature_reg: CpuidReg::EAX,
                compatible_check: CpuidCompatibleCheck::BitwiseSubset,
            },
            // Leaf 0x24, EBX, AVX10 version in EBX[7:0]. EBX[18:16] is
            // always 111b when AVX10 is supported.
            CpuidFeatureEntry {
                function: 0x24,
                index: 0,
                feature_reg: CpuidReg::EBX,
                compatible_check: CpuidCompatibleCheck::NumNotGreater,
            },
            // Leaf 0x8000_0001, ECX/EDX, CPUID features bits
            CpuidFeatureEntry {
                function: 0x8000_0001,
                index: 0,
                feature_reg: CpuidReg::ECX,
                compatible_check: CpuidCompatibleCheck::BitwiseSubset,
            },
            CpuidFeatureEntry {
                function: 0x8000_0001,
                index: 0,
                feature_reg: CpuidReg::EDX,
                compatible_check: CpuidCompatibleCheck::BitwiseSubset,
            },
            CpuidFeatureEntry {
                function: 0x8000_0008,
                index: 0,
                feature_reg: CpuidReg::EBX,
                compatible_check: CpuidCompatibleCheck::BitwiseSubset,
            },
            CpuidFeatureEntry {
                function: EXTENDED_FEATURE_IDENTIFICATION2_LEAF,
                index: 0,
                feature_reg: CpuidReg::ECX,
                compatible_check: CpuidCompatibleCheck::BitwiseSubset,
            },
            CpuidFeatureEntry {
                function: SVM_FEATURES_LEAF,
                index: 0,
                feature_reg: CpuidReg::EDX,
                compatible_check: CpuidCompatibleCheck::BitwiseSubset,
            },
            // KVM CPUID bits: https://www.kernel.org/doc/html/latest/virt/kvm/x86/cpuid.html
            // Leaf 0x4000_0000, EAX/EBX/ECX/EDX, KVM CPUID SIGNATURE
            CpuidFeatureEntry {
                function: 0x4000_0000,
                index: 0,
                feature_reg: CpuidReg::EAX,
                compatible_check: CpuidCompatibleCheck::NumNotGreater,
            },
            CpuidFeatureEntry {
                function: 0x4000_0000,
                index: 0,
                feature_reg: CpuidReg::EBX,
                compatible_check: CpuidCompatibleCheck::Equal,
            },
            CpuidFeatureEntry {
                function: 0x4000_0000,
                index: 0,
                feature_reg: CpuidReg::ECX,
                compatible_check: CpuidCompatibleCheck::Equal,
            },
            CpuidFeatureEntry {
                function: 0x4000_0000,
                index: 0,
                feature_reg: CpuidReg::EDX,
                compatible_check: CpuidCompatibleCheck::Equal,
            },
            // Leaf 0x4000_0001, EAX/EBX/ECX/EDX, KVM CPUID features
            CpuidFeatureEntry {
                function: 0x4000_0001,
                index: 0,
                feature_reg: CpuidReg::EAX,
                compatible_check: CpuidCompatibleCheck::BitwiseSubset,
            },
            CpuidFeatureEntry {
                function: 0x4000_0001,
                index: 0,
                feature_reg: CpuidReg::EBX,
                compatible_check: CpuidCompatibleCheck::BitwiseSubset,
            },
            CpuidFeatureEntry {
                function: 0x4000_0001,
                index: 0,
                feature_reg: CpuidReg::ECX,
                compatible_check: CpuidCompatibleCheck::BitwiseSubset,
            },
            CpuidFeatureEntry {
                function: 0x4000_0001,
                index: 0,
                feature_reg: CpuidReg::EDX,
                compatible_check: CpuidCompatibleCheck::BitwiseSubset,
            },
        ]
    }

    fn get_features_from_cpuid(
        cpuid: &[CpuIdEntry],
        feature_entry_list: &[CpuidFeatureEntry],
    ) -> Vec<u32> {
        let mut features = vec![0; feature_entry_list.len()];
        for (i, feature_entry) in feature_entry_list.iter().enumerate() {
            for cpuid_entry in cpuid {
                if cpuid_entry.function == feature_entry.function
                    && cpuid_entry.index == feature_entry.index
                {
                    match feature_entry.feature_reg {
                        CpuidReg::EAX => {
                            features[i] = cpuid_entry.eax;
                        }
                        CpuidReg::EBX => {
                            features[i] = cpuid_entry.ebx;
                        }
                        CpuidReg::ECX => {
                            features[i] = cpuid_entry.ecx;
                        }
                        CpuidReg::EDX => {
                            features[i] = cpuid_entry.edx;
                        }
                    }

                    break;
                }
            }
        }

        features
    }

    /// The function returns `Error` (a.k.a. "incompatible"), when the CPUID
    /// features from `src_vm_cpuid` is not a subset of those of the
    /// `dest_vm_cpuid`.
    pub fn check_cpuid_compatibility(
        src_vm_cpuid: &[CpuIdEntry],
        dest_vm_cpuid: &[CpuIdEntry],
        nested: bool,
    ) -> Result<(), Error> {
        Self::check_cpuid_compatibility_with_descriptions(
            src_vm_cpuid,
            "source VM",
            dest_vm_cpuid,
            "destination VM",
            nested,
        )
    }

    fn extended_feature_identification2_eax_compatible(
        src_vm_cpuid: &[CpuIdEntry],
        src_description: &str,
        dest_vm_cpuid: &[CpuIdEntry],
        dest_description: &str,
    ) -> bool {
        // Defeatures need a superset check
        const FS_GS_BASE_WRITE_NOT_SERIALIZING_MASK: u32 = 1 << 1;
        const NO_SMM_CTL_MSR: u32 = 1 << 9;
        const SUPERSET_EQ_MASK: u32 =
            FS_GS_BASE_WRITE_NOT_SERIALIZING_MASK | NO_SMM_CTL_MSR;

        // The following require equality checks
        const NULL_SELECT_CLEARS_BASE: u32 = 1 << 6;
        const OPCODE_RECLAIM: u32 = 1 << 16;
        // For now we apply caution and also require equality for the currently
        // reserved bits
        const RESERVED_MASK: u32 = (1 << 4) | (1 << 25) | (1 << 26);
        const EQ_MASK: u32 =
            NULL_SELECT_CLEARS_BASE | OPCODE_RECLAIM | RESERVED_MASK;

        // These should be ignored
        const L2_TLB_SIZE_X32: u32 = 1 << 14;

        const SUBSET_EQ_MASK: u32 =
            !(SUPERSET_EQ_MASK | EQ_MASK | L2_TLB_SIZE_X32);

        let find_value = |entry: &CpuIdEntry| {
            (entry.function == EXTENDED_FEATURE_IDENTIFICATION2_LEAF
                && entry.index == 0)
                .then_some(entry.eax)
        };
        let src_vm_value =
            src_vm_cpuid.iter().find_map(find_value).unwrap_or(0);
        let dest_vm_value =
            dest_vm_cpuid.iter().find_map(find_value).unwrap_or(0);
        let mut compatible = true;

        let log_error = |check: &str,
                         src_val: u32,
                         dest_val: u32,
                         mask: u32| {
            error!(
                "Detected incompatible CPUID entry: leaf={EXTENDED_FEATURE_IDENTIFICATION2_LEAF:#04x} (subleaf=0), register=EAX, check_mask={mask:#04x} \
                    compatible_check='{check}', {src_description} masked_feature='{src_val:#04x}', {dest_description} masked_feature='{dest_val:#04x}'.",
            );
        };

        // Equality check
        {
            let src_value = src_vm_value & EQ_MASK;
            let dest_value = dest_vm_value & EQ_MASK;
            if src_value != dest_value {
                compatible = false;
                log_error("equality", src_value, dest_value, EQ_MASK);
            }
        }
        // Superset check
        {
            let src_value = src_vm_value & SUPERSET_EQ_MASK;
            let dest_value = dest_vm_value & SUPERSET_EQ_MASK;
            let different_bits = src_value ^ dest_value;
            let only_in_dest = dest_value & different_bits;
            if only_in_dest != 0 {
                compatible = false;
                log_error("superset", src_value, dest_value, SUPERSET_EQ_MASK);
            }
        }
        // Subset check
        {
            let src_value = src_vm_value & SUBSET_EQ_MASK;
            let dest_value = dest_vm_value & SUBSET_EQ_MASK;
            let different_bits = src_value ^ dest_value;
            let only_in_src = src_value & different_bits;
            if only_in_src != 0 {
                compatible = false;
                log_error("subset", src_value, dest_value, SUBSET_EQ_MASK);
            }
        }
        compatible
    }

    /// Similar to `check_cpuid_compatibility`, but with the possibility to
    /// change the description of the source and destination for logging
    /// purposes.
    fn check_cpuid_compatibility_with_descriptions(
        src_vm_cpuid: &[CpuIdEntry],
        src_description: &str,
        dest_vm_cpuid: &[CpuIdEntry],
        dest_description: &str,
        nested: bool,
    ) -> Result<(), Error> {
        let feature_entry_list = &Self::checked_feature_entry_list();
        let src_vm_features =
            Self::get_features_from_cpuid(src_vm_cpuid, feature_entry_list);
        let dest_vm_features =
            Self::get_features_from_cpuid(dest_vm_cpuid, feature_entry_list);

        // Loop on feature bit and check if the 'source vm' feature is a subset
        // of those of the 'destination vm' feature
        let mut compatible = true;
        for (i, (src_vm_feature, dest_vm_feature)) in src_vm_features
            .iter()
            .zip(dest_vm_features.iter())
            .enumerate()
        {
            let entry = &feature_entry_list[i];

            if entry.function == SVM_FEATURES_LEAF && (!nested) {
                // This leaf is only relevant in the case of nested
                // virtualization
                continue;
            }

            let entry_compatible = match entry.compatible_check {
                CpuidCompatibleCheck::BitwiseSubset => {
                    let mut different_feature_bits =
                        src_vm_feature ^ dest_vm_feature;

                    if entry.function == 0x8000_0008
                        && entry.index == 0
                        && entry.feature_reg == CpuidReg::EBX
                    {
                        // Ignore obsolete defeature bit
                        different_feature_bits &=
                            !(1 << EFER_LMSLE_UNSUPPORTED_BIT);
                    }
                    if entry.function == 7
                        && entry.index == 0
                        && entry.feature_reg == CpuidReg::EBX
                    {
                        // The hardware decides about these, not CPUID
                        different_feature_bits &= !X87_DEFEATURES_EBX_MASK;
                    }
                    let src_vm_feature_bits_only =
                        different_feature_bits & src_vm_feature;
                    src_vm_feature_bits_only == 0
                }
                CpuidCompatibleCheck::Equal => {
                    src_vm_feature == dest_vm_feature
                }
                CpuidCompatibleCheck::NumNotGreater => {
                    src_vm_feature <= dest_vm_feature
                }
            };
            if !entry_compatible {
                error!(
                    "Detected incompatible CPUID entry: leaf={:#04x} (subleaf={:#04x}), register='{:?}', \
                    compatible_check='{:?}', {src_description} feature='{:#04x}', {dest_description} feature='{:#04x}'.",
                    entry.function,
                    entry.index,
                    entry.feature_reg,
                    entry.compatible_check,
                    src_vm_feature,
                    dest_vm_feature
                );

                compatible = false;
            }
        }

        compatible &= Self::extended_feature_identification2_eax_compatible(
            src_vm_cpuid,
            src_description,
            dest_vm_cpuid,
            dest_description,
        );

        if compatible {
            info!("No CPU incompatibility detected.");
            Ok(())
        } else {
            Err(Error::CpuidCheckCompatibility)
        }
    }
}

/// Generate the CPUID entries intended for every vCPU.
///
/// ## CPU profiles
///
/// This function applies `cpu_profile` and returns compatible CPUID entries if
/// possible. Passing `None` uses the host profile.
///
/// An error is returned when the CPUID entries obtained from the hypervisor do
/// not satisfy the requirements to apply the selected CPU profile.
///
/// Overrides are applied after the selected CPU profile and common updates.
pub fn generate_common_cpuid(
    hypervisor: &dyn hypervisor::Hypervisor,
    config: &CpuidConfig,
    cpu_profile: Option<&CpuProfile>,
) -> super::Result<Vec<CpuIdEntry>> {
    if x86_64::__cpuid(1).ecx & (1 << HYPERVISOR_ECX_BIT)
        == 1 << HYPERVISOR_ECX_BIT
    {
        let hypervisor_cpuid = x86_64::__cpuid(0x4000_0000);

        let mut identifier: [u8; 12] = [0; 12];
        identifier[0..4]
            .copy_from_slice(&hypervisor_cpuid.ebx.to_le_bytes()[..]);
        identifier[4..8]
            .copy_from_slice(&hypervisor_cpuid.ecx.to_le_bytes()[..]);
        identifier[8..12]
            .copy_from_slice(&hypervisor_cpuid.edx.to_le_bytes()[..]);

        info!(
            "Running under nested virtualisation. Hypervisor string: {}",
            String::from_utf8_lossy(&identifier)
        );
    }

    info!(
        "Generating guest CPUID with physical address size: {}",
        config.phys_bits
    );

    let is_non_host_profile = cpu_profile.is_some();
    if is_non_host_profile {
        cpu_profile::check_cpu_profile_support(hypervisor.hypervisor_type())?;
    }

    // Supported CPUID
    let mut cpuid = hypervisor
        .get_supported_cpuid()
        .map_err(Error::CpuidGetSupported)?;

    // Copy CPU identification string
    for i in 0x8000_0002..=0x8000_0004 {
        cpuid.retain(|c| c.function != i);
        let leaf = x86_64::__cpuid(i);
        cpuid.push(CpuIdEntry {
            function: i,
            eax: leaf.eax,
            ebx: leaf.ebx,
            ecx: leaf.ecx,
            edx: leaf.edx,
            ..Default::default()
        });
    }

    let cpuid_profile = if let Some(cpu_profile) = cpu_profile {
        let cpuid_profile = cpu_profile
            .adjust_cpuid(
                cpuid.clone(),
                config.amx,
                hypervisor.get_cpu_vendor(),
            )
            .map_err(Error::MissingExpectedCpuidEntry)?;

        required_common_cpuid_updates(
            cpuid_profile,
            config,
            #[cfg(feature = "kvm")]
            hypervisor.hypervisor_type(),
        )
    } else {
        Vec::new()
    };

    let cpuid_host = required_common_cpuid_updates(
        cpuid,
        config,
        #[cfg(feature = "kvm")]
        hypervisor.hypervisor_type(),
    );

    // If we want to apply a CPU profile we need to check that it remains
    // compatible with `cpuid_host`
    let mut cpuid = if is_non_host_profile {
        CpuidFeatureEntry::check_cpuid_compatibility_with_descriptions(
            &cpuid_profile,
            "CPU Profile",
            &cpuid_host,
            "Host VM",
            config.nested,
        )
        .map_err(|_| Error::CpuProfileCpuidIncompatibility)?;
        cpuid_profile
    } else {
        cpuid_host
    };

    apply_cpuid_overrides(&mut cpuid, &config.cpuid_overrides);
    Ok(cpuid)
}

/// Generates the MSR related updates that are required in order to be
/// compatible with the given CPU profile (if any).
///
/// An error is returned if any MSR required by the given CPU profile is not
/// reported by the hypervisor. If the `kvm_hyperv` parameter is `false` then
/// Hyper-V related MSRs are exempt from this check.
///
/// If nested is `false` then feature MSRs describing virtualization
/// capabilities will not be considered part of the CPU profile.
///
/// ## Feature MSRs compatibility
///
/// The hypervisor is expected to reject setting feature MSRs that are
/// incompatible with the host. This is why this function does **NOT perform
/// such compatibility checks** itself.
///
/// The one and only exception to this rule is the IA32_ARCH_CAPABILITIES MSR.
/// This function will check that the host is compatible with the CPU profile's
/// value for that  MSR when present as KVM permits setting it regardless
/// of what the host actually supports.
pub fn generate_required_msr_updates(
    hypervisor: &dyn hypervisor::Hypervisor,
    cpu_profile: Option<&CpuProfile>,
    kvm_hyperv: bool,
    nested: bool,
) -> super::Result<Option<VcpuMsrConfigUpdate>> {
    let Some(cpu_profile) = cpu_profile else {
        return Ok(None);
    };

    cpu_profile::check_cpu_profile_support(hypervisor.hypervisor_type())?;

    let host_supported_msrs = hypervisor
        .get_msr_index_list()
        .map_err(Error::CpuProfileMsrIndexList)?;

    let host_feature_msrs = hypervisor
        .get_feature_msrs()
        .map_err(Error::CpuProfileFeatureMsrs)?;

    let required_updates = cpu_profile.required_msr_updates(
        &host_feature_msrs,
        &host_supported_msrs,
        kvm_hyperv,
        nested,
    )?;

    // If IA32_ARCH_CAPABILITIES is present then we need to check for
    // compatibility. This MSR is only available on Intel CPUs as of now,
    // but we do not check for vendor equality here.
    //
    // TODO: Consider adding a CPU vendor equality requirement to
    // `check_cpuid_compatibility` even though it is extremely unlikely that
    // CPUs from different vendors will pass the existing checks.
    let host_cpuid = hypervisor
        .get_supported_cpuid()
        .map_err(Error::CpuidGetSupported)?;
    let host_has_rtm = CpuidPatch::is_feature_enabled(
        &host_cpuid,
        7,
        0,
        CpuidReg::EBX,
        RTM_EBX_BIT.into(),
    );
    arch_capabilities_checks::valid_required_arch_capabilities_update(
        &required_updates,
        &host_feature_msrs,
        host_has_rtm,
    )?;
    Ok(Some(required_updates))
}

/// Apply updates to common CPUID (not vCPU specific) that are necessary
/// regardless of the chosen CPU profile.
fn required_common_cpuid_updates(
    mut cpuid: Vec<CpuIdEntry>,
    config: &CpuidConfig,
    #[cfg(feature = "kvm")] hypervisor_type: hypervisor::HypervisorType,
) -> Vec<CpuIdEntry> {
    #[allow(unused_mut)]
    let mut cpuid_patches = vec![
        // Patch hypervisor bit
        CpuidPatch {
            function: 1,
            index: 0,
            flags_bit: None,
            eax_bit: None,
            ebx_bit: None,
            ecx_bit: Some(HYPERVISOR_ECX_BIT),
            edx_bit: None,
        },
        // Enable MTRR feature
        CpuidPatch {
            function: 1,
            index: 0,
            flags_bit: None,
            eax_bit: None,
            ebx_bit: None,
            ecx_bit: None,
            edx_bit: Some(MTRR_EDX_BIT),
        },
    ];

    #[cfg(feature = "kvm")]
    if matches!(hypervisor_type, hypervisor::HypervisorType::Kvm) {
        // Patch tsc deadline timer bit
        cpuid_patches.push(CpuidPatch {
            function: 1,
            index: 0,
            flags_bit: None,
            eax_bit: None,
            ebx_bit: None,
            ecx_bit: Some(TSC_DEADLINE_TIMER_ECX_BIT),
            edx_bit: None,
        });
    }

    CpuidPatch::patch_cpuid(&mut cpuid, &cpuid_patches);

    // Update some existing CPUID
    for entry in cpuid.iter_mut() {
        match entry.function {
            // Clear AMX related bits if the AMX feature is not enabled
            0x7 if !config.amx => {
                if entry.index == 0 {
                    entry.edx &=
                        !((1 << AMX_BF16) | (1 << AMX_TILE) | (1 << AMX_INT8));
                }
                if entry.index == 1 {
                    entry.eax &= !(1 << AMX_FP16);
                    entry.edx &= !(1 << AMX_COMPLEX);
                }
            }
            // Tile Information (purely AMX related).
            0x1d if !config.amx => {
                entry.eax = 0;
                entry.ebx = 0;
                entry.ecx = 0;
                entry.edx = 0;
            }
            // TMUL information (purely AMX related)
            0x1e if !config.amx => {
                entry.eax = 0;
                entry.ebx = 0;
                entry.ecx = 0;
                entry.edx = 0;
            }

            // Copy host L1 cache details if not populated by KVM
            0x8000_0005
                if entry.eax == 0
                    && entry.ebx == 0
                    && entry.ecx == 0
                    && entry.edx == 0
                    && x86_64::__cpuid(0x8000_0000).eax >= 0x8000_0005 =>
            {
                let leaf = x86_64::__cpuid(0x8000_0005);
                entry.eax = leaf.eax;
                entry.ebx = leaf.ebx;
                entry.ecx = leaf.ecx;
                entry.edx = leaf.edx;
            }
            // Copy host L2 cache details if not populated by KVM
            0x8000_0006
                if entry.eax == 0
                    && entry.ebx == 0
                    && entry.ecx == 0
                    && entry.edx == 0
                    && x86_64::__cpuid(0x8000_0000).eax >= 0x8000_0006 =>
            {
                let leaf = x86_64::__cpuid(0x8000_0006);
                entry.eax = leaf.eax;
                entry.ebx = leaf.ebx;
                entry.ecx = leaf.ecx;
                entry.edx = leaf.edx;
            }
            // Set CPU physical bits and guest physical bits
            0x8000_0008 => {
                entry.eax = (entry.eax & 0xff00_ff00)
                    | (config.phys_bits as u32 & 0xff)
                    | ((config.phys_bits as u32 & 0xff) << 16);
            }
            0x4000_0001 => {
                // Enable KVM_FEATURE_MSI_EXT_DEST_ID. This allows the guest to
                // target device interrupts to cpus with APIC
                // IDs > 254 without interrupt remapping.
                entry.eax |= 1 << KVM_FEATURE_MSI_EXT_DEST_ID;

                // Advertise that every vCPU owns a dedicated host CPU
                if config.kvm_hint_realtime {
                    entry.edx |= 1 << KVM_HINTS_REALTIME;
                }
            }
            _ => {}
        }
    }

    if config.kvm_hyperv {
        // Remove conflicting entries
        cpuid.retain(|c| c.function != 0x4000_0000);
        cpuid.retain(|c| c.function != 0x4000_0001);
        // See "Hypervisor Top Level Functional Specification" for details
        // Compliance with "Hv#1" requires leaves up to 0x4000_000a
        cpuid.push(CpuIdEntry {
            function: 0x40000000,
            eax: 0x4000000a, // Maximum cpuid leaf
            ebx: 0x756e694c, // "Linu"
            ecx: 0x564b2078, // "x KV"
            edx: 0x7648204d, // "M Hv"
            ..Default::default()
        });
        cpuid.push(CpuIdEntry {
            function: 0x40000001,
            eax: 0x31237648, // "Hv#1"
            ..Default::default()
        });
        cpuid.push(CpuIdEntry {
            function: 0x40000002,
            eax: 0x3839,  // "Build number"
            ebx: 0xa0000, // "Version"
            ..Default::default()
        });
        cpuid.push(CpuIdEntry {
            function: 0x4000_0003,
            eax: (1 << 0) // AccessVpRunTimeReg
                   | (1 << 1) // AccessPartitionReferenceCounter
                   | (1 << 2) // AccessSynicRegs
                   | (1 << 3) // AccessSyntheticTimerRegs
                   | (1 << 4) // AccessIntrCtrlRegs (APIC access MSRs / VP Assist EOI)
                   | (1 << 5) // AccessHypercallMsrs
                   | (1 << 6) // AccessVpIndex
                   | (1 << 9) // AccessPartitionReferenceTsc
                   | (1 << 11), // AccessFrequencyMsrs (TSC/APIC frequency MSRs)
            edx: (1 << 3) // CPU dynamic partitioning
                   | (1 << 4) // FastHypercall (XMM register hypercall input)
                   | (1 << 8), // ExtendedGvaRangesForFlushVirtualAddressList
            ..Default::default()
        });
        cpuid.push(CpuIdEntry {
            function: 0x4000_0004,
            // Recommendation hints to Hyper-V-aware guests. Bit semantics per
            // Microsoft Hypervisor Top-Level Functional Specification 7.4.5.
            eax: (1 << 1) // LocalTlbFlushRecommended
                   | (1 << 2) // RemoteTlbFlushRecommended
                   | (1 << 3) // ApicAccessRecommended (VP Assist page MSR EOI/ICR/TPR)
                   | (1 << 5) // RelaxedTimingRecommended
                   | (1 << 9) // DeprecatingAeoiRecommended (keeps APICv on with SynIC)
                   | (1 << 10), /* ClusterIpiRecommended
                                 * (HvCallSendSyntheticClusterIpi) */
            ebx: 0xfff, /* Suggested spinlock retry attempts before trapping
                         * to host */
            ..Default::default()
        });
        for i in 0x4000_0005..=0x4000_000a {
            cpuid.push(CpuIdEntry {
                function: i,
                ..Default::default()
            });
        }
    }

    cpuid
}

#[expect(clippy::too_many_arguments)]
pub fn configure_vcpu(
    vcpu: &dyn hypervisor::Vcpu,
    id: u32,
    boot_setup: Option<(EntryPoint, &GuestMemory)>,
    cpuid: Vec<CpuIdEntry>,
    kvm_hyperv: bool,
    cpu_vendor: CpuVendor,
    topology: (u16, u16, u16, u16),
    nested: bool,
    setup_registers: bool,
) -> super::Result<()> {
    let x2apic_id = get_x2apic_id(id, Some(topology));

    // Per vCPU CPUID changes; common are handled via generate_common_cpuid()
    let mut cpuid = cpuid;
    CpuidPatch::set_cpuid_reg(&mut cpuid, 0xb, None, CpuidReg::EDX, x2apic_id);
    CpuidPatch::set_cpuid_reg(&mut cpuid, 0x1f, None, CpuidReg::EDX, x2apic_id);
    if matches!(cpu_vendor, CpuVendor::AMD) {
        CpuidPatch::set_cpuid_reg(
            &mut cpuid,
            0x8000_001e,
            Some(0),
            CpuidReg::EAX,
            x2apic_id,
        );
    }

    // Set ApicId in cpuid for each vcpu - found in cpuid ebx when eax = 1
    let mut apic_id_patched = false;
    for entry in &mut cpuid {
        if entry.function == 1 {
            entry.ebx &= 0xffffff;
            entry.ebx |= x2apic_id << 24;
            apic_id_patched = true;
            if matches!(cpu_vendor, CpuVendor::Intel) {
                if !nested {
                    // Disable nested virtualization for Intel
                    entry.ecx &= !(1 << VMX_ECX_BIT);
                }
                break;
            }
        }
        if entry.function == 0x8000_0001 {
            if !nested {
                // Disable the nested virtualization for AMD
                entry.ecx &= !(1 << SVM_ECX_BIT);
            }
            break;
        }
    }
    assert!(apic_id_patched);

    update_cpuid_topology(
        &mut cpuid, topology.0, topology.1, topology.2, topology.3, cpu_vendor,
        id,
    );

    // The TSC frequency CPUID leaf should not be included when running with
    // HyperV emulation
    if !kvm_hyperv
        && let Some(tsc_khz) = vcpu.tsc_khz().map_err(Error::GetTscFrequency)?
    {
        // Need to check that the TSC doesn't vary with dynamic frequency
        if x86_64::__cpuid(0x8000_0007).edx & (1u32 << INVARIANT_TSC_EDX_BIT)
            > 0
        {
            CpuidPatch::set_cpuid_reg(
                &mut cpuid,
                0x4000_0000,
                None,
                CpuidReg::EAX,
                0x4000_0010,
            );
            cpuid.retain(|c| c.function != 0x4000_0010);
            cpuid.push(CpuIdEntry {
                function: 0x4000_0010,
                eax: tsc_khz,
                ebx: 1000000, /* LAPIC resolution of 1ns (freq: 1GHz) is
                               * hardcoded in KVM's
                               * APIC_BUS_CYCLE_NS */
                ..Default::default()
            });
        }
    }

    for c in &cpuid {
        debug!("{c}");
    }

    vcpu.set_cpuid2(&cpuid)
        .map_err(Error::SetSupportedCpusFailed)?;

    if kvm_hyperv {
        vcpu.enable_hyperv_synic().unwrap();
    }

    regs::setup_msrs(vcpu).map_err(Error::MsrsConfiguration)?;
    if let Some((kernel_entry_point, guest_memory)) = boot_setup {
        if setup_registers {
            regs::setup_regs(vcpu, kernel_entry_point)
                .map_err(Error::RegsConfiguration)?;

            // CPUs are required (by Intel sdm spec) to boot in x2apic mode if
            // any of the apic IDs is larger than 255.
            // Experimentally, the Linux kernel does not recognize
            // the last vCPU if x2apic is not enabled when there are
            // 256 vCPUs in a flat hierarchy (i.e. max x2apic ID is 255),
            // so we need to enable x2apic in this case as well.
            let enable_x2_apic_mode =
                get_max_x2apic_id(topology) > MAX_SUPPORTED_CPUS_LEGACY;
            regs::setup_sregs(
                &*guest_memory.memory(),
                vcpu,
                enable_x2_apic_mode,
            )
            .map_err(Error::SregsConfiguration)?;
        }
        regs::setup_fpu(vcpu).map_err(Error::FpuConfiguration)?;
    }
    interrupts::set_lint(vcpu).map_err(Error::LocalIntConfiguration)?;
    Ok(())
}

/// Returns a Vec of the valid memory addresses.
///
/// These should be used to configure the GuestMemoryBackend structure for the
/// platform. For x86_64 all addresses are valid from the start of the kernel
/// except a carve out at the end of 32bit address space.
pub fn arch_memory_regions() -> Vec<(GuestAddress, usize, RegionType)> {
    vec![
        // 0 GiB ~ 3GiB: memory before the gap
        (
            GuestAddress(0),
            layout::MEM_32BIT_RESERVED_START.raw_value() as usize,
            RegionType::Ram,
        ),
        // 4 GiB ~ 1012 GiB: memory after the gap
        (
            layout::RAM_64BIT_START,
            layout::AMD_HYPER_TRANSPORT_HOLE_START
                .unchecked_offset_from(layout::RAM_64BIT_START)
                as usize,
            RegionType::Ram,
        ),
        // 1012 GiB ~ 1 TiB: the range the AMD IOMMU reserves
        (
            layout::AMD_HYPER_TRANSPORT_HOLE_START,
            layout::AMD_HYPER_TRANSPORT_HOLE_SIZE as usize,
            RegionType::Reserved,
        ),
        // 1 TiB ~ inf: memory above the reserved range
        (
            layout::AMD_HYPER_TRANSPORT_HOLE_START
                .unchecked_add(layout::AMD_HYPER_TRANSPORT_HOLE_SIZE),
            usize::MAX,
            RegionType::Ram,
        ),
        // 3 GiB ~ 3712 MiB: 32-bit device memory hole
        (
            layout::MEM_32BIT_RESERVED_START,
            layout::MEM_32BIT_DEVICES_SIZE as usize,
            RegionType::SubRegion,
        ),
        // 3712 MiB ~ 3968 MiB: 32-bit reserved memory hole
        (
            layout::MEM_32BIT_RESERVED_START
                .unchecked_add(layout::MEM_32BIT_DEVICES_SIZE),
            (layout::MEM_32BIT_RESERVED_SIZE - layout::MEM_32BIT_DEVICES_SIZE)
                as usize,
            RegionType::Reserved,
        ),
    ]
}

/// Configures the system and should be called once per vm before starting vcpu
/// threads.
///
/// # Arguments
///
/// * `guest_mem` - The memory to be used by the guest.
/// * `cmdline_addr` - Address in `guest_mem` where the kernel command line was
///   loaded.
/// * `cmdline_size` - Size of the kernel command line in bytes including the
///   null terminator.
/// * `num_cpus` - Number of virtual CPUs the guest will have.
#[expect(clippy::too_many_arguments)]
pub fn configure_system<M: GuestMemoryBackend>(
    guest_mem: &M,
    cmdline_addr: GuestAddress,
    cmdline_size: usize,
    initramfs: &Option<InitramfsConfig>,
    _num_cpus: u32,
    setup_header: Option<setup_header>,
    rsdp_addr: Option<GuestAddress>,
    smbios: Option<&SmbiosConfig>,
    topology: Option<(u16, u16, u16, u16)>,
) -> super::Result<()> {
    // Write EBDA address to location where ACPICA expects to find it
    guest_mem
        .write_obj((layout::EBDA_START.0 >> 4) as u16, layout::EBDA_POINTER)
        .map_err(Error::EbdaSetup)?;

    let size =
        smbios::setup_smbios(guest_mem, smbios).map_err(Error::SmbiosSetup)?;

    // Place the MP table after the SMIOS table aligned to 16 bytes
    let offset = layout::SMBIOS_START.unchecked_add(size);
    let offset = GuestAddress((offset.0 + 16) & !0xf);
    mptable::setup_mptable(offset, guest_mem, _num_cpus, topology)
        .map_err(Error::MpTableSetup)?;

    // Check that the RAM is not smaller than the RSDP start address
    if let Some(rsdp_addr) = rsdp_addr
        && rsdp_addr.0 > guest_mem.last_addr().0
    {
        return Err(super::Error::RsdpPastRamEnd);
    }

    match setup_header {
        Some(hdr) => configure_32bit_entry(
            guest_mem,
            cmdline_addr,
            cmdline_size,
            initramfs,
            hdr,
            rsdp_addr,
        ),
        None => configure_pvh(guest_mem, cmdline_addr, initramfs, rsdp_addr),
    }
}

type RamRange = (u64, u64);

/// Returns usable physical memory ranges for the guest
/// These should be used to create e820_RAM memory maps
pub fn generate_ram_ranges<M: GuestMemoryBackend>(
    guest_mem: &M,
) -> super::Result<Vec<RamRange>> {
    // Merge continuous memory regions into one region.
    // Note: memory regions from "GuestMemoryBackend" are sorted and non-zero
    // sized.
    let ram_regions = {
        let mut ram_regions = Vec::new();
        let mut current_start = guest_mem
            .iter()
            .next()
            .map(GuestMemoryRegion::start_addr)
            .expect("GuestMemoryBackend must have one memory region at least")
            .raw_value();
        let mut current_end = current_start;

        for (start, size) in guest_mem
            .iter()
            .map(|m| (m.start_addr().raw_value(), m.len()))
        {
            if current_end == start {
                // This zone is continuous with the previous one.
                current_end += size;
            } else {
                ram_regions.push((current_start, current_end));

                current_start = start;
                current_end = start + size;
            }
        }

        ram_regions.push((current_start, current_end));

        ram_regions
    };

    // Create the memory map entry for memory region before the gap
    let mut ram_ranges = vec![];

    // Generate the first usable physical memory range before the gap. The e820
    // map should only report memory above 1MiB.
    let first_ram_range = {
        let (first_region_start, first_region_end) = ram_regions
            .first()
            .ok_or(super::Error::MemmapTableGeneration)?;
        let high_ram_start = layout::HIGH_RAM_START.raw_value();
        let mem_32bit_reserved_start =
            layout::MEM_32BIT_RESERVED_START.raw_value();

        if !((first_region_start <= &high_ram_start)
            && (first_region_end > &high_ram_start)
            && (first_region_end <= &mem_32bit_reserved_start))
        {
            return Err(super::Error::MemmapFirstRegionLayout {
                start: *first_region_start,
                end: *first_region_end,
            });
        }

        info!(
            "first usable physical memory range, start: 0x{high_ram_start:08x}, end: 0x{first_region_end:08x}"
        );

        (high_ram_start, *first_region_end)
    };
    ram_ranges.push(first_ram_range);

    // Generate additional usable physical memory range after the gap if any.
    for ram_region in ram_regions.iter().skip(1) {
        info!(
            "found usable physical memory range, start: 0x{:08x}, end: 0x{:08x}",
            ram_region.0, ram_region.1
        );

        ram_ranges.push(*ram_region);
    }

    Ok(ram_ranges)
}

/// Generate the E820 entries shared by direct boot and fw_cfg.
/// Each entry is (base, size, type).
pub fn generate_e820_memory_map<M: GuestMemoryBackend>(
    guest_mem: &M,
) -> super::Result<Vec<(u64, u64, u32)>> {
    let mut entries = vec![(0, layout::EBDA_START.0, E820_RAM)];
    entries.extend(
        generate_ram_ranges(guest_mem)?
            .into_iter()
            .map(|(start, end)| (start, end - start, E820_RAM)),
    );
    entries.extend(
        arch_memory_regions()
            .into_iter()
            // Leave the PCI BAR window out of E820 so Linux can allocate
            // resources for hotplugged devices within it.
            .filter(|(_, _, r_type)| *r_type == RegionType::Reserved)
            .map(|(base, size, _)| (base.0, size as u64, E820_RESERVED)),
    );
    entries.sort_unstable_by_key(|entry| entry.0);
    Ok(entries)
}

fn configure_pvh<M: GuestMemoryBackend>(
    guest_mem: &M,
    cmdline_addr: GuestAddress,
    initramfs: &Option<InitramfsConfig>,
    rsdp_addr: Option<GuestAddress>,
) -> super::Result<()> {
    const XEN_HVM_START_MAGIC_VALUE: u32 = 0x336ec578;

    let mut start_info = hvm_start_info {
        magic: XEN_HVM_START_MAGIC_VALUE,
        version: 1, // pvh has version 1
        nr_modules: 0,
        cmdline_paddr: cmdline_addr.raw_value(),
        memmap_paddr: layout::MEMMAP_START.raw_value(),
        ..Default::default()
    };

    if let Some(rsdp_addr) = rsdp_addr {
        start_info.rsdp_paddr = rsdp_addr.0;
    }

    if let Some(initramfs_config) = initramfs {
        // The initramfs has been written to guest memory already, here we just
        // need to create the module structure that describes it.
        let ramdisk_mod = hvm_modlist_entry {
            paddr: initramfs_config.address.raw_value(),
            size: initramfs_config.size as u64,
            ..Default::default()
        };

        start_info.nr_modules += 1;
        start_info.modlist_paddr = layout::MODLIST_START.raw_value();

        // Write the modlist struct to guest memory.
        guest_mem
            .write_obj(ramdisk_mod, layout::MODLIST_START)
            .map_err(super::Error::ModlistSetup)?;
    }

    // Vector to hold the memory maps which needs to be written to guest memory
    // at MEMMAP_START after all of the mappings are recorded.
    let mut memmap: Vec<hvm_memmap_table_entry> = Vec::new();

    for (base, size, type_) in generate_e820_memory_map(guest_mem)? {
        add_memmap_entry(&mut memmap, base, size, type_);
    }

    start_info.memmap_entries = memmap.len() as u32;

    // Copy the vector with the memmap table to the MEMMAP_START address
    // which is already saved in the memmap_paddr field of hvm_start_info
    // struct.
    let mut memmap_start_addr = layout::MEMMAP_START;

    guest_mem
        .checked_offset(
            memmap_start_addr,
            size_of::<hvm_memmap_table_entry>()
                * start_info.memmap_entries as usize,
        )
        .ok_or(super::Error::MemmapTablePastRamEnd)?;

    // For every entry in the memmap vector, write it to guest memory.
    for memmap_entry in memmap {
        guest_mem
            .write_obj(memmap_entry, memmap_start_addr)
            .map_err(super::Error::MemmapTableSetup)?;
        memmap_start_addr = memmap_start_addr
            .unchecked_add(size_of::<hvm_memmap_table_entry>() as u64);
    }

    // The hvm_start_info struct itself must be stored at PVH_START_INFO
    // address, and %rbx will be initialized to contain PVH_INFO_START prior to
    // starting the guest, as required by the PVH ABI.
    let start_info_addr = layout::PVH_INFO_START;

    guest_mem
        .checked_offset(start_info_addr, size_of::<hvm_start_info>())
        .ok_or(super::Error::StartInfoPastRamEnd)?;

    // Write the start_info struct to guest memory.
    guest_mem
        .write_obj(start_info, start_info_addr)
        .map_err(super::Error::StartInfoSetup)?;

    Ok(())
}

fn configure_32bit_entry<M: GuestMemoryBackend>(
    guest_mem: &M,
    cmdline_addr: GuestAddress,
    cmdline_size: usize,
    initramfs: &Option<InitramfsConfig>,
    setup_hdr: setup_header,
    rsdp_addr: Option<GuestAddress>,
) -> super::Result<()> {
    const KERNEL_LOADER_OTHER: u8 = 0xff;

    // Use the provided setup header
    let mut params = boot_params {
        hdr: setup_hdr,
        ..Default::default()
    };

    // Common bootparams settings
    if params.hdr.type_of_loader == 0 {
        params.hdr.type_of_loader = KERNEL_LOADER_OTHER;
    }
    params.hdr.cmd_line_ptr = cmdline_addr.raw_value() as u32;
    params.hdr.cmdline_size = cmdline_size as u32;

    if let Some(initramfs_config) = initramfs {
        params.hdr.ramdisk_image = initramfs_config.address.raw_value() as u32;
        params.hdr.ramdisk_size = initramfs_config.size as u32;
    }

    for (base, size, type_) in generate_e820_memory_map(guest_mem)? {
        add_e820_entry(&mut params, base, size, type_)?;
    }
    if let Some(rsdp_addr) = rsdp_addr {
        params.acpi_rsdp_addr = rsdp_addr.0;
    }

    let zero_page_addr = layout::ZERO_PAGE_START;
    guest_mem
        .checked_offset(zero_page_addr, size_of::<boot_params>())
        .ok_or(super::Error::ZeroPagePastRamEnd)?;
    guest_mem
        .write_obj(params, zero_page_addr)
        .map_err(super::Error::ZeroPageSetup)?;

    Ok(())
}

/// Add an e820 region to the e820 map.
/// Returns Ok(()) if successful, or an error if there is no space left in the
/// map.
fn add_e820_entry(
    params: &mut boot_params,
    addr: u64,
    size: u64,
    mem_type: u32,
) -> Result<(), Error> {
    if params.e820_entries >= params.e820_table.len() as u8 {
        return Err(Error::E820Configuration);
    }

    params.e820_table[params.e820_entries as usize].addr = addr;
    params.e820_table[params.e820_entries as usize].size = size;
    params.e820_table[params.e820_entries as usize].r#type = mem_type;
    params.e820_entries += 1;

    Ok(())
}

fn add_memmap_entry(
    memmap: &mut Vec<hvm_memmap_table_entry>,
    addr: u64,
    size: u64,
    mem_type: u32,
) {
    // Add the table entry to the vector
    memmap.push(hvm_memmap_table_entry {
        addr,
        size,
        type_: mem_type,
        reserved: 0,
    });
}

/// Returns the memory address where the initramfs could be loaded.
pub fn initramfs_load_addr<M: GuestMemoryBackend>(
    guest_mem: &M,
    initramfs_size: usize,
) -> super::Result<u64> {
    let first_region = guest_mem.find_region(GuestAddress::new(0)).ok_or(
        super::Error::InitramfsAddress {
            size: initramfs_size,
        },
    )?;
    // It's safe to cast to usize because the size of a region can't be greater
    // than usize.
    let lowmem_size = first_region.len() as usize;

    if lowmem_size < initramfs_size {
        return Err(super::Error::InitramfsAddress {
            size: initramfs_size,
        });
    }

    let aligned_addr: u64 =
        ((lowmem_size - initramfs_size) & !(crate::pagesize() - 1)) as u64;
    Ok(aligned_addr)
}

pub fn get_host_cpu_phys_bits(_hypervisor: &dyn hypervisor::Hypervisor) -> u8 {
    let leaf = x86_64::__cpuid(0x8000_0000);

    if leaf.eax >= 0x8000_0008 {
        let leaf = x86_64::__cpuid(0x8000_0008);
        (leaf.eax & 0xff) as u8
    } else {
        36
    }
}

// A topology ID field stores one less than a power of two ID count and
// is capped at its field mask. The widths passed in are cumulative,
// core_width includes the thread bits and spans a whole die, die_width
// adds the die bits and spans a whole package.
fn max_addressable_ids(width: u32, mask: u32) -> u32 {
    ((1u64 << width) - 1).min(mask as u64) as u32
}

fn update_cpuid_topology(
    cpuid: &mut Vec<CpuIdEntry>,
    threads_per_core: u16,
    cores_per_die: u16,
    dies_per_package: u16,
    packages: u16,
    cpu_vendor: CpuVendor,
    id: u32,
) {
    let x2apic_id = get_x2apic_id(
        id,
        Some((threads_per_core, cores_per_die, dies_per_package, packages)),
    );

    // Note: the topology defined here is per "package" (~NUMA node).
    let thread_width = u16::BITS - (threads_per_core - 1).leading_zeros();
    let core_width =
        u16::BITS - (cores_per_die - 1).leading_zeros() + thread_width;
    let die_width =
        u16::BITS - (dies_per_package - 1).leading_zeros() + core_width;

    // The very old way: a flat number of logical CPUs per package:
    // CPUID.1H:EBX[23:16] bits.
    let threads_per_die =
        u32::from(cores_per_die) * u32::from(threads_per_core);
    let threads_per_package = u32::from(dies_per_package) * threads_per_die;
    let mut cpu_ebx =
        CpuidPatch::get_cpuid_reg(cpuid, 0x1, None, CpuidReg::EBX).unwrap_or(0);
    cpu_ebx &= 0x0000_ffff;
    cpu_ebx |= (x2apic_id << 24) | (threads_per_package.min(0xff) << 16);
    CpuidPatch::set_cpuid_reg(cpuid, 0x1, None, CpuidReg::EBX, cpu_ebx);

    let mut cpu_edx =
        CpuidPatch::get_cpuid_reg(cpuid, 0x1, None, CpuidReg::EDX).unwrap_or(0);
    cpu_edx |= 1 << 28;
    CpuidPatch::set_cpuid_reg(cpuid, 0x1, None, CpuidReg::EDX, cpu_edx);

    // The legacy way: threads+cores per package.
    // CPU Topology leaf 0xb
    CpuidPatch::set_cpuid_reg(cpuid, 0xb, Some(0), CpuidReg::EAX, thread_width);
    CpuidPatch::set_cpuid_reg(
        cpuid,
        0xb,
        Some(0),
        CpuidReg::EBX,
        u32::from(threads_per_core),
    );
    CpuidPatch::set_cpuid_reg(cpuid, 0xb, Some(0), CpuidReg::ECX, 1 << 8);
    CpuidPatch::set_cpuid_reg(cpuid, 0xb, Some(0), CpuidReg::EDX, x2apic_id);

    CpuidPatch::set_cpuid_reg(cpuid, 0xb, Some(1), CpuidReg::EAX, die_width);
    CpuidPatch::set_cpuid_reg(
        cpuid,
        0xb,
        Some(1),
        CpuidReg::EBX,
        threads_per_package.min(u32::from(u16::MAX)),
    );
    CpuidPatch::set_cpuid_reg(cpuid, 0xb, Some(1), CpuidReg::ECX, 1 | (2 << 8));
    CpuidPatch::set_cpuid_reg(cpuid, 0xb, Some(1), CpuidReg::EDX, x2apic_id);

    // The modern way: many-level hierarchy (but we here only support four
    // levels). CPU Topology leaf 0x1f
    CpuidPatch::set_cpuid_reg(
        cpuid,
        0x1f,
        Some(0),
        CpuidReg::EAX,
        thread_width,
    );
    CpuidPatch::set_cpuid_reg(
        cpuid,
        0x1f,
        Some(0),
        CpuidReg::EBX,
        u32::from(threads_per_core),
    );
    CpuidPatch::set_cpuid_reg(cpuid, 0x1f, Some(0), CpuidReg::ECX, 1 << 8);
    CpuidPatch::set_cpuid_reg(cpuid, 0x1f, Some(0), CpuidReg::EDX, x2apic_id);

    CpuidPatch::set_cpuid_reg(cpuid, 0x1f, Some(1), CpuidReg::EAX, core_width);
    CpuidPatch::set_cpuid_reg(
        cpuid,
        0x1f,
        Some(1),
        CpuidReg::EBX,
        threads_per_die.min(u32::from(u16::MAX)),
    );
    CpuidPatch::set_cpuid_reg(
        cpuid,
        0x1f,
        Some(1),
        CpuidReg::ECX,
        1 | (2 << 8),
    );
    CpuidPatch::set_cpuid_reg(cpuid, 0x1f, Some(1), CpuidReg::EDX, x2apic_id);

    CpuidPatch::set_cpuid_reg(cpuid, 0x1f, Some(2), CpuidReg::EAX, die_width);
    CpuidPatch::set_cpuid_reg(
        cpuid,
        0x1f,
        Some(2),
        CpuidReg::EBX,
        threads_per_package.min(u32::from(u16::MAX)),
    );
    CpuidPatch::set_cpuid_reg(
        cpuid,
        0x1f,
        Some(2),
        CpuidReg::ECX,
        2 | (5 << 8),
    );
    CpuidPatch::set_cpuid_reg(cpuid, 0x1f, Some(2), CpuidReg::EDX, x2apic_id);

    // The cache topology in CPUID 0x4 (Intel) and 0x8000001d (AMD) comes
    // from the host and its sharing widths are expressed in the host APIC
    // numbering. A width beyond the guest die makes the guest kernel merge
    // vCPUs across dies into one cache domain, which misleads scheduling
    // decisions. Clamp the max addressable IDs sharing each cache to one
    // die and never widen beyond what the host reports. The max
    // addressable core IDs per package in leaf 0x4 (Intel) is rewritten
    // with the guest value.
    let die_ids = max_addressable_ids(core_width, CACHE_SHARING_MASK);
    for entry in cpuid.iter_mut() {
        if entry.function != 0x4 && entry.function != 0x8000_001d {
            continue;
        }
        if entry.eax & CACHE_TYPE_MASK == 0 {
            continue;
        }
        let sharing = ((entry.eax >> CACHE_SHARING_SHIFT) & CACHE_SHARING_MASK)
            .min(die_ids);
        entry.eax &= !(CACHE_SHARING_MASK << CACHE_SHARING_SHIFT);
        entry.eax |= sharing << CACHE_SHARING_SHIFT;
        if entry.function == 0x4 {
            let core_ids = max_addressable_ids(
                die_width - thread_width,
                CACHE_CORE_IDS_MASK,
            );
            entry.eax &= !(CACHE_CORE_IDS_MASK << CACHE_CORE_IDS_SHIFT);
            entry.eax |= core_ids << CACHE_CORE_IDS_SHIFT;
        }
    }

    if matches!(cpu_vendor, CpuVendor::AMD) {
        let pkg_mask = ((1u64 << die_width.min(u32::BITS)) - 1) as u32;
        let core_id = (x2apic_id & pkg_mask)
            .checked_shr(thread_width)
            .unwrap_or(0);
        let node_id = x2apic_id.checked_shr(core_width).unwrap_or(0);
        let nodes_per_processor = u32::from(dies_per_package - 1).min(0x7);

        CpuidPatch::set_cpuid_reg(
            cpuid,
            0x8000_001e,
            Some(0),
            CpuidReg::EAX,
            x2apic_id,
        );
        CpuidPatch::set_cpuid_reg(
            cpuid,
            0x8000_001e,
            Some(0),
            CpuidReg::EBX,
            (u32::from(threads_per_core - 1).min(0xff) << 8) | (core_id & 0xff),
        );
        CpuidPatch::set_cpuid_reg(
            cpuid,
            0x8000_001e,
            Some(0),
            CpuidReg::ECX,
            (nodes_per_processor << 8) | (node_id & 0xff),
        );
        CpuidPatch::set_cpuid_reg(
            cpuid,
            0x8000_001e,
            Some(0),
            CpuidReg::EDX,
            0,
        );
        if threads_per_package > 1 {
            let ecx = CpuidPatch::get_cpuid_reg(
                cpuid,
                0x8000_0001,
                Some(0),
                CpuidReg::ECX,
            )
            .unwrap_or(0);
            CpuidPatch::set_cpuid_reg(
                cpuid,
                0x8000_0001,
                Some(0),
                CpuidReg::ECX,
                ecx | (1u32 << 1) | (1u32 << 22),
            );
            CpuidPatch::set_cpuid_reg(
                cpuid,
                0x8000_0008,
                Some(0),
                CpuidReg::ECX,
                (die_width.min(0xf) << 12)
                    | (threads_per_package - 1).min(0xff),
            );
        } else {
            CpuidPatch::set_cpuid_reg(
                cpuid,
                0x8000_0008,
                Some(0),
                CpuidReg::ECX,
                0u32,
            );
        }
    }
}
#[cfg(test)]
mod tests {
    use linux_loader::loader::bootparam::boot_e820_entry;
    use vm_allocator::GuestMemory;

    use super::*;

    #[test]
    fn test_cpuid_override_existing_entries() {
        let entry = CpuIdEntry {
            function: 7,
            index: 0,
            flags: CPUID_FLAG_VALID_INDEX,
            eax: 1,
            ebx: 2,
            ecx: 3,
            edx: 4,
        };
        let other_subleaf = CpuIdEntry { index: 1, ..entry };
        let other_leaf = CpuIdEntry {
            function: 1,
            ..entry
        };
        let mut cpuid = vec![entry, other_subleaf, other_leaf, entry];
        let over = CpuidOverride {
            leaf: 7,
            subleaf: 0,
            eax: 5,
            ebx: 6,
            ecx: 7,
            edx: 8,
        };

        apply_cpuid_overrides(&mut cpuid, &[over]);
        let expected = CpuIdEntry {
            eax: 5,
            ebx: 6,
            ecx: 7,
            edx: 8,
            ..entry
        };
        assert_eq!(cpuid, vec![expected, other_subleaf, other_leaf, expected]);
        apply_cpuid_overrides(&mut cpuid, &[]);
        assert_eq!(cpuid, vec![expected, other_subleaf, other_leaf, expected]);
    }

    #[test]
    fn test_cpuid_override_new_entries_and_duplicates() {
        let over = CpuidOverride {
            leaf: 7,
            subleaf: 0,
            eax: 1,
            ebx: 2,
            ecx: 3,
            edx: 4,
        };
        let mut cpuid = Vec::new();
        apply_cpuid_overrides(
            &mut cpuid,
            &[
                over,
                CpuidOverride { subleaf: 1, ..over },
                CpuidOverride { eax: 5, ..over },
            ],
        );
        assert_eq!(
            cpuid,
            vec![
                CpuIdEntry {
                    function: 7,
                    index: 0,
                    flags: CPUID_FLAG_VALID_INDEX,
                    eax: 5,
                    ebx: 2,
                    ecx: 3,
                    edx: 4,
                },
                CpuIdEntry {
                    function: 7,
                    index: 1,
                    flags: CPUID_FLAG_VALID_INDEX,
                    eax: 1,
                    ebx: 2,
                    ecx: 3,
                    edx: 4,
                },
            ]
        );
    }

    #[test]
    fn extended_feature_identification2_zen4_to_5() {
        let zen4_values = &[CpuIdEntry {
            function: EXTENDED_FEATURE_IDENTIFICATION2_LEAF,
            index: 0,
            flags: 0,
            eax: 0x18020367,
            ebx: 0x00000000,
            ecx: 0x00000000,
            edx: 0x00000000,
        }];

        let zen5_values = &[CpuIdEntry {
            function: EXTENDED_FEATURE_IDENTIFICATION2_LEAF,
            index: 0,
            flags: 0,
            eax: 0x59120367,
            ebx: 0x00000000,
            ecx: 0x00000006,
            edx: 0x00000000,
        }];

        let zen_4_to_5_compatibility =
            CpuidFeatureEntry::extended_feature_identification2_eax_compatible(
                zen4_values,
                "Zen 4 src",
                zen5_values,
                "Zen 5 dest",
            );
        assert!(zen_4_to_5_compatibility);

        let zen5_to_4_compatibility =
            CpuidFeatureEntry::extended_feature_identification2_eax_compatible(
                zen5_values,
                "Zen 5 src",
                zen4_values,
                "Zen 4 dest",
            );
        assert!(!zen5_to_4_compatibility);
    }

    #[test]
    fn regions_base_addr() {
        let regions = arch_memory_regions();
        assert_eq!(6, regions.len());
        assert_eq!(GuestAddress(0), regions[0].0);
        assert_eq!(GuestAddress(1 << 32), regions[1].0);

        assert_eq!(layout::AMD_HYPER_TRANSPORT_HOLE_START, regions[2].0);
        assert_eq!(RegionType::Reserved, regions[2].2);
        assert_eq!(
            layout::AMD_HYPER_TRANSPORT_HOLE_START
                .unchecked_add(layout::AMD_HYPER_TRANSPORT_HOLE_SIZE),
            regions[3].0
        );

        assert_eq!(layout::MEM_32BIT_RESERVED_START, regions[4].0);
        assert_eq!(RegionType::SubRegion, regions[4].2);
        assert_eq!(RegionType::Reserved, regions[5].2);
    }

    #[test]
    fn test_system_configuration() {
        let no_vcpus = 4;
        let gm = GuestMemory::from_ranges(&[(GuestAddress(0), 0x10000)])
            .unwrap()
            .memory();
        let config_err = configure_system(
            &*gm,
            GuestAddress(0),
            0,
            &None,
            1,
            None,
            Some(layout::RSDP_POINTER),
            None,
            None,
        );
        config_err.unwrap_err();

        // Now assigning some memory that falls before the 32bit memory hole.
        let arch_mem_regions = arch_memory_regions();
        let ram_regions: Vec<(GuestAddress, usize)> = arch_mem_regions
            .iter()
            .filter(|r| r.2 == RegionType::Ram && r.0 < layout::RAM_64BIT_START)
            .map(|r| (r.0, r.1))
            .collect();
        let gm = GuestMemory::from_ranges(&ram_regions).unwrap().memory();

        configure_system(
            &*gm,
            GuestAddress(0),
            0,
            &None,
            no_vcpus,
            None,
            None,
            None,
            None,
        )
        .unwrap();

        // Now assigning some memory that falls after the 32bit memory hole.
        let arch_mem_regions = arch_memory_regions();
        let ram_regions: Vec<(GuestAddress, usize)> = arch_mem_regions
            .iter()
            .filter(|r| r.2 == RegionType::Ram)
            .map(|r| {
                if r.0 >= layout::RAM_64BIT_START {
                    (r.0, 128 << 20)
                } else {
                    (r.0, r.1)
                }
            })
            .collect();
        let gm = GuestMemory::from_ranges(&ram_regions).unwrap().memory();
        configure_system(
            &*gm,
            GuestAddress(0),
            0,
            &None,
            no_vcpus,
            None,
            None,
            None,
            None,
        )
        .unwrap();

        configure_system(
            &*gm,
            GuestAddress(0),
            0,
            &None,
            no_vcpus,
            None,
            None,
            None,
            None,
        )
        .unwrap();
    }

    #[test]
    fn test_generate_e820_memory_map() {
        let gm = GuestMemory::from_ranges(&[
            (GuestAddress(0), 2 << 20),
            (layout::RAM_64BIT_START, 2 << 20),
            (layout::RAM_64BIT_START.unchecked_add(4 << 20), 2 << 20),
            (
                layout::AMD_HYPER_TRANSPORT_HOLE_START
                    .unchecked_add(layout::AMD_HYPER_TRANSPORT_HOLE_SIZE),
                2 << 20,
            ),
        ])
        .unwrap()
        .memory();

        assert_eq!(
            generate_e820_memory_map(&*gm).unwrap(),
            vec![
                (0, layout::EBDA_START.0, E820_RAM),
                (layout::HIGH_RAM_START.0, 1 << 20, E820_RAM),
                (
                    layout::PCI_MMCONFIG_START.0,
                    layout::PCI_MMCONFIG_SIZE,
                    E820_RESERVED,
                ),
                (layout::RAM_64BIT_START.0, 2 << 20, E820_RAM),
                (layout::RAM_64BIT_START.0 + (4 << 20), 2 << 20, E820_RAM),
                (
                    layout::AMD_HYPER_TRANSPORT_HOLE_START.0,
                    layout::AMD_HYPER_TRANSPORT_HOLE_SIZE,
                    E820_RESERVED,
                ),
                (
                    layout::AMD_HYPER_TRANSPORT_HOLE_START.0
                        + layout::AMD_HYPER_TRANSPORT_HOLE_SIZE,
                    2 << 20,
                    E820_RAM,
                ),
            ]
        );
    }

    #[test]
    fn test_add_e820_entry() {
        let e820_table = [(boot_e820_entry {
            addr: 0x1,
            size: 4,
            r#type: 1,
        }); 128];

        let expected_params = boot_params {
            e820_table,
            e820_entries: 1,
            ..Default::default()
        };

        let mut params: boot_params = Default::default();
        add_e820_entry(
            &mut params,
            e820_table[0].addr,
            e820_table[0].size,
            e820_table[0].r#type,
        )
        .unwrap();
        assert_eq!(
            format!("{:?}", params.e820_table[0]),
            format!("{:?}", expected_params.e820_table[0])
        );
        assert_eq!(params.e820_entries, expected_params.e820_entries);

        // Exercise the scenario where the field storing the length of the e820
        // entry table is is bigger than the allocated memory.
        params.e820_entries = params.e820_table.len() as u8 + 1;
        add_e820_entry(
            &mut params,
            e820_table[0].addr,
            e820_table[0].size,
            e820_table[0].r#type,
        )
        .unwrap_err();
    }

    #[test]
    fn test_add_memmap_entry() {
        let mut memmap: Vec<hvm_memmap_table_entry> = Vec::new();

        let expected_memmap = vec![
            hvm_memmap_table_entry {
                addr: 0x0,
                size: 0x1000,
                type_: E820_RAM,
                ..Default::default()
            },
            hvm_memmap_table_entry {
                addr: 0x10000,
                size: 0xa000,
                type_: E820_RESERVED,
                ..Default::default()
            },
        ];

        add_memmap_entry(&mut memmap, 0, 0x1000, E820_RAM);
        add_memmap_entry(&mut memmap, 0x10000, 0xa000, E820_RESERVED);

        assert_eq!(format!("{memmap:?}"), format!("{expected_memmap:?}"));
    }

    #[test]
    fn test_get_x2apic_id() {
        let x2apic_id = get_x2apic_id(0, Some((2, 3, 1, 1)));
        assert_eq!(x2apic_id, 0);

        let x2apic_id = get_x2apic_id(1, Some((2, 3, 1, 1)));
        assert_eq!(x2apic_id, 1);

        let x2apic_id = get_x2apic_id(2, Some((2, 3, 1, 1)));
        assert_eq!(x2apic_id, 2);

        let x2apic_id = get_x2apic_id(6, Some((2, 3, 1, 1)));
        assert_eq!(x2apic_id, 8);

        let x2apic_id = get_x2apic_id(7, Some((2, 3, 1, 1)));
        assert_eq!(x2apic_id, 9);

        let x2apic_id = get_x2apic_id(8, Some((2, 3, 1, 1)));
        assert_eq!(x2apic_id, 10);

        let x2apic_id = get_x2apic_id(257, Some((1, 312, 1, 1)));
        assert_eq!(x2apic_id, 257);

        assert_eq!(255, get_max_x2apic_id((1, 256, 1, 1)));
    }

    // The cache level field of a cache subleaf, EAX bits 7:5
    const CACHE_LEVEL_SHIFT: u32 = 5;
    // The self initializing cache flag of a cache subleaf, EAX bit 8
    const CACHE_SELF_INIT: u32 = 1 << 8;

    // Builds a cache subleaf entry as the host would enumerate it
    fn host_cache_subleaf(
        function: u32,
        index: u32,
        level: u32,
        cache_type: u32,
        eax_rest: u32,
    ) -> CpuIdEntry {
        CpuIdEntry {
            function,
            index,
            flags: CPUID_FLAG_VALID_INDEX,
            eax: eax_rest | (level << CACHE_LEVEL_SHIFT) | cache_type,
            ..Default::default()
        }
    }

    fn sharing_field(cpuid: &[CpuIdEntry], function: u32, index: u32) -> u32 {
        let eax = CpuidPatch::get_cpuid_reg(
            cpuid,
            function,
            Some(index),
            CpuidReg::EAX,
        )
        .unwrap();
        (eax >> CACHE_SHARING_SHIFT) & CACHE_SHARING_MASK
    }

    #[test]
    fn test_update_cpuid_cache_topology_intel() {
        // Guest topology 2:60:1:2, one die spans 128 ID slots for its
        // 120 vCPUs. The host leaf 0x4 declares a socket wide L3 of 256
        // addressable IDs, wider than the die, so only the L3 is clamped
        let mut cpuid = vec![
            host_cache_subleaf(
                0x4,
                0,
                1,
                1,
                (1 << CACHE_SHARING_SHIFT) | CACHE_SELF_INIT,
            ),
            host_cache_subleaf(
                0x4,
                1,
                1,
                2,
                (1 << CACHE_SHARING_SHIFT) | CACHE_SELF_INIT,
            ),
            host_cache_subleaf(
                0x4,
                2,
                2,
                3,
                (3 << CACHE_SHARING_SHIFT) | CACHE_SELF_INIT,
            ),
            host_cache_subleaf(
                0x4,
                3,
                3,
                3,
                (0xff << CACHE_SHARING_SHIFT) | (0x2b << 26) | CACHE_SELF_INIT,
            ),
            host_cache_subleaf(0x4, 4, 0, 0, 0),
        ];
        let host_l3 = cpuid[3].eax;
        update_cpuid_topology(&mut cpuid, 2, 60, 1, 2, CpuVendor::Intel, 0);

        // L1 and L2 fit inside the die, the host values are kept
        assert_eq!(sharing_field(&cpuid, 0x4, 0), 1);
        assert_eq!(sharing_field(&cpuid, 0x4, 1), 1);
        assert_eq!(sharing_field(&cpuid, 0x4, 2), 3);
        // L3 is clamped to one die, 1 << 7 addressable IDs
        assert_eq!(sharing_field(&cpuid, 0x4, 3), 127);
        let l3 = CpuidPatch::get_cpuid_reg(&cpuid, 0x4, Some(3), CpuidReg::EAX)
            .unwrap();
        // The core IDs field holds 64 core ID slots for the 60 cores
        assert_eq!((l3 >> CACHE_CORE_IDS_SHIFT) & CACHE_CORE_IDS_MASK, 63);
        // Every bit outside the two rewritten fields is untouched
        let rewritten = (CACHE_SHARING_MASK << CACHE_SHARING_SHIFT)
            | (CACHE_CORE_IDS_MASK << CACHE_CORE_IDS_SHIFT);
        assert_eq!(l3 & !rewritten, host_l3 & !rewritten);
        // The null subleaf stays untouched
        assert_eq!(
            CpuidPatch::get_cpuid_reg(&cpuid, 0x4, Some(4), CpuidReg::EAX)
                .unwrap(),
            0
        );
    }

    #[test]
    fn test_update_cpuid_cache_topology_amd() {
        // Guest topology 2:96:1:2, one die spans 256 ID slots for its
        // 192 vCPUs. The EPYC 9654 host L3 declares a 16 ID CCX, so the
        // clamp has nothing to narrow and the host value is kept
        let mut cpuid = vec![
            host_cache_subleaf(
                0x8000_001d,
                0,
                1,
                1,
                (1 << CACHE_SHARING_SHIFT) | CACHE_SELF_INIT,
            ),
            host_cache_subleaf(
                0x8000_001d,
                1,
                1,
                2,
                (1 << CACHE_SHARING_SHIFT) | CACHE_SELF_INIT,
            ),
            host_cache_subleaf(
                0x8000_001d,
                2,
                2,
                3,
                (1 << CACHE_SHARING_SHIFT) | CACHE_SELF_INIT,
            ),
            host_cache_subleaf(
                0x8000_001d,
                3,
                3,
                3,
                (15 << CACHE_SHARING_SHIFT) | CACHE_SELF_INIT,
            ),
            host_cache_subleaf(0x8000_001d, 4, 0, 0, 0),
        ];
        let host_l3 = cpuid[3].eax;
        update_cpuid_topology(&mut cpuid, 2, 96, 1, 2, CpuVendor::AMD, 0);

        assert_eq!(sharing_field(&cpuid, 0x8000_001d, 0), 1);
        assert_eq!(sharing_field(&cpuid, 0x8000_001d, 1), 1);
        assert_eq!(sharing_field(&cpuid, 0x8000_001d, 2), 1);
        // The 16 ID CCX L3 stays intact
        assert_eq!(sharing_field(&cpuid, 0x8000_001d, 3), 15);
        // The whole descriptor is untouched, the sharing width is kept
        // and the core IDs field is reserved on AMD
        assert_eq!(
            CpuidPatch::get_cpuid_reg(
                &cpuid,
                0x8000_001d,
                Some(3),
                CpuidReg::EAX
            )
            .unwrap(),
            host_l3
        );
        assert_eq!(
            CpuidPatch::get_cpuid_reg(
                &cpuid,
                0x8000_001d,
                Some(4),
                CpuidReg::EAX
            )
            .unwrap(),
            0
        );
    }

    #[test]
    fn test_update_cpuid_cache_topology_amd_dies() {
        // Guest topology 2:8:12:1, dies model CCXs of 8 cores and one
        // die spans 16 ID slots. A host L3 declaring 64 IDs exceeds the
        // die and is clamped to it, a package sized clamp would read 255
        let mut cpuid = vec![
            host_cache_subleaf(
                0x8000_001d,
                0,
                1,
                1,
                (1 << CACHE_SHARING_SHIFT) | CACHE_SELF_INIT,
            ),
            host_cache_subleaf(
                0x8000_001d,
                2,
                2,
                3,
                (1 << CACHE_SHARING_SHIFT) | CACHE_SELF_INIT,
            ),
            host_cache_subleaf(
                0x8000_001d,
                3,
                3,
                3,
                (63 << CACHE_SHARING_SHIFT) | CACHE_SELF_INIT,
            ),
        ];
        update_cpuid_topology(&mut cpuid, 2, 8, 12, 1, CpuVendor::AMD, 0);

        // L1 and L2 stay per core even with multiple dies
        assert_eq!(sharing_field(&cpuid, 0x8000_001d, 0), 1);
        assert_eq!(sharing_field(&cpuid, 0x8000_001d, 2), 1);
        // L3 is clamped to one die, 1 << 4 addressable IDs
        assert_eq!(sharing_field(&cpuid, 0x8000_001d, 3), 15);
    }

    #[test]
    fn test_update_cpuid_cache_topology_sharing_max() {
        // Guest topology 2:3000:1:1, one die spans 8192 ID slots. The
        // clamp ceiling caps at the field maximum of 4095, so a host L3
        // declaring 4095 sharing IDs stays unchanged
        let mut cpuid = vec![host_cache_subleaf(
            0x4,
            3,
            3,
            3,
            (0xfff << CACHE_SHARING_SHIFT) | CACHE_SELF_INIT,
        )];
        update_cpuid_topology(&mut cpuid, 2, 3000, 1, 1, CpuVendor::Intel, 0);

        assert_eq!(sharing_field(&cpuid, 0x4, 3), 0xfff);
    }

    fn run_topology_cpuid(
        topology: (u16, u16, u16, u16),
        vendor: CpuVendor,
        id: u32,
    ) -> Vec<CpuIdEntry> {
        let mut cpuid = vec![
            CpuIdEntry {
                function: 0x1,
                ebx: 0xaa55_0805,
                ..Default::default()
            },
            CpuIdEntry {
                function: 0x8000_0001,
                ecx: 1 << SVM_ECX_BIT,
                ..Default::default()
            },
            CpuIdEntry {
                function: 0x8000_0008,
                eax: 0x0030_3030,
                ebx: 0x1234,
                ..Default::default()
            },
        ];
        update_cpuid_topology(
            &mut cpuid, topology.0, topology.1, topology.2, topology.3, vendor,
            id,
        );
        cpuid
    }

    #[test]
    fn test_update_cpuid_topology_large_packages() {
        struct VcpuExpect {
            id: u32,
            x2apic_id: u32,
            core_id: u32,
            node_id: u32,
        }
        struct TopologyCase {
            topology: (u16, u16, u16, u16),
            die_width: u32,
            pkg_threads: u32,
            vcpus: &'static [VcpuExpect],
        }

        let cases = [
            // 256 vCPUs per package (2 packages = 512 vCPUs)
            TopologyCase {
                topology: (2, 128, 1, 2),
                die_width: 8,
                pkg_threads: 256,
                vcpus: &[
                    VcpuExpect {
                        id: 0,
                        x2apic_id: 0,
                        core_id: 0,
                        node_id: 0,
                    },
                    VcpuExpect {
                        id: 1,
                        x2apic_id: 1,
                        core_id: 0,
                        node_id: 0,
                    },
                    VcpuExpect {
                        id: 2,
                        x2apic_id: 2,
                        core_id: 1,
                        node_id: 0,
                    },
                    VcpuExpect {
                        id: 255,
                        x2apic_id: 255,
                        core_id: 127,
                        node_id: 0,
                    },
                    VcpuExpect {
                        id: 256,
                        x2apic_id: 256,
                        core_id: 0,
                        node_id: 1,
                    },
                    VcpuExpect {
                        id: 511,
                        x2apic_id: 511,
                        core_id: 127,
                        node_id: 1,
                    },
                ],
            },
            // 384 vCPUs per package (2 packages = 768 vCPUs)
            TopologyCase {
                topology: (2, 192, 1, 2),
                die_width: 9,
                pkg_threads: 384,
                vcpus: &[
                    VcpuExpect {
                        id: 0,
                        x2apic_id: 0,
                        core_id: 0,
                        node_id: 0,
                    },
                    VcpuExpect {
                        id: 1,
                        x2apic_id: 1,
                        core_id: 0,
                        node_id: 0,
                    },
                    VcpuExpect {
                        id: 2,
                        x2apic_id: 2,
                        core_id: 1,
                        node_id: 0,
                    },
                    VcpuExpect {
                        id: 382,
                        x2apic_id: 382,
                        core_id: 191,
                        node_id: 0,
                    },
                    VcpuExpect {
                        id: 383,
                        x2apic_id: 383,
                        core_id: 191,
                        node_id: 0,
                    },
                    VcpuExpect {
                        id: 384,
                        x2apic_id: 512,
                        core_id: 0,
                        node_id: 1,
                    },
                    VcpuExpect {
                        id: 385,
                        x2apic_id: 513,
                        core_id: 0,
                        node_id: 1,
                    },
                    VcpuExpect {
                        id: 767,
                        x2apic_id: 895,
                        core_id: 191,
                        node_id: 1,
                    },
                ],
            },
        ];

        for case in cases {
            for vendor in [CpuVendor::Intel, CpuVendor::AMD] {
                for vcpu in case.vcpus {
                    let cpuid =
                        run_topology_cpuid(case.topology, vendor, vcpu.id);

                    let ebx1 = CpuidPatch::get_cpuid_reg(
                        &cpuid,
                        0x1,
                        None,
                        CpuidReg::EBX,
                    )
                    .unwrap();
                    assert_eq!(ebx1 >> 24, vcpu.x2apic_id & 0xff);
                    assert_eq!((ebx1 >> 16) & 0xff, 255);
                    assert_eq!(ebx1 & 0xffff, 0x0805);

                    let edx1 = CpuidPatch::get_cpuid_reg(
                        &cpuid,
                        0x1,
                        None,
                        CpuidReg::EDX,
                    )
                    .unwrap();
                    assert_ne!(edx1 & (1 << 28), 0);

                    assert_eq!(
                        CpuidPatch::get_cpuid_reg(
                            &cpuid,
                            0xb,
                            Some(0),
                            CpuidReg::EAX
                        ),
                        Some(1)
                    );
                    assert_eq!(
                        CpuidPatch::get_cpuid_reg(
                            &cpuid,
                            0xb,
                            Some(0),
                            CpuidReg::EBX
                        ),
                        Some(2)
                    );
                    assert_eq!(
                        CpuidPatch::get_cpuid_reg(
                            &cpuid,
                            0xb,
                            Some(0),
                            CpuidReg::EDX
                        ),
                        Some(vcpu.x2apic_id)
                    );
                    assert_eq!(
                        CpuidPatch::get_cpuid_reg(
                            &cpuid,
                            0xb,
                            Some(1),
                            CpuidReg::EAX
                        ),
                        Some(case.die_width)
                    );
                    assert_eq!(
                        CpuidPatch::get_cpuid_reg(
                            &cpuid,
                            0xb,
                            Some(1),
                            CpuidReg::EBX
                        ),
                        Some(case.pkg_threads)
                    );
                    assert_eq!(
                        CpuidPatch::get_cpuid_reg(
                            &cpuid,
                            0xb,
                            Some(1),
                            CpuidReg::EDX
                        ),
                        Some(vcpu.x2apic_id)
                    );
                    assert_eq!(
                        CpuidPatch::get_cpuid_reg(
                            &cpuid,
                            0x1f,
                            Some(2),
                            CpuidReg::EAX
                        ),
                        Some(case.die_width)
                    );
                    assert_eq!(
                        CpuidPatch::get_cpuid_reg(
                            &cpuid,
                            0x1f,
                            Some(2),
                            CpuidReg::EBX
                        ),
                        Some(case.pkg_threads)
                    );
                    assert_eq!(
                        CpuidPatch::get_cpuid_reg(
                            &cpuid,
                            0x1f,
                            Some(2),
                            CpuidReg::EDX
                        ),
                        Some(vcpu.x2apic_id)
                    );

                    if matches!(vendor, CpuVendor::AMD) {
                        assert_eq!(
                            CpuidPatch::get_cpuid_reg(
                                &cpuid,
                                0x8000_0001,
                                Some(0),
                                CpuidReg::ECX
                            ),
                            Some((1 << SVM_ECX_BIT) | (1 << 1) | (1 << 22))
                        );
                        assert_eq!(
                            CpuidPatch::get_cpuid_reg(
                                &cpuid,
                                0x8000_0008,
                                Some(0),
                                CpuidReg::EAX
                            ),
                            Some(0x0030_3030)
                        );
                        assert_eq!(
                            CpuidPatch::get_cpuid_reg(
                                &cpuid,
                                0x8000_0008,
                                Some(0),
                                CpuidReg::ECX
                            ),
                            Some((case.die_width << 12) | 255)
                        );
                        assert_eq!(
                            CpuidPatch::get_cpuid_reg(
                                &cpuid,
                                0x8000_001e,
                                Some(0),
                                CpuidReg::EAX
                            ),
                            Some(vcpu.x2apic_id)
                        );
                        assert_eq!(
                            CpuidPatch::get_cpuid_reg(
                                &cpuid,
                                0x8000_001e,
                                Some(0),
                                CpuidReg::EBX
                            ),
                            Some((1 << 8) | vcpu.core_id)
                        );
                        assert_eq!(
                            CpuidPatch::get_cpuid_reg(
                                &cpuid,
                                0x8000_001e,
                                Some(0),
                                CpuidReg::ECX
                            ),
                            Some(vcpu.node_id)
                        );
                        assert_eq!(
                            CpuidPatch::get_cpuid_reg(
                                &cpuid,
                                0x8000_001e,
                                Some(0),
                                CpuidReg::EDX
                            ),
                            Some(0)
                        );
                    } else {
                        assert_eq!(
                            CpuidPatch::get_cpuid_reg(
                                &cpuid,
                                0x8000_0008,
                                Some(0),
                                CpuidReg::ECX
                            ),
                            Some(0)
                        );
                        assert_eq!(
                            CpuidPatch::get_cpuid_reg(
                                &cpuid,
                                0x8000_001e,
                                Some(0),
                                CpuidReg::EAX
                            ),
                            None
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn test_update_cpuid_topology_amd_fields() {
        // 2:8:1:1: die_width is 4 (cumulative), not thread_width + core_width +
        // die_width = 9.
        let cpuid = run_topology_cpuid((2, 8, 1, 1), CpuVendor::AMD, 5);
        assert_eq!(
            CpuidPatch::get_cpuid_reg(&cpuid, 0x1, None, CpuidReg::EBX),
            Some((5 << 24) | (16 << 16) | 0x0805)
        );
        assert_eq!(
            CpuidPatch::get_cpuid_reg(
                &cpuid,
                0x8000_0008,
                Some(0),
                CpuidReg::ECX
            ),
            Some((4 << 12) | 15)
        );
        assert_eq!(
            CpuidPatch::get_cpuid_reg(
                &cpuid,
                0x8000_001e,
                Some(0),
                CpuidReg::EBX
            ),
            Some((1 << 8) | 2)
        );
        assert_eq!(
            CpuidPatch::get_cpuid_reg(
                &cpuid,
                0x8000_001e,
                Some(0),
                CpuidReg::ECX
            ),
            Some(0)
        );

        // 2:8:12:1: multi-die package with 192 threads; NodesPerProcessor
        // saturates at 3 bits (7).
        let cpuid = run_topology_cpuid((2, 8, 12, 1), CpuVendor::AMD, 191);
        assert_eq!(
            CpuidPatch::get_cpuid_reg(&cpuid, 0x1, None, CpuidReg::EBX),
            Some((191 << 24) | (192 << 16) | 0x0805)
        );
        assert_eq!(
            CpuidPatch::get_cpuid_reg(
                &cpuid,
                0x8000_0008,
                Some(0),
                CpuidReg::ECX
            ),
            Some((8 << 12) | 191)
        );
        assert_eq!(
            CpuidPatch::get_cpuid_reg(
                &cpuid,
                0x8000_001e,
                Some(0),
                CpuidReg::EBX
            ),
            Some((1 << 8) | 95)
        );
        assert_eq!(
            CpuidPatch::get_cpuid_reg(
                &cpuid,
                0x8000_001e,
                Some(0),
                CpuidReg::ECX
            ),
            Some((7 << 8) | 11)
        );

        // 1:1:1:2: single vCPU per package across two packages.
        let cpuid = run_topology_cpuid((1, 1, 1, 2), CpuVendor::AMD, 1);
        assert_eq!(
            CpuidPatch::get_cpuid_reg(
                &cpuid,
                0x8000_0008,
                Some(0),
                CpuidReg::ECX
            ),
            Some(0)
        );
        assert_eq!(
            CpuidPatch::get_cpuid_reg(
                &cpuid,
                0x8000_001e,
                Some(0),
                CpuidReg::EAX
            ),
            Some(1)
        );
        assert_eq!(
            CpuidPatch::get_cpuid_reg(
                &cpuid,
                0x8000_001e,
                Some(0),
                CpuidReg::EBX
            ),
            Some(0)
        );
        assert_eq!(
            CpuidPatch::get_cpuid_reg(
                &cpuid,
                0x8000_001e,
                Some(0),
                CpuidReg::ECX
            ),
            Some(1)
        );
    }

    #[test]
    fn test_kvm_hint_realtime() {
        fn kvm_features_edx(kvm_hint_realtime: bool) -> u32 {
            let cpuid = vec![CpuIdEntry {
                function: 0x4000_0001,
                ..Default::default()
            }];
            let config = CpuidConfig {
                phys_bits: 46,
                kvm_hyperv: false,
                kvm_hint_realtime,
                amx: false,
                nested: false,
                cpuid_overrides: Box::new([]),
            };
            let updated = required_common_cpuid_updates(
                cpuid,
                &config,
                #[cfg(feature = "kvm")]
                hypervisor::HypervisorType::Kvm,
            );
            CpuidPatch::get_cpuid_reg(
                &updated,
                0x4000_0001,
                Some(0),
                CpuidReg::EDX,
            )
            .unwrap()
        }

        assert_eq!(kvm_features_edx(true), 1 << KVM_HINTS_REALTIME);
        assert_eq!(kvm_features_edx(false), 0);
    }

    /// CPUID with a single register of sub-leaf 0 of `function` set to `value`.
    fn cpuid_with(function: u32, reg: CpuidReg, value: u32) -> Vec<CpuIdEntry> {
        let mut cpuid = Vec::new();
        CpuidPatch::set_cpuid_reg(&mut cpuid, function, Some(0), reg, value);
        cpuid
    }

    // A guest that saw AVX10.2 must not run on a host with AVX10.1 only.
    // EBX[18:16] is always 111b when AVX10 is supported.
    #[test]
    fn test_cpuid_compatibility_avx10_version() {
        let avx10_1 = cpuid_with(0x24, CpuidReg::EBX, 0x7_0001);
        let avx10_2 = cpuid_with(0x24, CpuidReg::EBX, 0x7_0002);

        CpuidFeatureEntry::check_cpuid_compatibility(&avx10_1, &avx10_2, false)
            .expect("should accept a newer AVX10 version on the destination");
        CpuidFeatureEntry::check_cpuid_compatibility(&avx10_2, &avx10_1, false)
            .unwrap_err();
    }

    // The x87 defeature bits do not change what the hardware does, so a
    // difference must not make CPUIDs incompatible in either direction.
    #[test]
    fn test_cpuid_compatibility_ignores_x87_defeatures() {
        let defeatured = cpuid_with(7, CpuidReg::EBX, X87_DEFEATURES_EBX_MASK);
        let featured = cpuid_with(7, CpuidReg::EBX, 0);

        CpuidFeatureEntry::check_cpuid_compatibility(
            &defeatured,
            &featured,
            false,
        )
        .expect("should ignore x87 defeature bits only set on the source");
        CpuidFeatureEntry::check_cpuid_compatibility(
            &featured,
            &defeatured,
            false,
        )
        .expect("should ignore x87 defeature bits only set on the destination");
    }
}
