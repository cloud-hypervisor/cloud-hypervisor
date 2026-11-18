// Copyright © 2026 Cyberus Technology GmbH
//
// SPDX-License-Identifier: Apache-2.0
//

use std::ops::RangeInclusive;

use hypervisor::CpuVendor;
use hypervisor::arch::x86::msr_index::MSR_IA32_UCODE_REV;

use super::ProfilePolicy;
use crate::x86_64::cpu_profile::profile_generation::AMD_AND_INTEL;

type ValueDefinition = super::ValueDefinition<u64>;

impl ValueDefinition {
    const fn reserved(bits_range: RangeInclusive<u8>) -> Self {
        Self {
            name: Self::RESERVED_TAG,
            bits_range,
            policy: ProfilePolicy::Static(0),
            vendors: AMD_AND_INTEL,
        }
    }
}

const MSR_AMD64_DE_CFG: u32 = 0xc0011029;

pub static FEATURE_MSR_DEFINITIONS: &[(u32, &[ValueDefinition])] = &[
    (
        MSR_AMD64_DE_CFG,
        &[
            ValueDefinition {
                name: "lfence_serialize",
                bits_range: 1..=1,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::AMD],
            },
            ValueDefinition::reserved(2..=31),
        ],
    ),
    (
        MSR_IA32_UCODE_REV,
        &[ValueDefinition {
            name: "patch_sign_id",
            bits_range: 0..=63,
            policy: ProfilePolicy::Inherit,
            vendors: AMD_AND_INTEL,
        }],
    ),
];
