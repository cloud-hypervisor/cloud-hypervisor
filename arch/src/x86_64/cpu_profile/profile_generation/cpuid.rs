// Copyright © 2026 Cyberus Technology GmbH
//
// SPDX-License-Identifier: Apache-2.0
//

use super::AMD_AND_INTEL;
use crate::x86_64::CpuidReg;
use crate::x86_64::cpu_profile::cpuid_adjustments::CpuidParameters;
use crate::x86_64::cpu_profile::profile_generation::ProfilePolicy;

type ValueDefinition = super::ValueDefinition<u32>;

const CPUID_DEFINITIONS: &[(CpuidParameters, &[ValueDefinition])] = &[
    (
        CpuidParameters {
            leaf: 0,
            sub_leaf: 0..=0,
            register: CpuidReg::EBX,
        },
        &[ValueDefinition {
            name: "cpu_vendorid_0",
            bits_range: 0..=31,
            policy: ProfilePolicy::Inherit,
            vendors: AMD_AND_INTEL,
        }],
    ),
    (
        CpuidParameters {
            leaf: 0,
            sub_leaf: 0..=0,
            register: CpuidReg::ECX,
        },
        &[ValueDefinition {
            name: "cpu_vendorid_2",
            bits_range: 0..=31,
            policy: ProfilePolicy::Inherit,
            vendors: AMD_AND_INTEL,
        }],
    ),
    (
        CpuidParameters {
            leaf: 0,
            sub_leaf: 0..=0,
            register: CpuidReg::EDX,
        },
        &[ValueDefinition {
            name: "cpu_vendorid_1",
            bits_range: 0..=31,
            policy: ProfilePolicy::Inherit,
            vendors: AMD_AND_INTEL,
        }],
    ),
    (
        CpuidParameters {
            leaf: 0x1,
            sub_leaf: 0..=0,
            register: CpuidReg::EAX,
        },
        &[ValueDefinition {
            name: "all_bits",
            bits_range: 0..=31,
            policy: ProfilePolicy::Inherit,
            vendors: AMD_AND_INTEL,
        }],
    ),
    (
        CpuidParameters {
            leaf: 0x1,
            sub_leaf: 0..=0,
            register: CpuidReg::EBX,
        },
        &[
            ValueDefinition {
                name: "brand_id",
                bits_range: 0..=7,
                policy: ProfilePolicy::Static(0),
                vendors: AMD_AND_INTEL,
            },
            ValueDefinition {
                name: "clflush_size",
                bits_range: 8..=15,
                policy: ProfilePolicy::Inherit,
                vendors: AMD_AND_INTEL,
            },
            // This is always set by cloud hypervisor
            ValueDefinition {
                name: "n_logical_cpu",
                bits_range: 16..=23,
                policy: ProfilePolicy::Passthrough,
                vendors: AMD_AND_INTEL,
            },
            // This is always set by cloud hypervisor
            ValueDefinition {
                name: "local_apic_id",
                bits_range: 24..=31,
                policy: ProfilePolicy::Passthrough,
                vendors: AMD_AND_INTEL,
            },
        ],
    ),
];

#[cfg(test)]
mod unit_tests {

    use super::CPUID_DEFINITIONS;

    #[test]
    fn no_duplicate_parameters_defined() {
        for (param, _) in CPUID_DEFINITIONS {
            let matching_parameters = CPUID_DEFINITIONS
                .iter()
                .map(|(p, _)| {
                    if p.leaf == param.leaf
                        && p.register == param.register
                        && p.sub_leaf
                            .clone()
                            .into_iter()
                            .any(|idx| param.sub_leaf.contains(&idx))
                    {
                        assert_eq!(p, param);
                        1_u64
                    } else {
                        0
                    }
                })
                .fold(0_u64, |acc, next| acc.checked_add(next).unwrap());
            assert_eq!(matching_parameters, 1);
        }
    }

    #[test]
    fn no_overlapping_bits_per_defined_entry() {
        for (_, defs) in CPUID_DEFINITIONS {
            let mut position_counts = [0_u8; 32];

            for bit_pos in defs.iter().flat_map(|def| def.bits_range.clone()) {
                let count = &mut position_counts[bit_pos as usize];
                *count = count.checked_add(1).unwrap();
            }
            assert!(position_counts.iter().all(|count| *count <= 1));
        }
    }
}
