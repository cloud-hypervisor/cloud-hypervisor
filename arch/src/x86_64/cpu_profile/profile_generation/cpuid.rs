// Copyright © 2026 Cyberus Technology GmbH
//
// SPDX-License-Identifier: Apache-2.0
//

use std::array;
use std::ops::RangeInclusive;

use hypervisor::CpuVendor;
use hypervisor::arch::x86::CpuIdEntry;

use super::AMD_AND_INTEL;
use crate::x86_64::CpuidReg;
use crate::x86_64::cpu_profile::cpuid_adjustments::{
    CpuidOutputRegisterAdjustments, CpuidParameters, CpuidProfileData,
};
use crate::x86_64::cpu_profile::profile_generation::ProfilePolicy;

type ValueDefinition = super::ValueDefinition<u32>;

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
    (
        CpuidParameters {
            leaf: 0x1,
            sub_leaf: 0..=0,
            register: CpuidReg::ECX,
        },
        &[
            ValueDefinition {
                name: "sse3, pclmulqdq",
                bits_range: 0..=1,
                policy: ProfilePolicy::Inherit,
                vendors: AMD_AND_INTEL,
            },
            ValueDefinition {
                name: "dtes64, monitor, ds_cpl",
                bits_range: 2..=4,
                policy: ProfilePolicy::Static(0),
                vendors: &[CpuVendor::Intel],
            },
            // Must exist on the host for the VM to boot.
            // Cloud Hypervisor decides whether to set this at
            // runtime depending on the user provided config.
            ValueDefinition {
                name: "vmx",
                bits_range: 5..=5,
                policy: ProfilePolicy::Passthrough,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "smx, est, tm2,",
                bits_range: 6..=8,
                policy: ProfilePolicy::Static(0),
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "ssse3",
                bits_range: 9..=9,
                policy: ProfilePolicy::Inherit,
                vendors: AMD_AND_INTEL,
            },
            ValueDefinition {
                name: "cnxt_id, sdbg",
                bits_range: 10..=11,
                policy: ProfilePolicy::Static(0),
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "fma, cmpxchg16b",
                bits_range: 12..=13,
                policy: ProfilePolicy::Inherit,
                vendors: AMD_AND_INTEL,
            },
            ValueDefinition {
                name: "xtpr, pdcm",
                bits_range: 14..=15,
                policy: ProfilePolicy::Static(0),
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition::reserved(16..=16),
            ValueDefinition {
                name: "pcid, dca",
                bits_range: 17..=18,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "sse4_1, sse4_2",
                bits_range: 19..=20,
                policy: ProfilePolicy::Inherit,
                vendors: AMD_AND_INTEL,
            },
            // Set by Cloud hypervisor
            ValueDefinition {
                name: "x2apic",
                bits_range: 21..=21,
                policy: ProfilePolicy::Passthrough,
                vendors: AMD_AND_INTEL,
            },
            ValueDefinition {
                name: "movbe, popcnt",
                bits_range: 22..=23,
                policy: ProfilePolicy::Inherit,
                vendors: AMD_AND_INTEL,
            },
            // Set by Cloud hypervisor
            ValueDefinition {
                name: "tsc_deadline_timer",
                bits_range: 24..=24,
                policy: ProfilePolicy::Passthrough,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "aes, xsave",
                bits_range: 25..=26,
                policy: ProfilePolicy::Inherit,
                vendors: AMD_AND_INTEL,
            },
            ValueDefinition {
                name: "osxsave",
                bits_range: 27..=27,
                policy: ProfilePolicy::Passthrough,
                vendors: AMD_AND_INTEL,
            },
            ValueDefinition {
                name: "avx, f16c, rdrand",
                bits_range: 28..=30,
                policy: ProfilePolicy::Inherit,
                vendors: AMD_AND_INTEL,
            },
            // Set by Cloud Hypervisor
            ValueDefinition {
                name: "guest_status",
                bits_range: 31..=31,
                policy: ProfilePolicy::Passthrough,
                vendors: AMD_AND_INTEL,
            },
        ],
    ),
    (
        CpuidParameters {
            leaf: 0x1,
            sub_leaf: 0..=0,
            register: CpuidReg::EDX,
        },
        &[
            ValueDefinition {
                name: "fpu, vme, de, pse, tsc, msr, pae, mce, cx8",
                bits_range: 0..=8,
                policy: ProfilePolicy::Inherit,
                vendors: AMD_AND_INTEL,
            },
            // Mutable value reflecting IA32_APIC_BASE[11]
            ValueDefinition {
                name: "apic",
                bits_range: 9..=9,
                policy: ProfilePolicy::Passthrough,
                vendors: AMD_AND_INTEL,
            },
            ValueDefinition::reserved(10..=10),
            ValueDefinition {
                name: "sep, mtrr, pge, mca, cmov, pat, pse36",
                bits_range: 11..=17,
                policy: ProfilePolicy::Inherit,
                vendors: AMD_AND_INTEL,
            },
            ValueDefinition {
                name: "psn",
                bits_range: 18..=18,
                policy: ProfilePolicy::Static(0),
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "clfsh",
                bits_range: 19..=19,
                policy: ProfilePolicy::Inherit,
                vendors: AMD_AND_INTEL,
            },
            ValueDefinition::reserved(20..=20),
            ValueDefinition {
                name: "ds, acpi",
                bits_range: 21..=22,
                policy: ProfilePolicy::Static(0),
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "mmx, fxsr, sse, sse2",
                bits_range: 23..=26,
                policy: ProfilePolicy::Inherit,
                vendors: AMD_AND_INTEL,
            },
            ValueDefinition {
                name: "self-snoop",
                bits_range: 27..=27,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            // Set by Cloud Hypervisor
            ValueDefinition {
                name: "htt",
                bits_range: 28..=28,
                policy: ProfilePolicy::Passthrough,
                vendors: AMD_AND_INTEL,
            },
            ValueDefinition {
                name: "tm",
                bits_range: 29..=29,
                policy: ProfilePolicy::Static(0),
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "pbe",
                bits_range: 31..=31,
                policy: ProfilePolicy::Static(0),
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition::reserved(30..=30),
        ],
    ),
    (
        CpuidParameters {
            leaf: 0x2,
            sub_leaf: 0..=0,
            register: CpuidReg::EAX,
        },
        &[ValueDefinition {
            name: "iteration_count",
            bits_range: 0..=7,
            policy: ProfilePolicy::Static(1),
            vendors: &[CpuVendor::Intel],
        }],
    ),
    (
        CpuidParameters {
            leaf: 0x2,
            sub_leaf: 0..=0,
            register: CpuidReg::EDX,
        },
        &[ValueDefinition {
            name: "descriptor",
            bits_range: 0..=7,
            policy: ProfilePolicy::Static(0xff),
            vendors: &[CpuVendor::Intel],
        }],
    ),
    (
        CpuidParameters {
            leaf: 0x4,
            sub_leaf: 0..=u32::MAX,
            register: CpuidReg::EAX,
        },
        &[
            ValueDefinition {
                name: "cache: type, level, self_init and fully_associative",
                bits_range: 0..=9,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition::reserved(10..=13),
            // Final result may be modified by Cloud Hypervisor
            ValueDefinition {
                name: "num_threads_sharing",
                bits_range: 14..=25,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            // This is always set by cloud hypervisor
            ValueDefinition {
                name: "num_cores_on_die",
                bits_range: 26..=31,
                policy: ProfilePolicy::Passthrough,
                vendors: &[CpuVendor::Intel],
            },
        ],
    ),
    (
        CpuidParameters {
            leaf: 0x4,
            sub_leaf: 0..=u32::MAX,
            register: CpuidReg::EBX,
        },
        &[ValueDefinition {
            name: "cache: linesize, num_partitions, ways",
            bits_range: 0..=31,
            policy: ProfilePolicy::Inherit,
            vendors: &[CpuVendor::Intel],
        }],
    ),
    (
        CpuidParameters {
            leaf: 0x4,
            sub_leaf: 0..=u32::MAX,
            register: CpuidReg::ECX,
        },
        &[ValueDefinition {
            name: "cache_nsets",
            bits_range: 0..=31,
            policy: ProfilePolicy::Inherit,
            vendors: &[CpuVendor::Intel],
        }],
    ),
    (
        CpuidParameters {
            leaf: 0x4,
            sub_leaf: 0..=u32::MAX,
            register: CpuidReg::EDX,
        },
        &[
            ValueDefinition {
                name: "wbinvd_rll_no_guarantee, ll_inclusive, complex_indexing",
                bits_range: 0..=0,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition::reserved(3..=31),
        ],
    ),
    (
        CpuidParameters {
            leaf: 0x6,
            sub_leaf: 0..=0,
            register: CpuidReg::EAX,
        },
        &[ValueDefinition {
            name: "arat",
            bits_range: 2..=2,
            // The timer is emulated by KVM and thus always always-running :)
            policy: ProfilePolicy::Static(1),
            vendors: AMD_AND_INTEL,
        }],
    ),
    (
        CpuidParameters {
            leaf: 0x7,
            sub_leaf: 0..=0,
            register: CpuidReg::EBX,
        },
        &[
            ValueDefinition {
                name: "fsgsbase, tsc_adjust",
                bits_range: 0..=1,
                policy: ProfilePolicy::Inherit,
                vendors: AMD_AND_INTEL,
            },
            // SGX is deprecated so we disable it unconditionally for all CPU profiles
            ValueDefinition {
                name: "sgx",
                bits_range: 2..=2,
                policy: ProfilePolicy::Static(0),
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "bmi1",
                bits_range: 3..=3,
                policy: ProfilePolicy::Inherit,
                vendors: AMD_AND_INTEL,
            },
            // TSX related which is riddled with CVEs.
            ValueDefinition {
                name: "hle",
                bits_range: 4..=4,
                policy: ProfilePolicy::Static(0),
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "avx2",
                bits_range: 5..=5,
                policy: ProfilePolicy::Inherit,
                vendors: AMD_AND_INTEL,
            },
            ValueDefinition {
                name: "fdp_excptn_only",
                bits_range: 6..=6,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "smep, bmi2, erms, invpcid",
                bits_range: 7..=10,
                policy: ProfilePolicy::Inherit,
                vendors: AMD_AND_INTEL,
            },
            // This is TSX related which is deprecated.
            ValueDefinition {
                name: "rtm",
                bits_range: 11..=11,
                policy: ProfilePolicy::Static(0),
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "zero_fcs_fds",
                bits_range: 13..=13,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            // This is deprecated.
            ValueDefinition {
                name: "mpx",
                bits_range: 14..=14,
                policy: ProfilePolicy::Static(0),
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "avx512f, avx512dq, rdseed, adx, smap, avx512ifma",
                bits_range: 16..=21,
                policy: ProfilePolicy::Inherit,
                vendors: AMD_AND_INTEL,
            },
            ValueDefinition::reserved(22..=22),
            ValueDefinition {
                name: "clflushopt, clwb",
                bits_range: 23..=24,
                policy: ProfilePolicy::Inherit,
                vendors: AMD_AND_INTEL,
            },
            ValueDefinition {
                name: "avx512pf",
                bits_range: 26..=26,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "avx512er",
                bits_range: 27..=27,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "avx512cd, sha, avx512bw, avx512vl",
                bits_range: 28..=31,
                policy: ProfilePolicy::Inherit,
                vendors: AMD_AND_INTEL,
            },
        ],
    ),
    (
        CpuidParameters {
            leaf: 0x7,
            sub_leaf: 0..=0,
            register: CpuidReg::ECX,
        },
        &[
            ValueDefinition {
                name: "avx512vbmi",
                bits_range: 1..=1,
                policy: ProfilePolicy::Inherit,
                vendors: AMD_AND_INTEL,
            },
            ValueDefinition {
                name: "umip",
                bits_range: 2..=2,
                policy: ProfilePolicy::Inherit,
                vendors: AMD_AND_INTEL,
            },
            ValueDefinition {
                name: "pku",
                bits_range: 3..=3,
                policy: ProfilePolicy::Inherit,
                vendors: AMD_AND_INTEL,
            },
            // NOTE: This field is mutable in principle and can be changed by the OS
            ValueDefinition {
                name: "ospke",
                bits_range: 4..=4,
                policy: ProfilePolicy::Passthrough,
                vendors: AMD_AND_INTEL,
            },
            // We do not want guests to mess with power adjustments. QEMU also has this policy.
            ValueDefinition {
                name: "waitpkg",
                bits_range: 5..=5,
                policy: ProfilePolicy::Static(0),
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "avx512_vbmi2",
                bits_range: 6..=6,
                policy: ProfilePolicy::Inherit,
                vendors: AMD_AND_INTEL,
            },
            ValueDefinition {
                name: "cet_ss",
                bits_range: 7..=7,
                policy: ProfilePolicy::Inherit,
                vendors: AMD_AND_INTEL,
            },
            ValueDefinition {
                name: "gfni",
                bits_range: 8..=8,
                policy: ProfilePolicy::Inherit,
                vendors: AMD_AND_INTEL,
            },
            ValueDefinition {
                name: "vaes",
                bits_range: 9..=9,
                policy: ProfilePolicy::Inherit,
                vendors: AMD_AND_INTEL,
            },
            ValueDefinition {
                name: "vpclmulqdq",
                bits_range: 10..=10,
                policy: ProfilePolicy::Inherit,
                vendors: AMD_AND_INTEL,
            },
            ValueDefinition {
                name: "avx512_vnni",
                bits_range: 11..=11,
                policy: ProfilePolicy::Inherit,
                vendors: AMD_AND_INTEL,
            },
            ValueDefinition {
                name: "avx512_bitalg",
                bits_range: 12..=12,
                policy: ProfilePolicy::Inherit,
                vendors: AMD_AND_INTEL,
            },
            // TDX related.
            ValueDefinition {
                name: "tme_en",
                bits_range: 13..=13,
                policy: ProfilePolicy::Static(0),
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "avx512_vpopcntdq",
                bits_range: 14..=14,
                policy: ProfilePolicy::Inherit,
                vendors: AMD_AND_INTEL,
            },
            ValueDefinition {
                name: "la57",
                bits_range: 16..=16,
                policy: ProfilePolicy::Inherit,
                vendors: AMD_AND_INTEL,
            },
            // TSX related which is deprecated
            ValueDefinition {
                name: "mawau_val_lm",
                bits_range: 17..=21,
                policy: ProfilePolicy::Static(0),
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "rdpid",
                bits_range: 22..=22,
                policy: ProfilePolicy::Inherit,
                vendors: AMD_AND_INTEL,
            },
            ValueDefinition {
                name: "bus_lock_detect",
                bits_range: 24..=24,
                policy: ProfilePolicy::Inherit,
                vendors: AMD_AND_INTEL,
            },
            ValueDefinition {
                name: "cldemote",
                bits_range: 25..=25,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "movdiri",
                bits_range: 27..=27,
                policy: ProfilePolicy::Inherit,
                vendors: AMD_AND_INTEL,
            },
            ValueDefinition {
                name: "movdir64b",
                bits_range: 28..=28,
                policy: ProfilePolicy::Inherit,
                vendors: AMD_AND_INTEL,
            },
            // Currently not exposed by KVM
            ValueDefinition {
                name: "enqcmd",
                bits_range: 29..=29,
                policy: ProfilePolicy::Static(0),
                vendors: &[CpuVendor::Intel],
            },
            // SGX support is deprecated so we disable it unconditionally for CPU profiles
            ValueDefinition {
                name: "sgx_lc",
                bits_range: 30..=30,
                policy: ProfilePolicy::Static(0),
                vendors: &[CpuVendor::Intel],
            },
            // Currently not supported by KVM
            ValueDefinition {
                name: "pks",
                bits_range: 31..=31,
                policy: ProfilePolicy::Static(0),
                vendors: &[CpuVendor::Intel],
            },
        ],
    ),
    (
        CpuidParameters {
            leaf: 0x7,
            sub_leaf: 0..=0,
            register: CpuidReg::EDX,
        },
        &[
            ValueDefinition::reserved(0..=0),
            ValueDefinition {
                name: "sgx-keys",
                bits_range: 1..=1,
                policy: ProfilePolicy::Static(0),
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "avx512_4vnnw, avx512_4fmaps",
                bits_range: 2..=3,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "fsrm",
                bits_range: 4..=4,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "avx512_vp2intersect",
                bits_range: 8..=8,
                policy: ProfilePolicy::Inherit,
                vendors: AMD_AND_INTEL,
            },
            ValueDefinition {
                name: "srdbs_ctrl",
                bits_range: 9..=9,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "md_clear",
                bits_range: 10..=10,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "rtm_always_abort",
                bits_range: 11..=11,
                policy: ProfilePolicy::Static(0),
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition::reserved(12..=12),
            ValueDefinition {
                name: "rtm_force_abort",
                bits_range: 13..=13,
                policy: ProfilePolicy::Static(0),
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "serialize",
                bits_range: 14..=14,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "hybrid_cpu",
                bits_range: 15..=15,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "tsxldtrk",
                bits_range: 16..=16,
                policy: ProfilePolicy::Static(0),
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition::reserved(17..=17),
            ValueDefinition {
                name: "pconfig, architectural_lbrs",
                bits_range: 18..=19,
                policy: ProfilePolicy::Static(0),
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "cet_ibt",
                bits_range: 20..=20,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition::reserved(21..=21),
            ValueDefinition {
                name: "amx_bf16",
                bits_range: 22..=22,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "avx512_fp16",
                bits_range: 23..=23,
                policy: ProfilePolicy::Inherit,
                vendors: AMD_AND_INTEL,
            },
            ValueDefinition {
                name: "amx_tile, amx_int8",
                bits_range: 24..=25,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "spec_ctrl, intel_stibp",
                bits_range: 26..=27,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "flush_l1d",
                bits_range: 28..=28,
                policy: ProfilePolicy::Inherit,
                vendors: AMD_AND_INTEL,
            },
            ValueDefinition {
                name: "arch_capabilities",
                bits_range: 29..=29,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "core_capabilities",
                bits_range: 30..=30,
                policy: ProfilePolicy::Static(0),
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "spec_ctrl_ssbd",
                bits_range: 31..=31,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
        ],
    ),
    (
        CpuidParameters {
            leaf: 0x7,
            sub_leaf: 1..=1,
            register: CpuidReg::EAX,
        },
        &[
            ValueDefinition {
                name: "sha512, sm3, sm4",
                bits_range: 0..=2,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition::reserved(3..=3),
            ValueDefinition {
                name: "avx_vnni, avx512_bf16",
                bits_range: 4..=5,
                policy: ProfilePolicy::Inherit,
                vendors: AMD_AND_INTEL,
            },
            ValueDefinition {
                name: "lass, cmpccxadd",
                bits_range: 6..=7,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "arch_perf_mon_ext",
                bits_range: 8..=8,
                policy: ProfilePolicy::Static(0),
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition::reserved(9..=9),
            ValueDefinition {
                name: "fzrm, fsrs, fsrc",
                bits_range: 10..=12,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition::reserved(13..=16),
            ValueDefinition {
                name: "fred, lkgs",
                bits_range: 17..=18,
                policy: ProfilePolicy::Inherit,
                vendors: AMD_AND_INTEL,
            },
            ValueDefinition {
                name: "wrmsrns",
                bits_range: 19..=19,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "nmi_src",
                bits_range: 20..=20,
                policy: ProfilePolicy::Static(0),
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "amx_fp16",
                bits_range: 21..=21,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "avx_ifma",
                bits_range: 23..=23,
                policy: ProfilePolicy::Inherit,
                vendors: AMD_AND_INTEL,
            },
            ValueDefinition {
                name: "lam, rd_wr_msrlist",
                bits_range: 26..=27,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition::reserved(28..=29),
            ValueDefinition {
                name: "invd_disable_post_bios_done, movrs",
                bits_range: 30..=31,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
        ],
    ),
    (
        CpuidParameters {
            leaf: 0x7,
            sub_leaf: 1..=1,
            register: CpuidReg::ECX,
        },
        &[
            ValueDefinition::reserved(2..=4),
            ValueDefinition {
                name: "msr_imm",
                bits_range: 5..=5,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition::reserved(6..=31),
        ],
    ),
    (
        CpuidParameters {
            leaf: 0x7,
            sub_leaf: 1..=1,
            register: CpuidReg::EDX,
        },
        &[
            ValueDefinition::reserved(0..=3),
            ValueDefinition {
                name: "avx_vnni_int8",
                bits_range: 4..=4,
                policy: ProfilePolicy::Inherit,
                vendors: AMD_AND_INTEL,
            },
            ValueDefinition {
                name: "avx_ne_convert",
                bits_range: 5..=5,
                policy: ProfilePolicy::Inherit,
                vendors: AMD_AND_INTEL,
            },
            ValueDefinition::reserved(6..=7),
            ValueDefinition {
                name: "amx_complex",
                bits_range: 8..=8,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition::reserved(9..=9),
            ValueDefinition {
                name: "avx_vnni_int16",
                bits_range: 10..=10,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition::reserved(11..=12),
            ValueDefinition {
                name: "prefetchit_0_1",
                bits_range: 14..=14,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition::reserved(15..=18),
            ValueDefinition {
                name: "avx10",
                bits_range: 19..=19,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition::reserved(20..=20),
            ValueDefinition {
                name: "apx_f",
                bits_range: 21..=21,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition::reserved(22..=31),
        ],
    ),
    (
        CpuidParameters {
            leaf: 0x7,
            sub_leaf: 2..=2,
            register: CpuidReg::EDX,
        },
        &[
            ValueDefinition {
                name: "intel_psfd, ipred_ctrl, rrsba_ctrl, ddpd_u, bhi_ctrl, mcdt_no",
                bits_range: 0..=5,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition::reserved(6..=31),
        ],
    ),
    // Leaf 0xb must be set by CHV itself (and do all necessary checks)
    (
        CpuidParameters {
            leaf: 0xb,
            sub_leaf: 0..=u32::MAX,
            register: CpuidReg::EAX,
        },
        &[ValueDefinition {
            name: "x2apic_id_shift",
            bits_range: 0..=4,
            policy: ProfilePolicy::Passthrough,
            vendors: AMD_AND_INTEL,
        }],
    ),
    (
        CpuidParameters {
            leaf: 0xb,
            sub_leaf: 0..=u32::MAX,
            register: CpuidReg::EBX,
        },
        &[
            ValueDefinition {
                name: "domain_lcpus_count",
                bits_range: 0..=15,
                policy: ProfilePolicy::Passthrough,
                vendors: AMD_AND_INTEL,
            },
            ValueDefinition::reserved(16..=31),
        ],
    ),
    (
        CpuidParameters {
            leaf: 0xb,
            sub_leaf: 0..=u32::MAX,
            register: CpuidReg::ECX,
        },
        &[
            ValueDefinition {
                name: "domain_nr, domain_type",
                bits_range: 0..=15,
                policy: ProfilePolicy::Passthrough,
                vendors: AMD_AND_INTEL,
            },
            ValueDefinition::reserved(16..=31),
        ],
    ),
    // Set by Cloud Hypervisor
    (
        CpuidParameters {
            leaf: 0xb,
            sub_leaf: 0..=u32::MAX,
            register: CpuidReg::EDX,
        },
        &[ValueDefinition {
            name: "x2apic_id",
            bits_range: 0..=31,
            policy: ProfilePolicy::Passthrough,
            vendors: AMD_AND_INTEL,
        }],
    ),
    (
        CpuidParameters {
            leaf: 0xd,
            sub_leaf: 0..=0,
            register: CpuidReg::EAX,
        },
        &[
            ValueDefinition {
                name: "xcr0: x87, sse, avx",
                bits_range: 0..=2,
                policy: ProfilePolicy::Inherit,
                vendors: AMD_AND_INTEL,
            },
            ValueDefinition {
                name: "mpx_state",
                bits_range: 3..=4,
                policy: ProfilePolicy::Static(0),
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "xcr0: avx512_opmask, avx512_zmm_hi256, avx512_hi16_zmm",
                bits_range: 5..=7,
                policy: ProfilePolicy::Inherit,
                vendors: AMD_AND_INTEL,
            },
            ValueDefinition {
                name: "xcr0_pkru",
                bits_range: 9..=9,
                policy: ProfilePolicy::Inherit,
                vendors: AMD_AND_INTEL,
            },
            ValueDefinition {
                name: "xcr0: tileconfig, tiledata",
                bits_range: 17..=18,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "xcr0_apx",
                bits_range: 19..=19,
                policy: ProfilePolicy::Inherit,
                vendors: AMD_AND_INTEL,
            },
            ValueDefinition::reserved(20..=31),
        ],
    ),
    (
        CpuidParameters {
            leaf: 0xd,
            sub_leaf: 0..=0,
            register: CpuidReg::EBX,
        },
        // This is mutable and must be passthrough
        &[ValueDefinition {
            name: "xsave_sz_xcr0_enabled",
            bits_range: 0..=31,
            policy: ProfilePolicy::Passthrough,
            vendors: AMD_AND_INTEL,
        }],
    ),
    (
        CpuidParameters {
            leaf: 0xd,
            sub_leaf: 0..=0,
            register: CpuidReg::ECX,
        },
        &[ValueDefinition {
            name: "xsave_sz_max",
            bits_range: 0..=31,
            policy: ProfilePolicy::Passthrough,
            vendors: AMD_AND_INTEL,
        }],
    ),
    (
        CpuidParameters {
            leaf: 0xd,
            sub_leaf: 0..=0,
            register: CpuidReg::EDX,
        },
        &[ValueDefinition::reserved(0..=31)],
    ),
    (
        CpuidParameters {
            leaf: 0xd,
            sub_leaf: 1..=1,
            register: CpuidReg::EAX,
        },
        &[
            ValueDefinition {
                name: "xsaveopt, xsavec, xgetbv, xsaves",
                bits_range: 0..=3,
                policy: ProfilePolicy::Inherit,
                vendors: AMD_AND_INTEL,
            },
            ValueDefinition {
                name: "xfd",
                bits_range: 4..=4,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition::reserved(5..=31),
        ],
    ),
    (
        CpuidParameters {
            leaf: 0xd,
            sub_leaf: 1..=1,
            register: CpuidReg::EBX,
        },
        &[ValueDefinition {
            name: "xsave_sz_xcr0_xmms_enabled",
            bits_range: 0..=31,
            policy: ProfilePolicy::Passthrough,
            vendors: AMD_AND_INTEL,
        }],
    ),
    (
        CpuidParameters {
            leaf: 0xd,
            sub_leaf: 1..=1,
            register: CpuidReg::ECX,
        },
        &[
            ValueDefinition {
                name: "xss: cet_u, cet_p",
                bits_range: 11..=12,
                policy: ProfilePolicy::Inherit,
                vendors: AMD_AND_INTEL,
            },
            ValueDefinition::reserved(19..=31),
        ],
    ),
    (
        CpuidParameters {
            leaf: 0xd,
            sub_leaf: 1..=1,
            register: CpuidReg::EDX,
        },
        &[ValueDefinition::reserved(0..=31)],
    ),
    (
        CpuidParameters {
            leaf: 0x1d,
            sub_leaf: 0..=0,
            register: CpuidReg::EBX,
        },
        &[ValueDefinition::reserved(0..=31)],
    ),
    (
        CpuidParameters {
            leaf: 0x1d,
            sub_leaf: 0..=0,
            register: CpuidReg::ECX,
        },
        &[ValueDefinition::reserved(0..=31)],
    ),
    (
        CpuidParameters {
            leaf: 0x1d,
            sub_leaf: 0..=0,
            register: CpuidReg::EDX,
        },
        &[ValueDefinition::reserved(0..=31)],
    ),
    (
        CpuidParameters {
            leaf: 0x1d,
            sub_leaf: 1..=1,
            register: CpuidReg::EAX,
        },
        &[ValueDefinition {
            name: "amx_palette_size, amx_tile_size",
            bits_range: 0..=31,
            policy: ProfilePolicy::Inherit,
            vendors: &[CpuVendor::Intel],
        }],
    ),
    (
        CpuidParameters {
            leaf: 0x1d,
            sub_leaf: 1..=1,
            register: CpuidReg::EBX,
        },
        &[ValueDefinition {
            name: "amx_tile_row_size, amx_palette_nr_tiles",
            bits_range: 0..=31,
            policy: ProfilePolicy::Inherit,
            vendors: &[CpuVendor::Intel],
        }],
    ),
    (
        CpuidParameters {
            leaf: 0x1d,
            sub_leaf: 1..=1,
            register: CpuidReg::ECX,
        },
        &[
            ValueDefinition {
                name: "amx_tile_nr_rows",
                bits_range: 0..=15,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition::reserved(16..=31),
        ],
    ),
    (
        CpuidParameters {
            leaf: 0x1d,
            sub_leaf: 1..=1,
            register: CpuidReg::EDX,
        },
        &[ValueDefinition::reserved(0..=31)],
    ),
    (
        CpuidParameters {
            leaf: 0x1e,
            sub_leaf: 0..=0,
            register: CpuidReg::EBX,
        },
        &[
            ValueDefinition {
                name: "tmul_maxk, tmul_maxn",
                bits_range: 0..=23,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition::reserved(24..=31),
        ],
    ),
    (
        CpuidParameters {
            leaf: 0x1e,
            sub_leaf: 0..=0,
            register: CpuidReg::ECX,
        },
        &[ValueDefinition::reserved(0..=31)],
    ),
    (
        CpuidParameters {
            leaf: 0x1e,
            sub_leaf: 0..=0,
            register: CpuidReg::EDX,
        },
        &[ValueDefinition::reserved(0..=31)],
    ),
    (
        CpuidParameters {
            leaf: 0x1e,
            sub_leaf: 1..=1,
            register: CpuidReg::EAX,
        },
        &[
            ValueDefinition {
                name: "amx: int8, bf16, complex, fp16, fp8, transpose, tf32, avx512, movrs",
                bits_range: 0..=8,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition::reserved(9..=31),
        ],
    ),
    // The values in leaf 0x1f must be set by CHV itself.
    (
        CpuidParameters {
            leaf: 0x1f,
            sub_leaf: 0..=u32::MAX,
            register: CpuidReg::EAX,
        },
        &[
            ValueDefinition {
                name: "x2apic_id_shift",
                bits_range: 0..=4,
                policy: ProfilePolicy::Passthrough,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition::reserved(5..=31),
        ],
    ),
    (
        CpuidParameters {
            leaf: 0x1f,
            sub_leaf: 0..=u32::MAX,
            register: CpuidReg::EBX,
        },
        &[
            ValueDefinition {
                name: "domain_lcpus_count",
                bits_range: 0..=15,
                policy: ProfilePolicy::Passthrough,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition::reserved(16..=31),
        ],
    ),
    (
        CpuidParameters {
            leaf: 0x1f,
            sub_leaf: 0..=u32::MAX,
            register: CpuidReg::ECX,
        },
        &[
            ValueDefinition {
                name: "domain_level, domain_type",
                bits_range: 0..=15,
                policy: ProfilePolicy::Passthrough,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition::reserved(16..=31),
        ],
    ),
    (
        CpuidParameters {
            leaf: 0x1f,
            sub_leaf: 0..=u32::MAX,
            register: CpuidReg::EDX,
        },
        &[ValueDefinition {
            name: "x2apic_id",
            bits_range: 0..=31,
            policy: ProfilePolicy::Passthrough,
            vendors: &[CpuVendor::Intel],
        }],
    ),
    (
        CpuidParameters {
            leaf: 0x24,
            sub_leaf: 0..=0,
            register: CpuidReg::EAX,
        },
        &[ValueDefinition {
            name: "converged_vector_isa_max_sub_leaves",
            bits_range: 0..=31,
            policy: ProfilePolicy::Inherit,
            vendors: AMD_AND_INTEL,
        }],
    ),
    (
        CpuidParameters {
            leaf: 0x24,
            sub_leaf: 0..=0,
            register: CpuidReg::EBX,
        },
        &[
            ValueDefinition {
                name: "avx_10_version",
                bits_range: 0..=7,
                policy: ProfilePolicy::Inherit,
                vendors: AMD_AND_INTEL,
            },
            ValueDefinition::reserved(8..=15),
            ValueDefinition {
                name: "avx_10_lengths",
                bits_range: 16..=18,
                policy: ProfilePolicy::Inherit,
                vendors: AMD_AND_INTEL,
            },
            ValueDefinition::reserved(19..=31),
        ],
    ),
    (
        CpuidParameters {
            leaf: 0x24,
            sub_leaf: 0..=0,
            register: CpuidReg::ECX,
        },
        &[ValueDefinition::reserved(0..=31)],
    ),
    (
        CpuidParameters {
            leaf: 0x24,
            sub_leaf: 0..=0,
            register: CpuidReg::EDX,
        },
        &[ValueDefinition::reserved(0..=31)],
    ),
    (
        CpuidParameters {
            leaf: 0x4000_0000,
            sub_leaf: 0..=0,
            register: CpuidReg::EBX,
        },
        &[ValueDefinition {
            name: "hypervisor_string_ebx",
            bits_range: 0..=31,
            policy: ProfilePolicy::Inherit,
            vendors: AMD_AND_INTEL,
        }],
    ),
    (
        CpuidParameters {
            leaf: 0x4000_0000,
            sub_leaf: 0..=0,
            register: CpuidReg::ECX,
        },
        &[ValueDefinition {
            name: "hypervisor_string_ecx",
            bits_range: 0..=31,
            policy: ProfilePolicy::Inherit,
            vendors: AMD_AND_INTEL,
        }],
    ),
    (
        CpuidParameters {
            leaf: 0x4000_0000,
            sub_leaf: 0..=0,
            register: CpuidReg::EDX,
        },
        &[ValueDefinition {
            name: "hypervisor_string_edx",
            bits_range: 0..=31,
            policy: ProfilePolicy::Inherit,
            vendors: AMD_AND_INTEL,
        }],
    ),
    (
        CpuidParameters {
            leaf: 0x4000_0001,
            sub_leaf: 0..=0,
            register: CpuidReg::EAX,
        },
        &[
            ValueDefinition {
                name: "kvm: clocksource, nop_io_delay, mmu_op, clocksource2, async_pf,
                steal_time, pv_eoi, pv_unhalt, ",
                bits_range: 0..=7,
                policy: ProfilePolicy::Inherit,
                vendors: AMD_AND_INTEL,
            },
            ValueDefinition::reserved(8..=8),
            ValueDefinition {
                name: "kvm: pv_tlb_flush, async_pf_vmexit, pv_send_ipi, poll_control,
                pv_sched_yield, async_pf_int, msi_ext_dest_id, hc_map_pga_range,
                migration_control",
                bits_range: 9..=17,
                policy: ProfilePolicy::Inherit,
                vendors: AMD_AND_INTEL,
            },
            ValueDefinition::reserved(18..=23),
            ValueDefinition {
                name: "kvm_feature_clocksource_stable_bit",
                bits_range: 24..=24,
                policy: ProfilePolicy::Inherit,
                vendors: AMD_AND_INTEL,
            },
            ValueDefinition::reserved(25..=31),
        ],
    ),
    (
        CpuidParameters {
            leaf: 0x4000_0001,
            sub_leaf: 0..=0,
            register: CpuidReg::EDX,
        },
        &[
            ValueDefinition {
                name: "kvm_hints_realtime",
                bits_range: 0..=0,
                policy: ProfilePolicy::Inherit,
                vendors: AMD_AND_INTEL,
            },
            ValueDefinition::reserved(1..=31),
        ],
    ),
    (
        CpuidParameters {
            leaf: 0x8000_0000,
            sub_leaf: 0..=0,
            register: CpuidReg::EBX,
        },
        &[ValueDefinition {
            name: "cpu_vendorid_0",
            bits_range: 0..=31,
            policy: ProfilePolicy::Inherit,
            vendors: &[CpuVendor::AMD],
        }],
    ),
    (
        CpuidParameters {
            leaf: 0x8000_0000,
            sub_leaf: 0..=0,
            register: CpuidReg::ECX,
        },
        &[ValueDefinition {
            name: "cpu_vendorid_2",
            bits_range: 0..=31,
            policy: ProfilePolicy::Inherit,
            vendors: &[CpuVendor::AMD],
        }],
    ),
    (
        CpuidParameters {
            leaf: 0x8000_0000,
            sub_leaf: 0..=0,
            register: CpuidReg::EDX,
        },
        &[ValueDefinition {
            name: "cpu_vendorid_1",
            bits_range: 0..=31,
            policy: ProfilePolicy::Inherit,
            vendors: &[CpuVendor::AMD],
        }],
    ),
    (
        CpuidParameters {
            leaf: 0x8000_0001,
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
            leaf: 0x80000001,
            sub_leaf: 0..=0,
            register: CpuidReg::ECX,
        },
        &[
            ValueDefinition {
                name: "lahf_lm",
                bits_range: 0..=0,
                policy: ProfilePolicy::Inherit,
                vendors: AMD_AND_INTEL,
            },
            // Set by CH at runtime depending on topology setup
            ValueDefinition {
                name: "cmp_legacy",
                bits_range: 1..=1,
                policy: ProfilePolicy::Passthrough,
                vendors: &[CpuVendor::AMD],
            },
            // Must be supported in order to launch CH on AMD processors.
            // The guest should see this depending on runtime config.
            ValueDefinition {
                name: "svm",
                bits_range: 2..=2,
                policy: ProfilePolicy::Passthrough,
                vendors: &[CpuVendor::AMD],
            },
            ValueDefinition {
                name: "cr8_legacy",
                bits_range: 4..=4,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::AMD],
            },
            ValueDefinition {
                name: "lzcnt",
                bits_range: 5..=5,
                policy: ProfilePolicy::Inherit,
                vendors: AMD_AND_INTEL,
            },
            ValueDefinition {
                name: "sse4a, misaligned_sse_mode,",
                bits_range: 6..=7,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::AMD],
            },
            ValueDefinition {
                name: "prefetchw",
                bits_range: 8..=8,
                policy: ProfilePolicy::Inherit,
                vendors: AMD_AND_INTEL,
            },
            ValueDefinition {
                name: "osvw",
                bits_range: 9..=9,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::AMD],
            },
            ValueDefinition {
                name: "ibs",
                bits_range: 10..=10,
                policy: ProfilePolicy::Static(0),
                vendors: &[CpuVendor::AMD],
            },
            ValueDefinition {
                name: "xop",
                bits_range: 11..=11,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::AMD],
            },
            ValueDefinition::reserved(12..=14),
            ValueDefinition {
                name: "lwp",
                bits_range: 15..=15,
                policy: ProfilePolicy::Static(0),
                vendors: &[CpuVendor::AMD],
            },
            ValueDefinition {
                name: "fma4",
                bits_range: 16..=16,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::AMD],
            },
            ValueDefinition::reserved(17..=20),
            ValueDefinition {
                name: "tbm, topology_extensions",
                bits_range: 21..=22,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::AMD],
            },
            ValueDefinition {
                name: "perf_ctr_ext: core, nb",
                bits_range: 23..=24,
                policy: ProfilePolicy::Static(0),
                vendors: &[CpuVendor::AMD],
            },
            ValueDefinition::reserved(25..=25),
            ValueDefinition {
                name: "data_bkpt_ext, perf_tsc, perf_ctr_ext_llc",
                bits_range: 26..=28,
                policy: ProfilePolicy::Static(0),
                vendors: &[CpuVendor::AMD],
            },
            ValueDefinition::reserved(29..=31),
        ],
    ),
    (
        CpuidParameters {
            leaf: 0x80000001,
            sub_leaf: 0..=0,
            register: CpuidReg::EDX,
        },
        &[
            ValueDefinition {
                name: "fpu, vme, de, pse, tsc, msr, pae, mce, cx8",
                bits_range: 0..=8,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::AMD],
            },
            // Mutable value reflecting IA32_APIC_BASE[11]
            ValueDefinition {
                name: "apic",
                bits_range: 9..=9,
                policy: ProfilePolicy::Passthrough,
                vendors: &[CpuVendor::AMD],
            },
            ValueDefinition::reserved(10..=10),
            ValueDefinition {
                name: "syscall",
                bits_range: 11..=11,
                policy: ProfilePolicy::Inherit,
                vendors: AMD_AND_INTEL,
            },
            ValueDefinition {
                name: "mtrr, pge, mca, cmov, pat, pse36",
                bits_range: 12..=17,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::AMD],
            },
            ValueDefinition::reserved(18..=19),
            ValueDefinition {
                name: "nx",
                bits_range: 20..=20,
                policy: ProfilePolicy::Inherit,
                vendors: AMD_AND_INTEL,
            },
            ValueDefinition::reserved(21..=21),
            ValueDefinition {
                name: "mmxext, mmx, fxsr, ffxsr, pdpe1gb, rdtscp",
                bits_range: 22..=27,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::AMD],
            },
            ValueDefinition::reserved(28..=28),
            ValueDefinition {
                name: "lm, 32nowext, 3dnow",
                bits_range: 29..=31,
                policy: ProfilePolicy::Inherit,
                vendors: AMD_AND_INTEL,
            },
        ],
    ),
    (
        CpuidParameters {
            leaf: 0x80000005,
            sub_leaf: 0..=0,
            register: CpuidReg::EAX,
        },
        &[ValueDefinition {
            name: "l1_tlb_2m_4m_size_assoc_i_d",
            bits_range: 0..=31,
            policy: ProfilePolicy::Inherit,
            vendors: &[CpuVendor::AMD],
        }],
    ),
    (
        CpuidParameters {
            leaf: 0x80000005,
            sub_leaf: 0..=0,
            register: CpuidReg::EBX,
        },
        &[ValueDefinition {
            name: "l1_tlb4k_size_assoc_i_d",
            bits_range: 0..=31,
            policy: ProfilePolicy::Inherit,
            vendors: &[CpuVendor::AMD],
        }],
    ),
    (
        CpuidParameters {
            leaf: 0x80000005,
            sub_leaf: 0..=0,
            register: CpuidReg::ECX,
        },
        &[ValueDefinition {
            name: "l1d_cache: line_size, lines_per_tag, assoc, size",
            bits_range: 0..=31,
            policy: ProfilePolicy::Inherit,
            vendors: &[CpuVendor::AMD],
        }],
    ),
    (
        CpuidParameters {
            leaf: 0x80000005,
            sub_leaf: 0..=0,
            register: CpuidReg::EDX,
        },
        &[ValueDefinition {
            name: "l1i_cache: line_size, lines_per_tag, assoc, size",
            bits_range: 0..=31,
            policy: ProfilePolicy::Inherit,
            vendors: &[CpuVendor::AMD],
        }],
    ),
    (
        CpuidParameters {
            leaf: 0x80000006,
            sub_leaf: 0..=0,
            register: CpuidReg::EAX,
        },
        &[ValueDefinition {
            name: "l2_tlb2m__4m_size_assoc_i_d",
            bits_range: 0..=31,
            policy: ProfilePolicy::Inherit,
            vendors: &[CpuVendor::AMD],
        }],
    ),
    (
        CpuidParameters {
            leaf: 0x80000006,
            sub_leaf: 0..=0,
            register: CpuidReg::EBX,
        },
        &[ValueDefinition {
            name: "l2_tlb_4k_size_assoc_i_d",
            bits_range: 0..=31,
            policy: ProfilePolicy::Inherit,
            vendors: &[CpuVendor::AMD],
        }],
    ),
    (
        CpuidParameters {
            leaf: 0x80000006,
            sub_leaf: 0..=0,
            register: CpuidReg::ECX,
        },
        &[ValueDefinition {
            name: "l2: line_size, lines_per_tag, assoc, size",
            bits_range: 0..=31,
            policy: ProfilePolicy::Inherit,
            vendors: AMD_AND_INTEL,
        }],
    ),
    (
        CpuidParameters {
            leaf: 0x80000006,
            sub_leaf: 0..=0,
            register: CpuidReg::EDX,
        },
        &[
            ValueDefinition {
                name: "l3: line_size, lines_per_tag, assoc",
                bits_range: 0..=15,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::AMD],
            },
            ValueDefinition::reserved(16..=17),
            ValueDefinition {
                name: "l3_size",
                bits_range: 18..=31,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::AMD],
            },
        ],
    ),
    (
        CpuidParameters {
            leaf: 0x80000007,
            sub_leaf: 0..=0,
            register: CpuidReg::EDX,
        },
        &[ValueDefinition {
            name: "invtsc",
            bits_range: 8..=8,
            policy: ProfilePolicy::Inherit,
            vendors: AMD_AND_INTEL,
        }],
    ),
    (
        CpuidParameters {
            leaf: 0x80000008,
            sub_leaf: 0..=0,
            register: CpuidReg::EAX,
        },
        &[
            // Set by Cloud Hypervisor
            ValueDefinition {
                name: "phys_addr_bits",
                bits_range: 0..=7,
                policy: ProfilePolicy::Passthrough,
                vendors: AMD_AND_INTEL,
            },
            ValueDefinition {
                name: "virt_addr_bits",
                bits_range: 8..=15,
                policy: ProfilePolicy::Inherit,
                vendors: AMD_AND_INTEL,
            },
            // Set by Cloud Hypervisor
            ValueDefinition {
                name: "guest_phys_addr_bits",
                bits_range: 16..=23,
                policy: ProfilePolicy::Passthrough,
                vendors: AMD_AND_INTEL,
            },
            ValueDefinition::reserved(24..=31),
        ],
    ),
    (
        CpuidParameters {
            leaf: 0x80000008,
            sub_leaf: 0..=0,
            register: CpuidReg::EBX,
        },
        &[
            ValueDefinition {
                name: "clzero",
                bits_range: 0..=0,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::AMD],
            },
            ValueDefinition {
                name: "inst_ret_cnt_msr",
                bits_range: 1..=1,
                policy: ProfilePolicy::Static(0),
                vendors: &[CpuVendor::AMD],
            },
            ValueDefinition {
                name: "rstr_fp_err_ptrs",
                bits_range: 2..=2,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::AMD],
            },
            ValueDefinition {
                name: "invlpgb, rdpru",
                bits_range: 3..=4,
                policy: ProfilePolicy::Static(0),
                vendors: &[CpuVendor::AMD],
            },
            ValueDefinition::reserved(5..=8),
            ValueDefinition {
                name: "wbnoinvd",
                bits_range: 9..=9,
                policy: ProfilePolicy::Inherit,
                vendors: AMD_AND_INTEL,
            },
            ValueDefinition::reserved(10..=11),
            ValueDefinition {
                name: "ibpb",
                bits_range: 12..=12,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::AMD],
            },
            ValueDefinition::reserved(13..=13),
            ValueDefinition {
                name: "ibrs, stibp, ibrs_always_on, stibp_always_on, ibrs_pref, ibrs_same_mode, efer_lmsle_unsupported",
                bits_range: 14..=20,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::AMD],
            },
            ValueDefinition::reserved(21..=23),
            ValueDefinition {
                name: "ssbd, ssbd_virt_spec_ctrl, ssbd_not_required",
                bits_range: 24..=26,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::AMD],
            },
            ValueDefinition {
                name: "cppc",
                bits_range: 27..=27,
                policy: ProfilePolicy::Static(0),
                vendors: &[CpuVendor::AMD],
            },
            ValueDefinition {
                name: "psfd, btc_no, ibpb_ret",
                bits_range: 28..=30,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::AMD],
            },
            ValueDefinition::reserved(31..=31),
        ],
    ),
    // These are all set by Cloud Hypervisor according to
    // runtime configuration
    (
        CpuidParameters {
            leaf: 0x80000008,
            sub_leaf: 0..=0,
            register: CpuidReg::ECX,
        },
        &[
            ValueDefinition {
                name: "nc",
                bits_range: 0..=7,
                policy: ProfilePolicy::Passthrough,
                vendors: &[CpuVendor::AMD],
            },
            ValueDefinition::reserved(8..=11),
            ValueDefinition {
                name: "apic_id_size, perf_tsc_size",
                bits_range: 12..=17,
                policy: ProfilePolicy::Passthrough,
                vendors: &[CpuVendor::AMD],
            },
            ValueDefinition::reserved(18..=31),
        ],
    ),
    (
        CpuidParameters {
            leaf: 0x8000000a,
            sub_leaf: 0..=0,
            register: CpuidReg::EAX,
        },
        &[
            ValueDefinition {
                name: "svm_rev",
                bits_range: 0..=7,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::AMD],
            },
            ValueDefinition::reserved(8..=31),
        ],
    ),
    (
        CpuidParameters {
            leaf: 0x8000000a,
            sub_leaf: 0..=0,
            register: CpuidReg::EBX,
        },
        &[ValueDefinition {
            name: "nasid",
            bits_range: 0..=31,
            policy: ProfilePolicy::Inherit,
            vendors: &[CpuVendor::AMD],
        }],
    ),
    (
        CpuidParameters {
            leaf: 0x8000000a,
            sub_leaf: 0..=0,
            register: CpuidReg::EDX,
        },
        &[
            ValueDefinition {
                name: "np, lbr_virt, nrips, tsc_rate_msr, vmcb_clean, flush_by_asid",
                bits_range: 0..=6,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::AMD],
            },
            ValueDefinition {
                name: "decode_assists, pmc_virt",
                bits_range: 7..=8,
                policy: ProfilePolicy::Static(0),
                vendors: &[CpuVendor::AMD],
            },
            ValueDefinition::reserved(9..=9),
            ValueDefinition {
                name: "pause_filter",
                bits_range: 10..=10,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::AMD],
            },
            ValueDefinition::reserved(11..=11),
            ValueDefinition {
                name: "pause_filter_threshold",
                bits_range: 12..=12,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::AMD],
            },
            ValueDefinition::reserved(13..=14),
            ValueDefinition {
                name: "vmsave_virt, vgif, gmet",
                bits_range: 15..=17,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::AMD],
            },
            ValueDefinition::reserved(18..=24),
            ValueDefinition {
                name: "vnmi",
                bits_range: 25..=25,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::AMD],
            },
            ValueDefinition::reserved(26..=27),
            ValueDefinition {
                name: "nested_virt_vmcb_addr_chk",
                bits_range: 28..=28,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::AMD],
            },
            ValueDefinition::reserved(29..=31),
        ],
    ),
    (
        CpuidParameters {
            leaf: 0x8000_0019,
            sub_leaf: 0..=0,
            register: CpuidReg::EAX,
        },
        &[ValueDefinition {
            name: "l1_tlb_1g_size_assoc_i_d",
            bits_range: 0..=31,
            policy: ProfilePolicy::Inherit,
            vendors: &[CpuVendor::AMD],
        }],
    ),
    (
        CpuidParameters {
            leaf: 0x8000_0019,
            sub_leaf: 0..=0,
            register: CpuidReg::EBX,
        },
        &[ValueDefinition {
            name: "l2_tlb_1g_size_assoc_i_d",
            bits_range: 0..=31,
            policy: ProfilePolicy::Inherit,
            vendors: &[CpuVendor::AMD],
        }],
    ),
    (
        CpuidParameters {
            leaf: 0x8000_001a,
            sub_leaf: 0..=0,
            register: CpuidReg::EAX,
        },
        &[
            ValueDefinition {
                name: "fp128, movu, fp256",
                bits_range: 0..=2,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::AMD],
            },
            ValueDefinition::reserved(3..=31),
        ],
    ),
    (
        CpuidParameters {
            leaf: 0x8000_001d,
            sub_leaf: 0..=u32::MAX,
            register: CpuidReg::EAX,
        },
        &[
            ValueDefinition {
                name: "cache: type, level, self_init, fully_assoc",
                bits_range: 0..=9,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::AMD],
            },
            ValueDefinition::reserved(10..=13),
            // Note that runtime CPU topology also
            // influences what is ultimately displayed
            // to the guest.
            ValueDefinition {
                name: "num_sharing_cache",
                bits_range: 14..=25,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::AMD],
            },
            ValueDefinition::reserved(26..=31),
        ],
    ),
    (
        CpuidParameters {
            leaf: 0x8000_001d,
            sub_leaf: 0..=u32::MAX,
            register: CpuidReg::EBX,
        },
        &[ValueDefinition {
            name: "cache: line_size, phys_partitions, num_ways",
            bits_range: 0..=31,
            policy: ProfilePolicy::Inherit,
            vendors: &[CpuVendor::AMD],
        }],
    ),
    (
        CpuidParameters {
            leaf: 0x8000_001d,
            sub_leaf: 0..=u32::MAX,
            register: CpuidReg::ECX,
        },
        &[ValueDefinition {
            name: "cache_num_sets",
            bits_range: 0..=31,
            policy: ProfilePolicy::Inherit,
            vendors: &[CpuVendor::AMD],
        }],
    ),
    (
        CpuidParameters {
            leaf: 0x8000_001d,
            sub_leaf: 0..=u32::MAX,
            register: CpuidReg::EDX,
        },
        &[
            ValueDefinition {
                name: "cache_inclusive",
                bits_range: 1..=1,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::AMD],
            },
            ValueDefinition {
                name: "wbinvd",
                bits_range: 2..=2,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::AMD],
            },
            ValueDefinition::reserved(3..=31),
        ],
    ),
    (
        CpuidParameters {
            leaf: 0x8000_001e,
            sub_leaf: 0..=0,
            register: CpuidReg::EAX,
        },
        &[ValueDefinition {
            name: "extended_apic_id",
            bits_range: 0..=31,
            policy: ProfilePolicy::Passthrough,
            vendors: &[CpuVendor::AMD],
        }],
    ),
    (
        CpuidParameters {
            leaf: 0x8000_001e,
            sub_leaf: 0..=0,
            register: CpuidReg::EBX,
        },
        &[
            ValueDefinition {
                name: "compute_unit_id, threads_per_compute_unit",
                bits_range: 0..=15,
                policy: ProfilePolicy::Passthrough,
                vendors: &[CpuVendor::AMD],
            },
            ValueDefinition::reserved(16..=31),
        ],
    ),
    (
        CpuidParameters {
            leaf: 0x8000_001e,
            sub_leaf: 0..=0,
            register: CpuidReg::ECX,
        },
        &[
            ValueDefinition {
                name: "node_id, nodes_per_processor",
                bits_range: 0..=10,
                policy: ProfilePolicy::Passthrough,
                vendors: &[CpuVendor::AMD],
            },
            ValueDefinition::reserved(11..=31),
        ],
    ),
    (
        CpuidParameters {
            leaf: 0x8000_0021,
            sub_leaf: 0..=0,
            register: CpuidReg::EAX,
        },
        &[
            ValueDefinition {
                name: "no_nested_data_bp, fs_gs_base_write_not_serializing, lfence_always_serializing",
                bits_range: 0..=2,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::AMD],
            },
            ValueDefinition::reserved(3..=4),
            ValueDefinition {
                name: "verw_clear, null_select_clears_base",
                bits_range: 5..=6,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::AMD],
            },
            ValueDefinition::reserved(7..=7),
            ValueDefinition {
                name: "automatic_ibrs, no_smm_ctl_msr",
                bits_range: 8..=9,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::AMD],
            },
            ValueDefinition::reserved(10..=16),
            ValueDefinition {
                name: "cpuid_user_dis",
                bits_range: 17..=17,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::AMD],
            },
            ValueDefinition::reserved(18..=19),
            ValueDefinition {
                name: "prefetchi",
                bits_range: 20..=20,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::AMD],
            },
            ValueDefinition::reserved(21..=22),
            ValueDefinition {
                name: "avx512_bmm, eraps",
                bits_range: 23..=24,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::AMD],
            },
            ValueDefinition::reserved(25..=26),
            ValueDefinition {
                name: "sbpb, ibpb_brtype, srso_no, srso_user_kernel_no",
                bits_range: 27..=30,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::AMD],
            },
            ValueDefinition::reserved(31..=31),
        ],
    ),
    (
        CpuidParameters {
            leaf: 0x8000_0021,
            sub_leaf: 0..=0,
            register: CpuidReg::EBX,
        },
        &[
            ValueDefinition::reserved(0..=15),
            ValueDefinition {
                name: "rap_size",
                bits_range: 16..=23,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::AMD],
            },
            ValueDefinition::reserved(24..=31),
        ],
    ),
    (
        CpuidParameters {
            leaf: 0x8000_0021,
            sub_leaf: 0..=0,
            register: CpuidReg::ECX,
        },
        &[
            ValueDefinition {
                name: "tsa_sq_no, tsa_l1_no",
                bits_range: 1..=2,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::AMD],
            },
            ValueDefinition::reserved(3..=31),
        ],
    ),
];

fn state_component_sub_leaves() -> Vec<(CpuidParameters, &'static [ValueDefinition])> {
    let mut out = Vec::new();
    for (p, defs) in CPUID_DEFINITIONS {
        if ((matches!(p.register, CpuidReg::EAX) && (*p.sub_leaf.end() == 0))
            || (matches!(p.register, CpuidReg::ECX) && (p.sub_leaf == (1..=1))))
            && p.leaf == 0xd
        {
            for def in *defs {
                match def.policy {
                    ProfilePolicy::Static(0) => {
                        continue;
                    }
                    ProfilePolicy::Inherit => {
                        for bit in def.bits_range.clone() {
                            let bit = u32::from(bit);
                            for register in [CpuidReg::EAX, CpuidReg::EBX, CpuidReg::ECX] {
                                out.push((
                                    CpuidParameters {
                                        leaf: 0xd,
                                        sub_leaf: bit..=bit,
                                        register,
                                    },
                                    &[ValueDefinition {
                                        vendors: AMD_AND_INTEL,
                                        bits_range: 0..=31,
                                        policy: ProfilePolicy::Inherit,
                                        name: "",
                                    }][..],
                                ));
                            }
                        }
                    }
                    _ => {
                        unreachable!()
                    }
                }
            }
        }

        if (matches!(p.register, CpuidReg::EDX) && (*p.sub_leaf.end() < 2)) && p.leaf == 0xd {
            for def in *defs {
                match def.policy {
                    ProfilePolicy::Static(0) => {
                        continue;
                    }
                    ProfilePolicy::Inherit => {
                        for bit in def.bits_range.clone() {
                            let bit = u32::from(bit);
                            for register in [CpuidReg::EAX, CpuidReg::EBX, CpuidReg::ECX] {
                                out.push((
                                    CpuidParameters {
                                        leaf: 0xd,
                                        sub_leaf: (32 + bit)..=(32 + bit),
                                        register,
                                    },
                                    &[ValueDefinition {
                                        vendors: AMD_AND_INTEL,
                                        bits_range: 0..=31,
                                        policy: ProfilePolicy::Inherit,
                                        name: "",
                                    }][..],
                                ));
                            }
                        }
                    }
                    _ => {
                        unreachable!()
                    }
                }
            }
        }
    }
    out
}

const MAX_LEAF_PARAMS: [CpuidParameters; 3] = [
    // max std leaf
    CpuidParameters {
        leaf: 0,
        sub_leaf: 0..=0,
        register: CpuidReg::EAX,
    },
    // max kvm specific leaf
    CpuidParameters {
        leaf: 0x4000_0000,
        sub_leaf: 0..=0,
        register: CpuidReg::EAX,
    },
    // max ext leaf
    CpuidParameters {
        leaf: 0x8000_0000,
        sub_leaf: 0..=0,
        register: CpuidReg::EAX,
    },
];

const MAX_SUB_LEAF_PARAMS: [CpuidParameters; 3] = [
    // MAX extended feature flags sub-leaf
    CpuidParameters {
        leaf: 0x7,
        sub_leaf: 0..=0,
        register: CpuidReg::EAX,
    },
    // MAX PALETTE SUBLEAF
    CpuidParameters {
        leaf: 0x1d,
        sub_leaf: 0..=0,
        register: CpuidReg::EAX,
    },
    // MAX TMUL information subleaf
    CpuidParameters {
        leaf: 0x1e,
        sub_leaf: 0..=0,
        register: CpuidReg::EAX,
    },
];

pub(super) fn generate_cpuid_profile_data_with(
    supported_cpuid: &[CpuIdEntry],
    vendor: CpuVendor,
    profile_name: &str,
) -> CpuidProfileData {
    let mut adjustments: Vec<(CpuidParameters, CpuidOutputRegisterAdjustments)> = Vec::new();

    for (parameter, value_definitions) in CPUID_DEFINITIONS
        .iter()
        .chain(&state_component_sub_leaves())
    {
        let leaf = parameter.leaf;
        let register = parameter.register;

        let mask = ValueDefinition::mask(value_definitions, vendor);

        for supported_cpuid_entry in supported_cpuid {
            let index = supported_cpuid_entry.index;

            if supported_cpuid_entry.function == parameter.leaf
                && parameter.sub_leaf.contains(&index)
            {
                let register_value = match register {
                    CpuidReg::EAX => supported_cpuid_entry.eax,
                    CpuidReg::EBX => supported_cpuid_entry.ebx,
                    CpuidReg::ECX => supported_cpuid_entry.ecx,
                    CpuidReg::EDX => supported_cpuid_entry.edx,
                };

                let replacements = ValueDefinition::replacements(
                    value_definitions,
                    register_value,
                    vendor,
                    &format!("CPUID {leaf:#x}, {index:#x}, {register:#?}"),
                );
                adjustments.push((
                    CpuidParameters {
                        leaf,
                        sub_leaf: index..=index,
                        register,
                    },
                    CpuidOutputRegisterAdjustments {
                        replacements,
                        mask: mask.unwrap_or(0),
                    },
                ));
            }
        }
    }

    insert_max_leaf_adjustments(supported_cpuid, vendor, &mut adjustments);
    insert_max_subleaf_adjustments(supported_cpuid, vendor, &mut adjustments);

    insert_brand_string_adjustments(profile_name, &mut adjustments);

    CpuidProfileData {
        adjustments: sort_adjustments(adjustments),
    }
}

fn sort_adjustments(
    mut adjustments: Vec<(CpuidParameters, CpuidOutputRegisterAdjustments)>,
) -> Vec<(CpuidParameters, CpuidOutputRegisterAdjustments)> {
    adjustments.sort_by(|(p1, _), (p2, _)| {
        p1.leaf
            .cmp(&p2.leaf)
            .then(p1.sub_leaf.start().cmp(p2.sub_leaf.start()))
            .then_with(|| {
                let reg_to_num = |register: CpuidReg| match register {
                    CpuidReg::EAX => 0,
                    CpuidReg::EBX => 1,
                    CpuidReg::ECX => 2,
                    CpuidReg::EDX => 3,
                };
                reg_to_num(p1.register).cmp(&reg_to_num(p2.register))
            })
    });
    adjustments
}

fn insert_max_leaf_adjustments(
    cpuid: &[CpuIdEntry],
    vendor: CpuVendor,
    adjustments: &mut Vec<(CpuidParameters, CpuidOutputRegisterAdjustments)>,
) {
    for param in MAX_LEAF_PARAMS {
        let leaf = param.leaf;

        let potential_max = cpuid
            .iter()
            .find_map(|entry| (entry.function == leaf && entry.index == 0).then_some(entry.eax))
            .unwrap_or(leaf);

        let max = CPUID_DEFINITIONS
            .iter()
            .filter_map(|(param, defs)| {
                (defs.iter().any(|def| def.vendors.contains(&vendor))
                    && (leaf..=potential_max).contains(&param.leaf))
                .then_some(param.leaf)
            })
            .max()
            .unwrap_or(leaf);

        adjustments.push((
            param,
            CpuidOutputRegisterAdjustments {
                mask: 0,
                replacements: max,
            },
        ));
    }
}

fn insert_max_subleaf_adjustments(
    cpuid: &[CpuIdEntry],
    vendor: CpuVendor,
    adjustments: &mut Vec<(CpuidParameters, CpuidOutputRegisterAdjustments)>,
) {
    for param in MAX_SUB_LEAF_PARAMS {
        let leaf = param.leaf;

        let potential_max = cpuid
            .iter()
            .find_map(|entry| (entry.function == leaf && entry.index == 0).then_some(entry.eax))
            .unwrap_or(leaf);

        let max = CPUID_DEFINITIONS
            .iter()
            .filter_map(|(param, defs)| {
                (defs.iter().any(|def| def.vendors.contains(&vendor))
                    && (param.leaf == leaf && *param.sub_leaf.end() <= potential_max))
                    .then_some(*param.sub_leaf.end())
            })
            .max()
            .unwrap_or(0);

        adjustments.push((
            param,
            CpuidOutputRegisterAdjustments {
                mask: 0,
                replacements: max,
            },
        ));
    }
}

fn insert_brand_string_adjustments(
    profile_name: &str,
    adjustments: &mut Vec<(CpuidParameters, CpuidOutputRegisterAdjustments)>,
) {
    const BRAND_STR_LEAF_RANGE: RangeInclusive<u32> = 0x8000_0002..=0x8000_0004;
    const MAX_PROFILE_NAME_BYTES: usize = 4 * 4 * 3;
    let registers = [CpuidReg::EAX, CpuidReg::EBX, CpuidReg::ECX, CpuidReg::EDX];
    let name_bytes_padded: [u8; MAX_PROFILE_NAME_BYTES] =
        array::from_fn(|i| *profile_name.as_bytes().get(i).unwrap_or(&0));
    let iter = name_bytes_padded
        .as_chunks::<4>()
        .0
        .iter()
        .copied()
        .map(u32::from_le_bytes);

    for (param, replacements) in BRAND_STR_LEAF_RANGE
        .flat_map(|leaf| {
            registers.into_iter().map(move |register| CpuidParameters {
                leaf,
                sub_leaf: 0..=0,
                register,
            })
        })
        .zip(iter)
    {
        let insert_position = adjustments
            .iter()
            .position(|(p, _)| p.leaf > param.leaf)
            .unwrap_or(adjustments.len());

        adjustments.insert(
            insert_position,
            (
                param,
                CpuidOutputRegisterAdjustments {
                    replacements,
                    mask: 0,
                },
            ),
        );
    }
}

#[cfg(test)]
mod unit_tests {

    use super::CPUID_DEFINITIONS;
    use crate::x86_64::CpuidReg;
    use crate::x86_64::cpu_profile::profile_generation::cpuid::{
        MAX_LEAF_PARAMS, MAX_SUB_LEAF_PARAMS,
    };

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

    #[test]
    fn max_leaf_params_assumptions() {
        // All are in EAX, at sub-leaf (ECX) = 0 and not in CPUID_DEFINITIONS
        for param in MAX_LEAF_PARAMS {
            assert_eq!(param.register, CpuidReg::EAX);
            assert_eq!(*param.sub_leaf.end(), 0);

            CPUID_DEFINITIONS.iter().all(|(p, _)| {
                if p.leaf == param.leaf && p.register == param.register {
                    0 < *p.sub_leaf.start()
                } else {
                    true
                }
            });
        }
    }

    #[test]
    fn max_sub_leaf_params_assumptions() {
        // All are in EAX, at sub-leaf (ECX) = 0 and not in CPUID_DEFINITIONS
        for param in MAX_SUB_LEAF_PARAMS {
            assert_eq!(param.register, CpuidReg::EAX);
            assert_eq!(*param.sub_leaf.end(), 0);

            CPUID_DEFINITIONS.iter().all(|(p, _)| {
                if p.leaf == param.leaf && p.register == param.register {
                    0 < *p.sub_leaf.start()
                } else {
                    true
                }
            });
        }
    }
}
