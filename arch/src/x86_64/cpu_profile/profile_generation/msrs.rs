// Copyright © 2026 Cyberus Technology GmbH
//
// SPDX-License-Identifier: Apache-2.0
//

use std::iter;
use std::ops::RangeInclusive;

use hypervisor::CpuVendor;
use hypervisor::arch::x86::MsrEntry;
use hypervisor::arch::x86::msr_index::{
    MSR_CORE_PERF_FIXED_CTR0, MSR_CORE_PERF_GLOBAL_CTRL, MSR_F15H_PERF_CTL, MSR_F15H_PERF_CTR,
    MSR_IA32_BNDCFGS, MSR_IA32_DS_AREA, MSR_IA32_PEBS_ENABLE, MSR_IA32_PERF_CAPABILITIES,
    MSR_IA32_PERFCTR0, MSR_IA32_RTIT_ADDR0_A, MSR_IA32_RTIT_ADDR3_B, MSR_IA32_RTIT_CR3_MATCH,
    MSR_IA32_RTIT_CTL, MSR_IA32_RTIT_OUTPUT_BASE, MSR_IA32_RTIT_OUTPUT_MASK, MSR_IA32_UCODE_REV,
    MSR_IA32_VMX_BASIC, MSR_IA32_VMX_CR0_FIXED0, MSR_IA32_VMX_CR4_FIXED0,
    MSR_IA32_VMX_EPT_VPID_CAP, MSR_IA32_VMX_MISC, MSR_IA32_VMX_PROCBASED_CTLS2,
    MSR_IA32_VMX_TRUE_ENTRY_CTLS, MSR_IA32_VMX_TRUE_EXIT_CTLS, MSR_IA32_VMX_TRUE_PINBASED_CTLS,
    MSR_IA32_VMX_TRUE_PROCBASED_CTLS, MSR_IA32_VMX_VMCS_ENUM, MSR_IA32_VMX_VMFUNC, MSR_K7_EVNTSEL0,
    MSR_K7_PERFCTR3, MSR_P6_EVNTSEL0,
};

use super::ProfilePolicy;
use crate::x86_64::cpu_profile::msr_adjustments::{
    FeatureMsrAdjustment, MsrProfileData, RegisterAddress,
};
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
const MSR_IA32_ARCH_CAPABILITIES: u32 = 0x10a;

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
    (
        MSR_IA32_ARCH_CAPABILITIES,
        &[
            ValueDefinition {
                name: "rdcl_no, ibrs_all, rsba, skip_l1dfl_vmentry, ssb_no, mds_no, if_pschange_mc_no",
                bits_range: 0..=6,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "tsx_ctrl",
                bits_range: 7..=7,
                policy: ProfilePolicy::Static(0),
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "taa_no",
                bits_range: 8..=8,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "mcu_ctrl, misc_package_ctls, energy_filtering_ctl, doitm",
                bits_range: 9..=11,
                policy: ProfilePolicy::Static(0),
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition::reserved(12..=12),
            ValueDefinition {
                name: "sbdr_ssdp_no, fbsdp_no, psdp_no",
                bits_range: 13..=15,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "mcu_enumeration",
                bits_range: 16..=16,
                policy: ProfilePolicy::Static(0),
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "fb_clear",
                bits_range: 17..=17,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "fb_clear_ctrl",
                bits_range: 18..=18,
                policy: ProfilePolicy::Static(0),
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "rrsba, bhi_no",
                bits_range: 19..=20,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "xapic_disable_status, mcu_extended_service, overclocking_status",
                bits_range: 21..=23,
                policy: ProfilePolicy::Static(0),
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "pbrsb_no, gds_ctrl, gds_no, rfds_no, rfds_clear",
                bits_range: 24..=28,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "ign_umonitor_support, mon_umon_mitg_support",
                bits_range: 30..=30,
                policy: ProfilePolicy::Static(0),
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition::reserved(31..=31),
            ValueDefinition {
                name: "pbopt_support",
                bits_range: 32..=32,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition::reserved(33..=61),
            ValueDefinition {
                name: "its_no",
                bits_range: 62..=62,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "msr_virtual_enumeration",
                bits_range: 63..=63,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
        ],
    ),
    (
        MSR_IA32_VMX_BASIC,
        &[
            ValueDefinition {
                name: "vmcs_rev_id",
                bits_range: 0..=31,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "region_size",
                bits_range: 32..=44,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition::reserved(45..=47),
            ValueDefinition {
                name: "address_width_vmxon_region, dual_mon",
                bits_range: 48..=49,
                policy: ProfilePolicy::Static(0),
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "mem_type",
                bits_range: (50..=53),
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "vm_exit_info_ins_outs",
                bits_range: (54..=54),
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "vmx_ctrls_default_mut",
                bits_range: (55..=55),
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "vm_entry_hardware_exceptions",
                bits_range: (56..=56),
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition::reserved(57..=63),
        ],
    ),
    (
        MSR_IA32_VMX_TRUE_PINBASED_CTLS,
        &[ValueDefinition {
            name: "all-bits",
            bits_range: 0..=63,
            policy: ProfilePolicy::Inherit,
            vendors: &[CpuVendor::Intel],
        }],
    ),
    (
        MSR_IA32_VMX_TRUE_PROCBASED_CTLS,
        &[ValueDefinition {
            name: "all_bits",
            bits_range: 0..=63,
            policy: ProfilePolicy::Inherit,
            vendors: &[CpuVendor::Intel],
        }],
    ),
    (
        MSR_IA32_VMX_TRUE_EXIT_CTLS,
        &[
            ValueDefinition {
                name: "allowed_zero_0_1",
                bits_range: 0..=1,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "allowed_zero_save_debug_controls",
                bits_range: 2..=2,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "allowed_zero_3_8",
                bits_range: 3..=8,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "allowed_zero_host_address_space_size",
                bits_range: 9..=9,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "allowed_zero_10_11",
                bits_range: 10..=11,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "allowed_zero_load_ia32_perf_global_ctrl",
                bits_range: 12..=12,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "allowed_zero_13_14",
                bits_range: 13..=14,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "allowed_zero_acknowledge_interrupt_o_exit",
                bits_range: 15..=15,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "allowed_zero_16_17",
                bits_range: 16..=17,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "allowed_zero_save_ia32_pat",
                bits_range: 18..=18,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "allowed_zero_load_ia32_pat",
                bits_range: 19..=19,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "allowed_zero_save_ia32_efer",
                bits_range: 20..=20,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "allowed_zero_load_ia32_efer",
                bits_range: 21..=21,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "allowed_zero_save_vmx_preemption_timer_value",
                bits_range: 22..=22,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "allowed_zero_clear_ia32_bndcfgs",
                bits_range: 23..=23,
                policy: ProfilePolicy::Static(0),
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "allowed_zero_conceal_vmx_from_pt",
                bits_range: 24..=24,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "allowed_zero_clear_ia32_rtit_ctl",
                bits_range: 25..=25,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "allowed_zero_clear_ia32_lbr_ctl",
                bits_range: 26..=26,
                policy: ProfilePolicy::Static(0),
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "allowed_zero_clear_uinv",
                bits_range: 27..=27,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "allowed_zero_load_cet_state",
                bits_range: 28..=28,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "allowed_zero_load_pkrs",
                bits_range: 29..=29,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "allowed_zero_save_ia32_perf_global_ctl",
                bits_range: 30..=30,
                policy: ProfilePolicy::Static(0),
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "allowed_zero_activate_secondary_controls",
                bits_range: 31..=31,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "allowed_one_0_1",
                bits_range: 32..=33,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "allowed_one_save_debug_controls",
                bits_range: 34..=34,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "allowed_one_3_8",
                bits_range: 35..=40,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "allowed_one_host_address_space_size",
                bits_range: 41..=41,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "allowed_one_10_11",
                bits_range: 42..=43,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "allowed_one_load_ia32_perf_global_ctrl",
                bits_range: 44..=44,
                policy: ProfilePolicy::Static(0),
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "allowed_one_13_14",
                bits_range: 45..=46,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "allowed_one_acknowledge_interrupt_o_exit",
                bits_range: 47..=47,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "allowed_one_16_17",
                bits_range: 48..=49,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "allowed_one_save_ia32_pat",
                bits_range: 50..=50,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "allowed_one_load_ia32_pat",
                bits_range: 51..=51,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "allowed_one_save_ia32_efer",
                bits_range: 52..=52,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "allowed_one_load_ia32_efer",
                bits_range: 53..=53,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "allowed_one_save_vmx_preemption_timer_value",
                bits_range: 54..=54,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "allowed_one_clear_ia32_bndcfgs",
                bits_range: 55..=55,
                policy: ProfilePolicy::Static(0),
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "allowed_one_conceal_vmx_from_pt",
                bits_range: 56..=56,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "allowed_one_clear_ia32_rtit_ctl",
                bits_range: 57..=57,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "allowed_one_clear_ia32_lbr_ctl",
                bits_range: 58..=58,
                policy: ProfilePolicy::Static(0),
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "allowed_one_clear_uinv",
                bits_range: 59..=59,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "allowed_one_load_cet_state",
                bits_range: 60..=60,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "allowed_one_load_pkrs",
                bits_range: 61..=61,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "allowed_one_save_ia32_perf_global_ctl",
                bits_range: 62..=62,
                policy: ProfilePolicy::Static(0),
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "allowed_one_activate_secondary_controls",
                bits_range: 63..=63,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
        ],
    ),
    (
        MSR_IA32_VMX_TRUE_ENTRY_CTLS,
        &[
            ValueDefinition {
                name: "allowed_zero_0_1",
                bits_range: 0..=1,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "allowed_zero_load_debug_controls",
                bits_range: 2..=2,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "allowed_zero_3_8",
                bits_range: 3..=8,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "allowed_zero_ia_32e_mode_gues",
                bits_range: 9..=9,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "allowed_zero_entry_to_smm",
                bits_range: 10..=10,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "allowed_zero_deactivate_dual__monitor_treatment",
                bits_range: 11..=11,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "allowed_zero_12",
                bits_range: 12..=12,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "allowed_zero_load_ia32_perf_global_ctrl",
                bits_range: 13..=13,
                policy: ProfilePolicy::Static(0),
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "allowed_zero_load_ia32_pat",
                bits_range: 14..=14,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "allowed_zero_load_ia32_efer",
                bits_range: 15..=15,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "allowed_zero_load_ia32_bndcfgs",
                bits_range: 16..=16,
                policy: ProfilePolicy::Static(0),
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "allowed_zero_conceal_vmx_from_pt",
                bits_range: 17..=17,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "allowed_zero_load_ia32_rtit_ctl",
                bits_range: 18..=18,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "allowed_zero_load_uinv",
                bits_range: 19..=19,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "allowed_zero_load_cet_state",
                bits_range: 20..=20,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "allowed_zero_load_guest_ia32_lbr_ctl",
                bits_range: 21..=21,
                policy: ProfilePolicy::Static(0),
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "allowed_zero_load_pkrs",
                bits_range: 22..=22,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "allowed_zero_23_24",
                bits_range: 23..=24,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "allowed_zero_allow_seam_guest_telemetry",
                bits_range: 25..=25,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "allowed_zero_26_31",
                bits_range: 26..=31,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "allowed_one_0_1",
                bits_range: 32..=33,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "allowed_one_load_debug_controls",
                bits_range: 34..=34,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "allowed_one_3_8",
                bits_range: 35..=40,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "allowed_one_ia_32e_mode_gues",
                bits_range: 41..=41,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "allowed_one_entry_to_smm",
                bits_range: 42..=42,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "allowed_one_deactivate_dual__monitor_treatment",
                bits_range: 43..=43,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "allowed_one_12",
                bits_range: 44..=44,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "allowed_one_load_ia32_perf_global_ctrl",
                bits_range: 45..=45,
                policy: ProfilePolicy::Static(0),
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "allowed_one_load_ia32_pat",
                bits_range: 46..=46,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "allowed_one_load_ia32_efer",
                bits_range: 47..=47,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "allowed_one_load_ia32_bndcfgs",
                bits_range: 48..=48,
                policy: ProfilePolicy::Static(0),
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "allowed_one_conceal_vmx_from_pt",
                bits_range: 49..=49,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "allowed_one_load_ia32_rtit_ctl",
                bits_range: 50..=50,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "allowed_one_load_uinv",
                bits_range: 51..=51,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "allowed_one_load_cet_state",
                bits_range: 52..=52,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "allowed_one_load_guest_ia32_lbr_ctl",
                bits_range: 53..=53,
                policy: ProfilePolicy::Static(0),
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "allowed_one_load_pkrs",
                bits_range: 54..=54,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "allowed_one_23_24",
                bits_range: 55..=56,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "allowed_one_allow_seam_guest_telemetry",
                bits_range: 57..=57,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "allowed_one_26_31",
                bits_range: 58..=63,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
        ],
    ),
    (
        MSR_IA32_VMX_MISC,
        &[
            ValueDefinition {
                name: "vmx_preemption_tsc_rel, ia32_efer.lma_store, hlt_state, shutdown_state, wait_for_sipi",
                bits_range: 0..=8,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition::reserved(9..=13),
            ValueDefinition {
                name: "intel_pt",
                bits_range: 14..=14,
                policy: ProfilePolicy::Static(0),
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition::reserved(15..=15),
            ValueDefinition {
                name: "vmx_num_cr3",
                bits_range: 16..=24,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "max_msr_store_lists",
                bits_range: 25..=27,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition::reserved(28..=28),
            ValueDefinition {
                name: "vm_write_exit_fields, vm_entry_injection",
                bits_range: 29..=30,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "MSEG_REV_ID",
                bits_range: 32..=63,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
        ],
    ),
    (
        MSR_IA32_VMX_CR0_FIXED0,
        &[ValueDefinition {
            name: "all_bits",
            bits_range: 0..=0,
            policy: ProfilePolicy::Inherit,
            vendors: &[CpuVendor::Intel],
        }],
    ),
    (
        MSR_IA32_VMX_CR4_FIXED0,
        &[
            ValueDefinition {
                name: "cr4: vme, pvi, tsd, de, pse, pae, mce, pge",
                bits_range: 0..=7,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "cr4.pce",
                bits_range: 8..=8,
                policy: ProfilePolicy::Static(0),
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "cr4: osfxsr, osxmmexcpt, umip, la57, vmxe",
                bits_range: 9..=13,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "cr4.smxe",
                bits_range: 14..=14,
                policy: ProfilePolicy::Static(0),
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "cr4: reserved_15, fsgsbase, pcide, osxsave",
                bits_range: 15..=18,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "cr4.kl",
                bits_range: 19..=19,
                policy: ProfilePolicy::Static(0),
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "cr4: smep, smap, pke, cet",
                bits_range: 20..=23,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "cr4: pks, uintr",
                bits_range: 24..=25,
                policy: ProfilePolicy::Static(0),
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "cr4.reserved_26",
                bits_range: 26..=26,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "cr4.lass",
                bits_range: 27..=27,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "cr4.lam_sup",
                bits_range: 28..=28,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "ia32_vmx_cr4_fixed0",
                bits_range: 29..=63,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
        ],
    ),
    (
        MSR_IA32_VMX_VMCS_ENUM,
        &[
            ValueDefinition {
                name: "max_index",
                bits_range: 1..=9,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "max_index",
                bits_range: 10..=63,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
        ],
    ),
    (
        MSR_IA32_VMX_PROCBASED_CTLS2,
        &[
            ValueDefinition {
                name: "allowed_zero_0_31",
                bits_range: 0..=31,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "allowed_one_32_55",
                bits_range: 32..=55,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "allowed_one_intel_pt_uses_guest_physical_addresses",
                bits_range: 56..=56,
                policy: ProfilePolicy::Static(0),
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "allowed_one_57_58",
                bits_range: 57..=58,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "allowed_one_enable_pconfig",
                bits_range: 59..=59,
                policy: ProfilePolicy::Static(0),
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "allowed_one_60_63",
                bits_range: 60..=63,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
        ],
    ),
    (
        MSR_IA32_VMX_EPT_VPID_CAP,
        &[
            ValueDefinition {
                name: "ept_execute_only",
                bits_range: 0..=0,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition::reserved(1..=5),
            ValueDefinition {
                name: "page_walk_length_4, page_walk_length 5, ept_mem_type_uc",
                bits_range: 6..=8,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition::reserved(9..=13),
            ValueDefinition {
                name: "ept_mem_type_wb",
                bits_range: 14..=14,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition::reserved(15..=15),
            ValueDefinition {
                name: "ept_pde_2m, ept_pdpte_1g",
                bits_range: 16..=17,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition::reserved(18..=19),
            ValueDefinition {
                name: "inevpt, flags_ept, vm_exit_violations_info, shadow_stack_ctl",
                bits_range: 20..=23,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition::reserved(24..=24),
            ValueDefinition {
                name: "single_context_invept, all_context_inevpt",
                bits_range: 25..=26,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition::reserved(27..=31),
            ValueDefinition {
                name: "invvpid",
                bits_range: 32..=32,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition::reserved(33..=39),
            ValueDefinition {
                name: "individual_address_invvpid",
                bits_range: 40..=40,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "single_context_invvpid, all_context_invvpid, single_context_retaining_globals_invvpid",
                bits_range: 41..=43,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition::reserved(44..=47),
            ValueDefinition {
                name: "max_hlat_prefix",
                bits_range: 48..=53,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition::reserved(54..=63),
        ],
    ),
    (
        MSR_IA32_VMX_VMFUNC,
        &[
            ValueDefinition {
                name: "allowed_one_eptp_switching",
                bits_range: 0..=0,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
            ValueDefinition {
                name: "allowed_one_1_63",
                bits_range: 1..=63,
                policy: ProfilePolicy::Inherit,
                vendors: &[CpuVendor::Intel],
            },
        ],
    ),
];

const MSR_IA32_TSX_CTRL: u32 = 0x122;
const MSR_IA32_PEBS_DATA_CFG: u32 = 0x3f2;
const MAX_KVM_INTEL_PERFCTR: u32 = MSR_IA32_PERFCTR0 + 7;
const MAX_KVM_INTEL_EVENTSEL: u32 = MSR_P6_EVNTSEL0 + 7;
const MSR_F15H_PERF_CTR5: u32 = MSR_F15H_PERF_CTR + 10;

const NON_REQUIRED_MSRS_INTEL: &[RangeInclusive<u32>] = &[
    // Deprecated features not advertised via CPUID
    MSR_IA32_TSX_CTRL..=MSR_IA32_TSX_CTRL,
    MSR_IA32_BNDCFGS..=MSR_IA32_BNDCFGS,
    // Performance/PMU related MSRs
    MSR_IA32_PERFCTR0..=MAX_KVM_INTEL_PERFCTR,
    MSR_P6_EVNTSEL0..=MAX_KVM_INTEL_EVENTSEL,
    MSR_CORE_PERF_FIXED_CTR0..=MSR_CORE_PERF_GLOBAL_CTRL,
    MSR_IA32_PEBS_ENABLE..=MSR_IA32_PEBS_DATA_CFG,
    MSR_IA32_DS_AREA..=MSR_IA32_DS_AREA,
    // Related to Intel Processor trace (not advertised via CPUID)
    MSR_IA32_RTIT_CTL..=MSR_IA32_RTIT_CR3_MATCH,
    MSR_IA32_RTIT_OUTPUT_BASE..=MSR_IA32_RTIT_OUTPUT_MASK,
    MSR_IA32_RTIT_ADDR0_A..=MSR_IA32_RTIT_ADDR3_B,
];

const NON_REQUIRED_MSRS_COMMON: RangeInclusive<u32> =
    MSR_IA32_PERF_CAPABILITIES..=MSR_IA32_PERF_CAPABILITIES;

const NON_REQUIRED_MSRS_AMD: &[RangeInclusive<u32>] = &[
    // Performance/PMU related MSRs
    MSR_K7_EVNTSEL0..=MSR_K7_PERFCTR3,
    MSR_F15H_PERF_CTL..=MSR_F15H_PERF_CTR5,
];

pub(super) fn generate_msrs_profile_data_with(
    feature_msrs: &[MsrEntry],
    supported_msr_indices: &[u32],
    vendor: CpuVendor,
) -> MsrProfileData {
    let mut adjustments = Vec::new();
    let mut required_msrs = Vec::new();

    for (msr_index, value_defs) in FEATURE_MSR_DEFINITIONS {
        let Some(feature_msr_value) = feature_msrs
            .iter()
            .find_map(|entry| (entry.index == *msr_index).then_some(entry.data))
        else {
            continue;
        };

        required_msrs.push(*msr_index);

        let mask = ValueDefinition::mask(value_defs, vendor).unwrap_or(0);
        let replacements = ValueDefinition::replacements(
            value_defs,
            feature_msr_value,
            vendor,
            &format!("MSR={msr_index:#x}"),
        );

        adjustments.push((
            RegisterAddress(*msr_index),
            FeatureMsrAdjustment { replacements, mask },
        ));
    }

    let non_required_msrs: Vec<&RangeInclusive<u32>> = iter::once(&NON_REQUIRED_MSRS_COMMON)
        .chain(match vendor {
            CpuVendor::Intel => NON_REQUIRED_MSRS_INTEL,
            CpuVendor::AMD => NON_REQUIRED_MSRS_AMD,
            _ => &[],
        })
        .collect();

    for msr_index in supported_msr_indices {
        if non_required_msrs
            .iter()
            .any(|range| range.contains(msr_index))
        {
            continue;
        }
        required_msrs.push(*msr_index);
    }

    required_msrs.sort();
    required_msrs.dedup();

    let required_msrs: Vec<RegisterAddress> =
        required_msrs.into_iter().map(RegisterAddress).collect();

    MsrProfileData {
        adjustments,
        required_msrs,
    }
}

#[cfg(test)]
mod unit_tests {
    use std::collections::HashSet;

    use crate::x86_64::cpu_profile::profile_generation::msrs::FEATURE_MSR_DEFINITIONS;

    #[test]
    fn no_overlapping_bits_per_defined_entry() {
        for (_, defs) in FEATURE_MSR_DEFINITIONS {
            let mut position_counts = [0_u8; 64];

            for bit_pos in defs.iter().flat_map(|def| def.bits_range.clone()) {
                let count = &mut position_counts[bit_pos as usize];
                *count = count.checked_add(1).unwrap();
            }
            assert!(position_counts.iter().all(|count| *count <= 1));
        }
    }

    #[test]
    fn no_duplicate_feature_msrs_defined() {
        let msrs: HashSet<u32> = FEATURE_MSR_DEFINITIONS
            .iter()
            .map(|(msr, _)| *msr)
            .collect();
        assert_eq!(msrs.len(), FEATURE_MSR_DEFINITIONS.len());
    }
}
