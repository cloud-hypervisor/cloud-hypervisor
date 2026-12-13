// Copyright © 2026 Cyberus Technology GmbH
//
// SPDX-License-Identifier: Apache-2.0
//

use std::collections::HashSet;
use std::ops::RangeInclusive;
use std::path::{Path, PathBuf};
use std::{fs, io};

use hypervisor::CpuVendor;
use hypervisor::arch::x86::msr_index::{
    MSR_AMD64_TSC_RATIO, MSR_IA32_VMX_BASIC, MSR_IA32_VMX_VMFUNC,
};
use hypervisor::arch::x86::{CpuIdEntry, MsrEntry, VcpuMsrConfigUpdate};
use log::{error, warn};

use crate::x86_64::cpu_profile::cpuid_adjustments::{
    CpuidOutputRegisterAdjustments, CpuidProfileData, MissingCpuidEntriesError,
};
use crate::x86_64::cpu_profile::msr_adjustments::{FeatureMsrAdjustment, MsrProfileData};
use crate::x86_64::hyperv_msrs::HYPERV_MSRS;
use crate::x86_64::{AMX_TILECFG_BIT, AMX_TILEDATA_BIT, CpuidReg, Error};

/// Mask indicating availability of the AMX TILECFG state component
const TILECFG_MASK: u32 = 1_u32 << AMX_TILECFG_BIT;
/// Mask indicating availability of the AMX TILEDATA state component
const TILEDATA_MASK: u32 = 1_u32 << AMX_TILEDATA_BIT;
/// A range starting at the register address of the first Intel VMX related feature MSR and ending at the last one
/// emulated by KVM.
const VMX_FEATURE_MSR_RANGE: RangeInclusive<u32> = MSR_IA32_VMX_BASIC..=MSR_IA32_VMX_VMFUNC;

pub mod cpuid_adjustments;
pub mod msr_adjustments;

/// CPUID and MSR adjustments describing a CPU profile.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CpuProfile {
    pub cpuid: CpuidProfileData,
    pub msr: MsrProfileData,
}

#[derive(Debug, thiserror::Error)]
pub enum CpuProfileLoadError {
    #[error("Error reading CPU profile {path:?}")]
    Read {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("Error parsing CPU profile {path:?}")]
    Parse {
        path: PathBuf,
        #[source]
        source: serde_json::Error,
    },
}

/// CPU profile selected in the VM configuration.
#[derive(Debug, Default, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum CpuProfileConfig {
    #[default]
    Host,
    /// Path to a JSON CPU profile.
    File(PathBuf),
}

impl CpuProfile {
    /// Load a CPU profile from a JSON file.
    pub fn from_file(path: &Path) -> Result<Self, CpuProfileLoadError> {
        let json = fs::read_to_string(path).map_err(|source| CpuProfileLoadError::Read {
            path: path.to_owned(),
            source,
        })?;
        serde_json::from_str(&json).map_err(|source| CpuProfileLoadError::Parse {
            path: path.to_owned(),
            source,
        })
    }

    /// Adjust `cpuid` to the chosen CPU profile.
    ///
    /// The CPUID data obtained from the hypervisor is thus downgraded to the selected profile.
    ///
    /// This method does **not** perform any compatibility checks beyond
    /// ensuring that all expected (sub) leaves required by the CPU profile are present.
    ///
    /// The caller is responsible for ensuring compatibility of `cpuid` by the time it is
    /// utilized.
    ///
    /// If Intel AMX is not desired, then passing `amx = false` will permit missing (sub)-leaves
    /// that are **purely AMX related**.
    pub(in crate::x86_64) fn adjust_cpuid(
        &self,
        cpuid: Vec<CpuIdEntry>,
        amx: bool,
        cpu_vendor: CpuVendor,
    ) -> Result<Vec<CpuIdEntry>, MissingCpuidEntriesError> {
        adjust_cpuid(self.cpuid.clone(), cpuid, amx, cpu_vendor)
    }

    /// Compute the MSR-related updates required by the chosen CPU profile.
    ///
    /// This method does **not** perform any compatibility checks beyond
    /// ensuring that all expected MSRs are present.
    ///
    /// The caller is responsible for ensuring that the returned feature MSRs
    /// may be utilized.
    ///
    /// If (KVM) Hyper-V is not desired, then passing `kvm_hyperv = false` will ignore
    /// missing MSRs that are **purely Hyper-V related**.
    ///
    /// If nested virtualization is disabled then the output will not include any
    /// feature MSRs used for nested virtualization.
    pub(in crate::x86_64) fn required_msr_updates(
        &self,
        feature_msrs: &[MsrEntry],
        msr_index_list: &[u32],
        kvm_hyperv: bool,
        nested: bool,
    ) -> Result<VcpuMsrConfigUpdate, Error> {
        required_msr_updates(
            self.msr.clone(),
            feature_msrs,
            msr_index_list,
            kvm_hyperv,
            nested,
        )
    }
}

pub(super) fn check_cpu_profile_support(
    hypervisor_type: hypervisor::HypervisorType,
) -> Result<(), Error> {
    #[cfg(feature = "kvm")]
    if matches!(hypervisor_type, hypervisor::HypervisorType::Kvm) {
        return Ok(());
    }

    Err(Error::CpuProfileUnsupportedHypervisor(hypervisor_type))
}

/// See [`CpuProfile::adjust_cpuid`]
fn adjust_cpuid(
    CpuidProfileData { mut adjustments }: CpuidProfileData,
    cpuid: Vec<CpuIdEntry>,
    amx: bool,
    cpu_vendor: CpuVendor,
) -> Result<Vec<CpuIdEntry>, MissingCpuidEntriesError> {
    if (!amx) && matches!(cpu_vendor, CpuVendor::Intel) {
        let amx_tilecfg_leaf = u32::from(AMX_TILECFG_BIT);
        let amx_tiledata_leaf = u32::from(AMX_TILEDATA_BIT);

        // In this case we invalidate tile state components and zero out all other purely AMX related leaves
        // in order to maximize our chances of finding all required (sub) leaves.
        for adj in adjustments.iter_mut() {
            if adj.0.sub_leaf.start() != adj.0.sub_leaf.end() {
                continue;
            }
            let sub_leaf = *adj.0.sub_leaf.start();
            let leaf = adj.0.leaf;
            if (leaf == 0xd) && (sub_leaf == 0) && (adj.0.register == CpuidReg::EAX) {
                adj.1.mask &= !(TILECFG_MASK | TILEDATA_MASK);
                adj.1.replacements &= !(TILECFG_MASK | TILEDATA_MASK);
            }

            if (leaf == 0xd) && (sub_leaf == 1) && (adj.0.register == CpuidReg::ECX) {
                adj.1.mask &= !(TILECFG_MASK | TILEDATA_MASK);
                adj.1.replacements &= !(TILECFG_MASK | TILEDATA_MASK);
            }

            if (leaf == 0xd) && ((sub_leaf == amx_tilecfg_leaf) || (sub_leaf == amx_tiledata_leaf))
            {
                adj.1.mask = 0;
                adj.1.replacements = 0;
            }

            // Tile Information (purely AMX related).
            if leaf == 0x1d {
                adj.1.mask = 0;
                adj.1.replacements = 0;
            }

            // TMUL information (purely AMX related)
            if leaf == 0x1e {
                adj.1.mask = 0;
                adj.1.replacements = 0;
            }
        }
    }

    CpuidOutputRegisterAdjustments::adjust_cpuid_entries(cpuid, &adjustments)
}

/// See [`CpuProfile::required_msr_updates`]
fn required_msr_updates(
    MsrProfileData {
        mut adjustments,
        mut required_msrs,
    }: MsrProfileData,
    feature_msrs: &[MsrEntry],
    msr_index_list: &[u32],
    kvm_hyperv: bool,
    nested: bool,
) -> Result<VcpuMsrConfigUpdate, Error> {
    if !nested {
        adjustments.retain(|(address, _)| !VMX_FEATURE_MSR_RANGE.contains(&address.0));
        required_msrs.retain(|address| !VMX_FEATURE_MSR_RANGE.contains(&address.0));
    }

    let adjusted_feature_msrs =
        FeatureMsrAdjustment::adjust_feature_msrs(feature_msrs, &adjustments)?;

    let queryable_msrs: HashSet<u32> = feature_msrs
        .iter()
        .map(|entry| &entry.index)
        .chain(msr_index_list)
        .copied()
        .collect();

    let required: HashSet<u32> = required_msrs.iter().map(|r| r.0).collect();

    // required_msrs extracts its MSRs from feature MSRs and the MSR index list returned from the hypervisor
    // at the point when the CPU profile is generated. We need to check that the host has all of these
    // MSRs, otherwise we have a compatibility issue.
    if !required.is_subset(&queryable_msrs) {
        let mut missing_required_msr = false;

        // Log the missing entries at the error level
        for missing_msr in required.difference(&queryable_msrs) {
            if (!kvm_hyperv) && HYPERV_MSRS.contains(missing_msr) {
                warn!(
                    "CPU profile required MSR {missing_msr:#x} was not found: continuing under the assumption that the MSR is Hyper-V related (kvm_hyperv=off)"
                );
                continue;
            }

            missing_required_msr = true;
            error!("Did not find MSR {missing_msr:#x}, but it is required by the CPU profile");
        }

        if missing_required_msr {
            return Err(Error::CpuProfileMissingMsr);
        }
    }

    // Our MSR snapshottable MSRs should consist of the MSR indices that are contained in the set of required MSRs and the feature MSRs to be set.
    // Apart from MSR_AMD64_TSC_RATIO, the MSR indices/addresses in this vector will be a subset of `required`, but not necessarily an equality
    // as required may contain MSRs that the hypervisor does not permit setting (e.g. various VMX CTLS, IA32_VMX_CR0_FIXED, IA32_VMX_CR4_FIXED).
    // With nested virtualization, L1 may program MSR_AMD64_TSC_RATIO for L2, so it is saved whenever the hypervisor lists it, even if the
    // profile does not require it.
    let mut snapshottable_msr_indices: Vec<u32> = msr_index_list
        .iter()
        .copied()
        .filter(|msr| required.contains(msr) || (nested && *msr == MSR_AMD64_TSC_RATIO))
        .chain(adjusted_feature_msrs.iter().map(|msr| msr.index))
        .collect();
    // Remove any duplicate entries
    snapshottable_msr_indices.sort_unstable();
    snapshottable_msr_indices.dedup();

    Ok(VcpuMsrConfigUpdate {
        feature_msrs: adjusted_feature_msrs,
        snapshottable_msr_indices,
    })
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::ErrorKind;

    use hypervisor::arch::x86::MsrEntry;
    use hypervisor::arch::x86::msr_index::{
        MSR_AMD64_TSC_RATIO, MSR_IA32_UCODE_REV, MSR_IA32_VMX_MISC,
    };
    use proptest::prelude::*;
    use vmm_sys_util::tempfile::TempFile;

    use super::{
        CpuIdEntry, CpuProfile, CpuProfileLoadError, CpuVendor, CpuidProfileData, CpuidReg,
        adjust_cpuid,
    };
    use crate::x86_64::cpu_profile::cpuid_adjustments::{
        CpuidOutputRegisterAdjustments, CpuidParameters,
    };
    use crate::x86_64::cpu_profile::msr_adjustments::{
        FeatureMsrAdjustment, MsrProfileData, RegisterAddress,
    };
    use crate::x86_64::cpu_profile::{
        TILECFG_MASK, TILEDATA_MASK, VMX_FEATURE_MSR_RANGE, required_msr_updates,
    };
    use crate::x86_64::hyperv_msrs::HYPERV_MSRS;

    #[test]
    fn test_cpu_profile_deserialization() {
        let json = r#"{
            "cpuid": {
                "adjustments": [[
                    {
                        "leaf": "0x7",
                        "sub_leaf": {"start": "0x0", "end": "0x1"},
                        "register": "EBX"
                    },
                    {"replacements": "0x8", "mask": "0xfffffff7"}
                ]]
            },
            "msr": {
                "adjustments": [[
                    "0x10a",
                    {"replacements": "0x100000000", "mask": "0xfffffffeffffffff"}
                ]],
                "required_msrs": ["0x10a", "0x174"]
            }
        }"#;
        let data: CpuProfile = serde_json::from_str(json).unwrap();
        assert_eq!(
            data.cpuid.adjustments,
            vec![(
                CpuidParameters {
                    leaf: 7,
                    sub_leaf: 0..=1,
                    register: CpuidReg::EBX,
                },
                CpuidOutputRegisterAdjustments {
                    replacements: 8,
                    mask: 0xffff_fff7,
                },
            )]
        );
        assert_eq!(
            data.msr,
            MsrProfileData {
                adjustments: vec![(
                    RegisterAddress(0x10a),
                    FeatureMsrAdjustment {
                        replacements: 0x1_0000_0000,
                        mask: 0xffff_fffe_ffff_ffff,
                    },
                )],
                required_msrs: vec![RegisterAddress(0x10a), RegisterAddress(0x174)],
            }
        );
    }

    #[test]
    fn test_file_profile_errors() {
        let file_path = {
            let file = TempFile::new().unwrap();
            for json in ["invalid", "{}", r#"{"cpuid":{"adjustments":[]}}"#] {
                fs::write(file.as_path(), json).unwrap();
                let error = CpuProfile::from_file(file.as_path()).unwrap_err();
                let CpuProfileLoadError::Parse { path, source } = error else {
                    panic!("Expected a JSON error");
                };
                assert_eq!(path, file.as_path());
                assert!(source.is_syntax() || source.is_data());
            }
            file.as_path().to_owned()
        };

        let CpuProfileLoadError::Read { path, source } =
            CpuProfile::from_file(&file_path).unwrap_err()
        else {
            panic!("Expected a file error");
        };
        assert_eq!(path, file_path);
        assert_eq!(source.kind(), ErrorKind::NotFound);
    }

    // Note that the tests for adjust_cpuid within this module tend to use much simpler inputs
    // than what it will be called with at runtime within Cloud hypervisor. We do this here in order
    // to keep each test focused on the behavioral aspect under test.

    /// Helper function that returns adjustments tied to purely AMX related leaves.
    fn amx_related_adjustments() -> Vec<(CpuidParameters, CpuidOutputRegisterAdjustments)> {
        let amx_adjustments_json = r#"
            [
                [
                  {
                    "leaf": "0xd",
                    "sub_leaf": {
                      "start": "0x11",
                      "end": "0x11"
                    },
                    "register": "EAX"
                  },
                  {
                    "replacements": "0x40",
                    "mask": "0x0"
                  }
                ],
                [
                  {
                    "leaf": "0xd",
                    "sub_leaf": {
                      "start": "0x11",
                      "end": "0x11"
                    },
                    "register": "EBX"
                  },
                  {
                    "replacements": "0xac0",
                    "mask": "0x0"
                  }
                ],
                [
                  {
                    "leaf": "0xd",
                    "sub_leaf": {
                      "start": "0x11",
                      "end": "0x11"
                    },
                    "register": "ECX"
                  },
                  {
                    "replacements": "0x2",
                    "mask": "0x0"
                  }
                ],
                [
                  {
                    "leaf": "0xd",
                    "sub_leaf": {
                      "start": "0x12",
                      "end": "0x12"
                    },
                    "register": "EAX"
                  },
                  {
                    "replacements": "0x2000",
                    "mask": "0x0"
                  }
                ],
                [
                  {
                    "leaf": "0xd",
                    "sub_leaf": {
                      "start": "0x12",
                      "end": "0x12"
                    },
                    "register": "EBX"
                  },
                  {
                    "replacements": "0xb00",
                    "mask": "0x0"
                  }
                ],
                [
                  {
                    "leaf": "0xd",
                    "sub_leaf": {
                      "start": "0x12",
                      "end": "0x12"
                    },
                    "register": "ECX"
                  },
                  {
                    "replacements": "0x6",
                    "mask": "0x0"
                  }
                ],
                [
                  {
                    "leaf": "0x1d",
                    "sub_leaf": {
                      "start": "0x0",
                      "end": "0x0"
                    },
                    "register": "EAX"
                  },
                  {
                    "replacements": "0x1",
                    "mask": "0x0"
                  }
                ],
                [
                  {
                    "leaf": "0x1d",
                    "sub_leaf": {
                      "start": "0x1",
                      "end": "0x1"
                    },
                    "register": "EAX"
                  },
                  {
                    "replacements": "0x4002000",
                    "mask": "0x0"
                  }
                ],
                [
                  {
                    "leaf": "0x1d",
                    "sub_leaf": {
                      "start": "0x1",
                      "end": "0x1"
                    },
                    "register": "EBX"
                  },
                  {
                    "replacements": "0x80040",
                    "mask": "0x0"
                  }
                ],
                [
                  {
                    "leaf": "0x1d",
                    "sub_leaf": {
                      "start": "0x1",
                      "end": "0x1"
                    },
                    "register": "ECX"
                  },
                  {
                    "replacements": "0x10",
                    "mask": "0x0"
                  }
                ],
                [
                  {
                    "leaf": "0x1e",
                    "sub_leaf": {
                      "start": "0x0",
                      "end": "0x0"
                    },
                    "register": "EAX"
                  },
                  {
                    "replacements": "0x0",
                    "mask": "0x0"
                  }
                ],
                [
                  {
                    "leaf": "0x1e",
                    "sub_leaf": {
                      "start": "0x0",
                      "end": "0x0"
                    },
                    "register": "EBX"
                  },
                  {
                    "replacements": "0x4010",
                    "mask": "0x0"
                  }
                ]
            ]"#;
        serde_json::from_str(amx_adjustments_json).unwrap()
    }

    // Randonly generate three CPUID entries and construct some simple adjustments which we apply
    // through the `adjust_cpuid` function and assert that our expectations are met.
    proptest! {
        #[test]
        fn adjust_cpuid_simple_adjustments(
            leaf0 in any::<u32>(),
            leaf1 in any::<u32>(),
            leaf2 in any::<u32>(),
            a in any::<u32>(),
            b in any::<u32>(),
            c in any::<u32>(),
            d in any::<u32>(),
        ) {
            // Ensure that we have distinct leaves in this test
            let mut leaves = [leaf0, leaf1, leaf2];
            leaves.sort_unstable();
            for (l, i) in leaves.iter_mut().zip([0, 1, 2]) {
                *l = l.wrapping_add(i);
            }

            let [leaf0, leaf1, leaf2] = leaves;

            // The following leaves have some special handling that we test in later
            // more specialized tests. In this simple test we want to avoid them.
            let leaves_with_special_handling = { [0xd, 0x1d, 0x1e] };

            let transform_leaf = |leaf: u32| {
                if leaves_with_special_handling.contains(&leaf) {
                    // Ensures that we get a leaf different from any of the leaves that have special handling
                    leaf | 0x1000
                } else {
                    leaf
                }
            };

            let leaf0 = transform_leaf(leaf0);

            let leaf1 = transform_leaf(leaf1);

            let leaf2 = transform_leaf(leaf2);

            // The leaves should still be distinct
            assert_ne!(leaf0, leaf1);
            assert_ne!(leaf0, leaf2);
            assert_ne!(leaf1, leaf2);
            // We have now setup leaves to be used in this test

            // Let's now construct some simple adjustments

            // mask retaining bits 0,1,2 and 3
            let first_four_bits_mask = 15;

            // Retain the first four bits of the register and overwrite the remaining bits with the value "42"
            let adjustment_u = CpuidOutputRegisterAdjustments {
                mask: first_four_bits_mask,
                replacements: 42 << 4,
            };

            let assert_adjustment_u = |new_value: u32, old_value: u32| {
                assert_eq!(new_value & first_four_bits_mask, (old_value & first_four_bits_mask));
                // Recall that we placed the value 42 into bits 31:4
                assert_eq!(new_value >> 4, 42);
            };

            // Set bits 0 and 28 and zero out the rest
            let adjustment_v = CpuidOutputRegisterAdjustments {
                replacements: 1 | (1 << 28),
                mask: 0
            };

            let assert_adjustment_v = |new_value: u32| {
                assert_eq!(new_value, 1 | (1 << 28));
            };

            // Make adjustment_u apply to EAX of leaf0 and EBX of leaf1.
            //
            // Make adjustment_v apply to EDX of leaf0 and ECX of leaf1.
            //
            // We do not specify any adjustment for leaf2.
            let cpuid_profile_data = CpuidProfileData {
                adjustments: vec![
                    (
                        CpuidParameters {
                            leaf: leaf0,
                            sub_leaf: 0..=0,
                            register: CpuidReg::EAX,
                        },
                        adjustment_u,
                    ),
                    (
                        CpuidParameters {
                            leaf: leaf0,
                            sub_leaf: 0..=0,
                            register: CpuidReg::EDX,
                        },
                        adjustment_v,
                    ),
                    (
                        CpuidParameters {
                            leaf: leaf1,
                            sub_leaf: 0..=0,
                            register: CpuidReg::EBX,
                        },
                        adjustment_u,
                    ),
                    (
                        CpuidParameters {
                            leaf: leaf1,
                            sub_leaf: 0..=0,
                            register: CpuidReg::ECX,
                        },
                        adjustment_v,
                    ),
                ],
            };

            // Construct cpuid entries consisting of leaves leaf0, leaf1 and leaf2.
            // The registers eax, ebx, ecx, edx are populated with the randomly generated values `a`, `b`, `c` and `d`
            // and we do not consider sub-leaves in this test.
            let cpuid = vec![
                CpuIdEntry {
                    function: leaf0,
                    index: 0,
                    flags: 0,
                    eax: a,
                    ebx: b,
                    ecx: c,
                    edx: d,
                },
                CpuIdEntry {
                    function: leaf1,
                    index: 0,
                    flags: 0,
                    eax: a,
                    ebx: b,
                    ecx: c,
                    edx: d,
                },
                CpuIdEntry {
                    function: leaf2,
                    index: 0,
                    flags: 0,
                    eax: a,
                    ebx: b,
                    ecx: c,
                    edx: d,
                },
            ];

            // Check that the output of `adjust_cpuid` contains the same CPUID leaves as the
            // `cpuid` vector we started with.
            let expected_num_entries = cpuid.len();
            let mut found_entry_count = 0;

            let adjusted_cpuid =
                adjust_cpuid(cpuid_profile_data, cpuid, false, CpuVendor::Intel).unwrap();

            // Iterate through our adjusted entries and assert that our expectations are met.
            for entry in adjusted_cpuid {
                let CpuIdEntry {
                    function,
                    index,
                    flags,
                    eax,
                    ebx,
                    ecx,
                    edx,
                } = entry;
                if function == leaf0 {
                    found_entry_count += 1;

                    assert_adjustment_u(eax, a);
                    assert_adjustment_v(edx);

                    // ebx and ecx should be zeroed out
                    assert_eq!(ebx, 0);
                    assert_eq!(ecx, 0);
                }
                if function == leaf1 {
                    found_entry_count += 1;
                    assert_adjustment_u(ebx, b);
                    assert_adjustment_v(ecx);

                    // eax and edx should be zeroed out
                    assert_eq!(eax, 0);
                    assert_eq!(edx, 0);
                }

                if function == leaf2 {
                    found_entry_count += 1;

                    // All registers should be zeroed out
                    assert_eq!(eax, ebx);
                    assert_eq!(ebx, ecx);
                    assert_eq!(ecx, edx);
                    assert_eq!(edx, 0);
                }

                // Index and flags should not be altered. Since these were both
                // always 0 for all leaves in the original `cpuid` that should
                // remain the case.
                assert_eq!(index, 0);
                assert_eq!(flags, 0);
            }

            assert_eq!(expected_num_entries, found_entry_count);
        }
    }

    // Check that adjust_cpuid follows the prescribed adjustments on
    // specified subleaf ranges
    #[test]
    fn adjust_cpuid_works_with_subleaf_ranges() {
        // As in the real runtime case the Topology enumeration leaves should not be altered
        // by CPU profiles. In this test we thus define adjustment's that do not alter non-reserved
        // bits for the 0x1f leaf and its sub-leaves.
        let adjustments_json = r#"
        [
            [
              {
                "leaf": "0x1f",
                "sub_leaf": {
                  "start": "0x0",
                  "end": "0xffffffff"
                },
                "register": "EAX"
              },
              {
                "replacements": "0x0",
                "mask": "0x1f"
              }
            ],
            [
              {
                "leaf": "0x1f",
                "sub_leaf": {
                  "start": "0x0",
                  "end": "0xffffffff"
                },
                "register": "EBX"
              },
              {
                "replacements": "0x0",
                "mask": "0xffff"
              }
            ],
            [
              {
                "leaf": "0x1f",
                "sub_leaf": {
                  "start": "0x0",
                  "end": "0xffffffff"
                },
                "register": "ECX"
              },
              {
                "replacements": "0x0",
                "mask": "0xffff"
              }
            ],
            [
              {
                "leaf": "0x1f",
                "sub_leaf": {
                  "start": "0x0",
                  "end": "0xffffffff"
                },
                "register": "EDX"
              },
              {
                "replacements": "0x0",
                "mask": "0xffffffff"
              }
            ]
        ]"#;
        let cpuid_profile_data = CpuidProfileData {
            adjustments: serde_json::from_str(adjustments_json).unwrap(),
        };

        let cpuid = vec![
            CpuIdEntry {
                function: 0x1f,
                index: 0,
                flags: 1,
                eax: 0x00000001,
                ebx: 0x00000002,
                ecx: 0x00000100,
                edx: 0x00000000,
            },
            CpuIdEntry {
                function: 0x1f,
                index: 1,
                flags: 1,
                eax: 0x00000004,
                ebx: 0x00000008,
                ecx: 0x00000201,
                edx: 0x00000006,
            },
        ];

        let adjusted_cpuid =
            adjust_cpuid(cpuid_profile_data, cpuid.clone(), false, CpuVendor::Intel).unwrap();

        // Check that cpuid was indeed not altered
        for entry in cpuid {
            let adjusted_entry = adjusted_cpuid
                .iter()
                .find(|e| (e.function == entry.function) && (e.index == entry.index))
                .unwrap();
            assert_eq!(entry.eax, adjusted_entry.eax);
            assert_eq!(entry.ebx, adjusted_entry.ebx);
            assert_eq!(entry.ecx, adjusted_entry.ecx);
            assert_eq!(entry.edx, adjusted_entry.edx);
        }
    }

    #[test]
    fn adjust_cpuid_fails_on_missing_entries() {
        let cpuid = vec![CpuIdEntry {
            function: 0x0,
            index: 0x0,
            eax: 0x20,
            ebx: 0x756e6547,
            ecx: 0x6c65746e,
            edx: 0x49656e69,
            flags: 0,
        }];

        let cpuid_profile_data = CpuidProfileData {
            adjustments: vec![(
                CpuidParameters {
                    leaf: 0x1,
                    sub_leaf: 0x0..=0x0,
                    register: CpuidReg::EAX,
                },
                CpuidOutputRegisterAdjustments {
                    replacements: 0x000806f8,
                    mask: 0,
                },
            )],
        };
        let _ =
            adjust_cpuid(cpuid_profile_data, cpuid.clone(), false, CpuVendor::Intel).unwrap_err();

        // Also check this for a purely AMX related leaves which has special handling
        let _ = adjust_cpuid(
            CpuidProfileData {
                adjustments: amx_related_adjustments(),
            },
            cpuid,
            true,
            CpuVendor::Intel,
        )
        .unwrap_err();
    }

    // Check that if `amx = false` then AMX related leaves are zeroed out
    #[test]
    fn adjust_cpuid_no_amx_zeros_amx_leaves() {
        // Not AMX related
        let leaf_zero = CpuIdEntry {
            function: 0x0,
            index: 0x0,
            eax: 0x20,
            ebx: 0x756e6547,
            ecx: 0x6c65746e,
            edx: 0x49656e69,
            flags: 0,
        };

        let cpuid = vec![
            leaf_zero,
            // State components base leaf extracted from granite rapids the AMX related state component bits are set
            CpuIdEntry {
                function: 0xd,
                index: 0x0,
                flags: 1,
                eax: 0x000602e7,
                ebx: 0x00002b00,
                ecx: 0x00002b00,
                edx: 0x00000000,
            },
            // TILECFG state
            CpuIdEntry {
                function: 0xd,
                index: 0x11,
                flags: 1,
                eax: 0x00000040,
                ebx: 0x00000ac0,
                ecx: 0x00000002,
                edx: 0x00000000,
            },
            // TILEDATA state
            CpuIdEntry {
                function: 0xd,
                index: 0x12,
                flags: 1,
                eax: 0x00002000,
                ebx: 0x00000b00,
                ecx: 0x00000006,
                edx: 0x00000000,
            },
            // Tile information base leaf
            CpuIdEntry {
                function: 0x1d,
                index: 0x0,
                flags: 1,
                eax: 0x00000001,
                ebx: 0x00000000,
                ecx: 0x00000000,
                edx: 0x00000000,
            },
            // Tile Palette 1
            CpuIdEntry {
                function: 0x1d,
                index: 0x1,
                flags: 1,
                eax: 0x04002000,
                ebx: 0x00080040,
                ecx: 0x00000010,
                edx: 0x00000000,
            },
            // TMUL information base leaf
            CpuIdEntry {
                function: 0x1e,
                index: 0x0,
                flags: 1,
                eax: 0x00000000,
                ebx: 0x00004010,
                ecx: 0x00000000,
                edx: 0x00000000,
            },
        ];

        let adjustments: Vec<(CpuidParameters, CpuidOutputRegisterAdjustments)> =
            amx_related_adjustments()
                .into_iter()
                // leave leaf 0 untouched
                .chain([
                    (
                        CpuidParameters {
                            leaf: 0x0,
                            sub_leaf: 0x0..=0x0,
                            register: CpuidReg::EAX,
                        },
                        CpuidOutputRegisterAdjustments {
                            replacements: 0,
                            mask: u32::MAX,
                        },
                    ),
                    (
                        CpuidParameters {
                            leaf: 0x0,
                            sub_leaf: 0x0..=0x0,
                            register: CpuidReg::EBX,
                        },
                        CpuidOutputRegisterAdjustments {
                            replacements: 0,
                            mask: u32::MAX,
                        },
                    ),
                    (
                        CpuidParameters {
                            leaf: 0x0,
                            sub_leaf: 0x0..=0x0,
                            register: CpuidReg::ECX,
                        },
                        CpuidOutputRegisterAdjustments {
                            replacements: 0,
                            mask: u32::MAX,
                        },
                    ),
                    (
                        CpuidParameters {
                            leaf: 0x0,
                            sub_leaf: 0x0..=0x0,
                            register: CpuidReg::EDX,
                        },
                        CpuidOutputRegisterAdjustments {
                            replacements: 0,
                            mask: u32::MAX,
                        },
                    ),
                ])
                // Keep EAX of leaf 0xd so we see that the AMX-related state component bits get unset, regardless of what
                // the adjustment says
                .chain([(
                    CpuidParameters {
                        leaf: 0xd,
                        sub_leaf: 0x0..=0x0,
                        register: CpuidReg::EAX,
                    },
                    CpuidOutputRegisterAdjustments {
                        mask: u32::MAX,
                        replacements: 0,
                    },
                )])
                .collect();

        let adjusted_cpuid = adjust_cpuid(
            CpuidProfileData { adjustments },
            cpuid.clone(),
            false,
            CpuVendor::Intel,
        )
        .unwrap();

        // Check that leaf zero is left untouched as expected
        {
            let adjusted_leaf_zero = adjusted_cpuid
                .iter()
                .find(|entry| entry.function == 0x0)
                .unwrap();
            assert_eq!(adjusted_leaf_zero.eax, leaf_zero.eax);
            assert_eq!(adjusted_leaf_zero.ebx, leaf_zero.ebx);
            assert_eq!(adjusted_leaf_zero.ecx, leaf_zero.ecx);
            assert_eq!(adjusted_leaf_zero.edx, leaf_zero.edx);
        }

        // Check that the TILECFG and TILEDATA state bits are now zeroed ut
        {
            let state_cmp_base_leaf = adjusted_cpuid
                .iter()
                .find(|entry| (entry.function == 0xd) && (entry.index == 0x0))
                .unwrap();
            // EAX should not have been zeroed out in its entirety
            assert!(state_cmp_base_leaf.eax != 0);
            // The TILECFG state bit should be unset
            assert_eq!(state_cmp_base_leaf.eax & TILECFG_MASK, 0);
            // The TILEDATA state bit should be unset
            assert_eq!(state_cmp_base_leaf.eax & TILEDATA_MASK, 0);
        }

        // Since all remaining entries we placed in `cpuid` are purely AMX related we now
        // expect them to be zeroed out
        for entry in adjusted_cpuid {
            if entry.function == 0 || (entry.function == 0xd && entry.index == 0x0) {
                continue;
            }
            assert_eq!(entry.eax, 0);
            assert_eq!(entry.ebx, 0);
            assert_eq!(entry.ecx, 0);
            assert_eq!(entry.edx, 0);
        }
    }

    // Check that if `amx = false` then missing purely AMX related leaves
    // do not lead to failure
    #[test]
    fn adjust_cpuid_no_amx_missing_amx_leaves_accepted() {
        let cpuid = vec![CpuIdEntry {
            function: 0x0,
            index: 0x0,
            eax: 0x20,
            ebx: 0x756e6547,
            ecx: 0x6c65746e,
            edx: 0x49656e69,
            flags: 0,
        }];

        let _ = adjust_cpuid(
            CpuidProfileData {
                adjustments: amx_related_adjustments(),
            },
            cpuid,
            false,
            CpuVendor::Intel,
        )
        .unwrap();
    }

    // Note that the tests for required_msr_updates within this module tend to use much simpler inputs
    // than what it will be called with at runtime within Cloud hypervisor. We do this here in order
    // to keep each test focused on the behavioral aspect under test.
    proptest! {
    #[test]
    fn failure_on_missing_msrs(
        host_feature_msrs in prop::collection::hash_set(any::<(u32,u64)>(), 20),
        mut host_msr_index_list in prop::collection::vec(any::<u32>(), 200),
        feature_msr_removal_idx in  any::<usize>(),
        msr_index_list_removal_idx in any::<usize>(),
    ) {
        // Let our adjustments just retain whatever we have got in this test
        let adjustments = host_feature_msrs
            .iter()
            .map(|(idx, _)| {
                (
                    RegisterAddress(*idx),
                    FeatureMsrAdjustment {
                        replacements: 0,
                        mask: u64::MAX,
                    },
                )
            })
            .collect();

        // Make sure that host_msr_index_list has at least one MSR that is not a feature MSR
        for i in 0.. u32::try_from(host_feature_msrs.len()).unwrap()  + 1 {
            if !host_feature_msrs.iter().any(|entry| entry.0 == i) {
                host_msr_index_list.push(i);
            }
        }

        let mut host_feature_msrs: Vec<MsrEntry> = host_feature_msrs
            .into_iter()
            .map(|(idx, data)| MsrEntry {
                index: idx,
                data,
            })
            .collect();



        let required_msrs = host_msr_index_list
            .iter()
            .map(|addr| RegisterAddress(*addr))
            .chain(host_feature_msrs.iter().map(|entry| RegisterAddress(entry.index)))
            .collect();

        let profile_data = MsrProfileData {
            adjustments,
            required_msrs,
        };

        // Reality check that the current host_feature_msrs and host_msr_index_list are accepted by the artificial profile
        let required_updates = required_msr_updates(
            profile_data.clone(),
            &host_feature_msrs,
            &host_msr_index_list,
            true,
            true
        )
        .unwrap();

        // Small additional reality check that the required feature MSRs stay the same
        let random_idx = feature_msr_removal_idx % host_feature_msrs.len();
        let random_feature_msr = required_updates.feature_msrs[random_idx];
        assert!(
            host_feature_msrs
                .iter()
                .any(|entry| entry.index == random_feature_msr.index
                    && entry.data == random_feature_msr.data)
        );

        // Now we try again, but with one of the host's feature MSRs removed this should not work
        let removed_feature_msr = host_feature_msrs.remove(random_idx);
        let _ = required_msr_updates(
            profile_data.clone(),
            &host_feature_msrs,
            &host_msr_index_list,
            true,
            true
        )
        .unwrap_err();

        // Re-insert the removed feature MSR, but remove an MSR from msr_index_list and try again.
        // If the removed MSR is not a feature MSR then we must have an error, otherwise the function should succeed
        // (because the MSR is then contained in host_feature_msrs).
        host_feature_msrs.insert(random_idx, removed_feature_msr);

        let random_idx = msr_index_list_removal_idx % host_msr_index_list.len();
        let removed_msr = host_msr_index_list.remove(random_idx);
        if host_feature_msrs.iter().any(|entry| entry.index == removed_msr) {
            prop_assert!(required_msr_updates(profile_data, &host_feature_msrs, &host_msr_index_list, true, true).is_ok());
        } else {
            prop_assert!(required_msr_updates(profile_data, &host_feature_msrs, &host_msr_index_list, true, true).is_err());
            }
        }
    }

    // This test is very contrived. It's only purpose is to illustrate behavior with regards to missing hyper-V MSRs.
    #[test]
    fn required_msr_updates_hyperv() {
        let hyperv_msrs = HYPERV_MSRS.to_vec();
        let profile_data = MsrProfileData {
            adjustments: Vec::new(),
            required_msrs: hyperv_msrs
                .iter()
                .map(|msr| RegisterAddress(*msr))
                .collect(),
        };

        // If the host doesn't have the hyper-V related MSR that are permitted by the CPU profile then the call to required_msr_updates
        // must fail
        let _ = required_msr_updates(profile_data.clone(), &[], &[0x10], true, true).unwrap_err();

        // If kvm_hyperv is false, then missing such MSRs is permitted however
        let _ = required_msr_updates(profile_data, &[], &[0x10], false, true).unwrap();
    }

    // Check that the CPU profile adjustments satisfy our expectations.
    //
    // We only focus on two required feature MSRs in this test. Realistically
    // there would be a few more, but we only want to illustrate that MSR
    // adjustments required by the CPU profile have the expected behavior.
    #[test]
    fn required_msr_updates_expected_adjustments() {
        let host_feature_msrs = [
            MsrEntry {
                index: MSR_IA32_UCODE_REV,
                data: 1 << 42,
            },
            // Extracted from KVM on a Granite Rapids CPU
            MsrEntry {
                index: MSR_IA32_VMX_MISC,
                data: 0x20000165,
            },
            // Artificial "feature MSR" not required by the CPU profile
            MsrEntry {
                index: 42,
                data: 42,
            },
        ];

        // Example where the profile decides to retain the patch signature ID
        // thus keeping whatever the host has. Zeroing the value out would also
        // make sense since guests should not rely on this MSR anyway.
        let bios_sign_id_msr_adjustment = (
            RegisterAddress(MSR_IA32_UCODE_REV),
            FeatureMsrAdjustment {
                replacements: 0,
                mask: 0xffffffff00000000,
            },
        );

        // We zero out IA32_VMX_MISC[8] (wait-for-SIPI), but otherwise set exactly
        // what we extracted from a Sapphire Rapids machine
        let vmx_misc_msr_adjustment = (
            RegisterAddress(MSR_IA32_VMX_MISC),
            FeatureMsrAdjustment {
                replacements: 0x20000065,
                mask: 0,
            },
        );

        let profile_data = MsrProfileData {
            adjustments: vec![bios_sign_id_msr_adjustment, vmx_misc_msr_adjustment.clone()],
            required_msrs: vec![
                RegisterAddress(MSR_IA32_UCODE_REV),
                RegisterAddress(MSR_IA32_VMX_MISC),
            ],
        };

        let mut required_updates = required_msr_updates(
            profile_data.clone(),
            &host_feature_msrs,
            &[MSR_IA32_UCODE_REV, MSR_IA32_VMX_MISC],
            false,
            true,
        )
        .unwrap();

        assert_eq!(
            required_updates.feature_msrs.len(),
            profile_data.adjustments.len()
        );

        for feat_msr in &required_updates.feature_msrs {
            match feat_msr.index {
                MSR_IA32_UCODE_REV => {
                    // The original value should be retained
                    assert_eq!(feat_msr.data, host_feature_msrs[0].data);
                }
                MSR_IA32_VMX_MISC => {
                    // In this case the value should match the replacement
                    assert_eq!(feat_msr.data, vmx_misc_msr_adjustment.1.replacements);
                }
                _ => unreachable!(),
            }
        }

        required_updates.snapshottable_msr_indices.sort_unstable();
        assert_eq!(
            &[MSR_IA32_UCODE_REV, MSR_IA32_VMX_MISC,][..],
            &required_updates.snapshottable_msr_indices
        );
    }

    #[test]
    #[cfg(feature = "kvm")]
    fn feature_msr_profile_snapshot_round_trip() {
        use hypervisor::kvm::{KvmHypervisor, VcpuKvmState};
        use hypervisor::{CpuState, HypervisorVmConfig};

        let hypervisor = KvmHypervisor::new().unwrap();
        let host_value = hypervisor
            .get_feature_msrs()
            .unwrap()
            .into_iter()
            .find(|entry| entry.index == MSR_IA32_UCODE_REV)
            .expect("KVM must expose the microcode revision feature MSR")
            .data;
        let expected = host_value ^ (1 << 32);
        let profile = CpuProfile {
            cpuid: CpuidProfileData {
                adjustments: Vec::new(),
            },
            msr: MsrProfileData {
                adjustments: vec![(
                    RegisterAddress(MSR_IA32_UCODE_REV),
                    FeatureMsrAdjustment {
                        mask: 0,
                        replacements: expected,
                    },
                )],
                required_msrs: vec![RegisterAddress(MSR_IA32_UCODE_REV)],
            },
        };
        let update = crate::x86_64::generate_required_msr_updates(
            hypervisor.as_ref(),
            Some(&profile),
            false,
            false,
        )
        .unwrap();
        let create_vcpu = || {
            let vm = hypervisor.create_vm(HypervisorVmConfig::default()).unwrap();
            vm.enable_split_irq().unwrap();
            let vcpu = vm.create_vcpu(0, None, update.clone()).unwrap();
            vcpu.set_cpuid2(&hypervisor.get_supported_cpuid().unwrap())
                .unwrap();
            (vm, vcpu)
        };
        let (_source_vm, source) = create_vcpu();
        crate::x86_64::regs::setup_msrs(source.as_ref()).unwrap();
        let read_revision = |vcpu: &dyn hypervisor::Vcpu| {
            let mut entries = vec![MsrEntry {
                index: MSR_IA32_UCODE_REV,
                data: 0,
            }];
            assert_eq!(vcpu.get_msrs(&mut entries).unwrap(), 1);
            entries[0].data
        };
        assert_eq!(read_revision(source.as_ref()), expected);

        let serialized = serde_json::to_vec(&source.state().unwrap()).unwrap();
        let state: CpuState = serde_json::from_slice(&serialized).unwrap();
        let saved: VcpuKvmState = state.clone().into();
        assert_eq!(
            saved
                .msrs
                .iter()
                .find(|entry| entry.index == MSR_IA32_UCODE_REV)
                .unwrap()
                .data,
            expected,
        );
        let (_destination_vm, destination) = create_vcpu();
        // A different destination value ensures restore, not initialization, supplies the result.
        assert_eq!(
            destination
                .set_msrs(&[MsrEntry {
                    index: MSR_IA32_UCODE_REV,
                    data: host_value,
                }])
                .unwrap(),
            1
        );
        assert_ne!(read_revision(destination.as_ref()), expected);
        destination.set_state(&state).unwrap();
        assert_eq!(read_revision(destination.as_ref()), expected);
    }

    #[test]
    fn nested_includes_amd_tsc_ratio() {
        let profile_data = MsrProfileData {
            adjustments: Vec::new(),
            required_msrs: Vec::new(),
        };

        let updates = required_msr_updates(
            profile_data.clone(),
            &[],
            &[MSR_AMD64_TSC_RATIO],
            false,
            true,
        )
        .unwrap();
        assert_eq!(updates.snapshottable_msr_indices, [MSR_AMD64_TSC_RATIO]);

        let updates = required_msr_updates(profile_data.clone(), &[], &[], false, true).unwrap();
        assert!(updates.snapshottable_msr_indices.is_empty());

        let updates =
            required_msr_updates(profile_data, &[], &[MSR_AMD64_TSC_RATIO], false, false).unwrap();
        assert!(updates.snapshottable_msr_indices.is_empty());
    }

    proptest! {
        #[test]
        fn nested_off_does_not_return_vmx_msrs(
            host_feature_msrs in prop::collection::vec(any::<(u32, u64)>(), 42),
            vmx_msr_address in VMX_FEATURE_MSR_RANGE,
        ) {
            let mut host_feature_msrs: Vec<MsrEntry> = host_feature_msrs
                .into_iter()
                .map(|(index, data)| MsrEntry { index, data })
                .chain([MsrEntry {
                    index: vmx_msr_address,
                    data: 0x42,
                }])
                .collect();
            host_feature_msrs.sort_by_key(|msr| msr.index);
            host_feature_msrs.dedup_by_key(|msr| msr.index);

            let msr_profile_data = MsrProfileData {
                adjustments: host_feature_msrs
                    .iter()
                    .map(|msr| {
                        (
                            RegisterAddress(msr.index),
                            FeatureMsrAdjustment {
                                mask: u64::MAX,
                                replacements: 0,
                            },
                        )
                    })
                    .collect(),
                required_msrs: host_feature_msrs
                    .iter()
                    .map(|msr| RegisterAddress(msr.index))
                    .collect(),
            };

            let msr_index_list: Vec<u32> = host_feature_msrs.iter().map(|msr| msr.index).collect();

            let kvm_hyperv = false;

            let nested = false;

            let required_updates = required_msr_updates(
                msr_profile_data,
                &host_feature_msrs,
                &msr_index_list,
                kvm_hyperv,
                nested,
            )
            .unwrap();

            prop_assert!(
                !required_updates
                    .feature_msrs
                    .iter()
                    .any(|msr| VMX_FEATURE_MSR_RANGE.contains(&msr.index))
            );

            prop_assert!(
                !required_updates
                    .snapshottable_msr_indices
                    .iter()
                    .any(|msr| VMX_FEATURE_MSR_RANGE.contains(msr))
            );
        }
    }
}
