// Copyright © 2026 Cyberus Technology GmbH
//
// SPDX-License-Identifier: Apache-2.0
//

pub mod cpuid;
pub mod msrs;

use std::fmt::Debug;
use std::ops::{BitAnd, BitOr, RangeInclusive, Shl};

use hypervisor::CpuVendor;
use log::warn;

pub const AMD_AND_INTEL: &[CpuVendor] = &[CpuVendor::AMD, CpuVendor::Intel];

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum ProfilePolicy<T> {
    /// Write the value extracted from the hardware and the hypervisor into the CPU profile.
    Inherit,
    /// The CPU profile should not alter the value upon applying the CPU profile at runtime.
    Passthrough,
    /// Write the given fixed value into the CPU profile.
    Static(T),
}

/// A description of a range of bits within a CPUID output register or feature MSR.
#[derive(Clone, Debug)]
pub struct ValueDefinition<T> {
    /// A short name describing what is affected (e.g. "sse3, pcmulqdq")
    pub name: &'static str,
    // The range of bits that back the value.
    pub bits_range: RangeInclusive<u8>,
    /// The policy corresponding to this value when building CPU profiles.
    pub policy: ProfilePolicy<T>,
    // The CPU vendors that have documented this value.
    pub vendors: &'static [CpuVendor],
}

impl<T> ValueDefinition<T> {
    const RESERVED_TAG: &str = "reserved";
}

impl<T: Copy + Into<u64>> ValueDefinition<T> {
    fn is_reserved(&self) -> bool {
        match self.policy {
            ProfilePolicy::Static(i) => i.into() == 0_u64,
            _ => false,
        }
    }
}

impl<T: Copy + PartialEq + Eq> ValueDefinition<T> {
    fn mask(definitions: &[Self], vendor: CpuVendor) -> Option<T>
    where
        T: Shl<u8, Output = T>,
        T: BitOr<Output = T>,
        T: From<u8>,
    {
        definitions
            .iter()
            .filter_map(|def| {
                (def.policy == ProfilePolicy::Passthrough && def.vendors.contains(&vendor))
                    .then_some(&def.bits_range)
                    .map(bit_range_mask)
            })
            .reduce(|acc, next| acc | next)
    }

    fn replacements(definitions: &[Self], value: T, vendor: CpuVendor, log_context: &str) -> T
    where
        T: Shl<u8, Output = T>,
        T: BitOr<Output = T>,
        T: From<u8>,
        T: BitAnd<Output = T>,
        u64: From<T>,
        T: Debug,
    {
        definitions
            .iter()
            .filter_map(|def| {
                def.vendors.contains(&vendor).then_some(match def.policy {
                    ProfilePolicy::Inherit => value & bit_range_mask::<T>(&def.bits_range),
                    ProfilePolicy::Static(overwrite_value) => {
                        let partial_replacement = overwrite_value << *def.bits_range.start();

                        let actual_value = u64::from(bit_range_mask(&def.bits_range))
                            & u64::from(value) >> *def.bits_range.start();

                        if def.is_reserved() && actual_value != u64::from(overwrite_value) {
                            warn!("Unexpected reserved value within {:#?} in {log_context} expected={}, actual={actual_value}", def.bits_range, u64::from(overwrite_value));
                        }
                        partial_replacement
                    }
                    ProfilePolicy::Passthrough => T::from(0_u8),
                })
            })
            .fold(T::from(0_u8), |acc, partial_value| acc | partial_value)
    }
}

fn bit_range_mask<T>(range: &RangeInclusive<u8>) -> T
where
    T: Shl<u8, Output = T>,
    T: BitOr<Output = T>,
    T: From<u8>,
{
    (range.clone()).fold(T::from(0_u8), |acc, next| acc | ((T::from(1_u8)) << next))
}
