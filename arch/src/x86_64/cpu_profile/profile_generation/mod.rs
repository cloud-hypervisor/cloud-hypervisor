// Copyright © 2026 Cyberus Technology GmbH
//
// SPDX-License-Identifier: Apache-2.0
//

pub mod cpuid;

use std::ops::RangeInclusive;

use hypervisor::CpuVendor;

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
