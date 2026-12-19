// Copyright (c) 2026 Crusoe Energy Systems LLC
//
// SPDX-License-Identifier: Apache-2.0
//

use std::mem::zeroed;

use crate::MAX_HOST_CPUS;

pub fn from_cpus(cpus: impl IntoIterator<Item = usize>) -> Option<libc::cpu_set_t> {
    // SAFETY: an all zero cpu_set_t is a valid empty set
    let mut cpu_set = unsafe { zeroed::<libc::cpu_set_t>() };
    for cpu in cpus {
        if cpu >= MAX_HOST_CPUS {
            return None;
        }
        // SAFETY: cpu is below MAX_HOST_CPUS
        unsafe { libc::CPU_SET(cpu, &mut cpu_set) };
    }
    Some(cpu_set)
}
