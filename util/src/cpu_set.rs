// Copyright (c) 2026 Crusoe Energy Systems LLC
//
// SPDX-License-Identifier: Apache-2.0
//

use std::io;
use std::mem::zeroed;

use crate::MAX_HOST_CPUS;

pub fn from_cpus(
    cpus: impl IntoIterator<Item = usize>,
) -> Option<libc::cpu_set_t> {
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

pub fn set_thread_affinity(cpu_set: &libc::cpu_set_t) -> io::Result<()> {
    // SAFETY: cpu_set is an initialized cpu_set_t of the size passed, and pid 0
    // means the calling thread
    let ret = unsafe {
        libc::sched_setaffinity(0, size_of::<libc::cpu_set_t>(), cpu_set)
    };
    if ret != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub fn get_thread_affinity() -> io::Result<libc::cpu_set_t> {
    // SAFETY: an all zero cpu_set_t is a valid empty set
    let mut cpu_set = unsafe { zeroed::<libc::cpu_set_t>() };
    // SAFETY: cpu_set is an initialized cpu_set_t of the size passed, and pid 0
    // means the calling thread
    let ret = unsafe {
        libc::sched_getaffinity(0, size_of::<libc::cpu_set_t>(), &mut cpu_set)
    };
    if ret != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(cpu_set)
}
