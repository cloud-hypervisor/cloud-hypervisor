// Copyright 2018 The Chromium OS Authors. All rights reserved.
// Copyright © 2019 Intel Corporation
//
// Portions Copyright 2017 The Chromium OS Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE-BSD-3-Clause file.
//
// SPDX-License-Identifier: Apache-2.0 AND BSD-3-Clause
#![deny(missing_docs)]

//! Manages system resources that can be allocated to VMs and their devices.

mod address;
mod aligned_mapping;
mod gsi;
/// page size related utility functions
pub mod page_size;
mod system;

pub use crate::address::AddressAllocator;
pub use crate::aligned_mapping::{
    FileMappingError, validate_file_mapping_bounds, validate_page_aligned_file_mapping,
};
#[cfg(target_arch = "x86_64")]
pub use crate::gsi::GsiApic;
pub use crate::gsi::{GsiAllocator, InterruptAllocError};
pub use crate::system::SystemAllocator;
mod memory_slot;
pub use memory_slot::MemorySlotAllocator;
mod guest_memory;
pub use guest_memory::{
    Error as GuestRegionError, GuestMemory, GuestMemoryNotification, GuestRegion,
};
mod range_map;
pub use range_map::{RangeMap, RangeMapError, RangeMapInsertError};
