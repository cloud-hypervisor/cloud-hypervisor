// Copyright © 2019 Intel Corporation
//
// SPDX-License-Identifier: Apache-2.0 OR BSD-3-Clause
//
// Copyright © 2020, Microsoft Corporation
//
// Copyright 2018-2019 CrowdStrike, Inc.
//
// Copyright 2020, ARM Limited
//

use std::error::Error as StdError;

use thiserror::Error;

#[derive(Error, Debug)]
/// Enum for device error
pub enum HypervisorDeviceError {
    /// Set device attribute error
    #[error("Failed to set device attribute {attr:#x} in group {group}")]
    SetDeviceAttribute {
        group: u32,
        attr: u64,
        #[source]
        source: Box<dyn StdError + Send + Sync>,
    },
    /// Get device attribute error
    #[error("Failed to get device attribute {attr:#x} in group {group}")]
    GetDeviceAttribute {
        group: u32,
        attr: u64,
        #[source]
        source: Box<dyn StdError + Send + Sync>,
    },
}
