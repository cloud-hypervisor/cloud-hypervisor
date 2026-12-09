// Copyright © 2026 Contributors to the Cloud Hypervisor project
//
// SPDX-License-Identifier: Apache-2.0
//

use std::error::Error as StdError;
use std::iter;

/// Creates in iterator over the [`Display`]-formatted representations of
/// the chain of errors of a [`StdError`].
///
/// The first index is the top error, the last index is the root cause.
pub fn error_chain_messages(top_error: &dyn StdError) -> Vec<String> {
    iter::successors(Some(top_error), |sub_error| {
        // Dereference necessary to mitigate rustc compiler bug.
        // See <https://github.com/rust-lang/rust/issues/141673>
        (*sub_error).source()
    })
    // Important to use the plain Display impl to not interfere
    // with anyhow's "smart" printing
    .map(|e| format!("{e}"))
    .collect()
}

/// Flattens the chain of errors of a [`StdError`] into a single printable
/// line.
pub fn flatten_error_chain_to_string(top_error: &dyn StdError) -> String {
    // Separator discussed here: https://github.com/cloud-hypervisor/cloud-hypervisor/issues/8510
    error_chain_messages(top_error).join(": ")
}
