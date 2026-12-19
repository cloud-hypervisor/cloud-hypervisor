// Copyright © 2025 Cyberus Technology GmbH
//
// Copyright © 2026 Contributors to the Cloud Hypervisor project
//
// SPDX-License-Identifier: Apache-2.0
//

pub mod cpu_set;

use std::error::Error as StdError;
use std::iter;

use log::error;

pub const MAX_HOST_CPUS: usize = 8 * size_of::<libc::cpu_set_t>();

fn error_chain<'a, 'e>(
    top_error: &'a (dyn StdError + 'e),
) -> impl Iterator<Item = &'a (dyn StdError + 'e)> {
    iter::successors(Some(top_error), |sub_error| {
        // Dereference necessary to mitigate rustc compiler bug.
        // See <https://github.com/rust-lang/rust/issues/141673>
        (*sub_error)
            .source()
            .map(|source| source as &(dyn StdError + 'e))
    })
}

/// Creates in iterator over the [`Display`]-formatted representations of
/// the chain of errors of a [`StdError`].
///
/// The first index is the top error, the last index is the root cause.
pub fn error_chain_messages(top_error: &dyn StdError) -> Vec<String> {
    error_chain(top_error)
        // Use the plain Display output of each level: the error messages
        // are self-explanatory across the code base.
        .map(|e| format!("{e}"))
        .collect()
}

/// Flattens the chain of errors of a [`StdError`] into a single printable
/// line.
pub fn flatten_error_chain_to_string(top_error: &dyn StdError) -> String {
    // Separator discussed here: https://github.com/cloud-hypervisor/cloud-hypervisor/issues/8510
    error_chain_messages(top_error).join(": ")
}

/// Prints a fatal error and its sources to stderr, one per line.
pub fn cli_print_error_chain<'a>(
    top_error: &'a (dyn StdError + 'static),
    component: &str,
    // Function optionally returning the display representation of an error.
    display_modifier: impl Fn(
        /* level */ usize,
        /* indention */ usize,
        &'a (dyn StdError + 'static),
    ) -> Option<String>,
) {
    error!("FATAL: {}", flatten_error_chain_to_string(top_error));

    eprint!("Error: {component} exited with the following ");
    if top_error.source().is_none() {
        eprintln!("error:");
        eprintln!("  {top_error}");
    } else {
        eprintln!("chain of errors:");
        error_chain(top_error)
            .enumerate()
            .for_each(|(level, error)| {
                // Special case: handling of HTTP Server responses in ch-remote
                if let Some(message) = display_modifier(level, 2, error) {
                    eprintln!("{message}");
                } else {
                    eprintln!("  {level}: {error}");
                }
            });
    }
}
