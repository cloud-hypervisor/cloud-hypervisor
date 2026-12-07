// Copyright © 2026 Cloud Hypervisor Authors
//
// SPDX-License-Identifier: Apache-2.0
//

use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::convert::Infallible;

use thiserror::Error;

/// Errors returned when validating or inserting a range in a [`RangeMap`].
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum RangeMapError {
    /// Range length must be non-zero.
    #[error("Range length must be non-zero")]
    ZeroLength,
    /// Inclusive range end `base + (len - 1)` overflows `u64`.
    #[error("Range end overflows u64")]
    Overflow,
    /// Range overlaps an existing entry in the map.
    #[error("Range overlaps an existing entry")]
    Overlap,
}

/// Errors returned by [`RangeMap::try_insert_with`].
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum RangeMapInsertError<E> {
    /// Range validation or overlap check failed before calling the builder.
    #[error(transparent)]
    Map(#[from] RangeMapError),
    /// The value builder returned an error; the map was not modified.
    #[error(transparent)]
    Build(E),
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct RangeEntry<V> {
    len: u64,
    value: V,
}

/// Computes the inclusive end `base + (len - 1)` of a non-empty `u64` range.
fn inclusive_end(base: u64, len: u64) -> Result<u64, RangeMapError> {
    let last_offset = len.checked_sub(1).ok_or(RangeMapError::ZeroLength)?;
    base.checked_add(last_offset).ok_or(RangeMapError::Overflow)
}

/// A map from non-empty, pairwise disjoint `u64` ranges `[base, base + len)`
/// to values of type `V`.
///
/// Entries are stored in a [`BTreeMap`] keyed by `base` so iteration yields
/// entries in strictly ascending `base` order. Adjacent ranges such as
/// `[0, 10)` and `[10, 20)` are allowed and remain distinct entries.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RangeMap<V> {
    entries: BTreeMap<u64, RangeEntry<V>>,
}

impl<V> Default for RangeMap<V> {
    fn default() -> Self {
        Self::new()
    }
}

impl<V> RangeMap<V> {
    /// Creates an empty [`RangeMap`].
    pub fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
        }
    }

    /// Returns `true` if the map contains no ranges.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns the number of mapped ranges.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    fn overlaps_inclusive(&self, base: u64, end: u64) -> bool {
        // A stored entry `[prev_base, prev_end]` intersects `[base, end]` iff
        // `prev_base <= end` and `prev_end >= base`. Because stored entries are
        // pairwise disjoint and ordered by `prev_base`, the rightmost entry
        // starting at or before `end` also has the greatest `prev_end` among
        // all entries with `prev_base <= end`, so a single lookup suffices.
        let Some((&prev_base, prev)) = self.entries.range(..=end).next_back() else {
            return false;
        };
        // Every stored entry satisfies `prev.len >= 1` and
        // `prev_base + (prev.len - 1) <= u64::MAX`.
        prev_base + (prev.len - 1) >= base
    }

    /// Returns `Ok(true)` if any stored range overlaps `[base, base + len)`,
    /// or `Ok(false)` if the range is disjoint from all stored entries.
    ///
    /// Returns [`RangeMapError::ZeroLength`] if `len == 0`, or
    /// [`RangeMapError::Overflow`] if `base + (len - 1)` overflows `u64`.
    pub fn overlaps(&self, base: u64, len: u64) -> Result<bool, RangeMapError> {
        let end = inclusive_end(base, len)?;
        Ok(self.overlaps_inclusive(base, end))
    }

    /// Atomically validates `[base, base + len)`, runs `build` if the range is
    /// disjoint from all existing entries, and inserts the built value.
    ///
    /// Because `&mut self` is held across the overlap check, value
    /// construction, and insertion, callers do not need a separate pre-check
    /// and cannot race with concurrent mutations. If `build` returns an error,
    /// the map is left unchanged.
    pub fn try_insert_with<E, F>(
        &mut self,
        base: u64,
        len: u64,
        build: F,
    ) -> Result<(), RangeMapInsertError<E>>
    where
        F: FnOnce() -> Result<V, E>,
    {
        let end = inclusive_end(base, len)?;
        if self.overlaps_inclusive(base, end) {
            return Err(RangeMapInsertError::Map(RangeMapError::Overlap));
        }
        let value = build().map_err(RangeMapInsertError::Build)?;
        let prev = self.entries.insert(base, RangeEntry { len, value });
        assert!(
            prev.is_none(),
            "disjoint range at base {base:#x} collided with an existing entry"
        );
        Ok(())
    }

    /// Inserts `value` for the non-empty range `[base, base + len)`.
    ///
    /// Leaves the map unchanged and returns an error if `len == 0`,
    /// `base + (len - 1)` overflows `u64`, or the range overlaps an existing
    /// entry.
    pub fn insert(&mut self, base: u64, len: u64, value: V) -> Result<(), RangeMapError> {
        match self.try_insert_with(base, len, || Ok::<_, Infallible>(value)) {
            Ok(()) => Ok(()),
            Err(RangeMapInsertError::Map(err)) => Err(err),
            Err(RangeMapInsertError::Build(infallible)) => match infallible {},
        }
    }

    /// Returns a reference to the value stored for the exact range `(base, len)`.
    pub fn get_exact(&self, base: u64, len: u64) -> Option<&V> {
        self.entries
            .get(&base)
            .filter(|entry| entry.len == len)
            .map(|entry| &entry.value)
    }

    /// Removes and returns the value for the exact range `(base, len)`.
    ///
    /// Returns `None` without modifying the map if no entry starts at `base`
    /// with length `len`.
    pub fn remove_exact(&mut self, base: u64, len: u64) -> Option<V> {
        let Entry::Occupied(entry) = self.entries.entry(base) else {
            return None;
        };
        if entry.get().len != len {
            return None;
        }
        Some(entry.remove().value)
    }

    /// Removes all entries from the map.
    pub fn clear(&mut self) {
        self.entries.clear();
    }

    /// Iterates over `(base, len, &value)` tuples in strictly ascending `base`
    /// order.
    pub fn iter(&self) -> impl DoubleEndedIterator<Item = (u64, u64, &V)> + ExactSizeIterator {
        self.entries
            .iter()
            .map(|(&base, entry)| (base, entry.len, &entry.value))
    }

    /// Iterates over `(base, len, &mut value)` tuples in strictly ascending
    /// `base` order.
    pub fn iter_mut(
        &mut self,
    ) -> impl DoubleEndedIterator<Item = (u64, u64, &mut V)> + ExactSizeIterator {
        self.entries
            .iter_mut()
            .map(|(&base, entry)| (base, entry.len, &mut entry.value))
    }
}

#[cfg(test)]
mod tests {
    use super::{RangeMap, RangeMapError, RangeMapInsertError};

    #[test]
    fn empty_zero_length_and_overflow_queries() {
        struct NonDefault(u8);
        let mut non_default: RangeMap<NonDefault> = RangeMap::default();
        assert!(non_default.is_empty());
        assert_eq!(non_default.len(), 0);
        assert!(non_default.get_exact(0, 10).is_none());
        assert!(non_default.remove_exact(0, 0).is_none());
        assert_eq!(non_default.iter().count(), 0);
        assert_eq!(non_default.overlaps(0, 10), Ok(false));
        assert_eq!(non_default.overlaps(u64::MAX, 1), Ok(false));

        for (base, len, expected) in [
            (0, 0, RangeMapError::ZeroLength),
            (u64::MAX, 0, RangeMapError::ZeroLength),
            (u64::MAX, 2, RangeMapError::Overflow),
            (u64::MAX - 9, 11, RangeMapError::Overflow),
            (2, u64::MAX, RangeMapError::Overflow),
            (u64::MAX, u64::MAX, RangeMapError::Overflow),
        ] {
            assert_eq!(non_default.overlaps(base, len), Err(expected));
            assert_eq!(non_default.insert(base, len, NonDefault(1)), Err(expected));
        }

        non_default.insert(0, 1, NonDefault(7)).unwrap();
        assert_eq!(non_default.get_exact(0, 1).map(|v| v.0), Some(7));
    }

    #[test]
    fn adjacent_ranges_and_iteration_order() {
        let mut map = RangeMap::new();
        map.insert(20, 10, 3u32).unwrap();
        map.insert(0, 10, 1u32).unwrap();
        assert_eq!(map.overlaps(10, 10), Ok(false));
        map.insert(10, 10, 2u32).unwrap();
        assert_eq!(map.len(), 3);
        assert!(!map.is_empty());

        let asc: Vec<_> = map.iter().collect();
        assert_eq!(asc, vec![(0, 10, &1), (10, 10, &2), (20, 10, &3)]);

        let rev_mut: Vec<_> = map
            .iter_mut()
            .rev()
            .map(|(base, len, val)| {
                *val *= 10;
                (base, len, *val)
            })
            .collect();
        assert_eq!(rev_mut, vec![(20, 10, 30), (10, 10, 20), (0, 10, 10)]);

        map.clear();
        assert!(map.is_empty());
        assert_eq!(map.overlaps(0, 30), Ok(false));
        assert_eq!(map.insert(0, 30, 99), Ok(()));
    }

    #[test]
    fn overlap_and_u64_max_boundaries() {
        let mut map = RangeMap::new();
        map.insert(100, 50, "mid").unwrap();
        map.insert(200, 20, "high").unwrap();

        for (base, len) in [(50, 50), (150, 50), (220, 10)] {
            assert_eq!(map.overlaps(base, len), Ok(false));
        }
        for (base, len) in [
            (100, 50),
            (99, 2),
            (90, 20),
            (149, 1),
            (140, 20),
            (110, 10),
            (50, 200),
            (149, 52),
            (150, 51),
            (149, 51),
        ] {
            assert_eq!(map.overlaps(base, len), Ok(true));
            assert_eq!(map.insert(base, len, "dup"), Err(RangeMapError::Overlap));
        }
        assert_eq!(map.len(), 2);

        for (first, second) in [((0, u64::MAX), (u64::MAX, 1)), ((1, u64::MAX), (0, 1))] {
            let mut full = RangeMap::new();
            full.insert(first.0, first.1, 1).unwrap();
            assert_eq!(full.overlaps(second.0, second.1), Ok(false));
            full.insert(second.0, second.1, 2).unwrap();
            assert_eq!(
                full.insert(second.0, second.1, 3),
                Err(RangeMapError::Overlap)
            );
            assert_eq!(full.overlaps(u64::MAX, 2), Err(RangeMapError::Overflow));
            assert_eq!(full.remove_exact(second.0, second.1), Some(2));
            assert_eq!(full.remove_exact(first.0, first.1), Some(1));
            assert!(full.is_empty());
        }
    }

    #[test]
    fn try_insert_with_and_remove_exact() {
        let mut map = RangeMap::new();
        map.insert(100, 50, "existing").unwrap();

        for (base, len, expected) in [
            (100, 0, RangeMapError::ZeroLength),
            (u64::MAX, 2, RangeMapError::Overflow),
            (120, 10, RangeMapError::Overlap),
        ] {
            let mut called = false;
            let res = map.try_insert_with(base, len, || {
                called = true;
                Ok::<_, &'static str>("never")
            });
            assert_eq!(res, Err(RangeMapInsertError::Map(expected)));
            assert!(!called);
        }

        assert_eq!(
            map.try_insert_with(200, 20, || Err("build failed")),
            Err(RangeMapInsertError::Build("build failed"))
        );
        assert_eq!(map.get_exact(200, 20), None);

        assert_eq!(
            map.try_insert_with(200, 20, || Ok::<_, &'static str>("built")),
            Ok(())
        );
        assert_eq!(map.get_exact(200, 20), Some(&"built"));

        for (base, len) in [(100, 0), (100, 49), (100, 51), (101, 49), (0, 50)] {
            assert_eq!(map.get_exact(base, len), None);
            assert_eq!(map.remove_exact(base, len), None);
        }
        assert_eq!(map.remove_exact(100, 50), Some("existing"));
        assert_eq!(map.remove_exact(100, 50), None);
        map.insert(100, 25, "a").unwrap();
        map.insert(125, 25, "b").unwrap();
        assert_eq!(map.len(), 3);
    }
}
