// Copyright 2026 The Cloud Hypervisor Authors. All rights reserved.
//
// SPDX-License-Identifier: Apache-2.0

//! Conversions between Unix time and broken-down UTC time.
//!
//! These compute what `gmtime_r()` and `timegm()` do for UTC: the proleptic
//! Gregorian calendar, with every day lasting 86400 seconds and no leap
//! seconds. The date algorithms follow Howard Hinnant's "chrono-Compatible
//! Low-Level Date Algorithms".

const SECONDS_PER_DAY: i64 = 86_400;
/// Days from 0000-03-01 to the Unix epoch, 1970-01-01.
const DAYS_TO_EPOCH: i64 = 719_468;
/// Days in the 400 year cycle of the Gregorian calendar.
const DAYS_PER_ERA: i64 = 146_097;

/// A moment in time, broken down into its UTC calendar fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct UtcTime {
    /// The year, e.g. 2026.
    pub(crate) year: i64,
    /// The month, 1 (January) to 12 (December).
    pub(crate) month: u8,
    /// The day of the month, 1 to 31.
    pub(crate) day: u8,
    /// The hour, 0 to 23.
    pub(crate) hour: u8,
    /// The minute, 0 to 59.
    pub(crate) minute: u8,
    /// The second, 0 to 59.
    pub(crate) second: u8,
    /// Days since Sunday, 0 (Sunday) to 6 (Saturday).
    pub(crate) weekday: u8,
}

impl UtcTime {
    /// Breaks `seconds` since the Unix epoch down into UTC fields.
    pub(crate) fn from_unix_seconds(seconds: i64) -> Self {
        let days = seconds.div_euclid(SECONDS_PER_DAY);
        let seconds = seconds.rem_euclid(SECONDS_PER_DAY);
        let (year, month, day) = civil_from_days(days);

        Self {
            year,
            month,
            day,
            hour: (seconds / 3600) as u8,
            minute: (seconds % 3600 / 60) as u8,
            second: (seconds % 60) as u8,
            // The epoch, 1970-01-01, was a Thursday.
            weekday: (days + 4).rem_euclid(7) as u8,
        }
    }
}

/// The proleptic Gregorian date `days` after the Unix epoch, as
/// (year, month, day). The caller must keep `days` in the range that
/// `i64` seconds can express.
fn civil_from_days(days: i64) -> (i64, u8, u8) {
    let days = days + DAYS_TO_EPOCH;
    let era = days.div_euclid(DAYS_PER_ERA);
    // Days into the 400 year cycle, 0 to 146096.
    let day_of_era = days.rem_euclid(DAYS_PER_ERA);
    // Years into the cycle, 0 to 399, counted from March.
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36524 - day_of_era / 146096) / 365;
    let year = year_of_era + era * 400;
    // Days since March 1st, 0 to 365.
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    // Months since March, 0 to 11.
    let month_of_era = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_of_era + 2) / 5 + 1;
    let month = if month_of_era < 10 {
        month_of_era + 3
    } else {
        month_of_era - 9
    };

    (if month <= 2 { year + 1 } else { year }, month as u8, day as u8)
}

/// Seconds since the Unix epoch at `hour:minute:second` UTC on the given
/// date, or `None` if the date does not exist (e.g. February 30) or the time
/// of day is out of range.
#[cfg(target_arch = "aarch64")]
pub(crate) fn unix_seconds(
    year: i64,
    month: u8,
    day: u8,
    hour: u8,
    minute: u8,
    second: u8,
) -> Option<i64> {
    if !(1..=12).contains(&month)
        || day == 0
        || day > days_in_month(year, month)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return None;
    }

    let time_of_day = i64::from(hour) * 3600 + i64::from(minute) * 60 + i64::from(second);

    days_from_civil(year, month, day)?
        .checked_mul(SECONDS_PER_DAY)?
        .checked_add(time_of_day)
}

#[cfg(target_arch = "aarch64")]
fn is_leap_year(year: i64) -> bool {
    year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)
}

#[cfg(target_arch = "aarch64")]
fn days_in_month(year: i64, month: u8) -> u8 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => 0,
    }
}

/// Days since the Unix epoch of a date in the proleptic Gregorian calendar,
/// or `None` if the year is too far away to count the days. The month and
/// day must already be valid.
#[cfg(target_arch = "aarch64")]
fn days_from_civil(year: i64, month: u8, day: u8) -> Option<i64> {
    // Count years from March, so a leap day is the last day of the year.
    let year = if month <= 2 {
        year.checked_sub(1)?
    } else {
        year
    };
    let era = year.div_euclid(400);
    // Years into the 400 year cycle, 0 to 399.
    let year_of_era = year.rem_euclid(400);
    let month = i64::from(month);
    // Months since March, 0 to 11.
    let month_of_era = if month > 2 { month - 3 } else { month + 9 };
    // Days since March 1st, 0 to 365.
    let day_of_year = (153 * month_of_era + 2) / 5 + i64::from(day) - 1;
    // Days into the cycle, 0 to 146096.
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;

    era.checked_mul(DAYS_PER_ERA)?
        .checked_add(day_of_era)?
        .checked_sub(DAYS_TO_EPOCH)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn utc(
        year: i64,
        month: u8,
        day: u8,
        hour: u8,
        minute: u8,
        second: u8,
        weekday: u8,
    ) -> UtcTime {
        UtcTime {
            year,
            month,
            day,
            hour,
            minute,
            second,
            weekday,
        }
    }

    // The expected values were checked against Python's datetime module.
    #[test]
    fn from_unix_seconds_matches_gmtime() {
        assert_eq!(UtcTime::from_unix_seconds(0), utc(1970, 1, 1, 0, 0, 0, 4));
        assert_eq!(
            UtcTime::from_unix_seconds(-1),
            utc(1969, 12, 31, 23, 59, 59, 3)
        );
        assert_eq!(
            UtcTime::from_unix_seconds(-2_208_988_800),
            utc(1900, 1, 1, 0, 0, 0, 1)
        );
        assert_eq!(
            UtcTime::from_unix_seconds(951_782_400),
            utc(2000, 2, 29, 0, 0, 0, 2)
        );
        assert_eq!(
            UtcTime::from_unix_seconds(1_000_000_000),
            utc(2001, 9, 9, 1, 46, 40, 0)
        );
        assert_eq!(
            UtcTime::from_unix_seconds(1_709_164_800),
            utc(2024, 2, 29, 0, 0, 0, 4)
        );
        assert_eq!(
            UtcTime::from_unix_seconds(2_000_000_000),
            utc(2033, 5, 18, 3, 33, 20, 3)
        );
        assert_eq!(
            UtcTime::from_unix_seconds(4_107_542_399),
            utc(2100, 2, 28, 23, 59, 59, 0)
        );
        assert_eq!(
            UtcTime::from_unix_seconds(253_402_300_799),
            utc(9999, 12, 31, 23, 59, 59, 5)
        );
    }

    #[test]
    fn consecutive_days_over_a_gregorian_cycle() {
        // 400 years from the epoch cover every combination of the leap rules.
        let mut previous = UtcTime::from_unix_seconds(-1);
        for day in 0..DAYS_PER_ERA {
            let seconds = day * SECONDS_PER_DAY + 12 * 3600 + 34 * 60 + 56;
            let time = UtcTime::from_unix_seconds(seconds);
            assert_eq!((time.hour, time.minute, time.second), (12, 34, 56));
            assert_eq!(time.weekday, ((day + 4) % 7) as u8);

            let year = previous.year;
            let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
            let month_length = match previous.month {
                2 if leap => 29,
                2 => 28,
                4 | 6 | 9 | 11 => 30,
                _ => 31,
            };
            if previous.day < month_length {
                assert_eq!(time.year, previous.year);
                assert_eq!(time.month, previous.month);
                assert_eq!(time.day, previous.day + 1);
            } else if previous.month < 12 {
                assert_eq!(time.year, previous.year);
                assert_eq!(time.month, previous.month + 1);
                assert_eq!(time.day, 1);
            } else {
                assert_eq!(time.year, previous.year + 1);
                assert_eq!(time.month, 1);
                assert_eq!(time.day, 1);
            }
            previous = time;
        }
    }

    #[cfg(target_arch = "aarch64")]
    #[test]
    fn unix_seconds_matches_timegm() {
        assert_eq!(unix_seconds(1970, 1, 1, 0, 0, 0), Some(0));
        assert_eq!(unix_seconds(1969, 12, 31, 23, 59, 59), Some(-1));
        assert_eq!(unix_seconds(1900, 1, 1, 0, 0, 0), Some(-2_208_988_800));
        assert_eq!(unix_seconds(2000, 2, 29, 0, 0, 0), Some(951_782_400));
        assert_eq!(unix_seconds(2001, 9, 9, 1, 46, 40), Some(1_000_000_000));
        assert_eq!(unix_seconds(2024, 2, 29, 0, 0, 0), Some(1_709_164_800));
        assert_eq!(unix_seconds(2100, 2, 28, 23, 59, 59), Some(4_107_542_399));
        assert_eq!(
            unix_seconds(9999, 12, 31, 23, 59, 59),
            Some(253_402_300_799)
        );
    }

    #[cfg(target_arch = "aarch64")]
    #[test]
    fn unix_seconds_rejects_what_does_not_exist() {
        // Neither 2026 nor 2100 is a leap year.
        assert_eq!(unix_seconds(2026, 2, 29, 0, 0, 0), None);
        assert_eq!(unix_seconds(2100, 2, 29, 0, 0, 0), None);
        assert_eq!(unix_seconds(2026, 4, 31, 0, 0, 0), None);
        assert_eq!(unix_seconds(2026, 0, 1, 0, 0, 0), None);
        assert_eq!(unix_seconds(2026, 13, 1, 0, 0, 0), None);
        assert_eq!(unix_seconds(2026, 1, 0, 0, 0, 0), None);
        assert_eq!(unix_seconds(2026, 1, 1, 24, 0, 0), None);
        assert_eq!(unix_seconds(2026, 1, 1, 0, 60, 0), None);
        assert_eq!(unix_seconds(2026, 1, 1, 0, 0, 60), None);
        assert_eq!(unix_seconds(i64::MAX, 3, 1, 0, 0, 0), None);
        assert_eq!(unix_seconds(i64::MIN, 1, 1, 0, 0, 0), None);
    }

    #[cfg(target_arch = "aarch64")]
    #[test]
    fn unix_seconds_round_trips_every_day_of_a_gregorian_cycle() {
        for day in 0..DAYS_PER_ERA {
            let seconds = day * SECONDS_PER_DAY + 12 * 3600 + 34 * 60 + 56;
            let time = UtcTime::from_unix_seconds(seconds);
            assert_eq!(
                unix_seconds(
                    time.year,
                    time.month,
                    time.day,
                    time.hour,
                    time.minute,
                    time.second
                ),
                Some(seconds)
            );
        }
    }
}
