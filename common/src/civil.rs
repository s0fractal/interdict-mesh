//! Civil time (UTC, proleptic Gregorian calendar) without a date library.
//!
//! The node needs three things from a calendar: a wall-clock `HH:MM:SS` and an RFC 3339 time for
//! the operator console, and the Unix time of a Suricata EVE timestamp. They came from `chrono`,
//! which RustSec marked unmaintained (RUSTSEC-2026-0543, no maintained release); `deny.toml`
//! refuses an unmaintained direct dependency. The day arithmetic is Howard Hinnant's
//! `days_from_civil` / `civil_from_days` (public domain), exact for every date `i64` days reach.

use core::fmt;

/// Days from 1970-01-01 to the date `y-m-d` (month 1..=12, day 1..=31; not checked here).
pub const fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = (if y >= 0 { y } else { y - 399 }) / 400;
    let yoe = y - era * 400;
    let mp = (m as i64 + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// The date `(year, month, day)` that is `z` days from 1970-01-01.
pub const fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = (if z >= 0 { z } else { z - 146_096 }) / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    let y = yoe + era * 400;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Days in month `m` of year `y`.
pub const fn days_in_month(y: i64, m: u32) -> u32 {
    match m {
        2 if y % 4 == 0 && (y % 100 != 0 || y % 400 == 0) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

const DAY_MS: u64 = 86_400_000;

/// `HH:MM:SS` (UTC) of a Unix time in milliseconds.
#[derive(Clone, Copy, Debug)]
pub struct Hms(pub u64);

impl fmt::Display for Hms {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = self.0 % DAY_MS / 1000;
        write!(f, "{:02}:{:02}:{:02}", s / 3600, s / 60 % 60, s % 60)
    }
}

/// RFC 3339 (`YYYY-MM-DDTHH:MM:SS.mmm+00:00`, UTC) of a Unix time in milliseconds.
#[derive(Clone, Copy, Debug)]
pub struct Rfc3339(pub u64);

impl fmt::Display for Rfc3339 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (y, m, d) = civil_from_days((self.0 / DAY_MS) as i64);
        write!(
            f,
            "{:04}-{:02}-{:02}T{}.{:03}+00:00",
            y,
            m,
            d,
            Hms(self.0),
            self.0 % 1000
        )
    }
}

/// `n` ASCII digits at `at` of `s`, as a number.
fn digits(s: &[u8], at: usize, n: usize) -> Option<u32> {
    let mut v = 0u32;
    for i in at..at + n {
        let c = *s.get(i)?;
        if !c.is_ascii_digit() {
            return None;
        }
        v = v * 10 + u32::from(c - b'0');
    }
    Some(v)
}

/// A timestamp's fields as written, each in its range: the date is a real day, the time of day
/// is under 24:00:00, the milliseconds under 1000 and the offset under a day either way.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fields {
    pub year: i64,
    pub month: u32,
    pub day: u32,
    pub hour: u32,
    pub minute: u32,
    pub second: u32,
    pub milli: u32,
    /// Seconds east of UTC.
    pub offset_s: i64,
}

/// The fields of a timestamp as Suricata's EVE log writes it:
/// `YYYY-MM-DDTHH:MM:SS[.fraction]±HHMM` (also `±HH:MM` or `Z`), read from bytes a detector
/// writes. A field out of its range (month 13, 31 April, hour 24, second 60, an offset of a
/// day) or out of its shape is none. Digits of the fraction past milliseconds are dropped.
/// Kani: `civil::proofs::an_accepted_timestamp_is_a_real_day`,
/// `civil::proofs::an_accepted_timestamp_is_a_time_of_day`,
/// `civil::proofs::an_accepted_timestamp_offset_is_under_a_day`.
pub fn fields(s: &[u8]) -> Option<Fields> {
    let sep = |at: usize, c: u8| s.get(at) == Some(&c);
    if !(sep(4, b'-') && sep(7, b'-') && sep(10, b'T') && sep(13, b':') && sep(16, b':')) {
        return None;
    }
    let y = i64::from(digits(s, 0, 4)?);
    let (mo, d) = (digits(s, 5, 2)?, digits(s, 8, 2)?);
    let (h, mi, sec) = (digits(s, 11, 2)?, digits(s, 14, 2)?, digits(s, 17, 2)?);
    if !(1..=12).contains(&mo)
        || d == 0
        || d > days_in_month(y, mo)
        || h > 23
        || mi > 59
        || sec > 59
    {
        return None;
    }
    let mut at = 19;
    let mut ms = 0u32;
    if sep(at, b'.') {
        at += 1;
        let start = at;
        while let Some(c) = s.get(at).copied().filter(u8::is_ascii_digit) {
            if at - start < 3 {
                ms = ms * 10 + u32::from(c - b'0');
            }
            at += 1;
        }
        let taken = at - start;
        if taken == 0 {
            return None;
        }
        for _ in taken..3 {
            ms *= 10;
        }
    }
    let offset_s = match s.get(at) {
        Some(b'Z') if s.len() == at + 1 => 0,
        Some(&sign @ (b'+' | b'-')) => {
            let oh = digits(s, at + 1, 2)?;
            let colon = sep(at + 3, b':');
            let om = digits(s, at + if colon { 4 } else { 3 }, 2)?;
            if s.len() != at + if colon { 6 } else { 5 } || oh > 23 || om > 59 {
                return None;
            }
            let o = i64::from(oh * 3600 + om * 60);
            if sign == b'-' {
                -o
            } else {
                o
            }
        }
        _ => return None,
    };
    Some(Fields {
        year: y,
        month: mo,
        day: d,
        hour: h,
        minute: mi,
        second: sec,
        milli: ms,
        offset_s,
    })
}

/// The Unix time in milliseconds of a timestamp as Suricata's EVE log writes it ([`fields`]).
pub fn parse_timestamp_ms(text: &str) -> Option<i64> {
    let f = fields(text.as_bytes())?;
    let secs = days_from_civil(f.year, f.month, f.day) * 86_400
        + i64::from(f.hour * 3600 + f.minute * 60 + f.second)
        - f.offset_s;
    Some(secs * 1000 + i64::from(f.milli))
}

#[cfg(kani)]
mod proofs {
    use super::*;

    /// Timestamps up to this many bytes: a date, a time, a fraction of up to three digits and an
    /// offset with its colon. Longer inputs only lengthen the fraction, whose digits past the
    /// third are dropped.
    const LEN: usize = 29;

    /// Any bytes up to LEN, as `fields` reads them.
    fn read() -> Option<Fields> {
        let bytes: [u8; LEN] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= LEN);
        fields(&bytes[..len])
    }

    /// On any bytes `fields` returns, and the date it accepts is a real day.
    #[kani::proof]
    #[kani::unwind(31)]
    fn an_accepted_timestamp_is_a_real_day() {
        if let Some(f) = read() {
            assert!(f.month >= 1 && f.month <= 12);
            assert!(f.day >= 1);
            assert!(f.day <= days_in_month(f.year, f.month));
        }
    }

    /// On any bytes `fields` returns, and the time it accepts is under 24:00:00.000.
    #[kani::proof]
    #[kani::unwind(31)]
    fn an_accepted_timestamp_is_a_time_of_day() {
        if let Some(f) = read() {
            assert!(f.hour < 24 && f.minute < 60);
            assert!(f.second < 60);
            assert!(f.milli < 1000);
        }
    }

    /// On any bytes `fields` returns, and the offset it accepts is under a day either way.
    #[kani::proof]
    #[kani::unwind(31)]
    fn an_accepted_timestamp_offset_is_under_a_day() {
        if let Some(f) = read() {
            assert!(f.offset_s > -86_400 && f.offset_s < 86_400);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    extern crate std;
    use std::string::ToString;

    #[test]
    fn known_dates_have_their_day_numbers() {
        for (date, days) in [
            ((1970, 1, 1), 0),
            ((1969, 12, 31), -1),
            ((2000, 2, 29), 11_016),
            ((2000, 3, 1), 11_017),
            ((1900, 3, 1), -25_508),
            ((2026, 11, 30), 20_787),
            ((1600, 2, 29), -135_081),
        ] {
            assert_eq!(days_from_civil(date.0, date.1, date.2), days, "{date:?}");
            assert_eq!(civil_from_days(days), date, "{days}");
        }
    }

    #[test]
    fn every_day_of_four_centuries_round_trips_in_order() {
        let mut prev = days_from_civil(1799, 12, 31);
        for y in 1800..2201 {
            for m in 1..=12 {
                for d in 1..=days_in_month(y, m) {
                    let z = days_from_civil(y, m, d);
                    assert_eq!(z, prev + 1, "{y}-{m}-{d}");
                    assert_eq!(civil_from_days(z), (y, m, d));
                    prev = z;
                }
            }
        }
    }

    /// Before year 0 the era rounds toward minus infinity: dates there still round-trip and
    /// follow each other. 0000-03-01 is the algorithm's own anchor, 719 468 days before 1970.
    #[test]
    fn days_before_year_zero_round_trip_in_order() {
        assert_eq!(days_from_civil(0, 3, 1), -719_468);
        assert_eq!(civil_from_days(-719_468), (0, 3, 1));
        let mut prev = days_from_civil(-802, 12, 31);
        for y in -801..2 {
            for m in 1..=12 {
                for d in 1..=days_in_month(y, m) {
                    let z = days_from_civil(y, m, d);
                    assert_eq!(z, prev + 1, "{y}-{m}-{d}");
                    assert_eq!(civil_from_days(z), (y, m, d));
                    prev = z;
                }
            }
        }
    }

    #[test]
    fn month_lengths_follow_the_gregorian_leap_rule() {
        assert_eq!(days_in_month(2024, 2), 29);
        assert_eq!(days_in_month(2026, 2), 28);
        assert_eq!(days_in_month(1900, 2), 28);
        assert_eq!(days_in_month(2000, 2), 29);
        assert_eq!(days_in_month(2026, 4), 30);
        assert_eq!(days_in_month(2026, 11), 30);
        assert_eq!(days_in_month(2026, 12), 31);
    }

    #[test]
    fn times_are_written_as_the_console_shows_them() {
        // 2026-11-30T07:00:57.559Z
        let ms = 1_796_022_057_559;
        assert_eq!(Hms(ms).to_string(), "07:00:57");
        assert_eq!(Rfc3339(ms).to_string(), "2026-11-30T07:00:57.559+00:00");
        assert_eq!(Rfc3339(0).to_string(), "1970-01-01T00:00:00.000+00:00");
        assert_eq!(Hms(DAY_MS - 1).to_string(), "23:59:59");
    }

    #[test]
    fn suricata_timestamps_read_as_unix_milliseconds() {
        let base = 1_790_250_503_712; // 2026-09-24T11:48:23.712Z
        assert_eq!(
            parse_timestamp_ms("2026-09-24T11:48:23.712804+0000"),
            Some(base)
        );
        assert_eq!(
            parse_timestamp_ms("2026-09-24T14:48:23.712804+0300"),
            Some(base)
        );
        assert_eq!(
            parse_timestamp_ms("2026-09-24T09:18:23.712-02:30"),
            Some(base)
        );
        assert_eq!(
            parse_timestamp_ms("2026-09-24T11:48:23.7Z"),
            Some(base - 12)
        );
        assert_eq!(
            parse_timestamp_ms("2026-09-24T11:48:23+0000"),
            Some(base - 712)
        );
        assert_eq!(parse_timestamp_ms("1970-01-01T00:00:00+0000"), Some(0));
        assert_eq!(parse_timestamp_ms("1969-12-31T23:59:59.999+0000"), Some(-1));
        assert_eq!(
            parse_timestamp_ms("2024-02-29T00:00:00+0000"),
            Some(1_709_164_800_000)
        );
        // The widest offsets a timestamp can carry.
        let day = 86_400_000;
        assert_eq!(parse_timestamp_ms("1970-01-02T23:59:00+2359"), Some(day));
        assert_eq!(
            parse_timestamp_ms("1970-01-01T00:00:00-23:59"),
            Some(day - 60_000)
        );
    }

    #[test]
    fn a_timestamp_with_a_field_out_of_range_or_out_of_shape_is_no_time() {
        for bad in [
            "",
            "2026-09-24 11:48:23+0000",
            "2026-13-01T00:00:00+0000",
            "2026-00-01T00:00:00+0000",
            "2026-04-31T00:00:00+0000",
            "2026-02-29T00:00:00+0000",
            "2026-09-00T00:00:00+0000",
            "2026-09-24T24:00:00+0000",
            "2026-09-24T11:60:00+0000",
            "2026-09-24T11:48:60+0000",
            "2026-09-24T11:48:23.+0000",
            "2026-09-24T11:48:23.712",
            "2026-09-24T11:48:23.712+2400",
            "2026-09-24T11:48:23.712+0060",
            "2026-09-24T11:48:23.712+00000",
            "2026-09-24T11:48:23.712+00:0",
            "2026-09-24T11:48:23.712Zx",
            "2026-09-24T11:48:23.712*0000",
            "2O26-09-24T11:48:23+0000",
        ] {
            assert_eq!(parse_timestamp_ms(bad), None, "{bad}");
        }
    }
}
