//! `tessera_client::parse_http_date`, the client's reader of the server's `Date` header, which
//! sets the clock offset every proof's `iat` is written with.
//!
//! # Oracle
//!
//! An independent reading of the three formats RFC 9110 §5.6.7 requires a recipient to accept,
//! after trimming surrounding whitespace from an all-ASCII value:
//!
//! - IMF-fixdate, `Www, DD Mon YYYY HH:MM:SS GMT`;
//! - RFC 850, `Weekday, DD-Mon-YY HH:MM:SS GMT`, a two-digit year below 70 read as 20YY and
//!   any other as 19YY;
//! - asctime, `Www Mon _D HH:MM:SS YYYY`, the day either two digits or a space and one.
//!
//! In each, the date must exist, the day name must be the date's, the year must lie in
//! 1970..=9999, hours below 24, and minutes and seconds below 60 (no leap second). The parser
//! must return exactly what this model computes through the `time` crate, `None` included.
//!
//! # Input
//!
//! The whole input is the header value. An input starting with `@` is instead a unix timestamp
//! to format in each of the three forms and read back, which must return the same timestamp.

use time::macros::format_description;
use time::{Date, Month, OffsetDateTime};

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

const WEEKDAYS: [&str; 7] = [
    "Monday",
    "Tuesday",
    "Wednesday",
    "Thursday",
    "Friday",
    "Saturday",
    "Sunday",
];

/// Runs one input. Panics on a finding.
///
/// # Panics
/// When the parser disagrees with the model.
pub fn check(data: &str) {
    if let Some(timestamp) = data.strip_prefix('@') {
        round_trip(crate::support::int(timestamp));
        return;
    }
    let actual = tessera_client::parse_http_date(data);
    let expected = model(data);
    assert_eq!(actual, expected, "parse_http_date({data:?})");
}

/// Formats `timestamp`, clamped to the years the parser reads, in every form and reads it back.
fn round_trip(timestamp: i64) {
    // 1970-01-01T00:00:00Z ..= 9999-12-31T23:59:59Z.
    let timestamp = timestamp.clamp(0, 253_402_300_799);
    let at = OffsetDateTime::from_unix_timestamp(timestamp).expect("clamped into range");
    let mut forms = vec![
        at.format(format_description!(
            "[weekday repr:short], [day] [month repr:short] [year] [hour]:[minute]:[second] GMT"
        ))
        .expect("formats"),
        at.format(format_description!(
            "[weekday repr:short] [month repr:short] [day padding:space] [hour]:[minute]:[second] [year]"
        ))
        .expect("formats"),
    ];
    // A two-digit year only names 1970..=2069.
    if (1970..=2069).contains(&at.year()) {
        forms.push(
            at.format(format_description!(
                "[weekday repr:long], [day]-[month repr:short]-[year repr:last_two] [hour]:[minute]:[second] GMT"
            ))
            .expect("formats"),
        );
    }
    for text in forms {
        assert_eq!(
            tessera_client::parse_http_date(&text),
            Some(timestamp),
            "a formatted date reads back: {text:?}"
        );
    }
}

/// The parts every format carries, before any range check.
struct Parts {
    day_name: String,
    day: i64,
    month: usize,
    year: i64,
    hour: i64,
    minute: i64,
    second: i64,
}

fn model(data: &str) -> Option<i64> {
    if !data.is_ascii() {
        return None;
    }
    let text = data.trim();
    let parts = imf_fixdate(text)
        .or_else(|| rfc850(text))
        .or_else(|| asctime(text))?;
    resolve(&parts)
}

/// `digits(text, range)`: the field at `range` if it is all ASCII digits.
fn digits(text: &str, range: std::ops::Range<usize>) -> Option<i64> {
    let field = text.get(range)?;
    (!field.is_empty() && field.bytes().all(|b| b.is_ascii_digit()))
        .then(|| field.parse().ok())
        .flatten()
}

fn month_at(text: &str, range: std::ops::Range<usize>) -> Option<usize> {
    let name = text.get(range)?;
    MONTHS.iter().position(|m| *m == name)
}

fn short_day_name(text: &str) -> Option<String> {
    let name = text.get(0..3)?;
    WEEKDAYS
        .iter()
        .any(|w| w.get(..3) == Some(name))
        .then(|| name.to_owned())
}

/// `Sun, 06 Nov 1994 08:49:37 GMT`
fn imf_fixdate(text: &str) -> Option<Parts> {
    let b = text.as_bytes();
    if b.len() != 29
        || &text[3..5] != ", "
        || b[7] != b' '
        || b[11] != b' '
        || b[16] != b' '
        || b[19] != b':'
        || b[22] != b':'
        || &text[25..] != " GMT"
    {
        return None;
    }
    Some(Parts {
        day_name: short_day_name(text)?,
        day: digits(text, 5..7)?,
        month: month_at(text, 8..11)?,
        year: digits(text, 12..16)?,
        hour: digits(text, 17..19)?,
        minute: digits(text, 20..22)?,
        second: digits(text, 23..25)?,
    })
}

/// `Sunday, 06-Nov-94 08:49:37 GMT`
fn rfc850(text: &str) -> Option<Parts> {
    let (name, rest) = text.split_once(", ")?;
    if !WEEKDAYS.contains(&name) {
        return None;
    }
    let b = rest.as_bytes();
    if b.len() != 22
        || b[2] != b'-'
        || b[6] != b'-'
        || b[9] != b' '
        || b[12] != b':'
        || b[15] != b':'
        || &rest[18..] != " GMT"
    {
        return None;
    }
    let short = digits(rest, 7..9)?;
    Some(Parts {
        day_name: name[..3].to_owned(),
        day: digits(rest, 0..2)?,
        month: month_at(rest, 3..6)?,
        year: if short < 70 {
            2000 + short
        } else {
            1900 + short
        },
        hour: digits(rest, 10..12)?,
        minute: digits(rest, 13..15)?,
        second: digits(rest, 16..18)?,
    })
}

/// `Sun Nov  6 08:49:37 1994`
fn asctime(text: &str) -> Option<Parts> {
    let b = text.as_bytes();
    if b.len() != 24
        || b[3] != b' '
        || b[7] != b' '
        || b[10] != b' '
        || b[13] != b':'
        || b[16] != b':'
        || b[19] != b' '
    {
        return None;
    }
    let day = if b[8] == b' ' {
        digits(text, 9..10)?
    } else {
        digits(text, 8..10)?
    };
    Some(Parts {
        day_name: short_day_name(text)?,
        day,
        month: month_at(text, 4..7)?,
        year: digits(text, 20..24)?,
        hour: digits(text, 11..13)?,
        minute: digits(text, 14..16)?,
        second: digits(text, 17..19)?,
    })
}

fn resolve(parts: &Parts) -> Option<i64> {
    if !(1970..=9999).contains(&parts.year)
        || parts.hour > 23
        || parts.minute > 59
        || parts.second > 59
    {
        return None;
    }
    let month = Month::try_from(u8::try_from(parts.month + 1).ok()?).ok()?;
    let calendar_day = Date::from_calendar_date(
        i32::try_from(parts.year).ok()?,
        month,
        u8::try_from(parts.day).ok()?,
    )
    .ok()?;
    let weekday = calendar_day.weekday().to_string();
    if weekday.get(..3) != Some(parts.day_name.as_str()) {
        return None;
    }
    let midnight = calendar_day.midnight().assume_utc().unix_timestamp();
    Some(midnight + parts.hour * 3_600 + parts.minute * 60 + parts.second)
}
