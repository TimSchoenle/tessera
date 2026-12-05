//! `tessera_client::parse_http_date`, the client's reader of the server's `Date` header, which
//! sets the clock offset every proof's `iat` is written with.
//!
//! # Oracle
//!
//! An independent reading of RFC 9110 §5.6.7 IMF-fixdate: after trimming, everything up to the
//! first `", "` is the day name, and the rest must be exactly `DD Mon YYYY HH:MM:SS GMT`, with a
//! real calendar date whose day name is the one given, hours below 24, minutes below 60 and
//! seconds up to 60 (a leap second, which counts as the next minute's first). The parser must return exactly what this model computes through the
//! `time` crate, `None` included.
//!
//! # Input
//!
//! The whole input is the header value. An input starting with `@` is instead a unix timestamp
//! to format as an IMF-fixdate and read back, which must return the same timestamp.

use time::macros::format_description;
use time::{Date, Month, OffsetDateTime};

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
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

/// Formats `timestamp`, clamped to four-digit years, and reads it back.
fn round_trip(timestamp: i64) {
    // 1000-01-01T00:00:00Z ..= 9999-12-31T23:59:59Z: the years IMF-fixdate can spell.
    let timestamp = timestamp.clamp(-30_610_224_000, 253_402_300_799);
    let at = OffsetDateTime::from_unix_timestamp(timestamp).expect("clamped into range");
    let text = at
        .format(format_description!(
            "[weekday repr:short], [day] [month repr:short] [year] [hour]:[minute]:[second] GMT"
        ))
        .expect("formats");
    assert_eq!(
        tessera_client::parse_http_date(&text),
        Some(timestamp),
        "a formatted date reads back: {text:?}"
    );
}

fn model(data: &str) -> Option<i64> {
    let (day_name, rest) = data.trim().split_once(", ")?;
    let bytes = rest.as_bytes();
    // `DD Mon YYYY HH:MM:SS GMT`
    if bytes.len() != 24
        || bytes[2] != b' '
        || bytes[6] != b' '
        || bytes[11] != b' '
        || bytes[14] != b':'
        || bytes[17] != b':'
        || bytes[20] != b' '
        || &rest[21..] != "GMT"
    {
        return None;
    }
    let digits = |range: std::ops::Range<usize>| -> Option<i64> {
        let field = rest.get(range)?;
        field
            .bytes()
            .all(|b| b.is_ascii_digit())
            .then(|| field.parse().ok())
            .flatten()
    };
    let day = digits(0..2)?;
    let month = MONTHS.iter().position(|m| rest.get(3..6) == Some(*m))?;
    let year = digits(7..11)?;
    let (hour, minute, second) = (digits(12..14)?, digits(15..17)?, digits(18..20)?);
    if hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    let month = Month::try_from(u8::try_from(month + 1).ok()?).ok()?;
    let calendar_day =
        Date::from_calendar_date(i32::try_from(year).ok()?, month, u8::try_from(day).ok()?).ok()?;
    let weekday = calendar_day.weekday().to_string();
    if weekday.get(..3) != Some(day_name) {
        return None;
    }
    let midnight = calendar_day.midnight().assume_utc().unix_timestamp();
    Some(midnight + hour * 3_600 + minute * 60 + second)
}
