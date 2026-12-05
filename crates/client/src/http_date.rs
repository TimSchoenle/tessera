//! Reads the `Date` response header, the server clock a proof's `iat` is measured against.

/// A `Date` header value as unix seconds.
///
/// Accepts the three formats RFC 9110 §5.6.7 requires a recipient to read: IMF-fixdate
/// (`Sun, 06 Nov 1994 08:49:37 GMT`), the obsolete RFC 850 form (`Sunday, 06-Nov-94 08:49:37 GMT`)
/// and asctime (`Sun Nov  6 08:49:37 1994`). Parsing is `httpdate`'s, which checks that the date
/// exists and that the day name is the date's.
///
/// `None` for anything else, and for a date before 1970 or after 9999, or with a leap second:
/// no server clock worth correcting against sends one.
pub fn parse_http_date(text: &str) -> Option<i64> {
    // `httpdate`'s RFC 850 reader skips the separator between the year and the hour, so
    // `Sunday, 06-Nov-94X08:49:37 GMT` would read as a date. The long day name (longer than
    // IMF-fixdate's three letters) marks that form; its rest must have the space there.
    if let Some((day_name, rest)) = text.trim().split_once(", ")
        && day_name.len() > 3
        && rest.as_bytes().get(9) != Some(&b' ')
    {
        return None;
    }
    let at = httpdate::parse_http_date(text).ok()?;
    let seconds = at.duration_since(std::time::UNIX_EPOCH).ok()?.as_secs();
    i64::try_from(seconds).ok()
}

#[cfg(test)]
mod tests {
    use super::parse_http_date;

    #[test]
    fn an_imf_fixdate_reads_as_unix_seconds() {
        assert_eq!(parse_http_date("Thu, 01 Jan 1970 00:00:00 GMT"), Some(0));
        assert_eq!(
            parse_http_date("Sun, 06 Nov 1994 08:49:37 GMT"),
            Some(784_111_777)
        );
        assert_eq!(
            parse_http_date("Tue, 29 Feb 2028 23:59:59 GMT"),
            Some(1_835_481_599)
        );
        assert_eq!(
            parse_http_date("Fri, 31 Dec 9999 23:59:59 GMT"),
            Some(253_402_300_799)
        );
    }

    /// RFC 9110 §5.6.7: "A recipient that parses a timestamp value in an HTTP field MUST accept
    /// all three HTTP-date formats."
    #[test]
    fn the_obsolete_formats_read_as_the_same_instant() {
        for text in ["Sunday, 06-Nov-94 08:49:37 GMT", "Sun Nov  6 08:49:37 1994"] {
            assert_eq!(parse_http_date(text), Some(784_111_777), "{text}");
        }
    }

    /// The review caught the first two: any `i64` year was accepted, so a huge one overflowed the
    /// arithmetic (a panic that aborts the WASM instance), and a day past the month's end was
    /// carried into the next month, shifting the clock offset by days.
    #[test]
    fn an_out_of_range_year_or_day_is_refused() {
        for text in [
            "Sun, 01 Jan 999999999999 00:00:00 GMT",
            "Sun, 01 Jan +2030 00:00:00 GMT",
            "Sun, 01 Jan -203 00:00:00 GMT",
            "Sun, 31 Feb 2030 00:00:00 GMT",
            "Sun, 29 Feb 2030 00:00:00 GMT",
            "Sun, 29 Feb 2100 00:00:00 GMT",
            "Sun, 31 Apr 2030 00:00:00 GMT",
            "Sun, 1 Jan 2030 00:00:00 GMT",
            "Wed, 31 Dec 1969 23:59:59 GMT",
        ] {
            assert_eq!(parse_http_date(text), None, "{text}");
        }
        assert!(parse_http_date("Tue, 29 Feb 2000 00:00:00 GMT").is_some());
    }

    #[test]
    fn anything_else_is_refused() {
        for text in [
            "",
            "Sun, 06 Nov 1994 08:49:37 UTC",
            "Sun, 06 Foo 1994 08:49:37 GMT",
            "Sun, 06 Nov 1994 24:00:00 GMT",
            "Sun, 06 Nov 1994 08:49 GMT",
            "Sat, 31 Dec 2016 23:59:60 GMT",
            // Found by the `http_date` fuzz oracle: the day name was not checked.
            "Mon, 06 Nov 1994 08:49:37 GMT",
            "sun, 06 Nov 1994 08:49:37 GMT",
            "Monday, 06-Nov-94 08:49:37 GMT",
            "Mon Nov  6 08:49:37 1994",
            // Found in review: `httpdate` does not check this separator itself.
            "Sunday, 06-Nov-94X08:49:37 GMT",
        ] {
            assert_eq!(parse_http_date(text), None, "{text}");
        }
    }
}
