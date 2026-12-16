//! UTC timestamps shared by the OTP store and enrollment server.
use serde::{Deserialize, Deserializer, Serializer, de::Error};
use std::fmt::Write;
use time::{OffsetDateTime, UtcOffset, format_description::well_known::Rfc3339};

// Existing SQLite rows use +00:00 and fractional groups of three digits.
fn format(value: OffsetDateTime, suffix: &str) -> String {
    let value = value.to_offset(UtcOffset::UTC);
    let nanos = value.nanosecond();
    let mut text = value
        .format(time::macros::format_description!(
            "[year]-[month]-[day]T[hour]:[minute]:[second]"
        ))
        .expect("fixed UTC date and time format");
    // Preserve the old 0/3/6/9 digit grouping even when a fraction ends in zero.
    if nanos != 0 {
        let (fraction, width) = if nanos.is_multiple_of(1_000_000) {
            (nanos / 1_000_000, 3)
        } else if nanos.is_multiple_of(1_000) {
            (nanos / 1_000, 6)
        } else {
            (nanos, 9)
        };
        write!(text, ".{fraction:0width$}").expect("writing to a String");
    }
    text.push_str(suffix);
    text
}

/// Encode a UTC timestamp in the existing database text format.
pub fn database(value: OffsetDateTime) -> String {
    format(value, "+00:00")
}

/// Parse stored RFC 3339 timestamps, including non-zero offsets.
pub fn parse(text: &str) -> Result<OffsetDateTime, String> {
    OffsetDateTime::parse(text, &Rfc3339)
        .map_err(|e| e.to_string())?
        .checked_to_offset(UtcOffset::UTC)
        .ok_or_else(|| "timestamp outside UTC range".into())
}

pub(super) fn serialize<S: Serializer>(
    value: &OffsetDateTime,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(&format(*value, "Z"))
}

pub(super) fn deserialize<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<OffsetDateTime, D::Error> {
    parse(&String::deserialize(deserializer)?).map_err(D::Error::custom)
}

#[test]
fn legacy_precision_and_utc_offset() {
    for fraction in ["", ".120", ".123450", ".123456780"] {
        let input = format!("2026-03-01T01:00:00{fraction}+01:00");
        let value = parse(&input).unwrap();
        assert_eq!(
            database(value),
            format!("2026-03-01T00:00:00{fraction}+00:00")
        );
        assert_eq!(
            format(value, "Z"),
            format!("2026-03-01T00:00:00{fraction}Z")
        );
    }
}
