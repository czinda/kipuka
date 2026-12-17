//! UTC encodings used by the enrollment database and certificate protocols.
//! Text comparisons in SQL require consistent precision and timezone suffixes.
use time::{OffsetDateTime, UtcOffset, macros::format_description};

/// STAR and OTP storage share the legacy fractional precision and +00:00 suffix.
pub use kipuka_otp::timestamp::{database as rfc3339, parse};

/// Certificate inventory and renewal windows use whole UTC seconds.
pub fn seconds(dt: OffsetDateTime) -> String {
    dt.to_offset(UtcOffset::UTC)
        .format(format_description!(
            "[year]-[month]-[day]T[hour]:[minute]:[second]Z"
        ))
        .expect("fixed UTC seconds format")
}

/// Audit records and enrollment OTP comparisons use exactly three fractional digits.
pub fn millis(dt: OffsetDateTime) -> String {
    dt.to_offset(UtcOffset::UTC)
        .format(format_description!(
            "[year]-[month]-[day]T[hour]:[minute]:[second].[subsecond digits:3]Z"
        ))
        .expect("fixed UTC milliseconds format")
}

/// GeneralizedTime used in CRLs and OCSP messages.
pub fn generalized(dt: OffsetDateTime) -> String {
    dt.to_offset(UtcOffset::UTC)
        .format(format_description!(
            "[year][month][day][hour][minute][second]Z"
        ))
        .expect("fixed generalized time format")
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::datetime;

    #[test]
    fn preserve_utc_database_and_wire_formats() {
        let dt = datetime!(2028-03-01 00:02:03.004567 +01:00);
        assert_eq!(seconds(dt), "2028-02-29T23:02:03Z");
        assert_eq!(millis(dt), "2028-02-29T23:02:03.004Z");
        assert_eq!(generalized(dt), "20280229230203Z");
        assert_eq!(rfc3339(dt), "2028-02-29T23:02:03.004567+00:00");
        assert_eq!(parse(&rfc3339(dt)).unwrap(), dt);
        assert_eq!(
            millis(parse(&seconds(dt)).unwrap()),
            "2028-02-29T23:02:03.000Z"
        );
    }
}
