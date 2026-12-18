//! Date helpers that copy Go's time.AddDate and time.Format behavior.

use chrono::{DateTime, Datelike, Duration, NaiveDate, TimeZone, Utc};

/// Copy of Go's Time.AddDate(years, months, days): day overflow rolls into the next month.
pub fn add_go_date(dt: &DateTime<Utc>, years: i32, months: i32, days: i32) -> DateTime<Utc> {
    let y = dt.year() + years;
    let total_month = dt.month() as i32 - 1 + months;
    let y2 = y + total_month.div_euclid(12);
    let m2 = total_month.rem_euclid(12) as u32 + 1;
    let base = NaiveDate::from_ymd_opt(y2, m2, 1).expect("valid date");
    let date = base + Duration::days(dt.day() as i64 - 1 + days as i64);
    let time = dt.time();
    Utc.from_utc_datetime(&date.and_time(time))
}

/// Go's time.Format("2 January 2006"): day without leading zero, full month name.
pub fn format_expiry(dt: &DateTime<Utc>) -> String {
    format!("{} {} {}", dt.day(), dt.format("%B"), dt.year())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn add_months_normalizes_like_go() {
        let d = Utc.with_ymd_and_hms(2026, 12, 18, 1, 42, 25).unwrap();
        let e = add_go_date(&d, 2, 3, 0);
        assert_eq!(
            e.format("%Y-%m-%d %H:%M:%S").to_string(),
            "2029-03-18 01:42:25"
        );
        // Nov 30 + 3 months overflows to Mar 2 (Go behavior), not Feb 28.
        let d = Utc.with_ymd_and_hms(2026, 11, 30, 0, 0, 0).unwrap();
        assert_eq!(
            add_go_date(&d, 0, 3, 0).format("%Y-%m-%d").to_string(),
            "2027-03-02"
        );
    }

    #[test]
    fn expiry_format() {
        let d = Utc.with_ymd_and_hms(2029, 3, 17, 12, 0, 0).unwrap();
        assert_eq!(format_expiry(&d), "17 March 2029");
    }
}
