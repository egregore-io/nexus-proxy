//! Times as the rest of Nexus writes and reads them.

use std::time::{SystemTime, UNIX_EPOCH};

pub fn wall_ms() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |t| t.as_millis() as i64)
}

/// Days since 1970-01-01 of a date in the Gregorian calendar.
#[allow(dead_code)]
fn days(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let of_era = year.rem_euclid(400);
    let of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    era * 146_097 + of_era * 365 + of_era / 4 - of_era / 100 + of_year - 719_468
}

/// `2026-12-24T09:30:00.000Z`
pub fn iso(ms: i64) -> String {
    let (day, of_day) = (ms.div_euclid(86_400_000), ms.rem_euclid(86_400_000));
    let shifted = day + 719_468;
    let of_era = shifted.rem_euclid(146_097);
    let year_of_era = (of_era - of_era / 1_460 + of_era / 36_524 - of_era / 146_096) / 365;
    let of_year = of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * of_year + 2) / 153;
    let date = of_year - (153 * shifted_month + 2) / 5 + 1;
    let month = if shifted_month < 10 { shifted_month + 3 } else { shifted_month - 9 };
    let year = year_of_era + shifted.div_euclid(146_097) * 400 + i64::from(month <= 2);
    let (hours, minutes) = (of_day / 3_600_000, of_day / 60_000 % 60);
    let (seconds, millis) = (of_day / 1_000 % 60, of_day % 1_000);
    format!("{year:04}-{month:02}-{date:02}T{hours:02}:{minutes:02}:{seconds:02}.{millis:03}Z")
}

/// Milliseconds since 1970 of an ISO time with a zone, or of a plain date.
#[allow(dead_code)]
pub fn parse_iso(text: &str) -> Option<i64> {
    let text = text.trim();
    let number = |range: std::ops::Range<usize>| {
        text.get(range).filter(|part| part.bytes().all(|b| b.is_ascii_digit()))?.parse::<i64>().ok()
    };
    let (year, month, day) = (number(0..4)?, number(5..7)?, number(8..10)?);
    if text.get(4..5) != Some("-") || text.get(7..8) != Some("-") || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let midnight = days(year, month, day) * 86_400_000;
    if text.len() == 10 {
        return Some(midnight);
    }
    if !matches!(text.get(10..11)?, "T" | "t" | " ") || text.get(13..14) != Some(":") {
        return None;
    }
    let (hours, minutes) = (number(11..13)?, number(14..16)?);
    let mut rest = text.get(16..)?;
    let mut ms = midnight + hours * 3_600_000 + minutes * 60_000;
    if let Some(seconds) = rest.strip_prefix(':') {
        let end = seconds.find(|c: char| !c.is_ascii_digit() && c != '.').unwrap_or(seconds.len());
        ms += (seconds[..end].parse::<f64>().ok()? * 1_000.0) as i64;
        rest = &seconds[end..];
    }
    let offset = match rest.as_bytes() {
        [b'Z' | b'z'] => 0,
        [sign @ (b'+' | b'-'), zone @ ..] => {
            let digits: String = zone.iter().filter(|b| b.is_ascii_digit()).map(|b| char::from(*b)).collect();
            let value = digits.parse::<i64>().ok().filter(|_| digits.len() == 4)?;
            (value / 100 * 60 + value % 100) * if *sign == b'-' { -1 } else { 1 }
        }
        _ => return None,
    };
    Some(ms - offset * 60_000)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_survive_writing_and_reading() {
        assert_eq!(iso(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(iso(1_709_210_096_789), "2024-02-29T12:34:56.789Z");
        for ms in [0, 951_827_696_001, 1_709_210_096_789, 4_102_444_799_999] {
            assert_eq!(parse_iso(&iso(ms)), Some(ms));
        }
        assert_eq!(parse_iso("2026-12-24T17:30:00+08:00"), parse_iso("2026-12-24T09:30:00Z"));
        assert_eq!(parse_iso("2026-12-24T09:30:00.123456+00:00").map(|ms| ms % 1000), Some(123));
        for bad in ["", "soon", "2026-13-01", "2026-12-24T09:30:00", "2026-12-24X09:30Z"] {
            assert_eq!(parse_iso(bad), None, "{bad}");
        }
    }
}
