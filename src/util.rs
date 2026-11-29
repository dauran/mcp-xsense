//! Small helpers: lenient number parsing, JSON compaction and UTC / local time
//! formatting (no chrono, on purpose).

use serde_json::{Map, Value};

/// Parse a JSON value that the API may send either as a number or as a
/// numeric string (`"21.4"`). Returns `None` for anything else.
pub fn num(v: &Value) -> Option<f64> {
    match v {
        Value::Number(n) => n.as_f64(),
        Value::String(s) => s.trim().parse().ok(),
        _ => None,
    }
}

/// Round to `digits` decimals, so the LLM does not get `21.300000000000001`.
pub fn round(x: f64, digits: i32) -> f64 {
    let p = 10f64.powi(digits);
    (x * p).round() / p
}

/// Recursively drop nulls, empty strings, empty arrays/objects and the given keys.
pub fn compact(v: Value, drop_keys: &[&str]) -> Value {
    match v {
        Value::Object(map) => {
            let mut out = Map::new();
            for (k, v) in map {
                if drop_keys.contains(&k.as_str()) {
                    continue;
                }
                let v = compact(v, drop_keys);
                if !is_empty(&v) {
                    out.insert(k, v);
                }
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(
            items
                .into_iter()
                .map(|v| compact(v, drop_keys))
                .filter(|v| !is_empty(v))
                .collect(),
        ),
        other => other,
    }
}

fn is_empty(v: &Value) -> bool {
    match v {
        Value::Null => true,
        Value::String(s) => s.is_empty(),
        Value::Array(a) => a.is_empty(),
        Value::Object(o) => o.is_empty(),
        _ => false,
    }
}

/// `obj[key]` as a non-empty string (numbers are stringified).
pub fn str_field(obj: &Value, key: &str) -> Option<String> {
    match obj.get(key)? {
        Value::String(s) if !s.is_empty() => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

/// Seconds since the Unix epoch.
pub fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

/// A broken-down UTC time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Utc {
    pub year: i64,
    pub month: u32,
    pub day: u32,
    pub hour: u32,
    pub minute: u32,
    pub second: u32,
    /// 1 = Monday … 7 = Sunday.
    pub weekday: u32,
}

impl Utc {
    pub fn from_unix(t: i64) -> Self {
        let days = t.div_euclid(86_400);
        let secs = t.rem_euclid(86_400) as u32;
        let (year, month, day) = civil_from_days(days);
        Utc {
            year,
            month,
            day,
            hour: secs / 3600,
            minute: secs / 60 % 60,
            second: secs % 60,
            // 1970-01-01 was a Thursday (ISO 4).
            weekday: ((days + 3).rem_euclid(7) + 1) as u32,
        }
    }

    /// `20261129170509`: the format of the thermo-hygrometers' `t` field.
    pub fn compact(&self) -> String {
        format!(
            "{:04}{:02}{:02}{:02}{:02}{:02}",
            self.year, self.month, self.day, self.hour, self.minute, self.second
        )
    }

    /// `20261129T170509Z` (SigV4 `X-Amz-Date`).
    pub fn amz_date(&self) -> String {
        format!(
            "{:04}{:02}{:02}T{:02}{:02}{:02}Z",
            self.year, self.month, self.day, self.hour, self.minute, self.second
        )
    }

    /// `Sun Nov 29 17:05:09 UTC 2026`: Cognito's SRP timestamp (day without leading zero).
    pub fn cognito(&self) -> String {
        const WD: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
        const MO: [&str; 12] = [
            "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
        ];
        format!(
            "{} {} {} {:02}:{:02}:{:02} UTC {}",
            WD[(self.weekday - 1) as usize],
            MO[(self.month - 1) as usize],
            self.day,
            self.hour,
            self.minute,
            self.second,
            self.year
        )
    }
}

/// Parse `2026-11-29 18:05:09+0000` (or `Z`, `+01:00`) into Unix seconds.
pub fn parse_datetime(s: &str) -> Option<i64> {
    let s = s.trim();
    let (date, rest) = s.split_once([' ', 'T'])?;
    let mut d = date.splitn(3, '-');
    let year: i64 = d.next()?.parse().ok()?;
    let month: u32 = d.next()?.parse().ok()?;
    let day: u32 = d.next()?.parse().ok()?;
    let split = rest.find(['+', '-', 'Z']).unwrap_or(rest.len());
    let (time, tz) = rest.split_at(split);
    let mut t = time.splitn(3, ':');
    let h: i64 = t.next()?.parse().ok()?;
    let m: i64 = t.next()?.parse().ok()?;
    let sec: i64 = t.next().unwrap_or("0").parse().ok()?;
    let offset = match tz {
        "" | "Z" => 0,
        _ => {
            let sign = if tz.starts_with('-') { -1 } else { 1 };
            let digits: String = tz[1..].chars().filter(char::is_ascii_digit).collect();
            if digits.len() != 4 {
                return None;
            }
            let oh: i64 = digits[..2].parse().ok()?;
            let om: i64 = digits[2..].parse().ok()?;
            sign * (oh * 3600 + om * 60)
        }
    };
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    Some(days_from_civil(year, month, day) * 86_400 + h * 3600 + m * 60 + sec - offset)
}

/// Unix seconds → `YYYY-MM-DD HH:MM:SS` in the process' local time zone (honours `TZ`).
pub fn local_datetime(t: i64) -> String {
    // SAFETY: localtime_r only writes into the tm struct we own.
    let tm = unsafe {
        let tt = t as libc::time_t;
        let mut tm: libc::tm = std::mem::zeroed();
        libc::localtime_r(&tt, &mut tm);
        tm
    };
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        i64::from(tm.tm_year) + 1900,
        tm.tm_mon + 1,
        tm.tm_mday,
        tm.tm_hour,
        tm.tm_min,
        tm.tm_sec
    )
}

/// Local wall-clock time (process time zone) → Unix seconds. Accepts `YYYY-MM-DD`,
/// `YYYY-MM-DD HH:MM` or `YYYY-MM-DDTHH:MM[:SS]`.
pub fn parse_local(s: &str) -> Option<i64> {
    let s = s.trim();
    let (date, time) = s.split_once([' ', 'T']).unwrap_or((s, "00:00"));
    let mut d = date.splitn(3, '-');
    let year: i32 = d.next()?.parse().ok()?;
    let month: i32 = d.next()?.parse().ok()?;
    let day: i32 = d.next()?.parse().ok()?;
    let mut t = time.splitn(3, ':');
    let hour: i32 = t.next()?.parse().ok()?;
    let min: i32 = t.next().unwrap_or("0").parse().ok()?;
    let sec: i32 = t.next().unwrap_or("0").parse().ok()?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || min > 59 {
        return None;
    }
    // SAFETY: mktime only reads/normalises the tm struct we own.
    let t = unsafe {
        let mut tm: libc::tm = std::mem::zeroed();
        tm.tm_year = year - 1900;
        tm.tm_mon = month - 1;
        tm.tm_mday = day;
        tm.tm_hour = hour;
        tm.tm_min = min;
        tm.tm_sec = sec;
        tm.tm_isdst = -1;
        libc::mktime(&mut tm)
    };
    (t != -1).then_some(t as i64)
}

/// Days since 1970-01-01 (Howard Hinnant's `days_from_civil`).
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let m = i64::from(month);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (yoe + era * 400 + i64::from(month <= 2), month, day)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_numbers_and_numeric_strings() {
        assert_eq!(num(&json!(3.5)), Some(3.5));
        assert_eq!(num(&json!("21.4")), Some(21.4));
        assert_eq!(num(&json!("n/a")), None);
    }

    #[test]
    fn compacts_noise_away() {
        let v = json!({"a": null, "b": "", "c": [], "d": {"e": null}, "token": "x", "f": 0});
        assert_eq!(compact(v, &["token"]), json!({"f": 0}));
    }

    #[test]
    fn formats_utc_times() {
        // 2026-11-29 17:05:09 UTC, a Sunday.
        let t = parse_datetime("2026-11-29 17:05:09+0000").unwrap();
        let u = Utc::from_unix(t);
        assert_eq!(u.amz_date(), "20261129T170509Z");
        assert_eq!(u.compact(), "20261129170509");
        assert_eq!(u.cognito(), "Sun Nov 29 17:05:09 UTC 2026");
        let early = Utc::from_unix(parse_datetime("2026-12-03 01:02:03Z").unwrap());
        assert_eq!(early.cognito(), "Thu Dec 3 01:02:03 UTC 2026");
    }

    #[test]
    fn local_roundtrip() {
        let t = parse_local("2026-11-29 18:24").unwrap();
        assert_eq!(&local_datetime(t)[..16], "2026-11-29 18:24");
        assert_eq!(
            parse_local("2026-11-29").unwrap(),
            parse_local("2026-11-29 00:00").unwrap()
        );
        assert!(parse_local("2026-13-01").is_none());
    }

    #[test]
    fn parses_offsets() {
        let utc = parse_datetime("2026-11-29 17:05:09+0000").unwrap();
        assert_eq!(parse_datetime("2026-11-29 18:05:09+01:00"), Some(utc));
        assert_eq!(parse_datetime("2026-11-29T12:05:09-0500"), Some(utc));
        assert_eq!(parse_datetime("2026-11-29 17:05:09"), Some(utc));
        assert!(parse_datetime("nope").is_none());
        assert_eq!(Utc::from_unix(0).weekday, 4);
    }
}
