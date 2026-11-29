//! Thermo-hygrometer history (bizCode 104011): parsing and aggregation.
//!
//! `reData.dataList` maps a **UTC** day (`yyyyMMdd`) to minute readings, newest first:
//! `{"20260131": ["235900,16.6,48.8", "235800,16.6,48.8", …]}` (`HHMMSS,°C,%RH`).

use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::util::{local_datetime, parse_datetime, round};

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Point {
    /// Unix seconds.
    pub t: i64,
    pub temp: f64,
    pub hum: f64,
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Resolution {
    /// Every reading (one per minute). Only for short ranges.
    Minute,
    /// Per local hour: min / avg / max temperature, avg humidity.
    Hour,
    /// Per local day: min / avg / max temperature, avg humidity.
    Day,
}

impl Resolution {
    /// Default for a range: minutes up to 3 h, hours up to 7 days, days beyond.
    pub fn auto(span_secs: i64) -> Self {
        match span_secs {
            s if s <= 3 * 3600 => Resolution::Minute,
            s if s <= 7 * 86_400 => Resolution::Hour,
            _ => Resolution::Day,
        }
    }
}

/// Every reading of a `dataList` object. Malformed entries are skipped.
pub fn parse_data_list(v: &Value) -> Vec<Point> {
    let Some(days) = v.as_object() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (day, entries) in days {
        if day.len() != 8 || !day.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        for e in entries.as_array().into_iter().flatten() {
            let Some(s) = e.as_str() else { continue };
            let mut parts = s.split(',');
            let (Some(hms), Some(t), Some(h)) = (parts.next(), parts.next(), parts.next()) else {
                continue;
            };
            if hms.len() != 6 {
                continue;
            }
            let stamp = format!(
                "{}-{}-{} {}:{}:{}Z",
                &day[..4],
                &day[4..6],
                &day[6..],
                &hms[..2],
                &hms[2..4],
                &hms[4..]
            );
            if let (Some(ts), Ok(temp), Ok(hum)) =
                (parse_datetime(&stamp), t.trim().parse(), h.trim().parse())
            {
                out.push(Point { t: ts, temp, hum });
            }
        }
    }
    out
}

/// Sort by time and drop duplicates (pages can overlap).
pub fn normalise(mut points: Vec<Point>) -> Vec<Point> {
    points.sort_by_key(|p| p.t);
    points.dedup_by_key(|p| p.t);
    points
}

/// Compact rows for the model:
/// - minute: `[time, temp, hum]`
/// - hour / day: `[bucket, temp_min, temp_avg, temp_max, hum_avg]`
pub fn aggregate(points: &[Point], res: Resolution) -> Vec<Value> {
    if res == Resolution::Minute {
        return points
            .iter()
            .map(|p| json!([&local_datetime(p.t)[..16], p.temp, p.hum]))
            .collect();
    }
    let width = if res == Resolution::Hour { 13 } else { 10 };
    let mut buckets: BTreeMap<String, Acc> = BTreeMap::new();
    for p in points {
        let key = local_datetime(p.t)[..width].to_owned();
        buckets.entry(key).or_default().add(p);
    }
    buckets
        .into_iter()
        .map(|(k, a)| {
            let label = if res == Resolution::Hour {
                format!("{k}:00")
            } else {
                k
            };
            json!([
                label,
                a.min,
                round(a.sum_t / a.n, 1),
                a.max,
                round(a.sum_h / a.n, 1)
            ])
        })
        .collect()
}

/// Range-wide statistics.
pub fn summary(points: &[Point]) -> Value {
    if points.is_empty() {
        return Value::Null;
    }
    let mut a = Acc::default();
    let (mut tmin, mut tmax) = (points[0], points[0]);
    for p in points {
        a.add(p);
        if p.temp < tmin.temp {
            tmin = *p;
        }
        if p.temp > tmax.temp {
            tmax = *p;
        }
    }
    json!({
        "readings": points.len(),
        "first": &local_datetime(points[0].t)[..16],
        "last": &local_datetime(points[points.len() - 1].t)[..16],
        "temp_min": [tmin.temp, &local_datetime(tmin.t)[..16]],
        "temp_avg": round(a.sum_t / a.n, 1),
        "temp_max": [tmax.temp, &local_datetime(tmax.t)[..16]],
        "hum_min": a.hmin,
        "hum_avg": round(a.sum_h / a.n, 1),
        "hum_max": a.hmax,
    })
}

struct Acc {
    n: f64,
    sum_t: f64,
    sum_h: f64,
    min: f64,
    max: f64,
    hmin: f64,
    hmax: f64,
}

impl Default for Acc {
    fn default() -> Self {
        Acc {
            n: 0.0,
            sum_t: 0.0,
            sum_h: 0.0,
            min: f64::INFINITY,
            max: f64::NEG_INFINITY,
            hmin: f64::INFINITY,
            hmax: f64::NEG_INFINITY,
        }
    }
}

impl Acc {
    fn add(&mut self, p: &Point) {
        self.n += 1.0;
        self.sum_t += p.temp;
        self.sum_h += p.hum;
        self.min = self.min.min(p.temp);
        self.max = self.max.max(p.temp);
        self.hmin = self.hmin.min(p.hum);
        self.hmax = self.hmax.max(p.hum);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Value {
        json!({
            "20260131": ["235900,16.6,48.8", "235800,16.4,49.0", "bad", "1200,1,1"],
            "20260130": ["000000,15.0,50.0"],
            "nextToken": "ignored"
        })
    }

    #[test]
    fn parses_utc_minute_readings() {
        let p = normalise(parse_data_list(&sample()));
        assert_eq!(p.len(), 3);
        assert_eq!(p[0].t, parse_datetime("2026-01-30 00:00:00Z").unwrap());
        assert_eq!(p[2].t, parse_datetime("2026-01-31 23:59:00Z").unwrap());
        assert_eq!(p[2].temp, 16.6);
        assert_eq!(p[1].hum, 49.0);
    }

    #[test]
    fn dedups_overlapping_pages() {
        let mut p = parse_data_list(&sample());
        p.extend(parse_data_list(&sample()));
        assert_eq!(normalise(p).len(), 3);
    }

    #[test]
    fn aggregates_by_bucket() {
        let p = normalise(parse_data_list(&sample()));
        let minute = aggregate(&p, Resolution::Minute);
        assert_eq!(minute.len(), 3);
        assert_eq!(minute[2][1], 16.6);
        let day = aggregate(&p, Resolution::Day);
        assert!(!day.is_empty() && day.len() <= 3);
        let total: usize = aggregate(&p, Resolution::Hour).len();
        assert!((2..=3).contains(&total));
        let s = summary(&p);
        assert_eq!(s["readings"], 3);
        assert_eq!(s["temp_max"][0], 16.6);
        assert_eq!(s["hum_min"], 48.8);
        assert_eq!(summary(&[]), Value::Null);
    }

    #[test]
    fn auto_resolution() {
        assert_eq!(Resolution::auto(3600), Resolution::Minute);
        assert_eq!(Resolution::auto(86_400), Resolution::Hour);
        assert_eq!(Resolution::auto(30 * 86_400), Resolution::Day);
    }
}
