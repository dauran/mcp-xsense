//! MCP tools. Outputs are compact JSON shaped for an LLM: readable key names,
//! numbers instead of numeric strings, no internal ids or credentials.

use std::sync::Arc;

use rmcp::{
    ServerHandler,
    handler::server::{router::tool::ToolRouter, wrapper::Parameters},
    model::{Implementation, ServerCapabilities, ServerConfig},
    tool, tool_handler, tool_router,
};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Map, Value, json};

use crate::client::{ApiError, Client, Device, House, Station};
use crate::util::{Utc, compact, local_datetime, now_unix, num, parse_datetime, round};

type ToolResult = Result<String, String>;

const INSTRUCTIONS: &str = "X-Sense Home Security devices (thermo-hygrometers STH51/STH0A/STH0B \
behind an SBS50 base station, plus smoke/CO/water alarms). Start with list_devices, then \
get_current for live temperature/humidity and get_temperature_history for past readings. \
Data comes from the X-Sense cloud and may lag the sensors by a few minutes. Read-only.";

/// Keys never worth sending to the model.
const NOISE: &[&str] = &[
    "token",
    "sessionToken",
    "accessKeyId",
    "secretAccessKey",
    "userId",
    "mac",
];

/// Single-letter keys of the thermo-hygrometer payloads (python-xsense `mapping.py`).
const STH_KEYS: &[(&str, &str)] = &[
    ("a", "alarm"),
    ("b", "temperature"),
    ("c", "humidity_pct"),
    ("d", "temperature_unit"),
    ("e", "temperature_range"),
    ("f", "humidity_range"),
    ("g", "alarm_enabled"),
    ("h", "continued_alarm"),
    ("t", "time"),
    ("batInfo", "battery_level"),
    ("rfLevel", "rf_level"),
];

#[derive(Clone)]
pub struct XSenseServer {
    client: Arc<Client>,
    tool_router: ToolRouter<Self>,
}

impl XSenseServer {
    pub fn new(client: Client) -> Self {
        Self {
            client: Arc::new(client),
            tool_router: Self::tools(),
        }
    }
}

fn to_json(v: &Value) -> ToolResult {
    serde_json::to_string(v).map_err(|e| e.to_string())
}

fn err(e: ApiError) -> String {
    e.to_string()
}

fn default_pages() -> u8 {
    3
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct CurrentParams {
    /// Only devices whose name contains this text (case-insensitive) or whose serial matches.
    /// Default: every thermo-hygrometer.
    #[serde(default)]
    pub device: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct HistoryParams {
    /// Only stations (base stations) whose name contains this text or whose serial matches.
    /// Default: every station that has a thermo-hygrometer.
    #[serde(default)]
    pub station: Option<String>,
    /// `lastTime` cursor sent to the API (as returned by a previous call). Default: now.
    #[serde(default)]
    pub last_time: Option<String>,
    /// Pages to fetch per station, following `nextToken` (1–20). Default 3.
    #[serde(default = "default_pages")]
    pub max_pages: u8,
    /// Return the API's `dataList` untouched (no key renaming). Default false.
    #[serde(default)]
    pub raw: bool,
}

#[tool_router(router = tools, vis = "pub")]
impl XSenseServer {
    /// Houses, base stations and paired devices (name, model, serial, room). Thermo-hygrometers
    /// are flagged with thermo=true.
    #[tool(annotations(title = "List devices", read_only_hint = true, open_world_hint = true))]
    async fn list_devices(&self) -> ToolResult {
        let houses = self.client.houses().await.map_err(err)?;
        to_json(&shape_houses(houses))
    }

    /// Live temperature (°C unless temperature_unit says otherwise) and relative humidity (%)
    /// of the thermo-hygrometers, with battery level, radio level and the reading's time.
    #[tool(annotations(
        title = "Current temperature & humidity",
        read_only_hint = true,
        open_world_hint = true
    ))]
    async fn get_current(&self, Parameters(p): Parameters<CurrentParams>) -> ToolResult {
        let houses = self.client.houses().await.map_err(err)?;
        let mut out = Vec::new();
        for h in houses {
            for st in h.stations.iter().filter(|s| s.has_thermo()) {
                let wanted: Vec<&Device> = st
                    .devices
                    .iter()
                    .filter(|d| d.is_thermo() && matches(&d.name, &d.sn, p.device.as_deref()))
                    .collect();
                if wanted.is_empty() {
                    continue;
                }
                let state = self.client.station_state(h, st).await.map_err(err)?;
                for d in wanted {
                    let data = state
                        .as_ref()
                        .and_then(|s| s.pointer(&format!("/devs/{}", d.sn)));
                    out.push(shape_reading(d, data));
                }
            }
        }
        if out.is_empty() {
            return Err(match p.device {
                Some(q) => format!("no thermo-hygrometer matches '{q}'"),
                None => "no thermo-hygrometer on this account".into(),
            });
        }
        to_json(&json!({ "readings": out }))
    }

    /// Temperature / humidity history (the app's chart data, bizCode 104020) of each station
    /// with thermo-hygrometers. Pages are followed through nextToken up to max_pages; pass the
    /// returned last_time / next_token to go further back. The payload format is still being
    /// mapped: if fields look odd, call again with raw=true.
    #[tool(annotations(
        title = "Temperature & humidity history",
        read_only_hint = true,
        open_world_hint = true
    ))]
    async fn get_temperature_history(
        &self,
        Parameters(p): Parameters<HistoryParams>,
    ) -> ToolResult {
        if !(1..=20).contains(&p.max_pages) {
            return Err("max_pages must be between 1 and 20".into());
        }
        let houses = self.client.houses().await.map_err(err)?;
        let mut out = Vec::new();
        for h in houses {
            for st in h
                .stations
                .iter()
                .filter(|s| s.has_thermo() && matches(&s.name, &s.sn, p.station.as_deref()))
            {
                out.push(self.station_history(h, st, &p).await.map_err(err)?);
            }
        }
        if out.is_empty() {
            return Err("no station with a thermo-hygrometer matches".into());
        }
        to_json(&json!({ "stations": out }))
    }
}

impl XSenseServer {
    async fn station_history(
        &self,
        h: &House,
        st: &Station,
        p: &HistoryParams,
    ) -> Result<Value, ApiError> {
        // The API rejects an empty lastTime (errCode 10401304).
        let mut last_time = p
            .last_time
            .clone()
            .filter(|t| !t.trim().is_empty())
            .unwrap_or_else(default_last_time);
        let mut next: Option<String> = None;
        let mut items = Vec::new();
        // dataList is an object on a real SBS50 (likely keyed by device serial): merge pages.
        let mut keyed = Map::new();
        let mut pages = 0;
        while pages < p.max_pages {
            let page = self
                .client
                .sth_history(h, st, &last_time, next.as_deref())
                .await?;
            pages += 1;
            match page.get("dataList") {
                Some(Value::Array(list)) => items.extend(list.iter().cloned()),
                Some(Value::Object(m)) => {
                    for (k, v) in m {
                        match (keyed.get_mut(k), v) {
                            (Some(Value::Array(acc)), Value::Array(more)) => {
                                acc.extend(more.iter().cloned())
                            }
                            _ => {
                                keyed.insert(k.clone(), v.clone());
                            }
                        }
                    }
                }
                _ => {}
            }
            if let Some(lt) = page.get("lastTime").and_then(Value::as_str) {
                last_time = lt.to_owned();
            }
            next = page
                .get("nextToken")
                .and_then(Value::as_str)
                .filter(|t| !t.is_empty())
                .map(str::to_owned);
            if next.is_none() {
                break;
            }
        }
        if !keyed.is_empty() {
            // Name the per-device series when the keys are serials.
            let named: Map<String, Value> = keyed
                .into_iter()
                .map(|(k, v)| {
                    let name = st
                        .devices
                        .iter()
                        .find(|d| d.sn == k)
                        .map_or(k, |d| d.name.clone());
                    (name, v)
                })
                .collect();
            items.push(Value::Object(named));
        }
        let data: Vec<Value> = if p.raw {
            items
        } else {
            items.into_iter().map(|i| shape_point(i, st)).collect()
        };
        Ok(compact(
            json!({
                "station": st.name,
                "thermometers": st.devices.iter().filter(|d| d.is_thermo()).map(|d| &d.name).collect::<Vec<_>>(),
                "pages": pages,
                "points": data.len(),
                "data": data,
                "last_time": last_time,
                "next_token": next,
            }),
            NOISE,
        ))
    }
}

/// Provisional: the expected `lastTime` format is still being probed (`--history`).
pub fn default_last_time() -> String {
    Utc::from_unix(now_unix()).compact()
}

#[tool_handler(router = self.tool_router)]
impl ServerHandler for XSenseServer {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new("mcp-xsense", env!("CARGO_PKG_VERSION")))
            .with_instructions(INSTRUCTIONS)
    }
}

// ---------------------------------------------------------------------------
// Shaping (pure functions, unit-tested)
// ---------------------------------------------------------------------------

fn matches(name: &str, sn: &str, query: Option<&str>) -> bool {
    match query.map(str::trim).filter(|q| !q.is_empty()) {
        None => true,
        Some(q) => sn.eq_ignore_ascii_case(q) || name.to_lowercase().contains(&q.to_lowercase()),
    }
}

pub fn shape_houses(houses: &[House]) -> Value {
    let hs: Vec<Value> = houses
        .iter()
        .map(|h| {
            let stations: Vec<Value> = h
                .stations
                .iter()
                .map(|s| {
                    let devices: Vec<Value> = s
                        .devices
                        .iter()
                        .map(|d| {
                            compact(
                                json!({
                                    "name": d.name, "type": d.kind, "sn": d.sn,
                                    "room": d.room, "thermo": d.is_thermo().then_some(true),
                                }),
                                &[],
                            )
                        })
                        .collect();
                    compact(
                        json!({"name": s.name, "type": s.category, "sn": s.sn,
                               "online": s.online, "devices": devices}),
                        &[],
                    )
                })
                .collect();
            json!({"name": h.name, "stations": stations})
        })
        .collect();
    json!({ "houses": hs })
}

/// One device's live state from the station shadow (`devs[sn]`, possibly with a `status` sub-object).
pub fn shape_reading(d: &Device, data: Option<&Value>) -> Value {
    let mut flat = Map::new();
    if let Some(Value::Object(m)) = data {
        for (k, v) in m {
            if k == "status" {
                if let Value::Object(s) = v {
                    flat.extend(s.clone());
                }
            } else {
                flat.insert(k.clone(), v.clone());
            }
        }
    }
    let mut r = Map::new();
    r.insert("device".into(), json!(d.name));
    r.insert("room".into(), json!(d.room));
    r.insert("type".into(), json!(d.kind));
    if data.is_none() {
        r.insert("error".into(), json!("no live data for this device"));
    }
    let renamed = rename(Value::Object(flat));
    if let Value::Object(m) = renamed {
        for key in [
            "temperature",
            "humidity_pct",
            "temperature_unit",
            "time",
            "battery_level",
            "rf_level",
            "online",
            "alarm",
        ] {
            if let Some(v) = m.get(key) {
                r.insert(key.into(), v.clone());
            }
        }
    }
    compact(Value::Object(r), NOISE)
}

/// Rename the single-letter keys, turn numeric readings into numbers and times into local
/// `YYYY-MM-DD HH:MM:SS`, recursively. Device serials get the device name alongside.
fn shape_point(v: Value, st: &Station) -> Value {
    let v = rename(v);
    name_devices(v, st)
}

fn rename(v: Value) -> Value {
    match v {
        Value::Object(m) => {
            let mut out = Map::new();
            for (k, v) in m {
                let key = STH_KEYS
                    .iter()
                    .find(|(from, _)| *from == k)
                    .map_or(k.clone(), |(_, to)| (*to).to_owned());
                let v = match key.as_str() {
                    "temperature" | "humidity_pct" => num(&v).map_or(v, |x| json!(round(x, 1))),
                    "time" | "lastTime" | "createTime" | "reportTime" => normalise_time(&v),
                    "battery_level" | "rf_level" => num(&v).map_or(v, |x| json!(x)),
                    "alarm" | "alarm_enabled" | "continued_alarm" | "online" => flag(&v),
                    // "1" with plausible °C readings on a real STH51; other values unmapped.
                    "temperature_unit" if v == "1" => json!("C"),
                    _ => rename(v),
                };
                out.insert(key, v);
            }
            Value::Object(out)
        }
        Value::Array(a) => Value::Array(a.into_iter().map(rename).collect()),
        other => other,
    }
}

fn name_devices(v: Value, st: &Station) -> Value {
    match v {
        Value::Object(mut m) => {
            let sn = m
                .get("deviceSn")
                .or_else(|| m.get("sn"))
                .and_then(Value::as_str)
                .map(str::to_owned);
            if let Some(d) = sn.and_then(|sn| st.devices.iter().find(|d| d.sn == sn)) {
                m.insert("device".into(), json!(d.name));
            }
            Value::Object(
                m.into_iter()
                    .map(|(k, v)| (k, name_devices(v, st)))
                    .collect(),
            )
        }
        Value::Array(a) => Value::Array(a.into_iter().map(|v| name_devices(v, st)).collect()),
        other => other,
    }
}

/// `"1"` / `"0"` → true / false, anything else unchanged.
fn flag(v: &Value) -> Value {
    match v
        .as_str()
        .or_else(|| v.as_i64().map(|n| if n == 0 { "0" } else { "1" }))
    {
        Some("1") => json!(true),
        Some("0") => json!(false),
        _ => v.clone(),
    }
}

/// Epoch seconds / milliseconds, `YYYYMMDDHHMMSS` (UTC) or ISO-ish strings → local time.
/// Anything else is returned unchanged.
fn normalise_time(v: &Value) -> Value {
    let s = match v {
        Value::String(s) => s.trim().to_owned(),
        Value::Number(n) => n.to_string(),
        other => return other.clone(),
    };
    let digits = s.chars().all(|c| c.is_ascii_digit());
    let unix = match s.len() {
        10 if digits => s.parse().ok(),
        13 if digits => s.parse::<i64>().ok().map(|ms| ms / 1000),
        14 if digits => parse_datetime(&format!(
            "{}-{}-{} {}:{}:{}Z",
            &s[..4],
            &s[4..6],
            &s[6..8],
            &s[8..10],
            &s[10..12],
            &s[12..14]
        )),
        _ if s.contains('-') && s.contains(':') => parse_datetime(&s),
        _ => None,
    };
    unix.map_or_else(|| v.clone(), |t| json!(local_datetime(t)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn station() -> Station {
        Station {
            id: "S1".into(),
            name: "Base".into(),
            sn: "123".into(),
            category: "SBS50".into(),
            online: Some(true),
            devices: vec![Device {
                id: "D1".into(),
                name: "Salon".into(),
                sn: "AA".into(),
                kind: "STH51".into(),
                room: Some("Living".into()),
            }],
        }
    }

    #[test]
    fn reading_is_renamed_and_typed() {
        let st = station();
        let data = json!({"b": "21.37", "c": "48", "d": "1", "batInfo": "3", "online": "1",
                          "a": "0", "status": {"rfLevel": "2"}});
        let r = shape_reading(&st.devices[0], Some(&data));
        assert_eq!(r["device"], "Salon");
        assert_eq!(r["temperature"], 21.4);
        assert_eq!(r["humidity_pct"], 48.0);
        assert_eq!(r["rf_level"], 2.0);
        assert_eq!(r["battery_level"], 3.0);
        assert_eq!(r["online"], true);
        assert_eq!(r["alarm"], false);
        assert_eq!(r["temperature_unit"], "C");
        let none = shape_reading(&st.devices[0], None);
        assert!(none["error"].is_string());
    }

    #[test]
    fn history_points_are_shaped_recursively() {
        let st = station();
        let p = shape_point(
            json!({"deviceSn": "AA", "list": [{"b": "20.0", "c": "55.5", "t": "1700000000"}]}),
            &st,
        );
        assert_eq!(p["device"], "Salon");
        assert_eq!(p["list"][0]["temperature"], 20.0);
        assert_eq!(p["list"][0]["humidity_pct"], 55.5);
        assert!(
            p["list"][0]["time"]
                .as_str()
                .unwrap()
                .starts_with("2023-11-1")
        );
    }

    #[test]
    fn times_are_normalised() {
        let utc = parse_datetime("2026-11-29 17:05:09Z").unwrap();
        assert_eq!(
            normalise_time(&json!("20261129170509")),
            json!(local_datetime(utc))
        );
        assert_eq!(
            normalise_time(&json!(1_795_000_000_000_i64)),
            normalise_time(&json!("1795000000"))
        );
        assert_eq!(normalise_time(&json!("soon")), json!("soon"));
    }

    #[test]
    fn filters_and_listing() {
        assert!(matches("Salon", "AA", None));
        assert!(matches("Salon", "AA", Some("sal")));
        assert!(matches("Salon", "AA", Some("aa")));
        assert!(!matches("Salon", "AA", Some("cave")));
        let houses = vec![House {
            id: "H".into(),
            name: "Maison".into(),
            mqtt_region: "eu-central-1".into(),
            stations: vec![station()],
        }];
        let v = shape_houses(&houses);
        assert_eq!(v["houses"][0]["stations"][0]["devices"][0]["thermo"], true);
        assert!(v.to_string().find("D1").is_none(), "no internal ids");
    }
}
