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
use crate::history::{Resolution, aggregate, summary};
use crate::util::{compact, local_datetime, now_unix, num, parse_datetime, parse_local, round};

type ToolResult = Result<String, String>;

const INSTRUCTIONS: &str = "X-Sense Home Security devices (thermo-hygrometers STH51/STH0A/STH0B \
behind an SBS50 base station, plus smoke/CO/water alarms). Start with list_devices, then \
get_current for live temperature/humidity and get_temperature_history for past readings \
(minute resolution, about one year kept). \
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

    /// Run a tool by name with its arguments as a JSON object and return what an MCP client
    /// would get, without the MCP transport: for `--tool` and for hosts that embed the
    /// library.
    pub async fn call(&self, name: &str, arguments: &str) -> ToolResult {
        fn parse<T: serde::de::DeserializeOwned>(arguments: &str) -> Result<Parameters<T>, String> {
            serde_json::from_str(arguments)
                .map(Parameters)
                .map_err(|e| format!("arguments: {e}"))
        }
        match name {
            "list_devices" => self.list_devices().await,
            "get_current" => self.get_current(parse(arguments)?).await,
            "get_temperature_history" => self.get_temperature_history(parse(arguments)?).await,
            other => Err(format!(
                "unknown tool '{other}' (list_devices, get_current, get_temperature_history)"
            )),
        }
    }
}

fn to_json(v: &Value) -> ToolResult {
    serde_json::to_string(v).map_err(|e| e.to_string())
}

fn err(e: ApiError) -> String {
    e.to_string()
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct CurrentParams {
    /// Only sensors whose name contains this text (case-insensitive) or whose serial matches.
    /// Default: every thermo-hygrometer.
    // Not called `device`: some MCP bridges (e.g. Claude's remote-device relay) reserve that
    // argument name and strip it. `device` is still accepted from clients that pass it.
    #[serde(default, alias = "device")]
    pub sensor: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct HistoryParams {
    /// Only sensors whose name contains this text (case-insensitive) or whose serial matches.
    /// Default: every thermo-hygrometer.
    #[serde(default, alias = "device")]
    pub sensor: Option<String>,
    /// Start, local time: "YYYY-MM-DD" or "YYYY-MM-DD HH:MM". Default: 24 h before `to`.
    #[serde(default)]
    pub from: Option<String>,
    /// End, local time, same formats. Default: now. A bare date means the end of that day.
    #[serde(default)]
    pub to: Option<String>,
    /// minute (raw readings), hour or day (min/avg/max). Default: minute up to 3 h,
    /// hour up to 7 days, day beyond.
    #[serde(default)]
    pub resolution: Option<Resolution>,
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
                    .filter(|d| d.is_thermo() && matches(&d.name, &d.sn, p.sensor.as_deref()))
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
            return Err(match p.sensor {
                Some(q) => format!("no thermo-hygrometer matches '{q}'"),
                None => "no thermo-hygrometer on this account".into(),
            });
        }
        to_json(&json!({ "readings": out }))
    }

    /// Temperature / humidity history of the thermo-hygrometers: one reading per minute kept
    /// by the X-Sense cloud for about a year (the app's charts). Returns a summary (min / avg /
    /// max with times) and rows: minute [time, temp, hum], or hour/day [bucket, temp_min,
    /// temp_avg, temp_max, hum_avg]. Times are local. Long ranges take one request per month.
    #[tool(annotations(
        title = "Temperature & humidity history",
        read_only_hint = true,
        open_world_hint = true
    ))]
    async fn get_temperature_history(
        &self,
        Parameters(p): Parameters<HistoryParams>,
    ) -> ToolResult {
        let (from, to) = history_range(p.from.as_deref(), p.to.as_deref(), now_unix())?;
        let res = p.resolution.unwrap_or_else(|| Resolution::auto(to - from));
        let devices = self.thermos(p.sensor.as_deref()).await?;
        if res == Resolution::Minute && (to - from) * devices.len() as i64 > MAX_MINUTE_SPAN {
            return Err("too many minute readings: narrow the range or the device, \
                        or use resolution hour / day"
                .into());
        }
        let mut out = Vec::new();
        for (h, st, d) in devices {
            let (points, pages) = self
                .client
                .device_history(h, st, d, from, to)
                .await
                .map_err(err)?;
            out.push(compact(
                json!({
                    "device": d.name,
                    "room": d.room,
                    "requests": pages,
                    "summary": summary(&points),
                    "rows": aggregate(&points, res),
                }),
                NOISE,
            ));
        }
        to_json(&json!({
            "from": &local_datetime(from)[..16],
            "to": &local_datetime(to)[..16],
            "resolution": res,
            "columns": match res {
                Resolution::Minute => json!(["time", "temp_c", "hum_pct"]),
                _ => json!(["time", "temp_min", "temp_avg", "temp_max", "hum_avg"]),
            },
            "devices": out,
        }))
    }
}

/// Minute rows allowed per call (device-seconds): 12 h for one device.
const MAX_MINUTE_SPAN: i64 = 12 * 3600;
/// The cloud keeps about a year.
const MAX_RANGE: i64 = 370 * 86_400;

type Thermo<'a> = (&'a House, &'a Station, &'a Device);

impl XSenseServer {
    /// Thermo-hygrometers matching `query`, with their house and station.
    async fn thermos(&self, query: Option<&str>) -> Result<Vec<Thermo<'_>>, String> {
        let houses = self.client.houses().await.map_err(err)?;
        let found: Vec<Thermo<'_>> = houses
            .iter()
            .flat_map(|h| h.stations.iter().map(move |s| (h, s)))
            .flat_map(|(h, s)| s.devices.iter().map(move |d| (h, s, d)))
            .filter(|(_, _, d)| d.is_thermo() && matches(&d.name, &d.sn, query))
            .collect();
        if found.is_empty() {
            return Err(match query {
                Some(q) => format!("no thermo-hygrometer matches '{q}'"),
                None => "no thermo-hygrometer on this account".into(),
            });
        }
        Ok(found)
    }
}

/// Resolve the requested range (local time strings) to Unix seconds.
fn history_range(from: Option<&str>, to: Option<&str>, now: i64) -> Result<(i64, i64), String> {
    let parse = |s: &str, end_of_day: bool| {
        let t = parse_local(s).ok_or_else(|| format!("invalid date '{s}' (YYYY-MM-DD [HH:MM])"))?;
        // A bare date as the end bound means the whole day.
        Ok::<i64, String>(if end_of_day && !s.trim().contains([' ', 'T']) {
            t + 86_399
        } else {
            t
        })
    };
    let to = match to {
        Some(s) => parse(s, true)?.min(now),
        None => now,
    };
    let from = match from {
        Some(s) => parse(s, false)?,
        None => to - 86_400,
    };
    if from >= to {
        return Err("`from` must be before `to`".into());
    }
    if to - from > MAX_RANGE {
        return Err("range too long: the cloud keeps about one year".into());
    }
    Ok((from, to))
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

/// Rename the single-letter keys and type the values, recursively.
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

    #[tokio::test]
    async fn call_refuses_unknown_tools_and_bad_arguments() {
        // Neither answer needs the network: the dispatch decides before any request.
        let server = XSenseServer::new(Client::new(crate::config::Config::default()).unwrap());
        let e = server.call("nope", "{}").await.unwrap_err();
        assert!(e.contains("unknown tool 'nope'"), "{e}");
        let e = server.call("get_current", "{").await.unwrap_err();
        assert!(e.starts_with("arguments:"), "{e}");
    }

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
    fn sensor_filter_accepts_both_names() {
        let a: CurrentParams = serde_json::from_value(json!({"sensor": "cave"})).unwrap();
        let b: CurrentParams = serde_json::from_value(json!({"device": "cave"})).unwrap();
        assert_eq!(a.sensor.as_deref(), Some("cave"));
        assert_eq!(b.sensor.as_deref(), Some("cave"));
        let h: HistoryParams = serde_json::from_value(json!({"device": "cave"})).unwrap();
        assert_eq!(h.sensor.as_deref(), Some("cave"));
    }

    #[test]
    fn ranges_are_resolved() {
        let now = parse_local("2026-11-29 19:00").unwrap();
        let (f, t) = history_range(None, None, now).unwrap();
        assert_eq!((t, t - f), (now, 86_400));
        let (f, t) = history_range(Some("2026-11-01"), Some("2026-11-02"), now).unwrap();
        assert_eq!(f, parse_local("2026-11-01").unwrap());
        assert_eq!(t, parse_local("2026-11-02").unwrap() + 86_399);
        assert!(history_range(Some("2026-11-30"), None, now).is_err());
        assert!(history_range(Some("2024-01-01"), None, now).is_err());
        assert!(history_range(Some("nope"), None, now).is_err());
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
