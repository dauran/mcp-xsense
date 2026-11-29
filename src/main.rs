//! mcp-xsense: a small local MCP server (stdio) for the X-Sense Home Security cloud.

mod client;
mod config;
mod server;
mod sigv4;
mod srp;
mod util;

use rmcp::{ServiceExt, transport::stdio};
use serde_json::{Value, json};

use crate::{client::Client, config::Config, server::XSenseServer};

const HELP: &str = concat!(
    "mcp-xsense ",
    env!("CARGO_PKG_VERSION"),
    "\n\nLocal MCP server (stdio) for the X-Sense Home Security cloud.\n\
Meant to be launched by an MCP client (Claude Desktop, Claude Code, Cursor…).\n\n\
Environment:\n\
  XSENSE_ACCOUNT           account e-mail used to log in\n\
  XSENSE_PASSWORD          password (optional on macOS: read from the keychain)\n\
  XSENSE_KEYCHAIN_SERVICE  keychain service name (default: mcp-xsense)\n\
  XSENSE_HOUSE_ID          only this house (default: all houses of the account)\n\
  XSENSE_APP_VERSION       appVersion sent to the API (default: v1.22.0_20240914.1)\n\
  XSENSE_APP_CODE          appCode sent to the API (default: 1220)\n\
  XSENSE_BASE_URL          API base (default: https://api.x-sense-iot.com)\n\
  XSENSE_TIMEOUT_SECS      HTTP timeout (default: 20)\n\n\
Options:\n\
  --check                  log in, list devices, print live readings and one raw history page\n\
  --call <bizCode> [k=v]…  raw business API call, prints reData (reverse-engineering aid)\n\
  --shadow [page]          raw shadow document of every station (default page: 2nd_mainpage)\n\
  --history [lastTime]     raw history (bizCode 104020); without a value, probes lastTime formats\n\
  --version                print version\n"
);

fn main() {
    if let Err(e) = run() {
        eprintln!("mcp-xsense: {e}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("-h" | "--help") => {
            print!("{HELP}");
            return Ok(());
        }
        Some("-V" | "--version") => {
            println!("mcp-xsense {}", env!("CARGO_PKG_VERSION"));
            return Ok(());
        }
        Some(a)
            if a.starts_with('-')
                && !matches!(a, "--check" | "--call" | "--shadow" | "--history") =>
        {
            return Err(format!("unknown option {a} (see --help)").into());
        }
        _ => {}
    }

    // Single-threaded runtime: the server mostly waits on stdin and on the cloud.
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    rt.block_on(async {
        let client = Client::new(Config::from_env())?;
        match args.first().map(String::as_str) {
            Some("--check") => check(&client).await,
            Some("--call") => call(&client, &args[1..]).await,
            Some("--shadow") => shadow(&client, args.get(1).map_or("2nd_mainpage", |s| s)).await,
            Some("--history") => history(&client, args.get(1).map(String::as_str)).await,
            _ => {
                let service = XSenseServer::new(client).serve(stdio()).await?;
                service.waiting().await?;
                Ok(())
            }
        }
    })
}

type CliResult = Result<(), Box<dyn std::error::Error>>;

/// `--check`: sanity test from a terminal, before wiring the server into a client.
async fn check(client: &Client) -> CliResult {
    let houses = client.houses().await?;
    eprintln!("ok: logged in, {} house(s)", houses.len());
    println!("{}", server::shape_houses(houses));
    for h in houses {
        for st in h.stations.iter().filter(|s| s.has_thermo()) {
            eprintln!("\n# {} / {} ({}): live state", h.name, st.name, st.category);
            match client.station_state(h, st).await {
                Ok(Some(state)) => {
                    for d in st.devices.iter().filter(|d| d.is_thermo()) {
                        let data = state.pointer(&format!("/devs/{}", d.sn));
                        println!("{}", server::shape_reading(d, data));
                    }
                }
                Ok(None) => eprintln!("(no shadow document)"),
                Err(e) => eprintln!("live state failed: {e}"),
            }
            eprintln!(
                "\n# {} / {}: raw history page (bizCode 104020)",
                h.name, st.name
            );
            match client.sth_history(h, st, "", None).await {
                Ok(v) => println!("{v}"),
                Err(e) => eprintln!("history failed: {e}"),
            }
        }
    }
    Ok(())
}

/// `--call <bizCode> k=v…`: parameters are sent as strings, in the given order.
async fn call(client: &Client, args: &[String]) -> CliResult {
    let biz = args.first().ok_or("usage: --call <bizCode> [key=value]…")?;
    let mut params = Vec::new();
    for a in &args[1..] {
        let (k, v) = a
            .split_once('=')
            .ok_or_else(|| format!("expected key=value, got '{a}'"))?;
        params.push((k, json!(v)));
    }
    let v = client.call(biz, &params).await?;
    println!("{}", serde_json::to_string_pretty(&v)?);
    Ok(())
}

/// `--history [lastTime]`: one raw 104020 page per station for a given `lastTime`.
/// Without a value, probe which identifiers the endpoint wants: every `lastTime` tried so far
/// with the base's `stationId` returned an empty `dataList`, so try the first thermometer's
/// ids in its place, or alongside.
async fn history(client: &Client, last_time: Option<&str>) -> CliResult {
    let houses = client.houses().await?;
    if let Some(lt) = last_time {
        for h in houses {
            for st in h.stations.iter().filter(|s| s.has_thermo()) {
                eprintln!("\n# {} / lastTime={lt}", st.name);
                let page = client.sth_history(h, st, lt, None).await?;
                println!("{}", serde_json::to_string_pretty(&page)?);
            }
        }
        return Ok(());
    }
    let day_ago_ms = ((util::now_unix() - 86_400) * 1000).to_string();
    for h in houses {
        for st in h.stations.iter().filter(|s| s.has_thermo()) {
            let Some(d) = st.devices.iter().find(|d| d.is_thermo()) else {
                continue;
            };
            eprintln!("\n## station {} / device {} ({})", st.name, d.name, d.kind);
            for lt in ["0", day_ago_ms.as_str()] {
                let variants: Vec<(&str, Vec<(&str, Value)>)> = vec![
                    (
                        "stationId=deviceId",
                        vec![
                            ("houseId", json!(h.id)),
                            ("stationId", json!(d.id)),
                            ("lastTime", json!(lt)),
                        ],
                    ),
                    (
                        "stationId=deviceSn",
                        vec![
                            ("houseId", json!(h.id)),
                            ("stationId", json!(d.sn)),
                            ("lastTime", json!(lt)),
                        ],
                    ),
                    (
                        "stationId=stationSn",
                        vec![
                            ("houseId", json!(h.id)),
                            ("stationId", json!(st.sn)),
                            ("lastTime", json!(lt)),
                        ],
                    ),
                    (
                        "stationId + deviceId",
                        vec![
                            ("houseId", json!(h.id)),
                            ("stationId", json!(st.id)),
                            ("deviceId", json!(d.id)),
                            ("lastTime", json!(lt)),
                        ],
                    ),
                    (
                        "stationId + deviceSn",
                        vec![
                            ("houseId", json!(h.id)),
                            ("stationId", json!(st.id)),
                            ("deviceSn", json!(d.sn)),
                            ("lastTime", json!(lt)),
                        ],
                    ),
                ];
                for (label, params) in variants {
                    eprintln!("# {label}, lastTime={lt}");
                    match client.call("104020", &params).await {
                        Ok(page) => println!("{}", summarise_page(&page)),
                        Err(e) => println!("error: {e}"),
                    }
                }
            }
        }
    }
    Ok(())
}

/// Item count, the first three items, and every other top-level field.
fn summarise_page(page: &Value) -> Value {
    let mut out = serde_json::Map::new();
    if let Value::Object(m) = page {
        for (k, v) in m {
            match v {
                Value::Object(o) => {
                    out.insert(format!("{k}.keys"), json!(o.keys().collect::<Vec<_>>()));
                    for (sub, sv) in o {
                        out.insert(format!("{k}.{sub}"), summarise_page(&json!({ "v": sv })));
                    }
                }
                Value::Array(a) => {
                    out.insert(format!("{k}.len"), json!(a.len()));
                    out.insert(
                        format!("{k}.first3"),
                        json!(a.iter().take(3).collect::<Vec<_>>()),
                    );
                    if a.len() > 3 {
                        out.insert(format!("{k}.last"), a[a.len() - 1].clone());
                    }
                }
                other => {
                    out.insert(k.clone(), other.clone());
                }
            }
        }
    } else {
        out.insert("value".into(), page.clone());
    }
    Value::Object(out)
}

/// `--shadow [page]`: dump one named shadow of every station.
async fn shadow(client: &Client, page: &str) -> CliResult {
    for h in client.houses().await? {
        for st in &h.stations {
            let doc = client.shadow(h, &st.thing_name(), page).await?;
            let out = json!({
                "house": h.name,
                "station": st.name,
                "thing": st.thing_name(),
                "page": page,
                "document": doc.unwrap_or(Value::Null),
            });
            println!("{}", serde_json::to_string_pretty(&out)?);
        }
    }
    Ok(())
}
