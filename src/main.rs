//! mcp-xsense: a small local MCP server (stdio) for the X-Sense Home Security cloud.

use mcp_xsense::{client::Client, config::Config, history, server, server::XSenseServer, util};
use rmcp::{ServiceExt, transport::stdio};
use serde_json::{Value, json};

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
  --check                  log in, list devices, print live readings and the last hour of history\n\
  --tool <name> [json]     run one tool and print what an MCP client would get\n\
  --call <bizCode> [k=v]…  raw business API call, prints reData (reverse-engineering aid)\n\
  --shadow [page]          raw shadow document of every station (default page: 2nd_mainpage)\n\
  --history <device> [h]   history summary + hourly rows of one thermometer (default: 24 h)\n\
  --mac-order mac=<hex> [k=v]…  find the parameter order that reproduces a captured mac\n\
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
                && !matches!(
                    a,
                    "--check" | "--tool" | "--call" | "--shadow" | "--history" | "--mac-order"
                ) =>
        {
            return Err(format!("unknown option {a} (see --help)").into());
        }
        _ => {}
    }

    if args.first().is_some_and(|a| a.starts_with("--")) {
        // CLI modes: die quietly on a closed pipe (`… | head`) like any Unix tool, instead of
        // panicking in println! (which aborts with panic = "abort"). Server mode keeps Rust's
        // default (SIGPIPE ignored, write errors handled).
        // SAFETY: called before any thread is spawned; only resets a signal disposition.
        unsafe {
            libc::signal(libc::SIGPIPE, libc::SIG_DFL);
        }
    }

    // Single-threaded runtime: the server mostly waits on stdin and on the cloud.
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    rt.block_on(async {
        let client = Client::new(Config::from_env())?;
        match args.first().map(String::as_str) {
            Some("--check") => check(&client).await,
            Some("--tool") => {
                let name = args.get(1).ok_or("--tool needs a tool name")?;
                let arguments = args.get(2).map_or("{}", String::as_str);
                println!("{}", XSenseServer::new(client).call(name, arguments).await?);
                Ok(())
            }
            Some("--call") => call(&client, &args[1..]).await,
            Some("--shadow") => shadow(&client, args.get(1).map_or("2nd_mainpage", |s| s)).await,
            Some("--history") => history(&client, &args[1..]).await,
            Some("--mac-order") => mac_order(&client, &args[1..]).await,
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
            if let Some(d) = st.devices.iter().find(|d| d.is_thermo()) {
                eprintln!("\n# {}: last hour of history (bizCode 104011)", d.name);
                let now = util::now_unix();
                match client.device_history(h, st, d, now - 3600, now).await {
                    Ok((points, pages)) => {
                        println!("{}", history::summary(&points));
                        eprintln!("({} readings, {pages} request(s))", points.len());
                    }
                    Err(e) => eprintln!("history failed: {e}"),
                }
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

/// `--history <device> [hours]`: summary and hourly rows of one thermometer.
async fn history(client: &Client, args: &[String]) -> CliResult {
    let query = args.first().ok_or("usage: --history <device> [hours]")?;
    let hours: i64 = args.get(1).map_or(Ok(24), |h| h.parse())?;
    let now = util::now_unix();
    for h in client.houses().await? {
        for st in &h.stations {
            for d in st
                .devices
                .iter()
                .filter(|d| d.is_thermo() && d.name.to_lowercase().contains(&query.to_lowercase()))
            {
                let (points, pages) = client
                    .device_history(h, st, d, now - hours * 3600, now)
                    .await?;
                eprintln!(
                    "# {} ({} readings, {pages} request(s))",
                    d.name,
                    points.len()
                );
                println!("{}", history::summary(&points));
                for row in history::aggregate(&points, history::Resolution::Hour) {
                    println!("{row}");
                }
            }
        }
    }
    Ok(())
}

/// `--mac-order mac=<hex> k=v…`: try every order of the parameters and print the one(s)
/// whose mac matches a value captured from the app. Needs the same client secret, i.e. the
/// same XSENSE_APP_VERSION / XSENSE_APP_CODE as the captured request.
async fn mac_order(client: &Client, args: &[String]) -> CliResult {
    let mut target = None;
    let mut params: Vec<(String, String)> = Vec::new();
    for a in args {
        let (k, v) = a
            .split_once('=')
            .ok_or_else(|| format!("expected key=value, got '{a}'"))?;
        if k == "mac" {
            target = Some(v.to_ascii_lowercase());
        } else {
            params.push((k.to_owned(), v.to_owned()));
        }
    }
    let target = target.ok_or("usage: --mac-order mac=<hex> key=value…")?;
    if params.len() > 7 {
        return Err("at most 7 parameters (5040 orders)".into());
    }
    let mut idx: Vec<usize> = (0..params.len()).collect();
    let mut found = 0;
    loop {
        let ordered: Vec<(&str, Value)> = idx
            .iter()
            .map(|&i| (params[i].0.as_str(), json!(params[i].1)))
            .collect();
        if client.mac_of(&ordered).await? == target {
            let keys: Vec<&str> = ordered.iter().map(|(k, _)| *k).collect();
            println!("match: {}", keys.join(", "));
            found += 1;
        }
        if !next_permutation(&mut idx) {
            break;
        }
    }
    if found == 0 {
        println!(
            "no order matches (different client secret? set XSENSE_APP_VERSION / XSENSE_APP_CODE)"
        );
    }
    Ok(())
}

/// Lexicographic next permutation; false once the last one has been produced.
fn next_permutation(v: &mut [usize]) -> bool {
    let Some(i) = (1..v.len()).rev().find(|&i| v[i - 1] < v[i]) else {
        return false;
    };
    let j = (i..v.len()).rev().find(|&j| v[j] > v[i - 1]).unwrap_or(i);
    v.swap(i - 1, j);
    v[i..].reverse();
    true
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
