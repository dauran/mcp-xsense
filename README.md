# mcp-xsense

A small, local [MCP](https://modelcontextprotocol.io) server for **X-Sense Home Security** devices, built on the cloud backend of the X-Sense mobile app.

The focus is the **thermo-hygrometers** (STH51, STH0A, STH0B behind an SBS50 base station): an AI assistant (Claude Desktop, Claude Code, Cursor…) can list your devices, read live temperature and humidity, and browse their history.

> ⚠️ The X-Sense cloud API is **undocumented**. This server builds on the reverse-engineering work of [python-xsense](https://github.com/theosnel/python-xsense) (see [`docs/xsense-api.md`](docs/xsense-api.md)), and the history endpoint's format is still being mapped. It may break when X-Sense changes its backend.

## Why it's light

- Single static Rust binary, no runtime to install, no AWS SDK: the Cognito SRP login and SigV4 signing are ~300 lines of hand-written code.
- stdio transport: no open port, and the MCP client manages the process lifecycle.
- Single-threaded Tokio runtime, 0 % CPU while idle (it blocks on stdin).
- No background polling: each tool call makes a few HTTPS requests, and that's it.

## Install

Requires a Rust toolchain (`rustup`).

```sh
cargo install --git https://github.com/dauran/mcp-xsense
# → ~/.cargo/bin/mcp-xsense
```

Or from a clone: `cargo build --release` → `target/release/mcp-xsense`.

## Account

Logging in from another client can sign the X-Sense app out, so **use a secondary account**: create it in the X-Sense app, then share your devices with it from your main account.

The server logs in with AWS Cognito SRP (the password itself is never sent), keeps the token in memory and logs in again when it expires.

**macOS (recommended): keychain.** Store the password once:

```sh
security add-generic-password -s mcp-xsense -a you+ha@example.com -w
# prompts for the password
```

Then only `XSENSE_ACCOUNT` is needed in the client config: no secret in any JSON file. Elsewhere, set `XSENSE_PASSWORD`.

Check the setup from a terminal:

```sh
XSENSE_ACCOUNT=you+ha@example.com mcp-xsense --check
# ok: logged in, 1 house(s)
# {"houses":[{"name":"Maison","stations":[{"name":"Base","type":"SBS50",…}]}]}
# {"device":"Salon","temperature":20.4,"humidity_pct":52.0,…}
# {"readings":60,"temp_min":[16.5,"2026-11-29 18:40"],…}   ← last hour of history
```

## Client configuration

### Claude Code

```sh
claude mcp add xsense --scope user \
  -e XSENSE_ACCOUNT=you+ha@example.com \
  -- ~/.cargo/bin/mcp-xsense
```

### Claude Desktop: one-click extension (recommended)

```sh
./scripts/pack-mcpb.sh        # needs cargo + npx; builds target/mcp-xsense.mcpb
open target/mcp-xsense.mcpb
```

Claude Desktop shows an install dialog, then a settings form: account e-mail and password (stored in the macOS keychain by Claude Desktop; leave it empty to use the `security` keychain item above). Update it by re-running the script and opening the new bundle.

### Claude Desktop: manual config

Quit Claude Desktop first (⌘Q): it rewrites this file itself. Then edit `~/Library/Application Support/Claude/claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "xsense": {
      "command": "/Users/you/.cargo/bin/mcp-xsense",
      "env": { "XSENSE_ACCOUNT": "you+ha@example.com" }
    }
  }
}
```

Use an absolute path (no `~`).

## Tools

| Tool | What it returns |
|---|---|
| `list_devices` | Houses, base stations (model, serial, online) and their devices (name, model, serial, room); thermo-hygrometers flagged |
| `get_current` | Live temperature, humidity (%), battery and radio level, reading time, per thermo-hygrometer. Optional `sensor` filter (name or serial) |
| `get_temperature_history` | Minute readings kept by the cloud for about a year (bizCode 104011, what the app's charts use): summary (min / avg / max with times) and rows at `minute`, `hour` or `day` resolution. Optional `sensor`, `from`, `to` (local time) |

All tools are read-only.

## Reverse-engineering helpers

```sh
mcp-xsense --call 102007 utctimestamp=0             # any bizCode, params sent as strings, in order
mcp-xsense --history <device> 48                     # summary + hourly rows of one thermometer
mcp-xsense --mac-order mac=<hex> houseId=… stationId=… # find the parameter order of a captured mac
mcp-xsense --shadow 2nd_mainpage                     # raw IoT shadow of every station
```

## Use it as a library

The crate is also a library (`mcp_xsense`): the same client and tools, without the stdio transport. A host such as an app builds the configuration itself, with the password it keeps in its own secret store, and runs the tools by name:

```rust
use mcp_xsense::{client::Client, config::Config, server::XSenseServer};

let cfg = Config {
    account: Some("you+ha@example.com".to_owned()),
    password: Some(password_from_your_keychain),
    ..Config::default()
};
let server = XSenseServer::new(Client::new(cfg)?);
let json = server.call("get_current", "{}").await?;
```

Nothing is read from the environment and `/usr/bin/security` is never run on that path. `mcp-xsense --tool <name> ['<json>']` runs the same call from a terminal.

## Environment

| Variable | Default | |
|---|---|---|
| `XSENSE_ACCOUNT` | | Account e-mail |
| `XSENSE_PASSWORD` | keychain | Password (macOS falls back to the keychain) |
| `XSENSE_KEYCHAIN_SERVICE` | `mcp-xsense` | Keychain service name |
| `XSENSE_HOUSE_ID` | all houses | Restrict to one house |
| `XSENSE_APP_VERSION` | `v1.22.0_20240914.1` | `appVersion` sent to the API |
| `XSENSE_APP_CODE` | `1220` | `appCode` sent to the API |
| `XSENSE_BASE_URL` | `https://api.x-sense-iot.com` | API base URL |
| `XSENSE_TIMEOUT_SECS` | `20` | HTTP timeout |

## Development

```sh
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

Commits follow [Conventional Commits](https://www.conventionalcommits.org).

## Roadmap

- Confirm the 104011 mac parameter order on more accounts.
- Event history (104007: temperature / humidity alarms).
- Local SBS50 MQTT, once it publishes temperature and humidity.

## Credits

Protocol knowledge: [theosnel/python-xsense](https://github.com/theosnel/python-xsense) and the Home Assistant community thread.

## License

MIT
