//! mcp-xsense as a library: the X-Sense cloud client and the tools built on it, without the
//! stdio transport.
//!
//! The `mcp-xsense` binary serves these tools over MCP. Another host (an app, a test) can
//! build a [`config::Config`] itself, with the password it keeps in its own secret store,
//! and run the same tools with [`server::XSenseServer::call`]:
//!
//! ```no_run
//! # async fn demo() -> Result<(), String> {
//! use mcp_xsense::{client::Client, config::Config, server::XSenseServer};
//!
//! let cfg = Config {
//!     account: Some("you+ha@example.com".to_owned()),
//!     password: Some("…".to_owned()),
//!     ..Config::default()
//! };
//! let server = XSenseServer::new(Client::new(cfg).map_err(|e| e.to_string())?);
//! let json = server.call("get_current", "{}").await?;
//! # Ok(()) }
//! ```

pub mod client;
pub mod config;
pub mod history;
pub mod server;
pub mod sigv4;
pub mod srp;
pub mod util;
