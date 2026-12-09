# mcp-xsense

Local stdio MCP server (Rust, rmcp) for the undocumented X-Sense Home Security cloud.

- Docs, comments and commit messages in English. Conventional Commits (`feat:`, `fix:`, `docs:`, `refactor:`, `test:`, `ci:`, `chore:`).
- Keep it light: single-threaded Tokio runtime, no background tasks, no new heavy dependencies (no AWS SDK: SRP and SigV4 are hand-rolled in `srp.rs` / `sigv4.rs`).
- Tool outputs: compact JSON, readable keys (`temperature`, `humidity_pct`…), numbers not numeric strings, no internal ids or credentials.
- API knowledge lives in `docs/xsense-api.md`: update it when an endpoint is verified (🔍 → ✅).
- Read-only for now. Any future write tool (mute, self-test…) goes behind an opt-in env var and defaults to `dry_run`.
- Never log or return the password, Cognito tokens, AWS keys or the client secret; reqwest errors go through `without_url()`.
- The request `mac` depends on parameter order: keep params as ordered slices, never a HashMap.
- The crate is a library (`lib.rs`) and a binary: `main.rs` only holds the CLI and the stdio transport. The library never reads the environment on its own (`Config::from_env` is the binary's). A new tool also goes in `XSenseServer::call`.
- Before committing: `cargo fmt`, `cargo clippy --all-targets -- -D warnings`, `cargo test`.
