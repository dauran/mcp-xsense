//! Runtime configuration.
//!
//! The binary reads it once from the environment ([`Config::from_env`]). Secrets are never
//! required in the MCP client config: on macOS the password is read from the login keychain
//! through `/usr/bin/security`.
//!
//! A host that embeds the library builds a [`Config`] itself (start from
//! [`Config::default`]) and passes the password it keeps in its own secret store: nothing
//! is read from the environment and `/usr/bin/security` is never run.

use std::env;

pub const DEFAULT_BASE_URL: &str = "https://api.x-sense-iot.com";
pub const DEFAULT_KEYCHAIN_SERVICE: &str = "mcp-xsense";
/// App identity sent with every call (same values as python-xsense, known to work).
pub const DEFAULT_APP_VERSION: &str = "v1.22.0_20240914.1";
pub const DEFAULT_APP_CODE: &str = "1220";
pub const DEFAULT_TIMEOUT_SECS: u64 = 20;

#[derive(Debug, Clone)]
pub struct Config {
    pub base_url: String,
    /// Account e-mail used to log in.
    pub account: Option<String>,
    /// Password from `XSENSE_PASSWORD` or from the embedding host, if set. Otherwise the
    /// macOS keychain is used.
    pub password: Option<String>,
    pub keychain_service: String,
    /// Restrict to one house (default: every house of the account).
    pub house_id: Option<String>,
    pub app_version: String,
    pub app_code: String,
    pub timeout_secs: u64,
}

impl Default for Config {
    /// The defaults of the binary with an empty environment: no account.
    fn default() -> Self {
        Self {
            base_url: DEFAULT_BASE_URL.to_owned(),
            account: None,
            password: None,
            keychain_service: DEFAULT_KEYCHAIN_SERVICE.to_owned(),
            house_id: None,
            app_version: DEFAULT_APP_VERSION.to_owned(),
            app_code: DEFAULT_APP_CODE.to_owned(),
            timeout_secs: DEFAULT_TIMEOUT_SECS,
        }
    }
}

impl Config {
    pub fn from_env() -> Self {
        Self {
            base_url: var("XSENSE_BASE_URL")
                .unwrap_or_else(|| DEFAULT_BASE_URL.to_owned())
                .trim_end_matches('/')
                .to_owned(),
            account: var("XSENSE_ACCOUNT"),
            password: var("XSENSE_PASSWORD"),
            keychain_service: var("XSENSE_KEYCHAIN_SERVICE")
                .unwrap_or_else(|| DEFAULT_KEYCHAIN_SERVICE.to_owned()),
            house_id: var("XSENSE_HOUSE_ID"),
            app_version: var("XSENSE_APP_VERSION")
                .unwrap_or_else(|| DEFAULT_APP_VERSION.to_owned()),
            app_code: var("XSENSE_APP_CODE").unwrap_or_else(|| DEFAULT_APP_CODE.to_owned()),
            timeout_secs: var("XSENSE_TIMEOUT_SECS")
                .and_then(|v| v.parse().ok())
                .unwrap_or(DEFAULT_TIMEOUT_SECS),
        }
    }

    pub fn account(&self) -> Result<&str, String> {
        self.account
            .as_deref()
            .ok_or_else(|| "XSENSE_ACCOUNT is not set".to_owned())
    }

    /// Resolve the password: the one given in the configuration first, then the macOS
    /// login keychain (binary only: an embedding host always gives the password).
    pub fn password(&self) -> Result<String, String> {
        if let Some(p) = &self.password {
            return Ok(p.clone());
        }
        keychain_password(&self.keychain_service, self.account()?)
    }
}

fn var(name: &str) -> Option<String> {
    env::var(name)
        .ok()
        .map(|v| v.trim().to_owned())
        // An unset optional field of a Claude Desktop extension may arrive as the raw
        // `${user_config.x}` placeholder: treat it as unset.
        .filter(|v| !v.is_empty() && !v.starts_with("${"))
}

#[cfg(target_os = "macos")]
fn keychain_password(service: &str, account: &str) -> Result<String, String> {
    let out = std::process::Command::new("/usr/bin/security")
        .args(["find-generic-password", "-s", service, "-a", account, "-w"])
        .output()
        .map_err(|e| format!("cannot run /usr/bin/security: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "no keychain item for service '{service}' / account '{account}'. Create it with: \
             security add-generic-password -s {service} -a {account} -w"
        ));
    }
    let pw = String::from_utf8(out.stdout).map_err(|_| "keychain password is not UTF-8")?;
    Ok(pw.trim_end_matches(['\n', '\r']).to_owned())
}

#[cfg(not(target_os = "macos"))]
fn keychain_password(_service: &str, _account: &str) -> Result<String, String> {
    Err("XSENSE_PASSWORD is not set (keychain lookup is only available on macOS)".to_owned())
}
