//! Client for the (undocumented) X-Sense Home Security cloud.
//!
//! Three layers, as reverse-engineered by python-xsense and the community:
//! 1. **Business API**: `POST {base}/app`, JSON body = the call's parameters followed by
//!    `clientType`, `mac`, `appVersion`, `bizCode`, `appCode`. `mac` is
//!    `md5(concat(parameter values) ‖ client_secret)` (`"abcdefg"` for unauthenticated calls),
//!    so parameter order matters. Auth: `Authorization: <Cognito access token>` (no `Bearer`).
//!    HTTP 200 means nothing: success is `reCode == 200`, the payload is in `reData`.
//! 2. **AWS Cognito** `USER_SRP_AUTH` for that access token. The user pool, app client id and
//!    client secret are served by the unauthenticated bizCode 101001.
//! 3. **AWS IoT device shadows** for live state: `GET https://{mqttRegion}.x-sense-iot.com
//!    /things/{thing}/shadow?name={page}`, SigV4-signed (service `iotdata`) with temporary
//!    credentials from bizCode 101003.

use std::fmt;
use std::time::Duration;

use base64::{Engine, engine::general_purpose::STANDARD as B64};
use md5::{Digest, Md5};
use reqwest::StatusCode;
use serde_json::{Map, Value, json};
use tokio::sync::{Mutex, OnceCell};

use crate::config::Config;
use crate::history::{Point, normalise, parse_data_list};
use crate::sigv4::{self, Credentials};
use crate::srp::{self, Srp};
use crate::util::{Utc, now_unix, parse_datetime, str_field};

/// Business error codes meaning "token expired / invalid".
const ERR_SESSION: &[&str] = &["10000008", "10000020"];
const CLIENT_TYPE: &str = "1"; // 1 = iOS, 2 = Android
const UNAUTH_MAC: &str = "abcdefg";
/// Renew tokens this long before they expire.
const EXPIRY_MARGIN: i64 = 60;

#[derive(Debug)]
pub enum ApiError {
    /// Login failed, or the token was rejected even after a re-login.
    Auth(String),
    /// Anything else (network, unexpected payload, business error).
    Other(String),
}

impl fmt::Display for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ApiError::Auth(m) => write!(f, "authentication error: {m}"),
            ApiError::Other(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for ApiError {}

pub type Result<T> = std::result::Result<T, ApiError>;

fn other(m: impl Into<String>) -> ApiError {
    ApiError::Other(m.into())
}

/// Cognito app client, from bizCode 101001.
struct AppInfo {
    client_id: String,
    secret: Vec<u8>,
    region: String,
    pool_id: String,
}

#[derive(Clone)]
struct Token {
    access: String,
    expires_at: i64,
}

#[derive(Clone)]
struct Aws {
    creds: Credentials,
    expires_at: i64,
}

#[derive(Debug, Clone)]
pub struct House {
    pub id: String,
    pub name: String,
    pub mqtt_region: String,
    pub stations: Vec<Station>,
}

/// A base station (SBS50…) or a standalone Wi-Fi device, with its paired devices.
#[derive(Debug, Clone)]
pub struct Station {
    pub id: String,
    pub name: String,
    pub sn: String,
    pub category: String,
    pub online: Option<bool>,
    pub devices: Vec<Device>,
}

#[derive(Debug, Clone)]
pub struct Device {
    /// Internal id (`deviceId`), needed by some history calls. Never shown to the model.
    pub id: String,
    pub name: String,
    pub sn: String,
    pub kind: String,
    pub room: Option<String>,
}

impl Device {
    /// Thermo-hygrometers: STH51, STH0A, STH0B…
    pub fn is_thermo(&self) -> bool {
        self.kind.starts_with("STH")
    }
}

impl Station {
    /// AWS IoT thing name: `{category}{sn}`, with python-xsense's special cases.
    pub fn thing_name(&self) -> String {
        match self.category.as_str() {
            "SBS10" => self.sn.clone(),
            "XC04-WX" | "SC07-WX" => format!("{}-{}", self.category, self.sn),
            c => format!("{c}{}", self.sn),
        }
    }

    pub fn has_thermo(&self) -> bool {
        self.devices.iter().any(Device::is_thermo)
    }
}

pub struct Client {
    cfg: Config,
    http: reqwest::Client,
    app: OnceCell<AppInfo>,
    token: Mutex<Option<Token>>,
    aws: Mutex<Option<Aws>>,
    houses: OnceCell<Vec<House>>,
}

impl Client {
    pub fn new(cfg: Config) -> Result<Self> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(cfg.timeout_secs))
            .user_agent(concat!("mcp-xsense/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| other(format!("cannot build HTTP client: {e}")))?;
        Ok(Self {
            cfg,
            http,
            app: OnceCell::new(),
            token: Mutex::new(None),
            aws: Mutex::new(None),
            houses: OnceCell::new(),
        })
    }

    // -----------------------------------------------------------------------
    // Business API
    // -----------------------------------------------------------------------

    /// Authenticated bizCode call. Logs in on first use and once more if the token is rejected.
    pub async fn call(&self, biz: &str, params: &[(&str, Value)]) -> Result<Value> {
        let app = self.app_info().await?;
        let mut relogged = false;
        loop {
            let token = self.access_token().await?;
            match self.send(biz, params, Some((&token, &app.secret))).await {
                Err(ApiError::Auth(_)) if !relogged => {
                    let mut guard = self.token.lock().await;
                    if guard.as_ref().is_some_and(|t| t.access == token) {
                        *guard = None;
                    }
                    drop(guard);
                    relogged = true;
                }
                r => return r,
            }
        }
    }

    async fn send(
        &self,
        biz: &str,
        params: &[(&str, Value)],
        auth: Option<(&str, &[u8])>,
    ) -> Result<Value> {
        let mut body = Map::new();
        for (k, v) in params {
            body.insert((*k).to_owned(), v.clone());
        }
        let mac = match auth {
            Some((_, secret)) => compute_mac(params, secret),
            None => UNAUTH_MAC.to_owned(),
        };
        body.insert("clientType".into(), json!(CLIENT_TYPE));
        body.insert("mac".into(), json!(mac));
        body.insert("appVersion".into(), json!(self.cfg.app_version));
        body.insert("bizCode".into(), json!(biz));
        body.insert("appCode".into(), json!(self.cfg.app_code));

        let mut req = self
            .http
            .post(format!("{}/app", self.cfg.base_url))
            .json(&Value::Object(body));
        if let Some((token, _)) = auth {
            req = req.header("Authorization", token);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| other(format!("bizCode {biz}: {}", e.without_url())))?;
        let status = resp.status();
        let text = resp
            .text()
            .await
            .map_err(|e| other(format!("bizCode {biz}: {}", e.without_url())))?;
        interpret(
            biz,
            status,
            serde_json::from_str(&text).unwrap_or(Value::Null),
        )
    }

    async fn app_info(&self) -> Result<&AppInfo> {
        self.app
            .get_or_try_init(|| async {
                let d = self.send("101001", &[], None).await?;
                let field = |k: &str| {
                    str_field(&d, k).ok_or_else(|| other(format!("bizCode 101001: no {k}")))
                };
                Ok(AppInfo {
                    client_id: field("clientId")?,
                    secret: decode_client_secret(&field("clientSecret")?)?,
                    region: field("cgtRegion")?,
                    pool_id: field("userPoolId")?,
                })
            })
            .await
    }

    // -----------------------------------------------------------------------
    // Cognito
    // -----------------------------------------------------------------------

    async fn access_token(&self) -> Result<String> {
        let mut guard = self.token.lock().await;
        if let Some(t) = guard.as_ref()
            && now_unix() < t.expires_at - EXPIRY_MARGIN
        {
            return Ok(t.access.clone());
        }
        // Expired or absent: a full SRP login is only two round trips and avoids
        // depending on the refresh-token flow, whose SECRET_HASH quirks are unverified.
        let t = self.login().await?;
        *guard = Some(t.clone());
        Ok(t.access)
    }

    async fn login(&self) -> Result<Token> {
        let app = self.app_info().await?;
        let account = self.cfg.account().map_err(ApiError::Auth)?.to_owned();
        let password = self.cfg.password().map_err(ApiError::Auth)?;
        let srp = Srp::new(&app.pool_id).map_err(ApiError::Auth)?;

        let init = self
            .cognito(
                &app.region,
                "InitiateAuth",
                json!({
                    "AuthFlow": "USER_SRP_AUTH",
                    "ClientId": app.client_id,
                    "AuthParameters": {
                        "USERNAME": account,
                        "SRP_A": srp.srp_a(),
                        "SECRET_HASH": srp::secret_hash(&app.secret, &account, &app.client_id),
                    },
                }),
            )
            .await?;
        let challenge = init.get("ChallengeName").and_then(Value::as_str);
        if challenge != Some("PASSWORD_VERIFIER") {
            return Err(ApiError::Auth(format!(
                "unexpected Cognito challenge {challenge:?}"
            )));
        }
        let cp = &init["ChallengeParameters"];
        let p = |k: &str| {
            str_field(cp, k).ok_or_else(|| ApiError::Auth(format!("Cognito: no {k} in challenge")))
        };
        let user_id = str_field(cp, "USERNAME").unwrap_or_else(|| account.clone());
        let user_id_for_srp = p("USER_ID_FOR_SRP")?;
        let secret_block = p("SECRET_BLOCK")?;
        let timestamp = Utc::from_unix(now_unix()).cognito();
        let claim = srp
            .password_claim(
                &user_id_for_srp,
                &password,
                &p("SALT")?,
                &p("SRP_B")?,
                &secret_block,
                &timestamp,
            )
            .map_err(ApiError::Auth)?;

        let done = self
            .cognito(
                &app.region,
                "RespondToAuthChallenge",
                json!({
                    "ChallengeName": "PASSWORD_VERIFIER",
                    "ClientId": app.client_id,
                    "ChallengeResponses": {
                        "TIMESTAMP": timestamp,
                        "USERNAME": user_id,
                        "PASSWORD_CLAIM_SECRET_BLOCK": secret_block,
                        "PASSWORD_CLAIM_SIGNATURE": claim,
                        "SECRET_HASH": srp::secret_hash(&app.secret, &user_id, &app.client_id),
                    },
                }),
            )
            .await?;
        if let Some(c) = done.get("ChallengeName").and_then(Value::as_str) {
            return Err(ApiError::Auth(format!(
                "Cognito asks for an unsupported '{c}' challenge (MFA or password change): \
                 log in once in the X-Sense app"
            )));
        }
        let r = &done["AuthenticationResult"];
        let access = str_field(r, "AccessToken")
            .ok_or_else(|| ApiError::Auth("Cognito: no AccessToken".into()))?;
        let ttl = r.get("ExpiresIn").and_then(Value::as_i64).unwrap_or(3600);
        Ok(Token {
            access,
            expires_at: now_unix() + ttl,
        })
    }

    async fn cognito(&self, region: &str, target: &str, body: Value) -> Result<Value> {
        let resp = self
            .http
            .post(format!("https://cognito-idp.{region}.amazonaws.com/"))
            .header("Content-Type", "application/x-amz-json-1.1")
            .header(
                "X-Amz-Target",
                format!("AWSCognitoIdentityProviderService.{target}"),
            )
            .body(body.to_string())
            .send()
            .await
            .map_err(|e| ApiError::Auth(format!("Cognito {target}: {}", e.without_url())))?;
        let status = resp.status();
        let v: Value = resp
            .json()
            .await
            .map_err(|e| ApiError::Auth(format!("Cognito {target}: {}", e.without_url())))?;
        if !status.is_success() {
            let kind = v.get("__type").and_then(Value::as_str).unwrap_or("error");
            let msg = v.get("message").and_then(Value::as_str).unwrap_or("");
            return Err(ApiError::Auth(format!("Cognito {target}: {kind} {msg}")));
        }
        Ok(v)
    }

    // -----------------------------------------------------------------------
    // AWS IoT shadows
    // -----------------------------------------------------------------------

    async fn aws_credentials(&self) -> Result<Credentials> {
        let mut guard = self.aws.lock().await;
        if let Some(a) = guard.as_ref()
            && now_unix() < a.expires_at - EXPIRY_MARGIN
        {
            return Ok(a.creds.clone());
        }
        let account = self.cfg.account().map_err(ApiError::Auth)?.to_owned();
        let d = self.call("101003", &[("userName", json!(account))]).await?;
        let field =
            |k: &str| str_field(&d, k).ok_or_else(|| other(format!("bizCode 101003: no {k}")));
        let creds = Credentials {
            access_key: field("accessKeyId")?,
            secret_key: field("secretAccessKey")?,
            session_token: field("sessionToken")?,
        };
        let expires_at = str_field(&d, "expiration")
            .and_then(|e| parse_datetime(&e))
            .unwrap_or_else(|| now_unix() + 30 * 60);
        *guard = Some(Aws {
            creds: creds.clone(),
            expires_at,
        });
        Ok(creds)
    }

    /// Named shadow document of `thing`, or `None` when it does not exist (404).
    pub async fn shadow(&self, house: &House, thing: &str, page: &str) -> Result<Option<Value>> {
        let mut retried = false;
        loop {
            let c = self.aws_credentials().await?;
            let host = format!("{}.x-sense-iot.com", house.mqtt_region);
            let path = format!("/things/{thing}/shadow");
            let amz_date = Utc::from_unix(now_unix()).amz_date();
            let content_type = "application/x-amz-json-1.0";
            let auth = sigv4::authorization(
                &c.access_key,
                &c.secret_key,
                &sigv4::Request {
                    method: "GET",
                    host: &host,
                    path: &path,
                    query: &[("name", page)],
                    headers: &[
                        ("Content-Type", content_type),
                        ("X-Amz-Security-Token", &c.session_token),
                    ],
                    payload: b"",
                    region: &house.mqtt_region,
                    service: "iotdata",
                    amz_date: &amz_date,
                },
            );
            let resp = self
                .http
                .get(format!("https://{host}{path}?name={page}"))
                .header("Content-Type", content_type)
                .header("X-Amz-Security-Token", &c.session_token)
                .header("X-Amz-Date", &amz_date)
                .header("Authorization", auth)
                .send()
                .await
                .map_err(|e| other(format!("shadow {page}: {}", e.without_url())))?;
            let status = resp.status();
            if status == StatusCode::NOT_FOUND {
                return Ok(None);
            }
            if matches!(status.as_u16(), 401 | 403) && !retried {
                // Credentials revoked or clock skew: fetch fresh ones once.
                *self.aws.lock().await = None;
                retried = true;
                continue;
            }
            let v: Value = resp
                .json()
                .await
                .map_err(|e| other(format!("shadow {page}: {}", e.without_url())))?;
            if !status.is_success() {
                let msg = v.get("message").and_then(Value::as_str).unwrap_or("");
                return Err(other(format!(
                    "shadow {thing}/{page}: HTTP {} {msg}",
                    status.as_u16()
                )));
            }
            return Ok(Some(v));
        }
    }

    /// `state.reported` of a station's main page (`2nd_mainpage`, or `mainpage` for older hubs).
    pub async fn station_state(&self, house: &House, st: &Station) -> Result<Option<Value>> {
        let thing = st.thing_name();
        let mut pages = vec!["2nd_mainpage", "mainpage"];
        if st.category == "SBS10" {
            pages.remove(0);
        }
        for page in pages {
            if let Some(doc) = self.shadow(house, &thing, page).await? {
                return Ok(doc.pointer("/state/reported").cloned());
            }
        }
        Ok(None)
    }

    // -----------------------------------------------------------------------
    // Discovery & history
    // -----------------------------------------------------------------------

    /// Houses, stations and devices of the account, discovered once and cached.
    pub async fn houses(&self) -> Result<&[House]> {
        self.houses
            .get_or_try_init(|| self.discover())
            .await
            .map(Vec::as_slice)
    }

    async fn discover(&self) -> Result<Vec<House>> {
        let list = self.call("102007", &[("utctimestamp", json!("0"))]).await?;
        let mut out = Vec::new();
        for h in list.as_array().into_iter().flatten() {
            let Some(id) = str_field(h, "houseId") else {
                continue;
            };
            if self.cfg.house_id.as_ref().is_some_and(|w| *w != id) {
                continue;
            }
            let params = [("houseId", json!(id)), ("utctimestamp", json!("0"))];
            // Room names are a nicety: don't fail discovery over them.
            let rooms = self
                .call("102008", &params)
                .await
                .map(|r| room_names(r.get("houseRooms").unwrap_or(&r)))
                .unwrap_or_default();
            let st = self.call("103007", &params).await?;
            out.push(House {
                name: str_field(h, "houseName").unwrap_or_else(|| id.clone()),
                mqtt_region: str_field(h, "mqttRegion")
                    .or_else(|| str_field(h, "houseRegion"))
                    .unwrap_or_default(),
                stations: parse_stations(&st, &rooms),
                id,
            });
        }
        if out.is_empty() {
            return Err(other(match &self.cfg.house_id {
                Some(id) => format!("house {id} not found on this account"),
                None => "no house on this account".into(),
            }));
        }
        Ok(out)
    }

    /// bizCode 104011: one page of a thermo-hygrometer's minute readings (what the app's
    /// charts use). `next_token` is `<from yyyyMMddHHmmss><cursor yyyyMMddHHmmss>` (UTC): the
    /// page holds the calendar month before the cursor, and the response's `nextToken`
    /// moves the cursor one month back.
    pub async fn device_history_page(
        &self,
        house: &House,
        st: &Station,
        dev: &Device,
        last_time: &str,
        next_token: &str,
    ) -> Result<Value> {
        // Parameter order matters for the mac: see HISTORY_PARAMS.
        let value = |k: &str| match k {
            "houseId" => house.id.clone(),
            "stationId" => st.id.clone(),
            "deviceId" => dev.id.clone(),
            "lastTime" => last_time.to_owned(),
            _ => next_token.to_owned(),
        };
        let p: Vec<(&str, Value)> = HISTORY_PARAMS
            .iter()
            .map(|k| (*k, json!(value(k))))
            .collect();
        self.call("104011", &p).await
    }

    /// Every reading of `dev` between `from` and `to` (Unix seconds), following the month
    /// pages. Returns the readings (sorted, deduplicated) and the number of pages fetched.
    pub async fn device_history(
        &self,
        house: &House,
        st: &Station,
        dev: &Device,
        from: i64,
        to: i64,
    ) -> Result<(Vec<Point>, usize)> {
        let lower = Utc::from_unix(from).compact();
        let upper = Utc::from_unix(to).compact();
        let mut token = format!("{lower}{upper}");
        let mut points = Vec::new();
        let mut pages = 0;
        while pages < MAX_HISTORY_PAGES {
            let d = self
                .device_history_page(house, st, dev, &upper, &token)
                .await?;
            pages += 1;
            if let Some(list) = d.get("dataList") {
                points.extend(parse_data_list(list));
            }
            let next = str_field(&d, "nextToken").unwrap_or_default();
            let cursor_done = next.len() == 28 && next[14..] <= lower[..];
            if next.is_empty() || next == token || cursor_done {
                break;
            }
            token = next;
        }
        points.retain(|p| p.t >= from && p.t <= to);
        Ok((normalise(points), pages))
    }

    /// `mac` of `params` with this account's client secret (reverse-engineering aid).
    pub async fn mac_of(&self, params: &[(&str, Value)]) -> Result<String> {
        let app = self.app_info().await?;
        Ok(compute_mac(params, &app.secret))
    }
}

/// Parameter order of bizCode 104011 used for the mac (confirmed against a captured app
/// request). The app's JSON order differs: the backend checks its own fixed order.
pub const HISTORY_PARAMS: [&str; 5] = ["houseId", "stationId", "deviceId", "lastTime", "nextToken"];
/// One page per calendar month, the cloud keeps about a year.
const MAX_HISTORY_PAGES: usize = 14;

/// Map an HTTP status + JSON envelope to `reData` or a typed error.
fn interpret(biz: &str, status: StatusCode, body: Value) -> Result<Value> {
    let code = |k: &str| {
        body.get(k).map(|c| match c {
            Value::String(s) => s.clone(),
            other => other.to_string(),
        })
    };
    let msg = body
        .get("reMsg")
        .or_else(|| body.get("message"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let err_code = code("errCode");
    if err_code
        .as_deref()
        .is_some_and(|c| ERR_SESSION.contains(&c))
        || status == StatusCode::UNAUTHORIZED
    {
        return Err(ApiError::Auth(format!("bizCode {biz}: session expired")));
    }
    if status.as_u16() >= 400 {
        return Err(other(format!(
            "bizCode {biz}: HTTP {} {msg}",
            status.as_u16()
        )));
    }
    match code("reCode").as_deref() {
        Some("200") => Ok(body.get("reData").cloned().unwrap_or(Value::Null)),
        None => Err(other(format!("bizCode {biz}: unexpected response"))),
        Some(rc) => Err(other(format!(
            "bizCode {biz}: reCode {rc}, errCode {}, {msg}",
            err_code.as_deref().unwrap_or("none")
        ))),
    }
}

/// `md5(concat(values) ‖ secret)`, over the parameters in request order.
/// Strings as-is, arrays of strings flattened, objects as compact JSON (python-xsense rules).
fn compute_mac(params: &[(&str, Value)], secret: &[u8]) -> String {
    let mut h = Md5::new();
    for (_, v) in params {
        match v {
            Value::String(s) => h.update(s.as_bytes()),
            Value::Array(items) if items.first().is_some_and(Value::is_string) => {
                for s in items.iter().filter_map(Value::as_str) {
                    h.update(s.as_bytes());
                }
            }
            other => h.update(other.to_string().as_bytes()),
        }
    }
    h.update(secret);
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

/// The client secret comes base64-encoded with 4 junk bytes in front and 1 at the end.
fn decode_client_secret(enc: &str) -> Result<Vec<u8>> {
    let raw = B64
        .decode(enc.trim())
        .map_err(|_| other("bizCode 101001: clientSecret is not base64"))?;
    if raw.len() < 6 {
        return Err(other("bizCode 101001: clientSecret too short"));
    }
    Ok(raw[4..raw.len() - 1].to_vec())
}

/// Room id → name, from whatever shape `houseRooms` has (array of objects or map).
fn room_names(v: &Value) -> Vec<(String, String)> {
    let named = |id: String, r: &Value| {
        let name = match r {
            Value::String(s) => Some(s.clone()),
            _ => str_field(r, "roomName").or_else(|| str_field(r, "name")),
        }?;
        Some((id, name))
    };
    match v {
        Value::Array(items) => items
            .iter()
            .filter_map(|r| named(str_field(r, "roomId")?, r))
            .collect(),
        Value::Object(m) => m
            .iter()
            .filter_map(|(k, r)| named(str_field(r, "roomId").unwrap_or_else(|| k.clone()), r))
            .collect(),
        _ => Vec::new(),
    }
}

fn parse_stations(v: &Value, rooms: &[(String, String)]) -> Vec<Station> {
    let room = |obj: &Value| {
        let id = str_field(obj, "roomId")?;
        Some(
            rooms
                .iter()
                .find(|(r, _)| *r == id)
                .map_or(id, |(_, n)| n.clone()),
        )
    };
    let list = v.get("stations").unwrap_or(v);
    list.as_array()
        .into_iter()
        .flatten()
        .filter_map(|s| {
            let devices = s
                .get("devices")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(|d| {
                    Some(Device {
                        id: str_field(d, "deviceId").unwrap_or_default(),
                        sn: str_field(d, "deviceSn")?,
                        name: str_field(d, "deviceName").unwrap_or_default(),
                        kind: str_field(d, "deviceType").unwrap_or_default(),
                        room: room(d).or_else(|| room(s)),
                    })
                })
                .collect();
            Some(Station {
                id: str_field(s, "stationId")?,
                name: str_field(s, "stationName").unwrap_or_default(),
                sn: str_field(s, "stationSn").unwrap_or_default(),
                category: str_field(s, "category").unwrap_or_default(),
                online: s.get("onLine").map(|o| match o {
                    Value::Bool(b) => *b,
                    Value::String(s) => s != "0",
                    Value::Number(n) => n.as_i64() != Some(0),
                    _ => true,
                }),
                devices,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mac_is_md5_of_values_and_secret() {
        let p = [
            ("houseId", json!("H1")),
            ("stationId", json!("S1")),
            ("lastTime", json!("")),
        ];
        // md5("H1S1" ‖ "secret")
        assert_eq!(compute_mac(&p, b"secret"), md5_hex(b"H1S1secret"));
        let arr = [("ids", json!(["a", "b"])), ("n", json!(3))];
        assert_eq!(compute_mac(&arr, b"k"), md5_hex(b"ab3k"));
    }

    fn md5_hex(b: &[u8]) -> String {
        Md5::digest(b).iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn md5_known_vector() {
        assert_eq!(md5_hex(b"abc"), "900150983cd24fb0d6963f7d28e17f72");
    }

    #[test]
    fn client_secret_is_unwrapped() {
        let enc = B64.encode(b"ABCDmy-client-secretZ");
        assert_eq!(decode_client_secret(&enc).unwrap(), b"my-client-secret");
        assert!(decode_client_secret("!!").is_err());
    }

    #[test]
    fn envelope_is_interpreted() {
        let ok = interpret(
            "1",
            StatusCode::OK,
            json!({"reCode": 200, "reData": {"a": 1}}),
        )
        .unwrap();
        assert_eq!(ok, json!({"a": 1}));
        let exp = interpret(
            "1",
            StatusCode::OK,
            json!({"reCode": 500, "errCode": "10000008"}),
        )
        .unwrap_err();
        assert!(matches!(exp, ApiError::Auth(_)));
        let biz = interpret(
            "1",
            StatusCode::OK,
            json!({"reCode": 400, "errCode": 123, "reMsg": "boom"}),
        )
        .unwrap_err();
        assert!(matches!(biz, ApiError::Other(m) if m.contains("boom") && m.contains("123")));
        assert!(interpret("1", StatusCode::OK, Value::Null).is_err());
    }

    #[test]
    fn stations_and_rooms_are_parsed() {
        let rooms = room_names(&json!([{"roomId": "r1", "roomName": "Salon"}]));
        assert_eq!(rooms, vec![("r1".to_owned(), "Salon".to_owned())]);
        assert_eq!(
            room_names(&json!({"r2": {"roomName": "Cave"}})),
            vec![("r2".to_owned(), "Cave".to_owned())]
        );
        let st = parse_stations(
            &json!({"stations": [{
                "stationId": "S1", "stationName": "Base", "stationSn": "123", "category": "SBS50",
                "onLine": 1,
                "devices": [
                    {"deviceId": "D1", "deviceSn": "AA", "deviceName": "Salon", "deviceType": "STH51", "roomId": "r1"},
                    {"deviceId": "D2", "deviceSn": "BB", "deviceName": "Fumée", "deviceType": "XS01-M"}
                ]
            }]}),
            &rooms,
        );
        assert_eq!(st.len(), 1);
        assert_eq!(st[0].thing_name(), "SBS50123");
        assert_eq!(st[0].online, Some(true));
        assert!(st[0].has_thermo());
        assert_eq!(st[0].devices[0].room.as_deref(), Some("Salon"));
        assert!(!st[0].devices[1].is_thermo());
    }

    #[test]
    fn thing_names_follow_python_xsense() {
        let mk = |c: &str| Station {
            id: "i".into(),
            name: "n".into(),
            sn: "42".into(),
            category: c.into(),
            online: None,
            devices: vec![],
        };
        assert_eq!(mk("SBS10").thing_name(), "42");
        assert_eq!(mk("SC07-WX").thing_name(), "SC07-WX-42");
        assert_eq!(mk("SBS50").thing_name(), "SBS5042");
    }
}
