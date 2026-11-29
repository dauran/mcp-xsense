# X-Sense Home Security cloud API (reverse-engineered)

There is no public documentation. These notes come from [python-xsense](https://github.com/theosnel/python-xsense) (v0.0.17, used by the Home Assistant community integration) and its `docs/protocol.rst`. The backend is the one the X-Sense Home Security mobile app talks to. It can change without notice.

✅ = called and checked on a real installation (SBS50 base + 4 × STH51, EU account, 2026-11-29). 🔍 = taken from python-xsense, not yet exercised by this server.

## Three layers

| Layer | Endpoint | Used for |
|---|---|---|
| Business API | `POST https://api.x-sense-iot.com/app` | houses, stations, devices, history |
| AWS Cognito | `POST https://cognito-idp.{cgtRegion}.amazonaws.com/` | login (`USER_SRP_AUTH`) → access token |
| AWS IoT shadows | `GET https://{mqttRegion}.x-sense-iot.com/things/{thing}/shadow?name={page}` | live device state |

## Business API ✅

Every call is a `POST /app` with a JSON body: the call's parameters, then five fixed fields.

```json
{
  "houseId": "…", "stationId": "…", "lastTime": "",
  "clientType": "1",
  "mac": "<md5>",
  "appVersion": "v1.22.0_20240914.1",
  "bizCode": "104020",
  "appCode": "1220"
}
```

- `clientType`: `1` = iOS, `2` = Android.
- `appVersion` / `appCode`: python-xsense still sends v1.22.0 / `1220` and it works. Overridable with `XSENSE_APP_VERSION` / `XSENSE_APP_CODE` if the backend starts rejecting old versions.
- **`mac`**: `md5(concat(values of the call's parameters, in body order) ‖ client_secret)`, hex. Strings are taken as-is, arrays of strings are flattened, objects are compact JSON. **Order matters**, so params are kept as an ordered list and serde_json runs with `preserve_order`. Unauthenticated calls send the literal `"abcdefg"`.
- Auth header: `Authorization: <Cognito access token>`. No `Bearer` prefix.
- Envelope: `{"reCode": 200, "reData": …}` on success. Otherwise `reCode` ≠ 200 with `errCode` and `reMsg`. `errCode` `10000008` / `10000020` = session expired → log in again.

### Codes used here

| | bizCode | Auth | Params (in order) | Returns |
|---|---|---|---|---|
| ✅ | 101001 | no | none | `clientId`, `clientSecret`, `cgtRegion`, `userPoolId` (the Cognito app client) |
| ✅ | 101003 | yes | `userName` (e-mail) | `accessKeyId`, `secretAccessKey`, `sessionToken`, `expiration` (`%Y-%m-%d %H:%M:%S%z`): temporary AWS credentials for IoT |
| ✅ | 102007 | yes | `utctimestamp: "0"` | houses: `houseId`, `houseName`, `houseRegion`, `mqttRegion`, `mqttServer`, `loraBand` |
| ✅ | 102008 | yes | `houseId`, `utctimestamp` | `houseRooms`, `roomSort` |
| ✅ | 103007 | yes | `houseId`, `utctimestamp` | `stations[]`: `stationId`, `stationName`, `stationSn`, `category` (model, e.g. `SBS50`), `onLine`, `safeMode`, `devices[]` (`deviceId`, `deviceName`, `deviceSn`, `deviceType`, `roomId`), `deviceSort` |
| 🔍 | **104020** | yes | `houseId`, `stationId`, `lastTime` (**mandatory**), `nextToken`? | **temperature / humidity chart history**: `dataList[]`, `lastTime`, `nextToken` |

`clientSecret` is base64. The real secret is the decoded bytes **minus the first 4 and the last byte**.

### Other known codes (not used yet) 🔍

| bizCode | What | Params |
|---|---|---|
| 104001 | daily event history of a house | `houseId`, `dayTime` (`yyyyMMdd`), `timeZone`, `nextToken`? |
| 104006 | monthly event counts | `houseId`, `hisMonth` (`yyyyMM`), `timeZone` |
| 104007 | station / device daily events | `houseId`, `stationId`, `deviceId`?, `dayTime`, `timeZone`, `nextToken`? |
| 104008 | station / device monthly counts | `houseId`, `stationId`, `deviceId`, `hisMonth`, `timeZone` |
| 104009 / 104014 | CO ppm history days (device / station) | `stationId`, `deviceId` (104009), `timeZone` |
| 104010 / 104015 | CO ppm readings of a day | `houseId`, `stationId`, `deviceId`?, `dayTime`, `timeZone` |
| 107002 | user profile | none |
| 505001 | security dispatch history | `serverId`, `nextToken`? |

### 104020: open questions

✅ An empty `lastTime` is rejected: `reCode 500, errCode 10401304, "lastTime cannot be empty !"`. ✅ It is parsed as a number: `yyyy-MM-dd HH:mm:ss` makes the backend answer HTTP 502, while every numeric encoding of "now" (epoch s, epoch ms, `yyyyMMddHHmmss`, `yyyyMMdd`) returns `{"lastTime": <echo>, "nextToken": "", "dataList": {}}`. `dataList` is an **object**, not an array. Past values (`0`, epoch ms/s and `yyyyMMddHHmmss` from 1 h to 7 days ago) also return an empty object when `stationId` is the SBS50 base: the identifiers, not the cursor, are probably wrong (the call may want the thermometer itself). `mcp-xsense --history` (no value) tries the plausible encodings of "now" and summarises each answer.

The response format of `dataList` is **not documented anywhere**, and no open-source client uses it yet. To check on a real account (`mcp-xsense --check` prints a raw page):

- the shape of a `dataList` item (per device? `{t, b, c}` tuples? already aggregated?);
- what `lastTime` means: a cursor going back in time, or "everything after"? Is it a timestamp or `yyyyMMddHHmmss`?
- sampling interval and how far back the cloud keeps data;
- whether `stationId` must be the SBS50 base or can be a device.

Experiments: `mcp-xsense --call 104020 houseId=… stationId=… lastTime=` (ids from `--call 102007 utctimestamp=0` and `--call 103007 houseId=… utctimestamp=0`).

The app also offers a CSV export by e-mail (date range, or scheduled daily / weekly / monthly), which is a fallback if 104020 turns out to be too limited.

## Cognito login ✅

Standard `USER_SRP_AUTH` with an app client secret:

1. `InitiateAuth` (`X-Amz-Target: AWSCognitoIdentityProviderService.InitiateAuth`, `Content-Type: application/x-amz-json-1.1`) with `USERNAME`, `SRP_A`, `SECRET_HASH = base64(HMAC-SHA256(secret, username ‖ clientId))`.
2. Challenge `PASSWORD_VERIFIER` → `RespondToAuthChallenge` with `TIMESTAMP` (`Sun Nov 29 17:05:09 UTC 2026`, day not zero-padded), `USERNAME` (the challenge's `USERNAME`, a UUID), `PASSWORD_CLAIM_SECRET_BLOCK`, `PASSWORD_CLAIM_SIGNATURE`, and `SECRET_HASH` recomputed with that UUID.
3. `AuthenticationResult.AccessToken` (≈ 1 h, `ExpiresIn`).

The maths (`srp.rs`) follow `amazon-cognito-identity-js`: RFC 3526 3072-bit group, `g = 2`, `k = H(00‖N‖02)`, hex values padded with `00` when the first nibble is ≥ 8, key = first 16 bytes of `HMAC(HMAC(pad(u), pad(S)), "Caldera Derived Key\x01")`.

This server does a full SRP login again when the token expires instead of using `REFRESH_TOKEN_AUTH`: python-xsense sends the raw client secret as `SECRET_HASH` for refresh, which looks wrong and is unverified.

**Logging in can sign the mobile app out.** Use a secondary X-Sense account and share the devices with it from the main account.

## IoT shadows ✅

- Thing name: `{category}{stationSn}` (e.g. `SBS50` + serial). `SBS10`: serial only. `XC04-WX` / `SC07-WX`: `{category}-{sn}`.
- Station state: page `2nd_mainpage` (404 → `mainpage`). ✅ on an SBS50. Device readings are in `state.reported.devs[<deviceSn>]`, sometimes with a nested `status` object.
- Station info: `info_{sn}` or `2nd_info_{sn}`. Alarm mode: `2nd_safemode`.
- SigV4 with service `iotdata`, region = `mqttRegion`. Signed headers: `content-type` (`application/x-amz-json-1.0`), `host`, `x-amz-date`, `x-amz-security-token`.

### Thermo-hygrometer keys (STH51, STH0A, STH0B)

| Key | Meaning |
|---|---|
| `a` | alarm status (`"1"` = alarming) |
| `b` | temperature |
| `c` | relative humidity (%) |
| `d` | temperature unit (`"1"` with °C values) |
| `e` / `f` | temperature / humidity alarm ranges |
| `g` | alarm enabled |
| `h` | continued alarm |
| `t` | time of the reading, **UTC** `yyyyMMddHHmmss` ✅ (refreshed every few minutes) |
| `batInfo` | battery level, `"0"`–`"3"` (scale not confirmed: two working sensors report `0`) |
| `rfLevel` | radio level, `"0"`–`"3"` |
| `online` | `"1"` / `"0"` |

## Local MQTT (alternative)

Since app 1.34 / SBS50 firmware 1.7.x, "Connect to Home Assistant" makes the SBS50 publish to a local MQTT broker. Community reports say thermo-hygrometers only expose battery and RF level that way so far, not temperature / humidity. It also brings no history.
