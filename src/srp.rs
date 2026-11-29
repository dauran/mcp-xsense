//! Client side of AWS Cognito's `USER_SRP_AUTH` flow.
//!
//! Same maths and byte encodings as `amazon-cognito-identity-js`
//! (`AuthenticationHelper.js`) and `pycognito.aws_srp`: SRP-6a over the
//! RFC 3526 3072-bit group, SHA-256, `k = H(00‖N‖02)`, hex values padded with
//! a leading `00` when their first nibble is ≥ 8, and an HKDF-like derivation
//! with the "Caldera Derived Key" info string.

use std::sync::OnceLock;

use base64::{Engine, engine::general_purpose::STANDARD as B64};
use hmac::{Hmac, Mac};
use num_bigint::BigUint;
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;

const N_HEX: &str = concat!(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1",
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD",
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245",
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED",
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D",
    "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F",
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D",
    "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B",
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9",
    "DE2BCBF6955817183995497CEA956AE515D2261898FA0510",
    "15728E5A8AAAC42DAD33170D04507A33A85521ABDF1CBA64",
    "ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7",
    "ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6B",
    "F12FFA06D98A0864D87602733EC86A64521F2B18177B200C",
    "BBE117577A615D6C770988C0BAD946E208E24FA074E5AB31",
    "43DB5BFCE0FD108E4B82D120A93AD2CAFFFFFFFFFFFFFFFF",
);

struct Group {
    n: BigUint,
    g: BigUint,
    k: BigUint,
}

fn group() -> &'static Group {
    static G: OnceLock<Group> = OnceLock::new();
    G.get_or_init(|| {
        let n = BigUint::parse_bytes(N_HEX.as_bytes(), 16).expect("valid N");
        let k = from_hex(&hex_hash(&format!("00{N_HEX}02")));
        Group {
            n,
            g: BigUint::from(2u32),
            k,
        }
    })
}

/// One login attempt: holds the ephemeral secret `a`.
pub struct Srp {
    /// The part of the user pool id after the `_` (`eu-west-1_AbC` → `AbC`).
    pool_name: String,
    a: BigUint,
    big_a: BigUint,
}

impl Srp {
    /// New attempt with a random 1024-bit `a`.
    pub fn new(pool_id: &str) -> Result<Self, String> {
        let mut buf = [0u8; 128];
        random_bytes(&mut buf)?;
        Self::with_secret(pool_id, BigUint::from_bytes_be(&buf))
    }

    pub fn with_secret(pool_id: &str, a: BigUint) -> Result<Self, String> {
        let grp = group();
        let a = a % &grp.n;
        let big_a = grp.g.modpow(&a, &grp.n);
        if big_a == BigUint::ZERO {
            return Err("SRP: A is zero".into());
        }
        let pool_name = pool_id
            .split_once('_')
            .map(|(_, p)| p)
            .ok_or_else(|| format!("unexpected user pool id '{pool_id}'"))?
            .to_owned();
        Ok(Self {
            pool_name,
            a,
            big_a,
        })
    }

    /// `SRP_A` auth parameter.
    pub fn srp_a(&self) -> String {
        format!("{:x}", self.big_a)
    }

    /// `PASSWORD_CLAIM_SIGNATURE` for the `PASSWORD_VERIFIER` challenge.
    pub fn password_claim(
        &self,
        user_id_for_srp: &str,
        password: &str,
        salt_hex: &str,
        srp_b_hex: &str,
        secret_block_b64: &str,
        timestamp: &str,
    ) -> Result<String, String> {
        let grp = group();
        let big_b = BigUint::parse_bytes(srp_b_hex.as_bytes(), 16).ok_or("SRP: bad SRP_B")?;
        if &big_b % &grp.n == BigUint::ZERO {
            return Err("SRP: B mod N is zero".into());
        }
        let u = compute_u(&self.big_a, &big_b);
        if u == BigUint::ZERO {
            return Err("SRP: u is zero".into());
        }
        let x = compute_x(&self.pool_name, user_id_for_srp, password, salt_hex);
        // S = (B - k·g^x) ^ (a + u·x) mod N, with the subtraction kept positive.
        let kgx = (&grp.k * grp.g.modpow(&x, &grp.n)) % &grp.n;
        let base = ((&big_b % &grp.n) + &grp.n - kgx) % &grp.n;
        let s = base.modpow(&(&self.a + &u * &x), &grp.n);
        let key = derive_key(&s, &u);

        let block = B64
            .decode(secret_block_b64)
            .map_err(|_| "SRP: SECRET_BLOCK is not base64")?;
        Ok(sign(
            &key,
            &self.pool_name,
            user_id_for_srp,
            &block,
            timestamp,
        ))
    }
}

/// `SECRET_HASH` = base64(HMAC-SHA256(client_secret, username ‖ client_id)).
pub fn secret_hash(client_secret: &[u8], username: &str, client_id: &str) -> String {
    let mut mac = HmacSha256::new_from_slice(client_secret).expect("any key size");
    mac.update(username.as_bytes());
    mac.update(client_id.as_bytes());
    B64.encode(mac.finalize().into_bytes())
}

fn compute_u(big_a: &BigUint, big_b: &BigUint) -> BigUint {
    from_hex(&hex_hash(&format!("{}{}", pad_hex(big_a), pad_hex(big_b))))
}

fn compute_x(pool_name: &str, user: &str, password: &str, salt_hex: &str) -> BigUint {
    let up = sha256_hex(format!("{pool_name}{user}:{password}").as_bytes());
    from_hex(&hex_hash(&format!("{}{up}", pad_hex_str(salt_hex))))
}

fn derive_key(s: &BigUint, u: &BigUint) -> [u8; 16] {
    let ikm = hex_bytes(&pad_hex(s));
    let salt = hex_bytes(&pad_hex(u));
    let mut prk = HmacSha256::new_from_slice(&salt).expect("any key size");
    prk.update(&ikm);
    let prk = prk.finalize().into_bytes();
    let mut okm = HmacSha256::new_from_slice(&prk).expect("any key size");
    okm.update(b"Caldera Derived Key\x01");
    let okm = okm.finalize().into_bytes();
    let mut key = [0u8; 16];
    key.copy_from_slice(&okm[..16]);
    key
}

fn sign(key: &[u8], pool_name: &str, user: &str, block: &[u8], timestamp: &str) -> String {
    let mut mac = HmacSha256::new_from_slice(key).expect("any key size");
    mac.update(pool_name.as_bytes());
    mac.update(user.as_bytes());
    mac.update(block);
    mac.update(timestamp.as_bytes());
    B64.encode(mac.finalize().into_bytes())
}

fn pad_hex(n: &BigUint) -> String {
    pad_hex_str(&format!("{n:x}"))
}

/// Even length, and a leading `00` when the first nibble has its high bit set
/// (so the value reads as positive, like Java's `BigInteger.toByteArray`).
fn pad_hex_str(h: &str) -> String {
    if h.len() % 2 == 1 {
        format!("0{h}")
    } else if h.starts_with([
        '8', '9', 'a', 'b', 'c', 'd', 'e', 'f', 'A', 'B', 'C', 'D', 'E', 'F',
    ]) {
        format!("00{h}")
    } else {
        h.to_owned()
    }
}

fn hex_hash(h: &str) -> String {
    sha256_hex(&hex_bytes(h))
}

fn sha256_hex(data: &[u8]) -> String {
    Sha256::digest(data)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn from_hex(h: &str) -> BigUint {
    BigUint::parse_bytes(h.as_bytes(), 16).unwrap_or_default()
}

/// Decode an even-length hex string (callers pad first).
fn hex_bytes(h: &str) -> Vec<u8> {
    h.as_bytes()
        .chunks(2)
        .map(|c| {
            let s = std::str::from_utf8(c).unwrap_or("00");
            u8::from_str_radix(s, 16).unwrap_or(0)
        })
        .collect()
}

fn random_bytes(buf: &mut [u8]) -> Result<(), String> {
    use std::io::Read;
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(buf))
        .map_err(|e| format!("cannot read /dev/urandom: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn group_constants() {
        let g = group();
        assert_eq!(g.n.bits(), 3072);
        // k = H(00 ‖ N ‖ 02): a 256-bit value.
        assert!(g.k.bits() <= 256 && g.k.bits() > 200);
    }

    #[test]
    fn hex_padding_matches_cognito() {
        assert_eq!(pad_hex_str("abc"), "0abc");
        assert_eq!(pad_hex_str("8f"), "008f");
        assert_eq!(pad_hex_str("7f"), "7f");
        assert_eq!(pad_hex(&BigUint::from(0x0fffu32)), "0fff");
    }

    #[test]
    fn secret_hash_is_hmac_sha256() {
        // RFC 4231 test case 2: key "Jefe", data "what do ya want for nothing?".
        let h = secret_hash(b"Jefe", "what do ya want ", "for nothing?");
        assert_eq!(h, "W9zBRr9gdU5qBCQmCJV1x1oAPwidJzmDnexYuWTsOEM=");
    }

    /// Play the server's part of SRP-6a and check both sides derive the same
    /// key, hence the same password-claim signature.
    #[test]
    fn client_and_simulated_server_agree() {
        let grp = group();
        let pool = "eu-west-1_TestPool";
        let (user, pass, salt) = ("0f2b3c4d-1111-2222", "Secr3t!pw", "9b3a0f1e2d");

        // Registration: verifier v = g^x.
        let x = compute_x("TestPool", user, pass, salt);
        let v = grp.g.modpow(&x, &grp.n);

        // Server ephemeral: B = k·v + g^b.
        let b = from_hex(&"5c".repeat(64));
        let big_b = (&grp.k * &v + grp.g.modpow(&b, &grp.n)) % &grp.n;

        let client = Srp::with_secret(pool, from_hex(&"1f".repeat(64))).unwrap();
        let block = B64.encode(b"opaque-secret-block");
        let ts = "Sun Nov 29 17:05:09 UTC 2026";
        let claim = client
            .password_claim(user, pass, salt, &format!("{big_b:x}"), &block, ts)
            .unwrap();

        // Server: S = (A · v^u)^b.
        let u = compute_u(&client.big_a, &big_b);
        let s = ((&client.big_a * v.modpow(&u, &grp.n)) % &grp.n).modpow(&b, &grp.n);
        let expected = sign(
            &derive_key(&s, &u),
            "TestPool",
            user,
            b"opaque-secret-block",
            ts,
        );
        assert_eq!(claim, expected);

        // A wrong password must not verify.
        let bad = client
            .password_claim(user, "nope", salt, &format!("{big_b:x}"), &block, ts)
            .unwrap();
        assert_ne!(bad, expected);
    }
}
