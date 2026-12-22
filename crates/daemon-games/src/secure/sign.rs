use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

pub const MAC_HEADER: &str = "x-imperium-mac";
pub const SCHEME: &str = "Imperium-1";
pub const PAIR_SCHEME: &str = "Imperium-Pair";
pub const TAKEOVER_SCHEME: &str = "Imperium-Takeover";

fn keyed(key: &str, parts: &[&str]) -> Hmac<Sha256> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key.as_bytes()).expect("hmac takes any key");
    mac.update(parts.join("\n").as_bytes());
    mac
}

fn mac(key: &str, parts: &[&str]) -> String {
    hex::encode(keyed(key, parts).finalize().into_bytes())
}

fn fits(key: &str, parts: &[&str], given: &str) -> bool {
    hex::decode(given).is_ok_and(|given| keyed(key, parts).verify_slice(&given).is_ok())
}

pub fn sha256(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

pub fn nonce() -> String {
    hex::encode(rand::random::<[u8; 32]>())
}

pub fn good_nonce(nonce: &str) -> bool {
    nonce.len() == 64 && nonce.bytes().all(|b| b.is_ascii_hexdigit())
}

pub fn identity(key: &str, nonce: &str, fingerprint: &str) -> String {
    mac(key, &["imperium identity v1", nonce, fingerprint])
}

pub struct Call<'a> {
    pub node: &'a str,
    pub at: i64,
    pub nonce: &'a str,
    pub method: &'a str,
    pub path: &'a str,
    pub body: &'a [u8],
}

pub fn call(key: &str, call: &Call<'_>) -> String {
    let (at, body) = (call.at.to_string(), sha256(call.body));
    let path = call.path.strip_prefix("/api").unwrap_or(call.path);
    let mac = mac(
        key,
        &[
            "imperium call v1",
            call.node,
            &at,
            call.nonce,
            call.method,
            path,
            &body,
        ],
    );
    format!("{SCHEME} {}.{at}.{}.{mac}", call.node, call.nonce)
}

pub fn answer_fits(key: &str, nonce: &str, status: u16, body: &[u8], given: &str) -> bool {
    let (status, body) = (status.to_string(), sha256(body));
    fits(key, &["imperium answer v1", nonce, &status, &body], given)
}

#[cfg(test)]
pub fn answer(key: &str, nonce: &str, status: u16, body: &[u8]) -> String {
    let (status, body) = (status.to_string(), sha256(body));
    mac(key, &["imperium answer v1", nonce, &status, &body])
}

pub fn pairing(token: &str, body: &[u8]) -> String {
    let mac = mac(token, &["imperium pair v1", &sha256(body)]);
    format!("{PAIR_SCHEME} {}.{mac}", sha256(token.as_bytes()))
}

pub fn paired_fits(token: &str, nonce: &str, body: &[u8], given: &str) -> bool {
    fits(token, &["imperium paired v1", nonce, &sha256(body)], given)
}

#[cfg(test)]
pub fn paired(token: &str, nonce: &str, body: &[u8]) -> String {
    mac(token, &["imperium paired v1", nonce, &sha256(body)])
}

pub fn takeover(token: &str, at: i64, nonce: &str, path: &str, body: &[u8]) -> String {
    let (at, id, body) = (at.to_string(), sha256(token.as_bytes()), sha256(body));
    let path = path.strip_prefix("/api").unwrap_or(path);
    let mac = mac(
        token,
        &["imperium takeover v1", &at, nonce, "POST", path, &body],
    );
    format!("{TAKEOVER_SCHEME} {id}.{at}.{nonce}.{mac}")
}

pub fn takeover_answer_fits(
    token: &str,
    nonce: &str,
    status: u16,
    body: &[u8],
    given: &str,
) -> bool {
    let (status, body) = (status.to_string(), sha256(body));
    let parts = ["imperium takeover answer v1", nonce, &status, &body];
    fits(token, &parts, given)
}

pub fn takeover_answer(token: &str, nonce: &str, status: u16, body: &[u8]) -> String {
    let (status, body) = (status.to_string(), sha256(body));
    mac(
        token,
        &["imperium takeover answer v1", nonce, &status, &body],
    )
}

pub fn node_key(token: &str, ours: &str, theirs: &str) -> String {
    mac(token, &["imperium node key v1", ours, theirs])
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "a-node-key-that-is-long-enough-1234567890";

    fn nonce(byte: &str) -> String {
        byte.repeat(32)
    }

    #[test]
    fn the_panel_works_these_out_the_same_way() {
        let (ab, cd, ef) = (nonce("ab"), nonce("cd"), nonce("ef"));
        let token = "imp2_a-token-from-the-panel";
        assert_eq!(
            identity(KEY, &ab, &ef),
            "88e89775887759144d213a03ac3a1c6cfa7cb342380159a8cb6d4be8826e7fb7"
        );
        let sent = call(
            KEY,
            &Call {
                node: "6d3c1f0e-8a4b-4c55-9f61-2b9e6f0f7a11",
                at: 1_766_330_000_000,
                nonce: &ab,
                method: "POST",
                path: "/api/daemon/state",
                body: br#"{"full":true}"#,
            },
        );
        assert_eq!(
            sent,
            format!(
                "Imperium-1 6d3c1f0e-8a4b-4c55-9f61-2b9e6f0f7a11.1766330000000.{ab}.65806316d7a17f246f902e851b862785cafe1c3c3ba43a60998cc26bfb682a2d"
            )
        );
        let ok = br#"{"ok":true}"#;
        assert!(answer_fits(
            KEY,
            &ab,
            200,
            ok,
            "fa252c5e4b8c7c42b771407f30c00f367a9b98b441d39f867f7740bce6bc8742"
        ));
        assert_eq!(
            pairing(token, br#"{"nonce":"x"}"#),
            "Imperium-Pair c64896431b5b12707d733871ad2c7b5d110af086773e582c376df17ee9989139.735925ca2849c880ccec14392c01263d9ad3d6dcb59cb921d0293540114fd3e6"
        );
        assert!(paired_fits(
            token,
            &ab,
            ok,
            "d29fefd82e26137c02e8de02ca8eb7e58fd02fd6ff1f914d95f8a228635e3a05"
        ));
        assert_eq!(
            node_key(token, &ab, &cd),
            "12f513442985166d020be44dc2f9fc0efe8934adbbb9372319c2ccc060197c9e"
        );
    }

    #[test]
    fn a_takeover_is_signed_the_way_the_panel_checks_it() {
        let (token, ab) = ("imp2_a-token-from-the-panel", nonce("ab"));
        let path = "/api/import/takeover/plan";
        let sent = takeover(token, 1_766_330_000_000, &ab, path, b"{}");
        assert_eq!(
            sent,
            "Imperium-Takeover c64896431b5b12707d733871ad2c7b5d110af086773e582c376df17ee9989139.1766330000000.abababababababababababababababababababababababababababababababab.08b4857a281caf19a42deb21c1a6f5f8f8aa068a4f7072db397b5db11766c9be"
        );
        let given = takeover_answer(token, &ab, 200, b"{}");
        assert_eq!(
            given,
            "406115b0b17a22d80706746aa53b233a74d83b6bee88be44ecad20d9bea9e1d2"
        );
        assert!(takeover_answer_fits(token, &ab, 200, b"{}", &given));
        assert!(!takeover_answer_fits(token, &ab, 201, b"{}", &given));
        assert!(!answer_fits(token, &ab, 200, b"{}", &given));
    }

    #[test]
    fn an_answer_only_fits_its_own_call_status_and_body() {
        let given = answer(KEY, &nonce("ab"), 200, b"{}");
        assert!(answer_fits(KEY, &nonce("ab"), 200, b"{}", &given));
        assert!(!answer_fits(KEY, &nonce("ac"), 200, b"{}", &given));
        assert!(!answer_fits(KEY, &nonce("ab"), 403, b"{}", &given));
        assert!(!answer_fits(KEY, &nonce("ab"), 200, b"{ }", &given));
        assert!(!answer_fits(
            "another key",
            &nonce("ab"),
            200,
            b"{}",
            &given
        ));
        for wrong in ["", "zz", &given[..62]] {
            assert!(!answer_fits(KEY, &nonce("ab"), 200, b"{}", wrong));
        }
    }

    #[test]
    fn nonces_are_random_and_checked() {
        let (a, b) = (super::nonce(), super::nonce());
        assert!(good_nonce(&a) && good_nonce(&b) && a != b);
        assert!(!good_nonce("abc"));
        assert!(!good_nonce(&"g".repeat(64)));
    }

    #[test]
    fn neither_the_key_nor_the_token_is_in_what_is_sent() {
        let nonce = nonce("ab");
        let sent = call(
            KEY,
            &Call {
                node: "n",
                at: 1,
                nonce: &nonce,
                method: "POST",
                path: "/api/daemon/state",
                body: b"{}",
            },
        );
        assert!(sent.starts_with("Imperium-1 n.1."));
        assert!(!sent.contains(KEY));
        assert!(!pairing("imp2_secret", b"{}").contains("secret"));
    }
}
