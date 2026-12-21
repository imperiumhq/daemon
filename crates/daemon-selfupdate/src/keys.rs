use ed25519_dalek::VerifyingKey;

#[cfg(all(feature = "test-keys", not(debug_assertions)))]
compile_error!("test-keys is for debug builds: a release only trusts the keys in this file");

#[cfg(not(feature = "test-keys"))]
#[used]
static TRUSTED: &str =
    "IMPERIUM-RELEASE-KEYS[66a87f258d53360020ffe74be3f82be975d3972de4c016c816fd5e0a9e37ee9a]";

#[cfg(feature = "test-keys")]
#[used]
static TRUSTED: &str = concat!(
    "IMPERIUM-RELEASE-KEYS[",
    env!("IMPERIUM_TEST_RELEASE_KEY"),
    "]"
);

#[cfg(not(feature = "test-keys"))]
pub const INDEX_URL: &str =
    "https://github.com/imperiumhq/daemon/releases/download/release-index/index.json";

#[cfg(feature = "test-keys")]
pub const INDEX_URL: &str = env!("IMPERIUM_TEST_INDEX_URL");

pub fn marker() -> &'static str {
    std::hint::black_box(TRUSTED)
}

pub fn parse(marker: &str) -> Vec<VerifyingKey> {
    marker
        .split_once('[')
        .and_then(|(_, rest)| rest.strip_suffix(']'))
        .unwrap_or_default()
        .split(',')
        .filter_map(|hex_key| {
            let bytes: [u8; 32] = hex::decode(hex_key).ok()?.try_into().ok()?;
            VerifyingKey::from_bytes(&bytes).ok()
        })
        .collect()
}

pub fn trusted() -> Vec<VerifyingKey> {
    parse(marker())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_key_in_the_source_is_usable() {
        let inside = marker().split_once('[').unwrap().1;
        assert_eq!(trusted().len(), inside.split(',').count());
        assert!(!trusted().is_empty());
    }

    #[test]
    fn a_second_key_can_be_added_for_rotation() {
        let a = "66a87f258d53360020ffe74be3f82be975d3972de4c016c816fd5e0a9e37ee9a";
        let b = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
        let keys = parse(&format!("KEYS[{a},{b}]"));
        assert_eq!(keys.len(), 2);
        assert_eq!(hex::encode(keys[1].to_bytes()), b);
        assert!(parse("KEYS[]").is_empty());
        assert!(parse("KEYS[nothex]").is_empty());
    }
}
