use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use base64::Engine;
use clap::{Parser, Subcommand};
use daemon_selfupdate::index::{self, Binary, MAX_NOTES};
use daemon_selfupdate::verify::{binary_message, verify_with};
use daemon_selfupdate::{keys, Candidate, Index, Release};
use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};

#[derive(Parser)]
#[command(name = "imperium-release")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    Keygen {
        #[arg(long)]
        out: PathBuf,
    },
    Check {
        #[arg(required = true)]
        files: Vec<PathBuf>,
    },
    Show {
        #[arg(long)]
        previous: PathBuf,
    },
    Withdraw {
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        previous: PathBuf,
        #[arg(long)]
        version: String,
        #[arg(long)]
        why: String,
    },
    Pubkey {
        #[arg(long)]
        key: PathBuf,
    },
    Manifest {
        #[arg(long)]
        version: String,
        #[arg(long, default_value = "stable")]
        channel: String,
        #[arg(long)]
        min_from: Option<String>,
        #[arg(long)]
        url: String,
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        notes_url: Option<String>,
    },
    Index {
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        previous: Option<PathBuf>,
        #[arg(long)]
        version: String,
        #[arg(long)]
        min_from: Option<String>,
        #[arg(long, default_value_t = 1)]
        layout: u32,
        #[arg(long)]
        notes_file: Option<PathBuf>,
        #[arg(long = "image", value_parser = pair)]
        images: Vec<(String, String)>,
        #[arg(long)]
        daemon_dir: PathBuf,
        #[arg(long)]
        daemon_url: String,
    },
}

const MARKER: &[u8] = b"IMPERIUM-RELEASE-KEYS[";

fn check_binary(name: &str, bytes: &[u8]) -> anyhow::Result<()> {
    anyhow::ensure!(
        bytes.len() > 64 && bytes.starts_with(b"\x7fELF\x02"),
        "{name} is not a 64-bit Linux program"
    );
    let machine = u16::from_le_bytes([bytes[18], bytes[19]]);
    let want = match name {
        n if n.ends_with("-linux-amd64") => 0x3e,
        n if n.ends_with("-linux-arm64") => 0xb7,
        _ => anyhow::bail!("{name} does not say which machine it is for"),
    };
    anyhow::ensure!(
        machine == want,
        "{name} is built for another kind of machine"
    );

    let mut found = bytes
        .windows(MARKER.len())
        .enumerate()
        .filter(|(_, w)| *w == MARKER)
        .map(|(at, _)| at);
    let trusted = keys::marker().as_bytes();
    let first = found
        .next()
        .ok_or_else(|| anyhow::anyhow!("{name} does not say which release keys it trusts"))?;
    anyhow::ensure!(
        found.next().is_none() && bytes[first..].starts_with(trusted),
        "{name} trusts other release keys than the ones in the source"
    );
    Ok(())
}

fn check_file(path: &Path) -> anyhow::Result<Vec<u8>> {
    let bytes = std::fs::read(path)?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default();
    check_binary(name, &bytes)?;
    Ok(bytes)
}

fn signing_key(path: &Path) -> anyhow::Result<SigningKey> {
    let key = load_key(path)?;
    anyhow::ensure!(
        keys::trusted().contains(&key.verifying_key()),
        "this signing key is not one the source trusts, so nothing would accept its signatures"
    );
    Ok(key)
}

fn previous_index(path: &Path) -> anyhow::Result<Index> {
    Ok(index::open(&keys::trusted(), &std::fs::read(path)?)?)
}

fn now() -> anyhow::Result<i64> {
    Ok(std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs() as i64)
}

fn publish(key: &SigningKey, mut all: Index) -> anyhow::Result<()> {
    all.releases.truncate(50);
    all.issued_at = now()?.max(all.issued_at + 1);
    println!("{}", index::seal(key, &all)?);
    Ok(())
}

fn pair(text: &str) -> Result<(String, String), String> {
    text.split_once('=')
        .map(|(name, digest)| (name.to_string(), digest.to_string()))
        .ok_or_else(|| "use NAME=sha256:DIGEST".to_string())
}

fn daemon_binaries(
    key: &SigningKey,
    dir: &Path,
    base: &str,
    version: &str,
) -> anyhow::Result<BTreeMap<String, Binary>> {
    let mut out = BTreeMap::new();
    for arch in ["amd64", "arm64"] {
        let name = format!("imperiumd-v{version}-linux-{arch}");
        let manifest: Candidate =
            serde_json::from_slice(&std::fs::read(dir.join(format!("manifest-{arch}.json")))?)?;
        anyhow::ensure!(
            manifest.version.trim_start_matches('v') == version,
            "manifest-{arch}.json is for {}, not {version}",
            manifest.version
        );
        verify_with(
            &[key.verifying_key()],
            &std::fs::read(dir.join(&name))?,
            &manifest.sha256,
            &manifest.signature,
        )?;
        out.insert(
            format!("linux-{arch}"),
            Binary {
                url: format!("{}/{name}", base.trim_end_matches('/')),
                sha256: manifest.sha256,
                signature: manifest.signature,
            },
        );
    }
    Ok(out)
}

fn notes(path: Option<&PathBuf>) -> anyhow::Result<String> {
    let Some(path) = path else {
        return Ok(String::new());
    };
    Ok(std::fs::read_to_string(path)?
        .trim()
        .chars()
        .take(MAX_NOTES)
        .collect())
}

fn load_key(path: &Path) -> anyhow::Result<SigningKey> {
    let hex_key = std::fs::read_to_string(path)?;
    let bytes: [u8; 32] = hex::decode(hex_key.trim())?
        .try_into()
        .map_err(|_| anyhow::anyhow!("key file must hold 32 hex-encoded bytes"))?;
    Ok(SigningKey::from_bytes(&bytes))
}

fn main() -> anyhow::Result<()> {
    match Cli::parse().command {
        Command::Keygen { out } => {
            let key = SigningKey::generate(&mut rand::rngs::OsRng);
            std::fs::write(&out, hex::encode(key.to_bytes()))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&out, std::fs::Permissions::from_mode(0o600))?;
            }
            println!(
                "private key written to {} (keep it in CI secrets, never in the repo)",
                out.display()
            );
            println!(
                "public key, for crates/daemon-selfupdate/src/keys.rs: {}",
                hex::encode(key.verifying_key().to_bytes())
            );
        }
        Command::Pubkey { key } => println!(
            "{}",
            hex::encode(load_key(&key)?.verifying_key().to_bytes())
        ),
        Command::Check { files } => {
            for file in files {
                check_file(&file)?;
                println!("{}: ok", file.display());
            }
        }
        Command::Show { previous } => {
            let all = previous_index(&previous)?;
            println!("issued {}", all.issued_at);
            for r in &all.releases {
                match &r.withdrawn {
                    Some(why) => println!("{} withdrawn: {why}", r.version),
                    None => println!("{}", r.version),
                }
            }
        }
        Command::Withdraw {
            key,
            previous,
            version,
            why,
        } => {
            let key = signing_key(&key)?;
            let mut all = previous_index(&previous)?;
            anyhow::ensure!(!why.trim().is_empty(), "say why {version} is withdrawn");
            all.withdraw(&version, &why)?;
            publish(&key, all)?;
        }
        Command::Manifest {
            version,
            channel,
            min_from,
            url,
            file,
            key,
            notes_url,
        } => {
            let bytes = check_file(&file)?;
            let signature = signing_key(&key)?.sign(&binary_message(&bytes));
            let manifest = serde_json::json!({
                "version": version,
                "channel": channel,
                "min_from": min_from,
                "url": url,
                "sha256": hex::encode(Sha256::digest(&bytes)),
                "signature": base64::engine::general_purpose::STANDARD.encode(signature.to_bytes()),
                "notes_url": notes_url,
            });
            println!("{}", serde_json::to_string_pretty(&manifest)?);
        }
        Command::Index {
            key,
            previous,
            version,
            min_from,
            layout,
            notes_file,
            images,
            daemon_dir,
            daemon_url,
        } => {
            let key = signing_key(&key)?;
            let mut all = match previous {
                Some(path) => previous_index(&path)?,
                None => Index::empty(),
            };
            let images: BTreeMap<String, String> = images.into_iter().collect();
            for name in ["api", "panel"] {
                anyhow::ensure!(
                    images.contains_key(name),
                    "--image {name}=sha256:... is missing"
                );
            }
            let released_at = match all.find(&version) {
                Some(r) => r.released_at,
                None => now()?,
            };
            all.put(Release {
                channel: if version.contains('-') {
                    "beta"
                } else {
                    "stable"
                }
                .into(),
                daemon: daemon_binaries(&key, &daemon_dir, &daemon_url, &version)?,
                notes: notes(notes_file.as_ref())?,
                version,
                released_at,
                min_from,
                layout,
                withdrawn: None,
                images,
            })?;
            publish(&key, all)?;
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn program(machine: u8, marker: &str) -> Vec<u8> {
        let mut bytes = vec![0u8; 64];
        bytes[..5].copy_from_slice(b"\x7fELF\x02");
        bytes[18] = machine;
        bytes.extend_from_slice(marker.as_bytes());
        bytes.extend_from_slice(b" and more");
        bytes
    }

    #[test]
    fn only_programs_that_trust_the_committed_keys_are_signed() {
        let good = keys::marker();
        let name = "imperiumd-v1.2.0-linux-amd64";
        assert!(check_binary(name, &program(0x3e, good)).is_ok());
        assert!(check_binary("imperiumd-v1.2.0-linux-arm64", &program(0xb7, good)).is_ok());

        let other = format!("IMPERIUM-RELEASE-KEYS[{}]", "0".repeat(64));
        let more = good.replace(']', &format!(",{}]", "0".repeat(64)));
        for bad in [
            program(0xb7, good),
            program(0x3e, ""),
            program(0x3e, &other),
            program(0x3e, &more),
            program(0x3e, &format!("{good}{other}")),
            format!("#!/bin/sh\n{}{good}", "x".repeat(80)).into_bytes(),
        ] {
            assert!(check_binary(name, &bad).is_err());
        }
        assert!(check_binary("SHA256SUMS", &program(0x3e, good)).is_err());
    }

    #[test]
    fn daemon_binaries_need_a_signature_from_the_same_key() {
        let dir = tempfile::tempdir().unwrap();
        let key = SigningKey::generate(&mut rand::rngs::OsRng);
        for arch in ["amd64", "arm64"] {
            let bytes = format!("binary for {arch}").into_bytes();
            std::fs::write(
                dir.path().join(format!("imperiumd-v1.2.0-linux-{arch}")),
                &bytes,
            )
            .unwrap();
            let manifest = serde_json::json!({
                "version": "v1.2.0",
                "url": "https://old.example/x",
                "sha256": hex::encode(Sha256::digest(&bytes)),
                "signature": base64::engine::general_purpose::STANDARD.encode(key.sign(&binary_message(&bytes)).to_bytes()),
            });
            std::fs::write(
                dir.path().join(format!("manifest-{arch}.json")),
                manifest.to_string(),
            )
            .unwrap();
        }

        let found =
            daemon_binaries(&key, dir.path(), "https://github.com/x/v1.2.0/", "1.2.0").unwrap();
        assert_eq!(
            found["linux-amd64"].url,
            "https://github.com/x/v1.2.0/imperiumd-v1.2.0-linux-amd64"
        );
        assert!(daemon_binaries(&key, dir.path(), "https://x", "1.3.0").is_err());

        let other = SigningKey::generate(&mut rand::rngs::OsRng);
        assert!(daemon_binaries(&other, dir.path(), "https://x", "1.2.0").is_err());
    }
}
