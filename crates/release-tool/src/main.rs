use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use base64::Engine;
use clap::{Parser, Subcommand};
use daemon_selfupdate::index::{self, Binary};
use daemon_selfupdate::verify::verify_with;
use daemon_selfupdate::{Candidate, Index, Release};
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
    Sign {
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        file: PathBuf,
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

const MAX_NOTES: usize = 20_000;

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
            &key.verifying_key(),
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

fn load_key(path: &PathBuf) -> anyhow::Result<SigningKey> {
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
                "public key (IMPERIUM_RELEASE_PUBKEY): {}",
                hex::encode(key.verifying_key().to_bytes())
            );
        }
        Command::Pubkey { key } => println!(
            "{}",
            hex::encode(load_key(&key)?.verifying_key().to_bytes())
        ),
        Command::Sign { key, file } => {
            let bytes = std::fs::read(&file)?;
            let signature = load_key(&key)?.sign(&bytes);
            println!(
                "{}",
                base64::engine::general_purpose::STANDARD.encode(signature.to_bytes())
            );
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
            let bytes = std::fs::read(&file)?;
            let signature = load_key(&key)?.sign(&bytes);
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
            let key = load_key(&key)?;
            let mut all = match previous {
                Some(path) => index::open(&key.verifying_key(), &std::fs::read(path)?)?,
                None => Index::empty(),
            };
            let images: BTreeMap<String, String> = images.into_iter().collect();
            for name in ["api", "panel"] {
                anyhow::ensure!(
                    images.contains_key(name),
                    "--image {name}=sha256:... is missing"
                );
            }
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_secs() as i64;
            let released_at = all.find(&version).map_or(now, |r| r.released_at);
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
                images,
            });
            all.releases.truncate(50);
            all.issued_at = now.max(all.issued_at + 1);
            println!("{}", index::seal(&key, &all)?);
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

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
                "signature": base64::engine::general_purpose::STANDARD.encode(key.sign(&bytes).to_bytes()),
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
