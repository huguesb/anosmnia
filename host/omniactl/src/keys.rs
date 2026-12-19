//! Key files: one line with the kind of key and the secret in base64.

use std::fs::OpenOptions;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use base64ct::{Base64, Encoding};
use clap::ValueEnum;
use config::Key;
use ed25519_dalek::SigningKey;
use noise::SecretKey;

use crate::Result;

#[derive(Clone, Copy, PartialEq, ValueEnum)]
pub enum Kind {
    /// Proves who you are to a router.
    Admin,
    /// Signs system images.
    Signing,
}

impl Kind {
    fn label(self) -> &'static str {
        match self {
            Self::Admin => "omnia-admin-secret",
            Self::Signing => "omnia-signing-secret",
        }
    }
}

pub fn random(out: &mut [u8]) {
    getrandom::fill(out).expect("the system has no random numbers");
}

/// Creates a key file that only its owner can read. Never overwrites one.
pub fn generate(kind: Kind, path: &Path) -> Result<Key> {
    let mut secret = [0; 32];
    random(&mut secret);
    let mut options = OpenOptions::new();
    let created = options.write(true).create_new(true).mode(0o600).open(path);
    let mut file = created.map_err(|e| format!("{}: {e}", path.display()))?;
    writeln!(file, "{} {}", kind.label(), Base64::encode_string(&secret))?;
    file.sync_all()?;
    public(path)
}

fn read(kind: Kind, path: &Path) -> Result<[u8; 32]> {
    let text = crate::files::read_text(path, "a key", 1024)?;
    let secret = text.trim().strip_prefix(kind.label());
    let secret = secret.ok_or_else(|| format!("{}: not an {}", path.display(), kind.label()))?;
    Ok(secret.trim().parse::<Key>()?.0)
}

pub fn admin(path: &Path) -> Result<SecretKey> {
    Ok(SecretKey::from_bytes(read(Kind::Admin, path)?))
}

pub fn signing(path: &Path) -> Result<SigningKey> {
    Ok(SigningKey::from_bytes(&read(Kind::Signing, path)?))
}

/// A key as "wg genpsk" prints it.
pub fn preshared(path: &Path) -> Result<[u8; 32]> {
    let text = crate::files::read_text(path, "a key", 1024)?;
    let key = text.trim().parse::<Key>();
    let key = key.map_err(|_| format!("{}: not a preshared key", path.display()))?;
    Ok(key.0)
}

/// The public key that belongs to a key file of either kind.
pub fn public(path: &Path) -> Result<Key> {
    match admin(path) {
        Ok(key) => Ok(Key(key.public().0)),
        Err(_) => Ok(Key(signing(path)?.verifying_key().to_bytes())),
    }
}
