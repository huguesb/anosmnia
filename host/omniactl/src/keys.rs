//! Keys: SSH keys that say who we are, and our own files with signing keys, which have one
//! line with the kind of key and the secret in base64.

use std::fs::OpenOptions;
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use base64ct::{Base64, Encoding, LineEnding};
use config::Key;
use ed25519_dalek::SigningKey;
use pkcs8::der::asn1::{AnyRef, OctetStringRef};
use pkcs8::{
    AlgorithmIdentifierRef, EncryptedPrivateKeyInfoRef, PrivateKeyInfoRef, SecretDocument,
};
use pkcs8::{ObjectIdentifier, der::pem::PemLabel};
use ssh_key::private::{EcdsaKeypair, KeypairData};
use tls::{Pin, PrivateKey};
use zeroize::Zeroizing;

use crate::Result;

const SIGNING: &str = "omnia-signing-secret";

pub fn random(out: &mut [u8]) {
    getrandom::fill(out).expect("the system has no random numbers");
}

/// Creates a file that only its owner can read. Never overwrites one.
fn create(path: &Path, contents: &[u8]) -> Result<()> {
    let mut options = OpenOptions::new();
    let created = options.write(true).create_new(true).mode(0o600).open(path);
    let mut file = created.map_err(|e| format!("{}: {e}", path.display()))?;
    file.write_all(contents)?;
    Ok(file.sync_all()?)
}

/// Reads a file with a secret, or standard input for "-". Like ssh, refuses a file that
/// others may read.
fn read_secret(path: &Path, limit: usize) -> Result<Zeroizing<String>> {
    if path == Path::new("-") {
        let text = String::from_utf8(crate::files::read_input("a key", limit)?);
        return Ok(Zeroizing::new(
            text.map_err(|_| "standard input: not text")?,
        ));
    }
    if crate::files::is_shared(path) {
        let path = path.display();
        return Err(format!("{path}: others may read this key; run: chmod 600 {path}").into());
    }
    let text = crate::files::read_text(path, "a key", limit)?;
    Ok(Zeroizing::new(text))
}

/// Makes a key to sign images with.
pub fn generate(path: &Path) -> Result<Key> {
    let mut secret = Zeroizing::new([0; 32]);
    random(&mut *secret);
    let text = Zeroizing::new(Base64::encode_string(&*secret));
    let line = Zeroizing::new(format!("{SIGNING} {}\n", *text));
    create(path, line.as_bytes())?;
    public(path)
}

/// Those of the tests come from git, which makes files that all may read. So this only
/// warns.
pub fn signing(path: &Path) -> Result<SigningKey> {
    if crate::files::is_shared(path) {
        eprintln!("warning: others may read {}", path.display());
    }
    let text = Zeroizing::new(crate::files::read_text(path, "a key", 1024)?);
    let secret = text.trim().strip_prefix(SIGNING);
    let secret = secret.ok_or_else(|| format!("{}: not an {SIGNING}", path.display()))?;
    Ok(SigningKey::from_bytes(&secret.trim().parse::<Key>()?.0))
}

/// The public key that belongs to a signing key.
pub fn public(path: &Path) -> Result<Key> {
    Ok(Key(signing(path)?.verifying_key().to_bytes()))
}

/// A key as "wg genpsk" prints it.
pub fn preshared(path: &Path) -> Result<Zeroizing<String>> {
    let text = read_secret(path, 1024)?;
    let key = text.trim().parse::<Key>();
    key.map_err(|_| format!("{}: not a preshared key", path.display()))?;
    Ok(Zeroizing::new(text.trim().into()))
}

/// A private key as "wg genkey" prints it, with its public key.
pub fn tunnel(path: &Path) -> Result<(Zeroizing<String>, Key)> {
    let text = read_secret(path, 1024)?;
    let at = |what: &str| format!("{}: {what}", path.display());
    let key = text.trim().parse::<Key>();
    let key = Zeroizing::new(key.map_err(|_| at("not a private key for WireGuard"))?.0);
    // This finds nearly every public key that somebody gives instead.
    if key[0] & 7 != 0 || key[31] >> 6 != 1 {
        return Err(at("not a private key as \"wg genkey\" makes it; is it a public one?").into());
    }
    let public = noise::SecretKey::from_bytes(*key).public();
    Ok((Zeroizing::new(text.trim().into()), Key(public.0)))
}

/// A private SSH key as the router's own key for the admin interface, with the public key
/// that `--router-key` takes.
pub fn router(path: &Path) -> Result<(Zeroizing<String>, Pin)> {
    let identity = Identity::open(path, false)?;
    let Secret::Ed25519(secret) = &identity.secret else {
        return Err(format!("{}: a router needs an Ed25519 key", path.display()).into());
    };
    let text = Zeroizing::new(Base64::encode_string(&secret[..]));
    Ok((text, identity.key()?.pin()))
}

/// What a client says to a server in the header `Authorization`: a name with the password in
/// the file, or the token in it.
pub fn login(user: Option<&str>, path: &Path) -> Result<Zeroizing<String>> {
    let text = read_secret(path, 1024)?;
    let secret = text.lines().next().unwrap_or_default();
    if secret.is_empty() {
        return Err(format!("{}: the first line is empty", path.display()).into());
    }
    let login = match user {
        Some(user) if user.contains(':') => return Err("a user's name cannot have a colon".into()),
        Some(user) => {
            let both = Zeroizing::new(format!("{user}:{secret}"));
            let both = Zeroizing::new(Base64::encode_string(both.as_bytes()));
            Zeroizing::new(format!("Basic {}", *both))
        }
        None if !secret.bytes().all(|b| b.is_ascii_graphic()) => {
            return Err("a token has no spaces and only ASCII".into());
        }
        None => Zeroizing::new(format!("Bearer {secret}")),
    };
    if login.len() > 192 {
        return Err("the routers have no room for a login of this length".into());
    }
    Ok(login)
}

/// An SSH key of a kind that the routers accept.
pub struct Identity {
    secret: Secret,
    passphrase: Option<Zeroizing<String>>,
}

enum Secret {
    Ed25519(Zeroizing<[u8; 32]>),
    P256(Zeroizing<Vec<u8>>),
}

impl Identity {
    /// Reads a private key as `ssh-keygen` makes it, and asks for its passphrase if it has
    /// one.
    pub fn read(path: &Path) -> Result<Self> {
        Self::open(path, true)
    }

    fn open(path: &Path, may_ask: bool) -> Result<Self> {
        let at = |what: &str| format!("{}: {what}", path.display());
        let text = read_secret(path, 64 << 10)?;
        let mut key = ssh_key::PrivateKey::from_openssh(text.as_bytes())
            .map_err(|_| at("not a private SSH key in OpenSSH's own format"))?;
        let mut passphrase = None;
        if key.is_encrypted() {
            if !may_ask {
                return Err(at("this key must not have a passphrase").into());
            }
            let asked = rpassword::prompt_password(at("passphrase: "));
            let given =
                Zeroizing::new(asked.map_err(|e| at(&format!("needs its passphrase: {e}")))?);
            key = key
                .decrypt(given.as_bytes())
                .map_err(|_| at("wrong passphrase"))?;
            passphrase = Some(given);
        }
        let secret = match key.key_data() {
            KeypairData::Ed25519(pair) => Secret::Ed25519(Zeroizing::new(pair.private.to_bytes())),
            KeypairData::Ecdsa(EcdsaKeypair::NistP256 { private, .. }) => {
                Secret::P256(Zeroizing::new(private.as_slice().to_vec()))
            }
            KeypairData::SkEcdsaSha2NistP256(_) | KeypairData::SkEd25519(_) => {
                return Err(at("a security key cannot sign for TLS; use another key").into());
            }
            _ => return Err(at("the routers accept Ed25519 and ECDSA P-256 only").into()),
        };
        Ok(Self { secret, passphrase })
    }

    pub fn key(&self) -> Result<PrivateKey> {
        Ok(match &self.secret {
            Secret::Ed25519(secret) => PrivateKey::ed25519(secret),
            Secret::P256(secret) => PrivateKey::p256(secret).ok_or("not a P-256 key")?,
        })
    }

    /// The private key in the form that OpenSSL and curl read, with the same passphrase.
    fn to_pem(&self) -> Result<Zeroizing<String>> {
        const ED25519: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.112");
        const EC_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
        const P256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
        let (oid, parameters, inner) = match &self.secret {
            // An octet string of 32 bytes.
            Secret::Ed25519(secret) => (ED25519, None, [&[4, 32], &secret[..]].concat()),
            // A sequence of the version, 1, and the same.
            Secret::P256(secret) => {
                let inner = [&[0x30, 37, 2, 1, 1, 4, 32], &secret[..]].concat();
                (EC_KEY, Some(AnyRef::from(&P256)), inner)
            }
        };
        let inner = Zeroizing::new(inner);
        let algorithm = AlgorithmIdentifierRef { oid, parameters };
        let key = PrivateKeyInfoRef::new(algorithm, OctetStringRef::new(&inner)?);
        let (label, key) = match &self.passphrase {
            Some(passphrase) => {
                let label = EncryptedPrivateKeyInfoRef::PEM_LABEL;
                (label, key.encrypt(passphrase.as_bytes())?)
            }
            None => (
                PrivateKeyInfoRef::PEM_LABEL,
                SecretDocument::try_from(&key)?,
            ),
        };
        Ok(key.to_pem(label, LineEnding::LF)?)
    }
}

/// A certificate as text.
pub fn certificate_pem(der: &[u8]) -> String {
    let text = Base64::encode_string(der);
    let lines = text.as_bytes().chunks(64).map(String::from_utf8_lossy);
    let lines = lines.collect::<Vec<_>>().join("\n");
    format!("-----BEGIN CERTIFICATE-----\n{lines}\n-----END CERTIFICATE-----\n")
}

/// Writes what curl needs from an SSH key into a folder that is ours alone. Returns the
/// certificate and the key.
pub fn for_curl(path: &Path, folder: &Path) -> Result<(PathBuf, PathBuf)> {
    let at = |e: &dyn std::fmt::Display| format!("{}: {e}", folder.display());
    let identity = Identity::read(path)?;
    if !folder.exists() {
        let mut builder = std::fs::DirBuilder::new();
        builder.mode(0o700).create(folder).map_err(|e| at(&e))?;
    }
    let (certificate, key) = (folder.join("omnia.crt"), folder.join("omnia.key"));
    let public = identity.key()?.certificate("omniactl", &[], &[]);
    create(&certificate, certificate_pem(&public).as_bytes())?;
    // Whoever else can write to the folder could replace the files.
    let (ours, about) = (certificate.metadata()?.uid(), folder.metadata()?);
    if about.uid() != ours || about.mode() & 0o022 != 0 {
        std::fs::remove_file(&certificate)?;
        return Err(at(&"others can write to this folder").into());
    }
    if let Err(e) = create(&key, identity.to_pem()?.as_bytes()) {
        std::fs::remove_file(&certificate)?;
        return Err(e);
    }
    Ok((certificate, key))
}

/// What is wrong with the curl that would run here, if anything.
pub fn curl_problem(version: &str) -> Option<String> {
    const NEEDED: &str = "the routers need a curl with OpenSSL 3.5 or later";
    let library = version.lines().next().unwrap_or_default();
    let Some(openssl) = library.split(' ').find_map(|w| w.strip_prefix("OpenSSL/")) else {
        return Some(format!("{NEEDED}, but this one is: {library}"));
    };
    let mut numbers = openssl.split('.').map(|n| n.parse::<u32>().unwrap_or(0));
    let version = (numbers.next().unwrap_or(0), numbers.next().unwrap_or(0));
    (version < (3, 5)).then(|| format!("{NEEDED}, but this one has OpenSSL {openssl}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_old_curl_is_recognised() {
        let curl = |tls: &str| {
            curl_problem(&format!(
                "curl 8.5.0 (x86_64) libcurl/8.5.0 {tls} zlib/1.3\n"
            ))
        };
        for good in ["OpenSSL/3.5.0", "OpenSSL/3.10.1", "OpenSSL/4.1.1"] {
            assert_eq!(curl(good), None);
        }
        for bad in [
            "OpenSSL/3.0.13",
            "OpenSSL/3.4.9",
            "(SecureTransport) LibreSSL/3.3.6",
            "GnuTLS/3.8.3",
            "",
        ] {
            assert!(curl(bad).unwrap().contains("3.5 or later"), "{bad}");
        }
    }
}
