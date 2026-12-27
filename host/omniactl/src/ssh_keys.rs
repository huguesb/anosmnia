//! The user's SSH keys, for when he does not say which one to use.

use std::path::PathBuf;

use crate::client::{Client, Target};
use crate::failure::{Kind, OrUsage, failure};
use crate::{Result, identity};

/// The names that ssh-keygen gives to the kinds that the routers accept.
const USUAL: [&str; 3] = ["id_mldsa44_ed25519", "id_ed25519", "id_ecdsa"];

/// The router with the first key that it lets in. Keys with a passphrase come last, since
/// asking for it is only worth it if no other key will do.
pub fn first_welcome(with: impl Fn(tls::PrivateKey) -> Target) -> Result<Target> {
    let folder = std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".ssh"));
    let folder = folder.unwrap_or_default();
    let paths = USUAL.map(|name| folder.join(name));
    let mut usable = Vec::new();
    for path in paths.into_iter().filter(|path| path.exists()) {
        match keys::Identity::is_locked(&path) {
            Ok(locked) => usable.push((locked, path)),
            Err(e) => eprintln!("not used: {e}"),
        }
    }
    // This keeps the order otherwise.
    usable.sort_by_key(|(locked, _)| *locked);
    let mut tried = Vec::new();
    for (_, path) in &usable {
        let key = match identity(path) {
            Ok(key) => key,
            Err(e) => {
                eprintln!("not used: {e}");
                continue;
            }
        };
        let target = with(key);
        if Client::is_welcome(&target)? {
            return Ok(target);
        }
        tried.push(path.display().to_string());
    }
    if tried.is_empty() {
        let names = USUAL.join(", ");
        let why = format!(
            "missing --key, and no key to use in {}: {names}",
            folder.display()
        );
        return Err(why).or_usage();
    }
    let tried = tried.join(", ");
    let why = format!("the router knows none of your keys: {tried}. Another one: --key");
    Err(failure(Kind::Refused, why))
}
