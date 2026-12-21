//! Changes that are confirmed only once the router is seen to work again.

use std::time::Duration;

use admin::{HashText, Health, Refusal, Status};
use config::{Config, Document, MAX_DOCUMENT};
use image::{Header, Trust, Version};
use store::BLOCK;
use tls::{Pin, PrivateKey};

use crate::Result;
use crate::client::{Client, Refused, Target};
use crate::time::{self, Stopwatch};

/// The outcome is certain, so there is no point in trying again.
#[derive(Debug)]
struct Final(String);

impl std::fmt::Display for Final {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Final {}

fn is_final(error: &crate::Error) -> bool {
    match error.downcast_ref::<Refused>() {
        Some(refused) => refused.is_final(),
        None => error.is::<Final>(),
    }
}

const PAUSE: Duration = Duration::from_millis(500);

/// Reads a config as the admin wrote it and checks it.
pub fn read_config(path: &std::path::Path) -> Result<(Config, String)> {
    let at = |e: &dyn std::fmt::Display| format!("{}: {e}", path.display());
    let text = crate::files::read_text(path, "a config", MAX_DOCUMENT)?;
    let config: Config = toml::from_str(&text).map_err(|e| at(&e))?;
    config.check().map_err(|e| at(&e))?;
    // The router has no room for this in its own check, and would blame the server.
    if let Some(config::Trust::Ca(ca)) = config.telemetry_tls.as_ref().map(|t| &t.trust)
        && !webtls::is_certificate(ca.der())
    {
        return Err(at(&"telemetry_tls.trust: \"ca\" is not a certificate").into());
    }
    for warning in config.warnings() {
        eprintln!("{}: warning: {warning}", path.display());
    }
    Ok((config, text))
}

/// The document that the router takes.
pub fn pack(generation: u32, config: &Config, text: &str) -> Result<Vec<u8>> {
    let mut document = vec![0; MAX_DOCUMENT];
    let len = Document::write(generation, config, text, &mut document)?;
    document.truncate(len);
    Ok(document)
}

/// What an administrator may say about a new config.
pub struct Options {
    pub seconds: Option<u16>,
    /// Where the router is then.
    pub new_address: Option<String>,
    /// The key to confirm with, if ours is not in the config any more.
    pub new_key: Option<PrivateKey>,
    /// The router's key after the change, if that changes.
    pub new_router_key: Option<Pin>,
    pub allow_loss: bool,
}

/// Applies a config, then confirms it over new connections, as someone would who comes
/// later.
pub fn apply(
    target: &mut Target,
    (config, text): &(Config, String),
    options: Options,
) -> Result<()> {
    let Options {
        seconds,
        new_address,
        new_key,
        new_router_key,
        allow_loss,
    } = options;
    let mut client = Client::connect(target)?;
    let base = client.status()?.config.generation;
    let document = pack(base + 1, config, text)?;
    let hash = HashText(*document.last_chunk().ok_or("empty document")?);

    let started = Stopwatch::start();
    let limit = match client.apply(&document, seconds, new_key.is_some()) {
        Ok(applied) => Duration::from_secs(applied.seconds.into()),
        Err(e) if e.is::<Refused>() => return Err(e),
        Err(_) => {
            // The change may have cut this very connection.
            let default = seconds.unwrap_or(config.admin.confirm_secs);
            Duration::from_secs(default.into())
        }
    };
    drop(client);
    println!(
        "running generation {} for up to {} s",
        base + 1,
        limit.as_secs()
    );
    if let Some(address) = new_address {
        target.address = address;
    }
    if let Some(key) = new_key {
        target.key = key;
    }
    if let Some(key) = new_router_key {
        target.router_key = key;
    }

    let mut last = String::from("never reached");
    while started.elapsed() < limit {
        match confirm(target, base, hash, allow_loss) {
            Ok(None) => {
                println!("confirmed: generation {} is stored", base + 1);
                return Ok(());
            }
            Ok(Some(waiting)) => last = waiting,
            // The router's time can end during an attempt. The reason is known already.
            Err(e) if e.is::<Final>() => {
                return Err(format!("not confirmed, and {e}: {last}").into());
            }
            Err(e) if is_final(&e) => return Err(e),
            Err(e) => last = e.to_string(),
        }
        time::sleep(PAUSE);
    }
    Err(format!("not confirmed, so the router returns to generation {base}: {last}").into())
}

/// One attempt. `Ok(Some(_))` says what is still missing.
fn confirm(target: &Target, base: u32, hash: HashText, allow_loss: bool) -> Result<Option<String>> {
    let mut client = Client::connect(target)?;
    let status = client.status()?;
    let Some(trial) = status.config.trial else {
        // An earlier attempt may have succeeded without its answer arriving.
        if status.config.generation == base + 1 {
            return Ok(None);
        }
        let text = format!("the router has already returned to generation {base}");
        return Err(Final(text).into());
    };
    if trial.lost != Health::default() && !allow_loss {
        return Ok(Some(Refusal::Unhealthy(trial.lost).to_string()));
    }
    client.confirm(hash, allow_loss)?;
    Ok(None)
}

/// Installs an image, restarts the router, and confirms the new system once it
/// is as healthy as the old one was.
pub fn flash(target: &Target, image: &[u8], allow_older: bool, limit: Duration) -> Result<()> {
    let mut client = Client::connect(target)?;
    let before = client.status()?;
    let older = if allow_older { "?older=1" } else { "" };
    client.ask("PUT", &format!("/image{older}"), image)?;
    println!("written and checked; restarting");
    let _ = client.post("/reboot"); // the answer may get lost
    drop(client);

    let started = Stopwatch::start();
    let mut last = String::from("the router did not come back");
    while started.elapsed() < limit {
        time::sleep(PAUSE);
        match confirm_system(target, &before, started) {
            Ok(None) => return Ok(()),
            Ok(Some(waiting)) => last = waiting,
            Err(e) if is_final(&e) => return Err(e),
            Err(e) => last = e.to_string(),
        }
    }
    Err(format!("not confirmed, so the old system will return: {last}").into())
}

fn confirm_system(target: &Target, before: &Status, since: Stopwatch) -> Result<Option<String>> {
    let mut client = Client::connect(target)?;
    let status = client.status()?;
    if status.slot == before.slot {
        // Without a restart it would have been up for this long.
        let without = u64::from(before.uptime_secs) + since.elapsed().as_secs();
        if u64::from(status.uptime_secs) + 2 >= without {
            return Ok(Some("the router has not restarted yet".into()));
        }
        let why = format!(
            "the new system failed and the old one is back (last reset: {})",
            status.last_reset
        );
        return Err(Final(why).into());
    }
    let lost = before.health.lost(&status.health);
    if lost != Health::default() {
        return Ok(Some(Refusal::Unhealthy(lost).to_string()));
    }
    if status.system_on_trial {
        client.post("/image/confirm")?;
    }
    let slot = status.slot.ok_or("not started from a slot")?;
    println!(
        "confirmed: version {} runs from slot {slot:?}",
        status.version
    );
    Ok(None)
}

/// Signs a payload and returns the complete image.
pub fn sign(
    platform: &str,
    version: Version,
    payload: &[u8],
    key: &ed25519_dalek::SigningKey,
) -> Result<Vec<u8>> {
    let platform = image::platform(platform).ok_or("the platform name is too long")?;
    let header = Header::sign(platform, version, payload, key).ok_or("the payload is too large")?;
    Ok([&header[..], payload].concat())
}

/// Checks an image as a router would.
pub fn check(image: &[u8], platform: &str, key: config::Key) -> Result<Header> {
    let trust = Trust {
        platform: image::platform(platform).ok_or("the platform name is too long")?,
        keys: [key.0; 2],
    };
    let (header, payload) = image.split_first_chunk::<BLOCK>().ok_or("not an image")?;
    let header = Header::check(header, &trust).map_err(|e| Refusal::Image(e).to_string())?;
    if !header.matches(payload) {
        return Err("the payload is damaged".into());
    }
    Ok(header)
}
