//! Changes that are confirmed only once the router is seen to work again.

use std::time::Duration;

use admin::{Disk, HashText, Health, Refusal, SecretKind, Status};
use config::{Config, Document, MAX_DOCUMENT, Role};
use image::{Claim, HEADER, Header, Slot, Trust, Version};
use serde::Serialize;

use crate::Result;
use crate::client::{Client, Refused, Target};
use crate::failure::{Kind, OrUsage, failure, kind};
use crate::time::{self, Stopwatch};

const PAUSE: Duration = Duration::from_millis(500);

/// Reads a config as the admin wrote it and checks it.
pub fn read_config(path: &std::path::Path) -> Result<(Config, String)> {
    let at = |e: &dyn std::fmt::Display| format!("{}: {e}", path.display());
    let text = crate::files::read_text(path, "a config", MAX_DOCUMENT)?;
    let config: Config = toml::from_str(&text).map_err(|e| at(&e))?;
    usable::check(&config).map_err(|e| at(&e))?;
    for warning in config.warnings() {
        eprintln!("{}: warning: {warning}", path.display());
    }
    for rule in config.open_to_ipv6() {
        let warning = usable::not_for_ipv6(rule);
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
#[derive(Default)]
pub struct Options {
    pub seconds: Option<u16>,
    /// It need not name our key as an administrator's.
    pub without_me: bool,
    /// Only say what would happen.
    pub check: bool,
    /// Print for programs.
    pub json: bool,
}

/// What a new config must show before it is kept.
#[derive(Clone, Copy)]
pub struct Proof {
    /// Whatever stopped working may stay so.
    pub allow_loss: bool,
    /// These must work, also if they did not before.
    pub needs: Health,
}

impl Proof {
    /// What is still missing, if anything.
    fn missing(&self, lost: Health, now: &Health) -> Option<String> {
        if lost != Health::default() && !self.allow_loss {
            return Some(Refusal::Unhealthy(lost).to_string());
        }
        let missing = self.needs.lost(now);
        let names = [
            (missing.wan, "WAN"),
            (missing.hub, "hub"),
            (missing.site, "site"),
        ];
        let names: Vec<&str> = names.iter().filter(|n| n.0).map(|n| n.1).collect();
        (!names.is_empty()).then(|| format!("needed but not working: {}", names.join(" ")))
    }
}

/// What has become of a config, for programs.
#[derive(Serialize)]
pub struct Outcome {
    pub changed: bool,
    /// Of the config, stored or on trial.
    pub generation: u32,
    /// The router goes back after this many seconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seconds: Option<u16>,
    /// False if the config was sent, but the router has not answered since.
    #[serde(skip_serializing_if = "is_true")]
    pub answered: bool,
}

fn is_true(value: &bool) -> bool {
    *value
}

/// The config that a router runs, stored or not.
pub struct Running {
    pub generation: u32,
    pub text: String,
    /// `None` if the text is not what really runs, or we cannot read it.
    pub config: Option<Config>,
}

pub fn running(client: &mut Client) -> Result<Running> {
    let answer = client.get("/config")?;
    let header = |name| answer.header(name).ok_or("an incomplete answer");
    let generation: u32 = header("Config-Generation")?.parse()?;
    let hash: HashText = header("Config-Hash")?.parse()?;
    let text = String::from_utf8(answer.body.clone())?;
    // The router runs the binary form, whatever the text says.
    let config: Option<Config> = toml::from_str(&text).ok();
    let config =
        config.filter(|c| pack(generation, c, &text).is_ok_and(|packed| packed.ends_with(&hash.0)));
    Ok(Running {
        generation,
        text,
        config,
    })
}

/// Whether the router has stored this config and runs it. Comments do not count. Only the
/// copy for older systems is not enough: the disk is only repaired by a new generation.
fn is_in_place(client: &mut Client, status: &Status, config: &Config) -> Result<bool> {
    if status.config.trial.is_some() || status.config.older_form {
        return Ok(false);
    }
    match running(client) {
        Ok(running) => {
            let same = running.config.as_ref() == Some(config);
            Ok(same && running.generation == status.config.generation)
        }
        // It may have none yet.
        Err(e) if e.is::<Refused>() => Ok(false),
        Err(e) => Err(e),
    }
}

fn refused<T>(why: Refusal) -> Result<T> {
    Err(failure(Kind::Refused, format!("refused: {why}")))
}

/// What stands in the way of any change of the config or the system.
fn foresee_any(status: &Status) -> Result<()> {
    // An older router does not say what we may do.
    if status.role.is_some_and(|role| role != Role::Admin) {
        return refused(Refusal::Denied);
    }
    if status.system_on_trial {
        return refused(Refusal::SystemOnTrial);
    }
    if status.config.trial.is_some() {
        return refused(Refusal::Busy);
    }
    Ok(())
}

/// What the router would refuse, or what it has to get first. The rest is in docs/install.md.
fn foresee(target: &Target, status: &Status, config: &Config, without_me: bool) -> Result<()> {
    foresee_any(status)?;
    if matches!(status.disk, Disk::Missing | Disk::ReadOnly) {
        return refused(Refusal::CannotStore);
    }
    let me = target.key.public().id();
    let mut keys = config.admin.key.iter();
    if !without_me && !keys.any(|k| k.role == Role::Admin && k.ssh == me) {
        return refused(Refusal::OwnKey);
    }
    let [tunnel_key, router_key] = config.own_keys();
    // We know only the key in use.
    if tunnel_key == status.own_keys.tunnel.as_ref()
        && let (Some(own), Some(tunnel)) = (status.keys.tunnel, &config.tunnel)
        && tunnel.is_peer_key(&own)
    {
        return refused(Refusal::PeerKey);
    }
    let preshared = config.tunnel.iter().flat_map(|t| t.preshared_keys());
    let preshared = preshared
        .flatten()
        .map(|name| (SecretKind::Preshared, name));
    let others = [
        (SecretKind::Tunnel, tunnel_key),
        (SecretKind::Router, router_key),
        (SecretKind::Login, config.login()),
        (SecretKind::Login, config.log_login()),
    ];
    let others = others
        .into_iter()
        .filter_map(|(kind, name)| Some((kind, name?)));
    for (kind, name) in preshared.chain(others) {
        let stored = match kind {
            SecretKind::Preshared => &status.preshared,
            SecretKind::Tunnel => &status.tunnel_keys,
            SecretKind::Router => &status.router_keys,
            SecretKind::Login => &status.logins,
        };
        // It may come before the config does.
        if !stored.stored.contains(name) {
            eprintln!("warning: {}", Refusal::MissingSecret(kind, name.clone()));
        }
    }
    Ok(())
}

/// How it went to put a config on trial.
enum Begun {
    InPlace,
    WouldBegin,
    OnTrial {
        limit: Duration,
        /// False if it was on trial already.
        new: bool,
        /// Whether the router has said so.
        answered: bool,
    },
}

/// Puts a config on trial unless it is in place. Returns the generation before, and the
/// admin port of the config that ran.
fn begin(
    target: &Target,
    (config, text): &(Config, String),
    options: &Options,
) -> Result<(u32, Begun, u16)> {
    let mut client = Client::connect(target)?;
    let status = client.status()?;
    let base = status.config.generation;
    if is_in_place(&mut client, &status, config)? {
        return Ok((base, Begun::InPlace, config.admin.port));
    }
    let running = running(&mut client).ok().and_then(|r| r.config);
    let port = running.map_or(config::ADMIN_PORT, |c| c.admin.port);
    let document = pack(base + 1, config, text)?;
    if let Some(trial) = &status.config.trial
        && document.ends_with(&trial.hash.0)
    {
        let left = Duration::from_secs(trial.seconds_left.into());
        let begun = Begun::OnTrial {
            limit: left,
            new: false,
            answered: true,
        };
        return Ok((base, begun, port));
    }
    if options.check {
        foresee(target, &status, config, options.without_me)?;
        return Ok((base, Begun::WouldBegin, port));
    }
    let applied = client.apply(&document, options.seconds, options.without_me);
    let (seconds, answered) = match applied {
        Ok(applied) => (applied.seconds, true),
        Err(e) if e.is::<Refused>() => return Err(e),
        Err(e) if !client.has_sent() => {
            let text = format!("not all of the config was sent, so nothing has changed: {e}");
            return Err(failure(Kind::Unreachable, text));
        }
        // The change may have cut this very connection.
        Err(_) => (options.seconds.unwrap_or(config.admin.confirm_secs), false),
    };
    let limit = Duration::from_secs(seconds.into());
    let new = true;
    Ok((
        base,
        Begun::OnTrial {
            limit,
            new,
            answered,
        },
        port,
    ))
}

#[test]
fn addresses_follow_the_admin_port() {
    assert_eq!(follow("10.1.0.1:443", 443, 8443), "10.1.0.1:8443");
    assert_eq!(follow("[fd00::1]:443", 443, 8443), "[fd00::1]:8443");
    assert_eq!(follow("localhost:9000", 443, 8443), "localhost:9000");
}

/// The address with the port of the new config, if it had the port of the old one.
pub fn follow(address: &str, old: u16, new: u16) -> String {
    match address.rsplit_once(':') {
        Some((host, port)) if port.parse() == Ok(old) => format!("{host}:{new}"),
        _ => address.into(),
    }
}

/// Puts a config on trial and ends. `confirm_step` is for later.
pub fn try_config(
    target: &Target,
    config: &(Config, String),
    options: &Options,
) -> Result<Outcome> {
    let (base, begun, port) = begin(target, config, options)?;
    // During the trial, the router listens where the new config says.
    let during = &Target {
        address: follow(&target.address, port, config.0.admin.port),
        ..target.clone()
    };
    let say = |text: String| say(options.json, &text);
    let next = base + 1;
    let mut known = true;
    let (changed, generation, seconds) = match begun {
        Begun::InPlace => {
            say(format!("nothing to do: generation {base} is this config"));
            (false, base, None)
        }
        Begun::WouldBegin => {
            say(format!("this config would run as generation {next}"));
            (true, next, None)
        }
        Begun::OnTrial {
            limit,
            new,
            answered,
        } => {
            let seconds = limit.as_secs();
            let state = if new { "runs" } else { "is already" };
            known = answered || is_on_trial(during, config, base)?;
            say(if known {
                format!(
                    "generation {next} {state} on trial for {seconds} s: keep it with \"config confirm\""
                )
            } else {
                format!(
                    "all of generation {next} was sent, but the router has not answered since. \
                     If it has arrived, it runs on trial for {seconds} s: \"config confirm\" \
                     will say so"
                )
            });
            (new, next, Some(u16::try_from(seconds)?))
        }
    };
    Ok(Outcome {
        changed,
        generation,
        seconds,
        answered: known,
    })
}

/// Asks the router whether a config has arrived whose sending was not answered. False if it
/// still does not answer.
fn is_on_trial(target: &Target, (config, text): &(Config, String), base: u32) -> Result<bool> {
    let Ok(status) = Client::connect(target).and_then(|mut client| client.status()) else {
        return Ok(false);
    };
    let document = pack(base + 1, config, text)?;
    let trial = status.config.trial.as_ref();
    if trial.is_some_and(|trial| document.ends_with(&trial.hash.0)) {
        return Ok(true);
    }
    Err(failure(
        Kind::Unreachable,
        "the connection broke off, and the router does not run this config: it has not arrived, \
         or was taken back already",
    ))
}

/// Applies a config, then confirms it over new connections, as someone would who comes
/// later. That one finds the router at `then`, at the new admin port if `then` has the old
/// one.
pub fn apply(
    target: &Target,
    then: &Target,
    config: &(Config, String),
    options: &Options,
    proof: Proof,
) -> Result<Outcome> {
    let (base, begun, port) = begin(target, config, options)?;
    let then = &Target {
        address: follow(&then.address, port, config.0.admin.port),
        ..then.clone()
    };
    let started = Stopwatch::start();
    let say = |text: String| say(options.json, &text);
    let next = base + 1;
    let outcome = |changed, generation| Outcome {
        changed,
        generation,
        seconds: None,
        answered: true,
    };
    let limit = match begun {
        Begun::InPlace => {
            say(format!("nothing to do: generation {base} is this config"));
            return Ok(outcome(false, base));
        }
        Begun::WouldBegin => {
            say(format!("this config would become generation {next}"));
            return Ok(outcome(true, next));
        }
        Begun::OnTrial { limit, .. } if options.check => {
            let seconds = limit.as_secs();
            say(format!(
                "generation {next} is on trial for another {seconds} s"
            ));
            return Ok(outcome(true, next));
        }
        Begun::OnTrial { limit, .. } => limit,
    };
    say(format!(
        "running generation {next} for up to {} s",
        limit.as_secs()
    ));

    let mut last = String::from("never reached");
    while started.elapsed() < limit {
        match confirm(then, config, proof) {
            Ok(_) => {
                say(format!("confirmed: generation {next} is stored"));
                return Ok(outcome(true, next));
            }
            // The router's time can end during an attempt. The reason is known already.
            Err(e) if kind(&e) == Kind::NotKept => {
                return Err(failure(
                    Kind::NotKept,
                    format!("not confirmed, and {e}: {last}"),
                ));
            }
            Err(e) if e.downcast_ref::<Refused>().is_some_and(Refused::is_final) => {
                return Err(failure(Kind::NotKept, format!("not confirmed: {e}")));
            }
            Err(e) => last = e.to_string(),
        }
        time::sleep(PAUSE);
    }
    let text = format!("not confirmed, so the router returns to generation {base}: {last}");
    Err(failure(Kind::NotKept, text))
}

/// One attempt to keep a config that is on trial, over a connection of its own. The router
/// refuses that on one from before the change. Returns the generation, and whether it was
/// still on trial.
fn confirm(
    target: &Target,
    (config, text): &(Config, String),
    proof: Proof,
) -> Result<(u32, bool)> {
    let mut client = Client::connect(target)?;
    let status = client.status()?;
    let base = status.config.generation;
    let Some(trial) = &status.config.trial else {
        // An earlier attempt may have succeeded without its answer arriving.
        if is_in_place(&mut client, &status, config)? {
            return Ok((base, false));
        }
        let text = format!("the router has already returned to generation {base}");
        return Err(failure(Kind::NotKept, text));
    };
    if !pack(base + 1, config, text)?.ends_with(&trial.hash.0) {
        let text = format!("refused: {}", Refusal::OtherConfig);
        return Err(failure(Kind::Refused, text));
    }
    if let Some(missing) = proof.missing(trial.lost, &status.health) {
        return Err(failure(Kind::NotProven, missing));
    }
    match client.confirm(trial.hash, proof.allow_loss) {
        Ok(()) => Ok((base + 1, true)),
        Err(e) => Err(match e.downcast_ref::<Refused>().map(|r| r.code) {
            // Something else has stopped working just now, or the router is busy.
            Some(412 | 503) => failure(Kind::NotProven, e.to_string()),
            // The time is over, or the router cannot store the config and has given it up.
            Some(409 | 500 | 507) => {
                let text = format!("the router has returned to generation {base} ({e})");
                failure(Kind::NotKept, text)
            }
            _ => e,
        }),
    }
}

/// The same as a step of its own.
pub fn confirm_step(
    target: &Target,
    config: &(Config, String),
    proof: Proof,
    json: bool,
) -> Result<Outcome> {
    let (generation, changed) = confirm(target, config, proof)?;
    say(
        json,
        &match changed {
            true => format!("confirmed: generation {generation} is stored"),
            false => format!("nothing to do: generation {generation} is stored already"),
        },
    );
    Ok(Outcome {
        changed,
        generation,
        seconds: None,
        answered: true,
    })
}

/// Ends the trial of a config, or any if none is given. What somebody else tries stays.
pub fn revert(target: &Target, config: Option<&(Config, String)>, json: bool) -> Result<Outcome> {
    let mut client = Client::connect(target)?;
    let status = client.status()?;
    let generation = status.config.generation;
    let outcome = |changed| Outcome {
        changed,
        generation,
        seconds: None,
        answered: true,
    };
    let Some((wanted, text)) = config else {
        client.post("/config/revert")?;
        say(json, "the stored config runs again");
        return Ok(outcome(true));
    };
    let mut on_trial = status.config.trial.is_some();
    if let Some(trial) = &status.config.trial {
        if !pack(generation + 1, wanted, text)?.ends_with(&trial.hash.0) {
            return refused(Refusal::OtherConfig);
        }
        match client.revert(trial.hash) {
            Ok(()) => {
                say(json, "the stored config runs again");
                return Ok(outcome(true));
            }
            // It may have ended just now, one way or the other.
            Err(e) if e.downcast_ref::<Refused>().is_some_and(|r| r.code == 409) => {
                on_trial = client.status()?.config.trial.is_some();
            }
            Err(e) => return Err(e),
        }
    }
    if on_trial {
        return refused(Refusal::OtherConfig);
    }
    let status = client.status()?;
    if is_in_place(&mut client, &status, wanted)? {
        let text = format!(
            "this config is not on trial any more: it is stored, as generation {}",
            status.config.generation
        );
        return Err(failure(Kind::Refused, text));
    }
    say(json, "nothing to do: this config is not on trial");
    Ok(outcome(false))
}

/// What an update has done, for programs.
#[derive(Serialize)]
pub struct Flashed {
    pub changed: bool,
    pub version: String,
}

/// Installs an image, restarts the router, and confirms the new system once it
/// is as healthy as the old one was. Nothing happens if it runs already, unless another one
/// waits for a restart: that must not start then.
pub fn flash(
    target: &Target,
    image: &[u8],
    allow_older: bool,
    limit: Duration,
    options: &Options,
) -> Result<Flashed> {
    // The router checks this as well, but only once it has replaced what was in the slot.
    let (block, payload) = image
        .split_first_chunk::<HEADER>()
        .ok_or("not an image")
        .or_usage()?;
    let header = block.first_chunk().and_then(Header::parse);
    let header = header.ok_or("not an image").or_usage()?;
    if !header.matches(payload) {
        return Err(failure(Kind::Usage, "the image is damaged"));
    }
    let say = |text: String| say(options.json, &text);
    let flashed = |changed| Flashed {
        changed,
        version: header.version.to_string(),
    };

    let mut client = Client::connect(target)?;
    let before = client.status()?;
    let version = header.version;
    let same = before.version == version && before.image == Some(HashText(*header.hash()));
    if same && !before.system_on_trial {
        let Some(waiting) = &before.waiting else {
            say(format!("nothing to do: version {version} is this image"));
            return Ok(flashed(false));
        };
        let what = format!("version {} waits for a restart", waiting.version);
        if options.check {
            foresee_any(&before)?;
            say(format!("version {version} runs, but {what}, and would not"));
        } else {
            client.ask("DELETE", "/image", &[])?;
            say(format!("version {version} runs. {what} no longer"));
        }
        return Ok(flashed(true));
    }
    // An update that was interrupted just before the restart.
    let waits = before.waiting.as_ref();
    let waits = waits.is_some_and(|w| w.version == version && w.image.0 == *header.hash());
    if options.check || waits {
        foresee_any(&before)?;
        if before.slot.is_none() || matches!(before.disk, Disk::Missing | Disk::ReadOnly) {
            return refused(Refusal::Unsupported);
        }
        if version < before.version && !allow_older {
            return refused(Refusal::OlderImage);
        }
    }
    if options.check {
        say(format!(
            "version {version} would replace {}, with a restart",
            before.version
        ));
        return Ok(flashed(true));
    }
    if waits {
        say("written and checked already; restarting".into());
    } else {
        let older = if allow_older { "?older=1" } else { "" };
        client.ask("PUT", &format!("/image{older}"), image)?;
        say("written and checked; restarting".into());
    }
    let _ = client.post("/reboot"); // the answer may get lost
    drop(client);

    let started = Stopwatch::start();
    let mut last = String::from("the router did not come back");
    while started.elapsed() < limit {
        time::sleep(PAUSE);
        match confirm_system(target, &before, header.hash(), started) {
            Ok(Ok(slot)) => {
                say(format!(
                    "confirmed: version {version} runs from slot {slot:?}"
                ));
                return Ok(flashed(true));
            }
            Ok(Err(waiting)) => last = waiting,
            Err(e) if kind(&e) == Kind::NotKept => return Err(e),
            Err(e) if e.downcast_ref::<Refused>().is_some_and(Refused::is_final) => {
                return Err(failure(Kind::NotKept, format!("not confirmed: {e}")));
            }
            Err(e) => last = e.to_string(),
        }
    }
    let text = format!("not confirmed, so the old system will return: {last}");
    Err(failure(Kind::NotKept, text))
}

/// Returns the slot of the new system, or what is still missing.
fn confirm_system(
    target: &Target,
    before: &Status,
    image: &[u8; 32],
    since: Stopwatch,
) -> Result<std::result::Result<Slot, String>> {
    let mut client = Client::connect(target)?;
    let status = client.status()?;
    if status.slot == before.slot {
        // Without a restart it would have been up for this long.
        let without = u64::from(before.uptime_secs) + since.elapsed().as_secs();
        if u64::from(status.uptime_secs) + 2 >= without {
            return Ok(Err("the router has not restarted yet".into()));
        }
        let why = format!(
            "the new system failed and the old one is back (last reset: {})",
            status.last_reset
        );
        return Err(failure(Kind::NotKept, why));
    }
    if status.image.is_some_and(|running| running.0 != *image) {
        let why = format!(
            "version {} runs, which is another image: somebody else has installed it",
            status.version
        );
        return Err(failure(Kind::NotKept, why));
    }
    let lost = before.health.lost(&status.health);
    if lost != Health::default() {
        return Ok(Err(Refusal::Unhealthy(lost).to_string()));
    }
    if status.system_on_trial {
        client.post("/image/confirm")?;
    }
    Ok(Ok(status.slot.ok_or("not started from a slot")?))
}

/// Tells people what happens. For programs there is one line of JSON, so the rest goes to
/// standard error.
pub fn say(json: bool, text: &str) {
    match json {
        true => eprintln!("{text}"),
        false => println!("{text}"),
    }
}

/// Signs a payload and returns the complete image.
pub fn sign(
    platform: &str,
    version: Version,
    payload: &[u8],
    key: &image::SigningKey,
) -> Result<Vec<u8>> {
    let platform = image::platform(platform).ok_or("the platform name is too long")?;
    let mut random = [0; 32];
    keys::random(&mut random);
    let header = key.sign(platform, version, payload, &random);
    let header = header.ok_or("the payload is too large")?;
    Ok([&header[..], payload].concat())
}

/// Checks an image as a router would.
pub fn check(image: &[u8], platform: &str, key: config::Key) -> Result<Header> {
    let trust = Trust {
        platform: image::platform(platform).ok_or("the platform name is too long")?,
        keys: [key.0; 2],
    };
    let (header, payload) = image.split_first_chunk::<HEADER>().ok_or("not an image")?;
    let (first, proof) = header.split_first_chunk().ok_or("not an image")?;
    let proof = proof.try_into().map_err(|_| "not an image")?;
    let proven = Claim::check(first, &trust).and_then(|claim| claim.prove(proof));
    let header = *proven.map_err(|e| Refusal::Image(e).to_string())?.header();
    if !header.matches(payload) {
        return Err("the payload is damaged".into());
    }
    Ok(header)
}
