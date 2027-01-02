//! Command line tool for the routers (docs/architecture.md, sections 7 to 10).
#![forbid(unsafe_code)]

mod change;
mod client;
mod failure;
mod hosts;
mod lists;
mod routers;
mod show;
mod ssh_keys;
mod time;

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use admin::{Changed, Health, Lease};
use clap::parser::ValueSource;
use clap::{ArgGroup, Args, CommandFactory, FromArgMatches, Parser, Subcommand, ValueEnum};
use config::Key;
use image::Version;
use keys::files;
use serde::Serialize;

use change::{Options, Proof, say};
use client::{Client, Refused, Target};
use failure::OrUsage;
use routers::Routers;

type Error = Box<dyn std::error::Error>;
type Result<T> = std::result::Result<T, Error>;

/// That of the release that it belongs to, from tools/release.
const VERSION: &str = match option_env!("RELEASE_VERSION") {
    Some(version) => version,
    None => "not of a release",
};

/// Configures, updates and inspects Omnia routers.
#[derive(Parser)]
#[command(version = VERSION, after_help = failure::EXIT_CODES)]
struct Cli {
    #[command(flatten)]
    target: TargetArgs,
    #[command(subcommand)]
    command: Command,
}

#[derive(Args)]
struct TargetArgs {
    /// The router: its name in ~/.config/omniactl/routers.toml (docs/install.md), or its
    /// address, with a port if it is not 443 or the one the config names.
    /// "config apply" follows a change of admin.port, and so do "config confirm" and
    /// "config revert FILE" if no port is given here.
    #[arg(long, global = true, env = "OMNIA_ROUTER")]
    router: Option<String>,
    /// The router's key, as on its console after "admin": sha256//... Not needed for a
    /// router in routers.toml.
    #[arg(long, global = true, env = "OMNIA_ROUTER_KEY")]
    router_key: Option<String>,
    /// Your private SSH key: ssh-mldsa44-ed25519, Ed25519 or ECDSA P-256. Without this, the
    /// one that routers.toml names, else those in ~/.ssh with the usual names, one after the
    /// other.
    #[arg(long, global = true, env = "OMNIA_KEY")]
    key: Option<PathBuf>,
    /// --router is on the command line, but the router's key is from the environment, so it
    /// may be that of another router.
    #[arg(skip)]
    key_of_another: bool,
}

/// Which router is meant.
struct Found {
    address: String,
    router_key: tls::Pin,
    /// Its name in the file, if its key is from there.
    name: Option<String>,
}

impl TargetArgs {
    fn find(&self) -> Result<Found> {
        let wanted = self.router.as_deref().ok_or("say which router: --router");
        let wanted = wanted.or_usage()?;
        let routers = Routers::read()?;
        let known = routers.find(wanted)?;
        let address = known.map_or(wanted, |(_, r)| &r.address).to_string();
        let given = self.router_key.as_deref();
        match (
            given.filter(|_| known.is_none() || !self.key_of_another),
            known,
        ) {
            (Some(key), _) => Ok(Found {
                address,
                router_key: key.parse().or_usage()?,
                name: None,
            }),
            (None, Some((name, router))) => Ok(Found {
                address,
                router_key: router.router_key,
                name: Some(name.into()),
            }),
            (None, None) => {
                let file = routers::path().unwrap_or_default();
                let file = file.display();
                Err(format!(
                    "missing --router-key, and {wanted} is not in {file}"
                ))
                .or_usage()
            }
        }
    }

    fn target(&self) -> Result<Target> {
        let found = self.find()?;
        self.at(with_port(&found.address), found.router_key)
    }

    fn at(&self, address: String, router_key: tls::Pin) -> Result<Target> {
        let with = |key| Target {
            address: address.clone(),
            router_key,
            key,
        };
        match self.named_key()? {
            Some(path) => Ok(with(identity(&path)?)),
            None => ssh_keys::first_welcome(with),
        }
    }

    /// Where a router is while this config is on trial: at its admin port, unless the
    /// address says another.
    fn during(&self, config: &config::Config) -> Result<Target> {
        let found = self.find()?;
        let address = on_port(&found.address, config.admin.port);
        self.at(address, found.router_key)
    }

    fn named_key(&self) -> Result<Option<PathBuf>> {
        match &self.key {
            Some(key) => Ok(Some(key.clone())),
            None => Ok(Routers::read()?.key()),
        }
    }

    fn connect(&self) -> Result<Client> {
        Client::connect(&self.target()?)
    }
}

fn identity(path: &Path) -> Result<tls::PrivateKey> {
    let key = keys::Identity::read(path).and_then(|identity| identity.key());
    key.or_usage()
}

fn with_port(address: &str) -> String {
    on_port(address, admin::PORT)
}

/// The address, with this port unless it says one.
fn on_port(address: &str, port: u16) -> String {
    if address.contains(':') {
        address.into()
    } else {
        format!("{address}:{port}")
    }
}

/// For playbooks and other programs.
#[derive(Args, Clone, Copy)]
struct Output {
    /// Print one line of JSON, which says whether anything has changed: "changed".
    #[arg(long)]
    json: bool,
    /// Change nothing, and say what would happen.
    #[arg(long)]
    check: bool,
}

/// What must work before a config is kept.
#[derive(Args)]
struct ProofArgs {
    /// Keep the config even if something no longer works.
    #[arg(long)]
    allow_loss: bool,
    /// Keep it only once this works, also if it did not work before. Can be repeated.
    #[arg(long, value_enum)]
    needs: Vec<Need>,
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Need {
    Wan,
    Hub,
    Site,
}

impl ProofArgs {
    fn proof(&self) -> Proof {
        let needs = |need| self.needs.contains(&need);
        Proof {
            allow_loss: self.allow_loss,
            needs: Health {
                wan: needs(Need::Wan),
                hub: needs(Need::Hub),
                site: needs(Need::Site),
            },
        }
    }
}

#[derive(Subcommand)]
enum Command {
    /// Create the keys to sign images with, in one file, and print what the routers must
    /// know of them (IMAGE_KEYS).
    Keygen { file: PathBuf },
    /// Print what the routers must know of a signing key: the hash of its two public keys.
    Pubkey { file: PathBuf },
    /// Put a copy of your SSH key into FOLDER in the form that curl needs. Whoever gets
    /// that copy can use it like the key itself, so consider a separate SSH key for this.
    CurlKey { folder: PathBuf },
    /// Print the router's certificate for "curl --cacert", after checking its key.
    Certificate,
    /// Sign and check system images.
    #[command(subcommand)]
    Image(ImageCommand),
    /// Check, read and change the config.
    #[command(subcommand)]
    Config(ConfigCommand),
    /// Make blocklists, which are names and addresses that the routers refuse, and use them.
    #[command(subcommand)]
    Lists(lists::ListsCommand),
    /// Store and remove preshared keys for the tunnels, which the config names.
    #[command(subcommand)]
    Psk(PskCommand),
    /// Store and remove logins for the server that gets the router's numbers, which the
    /// config names.
    #[command(subcommand)]
    Login(LoginCommand),
    /// Store and remove private keys of the router for its tunnels, which the config names.
    /// Without one it uses the key that it made at its first start.
    #[command(subcommand)]
    TunnelKey(TunnelKeyCommand),
    /// The same for the key with which the router proves to administrators who it is.
    #[command(subcommand)]
    RouterKey(RouterKeyCommand),
    /// Show how the router is doing.
    Status {
        /// For programs.
        #[arg(long)]
        json: bool,
    },
    /// Show the router's public keys, which the hub and the other site need.
    Keys {
        /// For programs.
        #[arg(long)]
        json: bool,
    },
    /// List the addresses given to LAN clients, except fixed ones.
    Leases,
    /// List the devices on the LAN with what they sent and received through the router,
    /// in bytes since it started. Traffic between two devices on the LAN does not pass
    /// through the router, so it is not seen. A "*" marks a private address, which phones
    /// make up for each network.
    Hosts {
        /// Show what went to the internet, the other site, the hub and the router itself.
        #[arg(long)]
        split: bool,
        /// Only those with traffic now, the busiest first. Blocked devices are always shown.
        #[arg(long, conflicts_with = "recent")]
        active: bool,
        /// The last seen first. With a time such as 10m, only those seen since then.
        /// Blocked devices are always shown.
        #[arg(long, value_name = "TIME", value_parser = hosts::seconds)]
        recent: Option<Option<u32>>,
        /// Show it again every 2 seconds, until Ctrl-C.
        #[arg(long, conflicts_with = "json")]
        watch: bool,
        /// For programs: times in seconds and amounts in bytes.
        #[arg(long)]
        json: bool,
    },
    /// Cut a device off: no address, no DNS, no way through the router, also for what is
    /// open now. It still reaches others on the LAN, and can come back under another MAC
    /// address, as phones do by themselves.
    Block {
        /// Its MAC address, or its address or name if only one host has that.
        host: String,
        /// For how long: 30m, 2h, 7d. The router has no clock, so the time while it is
        /// without power does not count. Without this, until you unblock it.
        #[arg(long = "for", value_parser = hosts::seconds)]
        time: Option<u32>,
        /// Do not ask, not even about a host with a fixed address.
        #[arg(long)]
        yes: bool,
    },
    /// Let a blocked device in again.
    Unblock {
        host: String,
        #[arg(long)]
        yes: bool,
    },
    /// Show the router's recent log.
    Logs {
        /// All that the router still has, which can be 32 MiB.
        #[arg(long)]
        all: bool,
    },
    /// Print numbers about the router, in the format of Prometheus.
    Metrics,
    /// Install an image, restart, and confirm it once everything works again. Does nothing
    /// if the router runs just this image already.
    Flash {
        image: PathBuf,
        /// Accept an image older than the running one.
        #[arg(long)]
        allow_older: bool,
        /// Seconds to wait for the new system.
        #[arg(long, default_value_t = 300)]
        wait: u64,
        #[command(flatten)]
        output: Output,
    },
    /// Keep the running system, whatever its health.
    FlashConfirm,
    /// Restart the router.
    Reboot,
}

#[derive(Subcommand)]
enum ImageCommand {
    /// Turn a kernel into a signed image.
    Sign {
        #[arg(long)]
        platform: String,
        #[arg(long)]
        version: String,
        /// File with the signing key.
        #[arg(long)]
        signing_key: PathBuf,
        kernel: PathBuf,
        image: PathBuf,
    },
    /// Check an image as the router would.
    Check {
        #[arg(long)]
        platform: String,
        /// What "omniactl pubkey" prints for the signing key.
        #[arg(long)]
        public_key: String,
        image: PathBuf,
    },
}

#[derive(Subcommand)]
enum PskCommand {
    /// Store the key in FILE, as made by "wg genpsk", or from standard input with "-". To
    /// replace one, add the new key under a new name and apply a config with that name.
    /// Storing the same again changes nothing.
    Add {
        name: String,
        file: PathBuf,
        #[command(flatten)]
        output: Output,
    },
    /// Remove a key that no config needs any more.
    Remove {
        name: String,
        #[command(flatten)]
        output: Output,
    },
    /// Give up all keys, if the router cannot read them any more.
    DiscardDamaged,
}

#[derive(Subcommand)]
enum TunnelKeyCommand {
    /// Store the key in FILE, as made by "wg genkey", or from standard input with "-", and
    /// print its public key. The router never shows it again. It is used once a config
    /// names it. Storing the same again changes nothing.
    Add {
        name: String,
        file: PathBuf,
        #[command(flatten)]
        output: Output,
    },
    /// Remove a key that no config needs any more.
    Remove {
        name: String,
        #[command(flatten)]
        output: Output,
    },
    /// Give up all these keys, if the router cannot read them any more.
    DiscardDamaged,
}

#[derive(Subcommand)]
enum RouterKeyCommand {
    /// Store the key in FILE, as made by "ssh-keygen -t ed25519 -N ''", or from standard
    /// input with "-", and print what --router-key takes. The router never shows it again.
    /// It is used once a config names it; "config apply" then needs --new-router-key.
    /// Storing the same again changes nothing.
    Add {
        name: String,
        file: PathBuf,
        #[command(flatten)]
        output: Output,
    },
    /// Print what --router-key takes for this key, without contacting a router.
    Show {
        file: PathBuf,
        /// Print what curl takes for --pinnedpubkey instead.
        #[arg(long, conflicts_with = "json")]
        curl: bool,
        /// For programs.
        #[arg(long)]
        json: bool,
    },
    /// Remove a key that no config needs any more.
    Remove {
        name: String,
        #[command(flatten)]
        output: Output,
    },
    /// Give up all these keys, if the router cannot read them any more.
    DiscardDamaged,
}

#[derive(Subcommand)]
enum LoginCommand {
    /// Store a login whose secret is the first line of FILE, or of standard input with "-".
    /// Storing the same again changes nothing. The router never shows it, but
    /// sends it to the server that the config names. So whoever may apply configs can have
    /// it sent to a server of his own. To replace one, add the new one under a new name and
    /// apply a config with that name.
    #[command(group(ArgGroup::new("kind").required(true)))]
    Add {
        name: String,
        /// The name of the user, whose password is in FILE.
        #[arg(long, group = "kind")]
        user: Option<String>,
        /// FILE has a token, which needs no user.
        #[arg(long, group = "kind")]
        token: bool,
        file: PathBuf,
        #[command(flatten)]
        output: Output,
    },
    /// Remove a login that no config needs any more.
    Remove {
        name: String,
        #[command(flatten)]
        output: Output,
    },
    /// Give up all logins, if the router cannot read them any more.
    DiscardDamaged,
}

#[derive(Subcommand)]
enum ConfigCommand {
    /// Check a config file without contacting a router: as the router checks it, and
    /// whether its packet path has room for the rules.
    Check { file: PathBuf },
    /// Print the running config as it was written.
    Get,
    /// Print what a router takes, for "curl -T - .../config".
    Pack {
        file: PathBuf,
        /// One more than that of the stored config.
        #[arg(long)]
        generation: u32,
    },
    /// Run a config, and keep it once everything works again. Does nothing if the router has
    /// it already, whatever the comments in it say.
    Apply {
        file: PathBuf,
        /// How long to try before the router goes back to the old config.
        #[arg(long)]
        seconds: Option<u16>,
        /// Where the router is after the change, if that changes. Without a port, at the
        /// one the new config names.
        #[arg(long)]
        new_address: Option<String>,
        /// Another private SSH key to confirm with, for a config without your own. It must
        /// be an administrator's, which shows that somebody can still get in.
        #[arg(long)]
        confirm_with: Option<PathBuf>,
        /// The router's key after the change, if the config names another one:
        /// sha256//..., from "router-key show".
        #[arg(long)]
        new_router_key: Option<String>,
        #[command(flatten)]
        proof: ProofArgs,
        #[command(flatten)]
        output: Output,
    },
    /// Only begin: run a config and end at once. The router goes back to the old one unless
    /// "config confirm" keeps it in time. Between the two, the hub can be changed.
    Try {
        file: PathBuf,
        /// How long to try before the router goes back to the old config.
        #[arg(long)]
        seconds: Option<u16>,
        /// Accept a config in which your key is no administrator's. Only another key can
        /// confirm it.
        #[arg(long)]
        without_me: bool,
        #[command(flatten)]
        output: Output,
    },
    /// Keep a config that is on trial, if everything works again. Ends at once: with exit
    /// code 6, try again.
    Confirm {
        file: PathBuf,
        #[command(flatten)]
        proof: ProofArgs,
        /// For programs.
        #[arg(long)]
        json: bool,
    },
    /// Give up a config that is on trial. With FILE only that one, and nothing happens if
    /// the router has gone back already; without, whatever is on trial, also if somebody
    /// else tries it.
    Revert {
        file: Option<PathBuf>,
        /// For programs.
        #[arg(long)]
        json: bool,
    },
}

/// What storing a secret says to programs.
#[derive(Serialize)]
struct Stored {
    changed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    public_key: Option<String>,
}

/// Stores a secret and says whether that changed anything.
fn store(
    target: &TargetArgs,
    (kind, name): (&str, &str),
    body: &str,
    public_key: Option<String>,
    output: Output,
) -> Result<()> {
    let resource = secret(kind, name, output)?;
    let answer = target.connect()?.ask("PUT", &resource, body.as_bytes())?;
    // An older system only says that it is done.
    let changed = client::parse(&answer.body).map_or(true, |c: Changed| c.changed);
    let text = match (changed, output.check) {
        (true, false) => format!("{name} is stored"),
        (true, true) => format!("{name} would be stored"),
        (false, _) => format!("{name} was stored already, nothing has changed"),
    };
    say(output.json, &text);
    if let Some(key) = &public_key {
        say(output.json, &format!("public key: {key}"));
    }
    let stored = Stored {
        changed,
        public_key,
    };
    print_json(output.json, &stored)
}

/// Removes a secret, if there is one with this name.
fn remove(target: &TargetArgs, kind: &str, name: &str, output: Output) -> Result<()> {
    let resource = secret(kind, name, output)?;
    let removed = target.connect()?.ask("DELETE", &resource, &[]);
    let changed = match removed {
        Err(e) if e.downcast_ref::<Refused>().is_some_and(|r| r.code == 404) => false,
        removed => removed.map(|_| true)?,
    };
    let text = match (changed, output.check) {
        (true, false) => format!("{name} is gone"),
        (true, true) => format!("{name} would be removed"),
        (false, _) => format!("there is no {name}, nothing has changed"),
    };
    say(output.json, &text);
    print_json(output.json, &Changed { changed })
}

fn print_json(wanted: bool, value: &impl Serialize) -> Result<()> {
    if wanted {
        println!("{}", serde_json::to_string(value)?);
    }
    Ok(())
}

/// Where a router has a secret of this kind.
fn secret(kind: &str, name: &str, output: Output) -> Result<String> {
    if !config::is_label(name) {
        return Err("a name has lower-case letters, digits and inner hyphens").or_usage();
    }
    let check = if output.check { "?check=1" } else { "" };
    Ok(format!("/{kind}/{name}{check}"))
}

fn read_image(path: &Path) -> Result<Vec<u8>> {
    files::read(path, "an image", layout::SLOT_SIZE).or_usage()
}

fn get_config(mut client: Client) -> Result<()> {
    let running = change::running(&mut client)?;
    eprintln!("# generation {}", running.generation);
    std::io::stdout().write_all(running.text.as_bytes())?;
    if running.config.is_none() {
        return Err("this text does not match what the router really runs".into());
    }
    Ok(())
}

/// Makes a key and a certificate for curl, and says how to use them.
fn curl_key(target: &TargetArgs, folder: &Path) -> Result<()> {
    let key = target.named_key()?.ok_or("missing --key").or_usage()?;
    let (certificate, key) = keys::for_curl(&key, folder).or_usage()?;
    let router = target.router.as_deref().unwrap_or("ROUTER");
    let routers = Routers::read()?;
    let router = with_port(routers.find(router)?.map_or(router, |(_, r)| &r.address));
    let pin = "sha256//ROUTER-KEY-FOR-CURL";
    println!(
        "curl -k --pinnedpubkey '{pin}' --cert '{}' --key '{}' https://{router}/status",
        certificate.display(),
        key.display()
    );
    eprintln!(
        "\"omniactl keys\" shows the router's key for curl. It is not the one for omniactl, as \
         curl knows no hybrid keys."
    );
    eprintln!(
        "{} is a second copy of your SSH key: protect it as well, and remove it when it is \
         not needed. A separate key for the routers avoids that.",
        key.display()
    );
    let curl = std::process::Command::new("curl").arg("--version").output();
    let version = curl.map(|c| String::from_utf8_lossy(&c.stdout).into_owned());
    if let Some(problem) = keys::curl_problem(&version.unwrap_or_default()) {
        eprintln!("this will not work here: {problem}");
    }
    Ok(())
}

fn run(cli: Cli) -> Result<()> {
    let target = &cli.target;
    match cli.command {
        Command::Keygen { file } => println!("{}", keys::generate(&file).or_usage()?),
        Command::Pubkey { file } => println!("{}", keys::public(&file).or_usage()?),
        Command::CurlKey { folder } => curl_key(target, &folder)?,
        Command::Certificate => {
            let certificate = Client::curl_certificate(&target.target()?)?;
            print!("{}", keys::certificate_pem(&certificate));
        }

        Command::Image(ImageCommand::Sign {
            platform,
            version,
            signing_key,
            kernel,
            image,
        }) => {
            let version: Version = version.parse().or_usage()?;
            let key = keys::signing(&signing_key).or_usage()?;
            let signed = change::sign(
                &platform,
                version,
                &files::read(&kernel, "a kernel", layout::SLOT_SIZE - image::HEADER).or_usage()?,
                &key,
            )?;
            std::fs::write(&image, signed).or_usage()?;
            println!("{}: {platform} {version}", image.display());
        }
        Command::Image(ImageCommand::Check {
            platform,
            public_key,
            image,
        }) => {
            let key: Key = public_key.parse().or_usage()?;
            let header = change::check(&read_image(&image)?, &platform, key).or_usage()?;
            println!("good: {platform} {}, {} bytes", header.version, header.len);
        }

        Command::Config(ConfigCommand::Check { file }) => {
            change::read_config(&file).or_usage()?;
            println!("{}: good", file.display());
        }
        Command::Config(ConfigCommand::Get) => get_config(target.connect()?)?,
        Command::Config(ConfigCommand::Pack { file, generation }) => {
            let (config, text) = change::read_config(&file).or_usage()?;
            std::io::stdout().write_all(&change::pack(generation, &config, &text)?)?;
        }
        Command::Config(ConfigCommand::Apply {
            file,
            seconds,
            new_address,
            confirm_with,
            new_router_key,
            proof,
            output: Output { json, check },
        }) => {
            let config = change::read_config(&file).or_usage()?;
            let name = target.find()?.name;
            let target = target.target()?;
            // Whoever comes later finds the router there.
            let then = Target {
                address: new_address
                    .map_or(target.address.clone(), |a| on_port(&a, config.0.admin.port)),
                key: match &confirm_with {
                    Some(file) => identity(file)?,
                    None => target.key.clone(),
                },
                router_key: match new_router_key {
                    Some(key) => key.parse().or_usage()?,
                    None => target.router_key,
                },
            };
            let options = Options {
                seconds,
                without_me: confirm_with.is_some(),
                check,
                json,
            };
            let done = change::apply(&target, &then, &config, &options, proof.proof())?;
            if let Some(name) = name.filter(|_| !check && then.router_key != target.router_key) {
                let file = routers::path().unwrap_or_default();
                let (file, key) = (file.display(), then.router_key);
                say(
                    json,
                    &format!("now change the router_key of {name} in {file} to {key}"),
                );
            }
            print_json(json, &done)?;
        }
        Command::Config(ConfigCommand::Try {
            file,
            seconds,
            without_me,
            output: Output { json, check },
        }) => {
            let config = change::read_config(&file).or_usage()?;
            let options = Options {
                seconds,
                without_me,
                check,
                json,
            };
            let begun = change::try_config(&target.target()?, &config, &options)?;
            print_json(json, &begun)?;
        }
        Command::Config(ConfigCommand::Confirm { file, proof, json }) => {
            let config = change::read_config(&file).or_usage()?;
            let during = target.during(&config.0)?;
            let done = change::confirm_step(&during, &config, proof.proof(), json)?;
            print_json(json, &done)?;
        }
        Command::Config(ConfigCommand::Revert { file, json }) => {
            let config = file
                .map(|file| change::read_config(&file))
                .transpose()
                .or_usage()?;
            let to = match &config {
                Some((c, _)) => target.during(c)?,
                None => target.target()?,
            };
            let done = change::revert(&to, config.as_ref(), json)?;
            print_json(json, &done)?;
        }

        Command::Lists(command) => lists::run(&command, || target.connect())?,

        Command::Psk(PskCommand::Add { name, file, output }) => {
            store(
                target,
                ("psk", &name),
                &keys::preshared(&file).or_usage()?,
                None,
                output,
            )?;
        }
        Command::Psk(PskCommand::Remove { name, output }) => remove(target, "psk", &name, output)?,
        Command::Psk(PskCommand::DiscardDamaged) => {
            target.connect()?.post("/psk/discard-damaged")?;
            println!("the router has no preshared keys now");
        }

        Command::Login(LoginCommand::Add {
            name,
            user,
            file,
            output,
            ..
        }) => {
            let login = keys::login(user.as_deref(), &file).or_usage()?;
            store(target, ("login", &name), &login, None, output)?;
        }
        Command::Login(LoginCommand::Remove { name, output }) => {
            remove(target, "login", &name, output)?
        }
        Command::Login(LoginCommand::DiscardDamaged) => {
            target.connect()?.post("/login/discard-damaged")?;
            println!("the router has no logins now");
        }

        Command::TunnelKey(TunnelKeyCommand::Add { name, file, output }) => {
            let (key, public) = keys::tunnel(&file).or_usage()?;
            let public = Some(public.to_string());
            store(target, ("tunnel-key", &name), &key, public, output)?;
        }
        Command::TunnelKey(TunnelKeyCommand::Remove { name, output }) => {
            remove(target, "tunnel-key", &name, output)?;
        }
        Command::TunnelKey(TunnelKeyCommand::DiscardDamaged) => {
            target.connect()?.post("/tunnel-key/discard-damaged")?;
            println!("the router has no tunnel keys now but the one that it made");
        }

        Command::RouterKey(RouterKeyCommand::Add { name, file, output }) => {
            let (key, public) = keys::router(&file).or_usage()?;
            let public = Some(public.hybrid.to_string());
            store(target, ("router-key", &name), &key, public, output)?;
        }
        Command::RouterKey(RouterKeyCommand::Show { file, curl, json }) => {
            let pins = keys::router(&file).or_usage()?.1;
            let (pin, for_curl) = (pins.hybrid.to_string(), pins.curl.to_string());
            match json {
                true => print_json(
                    true,
                    &serde_json::json!({ "public_key": pin, "curl": for_curl }),
                )?,
                false if curl => println!("{for_curl}"),
                false => println!("{pin}"),
            }
        }
        Command::RouterKey(RouterKeyCommand::Remove { name, output }) => {
            remove(target, "router-key", &name, output)?;
        }
        Command::RouterKey(RouterKeyCommand::DiscardDamaged) => {
            target.connect()?.post("/router-key/discard-damaged")?;
            println!("the router has no router keys now but the one that it made");
        }

        Command::Status { json } => {
            let status = target.connect()?.status()?;
            match json {
                true => println!("{}", serde_json::to_string(&status)?),
                false => print!("{}", show::status(&status)),
            }
        }
        Command::Keys { json } => {
            let keys = target.connect()?.status()?.keys;
            // The connection is the proof that the router has this one.
            let admin = target.find()?.router_key.to_string();
            if json {
                let (tunnel, in_image) = (keys.tunnel, keys.in_image);
                let all = serde_json::json!({
                    "admin": admin, "curl": keys.curl, "tunnel": tunnel, "in_image": in_image,
                });
                return print_json(true, &all);
            }
            println!("admin   {admin}");
            if let Some(curl) = keys.curl {
                println!("curl    {curl}");
            }
            match keys.tunnel {
                Some(key) => println!("tunnel  {key}"),
                None => println!("tunnel  none"),
            }
            if keys.in_image {
                println!("THESE KEYS CAME WITH THE IMAGE, so they are not only on the router");
            }
        }
        Command::Leases => {
            let answer = target.connect()?.get("/leases")?;
            for lease in client::parse::<Vec<Lease>>(&answer.body)? {
                let (ip, mac, left) = (lease.address, lease.mac, lease.seconds_left);
                println!("{ip:15} {mac} {left:6} s {}", lease.name);
            }
        }
        Command::Hosts {
            split,
            active,
            recent,
            watch,
            json,
        } => {
            let choice = match recent {
                Some(time) => hosts::Choice::Recent(time),
                None if active => hosts::Choice::Active,
                None => hosts::Choice::All,
            };
            let mut client = target.connect()?;
            match watch {
                true => hosts::watch(&mut client, choice, split)?,
                false => hosts::show(&mut client, choice, split, json)?,
            }
        }
        Command::Block { host, time, yes } => {
            hosts::block(&mut target.connect()?, &host, time, yes)?;
        }
        Command::Unblock { host, yes } => hosts::unblock(&mut target.connect()?, &host, yes)?,
        Command::Metrics => {
            let metrics = target.connect()?.get("/metrics")?.body;
            print!("{}", String::from_utf8_lossy(&metrics).replace('\x1b', "?"));
        }
        Command::Logs { all } => {
            let mut router = target.connect()?;
            let status = router.status()?;
            let born = status
                .time
                .unix_ms
                .and_then(|now| now.checked_sub(u64::from(status.uptime_secs) * 1000));
            let print = |log: &[u8]| -> std::io::Result<()> {
                let log = String::from_utf8_lossy(log).replace('\x1b', "?");
                let log = born.map_or(log.clone(), |born| show::dated(&log, born));
                std::io::stdout().write_all(log.as_bytes())
            };
            match all {
                true => show::whole_log(&mut router, print)?,
                false => print(&router.get("/logs")?.body)?,
            }
        }
        Command::Flash {
            image,
            allow_older,
            wait,
            output: Output { json, check },
        } => {
            let limit = Duration::from_secs(wait);
            let image = read_image(&image)?;
            let options = Options {
                check,
                json,
                ..Options::default()
            };
            let done = change::flash(&target.target()?, &image, allow_older, limit, &options)?;
            print_json(json, &done)?;
        }
        Command::FlashConfirm => {
            target.connect()?.post("/image/confirm")?;
            println!("the running system is kept");
        }
        Command::Reboot => target.connect()?.post("/reboot")?,
    }
    Ok(())
}

fn main() -> ExitCode {
    let matches = Cli::command().get_matches();
    let mut cli = Cli::from_arg_matches(&matches).unwrap_or_else(|e| e.exit());
    let from = |name| matches.value_source(name);
    cli.target.key_of_another = from("router") == Some(ValueSource::CommandLine)
        && from("router_key") == Some(ValueSource::EnvVariable);
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("omniactl: {e}");
            ExitCode::from(failure::kind(&e) as u8)
        }
    }
}
