//! Command line tool for the routers (docs/architecture.md, sections 7 to 10).
#![forbid(unsafe_code)]

mod change;
mod client;
mod files;
mod hosts;
mod keys;
mod lists;
mod show;
mod time;

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use admin::{HashText, Lease};
use clap::{ArgGroup, Args, Parser, Subcommand};
use config::{Config, Key};
use image::Version;

use client::{Client, Target};

type Error = Box<dyn std::error::Error>;
type Result<T> = std::result::Result<T, Error>;

/// Configures, updates and inspects Omnia routers.
#[derive(Parser)]
#[command(version)]
struct Cli {
    #[command(flatten)]
    target: TargetArgs,
    #[command(subcommand)]
    command: Command,
}

#[derive(Args)]
struct TargetArgs {
    /// Address of the router, with a port if it is not the usual one.
    #[arg(long, global = true, env = "OMNIA_ROUTER")]
    router: Option<String>,
    /// The router's key, as on its console: sha256//...
    #[arg(long, global = true, env = "OMNIA_ROUTER_KEY")]
    router_key: Option<String>,
    /// Your private SSH key: Ed25519 or ECDSA P-256.
    #[arg(long, global = true, env = "OMNIA_KEY")]
    key: Option<PathBuf>,
}

impl TargetArgs {
    fn target(&self) -> Result<Target> {
        let router = self.router.as_deref().ok_or("say which router: --router")?;
        let router_key = self.router_key.as_deref().ok_or("missing --router-key")?;
        let key = self.ssh_key()?;
        Ok(Target {
            address: with_port(router),
            router_key: router_key.parse()?,
            key: keys::Identity::read(key)?.key()?,
        })
    }

    fn ssh_key(&self) -> Result<&Path> {
        Ok(self.key.as_deref().ok_or("missing --key")?)
    }

    fn connect(&self) -> Result<Client> {
        Client::connect(&self.target()?)
    }
}

fn with_port(address: &str) -> String {
    if address.contains(':') {
        address.into()
    } else {
        format!("{address}:{}", admin::PORT)
    }
}

#[derive(Subcommand)]
enum Command {
    /// Create a key to sign images with, and print its public key.
    Keygen { file: PathBuf },
    /// Print the public key of a signing key.
    Pubkey { file: PathBuf },
    /// Put a copy of your SSH key into FOLDER in the form that curl needs. Whoever gets
    /// that copy can use it like the key itself, so consider a separate SSH key for this.
    CurlKey { folder: PathBuf },
    /// Print the router's certificate after checking its key, for "curl --cacert".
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
    /// Show how the router is doing.
    Status {
        /// For programs.
        #[arg(long)]
        json: bool,
    },
    /// Show the router's public keys, which the hub and the other site need.
    Keys,
    /// List the addresses given to LAN clients, except fixed ones.
    Leases,
    /// List the devices on the LAN with what they sent and received through the router,
    /// in bytes since it started. Traffic between two devices on the LAN does not pass
    /// through the router, so it is not seen.
    Hosts {
        /// Show what went to the internet, the other site, the hub and the router itself.
        #[arg(long)]
        split: bool,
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
    Logs,
    /// Print numbers about the router, in the format of Prometheus.
    Metrics,
    /// Install an image, restart, and confirm it once everything works again.
    Flash {
        image: PathBuf,
        /// Accept an image older than the running one.
        #[arg(long)]
        allow_older: bool,
        /// Seconds to wait for the new system.
        #[arg(long, default_value_t = 300)]
        wait: u64,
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
        /// Public signing key.
        #[arg(long)]
        public_key: String,
        image: PathBuf,
    },
}

#[derive(Subcommand)]
enum PskCommand {
    /// Store the key in FILE, as made by "wg genpsk". To replace one, add the new key
    /// under a new name and apply a config with that name. Do this from the LAN, or
    /// through a tunnel that has a preshared key: elsewhere, the connection itself may
    /// be recorded and read by a future quantum computer.
    Add { name: String, file: PathBuf },
    /// Remove a key that no config needs any more.
    Remove { name: String },
    /// Give up all keys, if the router cannot read them any more.
    DiscardDamaged,
}

#[derive(Subcommand)]
enum LoginCommand {
    /// Store a login whose secret is the first line of FILE. The router never shows it, but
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
    },
    /// Remove a login that no config needs any more.
    Remove { name: String },
    /// Give up all logins, if the router cannot read them any more.
    DiscardDamaged,
}

#[derive(Subcommand)]
enum ConfigCommand {
    /// Check a config file without contacting a router.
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
    /// Run a config, and keep it once everything works again.
    Apply {
        file: PathBuf,
        /// How long to try before the router goes back to the old config.
        #[arg(long)]
        seconds: Option<u16>,
        /// Where the router is after the change, if that changes.
        #[arg(long)]
        new_address: Option<String>,
        /// Another private SSH key to confirm with, for a config without your own. It must
        /// be an administrator's, which shows that somebody can still get in.
        #[arg(long)]
        confirm_with: Option<PathBuf>,
        /// Keep the config even if something no longer works.
        #[arg(long)]
        allow_loss: bool,
    },
    /// Give up a config that is on trial.
    Revert,
}

/// Where a router has a secret of this kind.
fn secret(kind: &str, name: &str) -> Result<String> {
    if !config::is_label(name) {
        return Err("a name has lower-case letters, digits and inner hyphens".into());
    }
    Ok(format!("/{kind}/{name}"))
}

fn read_image(path: &Path) -> Result<Vec<u8>> {
    files::read(path, "an image", layout::SLOT_SIZE)
}

fn get_config(mut client: Client) -> Result<()> {
    let answer = client.get("/config")?;
    let header = |name| answer.header(name).ok_or("an incomplete answer");
    let generation: u32 = header("Config-Generation")?.parse()?;
    let hash: HashText = header("Config-Hash")?.parse()?;
    let text = std::str::from_utf8(&answer.body)?;
    eprintln!("# generation {generation}");
    std::io::stdout().write_all(text.as_bytes())?;
    // The router runs the binary form, whatever the text says.
    let config: Option<Config> = toml::from_str(text).ok();
    let packed = config.and_then(|c| change::pack(generation, &c, text).ok());
    if packed.is_none_or(|p| !p.ends_with(&hash.0)) {
        return Err("this text does not match what the router really runs".into());
    }
    Ok(())
}

/// Makes a key and a certificate for curl, and says how to use them.
fn curl_key(target: &TargetArgs, folder: &Path) -> Result<()> {
    let (certificate, key) = keys::for_curl(target.ssh_key()?, folder)?;
    let router = with_port(target.router.as_deref().unwrap_or("ROUTER"));
    let pin = target.router_key.as_deref().unwrap_or("sha256//ROUTER-KEY");
    println!(
        "curl -k --pinnedpubkey '{pin}' --cert '{}' --key '{}' https://{router}/status",
        certificate.display(),
        key.display()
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
        Command::Keygen { file } => println!("{}", keys::generate(&file)?),
        Command::Pubkey { file } => println!("{}", keys::public(&file)?),
        Command::CurlKey { folder } => curl_key(target, &folder)?,
        Command::Certificate => {
            let client = target.connect()?;
            let certificate = client.certificate().ok_or("the router has none")?;
            print!("{}", keys::certificate_pem(certificate));
        }

        Command::Image(ImageCommand::Sign {
            platform,
            version,
            signing_key,
            kernel,
            image,
        }) => {
            let version: Version = version.parse()?;
            let key = keys::signing(&signing_key)?;
            let signed = change::sign(
                &platform,
                version,
                &files::read(&kernel, "a kernel", layout::SLOT_SIZE - store::BLOCK)?,
                &key,
            )?;
            std::fs::write(&image, signed)?;
            println!("{}: {platform} {version}", image.display());
        }
        Command::Image(ImageCommand::Check {
            platform,
            public_key,
            image,
        }) => {
            let key: Key = public_key.parse()?;
            let header = change::check(&read_image(&image)?, &platform, key)?;
            println!("good: {platform} {}, {} bytes", header.version, header.len);
        }

        Command::Config(ConfigCommand::Check { file }) => {
            change::read_config(&file)?;
            println!("{}: good", file.display());
        }
        Command::Config(ConfigCommand::Get) => get_config(target.connect()?)?,
        Command::Config(ConfigCommand::Pack { file, generation }) => {
            let (config, text) = change::read_config(&file)?;
            std::io::stdout().write_all(&change::pack(generation, &config, &text)?)?;
        }
        Command::Config(ConfigCommand::Apply {
            file,
            seconds,
            new_address,
            confirm_with,
            allow_loss,
        }) => {
            let config = change::read_config(&file)?;
            let new_key = confirm_with.map(|file| keys::Identity::read(&file)?.key());
            let options = change::Options {
                seconds,
                new_address: new_address.as_deref().map(with_port),
                new_key: new_key.transpose()?,
                allow_loss,
            };
            change::apply(&mut target.target()?, &config, options)?;
        }
        Command::Config(ConfigCommand::Revert) => {
            target.connect()?.post("/config/revert")?;
            println!("the stored config runs again");
        }

        Command::Lists(command) => lists::run(&command, || target.connect())?,

        Command::Psk(PskCommand::Add { name, file }) => {
            let key = keys::preshared(&file)?;
            let resource = secret("psk", &name)?;
            target.connect()?.ask("PUT", &resource, key.as_bytes())?;
            println!("{name} is stored");
        }
        Command::Psk(PskCommand::Remove { name }) => {
            let resource = secret("psk", &name)?;
            target.connect()?.ask("DELETE", &resource, &[])?;
            println!("{name} is gone");
        }
        Command::Psk(PskCommand::DiscardDamaged) => {
            target.connect()?.post("/psk/discard-damaged")?;
            println!("the router has no preshared keys now");
        }

        Command::Login(LoginCommand::Add {
            name, user, file, ..
        }) => {
            let login = keys::login(user.as_deref(), &file)?;
            let resource = secret("login", &name)?;
            target.connect()?.ask("PUT", &resource, login.as_bytes())?;
            println!("{name} is stored");
        }
        Command::Login(LoginCommand::Remove { name }) => {
            let resource = secret("login", &name)?;
            target.connect()?.ask("DELETE", &resource, &[])?;
            println!("{name} is gone");
        }
        Command::Login(LoginCommand::DiscardDamaged) => {
            target.connect()?.post("/login/discard-damaged")?;
            println!("the router has no logins now");
        }

        Command::Status { json } => {
            let status = target.connect()?.status()?;
            match json {
                true => println!("{}", serde_json::to_string(&status)?),
                false => print!("{}", show::status(&status)),
            }
        }
        Command::Keys => {
            let keys = target.connect()?.status()?.keys;
            // The connection is the proof that the router has this one.
            println!(
                "admin   {}",
                target.router_key.as_deref().unwrap_or_default()
            );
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
        Command::Hosts { split } => {
            let mut all = hosts::list(&mut target.connect()?)?;
            print!("{}", hosts::table(&mut all, split));
        }
        Command::Block { host, time, yes } => {
            hosts::block(&mut target.connect()?, &host, time, yes)?;
        }
        Command::Unblock { host, yes } => hosts::unblock(&mut target.connect()?, &host, yes)?,
        Command::Metrics => {
            let metrics = target.connect()?.get("/metrics")?.body;
            print!("{}", String::from_utf8_lossy(&metrics).replace('\x1b', "?"));
        }
        Command::Logs => {
            let mut router = target.connect()?;
            let status = router.status()?;
            let log = router.get("/logs")?.body;
            let log = String::from_utf8_lossy(&log).replace('\x1b', "?");
            let born = status
                .time
                .unix_ms
                .and_then(|now| now.checked_sub(u64::from(status.uptime_secs) * 1000));
            match born {
                Some(born) => print!("{}", show::dated(&log, born)),
                None => print!("{log}"),
            }
        }
        Command::Flash {
            image,
            allow_older,
            wait,
        } => {
            let limit = Duration::from_secs(wait);
            change::flash(&target.target()?, &read_image(&image)?, allow_older, limit)?;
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
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("omniactl: {e}");
            ExitCode::FAILURE
        }
    }
}
