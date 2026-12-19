//! Command line tool for the routers (docs/architecture.md, sections 7 to 10).
#![forbid(unsafe_code)]

mod change;
mod client;
mod files;
mod keys;
mod show;
mod time;

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use admin::{PresharedChange, Request, Secret};
use clap::{Args, Parser, Subcommand};
use config::{Document, Key};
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
    /// Public key of the router.
    #[arg(long, global = true, env = "OMNIA_ROUTER_KEY")]
    router_key: Option<String>,
    /// File with your admin key.
    #[arg(long, global = true, env = "OMNIA_KEY")]
    key: Option<PathBuf>,
}

impl TargetArgs {
    fn target(&self) -> Result<Target> {
        let router = self.router.as_deref().ok_or("say which router: --router")?;
        let router_key = self.router_key.as_deref().ok_or("missing --router-key")?;
        let key = self.key.as_deref().ok_or("missing --key")?;
        Ok(Target {
            address: with_port(router),
            router_key: router_key.parse()?,
            secret: keys::admin(key)?,
        })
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
    /// Create a key file and print its public key.
    Keygen { kind: keys::Kind, file: PathBuf },
    /// Print the public key of a key file.
    Pubkey { file: PathBuf },
    /// Sign and check system images.
    #[command(subcommand)]
    Image(ImageCommand),
    /// Check, read and change the config.
    #[command(subcommand)]
    Config(ConfigCommand),
    /// Store and remove preshared keys for the tunnels, which the config names.
    #[command(subcommand)]
    Psk(PskCommand),
    /// Show how the router is doing.
    Status,
    /// Show the router's public keys, which the hub and the other site need.
    Keys,
    /// List the addresses given to LAN clients, except fixed ones.
    Leases,
    /// Show the router's recent log.
    Logs,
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
enum ConfigCommand {
    /// Check a config file without contacting a router.
    Check { file: PathBuf },
    /// Print the running config as it was written.
    Get,
    /// Run a config, and keep it once everything works again.
    Apply {
        file: PathBuf,
        /// How long to try before the router goes back to the old config.
        #[arg(long)]
        seconds: Option<u16>,
        /// Where the router is after the change, if that changes.
        #[arg(long)]
        new_address: Option<String>,
        /// Keep the config even if something no longer works.
        #[arg(long)]
        allow_loss: bool,
    },
    /// Give up a config that is on trial.
    Revert,
}

fn read_image(path: &Path) -> Result<Vec<u8>> {
    files::read(path, "an image", layout::SLOT_SIZE)
}

fn get_config(mut client: Client) -> Result<()> {
    let bytes = client.read(|offset| Request::ConfigRead { offset })?;
    if bytes.is_empty() {
        return Err("the router has no config yet".into());
    }
    let document = Document::parse(&bytes)?;
    eprintln!("# generation {}", document.generation);
    std::io::stdout().write_all(document.text.as_bytes())?;
    // The router runs the binary form, whatever the text says.
    if toml::from_str(document.text).ok() != Some(document.config) {
        return Err("this text does not match what the router really runs".into());
    }
    Ok(())
}

fn run(cli: Cli) -> Result<()> {
    let target = &cli.target;
    match cli.command {
        Command::Keygen { kind, file } => println!("{}", keys::generate(kind, &file)?),
        Command::Pubkey { file } => println!("{}", keys::public(&file)?),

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
        Command::Config(ConfigCommand::Apply {
            file,
            seconds,
            new_address,
            allow_loss,
        }) => {
            let config = change::read_config(&file)?;
            let new_address = new_address.as_deref().map(with_port);
            change::apply(
                &mut target.target()?,
                &config,
                seconds,
                new_address,
                allow_loss,
            )?;
        }
        Command::Config(ConfigCommand::Revert) => {
            target.connect()?.done(&Request::ConfigRevert)?;
            println!("the stored config runs again");
        }

        Command::Psk(command) => {
            let (key, text);
            let change = match &command {
                PskCommand::Add { name, file } => {
                    key = keys::preshared(file)?;
                    text = format!("{name} is stored");
                    let key = Secret(&key);
                    PresharedChange::Add { name, key }
                }
                PskCommand::Remove { name } => {
                    text = format!("{name} is gone");
                    PresharedChange::Remove { name }
                }
                PskCommand::DiscardDamaged => {
                    text = "the router has no preshared keys now".into();
                    PresharedChange::DiscardDamaged
                }
            };
            target.connect()?.done(&Request::Preshared(change))?;
            println!("{text}");
        }

        Command::Status => print!("{}", show::status(&target.connect()?.status()?)),
        Command::Keys => {
            let keys = target.connect()?.status()?.keys;
            // The connection is the proof that the router has this one.
            println!("admin   {}", target.target()?.router_key);
            match keys.tunnel {
                Some(key) => println!("tunnel  {key}"),
                None => println!("tunnel  none"),
            }
            if keys.in_image {
                println!("THESE KEYS CAME WITH THE IMAGE, so they are not only on the router");
            }
        }
        Command::Leases => {
            let leases = target
                .connect()?
                .read(|offset| Request::Leases { offset })?;
            print!("{}", String::from_utf8_lossy(&leases));
        }
        Command::Logs => {
            let log = target.connect()?.read(|offset| Request::Logs { offset })?;
            print!("{}", String::from_utf8_lossy(&log).replace('\x1b', "?"));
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
            target.connect()?.done(&Request::FlashConfirm)?;
            println!("the running system is kept");
        }
        Command::Reboot => target.connect()?.done(&Request::Reboot)?,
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
