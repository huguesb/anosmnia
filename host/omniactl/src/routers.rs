//! The routers that somebody administers, from a file of theirs: like known_hosts of ssh,
//! but nothing is ever added to it by itself.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::Result;
use crate::failure::OrUsage;

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Routers {
    /// The private SSH key for all of them.
    key: Option<PathBuf>,
    #[serde(default)]
    router: BTreeMap<String, Router>,
}

#[derive(Deserialize, Clone, PartialEq, Debug)]
#[serde(deny_unknown_fields)]
pub struct Router {
    /// With a port if it is not 443.
    pub address: String,
    #[serde(deserialize_with = "pin")]
    pub router_key: tls::Pin,
}

fn pin<'de, D: serde::Deserializer<'de>>(from: D) -> std::result::Result<tls::Pin, D::Error> {
    let text = String::deserialize(from)?;
    text.parse().map_err(serde::de::Error::custom)
}

/// Where the file is, whether there is one or not.
pub fn path() -> Option<PathBuf> {
    let folder = |name| std::env::var_os(name).map(PathBuf::from);
    // The specification says to ignore a relative path.
    let config = folder("XDG_CONFIG_HOME").filter(|p| p.is_absolute());
    let config = config.or_else(|| Some(folder("HOME")?.join(".config")))?;
    Some(config.join("omniactl/routers.toml"))
}

impl Routers {
    /// Without a file, no routers.
    pub fn read() -> Result<Self> {
        let Some(path) = path() else {
            return Ok(Self::default());
        };
        let text = match std::fs::read_to_string(&path) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) => return Err(format!("{}: {e}", path.display())).or_usage(),
        };
        Self::parse(&text)
            .map_err(|e| format!("{}: {e}", path.display()))
            .or_usage()
    }

    fn parse(text: &str) -> std::result::Result<Self, String> {
        let routers: Self = toml::from_str(text).map_err(|e| e.to_string())?;
        for name in routers.router.keys() {
            // So it cannot be taken for an address.
            if !config::is_label(name) {
                return Err(format!(
                    "router {name:?}: a name has lower-case letters, digits and inner hyphens"
                ));
            }
        }
        Ok(routers)
    }

    /// The router with this name, else the one with this address.
    pub fn find(&self, wanted: &str) -> Result<Option<(&str, &Router)>> {
        if let Some((name, router)) = self.router.get_key_value(wanted) {
            return Ok(Some((name, router)));
        }
        let wanted = crate::with_port(wanted);
        let mut found =
            (self.router.iter()).filter(|(_, r)| crate::with_port(&r.address) == wanted);
        let first = found.next();
        if let (Some((a, _)), Some((b, _))) = (first, found.next()) {
            return Err(format!(
                "{a} and {b} are both at {wanted}: say which one by its name"
            ))
            .or_usage();
        }
        Ok(first.map(|(name, router)| (name.as_str(), router)))
    }

    pub fn key(&self) -> Option<PathBuf> {
        let key = self.key.as_deref()?;
        let home = std::env::var_os("HOME").map(PathBuf::from);
        Some(match (key.strip_prefix("~"), home) {
            (Ok(rest), Some(home)) => home.join(rest),
            _ => Path::new(key).into(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PIN: &str = "sha256//AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

    fn file(routers: &[(&str, &str)]) -> std::result::Result<Routers, String> {
        let entry = |(name, address): &(&str, &str)| {
            format!("[router.\"{name}\"]\naddress = \"{address}\"\nrouter_key = \"{PIN}\"\n")
        };
        Routers::parse(&routers.iter().map(entry).collect::<String>())
    }

    #[test]
    fn found_by_name_or_address() {
        let r = file(&[
            ("a", "10.1.0.1"),
            ("b", "10.2.0.1:8443"),
            ("c", "10.3.0.1:443"),
        ])
        .unwrap();
        let name = |wanted| r.find(wanted).unwrap().map(|(name, _)| name);
        assert_eq!(name("a"), Some("a"));
        assert_eq!(name("10.1.0.1"), Some("a"));
        assert_eq!(name("10.1.0.1:443"), Some("a"));
        assert_eq!(name("10.2.0.1:8443"), Some("b"));
        assert_eq!(name("10.3.0.1"), Some("c"));
        // Another port may be another router.
        for other in ["10.2.0.1", "10.1.0.1:444", "10.1.0.11", "d", ""] {
            assert_eq!(name(other), None, "{other}");
        }
    }

    #[test]
    fn two_at_one_address_need_their_names() {
        let r = file(&[("old", "10.1.0.1"), ("new", "10.1.0.1:443")]).unwrap();
        assert!(r.find("10.1.0.1").is_err());
        assert_eq!(r.find("old").unwrap().unwrap().0, "old");
    }

    #[test]
    fn mistakes_are_not_passed_over() {
        for name in ["10.1.0.1", "a:1", "A", ""] {
            assert!(file(&[(name, "10.1.0.1")]).is_err(), "{name}");
        }
        for text in [
            "[router.a]\naddress = \"10.1.0.1\"",
            "[router.a]\naddress = \"10.1.0.1\"\nrouter_key = \"sha256//x\"",
            "[a]\naddress = \"10.1.0.1\"",
            "keys = \"x\"",
        ] {
            assert!(Routers::parse(text).is_err(), "{text}");
        }
    }
}
