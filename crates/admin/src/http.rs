//! A small part of HTTP/1.1, read strictly: what curl and `omniactl` send, and nothing
//! that two programs could understand in different ways. There are no chunked bodies,
//! no folded headers and no encodings, and a head is limited in every respect.

use alloc::vec::Vec;

use config::{Hash, Mac, Name, Role};

use crate::lan::BlockRefusal;
use crate::lists::{CategoryName, LONGEST_OFF, ListsRefusal, Subject};
use crate::message::{HashText, Refusal, SecretKind, SecretRefusal};

/// Longest head: the first line and the headers, with the empty line at the end.
pub const MAX_HEAD: usize = 4096;
const MAX_HEADERS: usize = 32;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Method {
    Get,
    Put,
    Post,
    Delete,
}

/// What a request is about before its body.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Head<'a> {
    pub method: Method,
    pub path: &'a str,
    /// After the question mark.
    pub query: &'a str,
    pub host: &'a str,
    /// Of the body.
    pub length: Option<usize>,
    /// The client waits for a word from us before he sends the body.
    pub waits: bool,
    /// No other request follows.
    pub close: bool,
}

/// The length of a complete head at the start of these bytes.
pub fn head_len(bytes: &[u8]) -> Option<usize> {
    let end = bytes.windows(4).position(|w| w == b"\r\n\r\n")?;
    end.checked_add(4)
}

/// Reads a complete head.
pub fn parse(head: &[u8]) -> Result<Head<'_>, Refusal> {
    use Refusal::Malformed;
    let text = core::str::from_utf8(head).map_err(|_| Malformed)?;
    let text = text.strip_suffix("\r\n\r\n").ok_or(Malformed)?;
    // Spaces are the only white space, except at the end of a line.
    let odd = |line: &str| line.bytes().any(|b| !matches!(b, b' '..=b'~'));
    let mut lines = text.split("\r\n");
    if text.split("\r\n").any(odd) {
        return Err(Malformed);
    }

    let mut words = lines.next().ok_or(Malformed)?.split(' ');
    let (method, target, version) = (words.next(), words.next(), words.next());
    if version != Some("HTTP/1.1") || words.next().is_some() {
        return Err(Malformed);
    }
    let method = match method {
        Some("GET") => Method::Get,
        Some("PUT") => Method::Put,
        Some("POST") => Method::Post,
        Some("DELETE") => Method::Delete,
        _ => return Err(Refusal::WrongMethod),
    };
    let target = target.filter(|t| t.starts_with('/')).ok_or(Malformed)?;
    let (path, query) = target.split_once('?').unwrap_or((target, ""));

    let mut head = Head {
        method,
        path,
        query,
        host: "",
        length: None,
        waits: false,
        close: false,
    };
    let mut from_browser = false;
    for (number, line) in lines.enumerate() {
        let (name, value) = line.split_once(':').ok_or(Malformed)?;
        if number >= MAX_HEADERS || name.is_empty() || !name.bytes().all(is_name) {
            return Err(Malformed);
        }
        let value = value.trim_matches(' ');
        let is = |other| name.eq_ignore_ascii_case(other);
        if is("host") {
            // Two could mean two routers.
            if !head.host.is_empty() || value.is_empty() {
                return Err(Malformed);
            }
            head.host = value;
        } else if is("content-length") {
            let digits = value.len() <= 9 && value.bytes().all(|b| b.is_ascii_digit());
            if head.length.is_some() || !digits {
                return Err(Malformed);
            }
            head.length = Some(value.parse().map_err(|_| Malformed)?);
        } else if is("expect") {
            if !value.eq_ignore_ascii_case("100-continue") {
                return Err(Malformed);
            }
            head.waits = true;
        } else if is("connection") {
            head.close |= value.eq_ignore_ascii_case("close");
        } else if is("transfer-encoding") || is("content-encoding") || is("content-range") {
            return Err(Refusal::Encoded);
        } else {
            // Browsers send at least one of these with whatever a web page asks for.
            let sec = name
                .get(..4)
                .is_some_and(|n| n.eq_ignore_ascii_case("sec-"));
            from_browser |= sec || is("origin") || is("referer") || is("cookie");
        }
    }
    if head.host.is_empty() {
        return Err(Malformed);
    }
    if from_browser {
        return Err(Refusal::Browser);
    }
    Ok(head)
}

/// Whether a byte may be in the name of a header (a token of RFC 9110).
fn is_name(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
}

/// What a client may ask.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Request {
    Status,
    Leases,
    Hosts,
    Keys,
    /// From this place on, or else the end.
    Logs(Option<u64>),
    Metrics,
    Config,
    /// Shuts a host out of the LAN port, for a time or for good. `force` accepts one that
    /// the config names.
    Block {
        mac: Mac,
        seconds: Option<u32>,
        force: bool,
    },
    Unblock(Mac),
    /// Runs the config in the body for so many seconds, or as long as it says itself.
    /// `without_me` accepts that the client's own key cannot change anything with it.
    Apply {
        seconds: Option<u16>,
        without_me: bool,
    },
    /// Keeps the running config. `force` accepts that something stopped working.
    Confirm {
        hash: Hash,
        force: bool,
    },
    /// Gives up what is on trial, or only this config if somebody else's may be.
    Revert(Option<Hash>),
    /// Installs the image in the body.
    Install {
        allow_older: bool,
    },
    /// Does not start the image that waits for a restart.
    DiscardImage,
    ConfirmSystem,
    Reboot,
    /// Stores the secret in the body: a key in base64, as `wg` prints it, or the value of
    /// the header `Authorization`.
    /// With true, only say what this would do.
    AddSecret(SecretKind, Name, bool),
    RemoveSecret(SecretKind, Name, bool),
    DiscardSecrets(SecretKind),
    Lists,
    /// Whether a name or an address is on them.
    WhyListed(Subject),
    /// Uses the blocklists in the body. `force` accepts unusual ones.
    PushLists {
        force: bool,
    },
    /// Does not block one category, or none, for some time. 0 ends that.
    SwitchLists {
        category: Option<CategoryName>,
        seconds: u32,
    },
}

impl Request {
    /// Whether somebody with this role may ask it.
    pub fn allows(&self, role: Role) -> bool {
        let reads = matches!(role, Role::Read | Role::Admin);
        match self {
            Self::Status
            | Self::Leases
            | Self::Hosts
            | Self::Keys
            | Self::Logs(_)
            | Self::Metrics
            | Self::Config
            | Self::WhyListed(_) => reads,
            Self::Lists => true,
            Self::PushLists { force: false } => matches!(role, Role::Lists | Role::Admin),
            _ => role == Role::Admin,
        }
    }

    /// What it changes, for the log.
    pub fn change(&self) -> Option<&'static str> {
        Some(match self {
            Self::Status
            | Self::Leases
            | Self::Hosts
            | Self::Keys
            | Self::Logs(_)
            | Self::Metrics
            | Self::Config
            | Self::Lists
            | Self::WhyListed(_)
            | Self::AddSecret(_, _, true)
            | Self::RemoveSecret(_, _, true) => {
                return None;
            }
            Self::Block { .. } => "block a host",
            Self::Unblock(_) => "unblock a host",
            Self::Apply { .. } => "try a config",
            Self::Confirm { .. } => "keep the config",
            Self::Revert(_) => "take the config back",
            Self::Install { .. } => "install an image",
            Self::DiscardImage => "not start the image that waits",
            Self::ConfirmSystem => "keep this system",
            Self::Reboot => "restart",
            Self::AddSecret(SecretKind::Preshared, _, _) => "store a preshared key",
            Self::RemoveSecret(SecretKind::Preshared, _, _) => "remove a preshared key",
            Self::DiscardSecrets(SecretKind::Preshared) => "discard the damaged preshared keys",
            Self::AddSecret(SecretKind::Login, _, _) => "store a login",
            Self::RemoveSecret(SecretKind::Login, _, _) => "remove a login",
            Self::DiscardSecrets(SecretKind::Login) => "discard the damaged logins",
            Self::AddSecret(SecretKind::Tunnel, _, _) => "store a tunnel key",
            Self::RemoveSecret(SecretKind::Tunnel, _, _) => "remove a tunnel key",
            Self::DiscardSecrets(SecretKind::Tunnel) => "discard the damaged tunnel keys",
            Self::AddSecret(SecretKind::Router, _, _) => "store a router key",
            Self::RemoveSecret(SecretKind::Router, _, _) => "remove a router key",
            Self::DiscardSecrets(SecretKind::Router) => "discard the damaged router keys",
            Self::PushLists { force: false } => "use new blocklists",
            Self::PushLists { force: true } => "use new blocklists, however unusual",
            Self::SwitchLists { seconds: 0, .. } => "block again what is on the blocklists",
            Self::SwitchLists { .. } => "not use the blocklists for a while",
        })
    }

    pub fn has_body(&self) -> bool {
        matches!(
            self,
            Self::Apply { .. }
                | Self::Install { .. }
                | Self::AddSecret(..)
                | Self::PushLists { .. }
        )
    }
}

/// Finds out what a request asks for. A field in the query that has no meaning is an
/// error, as the client may rely on it.
pub fn route(head: &Head) -> Result<Request, Refusal> {
    use Method::{Delete, Get, Post, Put};
    let mut fields = Fields::read(head.query)?;
    let request = match (head.method, head.path) {
        (Get, "/status") => Request::Status,
        (Get, "/leases") => Request::Leases,
        (Get, "/hosts") => Request::Hosts,
        (Get, "/keys") => Request::Keys,
        (Get, "/logs") => Request::Logs(fields.number("from")?),
        (Get, "/metrics") => Request::Metrics,
        (Get, "/config") => Request::Config,
        (Put, "/config") => Request::Apply {
            seconds: fields.number("seconds")?,
            without_me: fields.flag("without_me")?,
        },
        (Post, "/config/confirm") => Request::Confirm {
            hash: fields
                .take("hash")
                .and_then(|h| h.parse::<HashText>().ok())
                .ok_or(Refusal::NoHash)?
                .0,
            force: fields.flag("force")?,
        },
        (Post, "/config/revert") => Request::Revert(
            fields
                .take("hash")
                .map(|h| h.parse::<HashText>().map_err(|_| Refusal::NoHash))
                .transpose()?
                .map(|h| h.0),
        ),
        (Put, "/image") => Request::Install {
            allow_older: fields.flag("older")?,
        },
        (Delete, "/image") => Request::DiscardImage,
        (Post, "/image/confirm") => Request::ConfirmSystem,
        (Post, "/reboot") => Request::Reboot,
        (Put, path) if path.starts_with(HOSTS) => Request::Block {
            mac: host(path)?,
            seconds: fields.number("seconds")?,
            force: fields.flag("force")?,
        },
        (Delete, path) if path.starts_with(HOSTS) => Request::Unblock(host(path)?),
        (Get, "/lists") => Request::Lists,
        (Get, "/lists/why") => Request::WhyListed(
            fields
                .take("of")
                .and_then(Subject::parse)
                .ok_or(Refusal::Lists(ListsRefusal::BadName))?,
        ),
        (Put, "/lists") => Request::PushLists {
            force: fields.flag("force")?,
        },
        (Post, "/lists/off") => Request::SwitchLists {
            category: category(&mut fields)?,
            seconds: fields
                .number("seconds")?
                .filter(|s| (1..=LONGEST_OFF).contains(s))
                .ok_or(Refusal::Lists(ListsRefusal::BadTime))?,
        },
        (Post, "/lists/on") => Request::SwitchLists {
            category: category(&mut fields)?,
            seconds: 0,
        },
        (
            _,
            "/status" | "/leases" | "/hosts" | "/keys" | "/logs" | "/metrics" | "/config"
            | "/config/confirm" | "/config/revert" | "/image" | "/image/confirm" | "/reboot"
            | "/lists" | "/lists/why" | "/lists/off" | "/lists/on",
        ) => return Err(Refusal::WrongMethod),
        (method, path) if let Some((kind, name)) = secret(path) => match (method, name) {
            (Post, "discard-damaged") => Request::DiscardSecrets(kind),
            (Put, name) => Request::AddSecret(kind, label(kind, name)?, fields.flag("check")?),
            (Delete, name) => {
                Request::RemoveSecret(kind, label(kind, name)?, fields.flag("check")?)
            }
            _ => return Err(Refusal::WrongMethod),
        },
        (_, path) if path.starts_with(HOSTS) => return Err(Refusal::WrongMethod),
        _ => return Err(Refusal::NotFound),
    };
    if fields.0.iter().any(Option::is_some) {
        return Err(Refusal::Malformed);
    }
    Ok(request)
}

const HOSTS: &str = "/hosts/";

/// The host in "/hosts/MAC/block".
fn host(path: &str) -> Result<Mac, Refusal> {
    let mac = path
        .strip_prefix(HOSTS)
        .and_then(|p| p.strip_suffix("/block"));
    let mac = mac.ok_or(Refusal::NotFound)?.parse();
    mac.map_err(|_| Refusal::Block(BlockRefusal::BadAddress))
}

/// The secret in "/psk/NAME", "/login/NAME" and so on.
fn secret(path: &str) -> Option<(SecretKind, &str)> {
    let kinds = [
        ("/psk/", SecretKind::Preshared),
        ("/login/", SecretKind::Login),
        ("/tunnel-key/", SecretKind::Tunnel),
        ("/router-key/", SecretKind::Router),
    ];
    let mut found = kinds.into_iter();
    found.find_map(|(start, kind)| Some((kind, path.strip_prefix(start)?)))
}

fn label(kind: SecretKind, name: &str) -> Result<Name, Refusal> {
    let name = Some(name).filter(|n| config::is_label(n));
    let name = name.and_then(|n| n.try_into().ok());
    name.ok_or(Refusal::Secret(kind, SecretRefusal::BadName))
}

/// The category in the query, if there is one.
fn category(fields: &mut Fields) -> Result<Option<CategoryName>, Refusal> {
    let name = fields.take("category").map(CategoryName::try_from);
    let name = name.transpose();
    name.map_err(|_| Refusal::Lists(ListsRefusal::Unknown))
}

/// The query: at most two fields.
struct Fields<'a>([Option<(&'a str, &'a str)>; 2]);

impl<'a> Fields<'a> {
    fn read(query: &'a str) -> Result<Self, Refusal> {
        let mut fields = Self([None; 2]);
        let mut places = fields.0.iter_mut();
        for field in query.split('&').filter(|_| !query.is_empty()) {
            let place = places.next().ok_or(Refusal::Malformed)?;
            *place = Some(field.split_once('=').ok_or(Refusal::Malformed)?);
        }
        Ok(fields)
    }

    fn take(&mut self, name: &str) -> Option<&'a str> {
        let mut places = self.0.iter_mut();
        let found = places.find_map(|f| f.take_if(|(n, _)| *n == name));
        found.map(|(_, value)| value)
    }

    fn number<T: core::str::FromStr>(&mut self, name: &str) -> Result<Option<T>, Refusal> {
        let number = self
            .take(name)
            .map(|n| n.parse().ok().ok_or(Refusal::Malformed));
        number.transpose()
    }

    fn flag(&mut self, name: &str) -> Result<bool, Refusal> {
        match self.take(name) {
            None => Ok(false),
            Some("1") => Ok(true),
            Some(_) => Err(Refusal::Malformed),
        }
    }
}

/// An answer in full.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Answer {
    pub code: u16,
    pub json: bool,
    /// The generation and hash of the config in the body.
    pub config: Option<(u32, Hash)>,
    /// Where in the log the body begins.
    pub log_position: Option<u64>,
    pub body: Vec<u8>,
}

/// For a client that waits before he sends the body.
pub const CONTINUE: &[u8] = b"HTTP/1.1 100 Continue\r\n\r\n";

impl Answer {
    pub fn json(code: u16, value: &impl serde::Serialize) -> Self {
        let mut body = serde_json::to_vec_pretty(value).unwrap_or_default();
        body.push(b'\n');
        Self {
            code,
            json: true,
            config: None,
            log_position: None,
            body,
        }
    }

    pub fn text(body: Vec<u8>) -> Self {
        Self {
            code: 200,
            json: false,
            config: None,
            log_position: None,
            body,
        }
    }

    /// What goes before the body.
    pub fn head(&self, close: bool) -> Vec<u8> {
        use core::fmt::Write;
        let mut head = heapless::String::<512>::new();
        let kind = match self.json {
            true => "application/json",
            false => "text/plain; charset=utf-8",
        };
        let _ = write!(
            head,
            "HTTP/1.1 {} {}\r\nContent-Type: {kind}\r\nContent-Length: {}\r\n\
             Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n",
            self.code,
            reason(self.code),
            self.body.len()
        );
        if let Some(at) = self.log_position {
            let _ = write!(head, "Log-Position: {at}\r\n");
        }
        if let Some((generation, hash)) = &self.config {
            let hash = HashText(*hash);
            let _ = write!(
                head,
                "Config-Generation: {generation}\r\nConfig-Hash: {hash}\r\n"
            );
        }
        let _ = head.push_str(if close {
            "Connection: close\r\n\r\n"
        } else {
            "\r\n"
        });
        head.into_bytes().to_vec()
    }
}

fn reason(code: u16) -> &'static str {
    match code {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        411 => "Length Required",
        412 => "Precondition Failed",
        413 => "Content Too Large",
        421 => "Misdirected Request",
        422 => "Unprocessable Content",
        428 => "Precondition Required",
        431 => "Request Header Fields Too Large",
        501 => "Not Implemented",
        503 => "Service Unavailable",
        507 => "Insufficient Storage",
        _ => "Internal Server Error",
    }
}
