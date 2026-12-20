//! Why there is no time from a server, for the status and the log.

use core::fmt;

use webtls::{Failure, Untrusted};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Problem {
    /// Its name was not found.
    NoName,
    /// It does not accept a connection.
    NoConnection,
    /// It did not finish the TLS handshake, or not as we want it.
    NoHandshake,
    /// It has proven nothing with its certificate.
    BadCertificate,
    /// The certificate is for another name.
    OtherName,
    /// The certificate comes from another authority than the config says.
    OtherAuthority,
    /// The certificate has expired at the time that the server claims.
    Expired,
    /// The certificate is not valid yet at the time that the server claims.
    NotValidYet,
    /// It did not keep to NTS.
    BadExchange,
    /// It wants no more questions, or not from us.
    Refused,
    /// It does not know its own cookie any more. The next attempt gets new ones.
    OldCookie,
    /// No answer to a question about the time.
    NoAnswer,
    /// The answer took so long that it says little.
    Late,
    /// It does not know the time itself.
    NotSynchronized,
    /// Most other servers say something else.
    Disagrees,
    /// The place that it named for questions was not found, or is in a private network.
    NoPlace,
}

impl Problem {
    /// All, in the order of their numbers.
    pub const ALL: [Self; 16] = [
        Self::NoName,
        Self::NoConnection,
        Self::NoHandshake,
        Self::BadCertificate,
        Self::OtherName,
        Self::OtherAuthority,
        Self::Expired,
        Self::NotValidYet,
        Self::BadExchange,
        Self::Refused,
        Self::OldCookie,
        Self::NoAnswer,
        Self::Late,
        Self::NotSynchronized,
        Self::Disagrees,
        Self::NoPlace,
    ];
}

impl From<Untrusted> for Problem {
    fn from(why: Untrusted) -> Self {
        match why {
            // We know no keys of servers for the time.
            Untrusted::Bad | Untrusted::OtherKey => Self::BadCertificate,
            Untrusted::OtherName => Self::OtherName,
            Untrusted::OtherAuthority => Self::OtherAuthority,
            Untrusted::Expired => Self::Expired,
            Untrusted::NotValidYet => Self::NotValidYet,
        }
    }
}

impl From<Failure> for Problem {
    fn from(why: Failure) -> Self {
        match why {
            Failure::Handshake => Self::NoHandshake,
            Failure::Untrusted(why) => why.into(),
            Failure::TooMuch => Self::BadExchange,
        }
    }
}

impl fmt::Display for Problem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NoName => "its name was not found",
            Self::NoConnection => "no connection",
            Self::NoHandshake => "the TLS handshake did not succeed",
            Self::BadCertificate => "its certificate proves nothing",
            Self::OtherName => "its certificate is for another name",
            Self::OtherAuthority => "its certificate is from another authority",
            Self::Expired => "its certificate had expired at the time it claims",
            Self::NotValidYet => "its certificate was not valid yet at the time it claims",
            Self::BadExchange => "it does not keep to NTS",
            Self::Refused => "it refuses to answer us",
            Self::OldCookie => "it does not accept its own cookie any more",
            Self::NoAnswer => "no answer",
            Self::Late => "its answers take too long",
            Self::NotSynchronized => "it does not know the time",
            Self::Disagrees => "most others say another time",
            Self::NoPlace => "the place that it names was not found",
        })
    }
}
