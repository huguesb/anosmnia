//! Who may vouch for a server.

use core::fmt;
use core::str::FromStr;
use core::time::Duration;

use alloc::vec::Vec;

use rustls::CertificateError;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use webpki::{EndEntityCert, KeyUsage, anchor_from_trusted_cert};

use crate::provider::ALGORITHMS;

macro_rules! authorities {
    ($($name:ident $text:literal [$($root:literal)*];)*) => {
        /// An organization that signs certificates, with its public roots. Servers are
        /// tied to one of them, so that no other can speak for them.
        #[derive(Clone, Copy, PartialEq, Eq, Debug)]
        pub enum Authority {
            $($name,)*
            /// A root of our own, in DER.
            #[cfg(feature = "server")]
            Test(&'static [u8]),
        }

        impl Authority {
            /// All that a config can name.
            pub const ALL: &[Self] = &[$(Self::$name),*];

            pub fn name(self) -> &'static str {
                match self {
                    $(Self::$name => $text,)*
                    #[cfg(feature = "server")]
                    Self::Test(_) => "test",
                }
            }

            /// Its roots, each a certificate in DER.
            pub fn roots(self) -> Vec<&'static [u8]> {
                #[cfg(feature = "lab")]
                if let Some(root) = LAB_ROOT {
                    return [root].to_vec();
                }
                match self {
                    $(Self::$name => [
                        $(&include_bytes!(concat!("../roots/", $root, ".der"))[..]),*
                    ].to_vec(),)*
                    #[cfg(feature = "server")]
                    Self::Test(root) => [root].to_vec(),
                }
            }
        }
    };
}

/// For the servers of a test, whose key everybody knows: the only root there is then, for
/// all authorities. tools/build refuses it in a release.
#[cfg(feature = "lab")]
const LAB_ROOT: Option<&[u8]> = Some(include_bytes!(env!("TIME_ROOT")));

// The files are certificates as Mozilla's list has them, except for the last two of ISRG:
// those are from letsencrypt.org, have signatures of the first two, and the same
// fingerprints in the CCADB. docs/architecture.md, section 9.6, says when they end.
authorities! {
    Isrg "isrg" ["isrg-x1" "isrg-x2" "isrg-ye" "isrg-yr"];
    SslCom "ssl.com" ["sslcom-ecc" "sslcom-rsa" "sslcom-ecc-2022" "sslcom-rsa-2022"];
    Harica "harica" ["harica-rsa-2015" "harica-ecc-2015" "harica-rsa-2021" "harica-ecc-2021"];
    DigiCert "digicert" ["digicert-g2" "digicert-g3" "digicert-ecc-g5" "digicert-rsa-g5"];
    Google "google" ["google-r1" "google-r4"];
    Sectigo "sectigo" [
        "sectigo-r46" "sectigo-e46" "sectigo-usertrust-rsa" "sectigo-usertrust-ecc"
    ];
}

impl fmt::Display for Authority {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// There is no authority with this name.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Unknown;

impl FromStr for Authority {
    type Err = Unknown;
    fn from_str(name: &str) -> Result<Self, Unknown> {
        let mut all = Self::ALL.iter().copied();
        all.find(|a| a.name() == name).ok_or(Unknown)
    }
}

/// How many certificates we look at. Usual are two to four.
const MAX_CHAIN: usize = 8;

/// Why a certificate proves nothing.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Untrusted {
    /// It is broken, or not for a server, or its signature is wrong.
    Bad,
    OtherName,
    OtherAuthority,
    /// Not the one that we know.
    OtherKey,
    Expired,
    NotValidYet,
}

impl From<webpki::Error> for Untrusted {
    fn from(e: webpki::Error) -> Self {
        match e {
            webpki::Error::CertExpired { .. } => Self::Expired,
            webpki::Error::CertNotValidYet { .. } => Self::NotValidYet,
            webpki::Error::CertNotValidForName(_) => Self::OtherName,
            webpki::Error::UnknownIssuer => Self::OtherAuthority,
            _ => Self::Bad,
        }
    }
}

// On its way through rustls it has this form.
impl From<Untrusted> for CertificateError {
    fn from(why: Untrusted) -> Self {
        match why {
            Untrusted::Bad => Self::BadEncoding,
            Untrusted::OtherName => Self::NotValidForName,
            Untrusted::OtherAuthority => Self::UnknownIssuer,
            Untrusted::OtherKey => Self::ApplicationVerificationFailure,
            Untrusted::Expired => Self::Expired,
            Untrusted::NotValidYet => Self::NotValidYet,
        }
    }
}

impl From<CertificateError> for Untrusted {
    fn from(why: CertificateError) -> Self {
        match why {
            CertificateError::NotValidForName => Self::OtherName,
            CertificateError::UnknownIssuer => Self::OtherAuthority,
            CertificateError::ApplicationVerificationFailure => Self::OtherKey,
            CertificateError::Expired => Self::Expired,
            CertificateError::NotValidYet => Self::NotValidYet,
            _ => Self::Bad,
        }
    }
}

impl Authority {
    /// Checks that this authority vouches for a server at a time, in seconds since 1970.
    /// The server's own certificate comes first.
    pub fn check(
        self,
        name: &str,
        chain: &[CertificateDer<'_>],
        time_s: u64,
    ) -> Result<(), Untrusted> {
        check(&self.roots(), name, chain, time_s)
    }
}

/// The same for these roots, each a certificate in DER.
pub fn check(
    roots: &[&[u8]],
    name: &str,
    chain: &[CertificateDer<'_>],
    time_s: u64,
) -> Result<(), Untrusted> {
    let (own, others) = chain.split_first().ok_or(Untrusted::Bad)?;
    if others.len() >= MAX_CHAIN {
        return Err(Untrusted::Bad);
    }
    let roots: Vec<_> = roots.iter().map(|r| CertificateDer::from(*r)).collect();
    let roots: Vec<_> = roots
        .iter()
        .filter_map(|root| anchor_from_trusted_cert(root).ok())
        .collect();
    let certificate = EndEntityCert::try_from(own)?;
    let name = ServerName::try_from(name).map_err(|_| Untrusted::OtherName)?;
    certificate.verify_is_valid_for_subject_name(&name)?;
    certificate.verify_for_usage(
        ALGORITHMS.all,
        &roots,
        others,
        UnixTime::since_unix_epoch(Duration::from_secs(time_s)),
        KeyUsage::server_auth(),
        None,
        None,
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_roots_can_be_used() {
        for root in Authority::ALL.iter().flat_map(|a| a.roots()) {
            let root = CertificateDer::from(root);
            assert!(anchor_from_trusted_cert(&root).is_ok());
        }
    }
}
