//! Who may vouch for a server.

use core::fmt;
use core::str::FromStr;
use core::time::Duration;

use alloc::vec::Vec;

use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use webpki::{EndEntityCert, KeyUsage, anchor_from_trusted_cert};

use crate::problem::Problem;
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

            fn roots(self) -> Vec<&'static [u8]> {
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

// The files are certificates as Mozilla's list has them.
authorities! {
    Isrg "isrg" ["isrg-x1" "isrg-x2"];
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

impl Authority {
    /// Checks that this authority vouches for a server at a time, in seconds since 1970.
    /// The server's own certificate comes first.
    pub fn check(
        self,
        name: &str,
        chain: &[CertificateDer<'_>],
        time_s: u64,
    ) -> Result<(), Problem> {
        let (own, others) = chain.split_first().ok_or(Problem::BadCertificate)?;
        if others.len() >= MAX_CHAIN {
            return Err(Problem::BadCertificate);
        }
        let roots: Vec<_> = self.roots().into_iter().map(CertificateDer::from).collect();
        let roots: Vec<_> = roots
            .iter()
            .filter_map(|root| anchor_from_trusted_cert(root).ok())
            .collect();
        let certificate = EndEntityCert::try_from(own).map_err(problem)?;
        let name = ServerName::try_from(name).map_err(|_| Problem::OtherName)?;
        certificate
            .verify_is_valid_for_subject_name(&name)
            .map_err(problem)?;
        certificate
            .verify_for_usage(
                ALGORITHMS.all,
                &roots,
                others,
                UnixTime::since_unix_epoch(Duration::from_secs(time_s)),
                KeyUsage::server_auth(),
                None,
                None,
            )
            .map_err(problem)?;
        Ok(())
    }
}

fn problem(e: webpki::Error) -> Problem {
    match e {
        webpki::Error::CertExpired { .. } => Problem::Expired,
        webpki::Error::CertNotValidYet { .. } => Problem::NotValidYet,
        webpki::Error::CertNotValidForName(_) => Problem::OtherName,
        webpki::Error::UnknownIssuer => Problem::OtherAuthority,
        _ => Problem::BadCertificate,
    }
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
