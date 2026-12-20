//! Who may vouch for a server.

use core::fmt;
use core::str::FromStr;
use core::sync::atomic::{AtomicU32, Ordering};
use core::time::Duration;

use alloc::vec::Vec;

use rustls::CertificateError;
use rustls::pki_types::{
    AlgorithmIdentifier, CertificateDer, InvalidSignature, ServerName,
    SignatureVerificationAlgorithm, UnixTime,
};
use webpki::{EndEntityCert, KeyUsage, anchor_from_trusted_cert};

use crate::connection::MAX_OTHERS;
use crate::provider::ALGORITHMS;

macro_rules! authorities {
    ($($name:ident $text:literal [$($root:literal)*];)*) => {
        /// An organization that signs certificates, with its public roots. Servers are
        /// tied to one of them, so that no other can speak for them.
        #[derive(Clone, Copy, PartialEq, Eq, Debug)]
        pub enum Authority {
            $($name,)*
            /// A root of our own, in DER.
            #[cfg(any(test, feature = "server"))]
            Test(&'static [u8]),
        }

        impl Authority {
            /// All that a config can name.
            pub const ALL: &[Self] = &[$(Self::$name),*];

            pub fn name(self) -> &'static str {
                match self {
                    $(Self::$name => $text,)*
                    #[cfg(any(test, feature = "server"))]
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
                    #[cfg(any(test, feature = "server"))]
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

/// So many signatures are checked for one chain. Real ones need two or three. One takes a
/// core of the router up to 18 ms, and webpki would allow 100: enough for somebody who sends
/// certificates that all have the name of a root.
const MAX_CHECKS: u32 = 6;

/// An algorithm that fails without any work once the checks are used up.
#[derive(Debug)]
struct Limited<'a> {
    algorithm: &'static dyn SignatureVerificationAlgorithm,
    left: &'a AtomicU32,
}

impl SignatureVerificationAlgorithm for Limited<'_> {
    fn verify_signature(
        &self,
        key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        // Only one thread has this counter. The trait asks for more than we need.
        let left = self.left.load(Ordering::Relaxed);
        let left = left.checked_sub(1).ok_or(InvalidSignature)?;
        self.left.store(left, Ordering::Relaxed);
        self.algorithm.verify_signature(key, message, signature)
    }

    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        self.algorithm.public_key_alg_id()
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        self.algorithm.signature_alg_id()
    }
}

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

/// Whether this is a certificate, in DER, that can be a root.
pub fn is_certificate(der: &[u8]) -> bool {
    anchor_from_trusted_cert(&CertificateDer::from(der)).is_ok()
}

/// The same as [`Authority::check`] for these roots, each a certificate in DER.
pub fn check(
    roots: &[&[u8]],
    name: &str,
    chain: &[CertificateDer<'_>],
    time_s: u64,
) -> Result<(), Untrusted> {
    check_within(&AtomicU32::new(MAX_CHECKS), roots, name, chain, time_s)
}

/// Takes one from `left` for each signature that it checks.
fn check_within(
    left: &AtomicU32,
    roots: &[&[u8]],
    name: &str,
    chain: &[CertificateDer<'_>],
    time_s: u64,
) -> Result<(), Untrusted> {
    let (own, others) = chain.split_first().ok_or(Untrusted::Bad)?;
    if others.len() > MAX_OTHERS {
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
    let limited = |algorithm: &&'static dyn SignatureVerificationAlgorithm| Limited {
        algorithm: *algorithm,
        left,
    };
    let algorithms: Vec<_> = ALGORITHMS.all.iter().map(limited).collect();
    let algorithms: Vec<&dyn SignatureVerificationAlgorithm> =
        algorithms.iter().map(|a| a as _).collect();
    certificate.verify_for_usage(
        &algorithms,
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
    use crate::testing::TestAuthority;
    use rustls::pki_types::pem::PemObject;
    use std::string::String;

    /// How many signatures a check looks at, if it may look at so many.
    fn checks(
        most: u32,
        authority: Authority,
        host: &str,
        chain: &[CertificateDer<'_>],
    ) -> (u32, Result<(), Untrusted>) {
        let left = AtomicU32::new(most);
        let result = check_within(&left, &authority.roots(), host, chain, 1_797_750_000);
        (most - left.into_inner(), result)
    }

    /// Of our time servers and of Let's Encrypt.
    #[test]
    fn real_chains_are_well_within_the_limits() {
        let mut names = 0;
        for folder in ["tests/chains", "../nts/tests/chains"] {
            let folder = std::format!("{}/{folder}", env!("CARGO_MANIFEST_DIR"));
            for file in std::fs::read_dir(folder).unwrap() {
                let path = file.unwrap().path();
                let chain: Vec<_> = CertificateDer::pem_file_iter(&path)
                    .unwrap()
                    .map(|c| c.unwrap())
                    .collect();
                assert!(chain.len() - 1 < MAX_OTHERS, "{path:?}");
                let name = path.file_stem().unwrap().to_str().unwrap();
                let host = match name.contains('.') {
                    true => String::from(name),
                    false => std::format!("valid.{name}.test-certs.letsencrypt.org"),
                };
                let mut good = 0;
                for authority in Authority::ALL {
                    let (count, result) = checks(100, *authority, &host, &chain);
                    assert!(count <= MAX_CHECKS / 2, "{name}: {count}");
                    good += u32::from(result.is_ok());
                }
                assert_eq!(good, 1, "{name}");
                names += 1;
            }
        }
        assert_eq!(names, 9);
    }

    /// Whoever makes certificates with the names of the root gives us many ways to try.
    #[test]
    fn strangers_cannot_keep_us_busy() {
        let own = TestAuthority::new(1);
        let mut most = 0;
        for others in 0..=MAX_OTHERS {
            let chain = own.imitated("a.example", others);
            let (count, result) = checks(1000, own.authority(), "a.example", &chain);
            assert!(result.is_err());
            most = most.max(count);
            let (count, result) = checks(MAX_CHECKS, own.authority(), "a.example", &chain);
            assert!(count <= MAX_CHECKS && result.is_err());
            let result = own.authority().check("a.example", &chain, 1_797_750_000);
            assert!(result.is_err());
        }
        assert!(most > 5 * MAX_CHECKS, "that was no attack: {most}");
        let more = own.imitated("a.example", MAX_OTHERS + 1);
        let (count, result) = checks(1000, own.authority(), "a.example", &more);
        assert_eq!((count, result), (0, Err(Untrusted::Bad)));
    }

    #[test]
    fn what_is_no_certificate() {
        let own = TestAuthority::new(1);
        assert!(is_certificate(own.root()));
        assert!(!is_certificate(&own.root()[..100]));
        assert!(!is_certificate(
            &[&[0x30, 0x82, 0, 200][..], &[0xaa; 200]].concat()
        ));
    }

    #[test]
    fn all_roots_can_be_used() {
        for root in Authority::ALL.iter().flat_map(|a| a.roots()) {
            let root = CertificateDer::from(root);
            assert!(anchor_from_trusted_cert(&root).is_ok());
        }
    }
}
