//! X25519MLKEM768: a session stays secret as long as one of the two holds. ML-KEM is
//! for whoever records it now and has a quantum computer later.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::convert::Infallible;

use ml_kem::kem::Encapsulate;
use ml_kem::kem::common::rand_core::{TryCryptoRng, TryRng};
use ml_kem::ml_kem_768::EncapsulationKey;
use rustls::crypto::{ActiveKeyExchange, CompletedKeyExchange, SharedSecret, SupportedKxGroup};
use rustls::ffdhe_groups::FfdheGroup;
use rustls::{Error, NamedGroup, PeerMisbehaved};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::provider::Random;

/// The client's half begins with an ML-KEM key of this length, ours with a ciphertext.
const ENCAPSULATION_KEY: usize = 1184;

#[derive(Debug)]
pub struct Hybrid(pub Random);

fn invalid() -> Error {
    PeerMisbehaved::InvalidKeyShare.into()
}

impl Hybrid {
    fn x25519(&self) -> StaticSecret {
        let mut secret = Zeroizing::new([0; 32]);
        (self.0)(secret.as_mut_slice());
        StaticSecret::from(*secret)
    }
}

/// Both secrets, in the order that the standard says.
fn combine(ml_kem: &[u8], own: &StaticSecret, other: &[u8]) -> Result<SharedSecret, Error> {
    let other: [u8; 32] = other.try_into().map_err(|_| invalid())?;
    let x25519 = own.diffie_hellman(&other.into());
    if !x25519.was_contributory() {
        return Err(invalid());
    }
    let mut both = Vec::with_capacity(64); // so that no copy stays behind
    both.extend_from_slice(ml_kem);
    both.extend_from_slice(x25519.as_bytes());
    Ok(both.into())
}

impl SupportedKxGroup for Hybrid {
    #[cfg(not(feature = "initiate"))]
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        Err(Error::General("only for servers".into()))
    }

    #[cfg(feature = "initiate")]
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        Ok(Box::new(client::Started::new(self)))
    }

    /// The server's part.
    fn start_and_complete(&self, share: &[u8]) -> Result<CompletedKeyExchange, Error> {
        let (key, other) = share
            .split_at_checked(ENCAPSULATION_KEY)
            .ok_or_else(invalid)?;
        let key = key.try_into().map_err(|_| invalid())?;
        let key = EncapsulationKey::new(&key).map_err(|_| invalid())?;
        let (ciphertext, secret) = key.encapsulate_with_rng(&mut Numbers(self.0));
        let secret = Zeroizing::new(secret);
        let own = self.x25519();
        let mut pub_key = ciphertext.to_vec();
        pub_key.extend_from_slice(PublicKey::from(&own).as_bytes());
        Ok(CompletedKeyExchange {
            group: self.name(),
            pub_key,
            secret: combine(&secret, &own, other)?,
        })
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
}

struct Numbers(Random);

impl TryRng for Numbers {
    type Error = Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        let mut bytes = [0; 4];
        (self.0)(&mut bytes);
        Ok(u32::from_le_bytes(bytes))
    }
    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        let mut bytes = [0; 8];
        (self.0)(&mut bytes);
        Ok(u64::from_le_bytes(bytes))
    }
    fn try_fill_bytes(&mut self, out: &mut [u8]) -> Result<(), Infallible> {
        (self.0)(out);
        Ok(())
    }
}

impl TryCryptoRng for Numbers {}

#[cfg(feature = "initiate")]
mod client {
    use ml_kem::kem::{Decapsulate, KeyExport};
    use ml_kem::ml_kem_768::DecapsulationKey;

    use super::*;

    const CIPHERTEXT: usize = 1088;

    pub struct Started {
        ml_kem: DecapsulationKey,
        x25519: StaticSecret,
        share: Vec<u8>,
    }

    impl Started {
        pub fn new(hybrid: &Hybrid) -> Self {
            let mut seed = Zeroizing::new([0; 64]);
            (hybrid.0)(seed.as_mut_slice());
            let ml_kem = DecapsulationKey::from_seed((*seed).into());
            let x25519 = hybrid.x25519();
            let mut share = ml_kem.encapsulation_key().to_bytes().to_vec();
            share.extend_from_slice(PublicKey::from(&x25519).as_bytes());
            Self {
                ml_kem,
                x25519,
                share,
            }
        }
    }

    impl ActiveKeyExchange for Started {
        fn complete(self: Box<Self>, share: &[u8]) -> Result<SharedSecret, Error> {
            let (ciphertext, other) = share.split_at_checked(CIPHERTEXT).ok_or_else(invalid)?;
            let secret = self.ml_kem.decapsulate_slice(ciphertext);
            let secret = Zeroizing::new(secret.map_err(|_| invalid())?);
            combine(&secret, &self.x25519, other)
        }
        /// For servers without the hybrid, if the provider has X25519 on its own too.
        fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
            let x25519 = self.share.last_chunk::<32>()?;
            Some((NamedGroup::X25519, x25519))
        }
        fn complete_hybrid_component(self: Box<Self>, other: &[u8]) -> Result<SharedSecret, Error> {
            combine(&[], &self.x25519, other)
        }
        fn pub_key(&self) -> &[u8] {
            &self.share
        }
        fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
            None
        }
        fn group(&self) -> NamedGroup {
            NamedGroup::X25519MLKEM768
        }
    }
}
