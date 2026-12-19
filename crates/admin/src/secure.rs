//! The encrypted channel: the interface the protocol needs, and its
//! implementation with the Noise IK handshake.

use aead::{Aead, Portable, TAG_LEN, counter_nonce};
use noise::{Incoming, Initiator, MESSAGE1_OVERHEAD, MESSAGE2_OVERHEAD, Protocol, Random};
use noise::{PublicKey, Secret, SecretKey};

/// Length of the two handshake messages, which carry no payload.
pub const MESSAGE1: usize = MESSAGE1_OVERHEAD;
pub const MESSAGE2: usize = MESSAGE2_OVERHEAD;

/// Both ends must agree on this. Change it with any change to the messages.
const PROTOCOL: Protocol<'static> = Protocol::ik(b"omnia admin 1");

/// One end of an established session. Messages arrive in the order they were
/// sent, or not at all.
pub trait Channel {
    /// Encrypts the first `len` bytes of `buffer` in place and returns the new
    /// length. `None` if the buffer is too small.
    fn seal(&mut self, buffer: &mut [u8], len: usize) -> Option<usize>;

    /// Decrypts `message` in place. `None` if it is not the next message.
    fn open<'b>(&mut self, message: &'b mut [u8]) -> Option<&'b mut [u8]>;
}

/// Answers handshakes.
pub trait Listener {
    type Channel: Channel;

    /// Reads message 1 and writes message 2 to the start of `out`. Returns the
    /// session, the client's public key and the length of message 2. Clients
    /// that are not `known` get nothing.
    ///
    /// Message 1 can be a recording. Only a message that opens in the new
    /// session proves that the client is there.
    fn accept(
        &mut self,
        message: &[u8],
        known: impl Fn(&[u8; 32]) -> bool,
        out: &mut [u8],
    ) -> Option<(Self::Channel, [u8; 32], usize)>;
}

/// The router's identity key and a random generator.
pub struct NoiseListener<R> {
    secret: SecretKey,
    public: PublicKey,
    random: R,
}

impl<R: Random> NoiseListener<R> {
    pub fn new(secret: SecretKey, random: R) -> Self {
        let public = secret.public();
        Self {
            secret,
            public,
            random,
        }
    }
}

/// Patterns without a pre-shared key ignore it.
fn no_psk() -> Secret {
    Secret::from_bytes([0; 32])
}

impl<R: Random> Listener for NoiseListener<R> {
    type Channel = NoiseChannel;

    fn accept(
        &mut self,
        message: &[u8],
        known: impl Fn(&[u8; 32]) -> bool,
        out: &mut [u8],
    ) -> Option<(NoiseChannel, [u8; 32], usize)> {
        let incoming = Incoming::read(PROTOCOL, &self.secret, &self.public, message).ok()?;
        let remote = *incoming.remote();
        known(&remote.0).then_some(())?;
        let shared = self.secret.agree(&remote).ok()?;
        let (responder, _) = incoming.accept(&shared, &mut []).ok()?;
        let (keys, len) = responder
            .reply(&mut self.random, &no_psk(), &[], out)
            .ok()?;
        Some((NoiseChannel::new(keys), remote.0, len))
    }
}

/// The client's side of the handshake.
pub struct NoiseCaller<'a> {
    secret: &'a SecretKey,
    state: Initiator<'static>,
}

impl<'a> NoiseCaller<'a> {
    /// Returns message 1 for the router with this public key.
    pub fn start(
        secret: &'a SecretKey,
        router: &[u8; 32],
        random: &mut impl Random,
    ) -> Option<(Self, [u8; MESSAGE1])> {
        let router = PublicKey(*router);
        let shared = secret.agree(&router).ok()?;
        let mut message = [0; MESSAGE1];
        let own = secret.public();
        let (state, _) =
            Initiator::start(PROTOCOL, &own, &router, &shared, random, &[], &mut message).ok()?;
        Some((Self { secret, state }, message))
    }

    /// Reads message 2, which only the router could have made.
    pub fn finish(self, message: &[u8]) -> Option<NoiseChannel> {
        let done = self.state.finish(self.secret, &no_psk(), message, &mut []);
        let (keys, _) = done.ok()?;
        Some(NoiseChannel::new(keys))
    }
}

pub struct NoiseChannel {
    keys: noise::Transport,
    sent: u64,
    received: u64,
}

impl NoiseChannel {
    fn new(keys: noise::Transport) -> Self {
        Self {
            keys,
            sent: 0,
            received: 0,
        }
    }
}

impl Channel for NoiseChannel {
    fn seal(&mut self, buffer: &mut [u8], len: usize) -> Option<usize> {
        let (data, rest) = buffer.split_at_mut_checked(len)?;
        let tag_out = rest.first_chunk_mut::<TAG_LEN>()?;
        let next = self.sent.checked_add(1)?;
        let nonce = counter_nonce(self.sent);
        self.sent = next;
        *tag_out = Portable.seal(self.keys.send.as_bytes(), &nonce, &[], data);
        len.checked_add(TAG_LEN)
    }

    fn open<'b>(&mut self, message: &'b mut [u8]) -> Option<&'b mut [u8]> {
        let (data, tag) = message.split_last_chunk_mut::<TAG_LEN>()?;
        let nonce = counter_nonce(self.received);
        let key = self.keys.receive.as_bytes();
        Portable.open(key, &nonce, &[], data, tag).ok()?;
        self.received = self.received.checked_add(1)?;
        Some(data)
    }
}
