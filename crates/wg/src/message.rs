//! Layout of the handshake messages. All integers are little-endian.
//!
//! | Message | Bytes |
//! |---|---|
//! | 1 initiation | type 4, sender 4, Noise 108, mac1 16, mac2 16 |
//! | 2 response | type 4, sender 4, receiver 4, Noise 48, mac1 16, mac2 16 |
//! | 3 cookie reply | type 4, receiver 4, nonce 24, sealed cookie 32 |
//! | 4 data | type 4, receiver 4, counter 8, sealed packet |

pub(crate) const INITIATION_LEN: usize = 148;
pub(crate) const RESPONSE_LEN: usize = 92;
pub(crate) const COOKIE_LEN: usize = 64;
pub(crate) const TIMESTAMP_LEN: usize = 12;

pub(crate) const INITIATION: u32 = 1;
pub(crate) const RESPONSE: u32 = 2;
pub(crate) const COOKIE: u32 = 3;
pub(crate) const DATA: u32 = 4;

pub(crate) enum Message<'a> {
    Initiation {
        sender: u32,
        noise: &'a [u8],
    },
    Response {
        sender: u32,
        receiver: u32,
        noise: &'a [u8],
    },
    Cookie {
        receiver: u32,
        nonce: &'a [u8; 24],
        sealed: &'a [u8],
    },
}

fn word(input: &mut &[u8]) -> Option<u32> {
    let (head, tail) = input.split_first_chunk::<4>()?;
    *input = tail;
    Some(u32::from_le_bytes(*head))
}

/// The random numbers in a handshake message or a cookie: its sender's, and that of the
/// message that it answers.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Numbers {
    pub own: Option<u32>,
    pub answers: Option<u32>,
}

/// `None` if this cannot be one, by its type and length.
pub fn numbers(packet: &[u8]) -> Option<Numbers> {
    let (own, answers) = match parse(packet)? {
        Message::Initiation { sender, .. } => (Some(sender), None),
        Message::Response {
            sender, receiver, ..
        } => (Some(sender), Some(receiver)),
        Message::Cookie { receiver, .. } => (None, Some(receiver)),
    };
    Some(Numbers { own, answers })
}

/// Accepts exactly the lengths and types above. The three reserved bytes are
/// part of the type word, so they are checked to be zero.
pub(crate) fn parse(packet: &[u8]) -> Option<Message<'_>> {
    let mut input = packet;
    let kind = word(&mut input)?;
    match (kind, packet.len()) {
        (INITIATION, INITIATION_LEN) => Some(Message::Initiation {
            sender: word(&mut input)?,
            noise: input.get(..108)?,
        }),
        (RESPONSE, RESPONSE_LEN) => Some(Message::Response {
            sender: word(&mut input)?,
            receiver: word(&mut input)?,
            noise: input.get(..48)?,
        }),
        (COOKIE, COOKIE_LEN) => {
            let receiver = word(&mut input)?;
            let (nonce, sealed) = input.split_first_chunk()?;
            Some(Message::Cookie {
                receiver,
                nonce,
                sealed,
            })
        }
        _ => None,
    }
}

/// Writes the leading words of a message and returns the rest of the buffer.
pub(crate) fn header<const N: usize>(out: &mut [u8], words: [u32; N]) -> &mut [u8] {
    let (head, tail) = out
        .as_chunks_mut::<4>()
        .0
        .split_at_mut_checked(N)
        .unwrap_or_default();
    for (d, w) in head.iter_mut().zip(words) {
        *d = w.to_le_bytes();
    }
    tail.as_flattened_mut()
}
