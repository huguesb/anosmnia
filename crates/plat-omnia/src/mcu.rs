//! The board's microcontroller. Used only for its random number generator.
use crate::i2c::{I2c, I2cError};
use core::task::Poll;

const MUX: u8 = 0x70;
const MCU: u8 = 0x2a;
/// Selects the bus behind the multiplexer that the MCU is on.
const MUX_CHANNEL_0: u8 = 0x08;

const GET_STATUS: u8 = 0x01;
const GET_FEATURES: u8 = 0x10;
const COLLECT_ENTROPY: u8 = 0x28;
const HAS_FEATURES: u16 = 1 << 2;
const HAS_GENERATOR: u16 = 1 << 13;
/// Random bytes that the MCU hands out at once.
pub const ENTROPY_LEN: usize = 64;

/// The transfers that lead to random bytes: device, command, length of the
/// answer.
const TRANSFERS: [(u8, u8, usize); 4] = [
    (MUX, MUX_CHANNEL_0, 0),
    (MCU, GET_STATUS, 2),
    (MCU, GET_FEATURES, 2),
    // The number of bytes that are valid, then the bytes. They must be read in
    // one go, since the MCU forgets them after the transfer.
    (MCU, COLLECT_ENTROPY, 1 + ENTROPY_LEN),
];

/// The hardware random number generator.
///
/// The bytes come from the noise of an analogue converter. The MCU removes bias
/// and checks the numbers of ones and changes, so they need no more than hashing.
/// It collects them for about five seconds, from the last time that somebody took
/// them. U-Boot would do so just before it starts us, for a kaslr-seed, unless the
/// boot script gives it one (`loader/boot.cmd`).
pub struct Generator {
    i2c: I2c,
    /// Index of the transfer under way.
    current: Option<usize>,
}

impl Generator {
    #[allow(missing_docs)]
    pub const fn new(i2c: I2c) -> Self {
        Self { i2c, current: None }
    }

    /// Call every 0.1 ms or so until it is ready, which takes about 10 ms. Then
    /// the result is whether `out` has been filled. If not, there are not enough
    /// bytes yet, or something is wrong: try again a second later.
    pub fn poll(&mut self, out: &mut [u8; ENTROPY_LEN]) -> Poll<bool> {
        let Some(current) = self.current else {
            self.start(0);
            return Poll::Pending;
        };
        let answer = match self.i2c.poll() {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Ok(answer)) => answer,
            Poll::Ready(Err(I2cError)) => &[],
        };
        let has = |flag| matches!(answer, &[a, b] if u16::from_le_bytes([a, b]) & flag != 0);
        let good = match TRANSFERS[current] {
            (MUX, ..) => true,
            (_, GET_STATUS, _) => has(HAS_FEATURES),
            (_, GET_FEATURES, _) => has(HAS_GENERATOR),
            _ => false,
        };
        if good {
            self.start(current + 1);
            return Poll::Pending;
        }
        self.current = None;
        let Some((&count, bytes)) = answer.split_first() else {
            return Poll::Ready(false);
        };
        // A bus that is stuck gives the same byte again and again.
        let varied = bytes.iter().any(|b| *b != bytes[0]);
        let filled = bytes.len() == ENTROPY_LEN && usize::from(count) == ENTROPY_LEN && varied;
        if filled {
            out.copy_from_slice(bytes);
        }
        Poll::Ready(filled)
    }

    fn start(&mut self, i: usize) {
        let (device, command, len) = TRANSFERS[i];
        self.i2c.start(device, command, len);
        self.current = Some(i);
    }
}
