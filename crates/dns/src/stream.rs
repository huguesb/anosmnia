//! DNS over TCP: messages with a length in front (RFC 1035 section 4.2.2).

/// Collects the messages of one direction of a TCP connection. `N` is the
/// largest message accepted.
///
/// Before each message that it sends, the caller puts the length as two bytes
/// in network order. It should close connections that stay idle.
pub struct Stream<const N: usize> {
    prefix: [u8; 2],
    buf: [u8; N],
    /// Bytes received of the current message, including its length prefix.
    len: usize,
}

/// The other side announced an empty or too large message. The connection
/// cannot be used any further.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BadLength;

impl<const N: usize> Default for Stream<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> Stream<N> {
    pub const fn new() -> Self {
        Self {
            prefix: [0; 2],
            buf: [0; N],
            len: 0,
        }
    }

    /// Takes bytes from the front of `data`, up to the end of one message, and
    /// returns that message if it is complete. To be repeated until `data` is
    /// empty.
    pub fn receive(&mut self, data: &mut &[u8]) -> Result<Option<&[u8]>, BadLength> {
        while self.len < 2 {
            let Some((&first, rest)) = data.split_first() else {
                return Ok(None);
            };
            *data = rest;
            if let Some(slot) = self.prefix.get_mut(self.len) {
                *slot = first;
            }
            self.len = self.len.saturating_add(1);
        }
        let size = usize::from(u16::from_be_bytes(self.prefix));
        let have = self.len.saturating_sub(2);
        let place = self.buf.get_mut(have..size).ok_or(BadLength)?;
        if size == 0 {
            return Err(BadLength);
        }
        let take = place.len().min(data.len());
        let (now, rest) = data.split_at_checked(take).ok_or(BadLength)?;
        place.get_mut(..take).ok_or(BadLength)?.copy_from_slice(now);
        *data = rest;
        self.len = self.len.saturating_add(take);
        if take < size.saturating_sub(have) {
            return Ok(None);
        }
        self.len = 0;
        Ok(self.buf.get(..size))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn any_split_gives_the_same_messages() {
        let mut bytes = vec![];
        let messages = [&b"one"[..], b"2", b"threethree"];
        for m in messages {
            bytes.extend((m.len() as u16).to_be_bytes());
            bytes.extend(m);
        }
        for size in 1..=bytes.len() {
            let mut stream = Stream::<10>::new();
            let mut got = vec![];
            for mut part in bytes.chunks(size) {
                while !part.is_empty() {
                    if let Some(m) = stream.receive(&mut part).unwrap() {
                        got.push(m.to_vec());
                    }
                }
            }
            assert_eq!(got, messages);
        }
    }

    #[test]
    fn rejects_bad_lengths() {
        for mut bad in [&[0, 0, 1][..], &[0, 11, 1], &[255, 255, 1], &[0, 0]] {
            assert_eq!(Stream::<10>::new().receive(&mut bad), Err(BadLength));
        }
    }
}
