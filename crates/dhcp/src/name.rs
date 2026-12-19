//! Host names claimed by clients, reduced to DNS labels.

const MAX: usize = 63;

/// Names that other software gives a special meaning. A client that could
/// claim `wpad` would become the web proxy of others on the LAN.
const REFUSED: [&str; 3] = ["wpad", "isatap", "localhost"];

/// A lower-case host name label, or empty for "no name".
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Label {
    len: u8,
    bytes: [u8; MAX],
}

impl Label {
    pub const EMPTY: Self = Self {
        len: 0,
        bytes: [0; MAX],
    };

    /// Keeps the part before the first dot. Apostrophes are dropped, and each
    /// run of other characters a host name cannot have becomes one hyphen.
    pub fn from_client(raw: &[u8]) -> Self {
        let mut label = Self::EMPTY;
        let mut gap = false;
        for &c in raw.iter().take_while(|&&c| c != b'.' && c != 0) {
            if c == b'\'' {
                continue;
            }
            if !c.is_ascii_alphanumeric() {
                gap = true;
                continue;
            }
            if gap && label.len > 0 {
                label.push(b'-');
            }
            gap = false;
            label.push(c.to_ascii_lowercase());
        }
        while label.as_str().ends_with('-') {
            label.len = label.len.saturating_sub(1);
        }
        if REFUSED.contains(&label.as_str()) {
            return Self::EMPTY;
        }
        label
    }

    fn push(&mut self, c: u8) {
        if let Some(slot) = self.bytes.get_mut(usize::from(self.len)) {
            *slot = c;
            self.len = self.len.saturating_add(1);
        }
    }

    pub fn as_str(&self) -> &str {
        let bytes = self.bytes.get(..self.len.into()).unwrap_or_default();
        core::str::from_utf8(bytes).unwrap_or_default()
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reduces_to_a_label() {
        let long = [b'a'; 80];
        for (raw, want) in [
            (&b"nas"[..], "nas"),
            (b"NAS.example.org", "nas"),
            (b"Hugues's iPhone", "huguess-iphone"),
            (b"--a__b--", "a-b"),
            ("caf\u{e9} \u{1f600}x".as_bytes(), "caf-x"),
            (b"a\0b", "a"),
            (b"", ""),
            (b"...", ""),
            (b"\xff\xfe", ""),
            (b"WPAD", ""),
            (&long, &"a".repeat(63)),
        ] {
            assert_eq!(Label::from_client(raw).as_str(), want);
        }
        // Cutting at 63 characters must not leave a trailing hyphen.
        let cut = [&[b'a'; 62][..], b"-b"].concat();
        assert_eq!(Label::from_client(&cut).as_str(), "a".repeat(62));
    }
}
