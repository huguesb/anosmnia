//! What the DHCP service tells others about each address of its pool.

use core::net::Ipv4Addr;
use dhcp::HwAddr;

/// Longest message.
pub const MAX_LEN: usize = 15 + 63;

/// Who has an address, or that nobody has it from the pool. Complete in itself, so repeating
/// it does no harm.
#[derive(Clone, Copy)]
pub struct Lease<'a> {
    pub address: Ipv4Addr,
    /// Whether whoever has it also has the IPv6 address that belongs to it.
    pub ipv6: bool,
    pub owner: Option<Owner<'a>>,
}

#[derive(Clone, Copy)]
pub struct Owner<'a> {
    pub hwaddr: HwAddr,
    /// When the lease ends, in seconds since boot.
    pub expiry_secs: u32,
    /// May be empty.
    pub name: &'a str,
}

impl<'a> Lease<'a> {
    pub fn encode(&self, out: &mut [u8; MAX_LEN]) -> usize {
        out[..4].copy_from_slice(&self.address.octets());
        out[4] = self.ipv6.into();
        let Some(owner) = &self.owner else { return 5 };
        out[5..11].copy_from_slice(&owner.hwaddr);
        out[11..15].copy_from_slice(&owner.expiry_secs.to_le_bytes());
        let name = owner.name.as_bytes();
        let len = name.len().min(MAX_LEN - 15);
        out[15..15 + len].copy_from_slice(&name[..len]);
        15 + len
    }

    pub fn decode(message: &'a [u8]) -> Option<Self> {
        let (&[a, b, c, d, ipv6], rest) = message.split_first_chunk::<5>()?;
        let owner = match rest.split_first_chunk::<6>() {
            None => None,
            Some((&hwaddr, rest)) => {
                let (&expiry, name) = rest.split_first_chunk::<4>()?;
                Some(Owner {
                    hwaddr,
                    expiry_secs: u32::from_le_bytes(expiry),
                    name: str::from_utf8(name).ok()?,
                })
            }
        };
        Some(Self {
            address: Ipv4Addr::new(a, b, c, d),
            ipv6: ipv6 != 0,
            owner,
        })
    }
}
