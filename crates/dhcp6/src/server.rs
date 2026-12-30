//! The server for the LAN. It keeps no state: the caller says which address a client may
//! have and for how long, which follows from its IPv4 lease.

use crate::HwAddr;
use crate::message::{Association, Message, Writer, duid, kind, option, status};
use core::net::Ipv6Addr;

/// What a client may have.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Grant {
    pub address: Ipv6Addr,
    /// For so many seconds.
    pub secs: u32,
}

/// What became of the client's address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Change {
    /// It has it for so many seconds from now on.
    Has(u32),
    /// It does not use it any more.
    Gone,
    /// Another device already has it, says the client.
    Taken,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Answer {
    /// Length of the message, for port 546 of the sender.
    pub len: usize,
    pub change: Option<Change>,
}

/// Answers a message to port 547. `own` is our Ethernet address, `lan` the network of the
/// LAN with 64 bits, and `grant` what the sender may have. Without an IPv4 lease that is
/// nothing: then a client that is new hears nothing either, and asks again a little later.
pub fn answer(
    own: HwAddr,
    lan: Ipv6Addr,
    grant: Option<Grant>,
    message: &[u8],
    out: &mut [u8],
) -> Option<Answer> {
    let m = Message::parse(message)?;
    let us = duid(own);
    let client = m.options.find(option::CLIENT_ID);
    // At most 128 bytes behind the type.
    if client.is_some_and(|c| !(3..=130).contains(&c.len())) {
        return None;
    }
    let to = m.options.find(option::SERVER_ID);
    let addressed = match m.kind {
        kind::SOLICIT | kind::CONFIRM | kind::REBIND => client.is_some() && to.is_none(),
        kind::REQUEST | kind::RENEW | kind::RELEASE | kind::DECLINE => {
            client.is_some() && to == Some(&us)
        }
        kind::INFORMATION_REQUEST => to.is_none_or(|to| to == us),
        _ => false,
    };
    if !addressed {
        return None;
    }
    let associations = || {
        let all = m.options.with(option::IA_NA);
        all.filter_map(Association::parse)
    };
    let rapid = m.options.find(option::RAPID_COMMIT).is_some();
    let answer = match m.kind {
        kind::SOLICIT if !rapid => kind::ADVERTISE,
        _ => kind::REPLY,
    };
    let mut w = Writer::new(out, answer, m.transaction);
    if let Some(client) = client {
        w.option(option::CLIENT_ID, client);
    }
    w.option(option::SERVER_ID, &us);
    let mut change = None;
    match m.kind {
        kind::SOLICIT | kind::REQUEST | kind::RENEW | kind::REBIND => {
            if m.kind == kind::SOLICIT {
                grant?;
                associations().next()?;
                if rapid {
                    w.option(option::RAPID_COMMIT, &[]);
                }
            }
            for (n, a) in associations().enumerate() {
                // There is one address for each device.
                let grant = grant.filter(|_| n == 0);
                associate(&mut w, &a, grant, m.kind);
                if let Some(g) = grant
                    && answer == kind::REPLY
                {
                    change = Some(Change::Has(g.secs));
                }
            }
            for a in m.options.with(option::IA_PD).filter_map(Association::parse) {
                w.nested(option::IA_PD, |w| {
                    w.put(&a.id);
                    w.put(&[0; 8]);
                    w.status(status::NO_PREFIX);
                });
            }
        }
        // Whether what it has fits this LAN, as after a cable was plugged in.
        kind::CONFIRM => {
            let network = |a: Ipv6Addr| a.to_bits() >> 64;
            // As many as there are: the client decides how many it sends.
            let (mut any, mut fits) = (false, true);
            for association in associations() {
                for a in association.addresses() {
                    any = true;
                    fits &= network(a) == network(lan);
                }
            }
            if !any {
                return None;
            }
            w.status(match fits {
                true => status::SUCCESS,
                false => status::NOT_ON_LINK,
            });
        }
        kind::RELEASE | kind::DECLINE => {
            let mine = |g: Grant| associations().any(|a| a.addresses().any(|x| x == g.address));
            if grant.is_some_and(mine) {
                change = Some(match m.kind {
                    kind::RELEASE => Change::Gone,
                    _ => Change::Taken,
                });
            }
            w.status(status::SUCCESS);
        }
        // There is nothing to say but that we are here.
        _ => {}
    }
    let len = w.finish()?;
    Some(Answer { len, change })
}

fn associate(w: &mut Writer, a: &Association, grant: Option<Grant>, request: u8) {
    let known = matches!(request, kind::RENEW | kind::REBIND);
    let secs = grant.map_or(0, |g| g.secs);
    w.nested(option::IA_NA, |w| {
        w.put(&a.id);
        // Half of the time and four fifths.
        w.put(&(secs / 2).to_be_bytes());
        w.put(&(secs / 5).saturating_mul(4).to_be_bytes());
        let mut address = |address: Ipv6Addr, secs: u32| {
            w.nested(option::IA_ADDRESS, |w| {
                w.put(&address.octets());
                w.put(&secs.to_be_bytes());
                w.put(&secs.to_be_bytes());
            });
        };
        if let Some(g) = grant {
            address(g.address, g.secs);
        }
        // What it has and may not keep. A handful fits.
        let gone = a
            .addresses()
            .filter(|a| grant.is_none_or(|g| g.address != *a));
        for a in gone.take(if known { 4 } else { 0 }) {
            address(a, 0);
        }
        if grant.is_none() && !known {
            w.status(status::NO_ADDRESSES);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    const OWN: HwAddr = [2, 0, 0, 0, 0, 1];
    const CLIENT: &[u8] = &[0, 4, 9, 9, 9];
    const LAN: Ipv6Addr = Ipv6Addr::new(0xfd00, 0, 0, 0xa, 0, 0, 0, 0);
    const PC: Ipv6Addr = Ipv6Addr::new(0xfd00, 0, 0, 0xa, 0, 0, 0xa01, 0x14);
    const OLD: Ipv6Addr = Ipv6Addr::new(0xfd00, 0, 0, 0xa, 0, 0, 0xa01, 0x99);
    const GRANT: Grant = Grant {
        address: PC,
        secs: 1000,
    };

    fn ask(kind: u8, server: Option<&[u8]>, has: &[Ipv6Addr], more: &[(u16, &[u8])]) -> Vec<u8> {
        let mut b = vec![0; 1500];
        let mut w = Writer::new(&mut b, kind, [1, 2, 3]);
        w.option(option::CLIENT_ID, CLIENT);
        if let Some(server) = server {
            w.option(option::SERVER_ID, server);
        }
        w.nested(option::IA_NA, |w| {
            w.put(&[0, 0, 0, 5, 0, 0, 0, 0, 0, 0, 0, 0]);
            for a in has {
                w.nested(option::IA_ADDRESS, |w| {
                    w.put(&a.octets());
                    w.put(&[0; 8]);
                });
            }
        });
        for (code, data) in more {
            w.option(*code, data);
        }
        let len = w.finish().unwrap();
        b.truncate(len);
        b
    }

    /// The kind of the answer, the addresses with their times, the error in the
    /// association and the change.
    type Got = (u8, Vec<(Ipv6Addr, u32)>, Option<u16>, Option<Change>);

    fn got(grant: Option<Grant>, message: &[u8]) -> Option<Got> {
        let mut out = [0; crate::MAX_MESSAGE];
        let a = answer(OWN, LAN, grant, message, &mut out)?;
        let m = Message::parse(&out[..a.len]).unwrap();
        assert_eq!(m.transaction, [1, 2, 3]);
        assert_eq!(m.options.find(option::CLIENT_ID), Some(CLIENT));
        assert_eq!(m.options.find(option::SERVER_ID), Some(&duid(OWN)[..]));
        let ia = m.options.find(option::IA_NA).and_then(Association::parse);
        let mut error = m.options.error();
        let mut all = vec![];
        if let Some(ia) = ia {
            assert_eq!(ia.id, [0, 0, 0, 5]);
            assert!(ia.renew <= ia.rebind);
            error = error.or(ia.options.error());
            for a in ia.options.with(option::IA_ADDRESS) {
                let secs = u32::from_be_bytes(a[20..24].try_into().unwrap());
                let address: [u8; 16] = a[..16].try_into().unwrap();
                all.push((address.into(), secs));
            }
        }
        Some((m.kind, all, error, a.change))
    }

    #[test]
    fn a_new_client() {
        let us = duid(OWN);
        let solicit = ask(kind::SOLICIT, None, &[], &[]);
        let has = Some(Change::Has(1000));
        let offer = (kind::ADVERTISE, vec![(PC, 1000)], None, None);
        assert_eq!(got(Some(GRANT), &solicit), Some(offer));
        let request = ask(kind::REQUEST, Some(&us), &[PC], &[]);
        let reply = (kind::REPLY, vec![(PC, 1000)], None, has);
        assert_eq!(got(Some(GRANT), &request), Some(reply.clone()));
        // At once, if it says so.
        let rapid = ask(kind::SOLICIT, None, &[], &[(option::RAPID_COMMIT, &[])]);
        assert_eq!(got(Some(GRANT), &rapid), Some(reply));
        // Without an IPv4 lease there is nothing yet.
        assert_eq!(got(None, &solicit), None);
        let none = (kind::REPLY, vec![], Some(status::NO_ADDRESSES), None);
        assert_eq!(got(None, &request), Some(none));
        // Nor does it matter what somebody else is asked.
        assert_eq!(
            got(Some(GRANT), &ask(kind::REQUEST, Some(&[1, 2, 3]), &[], &[])),
            None
        );
        assert_eq!(got(Some(GRANT), &ask(kind::REQUEST, None, &[], &[])), None);
    }

    #[test]
    fn a_client_that_has_something() {
        let us = duid(OWN);
        for (kind, server) in [(kind::RENEW, Some(&us[..])), (kind::REBIND, None)] {
            let ask = ask(kind, server, &[OLD, PC], &[]);
            let (_, all, error, change) = got(Some(GRANT), &ask).unwrap();
            assert_eq!(all, [(PC, 1000), (OLD, 0)]);
            assert_eq!((error, change), (None, Some(Change::Has(1000))));
            // Its lease has ended.
            let (_, all, _, change) = got(None, &ask).unwrap();
            assert_eq!((all, change), (vec![(OLD, 0), (PC, 0)], None));
        }
        let confirm = |a: &[Ipv6Addr]| got(Some(GRANT), &ask(kind::CONFIRM, None, a, &[]));
        assert_eq!(confirm(&[PC]).unwrap().2, None);
        let other = Ipv6Addr::new(0xfd00, 0, 0, 0xb, 0, 0, 0, 1);
        assert_eq!(confirm(&[PC, other]).unwrap().2, Some(status::NOT_ON_LINK));
        assert_eq!(confirm(&[]), None);
        // As many as fit into a message, and the last one counts too.
        let mut many = [PC; 45];
        assert_eq!(confirm(&many).unwrap().2, None);
        many[44] = other;
        assert_eq!(confirm(&many).unwrap().2, Some(status::NOT_ON_LINK));
        for (kind, change) in [
            (kind::RELEASE, Change::Gone),
            (kind::DECLINE, Change::Taken),
        ] {
            let of = |a| {
                got(Some(GRANT), &ask(kind, Some(&us), &[a], &[]))
                    .unwrap()
                    .3
            };
            assert_eq!((of(PC), of(OLD)), (Some(change), None));
        }
    }

    #[test]
    fn what_there_is_not() {
        // A second address, or a network of its own.
        let more: [(u16, &[u8]); 2] = [
            (option::IA_NA, &[0, 0, 0, 6, 0, 0, 0, 0, 0, 0, 0, 0]),
            (option::IA_PD, &[0, 0, 0, 7, 0, 0, 0, 0, 0, 0, 0, 0]),
        ];
        let mut out = [0; crate::MAX_MESSAGE];
        let ask = ask(kind::SOLICIT, None, &[], &more);
        let a = answer(OWN, LAN, Some(GRANT), &ask, &mut out).unwrap();
        let m = Message::parse(&out[..a.len]).unwrap();
        let second = Association::parse(m.options.with(option::IA_NA).nth(1).unwrap()).unwrap();
        assert_eq!(second.options.error(), Some(status::NO_ADDRESSES));
        let pd = Association::parse(m.options.find(option::IA_PD).unwrap()).unwrap();
        assert_eq!(pd.options.error(), Some(status::NO_PREFIX));
    }

    #[test]
    fn nonsense_gets_no_answer() {
        let good = ask(kind::SOLICIT, None, &[PC], &[]);
        for len in 0..good.len() {
            // Only whole options are left at some lengths.
            let _ = got_any(&good[..len]);
        }
        for at in 0..good.len() {
            for v in 0..=255 {
                let mut bad = good.clone();
                bad[at] = v;
                let _ = got_any(&bad);
            }
        }
        fn got_any(m: &[u8]) -> Option<Answer> {
            answer(OWN, LAN, Some(GRANT), m, &mut [0; crate::MAX_MESSAGE])
        }
    }
}
