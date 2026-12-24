//! How much memory the connections need at most. On the router it is limited.

mod fake;

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::io::{Read, Write};

use admin::*;
use fake::*;
use tls::client::rustls::ClientConnection;

std::thread_local! {
    static USED: Cell<usize> = const { Cell::new(0) };
    static PEAK: Cell<usize> = const { Cell::new(0) };
    static COUNTING: Cell<bool> = const { Cell::new(false) };
}

struct Counting;

// SAFETY: all of it is done by the system's allocator.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if COUNTING.get() {
            USED.set(USED.get().wrapping_add(layout.size()));
            PEAK.set(PEAK.get().max(USED.get()));
        }
        // SAFETY: as promised by the caller.
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, at: *mut u8, layout: Layout) {
        if COUNTING.get() {
            USED.set(USED.get().wrapping_sub(layout.size()));
        }
        // SAFETY: as promised by the caller.
        unsafe { System.dealloc(at, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// What the router's side uses, without that of the clients in the same thread.
fn counted<T>(act: impl FnOnce() -> T) -> T {
    COUNTING.set(true);
    let result = act();
    COUNTING.set(false);
    result
}

const CLIENTS: usize = 8;
const HERE: std::net::Ipv4Addr = std::net::Ipv4Addr::new(10, 1, 0, 20);

struct Bench {
    server: Box<Server<CLIENTS>>,
    router: Fake,
}

impl Bench {
    fn pass(&mut self, id: u32, client: &mut ClientConnection) {
        while client.wants_write() {
            let sent = output(client);
            let mut rest = &sent[..];
            loop {
                let mut out = [0; MAX_OUT];
                let step = counted(|| self.server.step(id, 0, rest, &mut self.router, &mut out));
                rest = &rest[step.used..];
                let mut answer = &out[..step.reply];
                while !answer.is_empty() {
                    client.read_tls(&mut answer).unwrap();
                }
                let _ = client.process_new_packets();
                let _ = client.reader().read_to_end(&mut vec![]);
                if step.used == 0 && step.reply == 0 {
                    break;
                }
            }
        }
    }

    /// Asks for something and takes only the first part of the answer.
    fn stall(&mut self, id: u32, client: &mut ClientConnection, path: &str) {
        let request = format!("GET {path} HTTP/1.1\r\nHost: router\r\n\r\n");
        client.writer().write_all(request.as_bytes()).unwrap();
        let sent = output(client);
        counted(|| {
            self.server
                .step(id, 0, &sent, &mut self.router, &mut [0; MAX_OUT])
        });
    }
}

#[test]
fn eight_clients_fit() {
    let mut router = Fake {
        leases: 1024,
        log: vec![b'x'; 64 << 10],
        ..Fake::default()
    };
    let (provider, key) = (provider(), host_keys(ROUTER));
    let server = counted(|| Server::new(0, provider, key, false, &mut router));
    let mut b = Bench {
        server: Box::new(server),
        router,
    };
    let report = |what: &str| {
        println!("{what}: {} now, {} at most", USED.get(), PEAK.get());
        PEAK.set(USED.get());
    };
    report("idle");
    let mut clients: Vec<_> = (0..CLIENTS)
        .map(|_| {
            (
                counted(|| b.server.connect(0, HERE)).unwrap(),
                client(ADMIN),
            )
        })
        .collect();
    // All of them stop in the middle of the handshake.
    for (id, client) in &mut clients {
        let hello = output(client);
        counted(|| {
            b.server
                .step(*id, 0, &hello, &mut b.router, &mut [0; MAX_OUT])
        });
    }
    report("strangers");
    let mut clients: Vec<_> = (0..CLIENTS)
        .map(|_| {
            b.server.disconnect(clients.remove(0).0);
            let (id, mut client) = (
                counted(|| b.server.connect(0, HERE)).unwrap(),
                client(ADMIN),
            );
            b.pass(id, &mut client);
            assert_eq!(b.server.rank(id), Some(tcp::Rank::Essential));
            (id, client)
        })
        .collect();
    report("known");
    // Each has sent most of the largest record.
    for (id, client) in &mut clients {
        client.writer().write_all(&[b'x'; 16384]).unwrap();
        let record = output(client);
        counted(|| {
            b.server
                .step(*id, 0, &record[..16000], &mut b.router, &mut [0; MAX_OUT])
        });
    }
    report("known, with long records");
    for (id, _) in clients.drain(..) {
        counted(|| b.server.disconnect(id));
    }
    // Answers that nobody takes.
    for path in [
        "/leases", "/leases", "/logs", "/logs", "/logs", "/logs", "/logs", "/logs",
    ] {
        let (id, mut client) = (
            counted(|| b.server.connect(0, HERE)).unwrap(),
            client(ADMIN),
        );
        b.pass(id, &mut client);
        b.stall(id, &mut client, path);
        clients.push((id, client));
    }
    let answers = PEAK.get();
    report("answers");
    // Both at once is more than anybody can do.
    let worst = answers + CLIENTS * (tls::MAX_INPUT + 1024) + 2 * tls::MAX_INPUT;
    println!("{worst} of {HEAP}");
    assert!(worst < HEAP * 7 / 10);
}

/// A hello of 4 KB with one extension that has as many entries as possible.
fn greedy(kind: u16, entry: &[u8], lengths: usize) -> Vec<u8> {
    let mut list = entry.repeat(3700 / entry.len());
    for _ in 0..lengths {
        list.splice(0..0, (list.len() as u16).to_be_bytes());
    }
    let mut extensions = vec![0, 43, 0, 3, 2, 3, 4];
    extensions.extend(kind.to_be_bytes());
    extensions.extend((list.len() as u16).to_be_bytes());
    extensions.extend(list);
    let mut body = [&[3, 3][..], &[1; 32], &[0, 0, 2, 0x13, 3, 1, 0]].concat();
    body.extend((extensions.len() as u16).to_be_bytes());
    body.extend(extensions);
    let mut record = vec![22, 3, 1];
    record.extend((body.len() as u16 + 4).to_be_bytes());
    record.extend([1, 0]);
    record.extend((body.len() as u16).to_be_bytes());
    record.extend(body);
    record
}

#[test]
fn a_greedy_hello_needs_little() {
    let mut router = Fake::default();
    let (provider, key) = (provider(), host_keys(ROUTER));
    let mut server: Box<Server<CLIENTS>> = Box::new(counted(|| {
        Server::new(0, provider, key, false, &mut router)
    }));
    for (what, kind, entry, lengths) in [
        ("shares", 51, &[0x11, 0xec, 0, 1, 7][..], 1),
        ("protocols", 16, &[1, b'x'], 1),
        ("groups", 10, &[0x12, 0x34], 1),
        ("schemes", 13, &[0x12, 0x34], 1),
        ("cookies", 44, &[7], 1),
        ("names", 0, &[0, 0, 1, b'a'], 1),
        ("unknown", 0x1234, &[7], 0),
    ] {
        let hello = greedy(kind, entry, lengths);
        assert!(hello.len() < 4096);
        let before = USED.get();
        PEAK.set(before);
        let ids: Vec<_> = (0..CLIENTS)
            .map(|_| {
                let id = counted(|| server.connect(0, HERE)).unwrap();
                counted(|| server.step(id, 0, &hello, &mut router, &mut [0; MAX_OUT]));
                id
            })
            .collect();
        println!(
            "{what}: {} for all, {} at most",
            USED.get().wrapping_sub(before) as isize,
            PEAK.get() - before
        );
        assert!(PEAK.get() - before < 200 << 10, "{what}");
        ids.into_iter()
            .for_each(|id| counted(|| server.disconnect(id)));
    }
}
