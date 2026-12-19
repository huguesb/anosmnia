use config::{Document, Role};
use image::{Reject, Slot};
use noise::SecretKey;
use store::Block;

use super::*;

use crate::secure::{MESSAGE1, MESSAGE2, NoiseCaller, NoiseChannel, NoiseListener};

const EXAMPLE: &str = include_str!("../../config/example.toml");

pub fn random(seed: u8) -> impl FnMut(&mut [u8]) {
    let mut n = seed;
    move |out: &mut [u8]| {
        for byte in out {
            n = n.wrapping_mul(29).wrapping_add(113);
            *byte = n;
        }
    }
}

pub fn secret(n: u8) -> SecretKey {
    SecretKey::from_bytes([n; 32])
}

pub const ROUTER: u8 = 9;
pub const ADMIN: u8 = 1;
pub const READER: u8 = 2;
const STRANGER: u8 = 3;

/// Records what the server asks for.
#[derive(Default)]
pub struct Fake {
    stored: Vec<u8>,
    generation: u32,
    running: Option<u32>,
    health: Health,
    refuse_apply: bool,
    refuse_store: bool,
    restored: u32,
    flash: Vec<String>,
    preshared: Preshared,
}

impl Router for Fake {
    fn status(&mut self) -> Status {
        Status {
            version: "1.0.0".parse().unwrap(),
            slot: Some(Slot::A),
            disk: Disk::Good,
            system_on_trial: false,
            uptime_secs: 5,
            last_reset: "power".try_into().unwrap(),
            keys: Keys {
                tunnel: None,
                in_image: false,
            },
            config: ConfigStatus {
                generation: 0,
                trial: None,
            },
            health: self.health,
            wan: None,
            links: heapless::Vec::new(),
            lan_leases: 0,
            hub: None,
            site: None,
            preshared: self.preshared.clone(),
            dns_uses_hub: true,
            services: heapless::Vec::new(),
            counters: heapless::Vec::new(),
        }
    }
    fn health(&mut self) -> Health {
        self.health
    }
    fn logs(&mut self, offset: u32, out: &mut [u8]) -> Option<(u32, usize)> {
        let rest = b"log text".get(offset as usize..)?;
        out[..rest.len()].copy_from_slice(rest);
        Some((8, rest.len()))
    }
    fn leases(&mut self, offset: u32, out: &mut [u8]) -> Option<(u32, usize)> {
        self.logs(offset, out)
    }
    fn role(&mut self, key: &[u8; 32]) -> Option<Role> {
        if *key == secret(ADMIN).public().0 {
            Some(Role::Admin)
        } else {
            (*key == secret(READER).public().0).then_some(Role::Read)
        }
    }
    fn generation(&mut self) -> u32 {
        self.generation
    }
    fn config(&mut self, offset: u32, out: &mut [u8]) -> Option<(u32, usize)> {
        let rest = self.stored.get(offset as usize..)?;
        let n = rest.len().min(out.len());
        out[..n].copy_from_slice(&rest[..n]);
        Some((self.stored.len() as u32, n))
    }
    fn apply(&mut self, document: &Document<'_>, _bytes: &[u8]) -> Result<(), Failed> {
        if self.refuse_apply {
            return Err(Failed);
        }
        self.running = Some(document.generation);
        Ok(())
    }
    fn store(&mut self, document: &[u8]) -> Result<(), Refusal> {
        if self.refuse_store {
            return Err(Refusal::Storage);
        }
        self.stored = document.to_vec();
        self.generation += 1;
        Ok(())
    }
    fn restore(&mut self) {
        self.restored += 1;
        self.running = Some(self.generation);
    }
    fn preshared(&mut self) -> Preshared {
        self.preshared.clone()
    }
    fn change_preshared(&mut self, change: PresharedChange) -> Result<(), Refusal> {
        let PresharedChange::Add { name, key } = change else {
            return Err(Refusal::Preshared(PresharedRefusal::Unknown));
        };
        assert_eq!(key.0, [7; 32]);
        self.preshared
            .stored
            .push(name.try_into().unwrap())
            .unwrap();
        Ok(())
    }
    fn flash_begin(&mut self, _: &Block, allow_older: bool) -> Result<(), Refusal> {
        self.flash.push(format!("begin {allow_older}"));
        Ok(())
    }
    fn flash_data(&mut self, data: &[u8]) -> Result<(), Refusal> {
        if data == b"bad" {
            return Err(Refusal::Image(Reject::WrongPayload));
        }
        self.flash.push(format!("data {}", data.len()));
        Ok(())
    }
    fn flash_finish(&mut self) -> Result<(), Refusal> {
        self.flash.push("finish".into());
        Ok(())
    }
    fn flash_confirm(&mut self) -> Result<(), Refusal> {
        self.flash.push("confirm".into());
        Ok(())
    }
}

type TestServer = Server<NoiseListener<Box<dyn FnMut(&mut [u8])>>, 3>;

struct Bench {
    server: Box<TestServer>,
    router: Fake,
    now: u64,
}

struct Client {
    id: u32,
    channel: NoiseChannel,
}

impl Bench {
    fn new() -> Self {
        Self::start(false)
    }

    fn start(system_on_trial: bool) -> Self {
        let listener = NoiseListener::new(secret(ROUTER), Box::new(random(7)) as Box<_>);
        Self {
            server: Box::new(Server::new(0, listener, system_on_trial)),
            router: Fake {
                health: Health {
                    wan: true,
                    hub: true,
                    site: false,
                },
                preshared: Preshared {
                    stored: ["hub-1", "site-1"].map(|n| n.try_into().unwrap()).into(),
                    damaged: false,
                },
                ..Fake::default()
            },
            now: 0,
        }
    }

    fn poll(&mut self, now: u64) -> bool {
        self.now = now;
        self.server.poll(now, &mut self.router)
    }

    fn send(&mut self, id: u32, bytes: &[u8]) -> (Step, Vec<u8>) {
        let mut out = [0; MAX_FRAME];
        let step = self
            .server
            .receive(id, self.now, bytes, &mut self.router, &mut out);
        (step, out[..step.reply].to_vec())
    }

    fn connect(&mut self, who: u8) -> Option<Client> {
        self.now += 1000; // stay below the handshake limit
        let id = self.server.connect(self.now)?;
        let own = secret(who);
        let router = secret(ROUTER).public().0;
        let (caller, message) = NoiseCaller::start(&own, &router, &mut random(who)).unwrap();
        let (step, reply) = self.send(id, &frame(&message));
        assert_eq!(step.close, reply.is_empty());
        let channel = caller.finish(reply.get(2..)?)?;
        Some(Client { id, channel })
    }

    /// The reply, as debug text.
    fn ask(&mut self, client: &mut Client, request: Request) -> String {
        let bytes = client.seal(request);
        let (step, mut reply) = self.send(client.id, &bytes);
        assert_eq!((step.used, step.close), (bytes.len(), false), "{request:?}");
        let plain = client.channel.open(&mut reply[2..]).unwrap();
        format!("{:?}", postcard::from_bytes::<Reply>(plain).unwrap())
    }

    fn upload(&mut self, client: &mut Client, base: u32, document: &[u8]) {
        let len = document.len() as u32;
        assert_eq!(self.ask(client, Request::ConfigBegin { base, len }), "Done");
        for part in document.chunks(MAX_DATA) {
            assert_eq!(self.ask(client, Request::ConfigData(part)), "Done");
        }
    }

    fn apply(&mut self, client: &mut Client, seconds: Option<u16>) -> String {
        let generation = self.router.generation;
        self.upload(client, generation, &document(generation + 1).0);
        self.ask(client, Request::ConfigApply { seconds })
    }
}

impl Client {
    fn seal(&mut self, request: Request) -> Vec<u8> {
        let mut out = [0; MAX_FRAME];
        let len = postcard::to_slice(&request, &mut out).unwrap().len();
        let len = self.channel.seal(&mut out, len).unwrap();
        frame(&out[..len])
    }
}

pub fn frame(message: &[u8]) -> Vec<u8> {
    [&(message.len() as u16).to_le_bytes()[..], message].concat()
}

fn document(generation: u32) -> (Vec<u8>, [u8; 32]) {
    let config = toml::from_str(EXAMPLE).unwrap();
    let mut out = vec![0; config::MAX_DOCUMENT];
    let len = Document::write(generation, &config, EXAMPLE, &mut out).unwrap();
    out.truncate(len);
    let hash = *out.last_chunk().unwrap();
    (out, hash)
}

fn confirm(generation: u32) -> Request<'static> {
    let hash = document(generation).1;
    Request::ConfigConfirm { hash, force: false }
}

#[test]
fn roles_are_enforced_and_strangers_ignored() {
    let mut b = Bench::new();
    assert!(b.connect(STRANGER).is_none());
    let mut reader = b.connect(READER).unwrap();
    assert!(
        b.ask(&mut reader, Request::Status)
            .starts_with("Status(Status { version: Version")
    );
    let logs = b.ask(&mut reader, Request::Logs { offset: 4 });
    assert_eq!(logs, format!("Data {{ total: 8, bytes: {:?} }}", b"text"));
    let header = &[0; 512];
    for request in [
        Request::ConfigBegin { base: 0, len: 1 },
        Request::ConfigData(&[]),
        Request::ConfigApply { seconds: None },
        confirm(1),
        Request::ConfigRevert,
        Request::FlashBegin {
            header,
            allow_older: false,
        },
        Request::FlashData(&[]),
        Request::FlashFinish,
        Request::FlashConfirm,
        Request::Reboot,
    ] {
        assert_eq!(b.ask(&mut reader, request), "Refused(Denied)");
    }
}

#[test]
fn a_config_is_stored_only_after_a_confirm_on_a_new_connection() {
    let mut b = Bench::new();
    let mut idle = b.connect(ADMIN).unwrap();
    let mut old = b.connect(ADMIN).unwrap();
    assert_eq!(b.ask(&mut old, confirm(1)), "Refused(NoTrial)");
    assert_eq!(b.apply(&mut old, None), "Applied { seconds: 120 }");
    assert_eq!((b.router.running, b.router.generation), (Some(1), 0));
    for client in [&mut old, &mut idle] {
        assert_eq!(b.ask(client, confirm(1)), "Refused(OldConnection)");
    }
    assert_eq!(
        b.ask(&mut old, Request::ConfigBegin { base: 0, len: 9 }),
        "Refused(Busy)"
    );

    b.server.disconnect(idle.id);
    let mut new = b.connect(ADMIN).unwrap();
    assert!(
        b.ask(&mut new, Request::Status)
            .contains("trial: Some(TrialStatus")
    );
    assert_eq!(b.ask(&mut new, confirm(2)), "Refused(OtherConfig)");
    assert!(b.router.stored.is_empty());
    assert_eq!(b.ask(&mut new, confirm(1)), "Done");
    assert_eq!(b.router.stored, document(1).0);
    assert!(!b.poll(b.now + 50_000));
    assert_eq!(b.router.restored, 0);

    let read = b.ask(&mut new, Request::ConfigRead { offset: 0 });
    assert!(read.starts_with(&format!(
        "Data {{ total: {}, bytes: [79, 77",
        document(1).0.len()
    )));
    let late = Request::ConfigBegin { base: 0, len: 9 };
    assert_eq!(b.ask(&mut new, late), "Refused(Outdated { generation: 1 })");
}

#[test]
fn without_a_confirm_the_old_config_returns() {
    let mut b = Bench::new();
    let mut c = b.connect(ADMIN).unwrap();
    assert_eq!(b.apply(&mut c, Some(30)), "Applied { seconds: 30 }");
    let start = b.now;
    b.poll(start + 29_999);
    assert_eq!(b.router.restored, 0);
    b.poll(start + 30_000);
    assert_eq!((b.router.restored, b.router.running), (1, Some(0)));
    b.poll(start + 40_000);
    assert_eq!(b.router.restored, 1);
    let mut new = b.connect(ADMIN).unwrap();
    assert_eq!(b.ask(&mut new, confirm(1)), "Refused(NoTrial)");
    // The time can be neither tiny nor endless.
    assert_eq!(b.apply(&mut new, Some(0)), "Applied { seconds: 10 }");
    assert_eq!(b.ask(&mut new, Request::ConfigRevert), "Done");
    assert_eq!(b.apply(&mut new, Some(9999)), "Applied { seconds: 600 }");
    assert_eq!(b.router.restored, 2);
}

#[test]
fn a_loss_of_health_blocks_the_confirm_unless_forced() {
    let mut b = Bench::new();
    let mut c = b.connect(ADMIN).unwrap();
    b.apply(&mut c, None);
    b.router.health = Health {
        wan: true,
        hub: false,
        site: true,
    };
    let mut new = b.connect(ADMIN).unwrap();
    let lost = "Refused(Unhealthy(Health { wan: false, hub: true, site: false }))";
    assert_eq!(b.ask(&mut new, confirm(1)), lost);
    let hash = document(1).1;
    assert_eq!(
        b.ask(&mut new, Request::ConfigConfirm { hash, force: true }),
        "Done"
    );
}

#[test]
fn a_config_cannot_run_without_its_preshared_key() {
    let mut b = Bench::new();
    let mut c = b.connect(ADMIN).unwrap();
    let mut config: config::Config = toml::from_str(EXAMPLE).unwrap();
    config.tunnel.as_mut().unwrap().hub.preshared_key = Some("hub-2".try_into().unwrap());
    let mut document = vec![0; config::MAX_DOCUMENT];
    let len = Document::write(1, &config, "", &mut document).unwrap();
    b.upload(&mut c, 0, &document[..len]);
    let apply = Request::ConfigApply { seconds: None };
    assert_eq!(b.ask(&mut c, apply), "Refused(MissingKey(\"hub-2\"))");
    assert_eq!((b.router.running, b.router.restored), (None, 0));

    let (name, key) = ("hub-2", Secret(&[7; 32]));
    let add = Request::Preshared(PresharedChange::Add { name, key });
    assert!(!format!("{add:?}").contains('7'));
    let mut reader = b.connect(READER).unwrap();
    assert_eq!(b.ask(&mut reader, add), "Refused(Denied)");
    assert_eq!(b.ask(&mut c, add), "Done");
    b.upload(&mut c, 0, &document[..len]);
    assert_eq!(b.ask(&mut c, apply), "Applied { seconds: 120 }");
}

#[test]
fn failures_bring_the_old_config_back() {
    let mut b = Bench::new();
    let mut c = b.connect(ADMIN).unwrap();
    b.router.refuse_apply = true;
    assert_eq!(b.apply(&mut c, None), "Refused(NotApplied)");
    assert_eq!(b.router.restored, 1);
    b.router.refuse_apply = false;
    b.router.refuse_store = true;
    assert_eq!(b.apply(&mut c, None), "Applied { seconds: 120 }");
    let mut new = b.connect(ADMIN).unwrap();
    assert_eq!(b.ask(&mut new, confirm(1)), "Refused(Storage)");
    assert_eq!((b.router.restored, b.router.running), (2, Some(0)));
}

#[test]
fn only_a_complete_valid_document_is_applied() {
    let mut b = Bench::new();
    let mut c = b.connect(ADMIN).unwrap();
    let apply = Request::ConfigApply { seconds: None };
    assert_eq!(b.ask(&mut c, apply), "Refused(WrongLength)");
    assert_eq!(
        b.ask(&mut c, Request::ConfigData(b"x")),
        "Refused(WrongLength)"
    );
    let huge = Request::ConfigBegin {
        base: 0,
        len: u32::MAX,
    };
    assert_eq!(b.ask(&mut c, huge), "Refused(WrongLength)");
    assert_eq!(
        b.ask(&mut c, Request::ConfigBegin { base: 0, len: 4 }),
        "Done"
    );
    assert_eq!(
        b.ask(&mut c, Request::ConfigData(b"12345")),
        "Refused(WrongLength)"
    );
    assert_eq!(b.ask(&mut c, Request::ConfigData(b"123")), "Done");
    assert_eq!(b.ask(&mut c, apply), "Refused(WrongLength)");
    assert_eq!(b.ask(&mut c, Request::ConfigData(b"4")), "Done");
    assert_eq!(
        b.ask(&mut c, apply),
        "Refused(Invalid(\"not a valid config document\"))"
    );
    b.upload(&mut c, 0, &document(5).0);
    assert_eq!(b.ask(&mut c, apply), "Refused(Outdated { generation: 0 })");
    assert_eq!(b.router.running, None);
}

#[test]
fn an_upload_belongs_to_one_connection() {
    let mut b = Bench::new();
    let mut first = b.connect(ADMIN).unwrap();
    let mut second = b.connect(ADMIN).unwrap();
    let begin = Request::ConfigBegin { base: 0, len: 4 };
    assert_eq!(b.ask(&mut first, begin), "Done");
    assert_eq!(b.ask(&mut second, begin), "Refused(Busy)");
    assert_eq!(
        b.ask(&mut second, Request::ConfigData(b"abcd")),
        "Refused(WrongLength)"
    );
    b.server.disconnect(first.id);
    assert_eq!(b.ask(&mut second, begin), "Done");
}

#[test]
fn an_image_is_sent_in_order() {
    let mut b = Bench::new();
    let mut c = b.connect(ADMIN).unwrap();
    let header = &[0; 512];
    assert_eq!(
        b.ask(&mut c, Request::FlashData(b"x")),
        "Refused(WrongLength)"
    );
    assert_eq!(b.ask(&mut c, Request::FlashFinish), "Refused(WrongLength)");
    let short = Request::FlashBegin {
        header: &[0; 5],
        allow_older: true,
    };
    assert_eq!(b.ask(&mut c, short), "Refused(Malformed)");
    let begin = Request::FlashBegin {
        header,
        allow_older: true,
    };
    assert_eq!(b.ask(&mut c, begin), "Done");
    assert_eq!(
        b.ask(&mut c, Request::FlashData(b"bad")),
        "Refused(Image(WrongPayload))"
    );
    assert_eq!(b.ask(&mut c, Request::FlashFinish), "Refused(WrongLength)");
    b.ask(&mut c, begin);
    assert_eq!(b.ask(&mut c, Request::FlashData(&[1; MAX_DATA])), "Done");
    assert_eq!(b.ask(&mut c, Request::FlashFinish), "Done");
    assert_eq!(b.ask(&mut c, Request::FlashConfirm), "Refused(NoTrial)");
    assert_eq!(
        b.router.flash,
        ["begin true", "begin true", "data 4096", "finish"]
    );

    let bytes = c.seal(Request::Reboot);
    assert!(b.send(c.id, &bytes).0.reboot);
}

#[test]
fn a_new_system_restarts_unless_confirmed_and_refuses_changes() {
    let mut b = Bench::start(true);
    let mut c = b.connect(ADMIN).unwrap();
    let begin = Request::ConfigBegin { base: 0, len: 4 };
    assert_eq!(b.ask(&mut c, begin), "Refused(SystemOnTrial)");
    assert!(
        b.ask(&mut c, Request::Status)
            .contains("system_on_trial: true")
    );
    assert!(!b.poll(599_999));
    assert!(b.poll(600_000));

    let mut b = Bench::start(true);
    let mut c = b.connect(ADMIN).unwrap();
    assert_eq!(b.ask(&mut c, Request::FlashConfirm), "Done");
    assert!(!b.poll(700_000));
}

#[test]
fn frames_may_arrive_in_any_pieces() {
    let mut b = Bench::new();
    let mut c = b.connect(ADMIN).unwrap();
    let mut two = c.seal(Request::Logs { offset: 0 });
    let first = two.len();
    two.extend(c.seal(Request::Logs { offset: 8 }));
    let (step, _) = b.send(c.id, &two);
    assert_eq!(step.used, first); // one reply at a time
    for (i, byte) in two[first..].iter().enumerate() {
        let (step, reply) = b.send(c.id, &[*byte]);
        assert_eq!((step.used, step.close), (1, false));
        assert_eq!(reply.is_empty(), first + i + 1 < two.len());
    }
}

#[test]
fn a_replayed_or_changed_frame_ends_the_session() {
    let mut b = Bench::new();
    let mut c = b.connect(ADMIN).unwrap();
    let bytes = c.seal(Request::Status);
    assert!(!b.send(c.id, &bytes).0.close);
    let (step, reply) = b.send(c.id, &bytes);
    assert!(step.close && reply.is_empty() && !b.server.is_open(c.id));

    for at in 0..bytes.len() {
        let mut c = b.connect(ADMIN).unwrap();
        let mut bytes = c.seal(Request::Status);
        bytes[at] ^= 1;
        let (step, reply) = b.send(c.id, &bytes);
        assert!(reply.is_empty() && (step.close || at < 2), "byte {at}");
        b.server.disconnect(c.id);
    }
}

#[test]
fn unproven_connections_make_room_and_time_out() {
    let mut b = Bench::new();
    let mut good = b.connect(ADMIN).unwrap();
    b.ask(&mut good, Request::Status);
    // A recorded handshake is answered, but proves nothing.
    let own = secret(ADMIN);
    let to = secret(ROUTER).public().0;
    let (_, message) = NoiseCaller::start(&own, &to, &mut random(4)).unwrap();
    assert_eq!(message.len(), MESSAGE1);
    for _ in 0..20 {
        b.now += 1000;
        let id = b.server.connect(b.now).unwrap();
        assert_eq!(b.send(id, &frame(&message)).1.len(), 2 + MESSAGE2);
    }
    b.ask(&mut good, Request::Status);
    b.poll(b.now + 5_000);
    let mut others = [ADMIN, READER].map(|who| b.connect(who).unwrap());
    others
        .iter_mut()
        .for_each(|c| drop(b.ask(c, Request::Status)));
    // All three are in real use. Whoever may only read makes room.
    let mut third = b.connect(ADMIN).unwrap();
    b.ask(&mut third, Request::Status);
    assert!(b.connect(ADMIN).is_none());
    b.poll(b.now + 60_000);
    assert!(!b.server.is_open(good.id));
}

#[test]
fn garbage_never_panics() {
    let mut b = Bench::new();
    let mut fill = random(3);
    for len in (0..600).chain([MAX_FRAME - 1, MAX_FRAME, 9000]) {
        b.now += 1000;
        let mut bytes = vec![0; len];
        fill(&mut bytes);
        let id = b.server.connect(b.now).unwrap();
        assert!(b.send(id, &bytes).1.is_empty());
        // The same inside an authenticated session.
        let mut c = b.connect(ADMIN).unwrap();
        bytes.truncate(MAX_MESSAGE);
        let size = bytes.len();
        bytes.extend([0; OVERHEAD]);
        let sealed = c.channel.seal(&mut bytes, size).unwrap();
        let (step, _) = b.send(c.id, &frame(&bytes[..sealed]));
        assert!(!step.close, "length {len}");
        b.server.disconnect(c.id);
        b.server.disconnect(id);
    }
}
