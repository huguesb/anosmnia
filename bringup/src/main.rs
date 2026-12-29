//! Standalone hardware test for the Turris Omnia network drivers.
//!
//! The console asks for a cache mode, then takes commands; `help` lists them.
//! On the network it is 10.77.0.2 and 10.77.1.2: it answers ARP and ping, counts
//! and checks UDP test traffic, and routes between the two subnets.
#![no_std]
#![no_main]
#![warn(clippy::undocumented_unsafe_blocks)]

#[macro_use]
mod console;
mod cpu;
mod traffic;

use core::arch::global_asm;

use hal::{NetDev, Pool, PoolMemory};
use plat_omnia::link::Link;
use plat_omnia::mbus::{self, DmaWindows};
use plat_omnia::mdio::Mdio;
use plat_omnia::mvneta::{Mvneta, Port, Rings};
use plat_omnia::switch::{LAN_PORTS, Switch};
use plat_omnia::{dt, phy, timer, wdt};

use traffic::App;

global_asm!(include_str!("boot.s"));

pub const BUFFERS: usize = 4096;

#[unsafe(link_section = ".dma.pool")]
static POOL_MEMORY: PoolMemory<BUFFERS> = PoolMemory::new();
// SAFETY: the only pool with this memory.
static POOL: Pool<BUFFERS> = unsafe { Pool::new(&POOL_MEMORY) };
#[unsafe(link_section = ".dma.rings")]
static WAN_RINGS: Rings = Rings::new();
#[unsafe(link_section = ".dma.rings")]
static LAN_RINGS: Rings = Rings::new();

pub type Nic = Mvneta<BUFFERS>;

/// The mapping of DMA memory, and whether devices snoop. They differ only in the
/// mode that shows the checks can detect stale data. Uncached memory
/// is only offered without the L2 cache: together they lose packets.
fn choose_mode() -> (cpu::Mode, bool) {
    println!(
        "mode? nc: uncached, hc: coherent, hl: coherent with L2, \
         xl: cached but not snooped, which must fail"
    );
    let mut line = console::Line::new();
    loop {
        wdt::feed(60);
        let (cached, l2, snoop) = match line.poll() {
            Some("nc") => (false, false, false),
            Some("hc") => (true, false, true),
            Some("hl") => (true, true, true),
            Some("xl") => (true, true, false),
            Some("reboot") => wdt::reset(),
            _ => continue,
        };
        return (cpu::Mode { cached, l2 }, snoop);
    }
}

/// The blob that U-Boot passed.
///
/// # Safety
/// `ptr` must be the boot loader's pointer.
unsafe fn device_tree(ptr: *const u8) -> Option<&'static [u8]> {
    if ptr.is_null() || !ptr.addr().is_multiple_of(4) {
        return None;
    }
    // SAFETY: the boot protocol places a DTB here, which nothing overwrites; its
    // size is only trusted once the magic matches, and is capped.
    unsafe {
        let size = fdt::total_size(core::slice::from_raw_parts(ptr, fdt::HEADER_LEN))?;
        (size <= 2 << 20).then(|| core::slice::from_raw_parts(ptr, size))
    }
}

#[unsafe(no_mangle)]
extern "C" fn kmain(dtb: *const u8) -> ! {
    timer::init();
    println!("\nbringup {}", env!("CARGO_PKG_VERSION"));
    let (mode, snoop) = choose_mode();
    let (pool, wan_rings, lan_rings) = (
        &raw const POOL_MEMORY,
        WAN_RINGS.range(0),
        LAN_RINGS.range(0),
    );
    let start = pool.addr();
    let end = start + size_of::<PoolMemory<BUFFERS>>();
    // SAFETY: called once, first thing. The linker script gives DMA memory whole
    // sections of its own, and nothing has touched them.
    unsafe { cpu::start(mode, start..(end + (1 << 20)).next_multiple_of(1 << 20)) };
    println!("{mode:?} snoop={snoop}");
    if snoop {
        mbus::enable_sync_barrier();
    }
    // SAFETY: once, before anything uses the pool.
    unsafe { POOL.fill() };

    // SAFETY: the boot loader's pointer.
    let blob = unsafe { device_tree(dtb) }.expect("no device tree");
    let wan_mac = dt::mac_address(blob, "ethernet@34000").expect("no WAN MAC address");
    let lan_mac = dt::mac_address(blob, "ethernet@30000").expect("no LAN MAC address");

    let banks = mbus::dram_banks();
    for bank in banks.iter().flatten() {
        println!(
            "dram bank {}: {:#x}..={:#x}",
            bank.index, bank.base, bank.last
        );
    }
    let pool_range = (start as u32, (end - start) as u32);
    let port = |port, mac, rings: &'static Rings, range| {
        let windows = DmaWindows::new(&[pool_range, range], snoop, &banks)
            .expect("no DMA windows for this memory layout");
        // SAFETY: `cpu::start` mapped the registers and all DMA memory as the
        // windows say, except in mode xl, whose purpose is to show what that
        // does to packet data. Each port is started once with its own rings.
        unsafe { Mvneta::new(port, mac, rings, &POOL, 64, 0, &windows) }.expect("Ethernet port")
    };
    let wan = port(Port::Wan, wan_mac, &WAN_RINGS, wan_rings);
    let mut lan = port(Port::Lan, lan_mac, &LAN_RINGS, lan_rings);

    // SAFETY: the only instance.
    let mut mdio = unsafe { Mdio::new() };
    phy::init(&mut mdio).expect("WAN PHY");
    let switch = Switch::new(&mut mdio).expect("switch");
    lan.set_link(Link::GIGABIT);

    let mut app = App::new(wan, lan, &POOL);
    println!("ready");
    run(&mut app, mdio, switch)
}

fn run(app: &mut App, mut mdio: Mdio, mut switch: Switch) -> ! {
    let mut line = console::Line::new();
    let mut next_link = 0;
    loop {
        for _ in 0..1000 {
            app.poll();
        }
        let now = timer::now_us();
        if now >= next_link {
            next_link = now + 200_000;
            wdt::feed(20);
            let link = phy::link(&mut mdio).unwrap_or(Link::DOWN);
            if link != app.wan.link() {
                println!("wan {link:?}");
                app.wan.set_link(link);
            }
        }
        if let Some(text) = line.poll() {
            command(text, app, &mut mdio, &mut switch);
        }
    }
}

fn command(text: &str, app: &mut App, mdio: &mut Mdio, switch: &mut Switch) {
    let mut words = text.split_ascii_whitespace();
    let Some(name) = words.next() else { return };
    if name == "group" {
        match words.next().and_then(parse_mac) {
            Some(mac) => app.add_group(mac),
            None => println!("which address?"),
        }
        return println!("ok group");
    }
    let mut number = |default: usize| words.next().and_then(|w| w.parse().ok()).unwrap_or(default);
    match name {
        "help" => println!(
            "stats | ports | sink | group MAC | groups | nogroups | load | wintest 1|0 | loop PORT | unloop PORT | via 0|1 | reboot\n\
             tx SIZE COUNT CHECK | lan SIZE COUNT CHECK   (CHECK 1: fill and verify)"
        ),
        "stats" => {
            println!("wan {:?} up {}", app.wan.update_stats(), app.wan.link_up());
            println!("lan {:?}", app.lan.update_stats());
            println!("wan state {:x?}", app.wan.debug_state());
            println!("free buffers {}", POOL.available());
        }
        "ports" => {
            for p in 0..=LAN_PORTS {
                println!("port {p} {:?}", switch.link(mdio, p));
                println!("  {:?}", switch.stats(mdio, p));
            }
        }
        "sink" => app.sink.report(),
        "groups" => app.report_groups(),
        "nogroups" => app.no_groups(),
        "load" => app.report_load(),
        "wintest" => window_test(app, number(0) != 0),
        "loop" => println!("{:?}", switch.loop_back(mdio, number(0) as u8 % LAN_PORTS)),
        "unloop" => println!(
            "{:?}",
            switch.end_loop_back(mdio, number(0) as u8 % LAN_PORTS)
        ),
        "via" => {
            app.via_lan = number(0) != 0;
            println!("forwarding through the LAN loop: {}", app.via_lan);
        }
        "tx" => app.send_to_host(number(1472), number(100_000), number(0) != 0),
        "lan" => app.lan_loop(number(1514), number(100_000), number(0) != 0),
        "reboot" => wdt::reset(),
        _ => println!("unknown command; try help"),
    }
    println!("ok {name}");
}

fn parse_mac(text: &str) -> Option<[u8; 6]> {
    let mut mac = [0; 6];
    let mut parts = text.split(':');
    for byte in &mut mac {
        *byte = u8::from_str_radix(parts.next()?, 16).ok()?;
    }
    parts.next().is_none().then_some(mac)
}

/// Shrink eth1's DMA window to the lower half of the pool, or undo that. Buffers
/// in use come from the upper half, so traffic must stop.
fn window_test(app: &mut App, shrink: bool) {
    const WINDOW_SIZE: *mut u32 = 0xf103_2204 as *mut u32;
    const UNIT_CAUSE: *mut u32 = 0xf103_2080 as *mut u32;
    let size = (size_of::<PoolMemory<BUFFERS>>() / if shrink { 2 } else { 1 }) as u32;
    // SAFETY: eth1's window size and cause registers. The size only ever gets
    // smaller than, or equal to, what the driver opened.
    unsafe {
        println!("cause before {:#x}", UNIT_CAUSE.read_volatile());
        UNIT_CAUSE.write_volatile(0);
        WINDOW_SIZE.write_volatile((size - 1) & 0xffff_0000);
    }
    app.lan_loop(1514, 200, true);
    // SAFETY: as above.
    println!("cause after {:#x}", unsafe { UNIT_CAUSE.read_volatile() });
}

/// Stay reachable for `reboot`; the watchdog ends it otherwise.
fn halt() -> ! {
    let mut line = console::Line::new();
    loop {
        if line.poll() == Some("reboot") {
            wdt::reset();
        }
    }
}

#[unsafe(no_mangle)]
extern "C" fn exception(kind: u32, lr: u32) -> ! {
    println!(
        "EXCEPTION vector={kind} lr={lr:#010x} faults={:#x?}",
        cpu::faults()
    );
    halt()
}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    println!("PANIC: {info}");
    halt()
}
