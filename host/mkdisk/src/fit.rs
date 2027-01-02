//! An image that U-Boot starts with `bootm`, for the Linksys E8450: our loader in the place of
//! Linux. Its format (FIT) is that of a device tree, with the programs as properties.

/// Writes the nodes and properties of a device tree.
#[derive(Default)]
struct Tree {
    body: Vec<u8>,
    names: Vec<u8>,
}

impl Tree {
    fn word(&mut self, value: u32) {
        self.body.extend(value.to_be_bytes());
    }

    fn pad(&mut self) {
        self.body.resize(self.body.len().next_multiple_of(4), 0);
    }

    fn node(&mut self, name: &str, inside: impl FnOnce(&mut Self)) {
        self.word(1);
        self.body.extend(name.as_bytes());
        self.body.push(0);
        self.pad();
        inside(self);
        self.word(2);
    }

    fn bytes(&mut self, name: &str, value: &[u8]) {
        let at = self.names.len() as u32;
        self.names.extend(name.as_bytes());
        self.names.push(0);
        self.word(3);
        self.word(value.len() as u32);
        self.word(at);
        self.body.extend(value);
        self.pad();
    }

    fn text(&mut self, name: &str, value: &str) {
        self.bytes(name, &[value.as_bytes(), &[0]].concat());
    }

    fn number(&mut self, name: &str, value: u32) {
        self.bytes(name, &value.to_be_bytes());
    }

    fn finish(mut self) -> Vec<u8> {
        const HEADER: usize = 40;
        const RESERVED: usize = 16; // the end of an empty list
        self.word(9);
        let names = HEADER + RESERVED + self.body.len();
        let size = (names + self.names.len()).next_multiple_of(4);
        let numbers = [
            0xd00d_feed,
            size,
            HEADER + RESERVED,
            names,
            HEADER,
            17,
            16,
            0,
            self.names.len(),
            self.body.len(),
        ];
        let header = numbers.iter().flat_map(|n| (*n as u32).to_be_bytes());
        let mut out: Vec<u8> = header.chain([0; RESERVED]).collect();
        out.extend(self.body);
        out.extend(self.names);
        out.resize(size, 0);
        out
    }
}

/// U-Boot does not start anything for this kind of CPU without one. The loader and the kernel
/// know the hardware without it.
fn device_tree() -> Vec<u8> {
    let mut tree = Tree::default();
    tree.node("", |t| {
        t.number("#address-cells", 2);
        t.number("#size-cells", 2);
        t.text("model", "Linksys E8450");
        t.text("compatible", "linksys,e8450");
        t.node("chosen", |_| {});
    });
    tree.finish()
}

/// Where U-Boot puts the loader first. It moves from there by itself.
const LOAD: u32 = 0x4400_0000;

pub fn image(loader: &[u8]) -> Vec<u8> {
    let part = |t: &mut Tree, name: &str, kind: &str, data: &[u8], more: &dyn Fn(&mut Tree)| {
        t.node(name, |t| {
            t.text("description", "anosmnia");
            t.bytes("data", data);
            t.text("type", kind);
            t.text("arch", "arm64");
            t.text("compression", "none");
            more(t);
            t.node("hash-1", |t| {
                t.text("algo", "crc32");
                t.number("value", crate::script::crc32(data));
            });
        });
    };
    let mut tree = Tree::default();
    tree.node("", |t| {
        t.text("description", "anosmnia");
        t.number("#address-cells", 1);
        t.number("timestamp", 0);
        t.node("images", |t| {
            part(t, "kernel-1", "kernel", loader, &|t| {
                t.text("os", "linux");
                t.number("load", LOAD);
                t.number("entry", LOAD);
            });
            part(t, "fdt-1", "flat_dt", &device_tree(), &|_| {});
        });
        t.node("configurations", |t| {
            t.text("default", "config-1");
            // The name that the boot commands of OpenWrt ask for.
            t.node("config-1", |t| {
                t.text("description", "anosmnia");
                t.text("kernel", "kernel-1");
                t.text("fdt", "fdt-1");
            });
        });
    });
    tree.finish()
}

#[test]
fn it_is_a_device_tree_with_the_loader_in_it() {
    let loader = [5; 1001];
    let image = image(&loader);
    assert_eq!(fdt::total_size(&image), Some(image.len()));
    let fit = fdt::Fdt::new(&image).unwrap();
    assert_eq!(fit.prop_str("configurations", "default"), Some("config-1"));
    assert_eq!(image.windows(1001).filter(|w| *w == loader).count(), 1);
    let tree = device_tree();
    let tree = fdt::Fdt::new(&tree).unwrap();
    assert_eq!(tree.prop_str("", "model"), Some("Linksys E8450"));
}
