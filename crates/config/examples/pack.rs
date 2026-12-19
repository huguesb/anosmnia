//! Turns a TOML config into the document that routers read:
//!   cargo run -p config --example pack -- IN.toml OUT.bin [GENERATION]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let (from, to, generation) = match args.as_slice() {
        [from, to] => (from, to, 1),
        [from, to, generation] => (from, to, generation.parse()?),
        _ => return Err("usage: pack IN.toml OUT.bin [GENERATION]".into()),
    };
    let text = std::fs::read_to_string(from)?;
    let config = toml::from_str(&text)?;
    let mut out = vec![0; config::MAX_DOCUMENT];
    let len = config::Document::write(generation, &config, &text, &mut out)?;
    std::fs::write(to, &out[..len])?;
    Ok(())
}
