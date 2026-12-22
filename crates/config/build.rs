//! `NEXT_SCHEMA=1` builds a system that pretends to have the next config schema, to test
//! the way back to one without it (docs/architecture.md, section 7).
fn main() {
    println!("cargo::rustc-check-cfg=cfg(next_schema)");
    println!("cargo::rerun-if-env-changed=NEXT_SCHEMA");
    if std::env::var_os("NEXT_SCHEMA").is_some() {
        println!("cargo::rustc-cfg=next_schema");
    }
}
