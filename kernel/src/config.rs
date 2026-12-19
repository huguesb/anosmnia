//! The configuration. For now it is part of the image: tools/build puts it
//! there, or nothing, in which case the router forwards nothing.

use crate::sync::Once;
use router::Settings;

static DOCUMENT: &[u8] = include_bytes!(concat!(env!("SERVICE_DIR"), "/config.bin"));
static SETTINGS: Once<Settings> = Once::new(Settings::NONE);

/// Read the configuration.
///
/// # Safety
/// Must be called once.
pub unsafe fn load() -> Option<&'static Settings> {
    if DOCUMENT.is_empty() {
        log!("config: none");
        return None;
    }
    // SAFETY: promised by the caller.
    let settings = unsafe { SETTINGS.take() };
    let document = config::Document::parse(DOCUMENT)
        .inspect_err(|e| log!("config: {e}"))
        .ok()?;
    settings
        .translate(&document.config)
        .inspect_err(|e| log!("config: {e:?}"))
        .ok()?;
    log!("config: router {}", document.config.hostname);
    Some(settings)
}
