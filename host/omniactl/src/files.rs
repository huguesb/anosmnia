//! Reading files that somebody named on the command line.

use std::fs::File;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use crate::Result;

/// Reads a regular file of at most `limit` bytes. `what` it should be is for
/// the message about one that is larger.
pub fn read(path: &Path, what: &str, limit: usize) -> Result<Vec<u8>> {
    let at = |e: &dyn std::fmt::Display| format!("{}: {e}", path.display());
    // Before opening it, as that can wait forever or have effects on a device.
    if !path.metadata().map_err(|e| at(&e))?.is_file() {
        return Err(at(&"not a regular file").into());
    }
    let mut bytes = Vec::new();
    let most = u64::try_from(limit)?.saturating_add(1);
    let file = File::open(path).map_err(|e| at(&e))?;
    file.take(most)
        .read_to_end(&mut bytes)
        .map_err(|e| at(&e))?;
    if bytes.len() > limit {
        return Err(at(&format!(
            "too large for {what}, which has at most {limit} bytes"
        ))
        .into());
    }
    Ok(bytes)
}

/// Reads what another program gives us.
pub fn read_input(what: &str, limit: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    let most = u64::try_from(limit)?.saturating_add(1);
    std::io::stdin().take(most).read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(format!("standard input: too large for {what}").into());
    }
    Ok(bytes)
}

/// Whether others than the owner may read this file, or change it.
pub fn is_shared(path: &Path) -> bool {
    let about = path.metadata();
    about.is_ok_and(|about| about.is_file() && about.mode() & 0o077 != 0)
}

/// The same as `read` for text.
pub fn read_text(path: &Path, what: &str, limit: usize) -> Result<String> {
    let text = String::from_utf8(read(path, what, limit)?);
    text.map_err(|_| format!("{}: not text", path.display()).into())
}
