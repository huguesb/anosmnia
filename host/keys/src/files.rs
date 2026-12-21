//! Reading files that somebody named on the command line.

use std::fs::File;
use std::io::Read;
use std::os::fd::AsFd;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use zeroize::Zeroizing;

use crate::Result;

fn open(path: &Path) -> Result<File> {
    let at = |e: &dyn std::fmt::Display| format!("{}: {e}", path.display());
    // Before opening it, as that can wait forever or have effects on a device.
    if !path.metadata().map_err(|e| at(&e))?.is_file() {
        return Err(at(&"not a regular file").into());
    }
    Ok(File::open(path).map_err(|e| at(&e))?)
}

/// Reads a regular file of at most `limit` bytes. `what` it should be is for
/// the message about one that is larger.
pub fn read(path: &Path, what: &str, limit: usize) -> Result<Vec<u8>> {
    let at = |e: &dyn std::fmt::Display| format!("{}: {e}", path.display());
    let mut bytes = Vec::new();
    let most = u64::try_from(limit)?.saturating_add(1);
    open(path)?
        .take(most)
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

/// Reads a secret from a file, or from standard input for "-", without a second copy of it
/// in our memory.
pub fn read_secret(path: &Path, limit: usize) -> Result<Zeroizing<String>> {
    let input = path == Path::new("-");
    let at = |e: &dyn std::fmt::Display| match input {
        true => format!("standard input: {e}"),
        false => format!("{}: {e}", path.display()),
    };
    // The usual handle for standard input has a buffer, which nobody erases.
    let mut from = if input {
        File::from(std::io::stdin().as_fd().try_clone_to_owned()?)
    } else {
        open(path)?
    };
    // Its place never changes, as that would leave a copy behind.
    let mut bytes = Zeroizing::new(vec![0; limit + 1]);
    let mut len = 0;
    while len < bytes.len() {
        match from.read(&mut bytes[len..]) {
            Ok(0) => break,
            Ok(count) => len += count,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(at(&e).into()),
        }
    }
    if len > limit {
        return Err(at(&format!("too large for a key: more than {limit} bytes")).into());
    }
    let text = std::str::from_utf8(&bytes[..len]).map_err(|_| at(&"not text"))?;
    Ok(Zeroizing::new(text.into()))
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
