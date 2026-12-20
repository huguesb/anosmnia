//! Gets the sources, with curl, and keeps a copy of each.

use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::SystemTime;

use sha2::{Digest, Sha256};

use super::read::Entries;
use super::suffixes::Suffixes;
use crate::{Result, files};

/// The largest lists have about 30 MB.
const LIMIT: usize = 128 << 20;
/// Below this many entries, any change of the size is normal.
const SMALL: usize = 1000;

pub struct Sources {
    /// Where files begin, if they are not absolute.
    pub folder: PathBuf,
    pub cache: PathBuf,
}

/// Something with a size, to compare it with the last copy.
pub trait Size {
    fn size(&self) -> usize;
}

impl Size for Entries {
    fn size(&self) -> usize {
        self.len()
    }
}

impl Size for Suffixes {
    fn size(&self) -> usize {
        self.len()
    }
}

/// Writes a file so that there is always a whole one.
pub fn replace(path: &Path, data: &[u8]) -> Result<()> {
    let mut new = path.as_os_str().to_owned();
    new.push(".new");
    let at = |e| format!("{}: {e}", path.display());
    fs::write(&new, data)
        .and_then(|()| fs::rename(&new, path))
        .map_err(at)?;
    Ok(())
}

impl Sources {
    /// So that two that run at the same time do not mix their copies.
    pub fn lock(&self) -> Result<File> {
        let at = |e: &dyn std::fmt::Display| format!("{}: {e}", self.cache.display());
        fs::create_dir_all(&self.cache).map_err(|e| at(&e))?;
        let file = File::create(self.cache.join("lock")).map_err(|e| at(&e))?;
        file.try_lock().map_err(|_| at(&"already in use"))?;
        Ok(file)
    }

    /// The path of a file, or of the copy of what is fetched.
    fn place(&self, source: &str) -> Result<(PathBuf, bool)> {
        if !source.contains("://") {
            return Ok((self.folder.join(source), false));
        }
        if !source.starts_with("https://") {
            return Err(format!("{source}: only https:// or a file").into());
        }
        let hash = Sha256::digest(source);
        let name: String = hash.iter().take(16).map(|b| format!("{b:02x}")).collect();
        Ok((self.cache.join(name), true))
    }

    /// The last copy of a source, or the file.
    pub fn copy<T>(&self, source: &str, read: impl Fn(&str) -> Outcome<T>) -> Result<T> {
        let (path, _) = self.place(source)?;
        let text = files::read_text(&path, "a list", LIMIT)?;
        Ok(read(&text).map_err(|e| format!("{source}: {e}"))?)
    }

    /// What a source has now, or had the last time. If it was fetched, also when.
    pub fn get<T: Size>(
        &self,
        source: &str,
        accept_changes: bool,
        read: impl Fn(&str) -> Outcome<T>,
    ) -> Result<(T, Option<SystemTime>)> {
        let (path, remote) = self.place(source)?;
        if !remote {
            return Ok((self.copy(source, read)?, None));
        }
        let old = self.copy(source, &read);
        let new = path.with_extension("new");
        let problem = match fetch(source, &new, &read) {
            Ok(found) => {
                let before = old.as_ref().map_or(found.size(), Size::size);
                match accept_changes || !is_other(before, found.size()) {
                    true => {
                        fs::rename(&new, &path)?;
                        return Ok((found, Some(SystemTime::now())));
                    }
                    false => format!(
                        "it had {before} entries and now has {}; see --accept-changes",
                        found.size()
                    ),
                }
            }
            Err(e) => e.to_string(),
        };
        let _ = fs::remove_file(&new);
        let old = old.map_err(|_| format!("{source}: {problem}; there is no older copy"))?;
        eprintln!("{source}: {problem}\n{source}: THE LAST COPY IS USED");
        Ok((old, Some(path.metadata()?.modified()?)))
    }
}

type Outcome<T> = std::result::Result<T, &'static str>;

/// Whether the size has halved or doubled.
fn is_other(before: usize, now: usize) -> bool {
    before.max(now) >= SMALL && (now < before.div_ceil(2) || now / 2 > before)
}

fn fetch<T>(source: &str, to: &Path, read: impl Fn(&str) -> Outcome<T>) -> Result<T> {
    // The first option: no settings from the user's own file.
    let done = Command::new("curl")
        .args([
            "-q",
            "--silent",
            "--show-error",
            "--fail",
            "--location",
            "--compressed",
        ])
        .args([
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--max-redirs",
            "5",
        ])
        .args(["--connect-timeout", "20", "--max-time", "300"])
        .args(["--max-filesize", &LIMIT.to_string(), "--output"])
        .arg(to)
        .args(["--url", source])
        .output()
        .map_err(|e| format!("curl: {e}"))?;
    if !done.status.success() {
        let text = String::from_utf8_lossy(&done.stderr);
        return Err(text.trim().replace(|c: char| c.is_control(), " ").into());
    }
    Ok(read(&files::read_text(to, "a list", LIMIT)?)?)
}

#[cfg(test)]
mod tests {
    use super::is_other;

    #[test]
    fn small_changes_and_small_lists_are_normal() {
        for (before, now) in [
            (1000, 500),
            (1000, 2001 - 1),
            (3, 999),
            (999, 1),
            (70_000, 71_000),
        ] {
            assert!(!is_other(before, now), "{before} {now}");
        }
        for (before, now) in [(1000, 499), (1000, 2002), (5, 1000), (1000, 0)] {
            assert!(is_other(before, now), "{before} {now}");
        }
    }
}
