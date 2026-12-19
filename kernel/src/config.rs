//! The configuration: the document that is running and the one that is stored.
//! They differ while a new one is on trial.

use crate::net::Host;
use crate::sync::Once;
use abi::Error;
use config::{Document, MAX_DOCUMENT};
use router::Settings;

/// Where the confirmed config is kept. For now that is only the image, so a
/// change lasts until the router restarts.
mod storage {
    pub fn read() -> &'static [u8] {
        include_bytes!(concat!(env!("SERVICE_DIR"), "/config.bin"))
    }

    pub fn write(_document: &[u8]) -> Result<(), abi::Error> {
        Ok(())
    }
}

type Documents = [[u8; MAX_DOCUMENT]; 3];

#[unsafe(link_section = ".noinit")]
static DOCUMENTS: Once<Documents> = Once::new([[0; MAX_DOCUMENT]; 3]);
static SETTINGS: Once<Settings> = Once::new(Settings::NONE);

pub struct Store {
    /// One place for each document, and one for the next.
    documents: &'static mut Documents,
    lengths: [usize; 3],
    running: usize,
    stored: usize,
    /// Services have to start again to notice a change.
    changed: bool,
    /// Those of the document that was read last.
    settings: &'static mut Settings,
}

impl Store {
    /// Read the stored config.
    ///
    /// # Safety
    /// Must be called once.
    pub unsafe fn load() -> Self {
        // SAFETY: promised by the caller.
        let (documents, settings) = unsafe { (DOCUMENTS.take(), SETTINGS.take()) };
        let mut lengths = [0; 3];
        let stored = storage::read();
        if let Some(place) = documents[0].get_mut(..stored.len()) {
            place.copy_from_slice(stored);
            lengths[0] = stored.len();
        }
        Self {
            documents,
            lengths,
            running: 0,
            stored: 0,
            changed: false,
            settings,
        }
    }

    /// The settings of the packet path at start.
    pub fn settings(&mut self) -> Option<&Settings> {
        if self.running().is_empty() {
            log!("config: none");
            return None;
        }
        self.translate(self.running)?;
        Some(self.settings)
    }

    /// The document that is running. Empty if there is none.
    pub fn running(&self) -> &[u8] {
        &self.documents[self.running][..self.lengths[self.running]]
    }

    pub fn is_on_trial(&self) -> bool {
        self.running != self.stored
    }

    /// Whether another document runs since the last call.
    pub fn take_changed(&mut self) -> bool {
        core::mem::take(&mut self.changed)
    }

    /// The place that is neither running nor stored.
    fn spare(&self) -> usize {
        let used = [self.running, self.stored];
        (0..3).find(|i| !used.contains(i)).unwrap_or(2)
    }

    /// Take a part of a new document. It is not trusted.
    pub fn stage(&mut self, offset: usize, part: &[u8]) -> Result<(), Error> {
        let spare = self.spare();
        let end = offset.checked_add(part.len());
        end.and_then(|end| self.documents[spare].get_mut(offset..end))
            .ok_or(Error::TooLong)?
            .copy_from_slice(part);
        Ok(())
    }

    /// Run the staged document. If that fails, the old one keeps running.
    pub fn run(&mut self, len: usize, net: &mut Host) -> Result<(), Error> {
        let spare = self.spare();
        if len > MAX_DOCUMENT {
            return Err(Error::Refused);
        }
        self.lengths[spare] = len;
        self.switch(spare, net)
    }

    /// Store the document that is running.
    pub fn keep(&mut self) -> Result<(), Error> {
        storage::write(self.running())?;
        self.stored = self.running;
        Ok(())
    }

    /// Run the stored document again.
    pub fn restore(&mut self, net: &mut Host) -> Result<(), Error> {
        if !self.is_on_trial() {
            return Ok(());
        }
        log!("config: back to the stored one");
        self.switch(self.stored, net)
    }

    fn switch(&mut self, to: usize, net: &mut Host) -> Result<(), Error> {
        let same_tunnels = self.translate(to).ok_or(Error::Refused)?;
        if let Err(e) = net.configure(self.settings, same_tunnels) {
            log!("config: the packet path refused it: {e:?}");
            // It may have taken parts of it.
            if self.translate(self.running).is_some() {
                let _ = net.configure(self.settings, true);
            }
            return Err(e);
        }
        self.running = to;
        self.changed = true;
        Ok(())
    }

    /// Read a document's settings. Returns whether its tunnels are the same as
    /// in the one that is running.
    #[inline(never)] // these are large
    fn translate(&mut self, which: usize) -> Option<bool> {
        let read = |i: usize| Document::parse(&self.documents[i][..self.lengths[i]]);
        let document = read(which).inspect_err(|e| log!("config: {e}")).ok()?;
        self.settings
            .translate(&document.config)
            .inspect_err(|e| log!("config: {e:?}"))
            .ok()?;
        log!(
            "config: router {}, generation {}",
            document.config.hostname,
            document.generation
        );
        let running = read(self.running).ok()?;
        Some(running.config.tunnel == document.config.tunnel)
    }
}
