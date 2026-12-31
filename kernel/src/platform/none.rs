//! For a platform that has no driver yet for its disk or its network: devices that never exist.

use core::task::Poll;
use hal::{Buf, NetDev, Traffic};
use store::{Block, BlockDev, Request, StepDev};

pub enum Disk {}

impl BlockDev for Disk {
    type Error = &'static str;

    fn read(&mut self, _: u32, _: &mut [u8]) -> Result<(), Self::Error> {
        match *self {}
    }

    fn write(&mut self, _: u32, _: &[u8]) -> Result<(), Self::Error> {
        match *self {}
    }

    fn flush(&mut self) -> Result<(), Self::Error> {
        match *self {}
    }
}

impl StepDev for Disk {
    type Error = &'static str;

    fn start(&mut self, _: Request) {
        match *self {}
    }

    fn poll(&mut self, _: &mut Block) -> Poll<Result<(), Self::Error>> {
        match *self {}
    }
}

pub enum NetDevice {}

impl NetDev for NetDevice {
    fn mac(&self) -> [u8; 6] {
        match *self {}
    }

    fn link_up(&mut self) -> bool {
        match *self {}
    }

    fn speeds(&self) -> impl Iterator<Item = u16> {
        core::iter::empty()
    }

    fn traffic(&mut self) -> [Traffic; 2] {
        match *self {}
    }

    fn set_groups(&mut self, _: impl IntoIterator<Item = [u8; 6]>) {}

    fn receive(&mut self, _: usize, _: impl FnMut(Buf)) -> usize {
        match *self {}
    }

    fn transmit_room(&mut self) -> usize {
        match *self {}
    }

    fn transmit(&mut self, _: Buf) -> Result<(), Buf> {
        match *self {}
    }

    fn flush(&mut self) {
        match *self {}
    }

    fn ack_interrupt(&mut self) {
        match *self {}
    }
}
