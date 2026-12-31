//! For a platform that has no driver yet for its disk: one that never exists.

use core::task::Poll;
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
