//! The telemetry service.
#![no_std]
#![no_main]

extern crate alloc;

mod log;
mod service;

abi::entry!(service::main);
