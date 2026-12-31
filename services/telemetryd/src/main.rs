//! The telemetry service.
#![no_std]
#![no_main]

mod service;

abi::entry!(service::main);
