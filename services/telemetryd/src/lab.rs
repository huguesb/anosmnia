//! The telemetry service for the lab, whose servers have an authority of their own.
#![no_std]
#![no_main]

mod service;

abi::entry!(service::main);
