//! The time service of the router.
#![no_std]
#![no_main]

mod service;

abi::entry!(service::main);
