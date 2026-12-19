#![no_main]
use std::sync::LazyLock;

static TARGET: LazyLock<&omnia_fuzz::Target> = LazyLock::new(|| omnia_fuzz::init("dhcp_client"));

libfuzzer_sys::fuzz_target!(init: { LazyLock::force(&TARGET); }, |data: &[u8]| {
    (TARGET.run)(data);
});
