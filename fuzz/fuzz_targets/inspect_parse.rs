#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    entrox_core::formats::fuzz_inspect(data);
});
