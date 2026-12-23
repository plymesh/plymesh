#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| plymesh::fuzzing::addresses(data));
