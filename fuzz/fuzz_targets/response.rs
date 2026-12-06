//! End-to-end response parsing for the misc, PCR, capability, clock,
//! hierarchy, dictionary-attack, admin, audit, context and session-start
//! commands: a scripted `Transport` answers each command with the next
//! response frame from the fuzz input (see `common::Script`), so the
//! response unframer in `Tpm::run` (header, size check, handle area,
//! parameter and authorization areas, the command-audit tracker) and each
//! command's result parser see arbitrary device bytes.
//!
//! Input: `which || flags || n || extra[n] || frames`. Commands authorized
//! with a password exercise the `TPM_ST_SESSIONS` layout. Paging helpers
//! see the last frame repeated forever, so their loops must end on their
//! own. Invariant: nothing panics, nothing loops.

#![no_main]

#[path = "common/mod.rs"]
mod common;

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some(input) = common::Input::parse(data) else {
        return;
    };
    let mut tpm = common::scripted_tpm(input.script);
    common::drivers::basic(&mut tpm, input.which, input.extra);
});
