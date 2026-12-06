//! End-to-end response parsing for the policy commands on a policy (or,
//! with `flags & 1`, trial) session: `TPM2_PolicySecret`/`PolicySigned`
//! auth tickets, `PolicyGetDigest`, the NV-based assertions, and a policy
//! session (after `PolicyPassword` / `PolicyAuthValue`) authorizing a
//! command, as in the `response` target.
//!
//! Input: `which || flags || n || extra[n] || frames`. Invariant: nothing
//! panics, nothing loops.

#![no_main]

#[path = "common/mod.rs"]
mod common;

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some(input) = common::Input::parse(data) else {
        return;
    };
    let mut tpm = common::scripted_tpm(input.script);
    common::drivers::policy(&mut tpm, input.which, input.flags & 1 != 0, input.extra);
});
