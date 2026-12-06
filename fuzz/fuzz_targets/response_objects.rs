//! End-to-end response parsing for the object, NV, credential,
//! duplication, sign/hash/HMAC-sequence, attestation (including
//! `CertifyX509` reassembly) and asymmetric/symmetric crypto commands, as
//! in the `response` target: a scripted transport replies with frames cut
//! from the fuzz input, and every parse-on-demand accessor of the results
//! is called as well.
//!
//! Input: `which || flags || n || extra[n] || frames`; `extra` doubles as
//! a fuzzed `partialCertificate` for `CertifyX509Result::tbs_certificate`.
//! Invariant: nothing panics, nothing loops.

#![no_main]

#[path = "common/mod.rs"]
mod common;

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some(input) = common::Input::parse(data) else {
        return;
    };
    let mut tpm = common::scripted_tpm(input.script);
    common::drivers::objects(&mut tpm, input.which, input.extra);
});
