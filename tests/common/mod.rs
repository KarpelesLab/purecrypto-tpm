//! Shared helpers for the simulator integration tests.
//!
//! Every `tests/*.rs` binary that talks to the simulator declares `mod common;`
//! and calls [`connect`]. Tests skip themselves (pass with a notice) unless
//! `PURECRYPTO_TPM_SIM` names the simulator's data socket, e.g.
//! `127.0.0.1:2321`.
//!
//! [`SimulatorTransport`] needs the `simulator` feature, so every such test
//! file starts with `#![cfg(feature = "simulator")]`: under
//! `--no-default-features` it compiles to an empty test binary instead of
//! failing to build. The feature is on by default, so a normal `cargo test`
//! always builds and runs them.
//!
//! [`connect`] also puts the simulator into a known state, so a test binary
//! does not inherit trouble from an earlier (possibly failed) run against the
//! same simulator: it clears dictionary-attack lockout and flushes leftover
//! transient objects and sessions.

#![allow(dead_code)]

use std::sync::{Mutex, MutexGuard};

use purecrypto_tpm::transport::SimulatorTransport;
use purecrypto_tpm::types::constants::{ht, su};
use purecrypto_tpm::types::handles::Handle;
use purecrypto_tpm::{Auth, Tpm};

/// A single simulated TPM must be driven serially: concurrent connections and
/// interleaved commands draw `TPM_RC_RETRY`. cargo runs the tests in this
/// binary on multiple threads, so they take this lock to take turns (CI also
/// passes `--test-threads=1`). Poison is ignored — a panicking test still
/// releases the TPM for the next one.
static TPM_LOCK: Mutex<()> = Mutex::new(());

/// Connects a `Tpm` to the simulator named by `PURECRYPTO_TPM_SIM`, or returns
/// `None` (with a printed notice) if the variable is unset. The returned guard
/// must be held for the duration of the test to keep access serialized.
pub fn connect() -> Option<(Tpm<SimulatorTransport>, MutexGuard<'static, ()>)> {
    let addr = match std::env::var("PURECRYPTO_TPM_SIM") {
        Ok(a) if !a.is_empty() => a,
        _ => {
            eprintln!("PURECRYPTO_TPM_SIM not set; skipping simulator integration test");
            return None;
        }
    };
    let guard = TPM_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let sim = SimulatorTransport::connect(&addr).expect("connect to simulator");
    let mut tpm = Tpm::new(sim);
    // swtpm started with `startup-clear` is already initialised; ignore the
    // resulting TPM_RC_INITIALIZE if so.
    let _ = tpm.startup(su::CLEAR);
    reset_lockout(&mut tpm);
    flush_leftovers(&mut tpm);
    Some((tpm, guard))
}

/// Runs `TPM2_DictionaryAttackLockReset` (Part 3, §25.2) authorized by the
/// lockout hierarchy's password (empty on a fresh swtpm), so authorization
/// failures from earlier runs (which count towards `TPM_PT_MAX_AUTH_FAIL`)
/// cannot leave the TPM answering `TPM_RC_LOCKOUT` (0x921). Failure is only
/// reported: a test that needs the TPM unlocked fails on its own.
fn reset_lockout(tpm: &mut Tpm<SimulatorTransport>) {
    if let Err(e) = tpm.dictionary_attack_lock_reset(&mut Auth::Password(b"")) {
        eprintln!("note: DictionaryAttackLockReset failed: {e}");
    }
}

/// Flushes the transient objects and sessions a previous (failed) test left
/// in the simulator, so they neither leak into this test nor exhaust its
/// object and session slots.
fn flush_leftovers(tpm: &mut Tpm<SimulatorTransport>) {
    for h in tpm.list_handles(ht::TRANSIENT).unwrap_or_default() {
        let _ = tpm.flush_context(h);
    }
    for h in tpm.list_handles(ht::LOADED_SESSION).unwrap_or_default() {
        let _ = tpm.flush_context(h);
    }
    // A context-saved session is listed under TPM_HT_SAVED_SESSION; it is
    // flushed by its session handle, whose type (HMAC 0x02 / policy 0x03)
    // the listing does not tell apart, so try both.
    for h in tpm.list_handles(ht::SAVED_SESSION).unwrap_or_default() {
        let index = h.raw() & 0x00FF_FFFF;
        if tpm
            .flush_context(Handle(ht::SAVED_SESSION | index))
            .is_err()
        {
            let _ = tpm.flush_context(Handle(ht::LOADED_SESSION | index));
        }
    }
}
