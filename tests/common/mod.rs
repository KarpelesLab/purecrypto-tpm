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

#![allow(dead_code)]

use std::sync::{Mutex, MutexGuard};

use purecrypto_tpm::Tpm;
use purecrypto_tpm::transport::SimulatorTransport;
use purecrypto_tpm::types::constants::su;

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
    Some((tpm, guard))
}
