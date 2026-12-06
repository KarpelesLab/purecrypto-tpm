//! End-to-end response parsing: an in-memory `Transport` answers every
//! command with the fuzz input, so the response unframer in `Tpm::run`
//! (header, size check, handle area, parameter/authorization areas) and each
//! command's result parser see arbitrary device bytes.
//!
//! The first input byte picks the command; the rest is the response frame.
//! Commands authorized with a password exercise the `TPM_ST_SESSIONS`
//! response layout. Invariant: nothing panics.

#![no_main]

use libfuzzer_sys::fuzz_target;
use purecrypto_tpm::types::constants::{Alg, cap, ht, pt};
use purecrypto_tpm::types::handles::Handle;
use purecrypto_tpm::types::structures::{PcrSelection, PcrSelectionList};
use purecrypto_tpm::{Auth, Result, Tpm, transport::Transport};

struct Replay<'a>(&'a [u8]);

impl Transport for Replay<'_> {
    fn transmit(&mut self, _command: &[u8]) -> Result<Vec<u8>> {
        Ok(self.0.to_vec())
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&which, resp)) = data.split_first() else {
        return;
    };
    let mut tpm = Tpm::new(Replay(resp));
    let pw = || Auth::Password(b"");
    match which % 20 {
        0 => drop(tpm.get_random(32)),
        1 => drop(tpm.get_capability(cap::TPM_PROPERTIES, pt::FIXED, 8)),
        2 => drop(tpm.get_capability_decoded(cap::ALGS, 0, 8)),
        3 => drop(tpm.get_capability_decoded(cap::PCRS, 0, 1)),
        4 => drop(tpm.read_clock()),
        5 => drop(tpm.get_test_result()),
        6 => drop(tpm.hash(b"abc", Alg::SHA256, Handle(0x4000_0007))),
        7 => drop(tpm.pcr_event(16, b"x", &mut pw())),
        8 => drop(tpm.pcr_reset(16, &mut pw())),
        9 => drop(tpm.pcr_extend(16, &[(Alg::SHA256, &[0u8; 32])], &mut pw())),
        10 => drop(tpm.pcr_read(&PcrSelectionList(vec![PcrSelection::single(Alg::SHA256, 0)]))),
        11 => drop(tpm.clock_set(Handle(0x4000_0001), 1, &mut pw())),
        12 => drop(tpm.startup(0)),
        // Paging helpers: the same reply every time, so moreData loops must
        // terminate on their own.
        13 => drop(tpm.get_all_properties()),
        14 => drop(tpm.list_handles(ht::PERSISTENT)),
        15 => drop(tpm.supported_algorithms()),
        16 => drop(tpm.supported_commands()),
        17 => drop(tpm.pcr_properties()),
        18 => drop(tpm.ecc_curves()),
        _ => {
            drop(tpm.manufacturer());
            drop(tpm.vendor_string());
            drop(tpm.firmware_version());
            drop(tpm.pcr_banks());
        }
    }
});
