//! Quote PCRs with an attestation key and verify the quote on the host.
//!
//! Creates a restricted ECC P-256 signing key (an AK) as a primary under the
//! endorsement hierarchy and asks the TPM to quote PCRs 0, 7 and 16 of the
//! SHA-256 bank over a fresh nonce. The "verifier" half then checks the quote
//! with [`verify_quote`](purecrypto_tpm::verify::verify_quote), without the
//! TPM: the signature, the nonce, the PCR selection and the PCR digest
//! against the expected PCR values.
//!
//! A real verifier would also establish that the AK belongs to a genuine TPM
//! (an EK certificate plus `TPM2_ActivateCredential`, see
//! `purecrypto_tpm::credential`) and compare the PCR values against a policy
//! or an event log; both are out of scope here. Assumes an empty
//! endorsement-hierarchy auth value.
//!
//! ```text
//! PURECRYPTO_TPM_SIM=127.0.0.1:2321 cargo run --example quote
//! ```

mod common;

use purecrypto::rng::RngCore;
use purecrypto_tpm::Auth;
use purecrypto_tpm::types::constants::{Alg, rh};
use purecrypto_tpm::types::handles::Handle;
use purecrypto_tpm::types::signature::{SigScheme, Signature};
use purecrypto_tpm::types::structures::{
    Buffer, PcrSelection, PcrSelectionList, Public, SensitiveCreate,
};
use purecrypto_tpm::verify::{VerifyError, verify_quote};

/// What the attester sends to the verifier.
struct Evidence {
    ak_public: Public,
    attest_bytes: Vec<u8>,
    signature: Signature,
    pcr_values: Vec<Buffer>,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // PCRs 0, 7 and 16 of the SHA-256 bank: bitmap bytes 0x81 (PCR 0 and 7),
    // 0x00, 0x01 (PCR 16 is bit 0 of byte 2).
    let sel = PcrSelectionList(vec![PcrSelection {
        hash: Alg::SHA256,
        select: vec![0x81, 0x00, 0x01],
    }]);

    // The verifier's freshness nonce: any unpredictable bytes.
    let mut nonce = [0u8; 16];
    purecrypto::rng::OsRng.fill_bytes(&mut nonce);

    // --- On the attesting machine, with the TPM. ---
    let ev = common::with_tpm(|tpm| {
        let ak = tpm.create_primary(
            Handle(rh::ENDORSEMENT),
            &SensitiveCreate::default(),
            &Public::ecc_restricted_signing(Alg::SHA256),
            &mut Auth::Password(b""),
        )?;
        println!("AK:     {:?}, Name {}", ak.handle, hex(ak.name.as_slice()));

        let q = tpm.quote(
            ak.handle,
            ak.name.as_slice(),
            &nonce,
            &SigScheme::Null, // the AK's own scheme (ECDSA/SHA-256)
            &sel,
            &mut Auth::Password(b""),
        )?;
        println!("quote:  {} attest bytes", q.attest_bytes.len());

        // The PCR values the verifier will expect. Here we just read them
        // back; a real verifier would replay an event log instead.
        let read = tpm.pcr_read(&sel)?;
        tpm.flush_context(ak.handle)?;
        Ok(Evidence {
            ak_public: ak.public_area()?,
            attest_bytes: q.attest_bytes.into_vec(),
            signature: q.signature,
            pcr_values: read.values,
        })
    })?;

    // --- On the verifier, no TPM involved. ---
    for (pcr, v) in [0, 7, 16].iter().zip(&ev.pcr_values) {
        println!("PCR {pcr:2}: {}", hex(v.as_slice()));
    }
    let attest = verify_quote(
        &ev.ak_public,
        &ev.attest_bytes,
        &ev.signature,
        &nonce,
        &sel,
        &ev.pcr_values,
    )?;
    println!(
        "verified: clock {} ms, reset count {}, firmware {:#018x}",
        attest.clock_info.clock, attest.clock_info.reset_count, attest.firmware_version
    );

    // A replayed quote (different nonce) and a lie about a PCR are caught.
    let replay = verify_quote(
        &ev.ak_public,
        &ev.attest_bytes,
        &ev.signature,
        b"an older nonce",
        &sel,
        &ev.pcr_values,
    );
    assert!(matches!(replay, Err(VerifyError::NonceMismatch)));
    let mut forged = ev.pcr_values.clone();
    forged[2] = Buffer::from(&[0xEEu8; 32][..]);
    let lie = verify_quote(
        &ev.ak_public,
        &ev.attest_bytes,
        &ev.signature,
        &nonce,
        &sel,
        &forged,
    );
    assert!(matches!(lie, Err(VerifyError::PcrDigestMismatch)));
    println!("a wrong nonce and wrong PCR values are rejected");
    Ok(())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
