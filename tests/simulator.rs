//! Integration tests against a running TPM simulator.
//!
//! These talk to a real TPM (a simulator), so they only run when the
//! environment variable `PURECRYPTO_TPM_SIM` names its data socket
//! (e.g. `127.0.0.1:2321`); otherwise each test prints a skip notice and
//! passes. CI starts `swtpm` and sets the variable; see
//! `.github/workflows/ci.yml`.
//!
//! Start a compatible simulator with, e.g.:
//!
//! ```text
//! swtpm socket --tpm2 --server type=tcp,port=2321 \
//!   --ctrl type=tcp,port=2322 --tpmstate dir=$(mktemp -d) \
//!   --flags not-need-init,startup-clear
//! PURECRYPTO_TPM_SIM=127.0.0.1:2321 cargo test --test simulator
//! ```
#![cfg(feature = "simulator")]

mod common;

use common::connect;
use purecrypto_tpm::Auth;
use purecrypto_tpm::types::attributes::ObjectAttributes;
use purecrypto_tpm::types::constants::{Alg, cap, pt, rh};
use purecrypto_tpm::types::handles::Handle;
use purecrypto_tpm::types::structures::{Buffer, Public, SensitiveCreate};

#[test]
fn randomness_and_capability() {
    let Some((mut tpm, _guard)) = connect() else {
        return;
    };

    let r = tpm.get_random(24).expect("get_random");
    assert!(!r.is_empty() && r.len() <= 24, "got {} bytes", r.len());

    // TPM_PT_MANUFACTURER is one fixed property; ask for a small window.
    let cap = tpm
        .get_capability(cap::TPM_PROPERTIES, pt::MANUFACTURER, 8)
        .expect("get_capability");
    assert_eq!(cap.capability, cap::TPM_PROPERTIES);
    assert!(!cap.data.is_empty());
}

#[test]
fn pcr_read_sha256_bank() {
    let Some((mut tpm, _guard)) = connect() else {
        return;
    };

    // PCR 0 in the SHA-256 bank should read back a digest-sized value.
    let v = tpm.pcr_read_one(Alg::SHA256, 0).expect("pcr_read");
    if let Some(d) = v {
        assert_eq!(d.len(), 32, "SHA-256 PCR should be 32 bytes");
    }
}

#[test]
fn seal_unseal_password() {
    let Some((mut tpm, _guard)) = connect() else {
        return;
    };

    let parent = tpm
        .create_primary(
            Handle(rh::OWNER),
            &SensitiveCreate::default(),
            &Public::ecc_storage_parent(Alg::SHA256),
            &mut Auth::Password(b""),
        )
        .expect("create_primary");

    // noDA: the wrong-password check below must not count towards
    // dictionary-attack lockout across runs.
    let mut template = Public::sealed_data(Alg::SHA256);
    template.attributes = ObjectAttributes(template.attributes.0 | ObjectAttributes::NO_DA);
    let secret = b"password-sealed secret";
    let sensitive = SensitiveCreate {
        user_auth: Buffer::from(&b"seal-pw"[..]),
        data: Buffer::from(&secret[..]),
    };

    let blob = tpm
        .create(
            parent.handle,
            parent.name.as_slice(),
            &sensitive,
            &template,
            &mut Auth::Password(b""),
        )
        .expect("create");

    let obj = tpm
        .load(
            parent.handle,
            parent.name.as_slice(),
            &blob.private,
            &blob.public,
            &mut Auth::Password(b""),
        )
        .expect("load");

    let out = tpm
        .unseal(
            obj.handle,
            obj.name.as_slice(),
            &mut Auth::Password(b"seal-pw"),
        )
        .expect("unseal");
    assert_eq!(out, secret);

    // Wrong password must be rejected by the TPM.
    let bad = tpm.unseal(
        obj.handle,
        obj.name.as_slice(),
        &mut Auth::Password(b"wrong"),
    );
    assert!(bad.is_err(), "unseal with wrong password should fail");

    tpm.flush_context(obj.handle).expect("flush obj");
    tpm.flush_context(parent.handle).expect("flush parent");
}

#[test]
fn seal_unseal_hmac_session() {
    let Some((mut tpm, _guard)) = connect() else {
        return;
    };

    let parent = tpm
        .create_primary(
            Handle(rh::OWNER),
            &SensitiveCreate::default(),
            &Public::ecc_storage_parent(Alg::SHA256),
            &mut Auth::Password(b""),
        )
        .expect("create_primary");

    let secret = b"hmac-session sealed secret";
    let sensitive = SensitiveCreate {
        user_auth: Buffer::from(&b"sk"[..]),
        data: Buffer::from(&secret[..]),
    };

    let blob = tpm
        .create(
            parent.handle,
            parent.name.as_slice(),
            &sensitive,
            &Public::sealed_data(Alg::SHA256),
            &mut Auth::Password(b""),
        )
        .expect("create");

    let obj = tpm
        .load(
            parent.handle,
            parent.name.as_slice(),
            &blob.private,
            &blob.public,
            &mut Auth::Password(b""),
        )
        .expect("load");

    // Unseal over an unbound HMAC session: the auth value is proven via HMAC,
    // never sent, and the response HMAC is verified by `Session`.
    let mut session = tpm.start_hmac_session(Alg::SHA256).expect("start session");
    let out = tpm
        .unseal(
            obj.handle,
            obj.name.as_slice(),
            &mut Auth::Session {
                session: &mut session,
                auth_value: b"sk",
            },
        )
        .expect("unseal over HMAC session");
    assert_eq!(out, secret);

    tpm.flush_context(session.handle()).expect("flush session");
    tpm.flush_context(obj.handle).expect("flush obj");
    tpm.flush_context(parent.handle).expect("flush parent");
}
