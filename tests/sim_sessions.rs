//! Session-layer integration tests against a TPM simulator: parameter
//! encryption (AES-CFB and XOR), salted (ECC) and bound sessions, multiple
//! sessions per command, the nonce chain across many commands, and
//! `continueSession` / flushing.
//!
//! Skipped unless `PURECRYPTO_TPM_SIM` names the simulator socket; see
//! `tests/common/mod.rs`.
#![cfg(feature = "simulator")]

mod common;

use std::cell::RefCell;
use std::rc::Rc;

use common::connect;
use purecrypto_tpm::session::{SaltKey, Session, SessionCipher, SessionOptions};
use purecrypto_tpm::transport::{SimulatorTransport, Transport};
use purecrypto_tpm::types::attributes::{ObjectAttributes, SessionAttributes};
use purecrypto_tpm::types::constants::{Alg, rh};
use purecrypto_tpm::types::handles::Handle;
use purecrypto_tpm::types::structures::{Buffer, Public, SensitiveCreate};
use purecrypto_tpm::{Auth, AuthEntry, Tpm};

/// A transport that records every command and response frame.
struct Recorder {
    inner: SimulatorTransport,
    frames: Rc<RefCell<Vec<Vec<u8>>>>,
}

impl Transport for Recorder {
    fn transmit(&mut self, command: &[u8]) -> purecrypto_tpm::Result<Vec<u8>> {
        self.frames.borrow_mut().push(command.to_vec());
        let resp = self.inner.transmit(command)?;
        self.frames.borrow_mut().push(resp.clone());
        Ok(resp)
    }
}

type Frames = Rc<RefCell<Vec<Vec<u8>>>>;

fn recording(tpm: Tpm<SimulatorTransport>) -> (Tpm<Recorder>, Frames) {
    let frames: Frames = Rc::default();
    let rec = Recorder {
        inner: tpm.into_transport(),
        frames: frames.clone(),
    };
    (Tpm::new(rec), frames)
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

fn assert_not_on_wire(frames: &Frames, secret: &[u8]) {
    for (i, f) in frames.borrow().iter().enumerate() {
        assert!(
            !contains(f, secret),
            "secret {:?} seen in the clear in frame {i}",
            String::from_utf8_lossy(secret)
        );
    }
}

/// Parses just enough of a `TPMT_PUBLIC` (an ECC key) to get its curve and
/// public point: type, nameAlg, attributes, authPolicy, TPMS_ECC_PARMS,
/// then the TPMS_ECC_POINT unique field.
fn ecc_salt_key(public: &[u8]) -> SaltKey {
    let mut p = public;
    let mut u16_ = || {
        let v = u16::from_be_bytes([p[0], p[1]]);
        p = &p[2..];
        v
    };
    assert_eq!(u16_(), 0x0023, "TPM_ALG_ECC");
    let name_alg = Alg(u16_());
    let _attrs = (u16_(), u16_());
    let pol = u16_() as usize;
    for _ in 0..pol / 2 {
        u16_();
    }
    assert_eq!(pol % 2, 0);
    // symmetric: alg [keyBits mode]
    if u16_() != 0x0010 {
        u16_();
        u16_();
    }
    // scheme: alg [hash]
    if u16_() != 0x0010 {
        u16_();
    }
    let curve = u16_();
    // kdf: alg [hash]
    if u16_() != 0x0010 {
        u16_();
    }
    let xl = u16_() as usize;
    let x = p[..xl].to_vec();
    p = &p[xl..];
    let yl = u16::from_be_bytes([p[0], p[1]]) as usize;
    let y = p[2..2 + yl].to_vec();
    SaltKey::Ecc {
        curve,
        x,
        y,
        name_alg,
    }
}

fn enc_attrs() -> SessionAttributes {
    SessionAttributes::continue_session()
        .with(SessionAttributes::DECRYPT | SessionAttributes::ENCRYPT)
}

/// Seals `secret` (auth `auth`) under `parent` with every command
/// authorized by `parent_auth`, returning the loaded object's handle and Name.
fn seal<T: Transport>(
    tpm: &mut Tpm<T>,
    parent: Handle,
    parent_name: &[u8],
    secret: &[u8],
    auth: &[u8],
    parent_auth: &mut Auth<'_>,
) -> (Handle, Buffer) {
    let sensitive = SensitiveCreate {
        user_auth: Buffer::from(auth),
        data: Buffer::from(secret),
    };
    // noDA: some tests deliberately present a wrong auth value, which must
    // not count towards dictionary-attack lockout across runs.
    let mut template = Public::sealed_data(Alg::SHA256);
    template.attributes = ObjectAttributes(template.attributes.0 | ObjectAttributes::NO_DA);
    let blob = tpm
        .create(parent, parent_name, &sensitive, &template, parent_auth)
        .expect("create");
    let obj = tpm
        .load(
            parent,
            parent_name,
            &blob.private,
            &blob.public,
            &mut Auth::Password(b""),
        )
        .expect("load");
    (obj.handle, obj.name)
}

fn primary<T: Transport>(tpm: &mut Tpm<T>) -> purecrypto_tpm::commands::CreatePrimaryResult {
    tpm.create_primary(
        Handle(rh::OWNER),
        &SensitiveCreate::default(),
        &Public::ecc_storage_parent(Alg::SHA256),
        &mut Auth::Password(b""),
    )
    .expect("create_primary")
}

#[test]
fn salted_session_encrypts_seal_and_unseal() {
    let Some((tpm, _guard)) = connect() else {
        return;
    };
    let (mut tpm, frames) = recording(tpm);
    let parent = primary(&mut tpm);
    let salt_key = ecc_salt_key(parent.public.as_slice());

    let opts = SessionOptions::new(Alg::SHA256)
        .cipher(SessionCipher::aes128_cfb())
        .attributes(enc_attrs())
        .salted(parent.handle, parent.name.as_slice(), &salt_key);
    let mut s = tpm.start_session(&opts).expect("salted session");

    frames.borrow_mut().clear();
    let secret = b"top secret: never on the wire!";
    let auth = b"seal-auth-value";
    // Create authorized (and its TPM2B_SENSITIVE_CREATE encrypted) by the
    // salted session.
    let (obj, name) = seal(
        &mut tpm,
        parent.handle,
        parent.name.as_slice(),
        secret,
        auth,
        &mut Auth::Session {
            session: &mut s,
            auth_value: b"",
        },
    );
    // Unseal: the response TPM2B_SENSITIVE_DATA comes back encrypted.
    let out = tpm
        .unseal(
            obj,
            name.as_slice(),
            &mut Auth::Session {
                session: &mut s,
                auth_value: auth,
            },
        )
        .expect("unseal");
    assert_eq!(out, secret);
    assert_not_on_wire(&frames, secret);
    assert_not_on_wire(&frames, auth);

    tpm.flush_session(s).expect("flush session");
    tpm.flush_context(obj).expect("flush obj");
    tpm.flush_context(parent.handle).expect("flush parent");
}

#[test]
fn control_password_seal_is_visible_on_wire() {
    // Sanity check of the recorder: without parameter encryption the secret
    // *is* visible, so the negative assertions above are meaningful.
    let Some((tpm, _guard)) = connect() else {
        return;
    };
    let (mut tpm, frames) = recording(tpm);
    let parent = primary(&mut tpm);
    let secret = b"plainly visible secret";
    let (obj, name) = seal(
        &mut tpm,
        parent.handle,
        parent.name.as_slice(),
        secret,
        b"pw",
        &mut Auth::Password(b""),
    );
    let out = tpm
        .unseal(obj, name.as_slice(), &mut Auth::Password(b"pw"))
        .expect("unseal");
    assert_eq!(out, secret);
    let seen = frames
        .borrow()
        .iter()
        .filter(|f| contains(f, secret))
        .count();
    assert!(seen >= 2, "expected the secret in Create and Unseal frames");
    tpm.flush_context(obj).unwrap();
    tpm.flush_context(parent.handle).unwrap();
}

#[test]
fn unsalted_xor_session_round_trips() {
    let Some((tpm, _guard)) = connect() else {
        return;
    };
    let (mut tpm, frames) = recording(tpm);
    let parent = primary(&mut tpm);
    let opts = SessionOptions::new(Alg::SHA256)
        .cipher(SessionCipher::Xor { hash: Alg::SHA256 })
        .attributes(enc_attrs());
    let mut s = tpm.start_session(&opts).expect("xor session");
    let secret = b"xor-obfuscated sealed secret";
    let auth = b"xor-object-auth";
    let (obj, name) = seal(
        &mut tpm,
        parent.handle,
        parent.name.as_slice(),
        secret,
        auth,
        &mut Auth::Session {
            session: &mut s,
            auth_value: b"",
        },
    );
    let out = tpm
        .unseal(
            obj,
            name.as_slice(),
            &mut Auth::Session {
                session: &mut s,
                auth_value: auth,
            },
        )
        .expect("unseal");
    assert_eq!(out, secret);
    // The object auth value keys the XOR mask on Unseal, but Create used an
    // empty parent auth with an unsalted session, so only check the Unseal
    // response (the secret) is obfuscated there.
    let last = frames.borrow().last().unwrap().clone();
    assert!(!contains(&last, secret));
    tpm.flush_session(s).unwrap();
    tpm.flush_context(obj).unwrap();
    tpm.flush_context(parent.handle).unwrap();
}

#[test]
fn bound_session_with_param_encryption() {
    let Some((tpm, _guard)) = connect() else {
        return;
    };
    let (mut tpm, frames) = recording(tpm);
    let parent = primary(&mut tpm);
    let secret = b"bound-session sealed secret";
    let auth = b"bind-entity-auth";
    let (obj, name) = seal(
        &mut tpm,
        parent.handle,
        parent.name.as_slice(),
        secret,
        auth,
        &mut Auth::Password(b""),
    );

    // Bound to the sealed object: authorizing it (the bind entity) leaves
    // authValue out of the HMAC/encryption key; authorizing the parent (a
    // different entity) puts the parent's (empty) authValue in.
    let opts = SessionOptions::new(Alg::SHA256)
        .cipher(SessionCipher::aes128_cfb())
        .attributes(enc_attrs())
        .bound(obj, name.as_slice(), auth);
    let mut s = tpm.start_session(&opts).expect("bound session");
    assert!(s.is_bound());

    frames.borrow_mut().clear();
    for _ in 0..3 {
        let out = tpm
            .unseal(
                obj,
                name.as_slice(),
                &mut Auth::Session {
                    session: &mut s,
                    auth_value: auth,
                },
            )
            .expect("unseal bind entity");
        assert_eq!(out, secret);
    }
    assert_not_on_wire(&frames, secret);

    // Now authorize a different entity (the parent) with the same session.
    let secret2 = b"second secret via bound session";
    let (obj2, name2) = seal(
        &mut tpm,
        parent.handle,
        parent.name.as_slice(),
        secret2,
        b"other-auth",
        &mut Auth::Session {
            session: &mut s,
            auth_value: b"",
        },
    );
    // ... and a different sealed object, whose auth is appended.
    let out = tpm
        .unseal(
            obj2,
            name2.as_slice(),
            &mut Auth::Session {
                session: &mut s,
                auth_value: b"other-auth",
            },
        )
        .expect("unseal non-bind entity");
    assert_eq!(out, secret2);
    assert_not_on_wire(&frames, secret2);

    tpm.flush_session(s).unwrap();
    tpm.flush_context(obj2).unwrap();
    tpm.flush_context(obj).unwrap();
    tpm.flush_context(parent.handle).unwrap();
}

#[test]
fn extra_encryption_session_alongside_authorization() {
    let Some((tpm, _guard)) = connect() else {
        return;
    };
    let (mut tpm, frames) = recording(tpm);
    let parent = primary(&mut tpm);
    let salt_key = ecc_salt_key(parent.public.as_slice());
    let mut enc = tpm
        .start_session(
            &SessionOptions::new(Alg::SHA256)
                .cipher(SessionCipher::aes128_cfb())
                .attributes(enc_attrs())
                .salted(parent.handle, parent.name.as_slice(), &salt_key),
        )
        .expect("encryption session");
    // An authorization-only HMAC session (no cipher).
    let mut hmac = tpm.start_hmac_session(Alg::SHA256).expect("hmac session");

    frames.borrow_mut().clear();
    let secret = b"secret behind an extra session";
    let auth = b"auth-behind-extra";
    // Password for the parent + a salted session that only encrypts.
    let (obj, name) = seal(
        &mut tpm,
        parent.handle,
        parent.name.as_slice(),
        secret,
        auth,
        &mut Auth::Password(b"").with_extra(&mut enc),
    );
    // HMAC session authorizes, a second session encrypts: the first session's
    // HMAC must cover the encrypt session's nonceTPM (Part 1, §19.6.5).
    for _ in 0..3 {
        let out = tpm
            .unseal(
                obj,
                name.as_slice(),
                &mut Auth::Multi(vec![
                    AuthEntry::Session {
                        session: &mut hmac,
                        auth_value: auth,
                    },
                    AuthEntry::Extra(&mut enc),
                ]),
            )
            .expect("unseal with extra session");
        assert_eq!(out, secret);
    }
    assert_not_on_wire(&frames, secret);

    // Usage errors are caught before anything is sent.
    let n = frames.borrow().len();
    let bad = tpm.unseal(
        obj,
        name.as_slice(),
        &mut Auth::Multi(vec![AuthEntry::Extra(&mut enc), AuthEntry::Password(auth)]),
    );
    assert!(bad.is_err());
    assert_eq!(frames.borrow().len(), n);

    tpm.flush_session(hmac).unwrap();
    tpm.flush_session(enc).unwrap();
    tpm.flush_context(obj).unwrap();
    tpm.flush_context(parent.handle).unwrap();
}

#[test]
fn nonce_chain_and_continue_session() {
    let Some((mut tpm, _guard)) = connect() else {
        return;
    };
    let parent = primary(&mut tpm);
    let secret = b"chain";
    let (obj, name) = seal(
        &mut tpm,
        parent.handle,
        parent.name.as_slice(),
        secret,
        b"k",
        &mut Auth::Password(b""),
    );
    let mut s: Session = tpm
        .start_session(
            &SessionOptions::new(Alg::SHA256)
                .cipher(SessionCipher::aes128_cfb())
                .attributes(enc_attrs()),
        )
        .unwrap();

    let mut last_nonce = s.nonce_tpm().to_vec();
    for i in 0..40 {
        let out = tpm
            .unseal(
                obj,
                name.as_slice(),
                &mut Auth::Session {
                    session: &mut s,
                    auth_value: b"k",
                },
            )
            .unwrap_or_else(|e| panic!("unseal #{i}: {e}"));
        assert_eq!(out, secret);
        assert_ne!(s.nonce_tpm(), &last_nonce[..], "nonceTPM must roll");
        last_nonce = s.nonce_tpm().to_vec();
    }

    // A failed authorization leaves the TPM's session state unchanged, so
    // the chain stays usable.
    let bad = tpm.unseal(
        obj,
        name.as_slice(),
        &mut Auth::Session {
            session: &mut s,
            auth_value: b"wrong",
        },
    );
    assert!(bad.is_err(), "wrong auth must fail");
    let out = tpm
        .unseal(
            obj,
            name.as_slice(),
            &mut Auth::Session {
                session: &mut s,
                auth_value: b"k",
            },
        )
        .expect("session still usable after a failed command");
    assert_eq!(out, secret);

    // Last use without continueSession: the TPM ends the session.
    s.set_attributes(SessionAttributes::empty().with(SessionAttributes::ENCRYPT));
    let handle = s.handle();
    let out = tpm
        .unseal(
            obj,
            name.as_slice(),
            &mut Auth::Session {
                session: &mut s,
                auth_value: b"k",
            },
        )
        .expect("final unseal");
    assert_eq!(out, secret);
    assert!(!s.is_active());
    // Further use is refused locally; the handle is really gone in the TPM.
    assert!(
        tpm.unseal(
            obj,
            name.as_slice(),
            &mut Auth::Session {
                session: &mut s,
                auth_value: b"k",
            },
        )
        .is_err()
    );
    assert!(tpm.flush_context(handle).is_err(), "TPM already flushed it");
    tpm.flush_session(s)
        .expect("flushing an ended session is a no-op");

    tpm.flush_context(obj).unwrap();
    tpm.flush_context(parent.handle).unwrap();
}
