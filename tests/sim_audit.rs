//! Audit integration tests against a simulator: session audit (through an
//! authorizing HMAC session and through an audit-only extra session, with and
//! without parameter encryption; `auditExclusive` and `auditReset`) and
//! command audit (`TPM2_SetCommandCodeAuditStatus` plus the host-side
//! command-audit tracker), each checked against a signed
//! `TPM2_GetSessionAuditDigest` / `TPM2_GetCommandAuditDigest`.
//!
//! Skipped unless `PURECRYPTO_TPM_SIM` names the simulator's data socket (see
//! `tests/common/mod.rs`). Every test flushes what it loads, and the command
//! audit test turns off the auditing it enabled.
#![cfg(feature = "simulator")]

mod common;

use common::connect;
use purecrypto::hash::{Digest, Hmac, Sha256};
use purecrypto_tpm::commands::CreatePrimaryResult;
use purecrypto_tpm::session::{SessionCipher, SessionOptions};
use purecrypto_tpm::transport::SimulatorTransport;
use purecrypto_tpm::types::attest::{Attest, Attested};
use purecrypto_tpm::types::attributes::{ObjectAttributes, SessionAttributes};
use purecrypto_tpm::types::constants::{Alg, cc, rh};
use purecrypto_tpm::types::handles::Handle;
use purecrypto_tpm::types::signature::SigScheme;
use purecrypto_tpm::types::structures::{Buffer, Public, SensitiveCreate};
use purecrypto_tpm::verify;
use purecrypto_tpm::{Auth, AuthEntry, Error, Session, Tpm};

type Sim = Tpm<SimulatorTransport>;

const HMAC_KEY: &[u8] = b"0123456789abcdef0123456789abcdef";

/// `TPM_RC_EXCLUSIVE`: `auditExclusive` was set but the session is not the
/// exclusive audit session.
const RC_EXCLUSIVE: u32 = 0x121;

fn pw() -> Auth<'static> {
    Auth::Password(b"")
}

fn sha256(parts: &[&[u8]]) -> Vec<u8> {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().as_ref().to_vec()
}

fn host_hmac(data: &[u8]) -> Vec<u8> {
    let mut m = Hmac::<Sha256>::new(HMAC_KEY);
    m.update(data);
    m.finalize().as_ref().to_vec()
}

/// An endorsement-hierarchy restricted ECDSA signing key, to sign the audit
/// reports.
fn signing_key(tpm: &mut Sim) -> CreatePrimaryResult {
    tpm.create_primary(
        Handle(rh::ENDORSEMENT),
        &SensitiveCreate::default(),
        &Public::ecc_restricted_signing(Alg::SHA256),
        &mut pw(),
    )
    .expect("create signing key")
}

/// An owner-hierarchy HMAC key with known key bytes ([`HMAC_KEY`]), so the
/// audited `TPM2_HMAC` results can be checked host-side.
fn hmac_key(tpm: &mut Sim) -> CreatePrimaryResult {
    let mut template = Public::hmac_key(Alg::SHA256);
    template.attributes =
        ObjectAttributes(template.attributes.0 & !ObjectAttributes::SENSITIVE_DATA_ORIGIN);
    tpm.create_primary(
        Handle(rh::OWNER),
        &SensitiveCreate {
            user_auth: Buffer::empty(),
            data: Buffer::from(HMAC_KEY),
        },
        &template,
        &mut pw(),
    )
    .expect("create HMAC key")
}

/// `TPM2_HMAC` of `data` with `key`, authorized by `auth`, checked against
/// the host-side HMAC.
fn audited_hmac(tpm: &mut Sim, key: &CreatePrimaryResult, data: &[u8], auth: &mut Auth<'_>) {
    let mac = tpm
        .hmac(key.handle, key.name.as_slice(), data, Alg::SHA256, auth)
        .expect("TPM2_HMAC");
    assert_eq!(mac.as_slice(), host_hmac(data).as_slice());
}

/// Has `ak` sign `session`'s audit digest and returns the verified report.
fn session_report(tpm: &mut Sim, ak: &CreatePrimaryResult, session: Handle) -> Attest {
    let res = tpm
        .get_session_audit_digest(
            Handle(rh::ENDORSEMENT),
            ak.handle,
            ak.name.as_slice(),
            session,
            b"session-audit",
            &SigScheme::Null,
            &mut Auth::Multi(vec![AuthEntry::Password(b""), AuthEntry::Password(b"")]),
        )
        .expect("GetSessionAuditDigest");
    verify::verify_attestation(
        &ak.public_area().unwrap(),
        res.attest_bytes.as_slice(),
        &res.signature,
        b"session-audit",
    )
    .expect("verify session-audit report")
}

/// Has `ak` sign the command-audit digest and returns the verified report.
fn command_report(tpm: &mut Sim, ak: &CreatePrimaryResult) -> Attest {
    let res = tpm
        .get_command_audit_digest(
            Handle(rh::ENDORSEMENT),
            ak.handle,
            ak.name.as_slice(),
            b"command-audit",
            &SigScheme::Null,
            &mut Auth::Multi(vec![AuthEntry::Password(b""), AuthEntry::Password(b"")]),
        )
        .expect("GetCommandAuditDigest");
    verify::verify_attestation(
        &ak.public_area().unwrap(),
        res.attest_bytes.as_slice(),
        &res.signature,
        b"command-audit",
    )
    .expect("verify command-audit report")
}

fn session_info(attest: &Attest) -> (bool, Vec<u8>) {
    match &attest.attested {
        Attested::SessionAudit(a) => (a.exclusive_session, a.session_digest.as_slice().to_vec()),
        other => panic!("not a session-audit report: {other:?}"),
    }
}

fn audit_session(tpm: &mut Sim, extra_attrs: u8) -> Session {
    let mut s = tpm.start_hmac_session(Alg::SHA256).expect("start session");
    s.set_attributes(
        s.attributes()
            .with(SessionAttributes::AUDIT)
            .with(extra_attrs),
    );
    s
}

#[test]
fn session_audit_through_authorizing_session() {
    let Some((mut tpm, _guard)) = connect() else {
        return;
    };
    let ak = signing_key(&mut tpm);
    let key = hmac_key(&mut tpm);
    let mut audit = audit_session(&mut tpm, 0);
    assert_eq!(audit.audit_digest(), None);

    let data = b"first audited command";
    audited_hmac(
        &mut tpm,
        &key,
        data,
        &mut Auth::Session {
            session: &mut audit,
            auth_value: b"",
        },
    );
    // Recompute the first link independently: H(0^32 || cpHash || rpHash).
    let cc_hmac = cc::HMAC.to_be_bytes();
    let mut params = (data.len() as u16).to_be_bytes().to_vec();
    params.extend_from_slice(data);
    params.extend_from_slice(&Alg::SHA256.0.to_be_bytes());
    let cp = sha256(&[&cc_hmac, key.name.as_slice(), &params]);
    let mac = host_hmac(data);
    let mut resp = (mac.len() as u16).to_be_bytes().to_vec();
    resp.extend_from_slice(&mac);
    let rp = sha256(&[&0u32.to_be_bytes(), &cc_hmac, &resp]);
    let first = sha256(&[&[0u8; 32], &cp, &rp]);
    assert_eq!(audit.audit_digest(), Some(first.as_slice()));
    assert!(audit.audit_exclusive());

    for i in 0..3u8 {
        audited_hmac(
            &mut tpm,
            &key,
            &[i; 40],
            &mut Auth::Session {
                session: &mut audit,
                auth_value: b"",
            },
        );
    }
    assert_ne!(audit.audit_digest(), Some(first.as_slice()));

    let report = session_report(&mut tpm, &ak, audit.handle());
    audit
        .check_audit_attestation(&report)
        .expect("report matches the host-tracked digest");
    assert!(
        session_info(&report).0,
        "no command ran outside the session"
    );

    tpm.flush_session(audit).unwrap();
    tpm.flush_context(key.handle).unwrap();
    tpm.flush_context(ak.handle).unwrap();
}

#[test]
fn session_audit_through_extra_session() {
    let Some((mut tpm, _guard)) = connect() else {
        return;
    };
    let ak = signing_key(&mut tpm);
    let key = hmac_key(&mut tpm);

    // An audit-only session next to a password authorization.
    let mut audit = audit_session(&mut tpm, 0);
    audited_hmac(
        &mut tpm,
        &key,
        b"password + audit",
        &mut pw().with_extra(&mut audit),
    );
    // ...and next to an authorizing HMAC session.
    let mut authz = tpm.start_hmac_session(Alg::SHA256).unwrap();
    audited_hmac(
        &mut tpm,
        &key,
        b"hmac session + audit",
        &mut Auth::Session {
            session: &mut authz,
            auth_value: b"",
        }
        .with_extra(&mut audit),
    );
    assert!(audit.audit_digest().is_some());
    let report = session_report(&mut tpm, &ak, audit.handle());
    audit
        .check_audit_attestation(&report)
        .expect("extra session");
    tpm.flush_session(audit).unwrap();

    // The same session also encrypting both parameters: the audit digest
    // covers the ciphertexts, exactly like the HMACs.
    let mut audit = tpm
        .start_session(
            &SessionOptions::new(Alg::SHA256)
                .cipher(SessionCipher::aes128_cfb())
                .attributes(SessionAttributes::continue_session().with(
                    SessionAttributes::AUDIT
                        | SessionAttributes::DECRYPT
                        | SessionAttributes::ENCRYPT,
                )),
        )
        .unwrap();
    for msg in [&b"secret one"[..], b"secret two"] {
        audited_hmac(&mut tpm, &key, msg, &mut pw().with_extra(&mut audit));
    }
    // An encrypting extra session can also be the audit session of a
    // command authorized by another HMAC session.
    audited_hmac(
        &mut tpm,
        &key,
        b"secret three",
        &mut Auth::Session {
            session: &mut authz,
            auth_value: b"",
        }
        .with_extra(&mut audit),
    );
    let report = session_report(&mut tpm, &ak, audit.handle());
    audit
        .check_audit_attestation(&report)
        .expect("encrypting audit session");

    tpm.flush_session(audit).unwrap();
    tpm.flush_session(authz).unwrap();
    tpm.flush_context(key.handle).unwrap();
    tpm.flush_context(ak.handle).unwrap();
}

#[test]
fn session_audit_exclusive_and_reset() {
    let Some((mut tpm, _guard)) = connect() else {
        return;
    };
    let ak = signing_key(&mut tpm);
    let key = hmac_key(&mut tpm);
    let mut audit = audit_session(&mut tpm, 0);

    audited_hmac(&mut tpm, &key, b"one", &mut pw().with_extra(&mut audit));
    assert!(audit.audit_exclusive());
    // Still exclusive: the next command is audited by the session too.
    audit.set_attributes(audit.attributes().with(SessionAttributes::AUDIT_EXCLUSIVE));
    audited_hmac(&mut tpm, &key, b"two", &mut pw().with_extra(&mut audit));
    assert!(audit.audit_exclusive());

    // A command outside the session ends its exclusivity, so a command that
    // insists on it (auditExclusive) is refused and leaves the digest alone.
    tpm.get_random(8).unwrap();
    let before = audit.audit_digest().unwrap().to_vec();
    let err = tpm
        .hmac(
            key.handle,
            key.name.as_slice(),
            b"three",
            Alg::SHA256,
            &mut pw().with_extra(&mut audit),
        )
        .expect_err("auditExclusive on a non-exclusive session");
    match err {
        Error::Tpm(rc) => assert_eq!(rc.base().raw(), RC_EXCLUSIVE, "{rc}"),
        other => panic!("unexpected error {other:?}"),
    }
    assert_eq!(audit.audit_digest(), Some(before.as_slice()));

    // Without auditExclusive the command is audited; the response reports
    // the session as no longer exclusive, and so does the signed report.
    audit.set_attributes(SessionAttributes(
        audit.attributes().0 & !SessionAttributes::AUDIT_EXCLUSIVE,
    ));
    audited_hmac(&mut tpm, &key, b"three", &mut pw().with_extra(&mut audit));
    assert!(!audit.audit_exclusive());
    let report = session_report(&mut tpm, &ak, audit.handle());
    audit
        .check_audit_attestation(&report)
        .expect("non-exclusive");
    assert!(!session_info(&report).0);

    // auditReset restarts the digest from zeros and makes the session
    // exclusive again.
    audit.set_attributes(audit.attributes().with(SessionAttributes::AUDIT_RESET));
    audited_hmac(&mut tpm, &key, b"four", &mut pw().with_extra(&mut audit));
    assert!(audit.audit_exclusive());
    audit.set_attributes(SessionAttributes(
        audit.attributes().0 & !SessionAttributes::AUDIT_RESET,
    ));
    let reset_digest = audit.audit_digest().unwrap().to_vec();
    let report = session_report(&mut tpm, &ak, audit.handle());
    audit.check_audit_attestation(&report).expect("after reset");
    assert_eq!(session_info(&report).1, reset_digest);

    // A doctored host value is caught.
    let mut fake = report.clone();
    if let Attested::SessionAudit(a) = &mut fake.attested {
        a.session_digest = Buffer(vec![0; 32]);
    }
    assert!(audit.check_audit_attestation(&fake).is_err());

    tpm.flush_session(audit).unwrap();
    tpm.flush_context(key.handle).unwrap();
    tpm.flush_context(ak.handle).unwrap();
}

#[test]
fn audit_attribute_misuse_is_rejected_host_side() {
    let Some((mut tpm, _guard)) = connect() else {
        return;
    };
    let key = hmac_key(&mut tpm);
    let mut a = tpm.start_hmac_session(Alg::SHA256).unwrap();
    let mut b = audit_session(&mut tpm, 0);

    // auditReset / auditExclusive without audit.
    for bit in [
        SessionAttributes::AUDIT_RESET,
        SessionAttributes::AUDIT_EXCLUSIVE,
    ] {
        let saved = a.attributes();
        a.set_attributes(a.attributes().with(bit));
        let err = tpm
            .hmac(
                key.handle,
                key.name.as_slice(),
                b"x",
                Alg::SHA256,
                &mut pw().with_extra(&mut a),
            )
            .unwrap_err();
        assert!(matches!(err, Error::Usage(_)), "{err:?}");
        a.set_attributes(saved);
    }

    // Two audit sessions in one command.
    a.set_attributes(a.attributes().with(SessionAttributes::AUDIT));
    let err = tpm
        .hmac(
            key.handle,
            key.name.as_slice(),
            b"x",
            Alg::SHA256,
            &mut Auth::Session {
                session: &mut a,
                auth_value: b"",
            }
            .with_extra(&mut b),
        )
        .unwrap_err();
    assert!(matches!(err, Error::Usage(_)), "{err:?}");

    tpm.flush_session(a).unwrap();
    tpm.flush_session(b).unwrap();
    tpm.flush_context(key.handle).unwrap();
}

#[test]
fn command_audit_digest_matches_host() {
    let Some((mut tpm, _guard)) = connect() else {
        return;
    };
    let ak = signing_key(&mut tpm);
    let key = hmac_key(&mut tpm);
    let audited = [cc::GET_RANDOM, cc::HMAC];

    // Clear the TPM's digest (by setting the algorithm) and start mirroring.
    tpm.start_command_audit_tracking(Handle(rh::OWNER), Alg::SHA256, &mut pw())
        .expect("start tracking");
    let t = tpm.command_audit_tracker().unwrap();
    assert_eq!(t.digest(), None);
    // The TPM agrees that its digest is cleared.
    let report = command_report(&mut tpm, &ak);
    match &report.attested {
        Attested::CommandAudit(a) => assert!(a.audit_digest.is_empty()),
        other => panic!("{other:?}"),
    }
    let t = tpm.command_audit_tracker().unwrap();
    t.check_attestation(&report).expect("cleared at start");
    // Re-selecting the current algorithm is just another audited command.
    tpm.set_command_code_audit_status(Handle(rh::OWNER), Alg::SHA256, &[], &[], &mut pw())
        .unwrap();
    let report = command_report(&mut tpm, &ak);
    let t = tpm.command_audit_tracker().unwrap();
    t.check_attestation(&report)
        .expect("same-algorithm SetCommandCodeAuditStatus");
    assert!(
        t.is_audited(0x0000_0140),
        "SetCommandCodeAuditStatus is always audited"
    );

    // Audit GetRandom (no handles, no sessions) and HMAC (a handle, over a
    // password and over an encrypting HMAC session).
    tpm.set_command_code_audit_status(Handle(rh::OWNER), Alg::NULL, &audited, &[], &mut pw())
        .expect("enable command audit");
    assert!(
        audited
            .iter()
            .all(|&c| tpm.command_audit_tracker().unwrap().is_audited(c))
    );
    let listed = tpm.audited_commands().unwrap();
    assert!(audited.iter().all(|c| listed.contains(c)), "{listed:x?}");
    assert_eq!(listed, tpm.command_audit_tracker().unwrap().commands());

    tpm.get_random(16).unwrap();
    tpm.read_clock().unwrap(); // not audited
    audited_hmac(&mut tpm, &key, b"audited by command", &mut pw());
    let mut enc = tpm
        .start_session(
            &SessionOptions::new(Alg::SHA256)
                .cipher(SessionCipher::aes128_cfb())
                .attributes(
                    SessionAttributes::continue_session()
                        .with(SessionAttributes::DECRYPT | SessionAttributes::ENCRYPT),
                ),
        )
        .unwrap();
    audited_hmac(
        &mut tpm,
        &key,
        b"encrypted and audited",
        &mut Auth::Session {
            session: &mut enc,
            auth_value: b"",
        },
    );
    tpm.get_random(8).unwrap();
    let t = tpm.command_audit_tracker().unwrap();
    assert!(t.is_synchronized());
    let tracked = t.digest().unwrap().to_vec();

    let report = command_report(&mut tpm, &ak);
    let t = tpm.command_audit_tracker().unwrap();
    t.check_attestation(&report)
        .expect("command-audit digest matches");
    match &report.attested {
        Attested::CommandAudit(a) => {
            assert_eq!(a.audit_digest.as_slice(), tracked.as_slice());
            assert_eq!(a.digest_alg, Alg::SHA256);
        }
        other => panic!("{other:?}"),
    }
    // The signed report cleared the digest, on both sides.
    assert_eq!(t.digest(), None);
    let report = command_report(&mut tpm, &ak);
    tpm.command_audit_tracker()
        .unwrap()
        .check_attestation(&report)
        .expect("cleared digest");

    // And it restarts from the cleared state.
    tpm.get_random(4).unwrap();
    let report = command_report(&mut tpm, &ak);
    tpm.command_audit_tracker()
        .unwrap()
        .check_attestation(&report)
        .expect("digest after a clear");

    // Turn the auditing off again.
    tpm.set_command_code_audit_status(Handle(rh::OWNER), Alg::NULL, &[], &audited, &mut pw())
        .expect("disable command audit");
    let t = tpm.take_command_audit_tracker().unwrap();
    assert!(audited.iter().all(|&c| !t.is_audited(c)));
    let listed = tpm.audited_commands().unwrap();
    assert!(audited.iter().all(|c| !listed.contains(c)), "{listed:x?}");

    tpm.flush_session(enc).unwrap();
    tpm.flush_context(key.handle).unwrap();
    tpm.flush_context(ak.handle).unwrap();
}
