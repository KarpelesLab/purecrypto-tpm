//! The whole-buffer parsers of the structures a TPM hands back
//! (`from_bytes` / `unmarshal_2b`), and what the host then does with a
//! parsed value: Names, templates, salt keys, NV indices, the audit
//! attestation checks. Also the X.509 `partialCertificate` builder.
//!
//! The first input byte picks the structure; the rest is its encoding.
//! Invariants: nothing panics; a successful whole-buffer parse re-marshals
//! to exactly the input; a Name computed from the parsed value equals the
//! one hashed over the raw bytes.

#![no_main]

#[path = "common/mod.rs"]
mod common;

use libfuzzer_sys::fuzz_target;
use purecrypto_tpm::commands::audit::CommandAuditTracker;
use purecrypto_tpm::marshal::{Marshal, Reader, Unmarshal};
use purecrypto_tpm::policy;
use purecrypto_tpm::session::{SaltKey, SessionCipher, SessionType};
use purecrypto_tpm::types::attest::Attest;
use purecrypto_tpm::types::attributes::SessionAttributes;
use purecrypto_tpm::types::constants::{Alg, cc};
use purecrypto_tpm::types::nv::{NvIndex, NvPublic};
use purecrypto_tpm::types::sensitive::Sensitive;
use purecrypto_tpm::types::signature::{EccPoint, Signature};
use purecrypto_tpm::types::structures::{Context, Public, Template};
use purecrypto_tpm::x509::{KeyUsage, Name, PartialCertificate, X509Time};

fn public(bytes: &[u8]) {
    let Ok(p) = Public::from_bytes(bytes) else {
        let _ = Public::name_from_bytes(bytes);
        return;
    };
    assert_eq!(p.to_bytes(), bytes, "TPMT_PUBLIC round trip");
    let name = p.name();
    if let (Ok(a), Ok(b)) = (&name, Public::name_from_bytes(bytes)) {
        assert_eq!(a, &b, "Name of parsed vs raw public area");
    }
    let _ = p.object_type();
    let _ = p.ecc_public_key();
    let _ = p.rsa_public_key();

    let mut b2 = Vec::new();
    p.wrap_2b(&mut b2);
    assert_eq!(
        Public::unmarshal_2b(&mut Reader::new(&b2)).ok().as_ref(),
        Some(&p)
    );

    assert_eq!(Template::from_public(&p).as_bytes(), bytes);
    if let Ok(t) = Template::derived(&p, b"label", b"context") {
        let _ = t.to_bytes();
    }
    let _ = policy::template_hash(Alg::SHA256, &p);

    let _ = SaltKey::try_from(&p).map(|k| k.name_alg());
    if let Ok(n) = name {
        let _ = SaltKey::from_public_checked(&p, n.as_slice());
    }
}

fn context(bytes: &[u8]) {
    if let Ok(c) = Context::from_bytes(bytes) {
        assert_eq!(c.to_bytes(), bytes, "TPMS_CONTEXT round trip");
    }
}

fn nv_public(bytes: &[u8]) {
    let mut r = Reader::new(bytes);
    let Ok(p) = NvPublic::unmarshal_2b(&mut r) else {
        // The bare structure as well.
        if let Ok(p) = NvPublic::unmarshal(&mut Reader::new(bytes)) {
            let _ = p.validate();
            let _ = p.name();
        }
        return;
    };
    let consumed = &bytes[..r.pos()];
    let mut out = Vec::new();
    if p.marshal_2b(&mut out).is_ok() {
        assert_eq!(out, consumed, "TPM2B_NV_PUBLIC round trip");
    }
    if let Ok(idx) = NvIndex::from_public(p.clone()) {
        assert_eq!(idx.public(), &p);
        assert_eq!(idx.name(), p.name().unwrap().as_slice());
        let _ = idx.attributes().nv_type();
    }
}

fn sensitive(bytes: &[u8]) {
    if let Ok(s) = Sensitive::from_bytes(bytes) {
        assert_eq!(s.to_bytes(), bytes, "TPMT_SENSITIVE round trip");
        let _ = format!("{s:?}");
        let mut out = Vec::new();
        s.wrap_2b(&mut out).unwrap();
        assert_eq!(
            Sensitive::unmarshal_2b(&mut Reader::new(&out))
                .ok()
                .as_ref(),
            Some(&s)
        );
    }
}

fn attest(bytes: &[u8]) {
    let Ok(a) = Attest::from_bytes(bytes) else {
        return;
    };
    assert_eq!(a.to_bytes(), bytes, "TPMS_ATTEST round trip");
    let _ = a.quote();
    let _ = a.attest_type();
    // The host-side audit checks take a parsed attestation.
    if let Ok(t) = CommandAuditTracker::new(Alg::SHA256, [cc::GET_RANDOM, cc::PCR_READ]) {
        let _ = t.check_attestation(&a);
        let _ = t.command_digest();
    }
    let s = common::session(
        SessionType::Hmac,
        SessionAttributes::continue_session(),
        SessionCipher::Null,
    );
    let _ = s.check_audit_attestation(&a);
}

fn signature(bytes: &[u8]) {
    if let Ok(s) = Signature::from_bytes(bytes) {
        assert_eq!(s.to_bytes(), bytes, "TPMT_SIGNATURE round trip");
        let _ = (s.alg(), s.hash(), s.scheme());
    }
}

fn ecc_point(bytes: &[u8]) {
    let mut r = Reader::new(bytes);
    if let Ok(p) = EccPoint::unmarshal_2b(&mut r) {
        let mut out = Vec::new();
        p.wrap_2b(&mut out).unwrap();
        assert_eq!(out, &bytes[..r.pos()], "TPM2B_ECC_POINT round trip");
        let _ = p.is_empty();
    }
}

/// The `partialCertificate` builder with fuzz-chosen names, OIDs, times and
/// extension values: it must reject bad input with an error, never panic,
/// and what it builds must be a DER `SEQUENCE`.
fn x509(bytes: &[u8]) {
    let mut p = common::Picker(bytes);
    let time = |p: &mut common::Picker<'_>| {
        if p.bool() {
            X509Time::from_unix(u64::from(p.u16()) << (p.u8() % 48))
        } else {
            X509Time::new(p.u16(), p.u8(), p.u8(), p.u8(), p.u8(), p.u8())
        }
    };
    let text = |p: &mut common::Picker<'_>| String::from_utf8_lossy(p.bytes(40)).into_owned();
    let arcs = |p: &mut common::Picker<'_>| -> Vec<u64> {
        (0..p.u8() % 8)
            .map(|_| u64::from(p.u16()) << (p.u8() % 64))
            .collect()
    };
    let mut name = Name::new();
    for _ in 0..p.u8() % 6 {
        let t = text(&mut p);
        name = match p.u8() % 9 {
            0 => name.common_name(&t),
            1 => name.organization(&t),
            2 => name.organizational_unit(&t),
            3 => name.locality(&t),
            4 => name.state_or_province(&t),
            5 => name.country(&t),
            6 => name.serial_number(&t),
            7 => name.utf8(&arcs(&mut p), &t),
            _ => name.printable(&arcs(&mut p), &t),
        };
    }
    let _ = name.to_der();
    let (Ok(a), Ok(b)) = (time(&mut p), time(&mut p)) else {
        return;
    };
    let mut builder = PartialCertificate::builder()
        .issuer(&name)
        .subject(&name)
        .validity(a, b)
        .key_usage(KeyUsage(p.u16()));
    for _ in 0..p.u8() % 6 {
        builder = match p.u8() % 6 {
            0 => builder.signature_algorithm(p.bytes(32)),
            1 => {
                let ca = p.bool();
                let len = p.bool().then(|| u32::from(p.u16()));
                builder.basic_constraints(ca, len)
            }
            2 => builder.subject_key_identifier(p.bytes(32)),
            3 => builder.authority_key_identifier(p.bytes(32)),
            4 => builder.key_usage(KeyUsage(p.u16())),
            _ => {
                let oid = arcs(&mut p);
                let critical = p.bool();
                builder.extension(&oid, critical, p.bytes(64))
            }
        };
    }
    if let Ok(cert) = builder.build() {
        assert_eq!(cert.as_der()[0], 0x30);
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&which, body)) = data.split_first() else {
        return;
    };
    match which % 8 {
        0 => public(body),
        1 => context(body),
        2 => nv_public(body),
        3 => sensitive(body),
        4 => attest(body),
        5 => signature(body),
        6 => ecc_point(body),
        _ => x509(body),
    }
});
