//! Simulator tests for the ECC two-phase and anonymous-signing commands
//! (`EC_Ephemeral`, `ZGen_2Phase`, `Commit` + ECDAA `Sign`), EC-Schnorr
//! signing, `CertifyX509`, `EncryptDecrypt` (v1) and the digest form of
//! `NV_Certify`.
//!
//! Two-phase ECDH is checked against a host-side computation and
//! TPM-to-TPM. SM2 key exchange is checked TPM-to-TPM (two TPM keys
//! exchanging with each other), since purecrypto 0.10 has no public
//! full-point `[k]P` to compute it host-side. ECMQV is not run: libtpms's
//! implementation is broken (see below). ECDAA and EC-Schnorr signatures and
//! the `CertifyX509` signature are verified host-side; the complete
//! `CertifyX509` certificates (ECC and RSA) are also parsed back and
//! verified with purecrypto's X.509 code.
//!
//! Skipped unless `PURECRYPTO_TPM_SIM` names the simulator's data socket (see
//! `tests/simulator.rs`). Every test flushes what it loads.
#![cfg(feature = "simulator")]

mod common;

use common::connect;
use purecrypto::cipher::{Aes128, Cfb};
use purecrypto::der;
use purecrypto::ec::{BoxedEcdhPrivateKey, BoxedEcdsaPublicKey, CurveId};
use purecrypto::hash::{Digest, Sha256};
use purecrypto::rng::OsRng;
use purecrypto::rsa::BoxedRsaPublicKey;
use purecrypto::x509::{AnyPublicKey, Certificate};
use purecrypto_tpm::commands::CreatePrimaryResult;
use purecrypto_tpm::commands::attest::CertifyX509Result;
use purecrypto_tpm::commands::nv::NvAuthHandle;
use purecrypto_tpm::transport::SimulatorTransport;
use purecrypto_tpm::types::attest::Attested;
use purecrypto_tpm::types::attributes::ObjectAttributes;
use purecrypto_tpm::types::constants::{Alg, rh};
use purecrypto_tpm::types::handles::Handle;
use purecrypto_tpm::types::nv::{NvAttributes, NvPublic, NvType};
use purecrypto_tpm::types::signature::{EccPoint, KeyExchangeScheme, SigScheme, Signature, Ticket};
use purecrypto_tpm::types::structures::{
    AsymScheme, Buffer, Public, PublicId, PublicParms, SensitiveCreate, SymDefObject, ecc_curve,
};
use purecrypto_tpm::verify::{self, VerifyError};
use purecrypto_tpm::x509::{KeyUsage, Name, PartialCertificate, X509Time};
use purecrypto_tpm::{Auth, Error, Tpm};

type Sim = Tpm<SimulatorTransport>;

/// `TPM_RC_COMMAND_CODE`: the TPM does not implement the command.
const RC_COMMAND_CODE: u32 = 0x143;

fn pw() -> Auth<'static> {
    Auth::Password(b"")
}

fn sha256(data: &[u8]) -> Vec<u8> {
    Sha256::digest(data).as_ref().to_vec()
}

fn primary(tpm: &mut Sim, template: &Public) -> CreatePrimaryResult {
    primary_with(tpm, template, &SensitiveCreate::default())
}

fn primary_with(
    tpm: &mut Sim,
    template: &Public,
    sensitive: &SensitiveCreate,
) -> CreatePrimaryResult {
    tpm.create_primary(Handle(rh::OWNER), sensitive, template, &mut pw())
        .expect("create_primary")
}

/// `template` with its ECC scheme and curve replaced.
fn ecc_with(mut template: Public, scheme: AsymScheme, curve: u16) -> Public {
    if let PublicParms::Ecc {
        scheme: s,
        curve: c,
        ..
    } = &mut template.parameters
    {
        *s = scheme;
        *c = curve;
    }
    template
}

fn ecc_point(key: &CreatePrimaryResult) -> EccPoint {
    let public = key.public_area().unwrap();
    let k = public.ecc_public_key().unwrap();
    EccPoint {
        x: Buffer::from(k.x),
        y: Buffer::from(k.y),
    }
}

fn host_point(sec1: &[u8]) -> EccPoint {
    let flen = (sec1.len() - 1) / 2;
    EccPoint {
        x: Buffer::from(&sec1[1..1 + flen]),
        y: Buffer::from(&sec1[1 + flen..]),
    }
}

fn to_host(p: &EccPoint) -> BoxedEcdsaPublicKey {
    let mut sec1 = vec![0x04];
    sec1.extend_from_slice(p.x.as_slice());
    sec1.extend_from_slice(p.y.as_slice());
    BoxedEcdsaPublicKey::from_sec1(CurveId::P256, &sec1).unwrap()
}

#[test]
fn ecdh_two_phase_matches_host() {
    let Some((mut tpm, _guard)) = connect() else {
        return;
    };
    // Party A is the TPM: static key A and a TPM-held ephemeral key.
    let key_a = primary(&mut tpm, &Public::ecc_decrypt(Alg::SHA256));
    let qs_a = ecc_point(&key_a);
    let eph = tpm
        .ec_ephemeral(ecc_curve::NIST_P256)
        .expect("EC_Ephemeral");
    // Party B is the host.
    let ds_b = BoxedEcdhPrivateKey::generate(CurveId::P256, &mut OsRng);
    let de_b = BoxedEcdhPrivateKey::generate(CurveId::P256, &mut OsRng);
    let qs_b = host_point(&ds_b.public_key().to_sec1());
    let qe_b = host_point(&de_b.public_key().to_sec1());

    let z = tpm
        .zgen_2phase(
            key_a.handle,
            key_a.name.as_slice(),
            &qs_b,
            &qe_b,
            KeyExchangeScheme::Ecdh,
            eph.counter,
            &mut pw(),
        )
        .expect("ZGen_2Phase");
    // Z1 = [dsA]QsB = [dsB]QsA, Z2 = [deA]QeB = [deB]QeA.
    assert_eq!(
        z.z1.x.as_slice(),
        ds_b.diffie_hellman(&to_host(&qs_a)).unwrap().as_slice()
    );
    assert_eq!(
        z.z2.x.as_slice(),
        de_b.diffie_hellman(&to_host(&eph.q)).unwrap().as_slice()
    );

    // The ephemeral key is single-use.
    match tpm.zgen_2phase(
        key_a.handle,
        key_a.name.as_slice(),
        &qs_b,
        &qe_b,
        KeyExchangeScheme::Ecdh,
        eph.counter,
        &mut pw(),
    ) {
        Err(Error::Tpm(_)) => {}
        r => panic!("reused commit counter accepted: {r:?}"),
    }
    tpm.flush_context(key_a.handle).unwrap();
}

/// Two TPM keys run `scheme` with each other; both sides must agree.
fn two_phase_tpm_to_tpm(tpm: &mut Sim, scheme: KeyExchangeScheme, curve: u16) {
    let template = ecc_with(Public::ecc_decrypt(Alg::SHA256), AsymScheme::Null, curve);
    let a = primary(tpm, &template);
    // A second, different primary key: vary the unique field.
    let mut template_b = template.clone();
    template_b.unique = PublicId::Ecc {
        x: Buffer::from(&b"party B"[..]),
        y: Buffer::empty(),
    };
    let b = primary(tpm, &template_b);
    let (qs_a, qs_b) = (ecc_point(&a), ecc_point(&b));
    assert_ne!(qs_a, qs_b);
    let ea = tpm.ec_ephemeral(curve).expect("EC_Ephemeral A");
    let eb = tpm.ec_ephemeral(curve).expect("EC_Ephemeral B");

    let za = tpm
        .zgen_2phase(
            a.handle,
            a.name.as_slice(),
            &qs_b,
            &eb.q,
            scheme,
            ea.counter,
            &mut pw(),
        )
        .expect("ZGen_2Phase A");
    let zb = tpm
        .zgen_2phase(
            b.handle,
            b.name.as_slice(),
            &qs_a,
            &ea.q,
            scheme,
            eb.counter,
            &mut pw(),
        )
        .expect("ZGen_2Phase B");
    assert!(!za.z1.is_empty());
    assert_eq!(za.z1, zb.z1, "{scheme:?} sides disagree");
    if scheme == KeyExchangeScheme::Ecdh {
        assert_eq!(za.z2, zb.z2);
    } else {
        assert!(za.z2.is_empty());
    }
    tpm.flush_context(a.handle).unwrap();
    tpm.flush_context(b.handle).unwrap();
}

// ECMQV (`KeyExchangeScheme::Ecmqv`) is not exercised: libtpms (swtpm)
// advertises TPM_ALG_ECMQV, but its `C_2_2_MQV` never initializes the curve
// order it reduces by (nor the peer's ephemeral X), so `avf1` hits
// `FAIL(FATAL_ERROR_CRYPTO)` and the TPM enters failure mode (every later
// command returns TPM_RC_FAILURE until it is restarted).

#[test]
fn ecdh_two_phase_tpm_to_tpm() {
    let Some((mut tpm, _guard)) = connect() else {
        return;
    };
    two_phase_tpm_to_tpm(&mut tpm, KeyExchangeScheme::Ecdh, ecc_curve::NIST_P256);
}

#[test]
fn sm2_two_phase_tpm_to_tpm() {
    let Some((mut tpm, _guard)) = connect() else {
        return;
    };
    if !tpm.ecc_curves().unwrap().contains(&ecc_curve::SM2_P256) {
        eprintln!("SM2 curve not implemented; skipping");
        return;
    }
    two_phase_tpm_to_tpm(&mut tpm, KeyExchangeScheme::Sm2, ecc_curve::SM2_P256);
}

#[test]
fn ecdaa_commit_and_sign() {
    let Some((mut tpm, _guard)) = connect() else {
        return;
    };
    let template = ecc_with(
        Public::ecc_signing(Alg::SHA256),
        AsymScheme::Ecdaa {
            hash: Alg::SHA256,
            count: 0,
        },
        ecc_curve::NIST_P256,
    );
    let key = primary(&mut tpm, &template);
    let public = key.public_area().unwrap();
    let digest = sha256(b"anonymous message");

    // Plain commit: E = [r]G.
    let c = tpm
        .commit(key.handle, key.name.as_slice(), None, &[], &[], &mut pw())
        .expect("Commit");
    assert!(c.k.is_empty() && c.l.is_empty() && !c.e.is_empty());
    let scheme = SigScheme::Ecdaa {
        hash: Alg::SHA256,
        count: c.counter,
    };
    let sig = tpm
        .sign(
            key.handle,
            key.name.as_slice(),
            &digest,
            &scheme,
            &Ticket::null_hashcheck(),
            &mut pw(),
        )
        .expect("ECDAA sign");
    assert!(matches!(sig, Signature::Ecdaa { .. }));
    verify::verify_ecdaa(&public, &digest, &sig, &c.e, None).expect("host ECDAA verify");
    assert!(matches!(
        verify::verify_ecdaa(&public, &sha256(b"other"), &sig, &c.e, None),
        Err(VerifyError::BadSignature)
    ));
    // The counter is spent.
    match tpm.sign(
        key.handle,
        key.name.as_slice(),
        &digest,
        &scheme,
        &Ticket::null_hashcheck(),
        &mut pw(),
    ) {
        Err(Error::Tpm(_)) => {}
        r => panic!("reused commit counter accepted: {r:?}"),
    }

    // Commit with a basename: K = [d]P2, L = [r]P2.
    let (s2, p2) = (0u8..)
        .find_map(|i| {
            let s2 = [b"basename-".as_slice(), &[i]].concat();
            verify::ecdaa_basename_point(Alg::SHA256, ecc_curve::NIST_P256, &s2)
                .ok()
                .map(|p| (s2, p))
        })
        .unwrap();
    let c2 = tpm
        .commit(
            key.handle,
            key.name.as_slice(),
            None,
            &s2,
            p2.y.as_slice(),
            &mut pw(),
        )
        .expect("Commit with basename");
    assert!(!c2.k.is_empty() && !c2.l.is_empty());
    assert_ne!(c2.counter, c.counter);
    let sig2 = tpm
        .sign(
            key.handle,
            key.name.as_slice(),
            &digest,
            &SigScheme::Ecdaa {
                hash: Alg::SHA256,
                count: c2.counter,
            },
            &Ticket::null_hashcheck(),
            &mut pw(),
        )
        .expect("ECDAA sign (basename)");
    verify::verify_ecdaa(&public, &digest, &sig2, &c2.l, Some((&p2, &c2.k)))
        .expect("host ECDAA verify (basename)");
    // The same key always gives the same K for a basename (linkability).
    let c3 = tpm
        .commit(
            key.handle,
            key.name.as_slice(),
            None,
            &s2,
            p2.y.as_slice(),
            &mut pw(),
        )
        .unwrap();
    assert_eq!(c3.k, c2.k);
    assert_ne!(c3.l, c2.l);

    tpm.flush_context(key.handle).unwrap();
}

#[test]
fn ecschnorr_sign_verify() {
    let Some((mut tpm, _guard)) = connect() else {
        return;
    };
    let key = primary(&mut tpm, &Public::ecc_signing(Alg::SHA256));
    let public = key.public_area().unwrap();
    let msg = b"schnorr signed";
    let digest = sha256(msg);
    for _ in 0..4 {
        let sig = tpm
            .sign(
                key.handle,
                key.name.as_slice(),
                &digest,
                &SigScheme::EcSchnorr { hash: Alg::SHA256 },
                &Ticket::null_hashcheck(),
                &mut pw(),
            )
            .expect("EC-Schnorr sign");
        assert!(matches!(sig, Signature::EcSchnorr { .. }));
        tpm.verify_signature(key.handle, &digest, &sig)
            .expect("TPM verify");
        verify::verify_signature(&public, msg, &sig).expect("host verify");
        assert!(matches!(
            verify::verify_signature(&public, b"tampered", &sig),
            Err(VerifyError::BadSignature)
        ));
    }
    tpm.flush_context(key.handle).unwrap();
}

// ---------------------------------------------------------------------------
// CertifyX509
// ---------------------------------------------------------------------------

/// `AlgorithmIdentifier { ecdsa-with-SHA256 }`.
const ECDSA_SHA256_ALG: &[u8] = &[
    0x30, 0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02,
];

/// `AlgorithmIdentifier { sha256WithRSAEncryption, NULL }`.
const RSA_SHA256_ALG: &[u8] = &[
    0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B, 0x05, 0x00,
];

const NOT_BEFORE_UNIX: u64 = 1_767_225_600; // 2026-01-01T00:00:00Z

/// `issuer validity subject [3]{keyUsage: digitalSignature (critical), …}`,
/// optionally preceded by the signature algorithm identifier `sig_alg`.
fn partial_certificate(sig_alg: Option<&[u8]>) -> PartialCertificate {
    let mut b = PartialCertificate::builder()
        .issuer(
            &Name::new()
                .country("US")
                .organization("purecrypto-tpm")
                .common_name("purecrypto-tpm test CA"),
        )
        .validity(
            X509Time::from_unix(NOT_BEFORE_UNIX).unwrap(),
            X509Time::NO_WELL_DEFINED_EXPIRATION,
        )
        .subject(&Name::new().common_name("certified TPM key"))
        .key_usage(KeyUsage::DIGITAL_SIGNATURE)
        .subject_key_identifier(&[0x5A; 20])
        .authority_key_identifier(&[0xA5; 20]);
    if let Some(alg) = sig_alg {
        b = b.signature_algorithm(alg);
    }
    b.build().expect("partial certificate")
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// The two passwords `CertifyX509` takes (object, then signing key).
fn two_pw() -> Auth<'static> {
    Auth::Multi(vec![
        purecrypto_tpm::AuthEntry::Password(b""),
        purecrypto_tpm::AuthEntry::Password(b""),
    ])
}

/// A TPM public key as purecrypto's X.509 key type.
fn any_public(public: &Public) -> AnyPublicKey {
    if let Some(k) = public.ecc_public_key() {
        assert_eq!(k.curve, ecc_curve::NIST_P256);
        let sec1 = [&[0x04][..], k.x, k.y].concat();
        AnyPublicKey::Ecdsa(BoxedEcdsaPublicKey::from_sec1(CurveId::P256, &sec1).unwrap())
    } else {
        let k = public.rsa_public_key().expect("ECC or RSA key");
        let pkcs1 = der::encode_sequence(
            &[
                der::encode_integer(k.modulus),
                der::encode_integer(&k.exponent.to_be_bytes()),
            ]
            .concat(),
        );
        AnyPublicKey::Rsa(BoxedRsaPublicKey::from_pkcs1_der(&pkcs1).unwrap())
    }
}

/// Runs `CertifyX509`, or `None` if the TPM does not implement it.
fn certify_x509(
    tpm: &mut Sim,
    object: &CreatePrimaryResult,
    signer: &CreatePrimaryResult,
    partial: &PartialCertificate,
) -> Option<CertifyX509Result> {
    match tpm.certify_x509(
        object.handle,
        object.name.as_slice(),
        signer.handle,
        signer.name.as_slice(),
        &SigScheme::Null,
        partial.as_der(),
        &mut two_pw(),
    ) {
        Err(Error::Tpm(rc)) if rc.base().raw() == RC_COMMAND_CODE => {
            eprintln!("CertifyX509 not implemented; skipping");
            None
        }
        r => Some(r.expect("CertifyX509")),
    }
}

#[test]
fn certify_x509_verifies_host_side() {
    let Some((mut tpm, _guard)) = connect() else {
        return;
    };
    let ak = primary(&mut tpm, &Public::ecc_restricted_signing(Alg::SHA256));
    let ak_public = ak.public_area().unwrap();
    let object = primary(&mut tpm, &Public::ecc_signing(Alg::SHA256));
    let object_key = object.public_area().unwrap();
    let object_x = object_key.ecc_public_key().unwrap().x.to_vec();

    for with_sig_alg in [false, true] {
        let partial = partial_certificate(with_sig_alg.then_some(ECDSA_SHA256_ALG));
        let Some(res) = certify_x509(&mut tpm, &object, &ak, &partial) else {
            break;
        };
        let tbs = res
            .tbs_certificate(partial.as_der())
            .expect("reassemble TBS");
        assert_eq!(sha256(&tbs), res.tbs_digest.as_slice(), "tbsDigest");
        verify::verify_signature(&ak_public, &tbs, &res.signature)
            .expect("host verification of the TBSCertificate signature");
        verify::verify_digest(&ak_public, res.tbs_digest.as_slice(), &res.signature).unwrap();
        // The TPM put the certified key in subjectPublicKeyInfo, and the
        // signature algorithm it used.
        assert!(contains(&res.added_to_certificate.0, &object_x));
        assert!(contains(&tbs, ECDSA_SHA256_ALG));
        assert_eq!(
            contains(&res.added_to_certificate.0, ECDSA_SHA256_ALG),
            !with_sig_alg
        );
        let mut tampered = tbs.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        assert!(matches!(
            verify::verify_signature(&ak_public, &tampered, &res.signature),
            Err(VerifyError::BadSignature)
        ));
    }

    tpm.flush_context(object.handle).unwrap();
    tpm.flush_context(ak.handle).unwrap();
}

/// Certifies an `object_template` key with a `signer_template` key, builds
/// the complete certificate and checks it: its structure, the signature
/// (host-side with `verify`, and through purecrypto's X.509 parser), the
/// fields from the partial certificate and the certified public key.
fn full_certificate(
    tpm: &mut Sim,
    signer_template: &Public,
    object_template: &Public,
    sig_alg: &[u8],
) {
    let signer = primary(tpm, signer_template);
    let signer_public = signer.public_area().unwrap();
    let object = primary(tpm, object_template);
    let object_public = object.public_area().unwrap();
    let partial = partial_certificate(None);

    let Some(res) = certify_x509(tpm, &object, &signer, &partial) else {
        tpm.flush_context(object.handle).unwrap();
        tpm.flush_context(signer.handle).unwrap();
        return;
    };
    let tbs = res.tbs_certificate(partial.as_der()).unwrap();
    let cert = res.certificate(partial.as_der()).expect("certificate");

    // Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, BIT STRING }.
    let mut r = der::Reader::new(&cert);
    let mut c = r.read_sequence().unwrap();
    r.finish().unwrap();
    assert_eq!(c.read_element().unwrap(), tbs.as_slice());
    assert_eq!(c.read_element().unwrap(), sig_alg);
    let sig_value = c.read_bit_string().unwrap();
    c.finish().unwrap();
    match &res.signature {
        Signature::Ecdsa { r, s, .. } => {
            // Ecdsa-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER }.
            let mut v = der::Reader::new(sig_value).read_sequence().unwrap();
            let strip = |b: &[u8]| {
                b.iter()
                    .skip_while(|&&x| x == 0)
                    .copied()
                    .collect::<Vec<_>>()
            };
            assert_eq!(
                strip(v.read_unsigned_integer_bytes().unwrap()),
                strip(r.as_slice())
            );
            assert_eq!(
                strip(v.read_unsigned_integer_bytes().unwrap()),
                strip(s.as_slice())
            );
            v.finish().unwrap();
        }
        Signature::RsaSsa { sig, .. } => assert_eq!(sig_value, sig.as_slice()),
        other => panic!("unexpected signature {other:?}"),
    }

    // Host-side verification with this crate's helpers.
    assert_eq!(sha256(&tbs), res.tbs_digest.as_slice());
    verify::verify_signature(&signer_public, &tbs, &res.signature).expect("TBS signature");

    // purecrypto's X.509 parser reads it back and verifies the signature
    // over the certificate as a whole (DER signature encoding included).
    let x = Certificate::from_der(cert.clone()).expect("parse certificate");
    x.check_well_formed().expect("well-formed certificate");
    x.verify_signature_with(&any_public(&signer_public))
        .expect("certificate signature");
    assert!(
        x.verify_signature_with(&any_public(&object_public))
            .is_err(),
        "verifies with the wrong key"
    );
    let issuer = x.issuer().unwrap();
    assert_eq!(
        issuer.common_name.as_deref(),
        Some("purecrypto-tpm test CA")
    );
    assert_eq!(issuer.organization.as_deref(), Some("purecrypto-tpm"));
    assert_eq!(issuer.country.as_deref(), Some("US"));
    assert_eq!(
        x.subject().unwrap().common_name.as_deref(),
        Some("certified TPM key")
    );
    let validity = x.validity().unwrap();
    assert_eq!(validity.not_before.to_unix(), NOT_BEFORE_UNIX);
    assert_eq!(validity.not_after.to_unix(), 253_402_300_799);
    assert_eq!(x.key_usage().unwrap(), Some(0x80), "digitalSignature");
    // The subjectPublicKeyInfo the TPM added is the certified object's key.
    assert!(
        x.subject_public_key_matches(&any_public(&object_public))
            .unwrap()
    );
    assert!(
        !x.subject_public_key_matches(&any_public(&signer_public))
            .unwrap()
    );

    // A flipped signature bit no longer verifies.
    let mut bad = cert.clone();
    let last = bad.len() - 1;
    bad[last] ^= 1;
    let bad = Certificate::from_der(bad).unwrap();
    assert!(
        bad.verify_signature_with(&any_public(&signer_public))
            .is_err()
    );

    tpm.flush_context(object.handle).unwrap();
    tpm.flush_context(signer.handle).unwrap();
}

#[test]
fn certify_x509_full_certificate_ecc() {
    let Some((mut tpm, _guard)) = connect() else {
        return;
    };
    full_certificate(
        &mut tpm,
        &Public::ecc_restricted_signing(Alg::SHA256),
        &Public::ecc_signing(Alg::SHA256),
        ECDSA_SHA256_ALG,
    );
}

#[test]
fn certify_x509_full_certificate_rsa() {
    let Some((mut tpm, _guard)) = connect() else {
        return;
    };
    full_certificate(
        &mut tpm,
        &Public::rsa_restricted_signing(Alg::SHA256),
        &Public::rsa_signing(Alg::SHA256),
        RSA_SHA256_ALG,
    );
    // An ECC key certified by an RSA signer.
    full_certificate(
        &mut tpm,
        &Public::rsa_restricted_signing(Alg::SHA256),
        &Public::ecc_signing(Alg::SHA256),
        RSA_SHA256_ALG,
    );
}

// ---------------------------------------------------------------------------
// EncryptDecrypt (v1)
// ---------------------------------------------------------------------------

#[test]
fn encrypt_decrypt_v1_matches_host_aes_cfb() {
    let Some((mut tpm, _guard)) = connect() else {
        return;
    };
    let aes_key = [0x24u8; 16];
    let mut template = Public::symmetric_cipher(Alg::SHA256, SymDefObject::aes128_cfb());
    template.attributes =
        ObjectAttributes(template.attributes.0 & !ObjectAttributes::SENSITIVE_DATA_ORIGIN);
    let key = primary_with(
        &mut tpm,
        &template,
        &SensitiveCreate {
            user_auth: Buffer::empty(),
            data: Buffer::from(&aes_key[..]),
        },
    );
    let iv = [9u8; 16];
    let plain = b"EncryptDecrypt v1 puts the data last".to_vec();
    let res = match tpm.encrypt_decrypt(
        key.handle,
        key.name.as_slice(),
        &plain,
        false,
        Alg::NULL,
        &iv,
        &mut pw(),
    ) {
        Err(Error::Tpm(rc)) if rc.base().raw() == RC_COMMAND_CODE => {
            eprintln!("EncryptDecrypt (v1) not implemented by this TPM; skipping");
            tpm.flush_context(key.handle).unwrap();
            return;
        }
        r => r.expect("encrypt"),
    };
    let mut host = plain.clone();
    Cfb::new(Aes128::new(&aes_key), &iv).encrypt(&mut host);
    assert_eq!(res.data.as_slice(), host.as_slice());

    let back = tpm
        .encrypt_decrypt(
            key.handle,
            key.name.as_slice(),
            res.data.as_slice(),
            true,
            Alg::CFB,
            &iv,
            &mut pw(),
        )
        .expect("decrypt");
    assert_eq!(back.data.as_slice(), plain.as_slice());
    // The two variants agree.
    let v2 = tpm
        .encrypt_decrypt2(
            key.handle,
            key.name.as_slice(),
            &plain,
            false,
            Alg::NULL,
            &iv,
            &mut pw(),
        )
        .expect("EncryptDecrypt2");
    assert_eq!(v2.data, res.data);
    assert_eq!(v2.iv, res.iv);
    tpm.flush_context(key.handle).unwrap();
}

// ---------------------------------------------------------------------------
// NV_Certify, digest form
// ---------------------------------------------------------------------------

#[test]
fn nv_certify_digest_form() {
    let Some((mut tpm, _guard)) = connect() else {
        return;
    };
    let attrs = NvAttributes::new(NvType::Ordinary)
        | NvAttributes::OWNERWRITE
        | NvAttributes::OWNERREAD
        | NvAttributes::NO_DA;
    let public = NvPublic::new(Handle(0x0150_00A4), Alg::SHA256, attrs, 24);
    if let Ok(old) = tpm.nv_read_public(public.nv_index) {
        tpm.nv_undefine_space(Handle(rh::OWNER), &old, &mut pw())
            .expect("undefine leftover index");
    }
    let mut index = tpm
        .nv_define_space(Handle(rh::OWNER), b"", &public, &mut pw())
        .expect("define");
    let data: Vec<u8> = (0..24u8).map(|i| i.wrapping_mul(7)).collect();
    tpm.nv_write(NvAuthHandle::Owner, &mut index, &data, 0, &mut pw())
        .expect("write");

    // An ECDSA-SHA-384 AK (SHA-256 nameAlg) makes the hash choice visible: the digest is
    // taken with the signing scheme's hash, not the index's nameAlg.
    let mut template = Public::ecc_restricted_signing(Alg::SHA256);
    if let PublicParms::Ecc { scheme, .. } = &mut template.parameters {
        *scheme = AsymScheme::Ecdsa { hash: Alg::SHA384 };
    }
    let ak = primary(&mut tpm, &template);
    let ak_public = ak.public_area().unwrap();
    let res = tpm
        .nv_certify(
            ak.handle,
            ak.name.as_slice(),
            NvAuthHandle::Owner,
            &index,
            b"digest-nonce",
            &SigScheme::Null,
            0,
            0,
            &mut Auth::Multi(vec![
                purecrypto_tpm::AuthEntry::Password(b""),
                purecrypto_tpm::AuthEntry::Password(b""),
            ]),
        )
        .expect("nv_certify (digest form)");
    let attest = verify::verify_nv_certify(
        &ak_public,
        res.attest_bytes.as_slice(),
        &res.signature,
        b"digest-nonce",
        index.public(),
        0,
        &data,
    )
    .expect("host NV digest certify verification");
    match &attest.attested {
        Attested::NvDigest(d) => {
            assert_eq!(d.nv_digest.len(), 48, "SHA-384, the signing hash");
            assert_eq!(d.index_name.as_slice(), index.name());
        }
        other => panic!("not an NV digest attestation: {other:?}"),
    }
    assert!(matches!(
        verify::verify_nv_certify(
            &ak_public,
            res.attest_bytes.as_slice(),
            &res.signature,
            b"digest-nonce",
            index.public(),
            0,
            &data[..23],
        ),
        Err(VerifyError::NvContentsMismatch)
    ));

    tpm.flush_context(ak.handle).unwrap();
    tpm.nv_undefine_space(Handle(rh::OWNER), &index, &mut pw())
        .expect("undefine");
}
