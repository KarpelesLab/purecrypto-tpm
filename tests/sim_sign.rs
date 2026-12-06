//! Key-operation and attestation integration tests against a simulator:
//! signing and verification (TPM and host side), hash tickets and
//! sequences, HMAC, ECDH, RSA encryption, symmetric encryption, quotes,
//! certifications and the other two-authorization commands (`Certify`,
//! `GetTime`, `NV_Certify`, the audit digests, `EventSequenceComplete`) over
//! passwords, HMAC sessions and mixes of both.
//!
//! Skipped unless `PURECRYPTO_TPM_SIM` names the simulator's data socket (see
//! `tests/simulator.rs`). Every test flushes what it loads.
#![cfg(feature = "simulator")]

mod common;

use common::connect;
use purecrypto::cipher::{Aes128, Cfb};
use purecrypto::ec::{BoxedEcdhPrivateKey, BoxedEcdsaPublicKey, CurveId};
use purecrypto::hash::{Digest, Hmac, Sha256};
use purecrypto::rng::OsRng;
use purecrypto_tpm::commands::CreatePrimaryResult;
use purecrypto_tpm::commands::nv::NvAuthHandle;
use purecrypto_tpm::marshal::Marshal;
use purecrypto_tpm::session::{SessionCipher, SessionOptions};
use purecrypto_tpm::transport::SimulatorTransport;
use purecrypto_tpm::types::attest::{Attested, TPM_GENERATED_VALUE};
use purecrypto_tpm::types::attributes::{ObjectAttributes, SessionAttributes};
use purecrypto_tpm::types::constants::{Alg, cap, ht, rh, st};
use purecrypto_tpm::types::handles::Handle;
use purecrypto_tpm::types::nv::{NvAttributes, NvPublic, NvType};
use purecrypto_tpm::types::signature::{EccPoint, RsaDecryptScheme, SigScheme, Signature, Ticket};
use purecrypto_tpm::types::structures::{
    Buffer, PcrSelection, PcrSelectionList, Public, SensitiveCreate, SymDefObject,
};
use purecrypto_tpm::verify::{self, VerifyError};
use purecrypto_tpm::{Auth, AuthEntry, Error, Tpm};

type Sim = Tpm<SimulatorTransport>;

/// Connects and flushes any transient objects a previous (failed) test left
/// behind, since the simulator only has a few object slots.
fn connect_clean() -> Option<(Sim, std::sync::MutexGuard<'static, ()>)> {
    let (mut tpm, guard) = connect()?;
    let caps = tpm
        .get_capability(cap::HANDLES, 0x8000_0000, 64)
        .expect("list transient handles");
    let count = u32::from_be_bytes(caps.data[..4].try_into().unwrap()) as usize;
    for i in 0..count {
        let at = 4 + 4 * i;
        let h = u32::from_be_bytes(caps.data[at..at + 4].try_into().unwrap());
        let _ = tpm.flush_context(Handle(h));
    }
    // Likewise for HMAC sessions a failed test left open.
    for h in tpm.list_handles(ht::LOADED_SESSION).unwrap_or_default() {
        let _ = tpm.flush_context(h);
    }
    Some((tpm, guard))
}

fn primary(tpm: &mut Sim, hierarchy: u32, template: &Public) -> CreatePrimaryResult {
    primary_with(tpm, hierarchy, template, &SensitiveCreate::default())
}

fn primary_with(
    tpm: &mut Sim,
    hierarchy: u32,
    template: &Public,
    sensitive: &SensitiveCreate,
) -> CreatePrimaryResult {
    tpm.create_primary(
        Handle(hierarchy),
        sensitive,
        template,
        &mut Auth::Password(b""),
    )
    .expect("create_primary")
}

fn sha256(data: &[u8]) -> Vec<u8> {
    Sha256::digest(data).as_ref().to_vec()
}

fn pw() -> Auth<'static> {
    Auth::Password(b"")
}

/// Signs `msg`'s SHA-256 with an unrestricted key and checks the signature
/// with both the TPM and the host.
fn sign_and_verify(tpm: &mut Sim, key: &CreatePrimaryResult, scheme: SigScheme) -> Signature {
    let msg = b"the quick brown fox";
    let digest = sha256(msg);
    let sig = tpm
        .sign(
            key.handle,
            key.name.as_slice(),
            &digest,
            &scheme,
            &Ticket::null_hashcheck(),
            &mut pw(),
        )
        .expect("sign");
    assert_eq!(sig.scheme(), scheme);

    let ticket = tpm
        .verify_signature(key.handle, &digest, &sig)
        .expect("TPM verify");
    assert_eq!(ticket.tag, st::VERIFIED);

    let public = key.public_area().unwrap();
    verify::verify_signature(&public, msg, &sig).expect("host verify (message)");
    verify::verify_digest(&public, &digest, &sig).expect("host verify (digest)");
    assert!(matches!(
        verify::verify_signature(&public, b"another message", &sig),
        Err(VerifyError::BadSignature)
    ));

    // The TPM rejects the signature over a different digest.
    let other = sha256(b"tampered");
    match tpm.verify_signature(key.handle, &other, &sig) {
        Err(Error::Tpm(_)) => {}
        r => panic!("TPM accepted a bad signature: {r:?}"),
    }
    sig
}

#[test]
fn ecc_sign_verify() {
    let Some((mut tpm, _guard)) = connect_clean() else {
        return;
    };
    let key = primary(&mut tpm, rh::OWNER, &Public::ecc_signing(Alg::SHA256));
    let sig = sign_and_verify(&mut tpm, &key, SigScheme::Ecdsa { hash: Alg::SHA256 });
    assert!(matches!(sig, Signature::Ecdsa { .. }));
    tpm.flush_context(key.handle).unwrap();
}

#[test]
fn rsa_sign_verify() {
    let Some((mut tpm, _guard)) = connect_clean() else {
        return;
    };
    let key = primary(&mut tpm, rh::OWNER, &Public::rsa_signing(Alg::SHA256));
    let sig = sign_and_verify(&mut tpm, &key, SigScheme::Rsassa { hash: Alg::SHA256 });
    assert!(matches!(sig, Signature::RsaSsa { .. }));
    let sig = sign_and_verify(&mut tpm, &key, SigScheme::Rsapss { hash: Alg::SHA256 });
    assert!(matches!(sig, Signature::RsaPss { .. }));
    tpm.flush_context(key.handle).unwrap();
}

#[test]
fn restricted_key_needs_hash_ticket() {
    let Some((mut tpm, _guard)) = connect_clean() else {
        return;
    };
    let key = primary(
        &mut tpm,
        rh::OWNER,
        &Public::ecc_restricted_signing(Alg::SHA256),
    );
    let public = key.public_area().unwrap();
    let msg = b"external data";

    let hashed = tpm
        .hash_with_ticket(msg, Alg::SHA256, Handle(rh::OWNER))
        .expect("hash");
    assert_eq!(hashed.digest.as_slice(), sha256(msg).as_slice());
    assert!(!hashed.validation.is_null());
    assert_eq!(hashed.validation.tag, st::HASHCHECK);

    // Without the ticket a restricted key refuses.
    let r = tpm.sign(
        key.handle,
        key.name.as_slice(),
        hashed.digest.as_slice(),
        &SigScheme::Null,
        &Ticket::null_hashcheck(),
        &mut pw(),
    );
    assert!(matches!(r, Err(Error::Tpm(_))), "{r:?}");

    let sig = tpm
        .sign(
            key.handle,
            key.name.as_slice(),
            hashed.digest.as_slice(),
            &SigScheme::Null,
            &hashed.validation,
            &mut pw(),
        )
        .expect("sign with ticket");
    verify::verify_signature(&public, msg, &sig).expect("host verify");

    // Data that looks like an attestation gets a null ticket.
    let mut forged = TPM_GENERATED_VALUE.to_be_bytes().to_vec();
    forged.extend_from_slice(b"forged attestation");
    let t = tpm
        .hash_with_ticket(&forged, Alg::SHA256, Handle(rh::OWNER))
        .unwrap();
    assert!(t.validation.is_null());

    tpm.flush_context(key.handle).unwrap();
}

#[test]
fn hash_sequence_signs_large_data() {
    let Some((mut tpm, _guard)) = connect_clean() else {
        return;
    };
    let data: Vec<u8> = (0..5000u32).map(|i| (i * 7 + 3) as u8).collect();
    let seq_auth = b"seq-auth";

    let seq = tpm
        .hash_sequence_start(seq_auth, Alg::SHA256)
        .expect("start");
    let (body, last) = data.split_at(4096);
    for chunk in body.chunks(1024) {
        tpm.sequence_update(seq, chunk, &mut Auth::Password(seq_auth))
            .expect("update");
    }
    let done = tpm
        .sequence_complete(seq, last, Handle(rh::OWNER), &mut Auth::Password(seq_auth))
        .expect("complete");
    assert_eq!(done.digest.as_slice(), sha256(&data).as_slice());
    assert!(!done.validation.is_null());

    // The ticket lets a restricted RSA key sign the large message.
    let key = primary(
        &mut tpm,
        rh::OWNER,
        &Public::rsa_restricted_signing(Alg::SHA256),
    );
    let sig = tpm
        .sign(
            key.handle,
            key.name.as_slice(),
            done.digest.as_slice(),
            &SigScheme::Null,
            &done.validation,
            &mut pw(),
        )
        .expect("sign");
    assert!(matches!(sig, Signature::RsaSsa { .. }));
    verify::verify_signature(&key.public_area().unwrap(), &data, &sig).expect("host verify");
    tpm.flush_context(key.handle).unwrap();

    // A NULL-hierarchy sequence still hashes, but yields a null ticket.
    let seq = tpm.hash_sequence_start(b"", Alg::SHA256).unwrap();
    let done = tpm
        .sequence_complete(seq, b"abc", Handle(rh::NULL), &mut pw())
        .unwrap();
    assert_eq!(done.digest.as_slice(), sha256(b"abc").as_slice());
    assert!(done.validation.is_null());
}

#[test]
fn hmac_matches_host() {
    let Some((mut tpm, _guard)) = connect_clean() else {
        return;
    };
    // Import a known key: sensitiveDataOrigin clear, key bytes supplied.
    let hmac_key = b"0123456789abcdef0123456789abcdef";
    let mut template = Public::hmac_key(Alg::SHA256);
    template.attributes =
        ObjectAttributes(template.attributes.0 & !ObjectAttributes::SENSITIVE_DATA_ORIGIN);
    let key = primary_with(
        &mut tpm,
        rh::OWNER,
        &template,
        &SensitiveCreate {
            user_auth: Buffer::empty(),
            data: Buffer::from(&hmac_key[..]),
        },
    );

    let data = b"message to authenticate";
    let mut m = Hmac::<Sha256>::new(hmac_key);
    m.update(data);
    let expected = m.finalize().as_ref().to_vec();

    let one_shot = tpm
        .hmac(
            key.handle,
            key.name.as_slice(),
            data,
            Alg::SHA256,
            &mut pw(),
        )
        .expect("hmac");
    assert_eq!(one_shot.as_slice(), expected.as_slice());

    // Same thing as a sequence, with the key's own hash (NULL).
    let seq = tpm
        .hmac_start(key.handle, key.name.as_slice(), b"s", Alg::NULL, &mut pw())
        .expect("hmac_start");
    tpm.sequence_update(seq, &data[..7], &mut Auth::Password(b"s"))
        .unwrap();
    let done = tpm
        .sequence_complete(seq, &data[7..], Handle(rh::NULL), &mut Auth::Password(b"s"))
        .expect("complete");
    assert_eq!(done.digest.as_slice(), expected.as_slice());

    // TPM2_Sign with an HMAC key produces a TPM_ALG_HMAC signature.
    let sig = tpm
        .sign(
            key.handle,
            key.name.as_slice(),
            &sha256(data),
            &SigScheme::Hmac { hash: Alg::SHA256 },
            &Ticket::null_hashcheck(),
            &mut pw(),
        )
        .expect("HMAC sign");
    assert!(matches!(sig, Signature::Hmac { .. }));
    verify::verify_hmac(hmac_key, &sha256(data), &sig).expect("host HMAC verify");

    tpm.flush_context(key.handle).unwrap();
}

#[test]
fn ecdh_matches_host() {
    let Some((mut tpm, _guard)) = connect_clean() else {
        return;
    };
    let key = primary(&mut tpm, rh::OWNER, &Public::ecc_decrypt(Alg::SHA256));
    let public = key.public_area().unwrap();
    let tpm_pub = public.ecc_public_key().unwrap();

    // Host side: ephemeral key, shared secret with the TPM key.
    let eph = BoxedEcdhPrivateKey::generate(CurveId::P256, &mut OsRng);
    let mut sec1 = vec![0x04];
    sec1.extend_from_slice(tpm_pub.x);
    sec1.extend_from_slice(tpm_pub.y);
    let peer = BoxedEcdsaPublicKey::from_sec1(CurveId::P256, &sec1).unwrap();
    let z_host = eph.diffie_hellman(&peer).unwrap();

    let eph_pub = eph.public_key().to_sec1();
    let in_point = EccPoint {
        x: Buffer::from(&eph_pub[1..33]),
        y: Buffer::from(&eph_pub[33..]),
    };
    let z_tpm = tpm
        .ecdh_zgen(key.handle, key.name.as_slice(), &in_point, &mut pw())
        .expect("ZGen");
    assert_eq!(z_tpm.x.as_slice(), z_host.as_slice());

    // ECDH_KeyGen against the same key agrees with ZGen of its ephemeral.
    let kg = tpm.ecdh_keygen(key.handle).expect("KeyGen");
    let z2 = tpm
        .ecdh_zgen(key.handle, key.name.as_slice(), &kg.pub_point, &mut pw())
        .unwrap();
    assert_eq!(z2, kg.z_point);

    tpm.flush_context(key.handle).unwrap();
}

#[test]
fn rsa_encrypt_decrypt() {
    let Some((mut tpm, _guard)) = connect_clean() else {
        return;
    };
    let key = primary(&mut tpm, rh::OWNER, &Public::rsa_decrypt(Alg::SHA256));
    let secret = b"a 32-byte symmetric key, say....";

    for (scheme, label) in [
        (
            RsaDecryptScheme::Oaep { hash: Alg::SHA256 },
            &b"label\0"[..],
        ),
        (RsaDecryptScheme::Oaep { hash: Alg::SHA1 }, &b""[..]),
        (RsaDecryptScheme::Rsaes, &b""[..]),
    ] {
        let ct = tpm
            .rsa_encrypt(key.handle, secret, &scheme, label)
            .expect("encrypt");
        assert_eq!(ct.len(), 256);
        let pt = tpm
            .rsa_decrypt(
                key.handle,
                key.name.as_slice(),
                &ct,
                &scheme,
                label,
                &mut pw(),
            )
            .expect("decrypt");
        assert_eq!(pt, secret);
    }

    // Host-side OAEP encryption, TPM decryption, with the same
    // NUL-terminated label.
    let rsa = key.public_area().unwrap();
    let k = rsa.rsa_public_key().unwrap();
    let host_pk = purecrypto::rsa::BoxedRsaPublicKey::try_new(
        purecrypto::bignum::BoxedUint::from_be_bytes(k.modulus),
        purecrypto::bignum::BoxedUint::from_u64(k.exponent.into()),
    )
    .unwrap();
    let ct = host_pk
        .encrypt_oaep::<Sha256, _>(secret, b"label\0", &mut OsRng)
        .unwrap();
    let pt = tpm
        .rsa_decrypt(
            key.handle,
            key.name.as_slice(),
            &ct,
            &RsaDecryptScheme::Oaep { hash: Alg::SHA256 },
            b"label\0",
            &mut pw(),
        )
        .expect("decrypt host ciphertext");
    assert_eq!(pt, secret);

    tpm.flush_context(key.handle).unwrap();
}

#[test]
fn encrypt_decrypt2_matches_host_aes_cfb() {
    let Some((mut tpm, _guard)) = connect_clean() else {
        return;
    };
    let aes_key = [0x42u8; 16];
    let mut template = Public::symmetric_cipher(Alg::SHA256, SymDefObject::aes128_cfb());
    template.attributes =
        ObjectAttributes(template.attributes.0 & !ObjectAttributes::SENSITIVE_DATA_ORIGIN);
    let key = primary_with(
        &mut tpm,
        rh::OWNER,
        &template,
        &SensitiveCreate {
            user_auth: Buffer::empty(),
            data: Buffer::from(&aes_key[..]),
        },
    );

    let iv = [7u8; 16];
    let plain = b"symmetric encryption via the TPM, 47 bytes long".to_vec();
    let res = match tpm.encrypt_decrypt2(
        key.handle,
        key.name.as_slice(),
        &plain,
        false,
        Alg::NULL,
        &iv,
        &mut pw(),
    ) {
        // Some TPM builds leave EncryptDecrypt2 out.
        Err(Error::Tpm(rc)) if rc.base().raw() == 0x143 => {
            eprintln!("EncryptDecrypt2 not implemented; skipping");
            tpm.flush_context(key.handle).unwrap();
            return;
        }
        r => r.expect("encrypt"),
    };

    let mut host = plain.clone();
    Cfb::new(Aes128::new(&aes_key), &iv).encrypt(&mut host);
    assert_eq!(res.data.as_slice(), host.as_slice());
    assert_eq!(res.iv.len(), 16);

    let back = tpm
        .encrypt_decrypt2(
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

    tpm.flush_context(key.handle).unwrap();
}

/// Quotes PCRs 0, 16 and 23 (SHA-256 bank) and verifies the quote host-side.
fn quote_and_verify(tpm: &mut Sim, template: &Public) {
    let ak = primary(tpm, rh::ENDORSEMENT, template);
    let public = ak.public_area().unwrap();

    // Move PCR 16 (debug, resettable) to a known non-zero state.
    tpm.pcr_extend(16, &[(Alg::SHA256, &sha256(b"measurement"))], &mut pw())
        .expect("extend");

    let sel = PcrSelectionList(vec![PcrSelection {
        hash: Alg::SHA256,
        select: vec![0x01, 0x00, 0x81],
    }]);
    let read = tpm.pcr_read(&sel).expect("pcr_read");
    assert_eq!(read.values.len(), 3);

    let nonce = sha256(b"verifier nonce");
    let q = tpm
        .quote(
            ak.handle,
            ak.name.as_slice(),
            &nonce,
            &SigScheme::Null,
            &sel,
            &mut pw(),
        )
        .expect("quote");

    let attest = verify::verify_quote(
        &public,
        q.attest_bytes.as_slice(),
        &q.signature,
        &nonce,
        &sel,
        &read.values,
    )
    .expect("host quote verification");
    assert_eq!(attest, q.attest().unwrap());
    assert_eq!(attest.attest_type(), st::ATTEST_QUOTE);
    assert!(!attest.qualified_signer.is_empty());

    // Wrong nonce / wrong PCR value are caught.
    assert!(matches!(
        verify::verify_quote(
            &public,
            q.attest_bytes.as_slice(),
            &q.signature,
            b"other",
            &sel,
            &read.values
        ),
        Err(VerifyError::NonceMismatch)
    ));
    let mut wrong = read.values.clone();
    wrong[1] = Buffer(vec![0; 32]);
    assert!(matches!(
        verify::verify_quote(
            &public,
            q.attest_bytes.as_slice(),
            &q.signature,
            &nonce,
            &sel,
            &wrong
        ),
        Err(VerifyError::PcrDigestMismatch)
    ));

    // The TPM agrees the signature is good.
    let digest = sha256(q.attest_bytes.as_slice());
    tpm.verify_signature(ak.handle, &digest, &q.signature)
        .expect("TPM verifies the quote signature");

    tpm.flush_context(ak.handle).unwrap();
}

#[test]
fn quote_ecc() {
    let Some((mut tpm, _guard)) = connect_clean() else {
        return;
    };
    quote_and_verify(&mut tpm, &Public::ecc_restricted_signing(Alg::SHA256));
}

#[test]
fn quote_rsa() {
    let Some((mut tpm, _guard)) = connect_clean() else {
        return;
    };
    quote_and_verify(&mut tpm, &Public::rsa_restricted_signing(Alg::SHA256));
}

#[test]
fn certify_creation() {
    let Some((mut tpm, _guard)) = connect_clean() else {
        return;
    };
    let srk = primary(&mut tpm, rh::OWNER, &Public::srk_ecc_p256());
    let created = tpm
        .create(
            srk.handle,
            srk.name.as_slice(),
            &SensitiveCreate::default(),
            &Public::ecc_signing(Alg::SHA256),
            &mut pw(),
        )
        .expect("create");
    assert!(!created.creation_data.is_empty());
    assert_eq!(created.creation_hash.len(), 32);
    assert_eq!(created.creation_ticket.tag, st::CREATION);
    // creationHash is the nameAlg digest of the creation data.
    assert_eq!(
        created.creation_hash.as_slice(),
        sha256(created.creation_data.as_slice()).as_slice()
    );
    let child = tpm
        .load(
            srk.handle,
            srk.name.as_slice(),
            &created.private,
            &created.public,
            &mut pw(),
        )
        .expect("load");

    let ak = primary(
        &mut tpm,
        rh::OWNER,
        &Public::ecc_restricted_signing(Alg::SHA256),
    );
    let res = tpm
        .certify_creation(
            ak.handle,
            ak.name.as_slice(),
            child.handle,
            child.name.as_slice(),
            b"cc-nonce",
            created.creation_hash.as_slice(),
            &SigScheme::Null,
            &created.creation_ticket,
            &mut pw(),
        )
        .expect("certify_creation");
    verify::verify_signature(
        &ak.public_area().unwrap(),
        res.attest_bytes.as_slice(),
        &res.signature,
    )
    .expect("host verify");
    let attest = res.attest().unwrap();
    assert_eq!(attest.extra_data.as_slice(), b"cc-nonce");
    match attest.attested {
        Attested::Creation(c) => {
            assert_eq!(c.object_name, child.name);
            assert_eq!(c.creation_hash, created.creation_hash);
        }
        other => panic!("not a creation attestation: {other:?}"),
    }

    // The primary's creation ticket works too.
    let res = tpm
        .certify_creation(
            ak.handle,
            ak.name.as_slice(),
            srk.handle,
            srk.name.as_slice(),
            b"",
            srk.creation_hash.as_slice(),
            &SigScheme::Null,
            &srk.creation_ticket,
            &mut pw(),
        )
        .expect("certify_creation of a primary");
    assert!(matches!(
        res.attest().unwrap().attested,
        Attested::Creation(_)
    ));

    for h in [child.handle, srk.handle, ak.handle] {
        tpm.flush_context(h).unwrap();
    }
}

#[test]
fn certify_and_get_time_with_passwords() {
    let Some((mut tpm, _guard)) = connect_clean() else {
        return;
    };
    // noDA: the wrong-password check below must not count towards
    // dictionary-attack lockout.
    let mut srk_template = Public::srk_ecc_p256();
    srk_template.attributes = ObjectAttributes(srk_template.attributes.0 | ObjectAttributes::NO_DA);
    let srk = primary(&mut tpm, rh::OWNER, &srk_template);
    let ak = primary(
        &mut tpm,
        rh::OWNER,
        &Public::rsa_restricted_signing(Alg::SHA256),
    );
    let ak_public = ak.public_area().unwrap();

    let res = tpm
        .certify_with_passwords(
            srk.handle,
            ak.handle,
            b"nonce-1",
            &SigScheme::Null,
            b"",
            b"",
        )
        .expect("certify");
    verify::verify_signature(&ak_public, res.attest_bytes.as_slice(), &res.signature)
        .expect("host verify certify");
    let attest = res.attest().unwrap();
    assert_eq!(attest.extra_data.as_slice(), b"nonce-1");
    match attest.attested {
        Attested::Certify(c) => {
            assert_eq!(c.name, srk.name);
            assert!(!c.qualified_name.is_empty());
        }
        other => panic!("not a certify attestation: {other:?}"),
    }

    // A wrong object password is rejected.
    assert!(matches!(
        tpm.certify_with_passwords(srk.handle, ak.handle, b"", &SigScheme::Null, b"bad", b""),
        Err(Error::Tpm(_))
    ));

    let res = tpm
        .get_time_with_passwords(ak.handle, b"nonce-2", &SigScheme::Null, b"", b"")
        .expect("get_time");
    verify::verify_signature(&ak_public, res.attest_bytes.as_slice(), &res.signature)
        .expect("host verify time");
    let attest = res.attest().unwrap();
    assert_eq!(attest.extra_data.as_slice(), b"nonce-2");
    match attest.attested {
        Attested::Time(t) => assert!(t.clock_info.clock > 0),
        other => panic!("not a time attestation: {other:?}"),
    }

    tpm.flush_context(srk.handle).unwrap();
    tpm.flush_context(ak.handle).unwrap();
}

// ---------------------------------------------------------------------------
// Multi-authorization attestation: Certify, GetTime, NV_Certify, audit
// digests, and EventSequenceComplete.
// ---------------------------------------------------------------------------

/// A primary signing key (in `hierarchy`) whose own auth value is `auth`.
fn primary_with_auth(
    tpm: &mut Sim,
    hierarchy: u32,
    template: &Public,
    auth: &[u8],
) -> CreatePrimaryResult {
    primary_with(
        tpm,
        hierarchy,
        template,
        &SensitiveCreate {
            user_auth: Buffer::from(auth),
            data: Buffer::empty(),
        },
    )
}

#[test]
fn certify_hmac_object_password_signer() {
    let Some((mut tpm, _guard)) = connect_clean() else {
        return;
    };
    let obj_auth = b"object-auth";
    let sign_auth = b"signer-auth";
    let mut template = Public::ecc_signing(Alg::SHA256);
    template.attributes = template.attributes.with(ObjectAttributes::NO_DA);
    let object = primary_with_auth(&mut tpm, rh::OWNER, &template, obj_auth);
    let ak = primary_with_auth(
        &mut tpm,
        rh::OWNER,
        &Public::rsa_restricted_signing(Alg::SHA256),
        sign_auth,
    );
    let ak_public = ak.public_area().unwrap();
    let object_public = object.public_area().unwrap();
    let mut s = tpm.start_hmac_session(Alg::SHA256).expect("hmac session");

    // Twice, so the session's nonce chain advances across commands.
    for nonce in [&b"certify-1"[..], b"certify-2"] {
        let res = tpm
            .certify(
                object.handle,
                object.name.as_slice(),
                ak.handle,
                ak.name.as_slice(),
                nonce,
                &SigScheme::Null,
                &mut Auth::Multi(vec![
                    AuthEntry::Session {
                        session: &mut s,
                        auth_value: obj_auth,
                    },
                    AuthEntry::Password(sign_auth),
                ]),
            )
            .expect("certify (HMAC object, password signer)");
        let attest = verify::verify_certify(
            &ak_public,
            res.attest_bytes.as_slice(),
            &res.signature,
            nonce,
            &object_public,
        )
        .expect("host certify verification");
        assert_eq!(attest, res.attest().unwrap());
        // The Name form works too, and another object's Name is rejected.
        verify::verify_certify(
            &ak_public,
            res.attest_bytes.as_slice(),
            &res.signature,
            nonce,
            object.name.as_slice(),
        )
        .unwrap();
        assert!(matches!(
            verify::verify_certify(
                &ak_public,
                res.attest_bytes.as_slice(),
                &res.signature,
                nonce,
                ak.name.as_slice(),
            ),
            Err(VerifyError::NameMismatch)
        ));
    }

    // A wrong object auth through the HMAC session is refused (the object
    // is noDA, so this does not count towards a dictionary-attack lockout).
    let bad = tpm.certify(
        object.handle,
        object.name.as_slice(),
        ak.handle,
        ak.name.as_slice(),
        b"",
        &SigScheme::Null,
        &mut Auth::Multi(vec![
            AuthEntry::Session {
                session: &mut s,
                auth_value: b"wrong",
            },
            AuthEntry::Password(sign_auth),
        ]),
    );
    assert!(matches!(bad, Err(Error::Tpm(_))), "{bad:?}");

    // A failed authorization leaves the session loaded.
    tpm.flush_session(s).expect("flush session");
    tpm.flush_context(object.handle).unwrap();
    tpm.flush_context(ak.handle).unwrap();
}

#[test]
fn certify_both_hmac_with_parameter_encryption() {
    let Some((mut tpm, _guard)) = connect_clean() else {
        return;
    };
    let obj_auth = b"object-auth-2";
    let sign_auth = b"signer-auth-2";
    let object = primary_with_auth(&mut tpm, rh::OWNER, &Public::srk_ecc_p256(), obj_auth);
    let ak = primary_with_auth(
        &mut tpm,
        rh::ENDORSEMENT,
        &Public::ecc_restricted_signing(Alg::SHA256),
        sign_auth,
    );
    let ak_public = ak.public_area().unwrap();
    let mut s_obj = tpm.start_hmac_session(Alg::SHA256).expect("object session");
    // The signer's session also encrypts qualifyingData and the returned
    // attestation (AES-128-CFB keyed by its auth value: unsalted, unbound).
    let mut s_sign = tpm
        .start_session(
            &SessionOptions::new(Alg::SHA256)
                .cipher(SessionCipher::aes128_cfb())
                .attributes(
                    SessionAttributes::continue_session()
                        .with(SessionAttributes::DECRYPT | SessionAttributes::ENCRYPT),
                ),
        )
        .expect("signer session");

    for nonce in [&b"both-hmac-1"[..], b"both-hmac-2"] {
        let res = tpm
            .certify(
                object.handle,
                object.name.as_slice(),
                ak.handle,
                ak.name.as_slice(),
                nonce,
                &SigScheme::Null,
                &mut Auth::Multi(vec![
                    AuthEntry::Session {
                        session: &mut s_obj,
                        auth_value: obj_auth,
                    },
                    AuthEntry::Session {
                        session: &mut s_sign,
                        auth_value: sign_auth,
                    },
                ]),
            )
            .expect("certify (both HMAC)");
        let attest = verify::verify_certify(
            &ak_public,
            res.attest_bytes.as_slice(),
            &res.signature,
            nonce,
            object.name.as_slice(),
        )
        .expect("host certify verification");
        assert!(matches!(attest.attested, Attested::Certify(_)));
    }

    tpm.flush_session(s_obj).unwrap();
    tpm.flush_session(s_sign).unwrap();
    tpm.flush_context(object.handle).unwrap();
    tpm.flush_context(ak.handle).unwrap();
}

#[test]
fn get_time_under_endorsement() {
    let Some((mut tpm, _guard)) = connect_clean() else {
        return;
    };
    let ak = primary(
        &mut tpm,
        rh::ENDORSEMENT,
        &Public::ecc_restricted_signing(Alg::SHA256),
    );
    let ak_public = ak.public_area().unwrap();
    // Endorsement hierarchy (empty auth) over an HMAC session, signer by
    // password.
    let mut s = tpm.start_hmac_session(Alg::SHA256).unwrap();
    let res = tpm
        .get_time(
            Handle(rh::ENDORSEMENT),
            ak.handle,
            ak.name.as_slice(),
            b"time-nonce",
            &SigScheme::Null,
            &mut Auth::Multi(vec![
                AuthEntry::Session {
                    session: &mut s,
                    auth_value: b"",
                },
                AuthEntry::Password(b""),
            ]),
        )
        .expect("get_time");
    let attest = verify::verify_time(
        &ak_public,
        res.attest_bytes.as_slice(),
        &res.signature,
        b"time-nonce",
    )
    .expect("host time verification");
    let Attested::Time(t) = attest.attested else {
        unreachable!("verify_time checked the type");
    };
    assert!(t.clock_info.clock > 0);
    // Signed by an endorsement-hierarchy key, so the header's clock is not
    // obfuscated and agrees with the time body.
    assert_eq!(attest.clock_info, t.clock_info);
    assert!(matches!(
        verify::verify_certify(
            &ak_public,
            res.attest_bytes.as_slice(),
            &res.signature,
            b"time-nonce",
            ak.name.as_slice(),
        ),
        Err(VerifyError::WrongAttestType)
    ));

    tpm.flush_session(s).unwrap();
    tpm.flush_context(ak.handle).unwrap();
}

#[test]
fn nv_certify_written_index() {
    let Some((mut tpm, _guard)) = connect_clean() else {
        return;
    };
    let nv_auth = b"nv-certify-auth";
    let attrs = NvAttributes::new(NvType::Ordinary)
        | NvAttributes::AUTHWRITE
        | NvAttributes::AUTHREAD
        | NvAttributes::NO_DA;
    let public = NvPublic::new(Handle(0x0150_00A0), Alg::SHA256, attrs, 32);
    if let Ok(old) = tpm.nv_read_public(public.nv_index) {
        tpm.nv_undefine_space(Handle(rh::OWNER), &old, &mut pw())
            .expect("undefine leftover index");
    }
    let mut index = tpm
        .nv_define_space(Handle(rh::OWNER), nv_auth, &public, &mut pw())
        .expect("define");
    let data: Vec<u8> = (0..32u8).map(|i| i ^ 0x5A).collect();
    tpm.nv_write(
        NvAuthHandle::Index,
        &mut index,
        &data,
        0,
        &mut Auth::Password(nv_auth),
    )
    .expect("write");

    let ak = primary(
        &mut tpm,
        rh::OWNER,
        &Public::ecc_restricted_signing(Alg::SHA256),
    );
    let ak_public = ak.public_area().unwrap();
    let mut s = tpm.start_hmac_session(Alg::SHA256).unwrap();
    let res = tpm
        .nv_certify(
            ak.handle,
            ak.name.as_slice(),
            NvAuthHandle::Index,
            &index,
            b"nv-nonce",
            &SigScheme::Null,
            12,
            4,
            &mut Auth::Multi(vec![
                AuthEntry::Password(b""),
                AuthEntry::Session {
                    session: &mut s,
                    auth_value: nv_auth,
                },
            ]),
        )
        .expect("nv_certify");
    let attest = verify::verify_nv_certify(
        &ak_public,
        res.attest_bytes.as_slice(),
        &res.signature,
        b"nv-nonce",
        index.public(),
        4,
        &data[4..16],
    )
    .expect("host NV certify verification");
    match &attest.attested {
        Attested::Nv(n) => assert_eq!(n.index_name.as_slice(), index.name()),
        other => panic!("not an NV attestation: {other:?}"),
    }
    verify::verify_nv_certify(
        &ak_public,
        res.attest_bytes.as_slice(),
        &res.signature,
        b"nv-nonce",
        index.name(),
        4,
        &data[4..16],
    )
    .unwrap();
    assert!(matches!(
        verify::verify_nv_certify(
            &ak_public,
            res.attest_bytes.as_slice(),
            &res.signature,
            b"nv-nonce",
            index.public(),
            4,
            &data[5..17],
        ),
        Err(VerifyError::NvContentsMismatch)
    ));
    // The Name before the first write (WRITTEN clear) is not the certified
    // one.
    assert!(matches!(
        verify::verify_nv_certify(
            &ak_public,
            res.attest_bytes.as_slice(),
            &res.signature,
            b"nv-nonce",
            &public,
            4,
            &data[4..16],
        ),
        Err(VerifyError::NameMismatch)
    ));

    tpm.flush_session(s).unwrap();
    tpm.flush_context(ak.handle).unwrap();
    tpm.nv_undefine_space(Handle(rh::OWNER), &index, &mut pw())
        .expect("undefine");
}

#[test]
fn event_sequence_extends_pcr16() {
    let Some((mut tpm, _guard)) = connect_clean() else {
        return;
    };
    const PCR: u32 = 16;
    tpm.pcr_reset(PCR, &mut pw()).expect("PCR_Reset 16");
    assert_eq!(
        tpm.pcr_read_one(Alg::SHA256, PCR as u8)
            .unwrap()
            .unwrap()
            .as_slice(),
        &[0u8; 32]
    );

    let seq_auth = b"event-seq";
    let data: Vec<u8> = (0..3000u32).map(|i| (i % 251) as u8).collect();
    let seq = tpm
        .hash_sequence_start(seq_auth, Alg::NULL)
        .expect("start event sequence");
    let (body, last) = data.split_at(2048);
    let (first, second) = body.split_at(1024);
    tpm.sequence_update(seq, first, &mut Auth::Password(seq_auth))
        .expect("update (password)");
    // A sequence's Name is empty; an HMAC session must bind that, not the
    // handle.
    let mut s = tpm.start_hmac_session(Alg::SHA256).unwrap();
    tpm.sequence_update(
        seq,
        second,
        &mut Auth::Session {
            session: &mut s,
            auth_value: seq_auth,
        },
    )
    .expect("update (HMAC)");
    // PCR by password, the sequence through the HMAC session.
    let digests = tpm
        .event_sequence_complete(
            Handle(PCR),
            seq,
            last,
            &mut Auth::Multi(vec![
                AuthEntry::Password(b""),
                AuthEntry::Session {
                    session: &mut s,
                    auth_value: seq_auth,
                },
            ]),
        )
        .expect("EventSequenceComplete");
    tpm.flush_session(s).unwrap();

    let event_digest = sha256(&data);
    let sha = digests
        .iter()
        .find(|d| d.alg == Alg::SHA256)
        .expect("a SHA-256 digest");
    assert_eq!(sha.digest.as_slice(), event_digest.as_slice());

    // PCR_new = H(PCR_old || digest), with PCR_old all zeros after the reset.
    let mut extend = vec![0u8; 32];
    extend.extend_from_slice(&event_digest);
    let expected = sha256(&extend);
    let got = tpm.pcr_read_one(Alg::SHA256, PCR as u8).unwrap().unwrap();
    assert_eq!(got.as_slice(), expected.as_slice());

    // TPM_RH_NULL as the PCR only computes the digests.
    let seq = tpm.hash_sequence_start(b"", Alg::NULL).unwrap();
    let digests = tpm
        .event_sequence_complete(
            Handle(rh::NULL),
            seq,
            b"abc",
            &mut Auth::Multi(vec![AuthEntry::Password(b""), AuthEntry::Password(b"")]),
        )
        .expect("EventSequenceComplete into TPM_RH_NULL");
    let sha = digests.iter().find(|d| d.alg == Alg::SHA256).unwrap();
    assert_eq!(sha.digest.as_slice(), sha256(b"abc").as_slice());
    assert_eq!(
        tpm.pcr_read_one(Alg::SHA256, PCR as u8)
            .unwrap()
            .unwrap()
            .as_slice(),
        expected.as_slice()
    );

    tpm.pcr_reset(PCR, &mut pw()).unwrap();
}

#[test]
fn command_and_session_audit_digests() {
    let Some((mut tpm, _guard)) = connect_clean() else {
        return;
    };
    let ak = primary(
        &mut tpm,
        rh::ENDORSEMENT,
        &Public::ecc_restricted_signing(Alg::SHA256),
    );
    let ak_public = ak.public_area().unwrap();

    // Command audit: the audited list may well be empty; it must still
    // parse and verify.
    let res = tpm
        .get_command_audit_digest(
            Handle(rh::ENDORSEMENT),
            ak.handle,
            ak.name.as_slice(),
            b"audit-nonce",
            &SigScheme::Null,
            &mut Auth::Multi(vec![AuthEntry::Password(b""), AuthEntry::Password(b"")]),
        )
        .expect("GetCommandAuditDigest");
    let attest = verify::verify_attestation(
        &ak_public,
        res.attest_bytes.as_slice(),
        &res.signature,
        b"audit-nonce",
    )
    .expect("host verification");
    match attest.attested {
        Attested::CommandAudit(a) => {
            assert_eq!(a.command_digest.len(), a.digest_alg.digest_size().unwrap());
        }
        other => panic!("not a command-audit attestation: {other:?}"),
    }

    // Session audit: audit one successful TPM2_Sign in an HMAC session, then
    // have the TPM sign that session's digest and recompute it host-side.
    let mut audit = tpm.start_hmac_session(Alg::SHA256).unwrap();
    audit.set_attributes(audit.attributes().with(SessionAttributes::AUDIT));
    let t = tpm
        .hash_with_ticket(b"audited", Alg::SHA256, Handle(rh::ENDORSEMENT))
        .unwrap();
    let sig = tpm
        .sign(
            ak.handle,
            ak.name.as_slice(),
            t.digest.as_slice(),
            &SigScheme::Null,
            &t.validation,
            &mut Auth::Session {
                session: &mut audit,
                auth_value: b"",
            },
        )
        .expect("audited sign");
    // Part 1, §32.3: sessionDigest_new = H(sessionDigest_old || cpHash ||
    // rpHash), starting from zeros.
    let cc_sign = 0x0000_015Du32.to_be_bytes();
    let mut cp = cc_sign.to_vec();
    cp.extend_from_slice(ak.name.as_slice());
    cp.extend_from_slice(&(t.digest.len() as u16).to_be_bytes());
    cp.extend_from_slice(t.digest.as_slice());
    cp.extend_from_slice(&SigScheme::Null.to_bytes());
    cp.extend_from_slice(&t.validation.to_bytes());
    let mut rp = 0u32.to_be_bytes().to_vec();
    rp.extend_from_slice(&cc_sign);
    rp.extend_from_slice(&sig.to_bytes());
    let mut chain = vec![0u8; 32];
    chain.extend_from_slice(&sha256(&cp));
    chain.extend_from_slice(&sha256(&rp));
    let expected_session_digest = sha256(&chain);

    let res = tpm
        .get_session_audit_digest(
            Handle(rh::ENDORSEMENT),
            ak.handle,
            ak.name.as_slice(),
            audit.handle(),
            b"",
            &SigScheme::Null,
            &mut Auth::Multi(vec![AuthEntry::Password(b""), AuthEntry::Password(b"")]),
        )
        .expect("GetSessionAuditDigest");
    let attest =
        verify::verify_attestation(&ak_public, res.attest_bytes.as_slice(), &res.signature, b"")
            .expect("host verification");
    match attest.attested {
        Attested::SessionAudit(a) => {
            assert_eq!(
                a.session_digest.as_slice(),
                expected_session_digest.as_slice()
            );
        }
        other => panic!("not a session-audit attestation: {other:?}"),
    }

    tpm.flush_session(audit).unwrap();
    tpm.flush_context(ak.handle).unwrap();
}
