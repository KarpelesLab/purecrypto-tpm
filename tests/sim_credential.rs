//! Credential activation and import/duplication against a TPM simulator:
//! host-side `MakeCredential` → `TPM2_ActivateCredential` (RSA and ECC
//! restricted decryption keys, password and HMAC authorization), the TPM's
//! own `TPM2_MakeCredential` as a cross-check, host-built import blobs
//! (ECC P-256 and RSA-2048 keys, sealed data, HMAC keys; outer and
//! inner+outer wrapping) through `TPM2_Import` / `TPM2_Load`, and
//! `TPM2_Rewrap`.
//!
//! An imported decryption key is proved to hold the right private key by
//! salting an HMAC session with it: the session only works if the TPM
//! decrypted the salt with that key. Imported sealed data is proved by
//! unsealing it.
//!
//! Skipped unless `PURECRYPTO_TPM_SIM` names the simulator's data socket (see
//! `tests/common/mod.rs`). Every test flushes what it loads.

#![cfg(feature = "simulator")]

mod common;

use common::connect;
use purecrypto::bignum::BoxedUint;
use purecrypto::ec::{BoxedEcdsaPrivateKey, CurveId};
use purecrypto::hash::Sha256;
use purecrypto::rng::{HmacDrbg, OsRng};
use purecrypto::rsa::BoxedRsaPrivateKey;
use purecrypto_tpm::credential::{
    ImportBlob, create_import_blob, ecc_object_from_scalar, keyed_object_from_secret,
    make_credential, rsa_object_from_prime,
};
use purecrypto_tpm::marshal::Marshal;
use purecrypto_tpm::session::{SaltKey, SessionCipher, SessionOptions};
use purecrypto_tpm::transport::SimulatorTransport;
use purecrypto_tpm::types::attributes::{ObjectAttributes, SessionAttributes};
use purecrypto_tpm::types::constants::{Alg, rh};
use purecrypto_tpm::types::handles::Handle;
use purecrypto_tpm::types::structures::{
    AsymScheme, Buffer, Public, PublicId, PublicParms, SensitiveCreate, SymDefObject,
};
use purecrypto_tpm::{Auth, AuthEntry, Error, Tpm, TpmRc};

/// A loaded object: handle, Name and parsed public area.
struct Loaded {
    handle: Handle,
    name: Buffer,
    public: Public,
}

const PARENT_AUTH: &[u8] = b"parent-auth";
const OBJECT_AUTH: &[u8] = b"object-auth";

/// Creates a storage parent (a restricted decryption key) under the owner
/// hierarchy, with auth value [`PARENT_AUTH`].
fn storage_parent(tpm: &mut Tpm<SimulatorTransport>, template: &Public) -> Loaded {
    let r = tpm
        .create_primary(
            Handle(rh::OWNER),
            &SensitiveCreate {
                user_auth: Buffer::from(PARENT_AUTH),
                data: Buffer::empty(),
            },
            template,
            &mut Auth::Password(b""),
        )
        .expect("create_primary");
    Loaded {
        handle: r.handle,
        public: r.public_area().expect("parse parent public"),
        name: r.name,
    }
}

/// Creates and loads a child of `parent` with auth value [`OBJECT_AUTH`].
fn child(tpm: &mut Tpm<SimulatorTransport>, parent: &Loaded, template: &Public) -> Loaded {
    let sens = SensitiveCreate {
        user_auth: Buffer::from(OBJECT_AUTH),
        data: Buffer::empty(),
    };
    let c = tpm
        .create(
            parent.handle,
            parent.name.as_slice(),
            &sens,
            template,
            &mut Auth::Password(PARENT_AUTH),
        )
        .expect("create");
    let l = tpm
        .load(
            parent.handle,
            parent.name.as_slice(),
            &c.private,
            &c.public,
            &mut Auth::Password(PARENT_AUTH),
        )
        .expect("load");
    Loaded {
        handle: l.handle,
        name: l.name,
        public: c.public_area().expect("parse child public"),
    }
}

/// Activates `cred` for `object` with `key`, authorizing both by password.
fn activate_pw(
    tpm: &mut Tpm<SimulatorTransport>,
    object: &Loaded,
    key: &Loaded,
    cred: &purecrypto_tpm::commands::MakeCredentialResult,
) -> purecrypto_tpm::Result<Vec<u8>> {
    tpm.activate_credential(
        object.handle,
        object.name.as_slice(),
        key.handle,
        key.name.as_slice(),
        cred,
        &mut Auth::Multi(vec![
            AuthEntry::Password(OBJECT_AUTH),
            AuthEntry::Password(PARENT_AUTH),
        ]),
    )
    .map(|z| z.to_vec())
}

fn is_tpm_error(e: &Error) -> bool {
    matches!(e, Error::Tpm(_))
}

/// Host-side MakeCredential to a restricted decryption key, activated with
/// password authorization of both handles.
fn host_credential_activates(template: Public) {
    let Some((mut tpm, _guard)) = connect() else {
        return;
    };
    let key = storage_parent(&mut tpm, &template);
    let signer = child(&mut tpm, &key, &Public::ecc_signing(Alg::SHA256));

    let secret = b"credential secret 0123456789abcd";
    let cred = make_credential(&key.public, signer.name.as_slice(), secret).expect("make");
    let got = activate_pw(&mut tpm, &signer, &key, &cred).expect("activate");
    assert_eq!(got, secret);

    // A credential bound to another Name does not activate.
    let mut other = signer.name.as_slice().to_vec();
    *other.last_mut().unwrap() ^= 1;
    let cred = make_credential(&key.public, &other, secret).expect("make");
    let err = activate_pw(&mut tpm, &signer, &key, &cred).expect_err("wrong name");
    assert!(is_tpm_error(&err), "{err:?}");

    tpm.flush_context(signer.handle).unwrap();
    tpm.flush_context(key.handle).unwrap();
}

#[test]
fn host_credential_activates_with_ecc_key() {
    host_credential_activates(Public::srk_ecc_p256());
}

#[test]
fn host_credential_activates_with_rsa_key() {
    host_credential_activates(Public::srk_rsa2048());
}

/// The same with HMAC sessions authorizing both handles, plus a check that
/// the TPM's own MakeCredential (against a public-only copy of the key)
/// activates to the same secret.
#[test]
fn credential_with_hmac_sessions_and_tpm_make_credential() {
    let Some((mut tpm, _guard)) = connect() else {
        return;
    };
    for template in [Public::srk_rsa2048(), Public::srk_ecc_p256()] {
        let key = storage_parent(&mut tpm, &template);
        let signer = child(&mut tpm, &key, &Public::rsa_signing(Alg::SHA256));
        let secret = b"0123456789abcdef";

        let host = make_credential(&key.public, signer.name.as_slice(), secret).expect("host");

        // TPM2_MakeCredential needs only the key's public area.
        let ext = tpm
            .load_external(&key.public, Handle(rh::NULL))
            .expect("ext");
        assert_eq!(ext.name, key.name);
        let on_tpm = tpm
            .make_credential(
                ext.handle,
                ext.name.as_slice(),
                secret,
                signer.name.as_slice(),
                &mut Auth::None,
            )
            .expect("TPM2_MakeCredential");
        tpm.flush_context(ext.handle).unwrap();
        // Fresh random seeds: the blobs differ but both activate.
        assert_ne!(on_tpm, host);

        for cred in [&host, &on_tpm] {
            let mut s1 = tpm.start_hmac_session(Alg::SHA256).expect("s1");
            let mut s2 = tpm.start_hmac_session(Alg::SHA256).expect("s2");
            let got = tpm
                .activate_credential(
                    signer.handle,
                    signer.name.as_slice(),
                    key.handle,
                    key.name.as_slice(),
                    cred,
                    &mut Auth::Multi(vec![
                        AuthEntry::Session {
                            session: &mut s1,
                            auth_value: OBJECT_AUTH,
                        },
                        AuthEntry::Session {
                            session: &mut s2,
                            auth_value: PARENT_AUTH,
                        },
                    ]),
                )
                .expect("activate with HMAC sessions");
            assert_eq!(&got[..], secret);
            tpm.flush_session(s1).unwrap();
            tpm.flush_session(s2).unwrap();
        }

        // Wrong auth for the key fails.
        let err = tpm
            .activate_credential(
                signer.handle,
                signer.name.as_slice(),
                key.handle,
                key.name.as_slice(),
                &host,
                &mut Auth::Multi(vec![
                    AuthEntry::Password(OBJECT_AUTH),
                    AuthEntry::Password(b"wrong"),
                ]),
            )
            .expect_err("bad auth");
        assert!(is_tpm_error(&err), "{err:?}");

        tpm.flush_context(signer.handle).unwrap();
        tpm.flush_context(key.handle).unwrap();
    }
}

/// The returned credential can be hidden on the bus with an extra salted
/// session that has `encrypt` set.
#[test]
fn activate_credential_with_response_encryption() {
    let Some((mut tpm, _guard)) = connect() else {
        return;
    };
    let key = storage_parent(&mut tpm, &Public::srk_ecc_p256());
    let signer = child(&mut tpm, &key, &Public::ecc_signing(Alg::SHA256));
    let secret = b"hide me on the wire";
    let cred = make_credential(&key.public, signer.name.as_slice(), secret).expect("make");

    let salt = salt_key(&key.public);
    let opts = SessionOptions::new(Alg::SHA256)
        .cipher(SessionCipher::aes128_cfb())
        .attributes(SessionAttributes::continue_session().with(SessionAttributes::ENCRYPT))
        .salted(key.handle, key.name.as_slice(), &salt);
    let mut enc = tpm.start_session(&opts).expect("salted session");
    let got = tpm
        .activate_credential(
            signer.handle,
            signer.name.as_slice(),
            key.handle,
            key.name.as_slice(),
            &cred,
            &mut Auth::Multi(vec![
                AuthEntry::Password(OBJECT_AUTH),
                AuthEntry::Password(PARENT_AUTH),
                AuthEntry::Extra(&mut enc),
            ]),
        )
        .expect("activate");
    assert_eq!(&got[..], secret);
    tpm.flush_session(enc).unwrap();
    tpm.flush_context(signer.handle).unwrap();
    tpm.flush_context(key.handle).unwrap();
}

/// TODO(policy): activating a credential made for the Endorsement Key needs
/// the EK authorized in the USER role through a policy session satisfying
/// `PolicySecret(TPM_RH_ENDORSEMENT)` (the TCG templates clear
/// `userWithAuth`). Enable this once policy sessions land: create the EK
/// from `Public::ek_rsa2048()` / `ek_ecc_p256()`, `make_credential` to its
/// public area, and activate with `[Password(object), PolicySession(ek)]`.
#[test]
#[ignore = "needs policy sessions (PolicySecret) for the EK's USER role"]
fn ek_credential_activation() {
    unimplemented!("EK activation needs PolicySecret(TPM_RH_ENDORSEMENT)");
}

// ---------------------------------------------------------------------------
// Import
// ---------------------------------------------------------------------------

fn salt_key(public: &Public) -> SaltKey {
    if let Some(k) = public.ecc_public_key() {
        SaltKey::Ecc {
            curve: k.curve,
            x: k.x.to_vec(),
            y: k.y.to_vec(),
            name_alg: public.name_alg,
        }
    } else {
        let k = public.rsa_public_key().expect("RSA or ECC key");
        SaltKey::Rsa {
            modulus: k.modulus.to_vec(),
            exponent: k.exponent,
            name_alg: public.name_alg,
        }
    }
}

/// Imports `blob` under `parent` and loads it.
fn import_and_load(
    tpm: &mut Tpm<SimulatorTransport>,
    parent: &Loaded,
    blob: &ImportBlob,
) -> Loaded {
    let private = tpm
        .import(
            parent.handle,
            parent.name.as_slice(),
            blob,
            &mut Auth::Password(PARENT_AUTH),
        )
        .expect("import");
    let l = tpm
        .load(
            parent.handle,
            parent.name.as_slice(),
            &private,
            &Buffer(blob.public.to_bytes()),
            &mut Auth::Password(PARENT_AUTH),
        )
        .expect("load imported");
    // The TPM computed the same Name as the host.
    assert_eq!(l.name, blob.public.name().unwrap());
    let rp = tpm.read_public(l.handle).expect("read_public");
    assert_eq!(rp.public_area().unwrap(), blob.public);
    Loaded {
        handle: l.handle,
        name: l.name,
        public: blob.public.clone(),
    }
}

/// Proves the TPM holds the private half of the decryption key `key`: a
/// session salted with it authorizes an `Unseal` of a sealed object under
/// `parent`. The response HMAC only verifies if the TPM recovered the salt.
fn prove_decrypt_key(tpm: &mut Tpm<SimulatorTransport>, key: &Loaded, parent: &Loaded) {
    let sealed = b"salted with an imported key";
    let c = tpm
        .create(
            parent.handle,
            parent.name.as_slice(),
            &SensitiveCreate {
                user_auth: Buffer::from(OBJECT_AUTH),
                data: Buffer::from(&sealed[..]),
            },
            &Public::sealed_data(Alg::SHA256),
            &mut Auth::Password(PARENT_AUTH),
        )
        .expect("create sealed");
    let obj = tpm
        .load(
            parent.handle,
            parent.name.as_slice(),
            &c.private,
            &c.public,
            &mut Auth::Password(PARENT_AUTH),
        )
        .expect("load sealed");

    let salt = salt_key(&key.public);
    let opts = SessionOptions::new(Alg::SHA256)
        .cipher(SessionCipher::aes128_cfb())
        .attributes(SessionAttributes::continue_session().with(SessionAttributes::ENCRYPT))
        .salted(key.handle, key.name.as_slice(), &salt);
    let mut s = tpm
        .start_session(&opts)
        .expect("session salted with imported key");
    let got = tpm
        .unseal(
            obj.handle,
            obj.name.as_slice(),
            &mut Auth::Session {
                session: &mut s,
                auth_value: OBJECT_AUTH,
            },
        )
        .expect("unseal through the salted session");
    assert_eq!(got, sealed);
    tpm.flush_session(s).unwrap();
    tpm.flush_context(obj.handle).unwrap();
}

fn parents() -> [Public; 2] {
    [Public::srk_ecc_p256(), Public::srk_rsa2048()]
}

fn inner_options() -> [Option<SymDefObject>; 2] {
    [None, Some(SymDefObject::aes128_cfb())]
}

#[test]
fn import_sealed_data_and_unseal() {
    let Some((mut tpm, _guard)) = connect() else {
        return;
    };
    let data = b"host-sealed data, imported";
    let (public, sens) =
        keyed_object_from_secret(&Public::sealed_data(Alg::SHA256), data, OBJECT_AUTH)
            .expect("sealed object");
    for template in parents() {
        let parent = storage_parent(&mut tpm, &template);
        for inner in inner_options() {
            let blob = create_import_blob(&parent.public, &public, &sens, inner).expect("blob");
            let obj = import_and_load(&mut tpm, &parent, &blob);
            let got = tpm
                .unseal(
                    obj.handle,
                    obj.name.as_slice(),
                    &mut Auth::Password(OBJECT_AUTH),
                )
                .expect("unseal imported");
            assert_eq!(got, data);
            tpm.flush_context(obj.handle).unwrap();
        }
        tpm.flush_context(parent.handle).unwrap();
    }
}

/// The inner-wrapper key travels as the first `Import` parameter, so a
/// `decrypt` session hides it; `encryptedDuplication` objects need both
/// wrappers.
#[test]
fn import_with_encrypted_parameter_and_encrypted_duplication() {
    let Some((mut tpm, _guard)) = connect() else {
        return;
    };
    let parent = storage_parent(&mut tpm, &Public::srk_ecc_p256());
    let mut template = Public::sealed_data(Alg::SHA256);
    template.attributes = template
        .attributes
        .with(ObjectAttributes::ENCRYPTED_DUPLICATION);
    let (public, sens) = keyed_object_from_secret(&template, b"ed", OBJECT_AUTH).unwrap();
    let blob = create_import_blob(
        &parent.public,
        &public,
        &sens,
        Some(SymDefObject::aes256_cfb()),
    )
    .unwrap();

    let salt = salt_key(&parent.public);
    let opts = SessionOptions::new(Alg::SHA256)
        .cipher(SessionCipher::aes128_cfb())
        .attributes(SessionAttributes::continue_session().with(SessionAttributes::DECRYPT))
        .salted(parent.handle, parent.name.as_slice(), &salt);
    let mut s = tpm.start_session(&opts).expect("salted session");
    let private = tpm
        .import(
            parent.handle,
            parent.name.as_slice(),
            &blob,
            &mut Auth::Session {
                session: &mut s,
                auth_value: PARENT_AUTH,
            },
        )
        .expect("import with encrypted encryptionKey");
    tpm.flush_session(s).unwrap();
    let l = tpm
        .load(
            parent.handle,
            parent.name.as_slice(),
            &private,
            &Buffer(public.to_bytes()),
            &mut Auth::Password(PARENT_AUTH),
        )
        .expect("load");
    let got = tpm
        .unseal(
            l.handle,
            l.name.as_slice(),
            &mut Auth::Password(OBJECT_AUTH),
        )
        .unwrap();
    assert_eq!(got, b"ed");
    tpm.flush_context(l.handle).unwrap();

    // A tampered blob is refused.
    let mut bad = blob.clone();
    let last = bad.duplicate.0.len() - 1;
    bad.duplicate.0[last] ^= 1;
    let err = tpm
        .import(
            parent.handle,
            parent.name.as_slice(),
            &bad,
            &mut Auth::Password(PARENT_AUTH),
        )
        .expect_err("tampered");
    assert!(is_tpm_error(&err), "{err:?}");

    tpm.flush_context(parent.handle).unwrap();
}

/// A host-generated ECC P-256 key: a signing key (Load checks that the
/// public point matches the scalar) and a decryption key (proved by salting
/// a session with it).
#[test]
fn import_ecc_p256_keys() {
    let Some((mut tpm, _guard)) = connect() else {
        return;
    };
    let sk = BoxedEcdsaPrivateKey::generate(CurveId::P256, &mut OsRng);
    let d = sk.to_bytes();
    let (sign_pub, sign_sens) =
        ecc_object_from_scalar(&Public::ecc_signing(Alg::SHA256), &d, OBJECT_AUTH).unwrap();
    let (dec_pub, dec_sens) =
        ecc_object_from_scalar(&Public::ecc_decrypt(Alg::SHA256), &d, b"").unwrap();

    for template in parents() {
        let parent = storage_parent(&mut tpm, &template);
        for inner in inner_options() {
            let blob = create_import_blob(&parent.public, &sign_pub, &sign_sens, inner).unwrap();
            let k = import_and_load(&mut tpm, &parent, &blob);
            tpm.flush_context(k.handle).unwrap();

            let blob = create_import_blob(&parent.public, &dec_pub, &dec_sens, inner).unwrap();
            let k = import_and_load(&mut tpm, &parent, &blob);
            prove_decrypt_key(&mut tpm, &k, &parent);
            tpm.flush_context(k.handle).unwrap();
        }
        tpm.flush_context(parent.handle).unwrap();
    }

    // A public point that does not match the scalar is refused at load.
    let parent = storage_parent(&mut tpm, &Public::srk_ecc_p256());
    let other = BoxedEcdsaPrivateKey::generate(CurveId::P256, &mut OsRng);
    let (wrong_pub, _) =
        ecc_object_from_scalar(&Public::ecc_signing(Alg::SHA256), &other.to_bytes(), b"").unwrap();
    let blob = create_import_blob(&parent.public, &wrong_pub, &sign_sens, None).unwrap();
    let res = tpm
        .import(
            parent.handle,
            parent.name.as_slice(),
            &blob,
            &mut Auth::Password(PARENT_AUTH),
        )
        .and_then(|private| {
            tpm.load(
                parent.handle,
                parent.name.as_slice(),
                &private,
                &Buffer(wrong_pub.to_bytes()),
                &mut Auth::Password(PARENT_AUTH),
            )
        });
    match res {
        Ok(l) => {
            tpm.flush_context(l.handle).unwrap();
            panic!("mismatched ECC key pair was accepted");
        }
        // TPM_RC_BINDING: the public and sensitive areas do not match.
        Err(e) => assert!(
            matches!(e, Error::Tpm(rc) if rc.base() == TpmRc(0x0A5)),
            "{e:?}"
        ),
    }
    tpm.flush_context(parent.handle).unwrap();
}

/// An unrestricted RSA-2048 decryption key template (OAEP chosen per use).
fn rsa_decrypt_template() -> Public {
    Public {
        name_alg: Alg::SHA256,
        attributes: ObjectAttributes::empty()
            .with(ObjectAttributes::USER_WITH_AUTH | ObjectAttributes::DECRYPT),
        auth_policy: Buffer::empty(),
        parameters: PublicParms::Rsa {
            symmetric: SymDefObject::null(),
            scheme: AsymScheme::Null,
            key_bits: 2048,
            exponent: 0,
        },
        unique: PublicId::Rsa(Buffer::empty()),
    }
}

/// A host-generated RSA-2048 key, imported both as a signing key and as a
/// decryption key (proved by salting a session with it).
#[test]
fn import_rsa_2048_keys() {
    let Some((mut tpm, _guard)) = connect() else {
        return;
    };
    // Deterministic, so a slow debug-mode keygen is the only cost.
    let mut rng = HmacDrbg::<Sha256>::new(b"sim-credential-rsa", b"import", &[]);
    let sk = BoxedRsaPrivateKey::generate(2048, BoxedUint::from_u64(65537), &mut rng, 20);
    let n = sk.modulus().to_be_bytes(256);
    let p = sk.primes().expect("primes").0.to_be_bytes(128);
    let (sign_pub, sign_sens) =
        rsa_object_from_prime(&Public::rsa_signing(Alg::SHA256), &n, &p, OBJECT_AUTH).unwrap();
    let (dec_pub, dec_sens) = rsa_object_from_prime(&rsa_decrypt_template(), &n, &p, b"").unwrap();

    for template in parents() {
        let parent = storage_parent(&mut tpm, &template);
        for inner in inner_options() {
            let blob = create_import_blob(&parent.public, &sign_pub, &sign_sens, inner).unwrap();
            let k = import_and_load(&mut tpm, &parent, &blob);
            tpm.flush_context(k.handle).unwrap();

            let blob = create_import_blob(&parent.public, &dec_pub, &dec_sens, inner).unwrap();
            let k = import_and_load(&mut tpm, &parent, &blob);
            prove_decrypt_key(&mut tpm, &k, &parent);
            tpm.flush_context(k.handle).unwrap();
        }
        tpm.flush_context(parent.handle).unwrap();
    }
}

/// A host-made HMAC key (`KEYEDHASH`): Load checks `unique` against
/// `H(seedValue || key)`.
#[test]
fn import_hmac_key() {
    let Some((mut tpm, _guard)) = connect() else {
        return;
    };
    let (public, sens) =
        keyed_object_from_secret(&Public::hmac_key(Alg::SHA256), &[0x5C; 32], OBJECT_AUTH).unwrap();
    let parent = storage_parent(&mut tpm, &Public::srk_rsa2048());
    let blob = create_import_blob(&parent.public, &public, &sens, None).unwrap();
    let k = import_and_load(&mut tpm, &parent, &blob);
    tpm.flush_context(k.handle).unwrap();
    tpm.flush_context(parent.handle).unwrap();
}

/// An imported key can itself be the object a credential is bound to.
#[test]
fn credential_for_an_imported_key() {
    let Some((mut tpm, _guard)) = connect() else {
        return;
    };
    let key = storage_parent(&mut tpm, &Public::srk_rsa2048());
    let sk = BoxedEcdsaPrivateKey::generate(CurveId::P256, &mut OsRng);
    let (public, sens) = ecc_object_from_scalar(
        &Public::ecc_signing(Alg::SHA256),
        &sk.to_bytes(),
        OBJECT_AUTH,
    )
    .unwrap();
    let blob = create_import_blob(&key.public, &public, &sens, None).unwrap();
    let obj = import_and_load(&mut tpm, &key, &blob);
    let cred = make_credential(&key.public, obj.name.as_slice(), b"for an imported key").unwrap();
    let got = activate_pw(&mut tpm, &obj, &key, &cred).expect("activate");
    assert_eq!(got, b"for an imported key");
    tpm.flush_context(obj.handle).unwrap();
    tpm.flush_context(key.handle).unwrap();
}

/// `TPM2_Rewrap`: a blob wrapped to parent A is moved to parent B (loaded
/// public-only), then imported and unsealed under B.
///
/// The simulator holds three transient objects, so B is a primary that is
/// flushed and re-created (same template, hence same key) around the rewrap.
#[test]
fn rewrap_moves_a_blob_between_parents() {
    let Some((mut tpm, _guard)) = connect() else {
        return;
    };
    let b = storage_parent(&mut tpm, &Public::srk_rsa2048());
    let (b_public, b_name) = (b.public.clone(), b.name.clone());
    tpm.flush_context(b.handle).unwrap();

    let a = storage_parent(&mut tpm, &Public::srk_ecc_p256());
    let b_ext = tpm.load_external(&b_public, Handle(rh::NULL)).expect("ext");
    assert_eq!(b_ext.name, b_name);

    let data = b"rewrapped";
    let (public, sens) =
        keyed_object_from_secret(&Public::sealed_data(Alg::SHA256), data, OBJECT_AUTH).unwrap();
    let name = public.name().unwrap();
    let mut moved_blobs = Vec::new();
    for inner in inner_options() {
        let blob = create_import_blob(&a.public, &public, &sens, inner).unwrap();
        let rw = tpm
            .rewrap(
                a.handle,
                a.name.as_slice(),
                b_ext.handle,
                b_ext.name.as_slice(),
                &blob.duplicate,
                name.as_slice(),
                &blob.in_sym_seed,
                &mut Auth::Password(PARENT_AUTH),
            )
            .expect("rewrap");
        let mut moved = blob.clone();
        moved.duplicate = rw.duplicate.clone();
        moved.in_sym_seed = rw.out_sym_seed.clone();
        moved_blobs.push(moved);
    }
    tpm.flush_context(b_ext.handle).unwrap();

    let b = storage_parent(&mut tpm, &Public::srk_rsa2048());
    assert_eq!(b.name, b_name, "re-created primary is the same key");
    for moved in &moved_blobs {
        let obj = import_and_load(&mut tpm, &b, moved);
        let got = tpm
            .unseal(
                obj.handle,
                obj.name.as_slice(),
                &mut Auth::Password(OBJECT_AUTH),
            )
            .unwrap();
        assert_eq!(got, data);
        tpm.flush_context(obj.handle).unwrap();

        // The rewrapped blob no longer imports under A.
        let err = tpm
            .import(
                a.handle,
                a.name.as_slice(),
                moved,
                &mut Auth::Password(PARENT_AUTH),
            )
            .expect_err("wrapped to B, not A");
        assert!(is_tpm_error(&err), "{err:?}");
    }
    tpm.flush_context(b.handle).unwrap();
    tpm.flush_context(a.handle).unwrap();
}

/// TODO(policy): `TPM2_Duplicate` authorizes the object in the DUP role,
/// which always needs a policy session (`PolicyCommandCode(TPM_CC_Duplicate)`
/// or `PolicyDuplicationSelect`) matching the object's `authPolicy`. Enable
/// once policy sessions land: create a duplicable child with that policy,
/// `duplicate` it to another parent, and `import` + `unseal` the result
/// (`DuplicateResult::to_import_blob`).
#[test]
#[ignore = "needs policy sessions (PolicyCommandCode) for the DUP role"]
fn duplicate_and_import_end_to_end() {
    unimplemented!("Duplicate needs a policy session");
}
