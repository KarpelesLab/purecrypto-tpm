//! Credential activation and import/duplication against a TPM simulator:
//! host-side `MakeCredential` → `TPM2_ActivateCredential` (RSA and ECC
//! restricted decryption keys, password and HMAC authorization), the TPM's
//! own `TPM2_MakeCredential` as a cross-check, host-built import blobs
//! (ECC P-256 and RSA-2048 keys, sealed data, HMAC keys; outer and
//! inner+outer wrapping) through `TPM2_Import` / `TPM2_Load`,
//! `TPM2_Rewrap`, Endorsement Key credential activation (the EK's USER role
//! by a `PolicySecret(TPM_RH_ENDORSEMENT)` session), `TPM2_Duplicate` of a
//! policy-duplicable key to another parent (outer, caller-keyed inner and
//! TPM-keyed inner wrapping) followed by `Import` / `Load` / `Sign`, and
//! signing with imported keys.
//!
//! An imported decryption key is proved to hold the right private key by
//! salting an HMAC session with it: the session only works if the TPM
//! decrypted the salt with that key. Imported sealed data is proved by
//! unsealing it.
//!
//! Skipped unless `PURECRYPTO_TPM_SIM` names the simulator's data socket (see
//! `tests/common/mod.rs`). Every test flushes what it loads. Wrong-auth
//! attempts only target `noDA` objects, and each test starts with a
//! `TPM2_DictionaryAttackLockReset` so a lockout left by other test binaries
//! does not fail it.

#![cfg(feature = "simulator")]

mod common;

use std::sync::MutexGuard;

use purecrypto::bignum::BoxedUint;
use purecrypto::ec::{BoxedEcdsaPrivateKey, CurveId};
use purecrypto::hash::Sha256;
use purecrypto::rng::{HmacDrbg, OsRng};
use purecrypto::rsa::BoxedRsaPrivateKey;
use purecrypto_tpm::commands::policy::PolicyAuthArgs;
use purecrypto_tpm::credential::{
    ImportBlob, create_import_blob, ecc_object_from_scalar, keyed_object_from_secret,
    make_credential, rsa_object_from_prime,
};
use purecrypto_tpm::marshal::Marshal;
use purecrypto_tpm::policy::PolicyBuilder;
use purecrypto_tpm::session::{SaltKey, Session, SessionCipher, SessionOptions, permanent_name};
use purecrypto_tpm::transport::SimulatorTransport;
use purecrypto_tpm::types::attributes::{ObjectAttributes, SessionAttributes};
use purecrypto_tpm::types::constants::{Alg, cc, rh};
use purecrypto_tpm::types::handles::Handle;
use purecrypto_tpm::types::signature::{SigScheme, Ticket};
use purecrypto_tpm::types::structures::{
    AsymScheme, Buffer, Public, PublicId, PublicParms, SensitiveCreate, SymDefObject,
};
use purecrypto_tpm::verify::verify_digest;
use purecrypto_tpm::{Auth, AuthEntry, Error, Tpm, TpmRc};

/// [`common::connect`], then `TPM2_DictionaryAttackLockReset` (empty
/// lockout auth) so a lockout left behind by other test binaries does not
/// fail these tests. The reset's result is ignored (`sim_policy` tests it).
fn connect() -> Option<(Tpm<SimulatorTransport>, MutexGuard<'static, ()>)> {
    let (mut tpm, guard) = common::connect()?;
    let _ = tpm.dictionary_attack_lock_reset(&mut Auth::Password(b""));
    Some((tpm, guard))
}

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

/// Starts a policy session satisfying the TCG EK policy
/// (`PolicySecret(TPM_RH_ENDORSEMENT)`, proved with the empty endorsement
/// auth).
fn ek_policy_session(tpm: &mut Tpm<SimulatorTransport>) -> Session {
    let mut s = tpm
        .start_policy_session(&SessionOptions::new(Alg::SHA256))
        .expect("policy session");
    tpm.policy_secret(
        &mut s,
        Handle(rh::ENDORSEMENT),
        &permanent_name(Handle(rh::ENDORSEMENT)),
        &PolicyAuthArgs::new(),
        &mut Auth::Password(b""),
    )
    .expect("PolicySecret(endorsement)");
    s
}

/// Credential activation with a real TCG Endorsement Key: the issuer makes
/// the credential host-side from the EK's public area and an attestation
/// key's Name; the TPM releases it with the AK authorized by password or
/// HMAC (ADMIN role) and the EK by a `PolicySecret(TPM_RH_ENDORSEMENT)`
/// session (USER role; the EK templates clear `userWithAuth`).
fn ek_credential_activation_with(ek_template: Public) {
    let Some((mut tpm, _guard)) = connect() else {
        return;
    };
    let ek = tpm
        .create_primary(
            Handle(rh::ENDORSEMENT),
            &SensitiveCreate::default(),
            &ek_template,
            &mut Auth::Password(b""),
        )
        .expect("create EK");
    let ek_public = ek.public_area().expect("EK public");
    assert!(
        !ek_public
            .attributes
            .contains(ObjectAttributes::USER_WITH_AUTH)
    );

    // The credentialed key: a restricted signing key (an AK) under the SRK.
    // The simulator holds three transient objects, so the SRK goes once the
    // AK is loaded.
    let srk = storage_parent(&mut tpm, &Public::srk_ecc_p256());
    let ak = child(&mut tpm, &srk, &Public::ecc_restricted_signing(Alg::SHA256));
    tpm.flush_context(srk.handle).unwrap();

    let secret = b"EK-protected credential";
    let cred = make_credential(&ek_public, ak.name.as_slice(), secret).expect("make");

    // Without the policy assertion the EK refuses.
    let mut pol = tpm
        .start_policy_session(&SessionOptions::new(Alg::SHA256))
        .unwrap();
    let err = tpm
        .activate_credential(
            ak.handle,
            ak.name.as_slice(),
            ek.handle,
            ek.name.as_slice(),
            &cred,
            &mut Auth::Multi(vec![
                AuthEntry::Password(OBJECT_AUTH),
                AuthEntry::Session {
                    session: &mut pol,
                    auth_value: b"",
                },
            ]),
        )
        .expect_err("EK without PolicySecret");
    assert!(
        matches!(err, Error::Tpm(rc) if rc.base() == TpmRc(0x09D)),
        "{err:?}"
    );
    tpm.flush_session(pol).unwrap();

    // Password for the AK, policy session for the EK.
    let mut pol = ek_policy_session(&mut tpm);
    let got = tpm
        .activate_credential(
            ak.handle,
            ak.name.as_slice(),
            ek.handle,
            ek.name.as_slice(),
            &cred,
            &mut Auth::Multi(vec![
                AuthEntry::Password(OBJECT_AUTH),
                AuthEntry::Session {
                    session: &mut pol,
                    auth_value: b"",
                },
            ]),
        )
        .expect("activate with the EK policy");
    assert_eq!(&got[..], secret);

    // HMAC session for the AK, and the TPM's own MakeCredential with the EK
    // (only its public half is used). The policy session is reused: the
    // assertion is repeated after each use.
    let on_tpm = tpm
        .make_credential(
            ek.handle,
            ek.name.as_slice(),
            secret,
            ak.name.as_slice(),
            &mut Auth::None,
        )
        .expect("TPM2_MakeCredential");
    tpm.policy_secret(
        &mut pol,
        Handle(rh::ENDORSEMENT),
        &permanent_name(Handle(rh::ENDORSEMENT)),
        &PolicyAuthArgs::new(),
        &mut Auth::Password(b""),
    )
    .unwrap();
    let mut hmac = tpm.start_hmac_session(Alg::SHA256).unwrap();
    let got = tpm
        .activate_credential(
            ak.handle,
            ak.name.as_slice(),
            ek.handle,
            ek.name.as_slice(),
            &on_tpm,
            &mut Auth::Multi(vec![
                AuthEntry::Session {
                    session: &mut hmac,
                    auth_value: OBJECT_AUTH,
                },
                AuthEntry::Session {
                    session: &mut pol,
                    auth_value: b"",
                },
            ]),
        )
        .expect("activate with HMAC + EK policy");
    assert_eq!(&got[..], secret);

    // A credential for another Name fails the integrity check.
    let mut other = ak.name.as_slice().to_vec();
    *other.last_mut().unwrap() ^= 1;
    let wrong = make_credential(&ek_public, &other, secret).unwrap();
    tpm.policy_secret(
        &mut pol,
        Handle(rh::ENDORSEMENT),
        &permanent_name(Handle(rh::ENDORSEMENT)),
        &PolicyAuthArgs::new(),
        &mut Auth::Password(b""),
    )
    .unwrap();
    let err = tpm
        .activate_credential(
            ak.handle,
            ak.name.as_slice(),
            ek.handle,
            ek.name.as_slice(),
            &wrong,
            &mut Auth::Multi(vec![
                AuthEntry::Session {
                    session: &mut hmac,
                    auth_value: OBJECT_AUTH,
                },
                AuthEntry::Session {
                    session: &mut pol,
                    auth_value: b"",
                },
            ]),
        )
        .expect_err("credential for another Name");
    assert!(is_tpm_error(&err), "{err:?}");

    tpm.flush_session(hmac).unwrap();
    tpm.flush_session(pol).unwrap();
    tpm.flush_context(ak.handle).unwrap();
    tpm.flush_context(ek.handle).unwrap();
}

#[test]
fn ek_credential_activation() {
    ek_credential_activation_with(Public::ek_ecc_p256());
}

#[test]
fn ek_credential_activation_rsa() {
    ek_credential_activation_with(Public::ek_rsa2048());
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
            sign_and_verify(&mut tpm, &k, &SigScheme::Ecdsa { hash: Alg::SHA256 });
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
            sign_and_verify(&mut tpm, &k, &SigScheme::Rsassa { hash: Alg::SHA256 });
            sign_and_verify(&mut tpm, &k, &SigScheme::Rsapss { hash: Alg::SHA256 });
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

/// Signs a fresh digest with the loaded signing key `key` (auth
/// [`OBJECT_AUTH`]) and checks the signature host-side against its public
/// area; a different digest must not verify.
fn sign_and_verify(tpm: &mut Tpm<SimulatorTransport>, key: &Loaded, scheme: &SigScheme) {
    use purecrypto::hash::Digest;
    let digest = Sha256::digest(b"signed by a moved key").as_ref().to_vec();
    let sig = tpm
        .sign(
            key.handle,
            key.name.as_slice(),
            &digest,
            scheme,
            &Ticket::null_hashcheck(),
            &mut Auth::Password(OBJECT_AUTH),
        )
        .expect("sign");
    verify_digest(&key.public, &digest, &sig).expect("host-side verification");
    let mut other = digest.clone();
    other[0] ^= 1;
    assert!(verify_digest(&key.public, &other, &sig).is_err());
}

/// A duplicable variant of `template`: `fixedTPM` and `fixedParent` clear,
/// `noDA` set (the negative tests try a password in the DUP role), and
/// `authPolicy = policy`.
fn duplicable(template: Public, policy: &[u8]) -> Public {
    let mut t = template;
    t.attributes = ObjectAttributes(
        (t.attributes.0 & !(ObjectAttributes::FIXED_TPM | ObjectAttributes::FIXED_PARENT))
            | ObjectAttributes::NO_DA,
    );
    t.auth_policy = Buffer::from(policy);
    t
}

/// `TPM2_Duplicate` end to end: a key whose `authPolicy` is
/// `PolicyCommandCode(TPM2_Duplicate)` is duplicated from parent A to
/// parent B (loaded public-only), with an outer wrapper only, with an inner
/// wrapper keyed by the caller (`encryptionKeyIn`), and with an inner
/// wrapper keyed by the TPM (`encryptionKeyOut`). Each blob is imported
/// under B, loaded and used to sign. A second key, limited to B by
/// `PolicyDuplicationSelect`, takes the same path.
///
/// The simulator holds three transient objects, so B is a primary that is
/// flushed and re-created (same template, hence same key) around the
/// duplication.
#[test]
fn duplicate_and_import_end_to_end() {
    let Some((mut tpm, _guard)) = connect() else {
        return;
    };
    let b = storage_parent(&mut tpm, &Public::srk_rsa2048());
    let (b_public, b_name) = (b.public.clone(), b.name.clone());
    tpm.flush_context(b.handle).unwrap();

    let a = storage_parent(&mut tpm, &Public::srk_ecc_p256());
    let b_ext = tpm.load_external(&b_public, Handle(rh::NULL)).expect("ext");
    assert_eq!(b_ext.name, b_name);

    let dup_policy = PolicyBuilder::new(Alg::SHA256)
        .unwrap()
        .command_code(cc::DUPLICATE)
        .into_digest();
    let key = child(
        &mut tpm,
        &a,
        &duplicable(Public::ecc_signing(Alg::SHA256), &dup_policy),
    );

    // The DUP role always needs a policy session: the correct password is
    // refused, and so is a policy session without the assertion.
    let err = tpm
        .duplicate(
            key.handle,
            key.name.as_slice(),
            b_ext.handle,
            b_ext.name.as_slice(),
            &[],
            &SymDefObject::null(),
            &mut Auth::Password(OBJECT_AUTH),
        )
        .expect_err("password in the DUP role");
    assert!(is_tpm_error(&err), "{err:?}");
    let mut s = tpm
        .start_policy_session(&SessionOptions::new(Alg::SHA256))
        .unwrap();
    let err = tpm
        .duplicate(
            key.handle,
            key.name.as_slice(),
            b_ext.handle,
            b_ext.name.as_slice(),
            &[],
            &SymDefObject::null(),
            &mut Auth::Session {
                session: &mut s,
                auth_value: b"",
            },
        )
        .expect_err("policy session without PolicyCommandCode");
    assert!(
        matches!(err, Error::Tpm(rc) if rc.base() == TpmRc(0x09D)),
        "{err:?}"
    );

    let inner_key = [0x5Au8; 16];
    let cases: [(&[u8], SymDefObject); 3] = [
        (&[], SymDefObject::null()),
        (&inner_key, SymDefObject::aes128_cfb()),
        (&[], SymDefObject::aes128_cfb()),
    ];
    let mut blobs = Vec::new();
    for (key_in, sym) in cases {
        tpm.policy_command_code(&mut s, cc::DUPLICATE).unwrap();
        let d = tpm
            .duplicate(
                key.handle,
                key.name.as_slice(),
                b_ext.handle,
                b_ext.name.as_slice(),
                key_in,
                &sym,
                &mut Auth::Session {
                    session: &mut s,
                    auth_value: b"",
                },
            )
            .expect("duplicate");
        let tpm_keyed = key_in.is_empty() && sym != SymDefObject::null();
        assert_eq!(d.encryption_key_out.len(), if tpm_keyed { 16 } else { 0 });
        assert!(!d.out_sym_seed.is_empty(), "outer wrapper to B");
        let enc = (!key_in.is_empty()).then_some(key_in);
        blobs.push(d.to_import_blob(key.public.clone(), enc, sym));
    }
    tpm.flush_context(key.handle).unwrap();

    // PolicyDuplicationSelect: duplication only to B (any object Name, so
    // the policy does not depend on the key's own Name).
    let select_policy = PolicyBuilder::new(Alg::SHA256)
        .unwrap()
        .duplication_select(&[], b_name.as_slice(), false)
        .into_digest();
    let key2 = child(
        &mut tpm,
        &a,
        &duplicable(Public::ecc_signing(Alg::SHA256), &select_policy),
    );
    tpm.policy_duplication_select(&mut s, key2.name.as_slice(), b_name.as_slice(), false)
        .unwrap();
    let d = tpm
        .duplicate(
            key2.handle,
            key2.name.as_slice(),
            b_ext.handle,
            b_ext.name.as_slice(),
            &inner_key,
            &SymDefObject::aes128_cfb(),
            &mut Auth::Session {
                session: &mut s,
                auth_value: b"",
            },
        )
        .expect("duplicate under PolicyDuplicationSelect");
    blobs.push(d.to_import_blob(
        key2.public.clone(),
        Some(&inner_key),
        SymDefObject::aes128_cfb(),
    ));
    // The selection names B: the same assertion cannot duplicate to A.
    tpm.policy_duplication_select(&mut s, key2.name.as_slice(), b_name.as_slice(), false)
        .unwrap();
    let err = tpm
        .duplicate(
            key2.handle,
            key2.name.as_slice(),
            a.handle,
            a.name.as_slice(),
            &[],
            &SymDefObject::null(),
            &mut Auth::Session {
                session: &mut s,
                auth_value: b"",
            },
        )
        .expect_err("duplicate to a parent outside the selection");
    assert!(is_tpm_error(&err), "{err:?}");
    tpm.flush_session(s).unwrap();
    tpm.flush_context(key2.handle).unwrap();
    tpm.flush_context(b_ext.handle).unwrap();

    // Under B: import, load (the TPM checks the private half against the
    // public area) and sign.
    let b = storage_parent(&mut tpm, &Public::srk_rsa2048());
    assert_eq!(b.name, b_name, "re-created primary is the same key");
    for blob in &blobs {
        let k = import_and_load(&mut tpm, &b, blob);
        sign_and_verify(&mut tpm, &k, &SigScheme::Ecdsa { hash: Alg::SHA256 });
        tpm.flush_context(k.handle).unwrap();
    }
    // An inner-wrapped blob needs its key.
    let mut no_key = blobs[1].clone();
    no_key.encryption_key = Buffer(vec![0xA5; 16]);
    let err = tpm
        .import(
            b.handle,
            b.name.as_slice(),
            &no_key,
            &mut Auth::Password(PARENT_AUTH),
        )
        .expect_err("wrong inner key");
    assert!(is_tpm_error(&err), "{err:?}");
    // The blobs are wrapped to B, not A.
    let err = tpm
        .import(
            a.handle,
            a.name.as_slice(),
            &blobs[0],
            &mut Auth::Password(PARENT_AUTH),
        )
        .expect_err("wrapped to B, not A");
    assert!(is_tpm_error(&err), "{err:?}");
    tpm.flush_context(b.handle).unwrap();
    tpm.flush_context(a.handle).unwrap();
}
