//! Policy-session integration tests against a TPM simulator: trial-session
//! digests against the host calculator, PCR-sealed data, the TCG EK policy
//! (PolicySecret on the endorsement hierarchy), PolicyOR, PolicyAuthValue /
//! PolicyPassword with PolicyCommandCode, parameter encryption through a
//! policy session, and the policy-only NV commands `NV_ChangeAuth` and
//! `NV_UndefineSpaceSpecial`.
//!
//! Skipped unless `PURECRYPTO_TPM_SIM` names the simulator socket; see
//! `tests/common/mod.rs`. Every test flushes what it loads, and PCR 16 is
//! reset before and after the tests that use it.

#![cfg(feature = "simulator")]

mod common;

use std::cell::RefCell;
use std::rc::Rc;

use common::connect;
use purecrypto_tpm::commands::policy::PolicyAuthArgs;
use purecrypto_tpm::policy::{NvOp, PolicyBuilder, policy_signed_ahash};
use purecrypto_tpm::session::{
    SaltKey, Session, SessionCipher, SessionOptions, SessionType, permanent_name,
};
use purecrypto_tpm::transport::{SimulatorTransport, Transport};
use purecrypto_tpm::types::attributes::{ObjectAttributes, SessionAttributes};
use purecrypto_tpm::types::constants::{Alg, cc, rh};
use purecrypto_tpm::types::handles::Handle;
use purecrypto_tpm::types::nv::{NvAttributes, NvIndex, NvPublic, NvType};
use purecrypto_tpm::types::structures::{
    Buffer, EK_POLICY_A_SHA256, PcrSelection, PcrSelectionList, Public, PublicId, SensitiveCreate,
};
use purecrypto_tpm::{Auth, AuthEntry, Error, Tpm};

use purecrypto_tpm::commands::nv::NvAuthHandle;

const PCR: u32 = 16;

/// `TPM_RC_POLICY_FAIL`.
const RC_POLICY_FAIL: u32 = 0x09D;
/// `TPM_RC_VALUE`.
const RC_VALUE: u32 = 0x084;

fn rc_base(e: &Error) -> u32 {
    match e {
        Error::Tpm(rc) => rc.base().raw(),
        other => panic!("expected a TPM error, got {other:?}"),
    }
}

/// `TPM2_PCR_Reset(pcr)` with an empty password, sent as a raw frame
/// (`TPM_CC_PCR_Reset` = 0x13D; PCR 16 is resettable from locality 0).
fn pcr_reset<T: Transport>(tpm: &mut Tpm<T>, pcr: u32) {
    let mut f = Vec::new();
    f.extend_from_slice(&0x8002u16.to_be_bytes());
    f.extend_from_slice(&27u32.to_be_bytes());
    f.extend_from_slice(&0x0000_013Du32.to_be_bytes());
    f.extend_from_slice(&pcr.to_be_bytes());
    f.extend_from_slice(&9u32.to_be_bytes()); // authorizationSize
    f.extend_from_slice(&rh::PW.to_be_bytes());
    f.extend_from_slice(&0u16.to_be_bytes()); // nonce
    f.push(0x01); // continueSession
    f.extend_from_slice(&0u16.to_be_bytes()); // hmac
    assert_eq!(f.len(), 27);
    let resp = tpm.transport_mut().transmit(&f).expect("PCR_Reset");
    let rc = u32::from_be_bytes(resp[6..10].try_into().unwrap());
    assert_eq!(rc, 0, "PCR_Reset rc {rc:#x}");
}

fn pcr16() -> PcrSelectionList {
    PcrSelectionList(vec![PcrSelection::single(Alg::SHA256, PCR as u8)])
}

fn srk<T: Transport>(tpm: &mut Tpm<T>) -> purecrypto_tpm::commands::CreatePrimaryResult {
    tpm.create_primary(
        Handle(rh::OWNER),
        &SensitiveCreate::default(),
        &Public::ecc_storage_parent(Alg::SHA256),
        &mut Auth::Password(b""),
    )
    .expect("create_primary")
}

/// A sealed-data template with `authPolicy = policy`, `userWithAuth` clear
/// (so only a policy session can authorize the USER role) and `noDA` (so
/// the negative tests cannot trip dictionary-attack lockout).
fn policy_sealed(policy: &[u8]) -> Public {
    let mut p = Public::sealed_data(Alg::SHA256);
    p.auth_policy = Buffer::from(policy);
    p.attributes = ObjectAttributes(
        (p.attributes.0 & !ObjectAttributes::USER_WITH_AUTH) | ObjectAttributes::NO_DA,
    );
    p
}

/// Seals `secret` under `parent` with auth `auth` and template `template`,
/// returning the loaded object's handle and Name.
fn seal<T: Transport>(
    tpm: &mut Tpm<T>,
    parent: &purecrypto_tpm::commands::CreatePrimaryResult,
    template: &Public,
    secret: &[u8],
    auth: &[u8],
) -> (Handle, Buffer) {
    let blob = tpm
        .create(
            parent.handle,
            parent.name.as_slice(),
            &SensitiveCreate {
                user_auth: Buffer::from(auth),
                data: Buffer::from(secret),
            },
            template,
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
    (obj.handle, obj.name)
}

fn policy_session<T: Transport>(tpm: &mut Tpm<T>) -> Session {
    tpm.start_policy_session(&SessionOptions::new(Alg::SHA256))
        .expect("policy session")
}

/// A host P-256 key loaded as a public-only external key, plus a helper to
/// produce `TPMT_SIGNATURE` (ECDSA/SHA-256) over a digest.
struct ExtKey {
    sk: purecrypto::ec::ecdsa::EcdsaPrivateKey,
    handle: Handle,
    name: Buffer,
}

impl ExtKey {
    fn load<T: Transport>(tpm: &mut Tpm<T>) -> Self {
        use purecrypto::hash::Sha256;
        use purecrypto::rng::HmacDrbg;
        let mut rng = HmacDrbg::<Sha256>::new(b"policy-signed-test-key", b"nonce", &[]);
        let sk = purecrypto::ec::ecdsa::EcdsaPrivateKey::generate(&mut rng);
        let sec1 = sk.public_key().to_sec1();
        let mut public = Public::ecc_signing(Alg::SHA256);
        public.attributes =
            ObjectAttributes(ObjectAttributes::USER_WITH_AUTH | ObjectAttributes::SIGN_ENCRYPT);
        public.unique = PublicId::Ecc {
            x: Buffer::from(&sec1[1..33]),
            y: Buffer::from(&sec1[33..65]),
        };
        let r = tpm
            .load_external(&public, Handle(rh::NULL))
            .expect("load_external");
        assert_eq!(r.name, public.name().unwrap());
        ExtKey {
            sk,
            handle: r.handle,
            name: r.name,
        }
    }

    fn sign(&self, digest: &[u8]) -> Vec<u8> {
        use purecrypto::hash::Sha256;
        let sig = self.sk.sign_prehash::<Sha256>(digest).expect("sign");
        let mut out = Vec::new();
        out.extend_from_slice(&Alg::ECDSA.raw().to_be_bytes()); // sigAlg
        out.extend_from_slice(&Alg::SHA256.raw().to_be_bytes()); // hash
        for part in [sig.r_bytes(), sig.s_bytes()] {
            out.extend_from_slice(&(part.len() as u16).to_be_bytes());
            out.extend_from_slice(&part);
        }
        out
    }
}

#[test]
fn trial_digests_match_host_calculator() {
    let Some((mut tpm, _guard)) = connect() else {
        return;
    };
    pcr_reset(&mut tpm, PCR);
    let pcr_value = tpm
        .pcr_read_one(Alg::SHA256, PCR as u8)
        .expect("pcr_read")
        .expect("pcr 16 present");
    let ext = ExtKey::load(&mut tpm);
    let mut t = tpm
        .start_trial_session(&SessionOptions::new(Alg::SHA256))
        .expect("trial session");
    assert_eq!(t.session_type(), SessionType::Trial);
    let zero = vec![0u8; 32];
    assert_eq!(tpm.policy_get_digest(&mut t).unwrap(), zero);

    // The EK policy first: PolicySecret(TPM_RH_ENDORSEMENT).
    let endorsement = permanent_name(Handle(rh::ENDORSEMENT));
    tpm.policy_secret(
        &mut t,
        Handle(rh::ENDORSEMENT),
        &endorsement,
        &PolicyAuthArgs::new(),
        &mut Auth::Password(b""),
    )
    .expect("policy_secret");
    assert_eq!(tpm.policy_get_digest(&mut t).unwrap(), EK_POLICY_A_SHA256);
    tpm.policy_restart(&mut t).expect("restart");
    assert_eq!(tpm.policy_get_digest(&mut t).unwrap(), zero);

    // A long chain of assertions.
    let owner = permanent_name(Handle(rh::OWNER));
    tpm.policy_pcr(&mut t, &pcr16(), &[]).expect("policy_pcr");
    tpm.policy_secret(
        &mut t,
        Handle(rh::OWNER),
        &owner,
        &PolicyAuthArgs::new().policy_ref(b"secret-ref"),
        &mut Auth::Password(b""),
    )
    .expect("policy_secret owner");
    // A trial session does not check the signature, but this one is valid.
    let ahash = policy_signed_ahash(Alg::SHA256, &[], 0, &[], b"signed-ref").unwrap();
    tpm.policy_signed(
        &mut t,
        ext.handle,
        ext.name.as_slice(),
        &PolicyAuthArgs::new().policy_ref(b"signed-ref"),
        &ext.sign(&ahash),
    )
    .expect("policy_signed");
    tpm.policy_auth_value(&mut t).expect("auth_value");
    tpm.policy_command_code(&mut t, cc::UNSEAL).expect("cc");
    tpm.policy_password(&mut t).expect("password");
    tpm.policy_locality(&mut t, 0x01).expect("locality");
    tpm.policy_nv_written(&mut t, true).expect("nv_written");
    let expect = PolicyBuilder::new(Alg::SHA256)
        .unwrap()
        .pcr(&pcr16(), &[pcr_value.as_slice()])
        .secret(&owner, b"secret-ref")
        .signed(ext.name.as_slice(), b"signed-ref")
        .auth_value()
        .command_code(cc::UNSEAL)
        .password()
        .locality(0x01)
        .nv_written(true);
    assert_eq!(tpm.policy_get_digest(&mut t).unwrap(), expect.digest());

    // PolicyOR (a trial session accepts any current digest) + PolicyCpHash.
    let a = PolicyBuilder::new(Alg::SHA256).unwrap().auth_value();
    let b = PolicyBuilder::new(Alg::SHA256)
        .unwrap()
        .command_code(cc::NV_CHANGE_AUTH);
    tpm.policy_or(&mut t, &[a.digest(), b.digest()])
        .expect("policy_or");
    let cp = [0x5Au8; 32];
    tpm.policy_cp_hash(&mut t, &cp).expect("cp_hash");
    let expect = expect.or(&[a.digest(), b.digest()]).unwrap().cp_hash(&cp);
    assert_eq!(tpm.policy_get_digest(&mut t).unwrap(), expect.digest());

    // PolicyNameHash, PolicyDuplicationSelect (each after a restart, as they
    // conflict with a recorded cpHash/nameHash).
    let nh = [0xA5u8; 32];
    tpm.policy_restart(&mut t).unwrap();
    tpm.policy_name_hash(&mut t, &nh).expect("name_hash");
    assert_eq!(
        tpm.policy_get_digest(&mut t).unwrap(),
        PolicyBuilder::new(Alg::SHA256)
            .unwrap()
            .name_hash(&nh)
            .digest()
    );
    for include in [true, false] {
        tpm.policy_restart(&mut t).unwrap();
        tpm.policy_duplication_select(&mut t, ext.name.as_slice(), &owner, include)
            .expect("duplication_select");
        assert_eq!(
            tpm.policy_get_digest(&mut t).unwrap(),
            PolicyBuilder::new(Alg::SHA256)
                .unwrap()
                .duplication_select(ext.name.as_slice(), &owner, include)
                .digest(),
            "include_object = {include}"
        );
    }

    // PolicyAuthorize with a null ticket (accepted by trial sessions only).
    tpm.policy_restart(&mut t).unwrap();
    tpm.policy_auth_value(&mut t).unwrap();
    let approved = tpm.policy_get_digest(&mut t).unwrap();
    tpm.policy_authorize(&mut t, &approved, b"az-ref", ext.name.as_slice(), None)
        .expect("policy_authorize");
    assert_eq!(
        tpm.policy_get_digest(&mut t).unwrap(),
        PolicyBuilder::new(Alg::SHA256)
            .unwrap()
            .auth_value()
            .authorize(ext.name.as_slice(), b"az-ref")
            .digest()
    );

    // PolicyNV against a real (owner-defined) index.
    let attrs = NvAttributes::new(NvType::Ordinary)
        .with(NvAttributes::OWNERWRITE)
        .with(NvAttributes::OWNERREAD)
        .with(NvAttributes::NO_DA);
    let idx = tpm
        .nv_define_space(
            Handle(rh::OWNER),
            b"",
            &NvPublic::new(Handle(0x0150_0F10), Alg::SHA256, attrs, 8),
            &mut Auth::Password(b""),
        )
        .expect("define");
    tpm.policy_restart(&mut t).unwrap();
    let r = tpm.policy_nv(
        &mut t,
        NvAuthHandle::Owner,
        &idx,
        &[0, 0, 0, 7],
        2,
        NvOp::UnsignedLe,
        &mut Auth::Password(b""),
    );
    let got = tpm.policy_get_digest(&mut t);
    tpm.nv_undefine_space(Handle(rh::OWNER), &idx, &mut Auth::Password(b""))
        .expect("undefine");
    r.expect("policy_nv");
    assert_eq!(
        got.unwrap(),
        PolicyBuilder::new(Alg::SHA256)
            .unwrap()
            .nv(idx.name(), &[0, 0, 0, 7], 2, NvOp::UnsignedLe)
            .digest()
    );

    // A trial session cannot authorize anything; an HMAC session is no
    // policy session.
    let mut h = tpm.start_hmac_session(Alg::SHA256).unwrap();
    assert!(tpm.policy_auth_value(&mut h).is_err());
    tpm.flush_session(h).unwrap();
    tpm.flush_session(t).unwrap();
    tpm.flush_context(ext.handle).unwrap();
}

#[test]
fn seal_to_pcr16_unseal_fails_after_extend() {
    let Some((mut tpm, _guard)) = connect() else {
        return;
    };
    pcr_reset(&mut tpm, PCR);
    let value = tpm.pcr_read_one(Alg::SHA256, PCR as u8).unwrap().unwrap();
    let policy = PolicyBuilder::new(Alg::SHA256)
        .unwrap()
        .pcr(&pcr16(), &[value.as_slice()])
        .into_digest();
    let parent = srk(&mut tpm);
    let secret = b"sealed to PCR 16";
    let (obj, name) = seal(&mut tpm, &parent, &policy_sealed(&policy), secret, b"");

    // Password authorization is refused: userWithAuth is clear.
    assert!(
        tpm.unseal(obj, name.as_slice(), &mut Auth::Password(b""))
            .is_err()
    );

    // The policy session satisfies the PCR policy; it survives (with
    // continueSession) and is reused.
    let mut s = policy_session(&mut tpm);
    for _ in 0..2 {
        tpm.policy_pcr(&mut s, &pcr16(), &[]).expect("policy_pcr");
        let out = tpm
            .unseal(
                obj,
                name.as_slice(),
                &mut Auth::Session {
                    session: &mut s,
                    auth_value: b"",
                },
            )
            .expect("unseal under PCR policy");
        assert_eq!(out, secret);
    }

    // Without asserting PolicyPCR again the digest is back to zero.
    let e = tpm
        .unseal(
            obj,
            name.as_slice(),
            &mut Auth::Session {
                session: &mut s,
                auth_value: b"",
            },
        )
        .unwrap_err();
    assert_eq!(rc_base(&e), RC_POLICY_FAIL, "{e}");

    // Extend PCR 16. (PCR 16 is in the PC Client TPM_PT_PCR_NO_INCREMENT
    // set, so an *already asserted* PolicyPCR is not invalidated by the
    // update counter — TPM_RC_PCR_CHANGED applies to counted PCRs only. The
    // policy has to be asserted after the change to see it.)
    tpm.pcr_extend(
        PCR,
        &[(Alg::SHA256, &[0x42u8; 32])],
        &mut Auth::Password(b""),
    )
    .expect("extend");

    // With the new PCR value the policy digest no longer matches.
    tpm.policy_restart(&mut s).unwrap();
    tpm.policy_pcr(&mut s, &pcr16(), &[]).unwrap();
    let e = tpm
        .unseal(
            obj,
            name.as_slice(),
            &mut Auth::Session {
                session: &mut s,
                auth_value: b"",
            },
        )
        .unwrap_err();
    assert_eq!(rc_base(&e), RC_POLICY_FAIL, "{e}");

    // Explicit pcrDigest of the *old* value: refused at PolicyPCR time.
    let old_digest = purecrypto_tpm_sha256(value.as_slice());
    tpm.policy_restart(&mut s).unwrap();
    let e = tpm.policy_pcr(&mut s, &pcr16(), &old_digest).unwrap_err();
    assert_eq!(rc_base(&e), RC_VALUE, "{e}");

    tpm.flush_session(s).unwrap();
    tpm.flush_context(obj).unwrap();
    tpm.flush_context(parent.handle).unwrap();
    pcr_reset(&mut tpm, PCR);
}

fn purecrypto_tpm_sha256(data: &[u8]) -> Vec<u8> {
    use purecrypto::hash::{Digest, Sha256};
    Sha256::digest(data).as_ref().to_vec()
}

#[test]
fn ek_policy_secret_authorizes_ek_as_parent() {
    let Some((mut tpm, _guard)) = connect() else {
        return;
    };
    let ek = tpm
        .create_primary(
            Handle(rh::ENDORSEMENT),
            &SensitiveCreate::default(),
            &Public::ek_rsa2048(),
            &mut Auth::Password(b""),
        )
        .expect("create EK");
    let ek_public = ek.public_area().unwrap();
    assert_eq!(ek_public.auth_policy.as_slice(), EK_POLICY_A_SHA256);
    // The EK as a salt key, its Name checked against its public area.
    let salt = SaltKey::from_public_checked(&ek_public, ek.name.as_slice()).unwrap();
    assert!(SaltKey::from_public_checked(&ek_public, &[0u8; 34]).is_err());

    // A salted HMAC session (EK salt) authorizes PolicySecret(endorsement).
    let mut hmac = tpm
        .start_session(&SessionOptions::new(Alg::SHA256).salted(
            ek.handle,
            ek.name.as_slice(),
            &salt,
        ))
        .expect("EK-salted HMAC session");
    // A policy session, also EK-salted, that encrypts the first command
    // parameter (TPM2B_SENSITIVE_CREATE) of the command it authorizes.
    let mut pol = tpm
        .start_policy_session(
            &SessionOptions::new(Alg::SHA256)
                .cipher(SessionCipher::aes128_cfb())
                .attributes(
                    SessionAttributes::continue_session()
                        .with(SessionAttributes::DECRYPT | SessionAttributes::ENCRYPT),
                )
                .salted(ek.handle, ek.name.as_slice(), &salt),
        )
        .expect("EK-salted policy session");
    let endorsement = permanent_name(Handle(rh::ENDORSEMENT));

    // Without the policy, the EK refuses to act as a parent.
    let e = tpm
        .create(
            ek.handle,
            ek.name.as_slice(),
            &SensitiveCreate::default(),
            &Public::sealed_data(Alg::SHA256),
            &mut Auth::Session {
                session: &mut pol,
                auth_value: b"",
            },
        )
        .unwrap_err();
    assert_eq!(rc_base(&e), RC_POLICY_FAIL, "{e}");

    let secret = b"sealed under the EK";
    let sensitive = SensitiveCreate {
        user_auth: Buffer::from(&b"child"[..]),
        data: Buffer::from(&secret[..]),
    };
    tpm.policy_secret(
        &mut pol,
        Handle(rh::ENDORSEMENT),
        &endorsement,
        &PolicyAuthArgs::new(),
        &mut Auth::Session {
            session: &mut hmac,
            auth_value: b"",
        },
    )
    .expect("PolicySecret(endorsement)");
    let blob = tpm
        .create(
            ek.handle,
            ek.name.as_slice(),
            &sensitive,
            &Public::sealed_data(Alg::SHA256),
            &mut Auth::Session {
                session: &mut pol,
                auth_value: b"",
            },
        )
        .expect("create under the EK by policy");

    // The policy was consumed; assert it again (with the session nonce) for
    // the Load.
    tpm.policy_secret(
        &mut pol,
        Handle(rh::ENDORSEMENT),
        &endorsement,
        &PolicyAuthArgs::new().with_nonce_tpm(),
        &mut Auth::Password(b""),
    )
    .expect("PolicySecret again");
    let obj = tpm
        .load(
            ek.handle,
            ek.name.as_slice(),
            &blob.private,
            &blob.public,
            &mut Auth::Session {
                session: &mut pol,
                auth_value: b"",
            },
        )
        .expect("load under the EK by policy");
    let out = tpm
        .unseal(
            obj.handle,
            obj.name.as_slice(),
            &mut Auth::Session {
                session: &mut hmac,
                auth_value: b"child",
            },
        )
        .expect("unseal");
    assert_eq!(out, secret);

    tpm.flush_session(pol).unwrap();
    tpm.flush_session(hmac).unwrap();
    tpm.flush_context(obj.handle).unwrap();
    tpm.flush_context(ek.handle).unwrap();
}

#[test]
fn policy_or_between_two_branches() {
    let Some((mut tpm, _guard)) = connect() else {
        return;
    };
    let owner = permanent_name(Handle(rh::OWNER));
    let branch_a = PolicyBuilder::new(Alg::SHA256)
        .unwrap()
        .auth_value()
        .command_code(cc::UNSEAL)
        .into_digest();
    let branch_b = PolicyBuilder::new(Alg::SHA256)
        .unwrap()
        .secret(&owner, b"")
        .into_digest();
    let policy = PolicyBuilder::new(Alg::SHA256)
        .unwrap()
        .or(&[&branch_a, &branch_b])
        .unwrap()
        .into_digest();
    let parent = srk(&mut tpm);
    let secret = b"either branch opens me";
    let auth = b"branch-a-auth";
    let (obj, name) = seal(&mut tpm, &parent, &policy_sealed(&policy), secret, auth);
    let branches: [&[u8]; 2] = [&branch_a, &branch_b];

    let mut s = policy_session(&mut tpm);
    // Branch A: PolicyAuthValue + PolicyCommandCode(Unseal).
    tpm.policy_auth_value(&mut s).unwrap();
    tpm.policy_command_code(&mut s, cc::UNSEAL).unwrap();
    tpm.policy_or(&mut s, &branches).expect("or (A)");
    let out = tpm
        .unseal(
            obj,
            name.as_slice(),
            &mut Auth::Session {
                session: &mut s,
                auth_value: auth,
            },
        )
        .expect("unseal via branch A");
    assert_eq!(out, secret);

    // Branch B: PolicySecret(owner); no object auth needed.
    tpm.policy_secret(
        &mut s,
        Handle(rh::OWNER),
        &owner,
        &PolicyAuthArgs::new(),
        &mut Auth::Password(b""),
    )
    .unwrap();
    tpm.policy_or(&mut s, &branches).expect("or (B)");
    let out = tpm
        .unseal(
            obj,
            name.as_slice(),
            &mut Auth::Session {
                session: &mut s,
                auth_value: b"",
            },
        )
        .expect("unseal via branch B");
    assert_eq!(out, secret);

    // A digest in neither branch is refused by PolicyOR itself.
    tpm.policy_command_code(&mut s, cc::UNSEAL).unwrap();
    let e = tpm.policy_or(&mut s, &branches).unwrap_err();
    assert_eq!(rc_base(&e), RC_VALUE, "{e}");

    tpm.flush_session(s).unwrap();
    tpm.flush_context(obj).unwrap();
    tpm.flush_context(parent.handle).unwrap();
}

#[test]
fn policy_auth_value_or_password_with_command_code() {
    let Some((tpm, _guard)) = connect() else {
        return;
    };
    let (mut tpm, frames) = recording(tpm);
    // PolicyAuthValue and PolicyPassword produce the same digest.
    let policy = PolicyBuilder::new(Alg::SHA256)
        .unwrap()
        .auth_value()
        .command_code(cc::UNSEAL)
        .into_digest();
    assert_eq!(
        policy,
        PolicyBuilder::new(Alg::SHA256)
            .unwrap()
            .password()
            .command_code(cc::UNSEAL)
            .into_digest()
    );
    let parent = srk(&mut tpm);
    let secret = b"auth value + command code";
    let auth = b"the-object-auth";
    let (obj, name) = seal(&mut tpm, &parent, &policy_sealed(&policy), secret, auth);

    // PolicyAuthValue: the HMAC is keyed with the auth value, which never
    // travels; the response is encrypted by the (unsalted) policy session,
    // keyed by sessionKey || authValue.
    let mut s = tpm
        .start_policy_session(
            &SessionOptions::new(Alg::SHA256)
                .cipher(SessionCipher::aes128_cfb())
                .attributes(SessionAttributes::continue_session().with(SessionAttributes::ENCRYPT)),
        )
        .unwrap();
    frames.borrow_mut().clear();
    tpm.policy_auth_value(&mut s).unwrap();
    assert!(s.policy_auth_value_needed());
    tpm.policy_command_code(&mut s, cc::UNSEAL).unwrap();
    let out = tpm
        .unseal(
            obj,
            name.as_slice(),
            &mut Auth::Session {
                session: &mut s,
                auth_value: auth,
            },
        )
        .expect("unseal with PolicyAuthValue");
    assert_eq!(out, secret);
    assert!(
        !s.policy_auth_value_needed(),
        "policy flags reset after use"
    );
    assert_not_on_wire(&frames, secret);
    assert_not_on_wire(&frames, auth);

    // Wrong auth value: the HMAC check fails.
    tpm.policy_auth_value(&mut s).unwrap();
    tpm.policy_command_code(&mut s, cc::UNSEAL).unwrap();
    assert!(
        tpm.unseal(
            obj,
            name.as_slice(),
            &mut Auth::Session {
                session: &mut s,
                auth_value: b"wrong",
            },
        )
        .is_err()
    );

    // Same session, policy digest missing PolicyCommandCode: policy fail.
    tpm.policy_restart(&mut s).unwrap();
    tpm.policy_auth_value(&mut s).unwrap();
    let e = tpm
        .unseal(
            obj,
            name.as_slice(),
            &mut Auth::Session {
                session: &mut s,
                auth_value: auth,
            },
        )
        .unwrap_err();
    assert_eq!(rc_base(&e), RC_POLICY_FAIL, "{e}");

    // PolicyPassword: the auth value goes in the clear (and the response has
    // no HMAC).
    tpm.policy_restart(&mut s).unwrap();
    frames.borrow_mut().clear();
    tpm.policy_password(&mut s).unwrap();
    assert!(s.policy_password_needed());
    tpm.policy_command_code(&mut s, cc::UNSEAL).unwrap();
    let out = tpm
        .unseal(
            obj,
            name.as_slice(),
            &mut Auth::Session {
                session: &mut s,
                auth_value: auth,
            },
        )
        .expect("unseal with PolicyPassword");
    assert_eq!(out, secret);
    assert!(
        frames.borrow().iter().any(|f| contains(f, auth)),
        "PolicyPassword sends the auth value in the clear"
    );
    tpm.policy_password(&mut s).unwrap();
    tpm.policy_command_code(&mut s, cc::UNSEAL).unwrap();
    assert!(
        tpm.unseal(
            obj,
            name.as_slice(),
            &mut Auth::Session {
                session: &mut s,
                auth_value: b"wrong",
            },
        )
        .is_err()
    );

    tpm.flush_session(s).unwrap();
    tpm.flush_context(obj).unwrap();
    tpm.flush_context(parent.handle).unwrap();
}

#[test]
fn bound_and_salted_policy_sessions() {
    let Some((mut tpm, _guard)) = connect() else {
        return;
    };
    let policy = PolicyBuilder::new(Alg::SHA256)
        .unwrap()
        .auth_value()
        .into_digest();
    let parent = srk(&mut tpm);
    let salt = SaltKey::try_from(&parent.public_area().unwrap()).unwrap();
    let secret = b"bound policy session";
    let auth = b"bound-auth";
    let (obj, name) = seal(&mut tpm, &parent, &policy_sealed(&policy), secret, auth);

    // Bound to the object itself and salted: for a policy session the bind
    // only feeds sessionKey; the authValue is still added after
    // PolicyAuthValue (no bind-entity exception).
    let mut s = tpm
        .start_policy_session(
            &SessionOptions::new(Alg::SHA256)
                .cipher(SessionCipher::aes128_cfb())
                .attributes(SessionAttributes::continue_session().with(SessionAttributes::ENCRYPT))
                .salted(parent.handle, parent.name.as_slice(), &salt)
                .bound(obj, name.as_slice(), auth),
        )
        .expect("bound salted policy session");
    assert!(
        !s.is_bound(),
        "policy sessions get no bind-entity exception"
    );
    for _ in 0..2 {
        tpm.policy_auth_value(&mut s).unwrap();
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
    }
    // A policy session as an extra (encrypt-only) session next to a password.
    let mut enc = tpm
        .start_typed_session(
            SessionType::Policy,
            &SessionOptions::new(Alg::SHA256)
                .cipher(SessionCipher::aes128_cfb())
                .attributes(SessionAttributes::continue_session().with(SessionAttributes::ENCRYPT))
                .salted(parent.handle, parent.name.as_slice(), &salt),
        )
        .unwrap();
    tpm.policy_auth_value(&mut s).unwrap();
    s.attributes = SessionAttributes::continue_session();
    let out = tpm
        .unseal(
            obj,
            name.as_slice(),
            &mut Auth::Multi(vec![
                AuthEntry::Session {
                    session: &mut s,
                    auth_value: auth,
                },
                AuthEntry::Extra(&mut enc),
            ]),
        )
        .expect("unseal with an encrypt-only policy session");
    assert_eq!(out, secret);

    tpm.flush_session(enc).unwrap();
    tpm.flush_session(s).unwrap();
    tpm.flush_context(obj).unwrap();
    tpm.flush_context(parent.handle).unwrap();
}

#[test]
fn policy_signed_authorizes_unseal() {
    let Some((mut tpm, _guard)) = connect() else {
        return;
    };
    let ext = ExtKey::load(&mut tpm);
    let policy = PolicyBuilder::new(Alg::SHA256)
        .unwrap()
        .signed(ext.name.as_slice(), b"signed-ref")
        .into_digest();
    let parent = srk(&mut tpm);
    let secret = b"opened by a host signature";
    let (obj, name) = seal(&mut tpm, &parent, &policy_sealed(&policy), secret, b"");

    let mut s = policy_session(&mut tpm);
    // Sign H(nonceTPM || expiration || cpHashA || policyRef), bound to this
    // session's nonce.
    let args = PolicyAuthArgs::new()
        .with_nonce_tpm()
        .policy_ref(b"signed-ref");
    let ahash = policy_signed_ahash(Alg::SHA256, s.nonce_tpm(), 0, &[], b"signed-ref").unwrap();
    // A signature over the wrong digest is refused.
    let bad = ext.sign(&[0u8; 32]);
    assert!(
        tpm.policy_signed(&mut s, ext.handle, ext.name.as_slice(), &args, &bad)
            .is_err()
    );
    tpm.policy_signed(
        &mut s,
        ext.handle,
        ext.name.as_slice(),
        &args,
        &ext.sign(&ahash),
    )
    .expect("policy_signed");
    let out = tpm
        .unseal(
            obj,
            name.as_slice(),
            &mut Auth::Session {
                session: &mut s,
                auth_value: b"",
            },
        )
        .expect("unseal after PolicySigned");
    assert_eq!(out, secret);

    tpm.flush_session(s).unwrap();
    tpm.flush_context(obj).unwrap();
    tpm.flush_context(parent.handle).unwrap();
    tpm.flush_context(ext.handle).unwrap();
}

fn admin_policy(code: u32) -> Vec<u8> {
    PolicyBuilder::new(Alg::SHA256)
        .unwrap()
        .auth_value()
        .command_code(code)
        .into_digest()
}

fn nv_change_auth_case(handle: u32, salted: bool) {
    let Some((mut tpm, _guard)) = connect() else {
        return;
    };
    let attrs = NvAttributes::new(NvType::Ordinary)
        .with(NvAttributes::AUTHWRITE)
        .with(NvAttributes::AUTHREAD)
        .with(NvAttributes::NO_DA);
    let public = NvPublic::new(Handle(handle), Alg::SHA256, attrs, 16)
        .with_auth_policy(&admin_policy(cc::NV_CHANGE_AUTH));
    let mut idx = tpm
        .nv_define_space(
            Handle(rh::OWNER),
            b"old-nv-auth",
            &public,
            &mut Auth::Password(b""),
        )
        .expect("define");
    tpm.nv_write(
        NvAuthHandle::Index,
        &mut idx,
        b"nv change auth!!",
        0,
        &mut Auth::Password(b"old-nv-auth"),
    )
    .expect("write");

    let parent = if salted { Some(srk(&mut tpm)) } else { None };
    let salt = parent
        .as_ref()
        .map(|p| SaltKey::try_from(&p.public_area().unwrap()).unwrap());
    let mut opts = SessionOptions::new(Alg::SHA256);
    if let (Some(p), Some(k)) = (&parent, &salt) {
        // Keep newAuth off the bus.
        opts = opts
            .cipher(SessionCipher::aes128_cfb())
            .attributes(SessionAttributes::continue_session().with(SessionAttributes::DECRYPT))
            .salted(p.handle, p.name.as_slice(), k);
    }
    let mut s = tpm.start_policy_session(&opts).expect("policy session");

    // ADMIN role: an HMAC session or password is refused.
    let mut h = tpm.start_hmac_session(Alg::SHA256).unwrap();
    assert!(
        tpm.nv_change_auth(
            &idx,
            b"x",
            &mut Auth::Session {
                session: &mut h,
                auth_value: b"old-nv-auth",
            },
        )
        .is_err()
    );
    tpm.flush_session(h).unwrap();

    // The command HMAC uses the old auth value, the response HMAC the new
    // one (the session layer would reject the response otherwise).
    tpm.policy_auth_value(&mut s).unwrap();
    tpm.policy_command_code(&mut s, cc::NV_CHANGE_AUTH).unwrap();
    let result = tpm.nv_change_auth(
        &idx,
        b"new-nv-auth",
        &mut Auth::Session {
            session: &mut s,
            auth_value: b"old-nv-auth",
        },
    );
    let old = tpm.nv_read(
        NvAuthHandle::Index,
        &idx,
        16,
        0,
        &mut Auth::Password(b"old-nv-auth"),
    );
    let new = tpm.nv_read(
        NvAuthHandle::Index,
        &idx,
        16,
        0,
        &mut Auth::Password(b"new-nv-auth"),
    );
    // The session keeps working after the change.
    tpm.policy_auth_value(&mut s).unwrap();
    tpm.policy_command_code(&mut s, cc::NV_CHANGE_AUTH).unwrap();
    let back = tpm.nv_change_auth(
        &idx,
        b"third",
        &mut Auth::Session {
            session: &mut s,
            auth_value: b"new-nv-auth",
        },
    );
    tpm.flush_session(s).unwrap();
    tpm.nv_undefine_space(Handle(rh::OWNER), &idx, &mut Auth::Password(b""))
        .expect("undefine");
    if let Some(p) = parent {
        tpm.flush_context(p.handle).unwrap();
    }
    result.expect("nv_change_auth");
    assert!(old.is_err(), "old auth must be refused");
    assert_eq!(new.expect("read with new auth"), b"nv change auth!!");
    back.expect("second nv_change_auth");
}

#[test]
fn nv_change_auth_by_policy() {
    nv_change_auth_case(0x0150_0F20, false);
}

#[test]
fn nv_change_auth_by_salted_encrypting_policy() {
    nv_change_auth_case(0x0150_0F21, true);
}

#[test]
fn nv_undefine_space_special_by_policy() {
    let Some((mut tpm, _guard)) = connect() else {
        return;
    };
    let attrs = NvAttributes::new(NvType::Ordinary)
        .with(NvAttributes::PPWRITE)
        .with(NvAttributes::PPREAD)
        .with(NvAttributes::AUTHREAD)
        .with(NvAttributes::PLATFORMCREATE)
        .with(NvAttributes::POLICY_DELETE)
        .with(NvAttributes::NO_DA);
    let public = NvPublic::new(Handle(0x0150_0F22), Alg::SHA256, attrs, 8)
        .with_auth_policy(&admin_policy(cc::NV_UNDEFINE_SPACE_SPECIAL));
    let idx: NvIndex = tpm
        .nv_define_space(
            Handle(rh::PLATFORM),
            b"special",
            &public,
            &mut Auth::Password(b""),
        )
        .expect("define (platform)");

    // Plain UndefineSpace is refused for a POLICY_DELETE index.
    assert!(
        tpm.nv_undefine_space(Handle(rh::PLATFORM), &idx, &mut Auth::Password(b""))
            .is_err()
    );

    let mut s = policy_session(&mut tpm);
    let mut plat = tpm.start_hmac_session(Alg::SHA256).unwrap();
    tpm.policy_auth_value(&mut s).unwrap();
    tpm.policy_command_code(&mut s, cc::NV_UNDEFINE_SPACE_SPECIAL)
        .unwrap();
    // The policy session's response HMAC is keyed without the (deleted)
    // index's auth value.
    let r = tpm.nv_undefine_space_special(
        &idx,
        &mut Auth::Multi(vec![
            AuthEntry::Session {
                session: &mut s,
                auth_value: b"special",
            },
            AuthEntry::Session {
                session: &mut plat,
                auth_value: b"",
            },
        ]),
    );
    if r.is_err() {
        let _ = tpm.nv_undefine_space(Handle(rh::PLATFORM), &idx, &mut Auth::Password(b""));
    }
    r.expect("nv_undefine_space_special");
    assert!(tpm.nv_read_public(idx.handle()).is_err(), "index is gone");
    tpm.flush_session(plat).unwrap();
    tpm.flush_session(s).unwrap();
}

#[test]
fn policy_commands_need_a_policy_session() {
    let Some((mut tpm, _guard)) = connect() else {
        return;
    };
    let mut h = tpm.start_hmac_session(Alg::SHA256).unwrap();
    assert!(matches!(
        tpm.policy_command_code(&mut h, cc::UNSEAL),
        Err(Error::Usage(_))
    ));
    tpm.flush_session(h).unwrap();
    // A no_std-style setup: a caller-supplied RNG drives the nonces.
    use purecrypto::hash::Sha256;
    use purecrypto::rng::HmacDrbg;
    tpm.set_rng(HmacDrbg::<Sha256>::new(b"test rng", b"nonce", &[]));
    let mut s = tpm
        .start_policy_session(&SessionOptions::new(Alg::SHA256))
        .unwrap();
    tpm.policy_auth_value(&mut s).unwrap();
    assert_eq!(
        tpm.policy_get_digest(&mut s).unwrap(),
        PolicyBuilder::new(Alg::SHA256)
            .unwrap()
            .auth_value()
            .digest()
    );
    tpm.flush_session(s).unwrap();
}

// ----- wire recorder -------------------------------------------------------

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
