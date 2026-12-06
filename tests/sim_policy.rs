//! Policy-session integration tests against a TPM simulator: trial-session
//! digests against the host calculator, PCR-sealed data, the TCG EK policy
//! (PolicySecret on the endorsement hierarchy), PolicyOR, PolicyAuthValue /
//! PolicyPassword with PolicyCommandCode, parameter encryption through a
//! policy session, the policy-only NV commands `NV_ChangeAuth` and
//! `NV_UndefineSpaceSpecial`, PolicyAuthorize with `TPM2_VerifySignature`
//! tickets (host and TPM signing keys), PolicyAuthorizeNV, PolicyTicket
//! (from PolicySigned and PolicySecret), PolicyTemplate, PolicyCounterTimer,
//! and the dictionary-attack commands.
//!
//! Skipped unless `PURECRYPTO_TPM_SIM` names the simulator socket; see
//! `tests/common/mod.rs`. Every test flushes what it loads, and PCR 16 is
//! reset before and after the tests that use it. Negative tests only make
//! wrong-auth attempts on `noDA` entities, and every test starts with a
//! `TPM2_DictionaryAttackLockReset` so a lockout left by other test binaries
//! does not fail it.

#![cfg(feature = "simulator")]

mod common;

use std::cell::RefCell;
use std::rc::Rc;

use std::sync::MutexGuard;

use purecrypto_tpm::commands::dictionary_attack::DaParameters;
use purecrypto_tpm::commands::policy::PolicyAuthArgs;
use purecrypto_tpm::policy::{
    NvOp, PolicyBuilder, authorize_ahash, authorize_nv_contents, policy_signed_ahash, template_hash,
};
use purecrypto_tpm::session::{
    SaltKey, Session, SessionCipher, SessionOptions, SessionType, permanent_name,
};
use purecrypto_tpm::transport::{SimulatorTransport, Transport};
use purecrypto_tpm::types::attributes::{ObjectAttributes, SessionAttributes};
use purecrypto_tpm::types::constants::{Alg, cc, pt, rh, st};
use purecrypto_tpm::types::handles::Handle;
use purecrypto_tpm::types::nv::{NvAttributes, NvIndex, NvPublic, NvType};
use purecrypto_tpm::types::signature::{SigScheme, Signature, Ticket};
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

/// [`common::connect`], then `TPM2_DictionaryAttackLockReset` (empty
/// lockout auth) so a lockout left behind by other test binaries' negative
/// tests does not fail these. The reset's own result is ignored: the
/// dedicated test below checks the command.
fn connect() -> Option<(Tpm<SimulatorTransport>, MutexGuard<'static, ()>)> {
    let (mut tpm, guard) = common::connect()?;
    let _ = tpm.dictionary_attack_lock_reset(&mut Auth::Password(b""));
    Some((tpm, guard))
}

/// `TPM2_PCR_Reset(pcr)` with an empty password (PCR 16 is resettable from
/// locality 0).
fn pcr_reset<T: Transport>(tpm: &mut Tpm<T>, pcr: u32) {
    tpm.pcr_reset(pcr, &mut Auth::Password(b""))
        .expect("PCR_Reset");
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
    /// Loads the key in `TPM_RH_NULL`.
    fn load<T: Transport>(tpm: &mut Tpm<T>) -> Self {
        Self::load_in(tpm, rh::NULL)
    }

    /// Loads the key in `hierarchy`. Only a key outside `TPM_RH_NULL` gets
    /// real (non-null) `TPMT_TK_VERIFIED` tickets from VerifySignature.
    fn load_in<T: Transport>(tpm: &mut Tpm<T>, hierarchy: u32) -> Self {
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
            .load_external(&public, Handle(hierarchy))
            .expect("load_external");
        assert_eq!(r.name, public.name().unwrap());
        ExtKey {
            sk,
            handle: r.handle,
            name: r.name,
        }
    }

    fn sign(&self, digest: &[u8]) -> Signature {
        use purecrypto::hash::Sha256;
        let sig = self.sk.sign_prehash::<Sha256>(digest).expect("sign");
        Signature::Ecdsa {
            hash: Alg::SHA256,
            r: Buffer::from(&sig.r_bytes()[..]),
            s: Buffer::from(&sig.s_bytes()[..]),
        }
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

    // PolicyCounterTimer, PolicyPhysicalPresence and PolicyTemplate.
    tpm.policy_restart(&mut t).unwrap();
    let clock_gt_0 = 0u64.to_be_bytes();
    tpm.policy_counter_timer(&mut t, &clock_gt_0, 8, NvOp::UnsignedGt)
        .expect("counter_timer");
    tpm.policy_physical_presence(&mut t)
        .expect("physical_presence");
    let th = template_hash(Alg::SHA256, &Public::sealed_data(Alg::SHA256)).unwrap();
    tpm.policy_template(&mut t, &th).expect("template");
    assert_eq!(
        tpm.policy_get_digest(&mut t).unwrap(),
        PolicyBuilder::new(Alg::SHA256)
            .unwrap()
            .counter_timer(&clock_gt_0, 8, NvOp::UnsignedGt)
            .physical_presence()
            .template(&th)
            .digest()
    );

    // A trial session issues no PolicySigned ticket, even when asked.
    tpm.policy_restart(&mut t).unwrap();
    let ahash = policy_signed_ahash(Alg::SHA256, t.nonce_tpm(), -30, &[], b"").unwrap();
    let tk = tpm
        .policy_signed(
            &mut t,
            ext.handle,
            ext.name.as_slice(),
            &PolicyAuthArgs::new().with_nonce_tpm().expiration(-30),
            &ext.sign(&ahash),
        )
        .expect("trial policy_signed with expiration");
    assert!(tk.is_null(), "{tk:?}");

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
    s.set_attributes(SessionAttributes::continue_session());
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

fn unseal_by<T: Transport>(
    tpm: &mut Tpm<T>,
    obj: Handle,
    name: &Buffer,
    s: &mut Session,
) -> purecrypto_tpm::Result<Vec<u8>> {
    tpm.unseal(
        obj,
        name.as_slice(),
        &mut Auth::Session {
            session: s,
            auth_value: b"",
        },
    )
}

fn is_tpm_error<T>(r: &purecrypto_tpm::Result<T>) -> bool {
    matches!(r, Err(Error::Tpm(_)))
}

/// PolicyAuthorize for real: an approved policy signed by a host key, the
/// signature checked by `TPM2_VerifySignature` (the key loaded public-only
/// under the owner hierarchy), the `TPMT_TK_VERIFIED` ticket satisfying
/// PolicyAuthorize in a policy session that then unseals.
#[test]
fn policy_authorize_with_host_signed_approval() {
    let Some((mut tpm, _guard)) = connect() else {
        return;
    };
    let ext = ExtKey::load_in(&mut tpm, rh::OWNER);
    let policy_ref = b"approved-by-host";
    let policy = PolicyBuilder::new(Alg::SHA256)
        .unwrap()
        .authorize(ext.name.as_slice(), policy_ref)
        .into_digest();
    let parent = srk(&mut tpm);
    let secret = b"released by an approved policy";
    let (obj, name) = seal(&mut tpm, &parent, &policy_sealed(&policy), secret, b"");

    // Approve PolicyCommandCode(Unseal): sign H(approvedPolicy || policyRef)
    // with the key's Name algorithm and have the TPM check it.
    let approved = PolicyBuilder::new(Alg::SHA256)
        .unwrap()
        .command_code(cc::UNSEAL)
        .into_digest();
    let ahash = authorize_ahash(Alg::SHA256, &approved, policy_ref).unwrap();
    let ticket = tpm
        .verify_signature(ext.handle, &ahash, &ext.sign(&ahash))
        .expect("verify_signature");
    assert_eq!(ticket.tag, st::VERIFIED);
    assert!(!ticket.is_null(), "owner-hierarchy key gets a real ticket");

    let mut s = policy_session(&mut tpm);
    tpm.policy_command_code(&mut s, cc::UNSEAL).unwrap();
    tpm.policy_authorize(
        &mut s,
        &approved,
        policy_ref,
        ext.name.as_slice(),
        Some(&ticket),
    )
    .expect("policy_authorize");
    assert_eq!(tpm.policy_get_digest(&mut s).unwrap(), policy);
    let out = unseal_by(&mut tpm, obj, &name, &mut s).expect("unseal via PolicyAuthorize");
    assert_eq!(out, secret);

    // A second, independently approved policy opens the same object.
    let approved2 = PolicyBuilder::new(Alg::SHA256)
        .unwrap()
        .auth_value()
        .command_code(cc::UNSEAL)
        .into_digest();
    let ahash2 = authorize_ahash(Alg::SHA256, &approved2, policy_ref).unwrap();
    let ticket2 = tpm
        .verify_signature(ext.handle, &ahash2, &ext.sign(&ahash2))
        .expect("verify_signature 2");
    tpm.policy_auth_value(&mut s).unwrap();
    tpm.policy_command_code(&mut s, cc::UNSEAL).unwrap();
    tpm.policy_authorize(
        &mut s,
        &approved2,
        policy_ref,
        ext.name.as_slice(),
        Some(&ticket2),
    )
    .expect("policy_authorize 2");
    let out = unseal_by(&mut tpm, obj, &name, &mut s).expect("unseal via approval 2");
    assert_eq!(out, secret);

    // The first ticket does not approve the second policy...
    tpm.policy_auth_value(&mut s).unwrap();
    tpm.policy_command_code(&mut s, cc::UNSEAL).unwrap();
    let r = tpm.policy_authorize(
        &mut s,
        &approved2,
        policy_ref,
        ext.name.as_slice(),
        Some(&ticket),
    );
    assert!(is_tpm_error(&r), "{r:?}");
    // ...nor does any ticket for another policyRef...
    let r = tpm.policy_authorize(
        &mut s,
        &approved2,
        b"other-ref",
        ext.name.as_slice(),
        Some(&ticket2),
    );
    assert!(is_tpm_error(&r), "{r:?}");
    // ...and a real session refuses the null ticket.
    let r = tpm.policy_authorize(&mut s, &approved2, policy_ref, ext.name.as_slice(), None);
    assert!(is_tpm_error(&r), "{r:?}");
    // The approved digest must be the current one.
    tpm.policy_restart(&mut s).unwrap();
    let r = tpm.policy_authorize(
        &mut s,
        &approved,
        policy_ref,
        ext.name.as_slice(),
        Some(&ticket),
    );
    assert_eq!(rc_base(&r.unwrap_err()), RC_VALUE);
    // A hash-check ticket is caught before it is sent.
    assert!(matches!(
        tpm.policy_authorize(
            &mut s,
            &approved,
            policy_ref,
            ext.name.as_slice(),
            Some(&Ticket::null_hashcheck()),
        ),
        Err(Error::Usage(_))
    ));
    tpm.flush_session(s).unwrap();
    tpm.flush_context(obj).unwrap();
    tpm.flush_context(parent.handle).unwrap();
    tpm.flush_context(ext.handle).unwrap();

    // The same key loaded in TPM_RH_NULL only earns null tickets.
    let ext = ExtKey::load(&mut tpm);
    let t = tpm
        .verify_signature(ext.handle, &ahash, &ext.sign(&ahash))
        .expect("verify_signature (null hierarchy)");
    assert!(t.is_null(), "{t:?}");
    tpm.flush_context(ext.handle).unwrap();
}

/// PolicyAuthorize with the approval signed by a TPM key (`TPM2_Sign`) and
/// verified by the TPM with the same key.
#[test]
fn policy_authorize_with_tpm_signed_approval() {
    let Some((mut tpm, _guard)) = connect() else {
        return;
    };
    let parent = srk(&mut tpm);
    let blob = tpm
        .create(
            parent.handle,
            parent.name.as_slice(),
            &SensitiveCreate::default(),
            &Public::ecc_signing(Alg::SHA256),
            &mut Auth::Password(b""),
        )
        .expect("create signer");
    let signer = tpm
        .load(
            parent.handle,
            parent.name.as_slice(),
            &blob.private,
            &blob.public,
            &mut Auth::Password(b""),
        )
        .expect("load signer");
    let policy_ref = b"approved-by-tpm-key";
    let approved = PolicyBuilder::new(Alg::SHA256)
        .unwrap()
        .command_code(cc::UNSEAL)
        .into_digest();
    let ahash = authorize_ahash(Alg::SHA256, &approved, policy_ref).unwrap();
    let sig = tpm
        .sign(
            signer.handle,
            signer.name.as_slice(),
            &ahash,
            &SigScheme::Ecdsa { hash: Alg::SHA256 },
            &Ticket::null_hashcheck(),
            &mut Auth::Password(b""),
        )
        .expect("sign approval");
    let ticket = tpm
        .verify_signature(signer.handle, &ahash, &sig)
        .expect("verify_signature");
    assert!(!ticket.is_null());
    // PolicyAuthorize only needs the key's Name, not the loaded key.
    tpm.flush_context(signer.handle).unwrap();

    let policy = PolicyBuilder::new(Alg::SHA256)
        .unwrap()
        .authorize(signer.name.as_slice(), policy_ref)
        .into_digest();
    let secret = b"approved with a TPM-resident key";
    let (obj, name) = seal(&mut tpm, &parent, &policy_sealed(&policy), secret, b"");
    let mut s = policy_session(&mut tpm);
    tpm.policy_command_code(&mut s, cc::UNSEAL).unwrap();
    tpm.policy_authorize(
        &mut s,
        &approved,
        policy_ref,
        signer.name.as_slice(),
        Some(&ticket),
    )
    .expect("policy_authorize");
    let out = unseal_by(&mut tpm, obj, &name, &mut s).expect("unseal");
    assert_eq!(out, secret);
    tpm.flush_session(s).unwrap();
    tpm.flush_context(obj).unwrap();
    tpm.flush_context(parent.handle).unwrap();
}

/// PolicyAuthorizeNV: the approved policy digest lives in an NV index;
/// rewriting the index changes the policy without touching the object.
#[test]
fn policy_authorize_nv_unseals() {
    let Some((mut tpm, _guard)) = connect() else {
        return;
    };
    let attrs = NvAttributes::new(NvType::Ordinary)
        .with(NvAttributes::OWNERWRITE)
        .with(NvAttributes::OWNERREAD)
        .with(NvAttributes::NO_DA);
    let mut idx = tpm
        .nv_define_space(
            Handle(rh::OWNER),
            b"",
            &NvPublic::new(Handle(0x0150_0F31), Alg::SHA256, attrs, 34),
            &mut Auth::Password(b""),
        )
        .expect("define");
    let parent = srk(&mut tpm);
    let r = (|| -> purecrypto_tpm::Result<()> {
        let pw = || Auth::Password(b"");
        let approved = PolicyBuilder::new(Alg::SHA256)?
            .command_code(cc::UNSEAL)
            .into_digest();
        tpm.nv_write(
            NvAuthHandle::Owner,
            &mut idx,
            &authorize_nv_contents(Alg::SHA256, &approved)?,
            0,
            &mut pw(),
        )?;
        // The Name of the *written* index.
        let policy = PolicyBuilder::new(Alg::SHA256)?
            .authorize_nv(idx.name())
            .into_digest();

        // The trial digest matches the host calculator.
        let mut t = tpm.start_trial_session(&SessionOptions::new(Alg::SHA256))?;
        tpm.policy_command_code(&mut t, cc::UNSEAL)?;
        tpm.policy_authorize_nv(&mut t, NvAuthHandle::Owner, &idx, &mut pw())?;
        assert_eq!(tpm.policy_get_digest(&mut t)?, policy);
        tpm.flush_session(t)?;

        let secret = b"approved through NV";
        let (obj, name) = seal(&mut tpm, &parent, &policy_sealed(&policy), secret, b"");
        let mut s = policy_session(&mut tpm);
        tpm.policy_command_code(&mut s, cc::UNSEAL)?;
        tpm.policy_authorize_nv(&mut s, NvAuthHandle::Owner, &idx, &mut pw())?;
        assert_eq!(unseal_by(&mut tpm, obj, &name, &mut s)?, secret);

        // A digest that is not the stored one is refused.
        tpm.policy_auth_value(&mut s)?;
        tpm.policy_command_code(&mut s, cc::UNSEAL)?;
        let e = tpm.policy_authorize_nv(&mut s, NvAuthHandle::Owner, &idx, &mut pw());
        assert!(is_tpm_error(&e), "{e:?}");

        // Approve PolicyAuthValue + PolicyCommandCode instead.
        let approved2 = PolicyBuilder::new(Alg::SHA256)?
            .auth_value()
            .command_code(cc::UNSEAL)
            .into_digest();
        tpm.nv_write(
            NvAuthHandle::Owner,
            &mut idx,
            &authorize_nv_contents(Alg::SHA256, &approved2)?,
            0,
            &mut pw(),
        )?;
        tpm.policy_restart(&mut s)?;
        tpm.policy_auth_value(&mut s)?;
        tpm.policy_command_code(&mut s, cc::UNSEAL)?;
        tpm.policy_authorize_nv(&mut s, NvAuthHandle::Owner, &idx, &mut pw())?;
        assert_eq!(unseal_by(&mut tpm, obj, &name, &mut s)?, secret);
        // The old approval is gone.
        tpm.policy_command_code(&mut s, cc::UNSEAL)?;
        let e = tpm.policy_authorize_nv(&mut s, NvAuthHandle::Owner, &idx, &mut pw());
        assert!(is_tpm_error(&e), "{e:?}");

        tpm.flush_session(s)?;
        tpm.flush_context(obj)?;
        Ok(())
    })();
    tpm.flush_context(parent.handle).unwrap();
    tpm.nv_undefine_space(Handle(rh::OWNER), &idx, &mut Auth::Password(b""))
        .expect("undefine");
    r.expect("policy_authorize_nv flow");
}

/// PolicySigned with a negative expiration returns a ticket that
/// PolicyTicket replays in a later session without a new signature.
#[test]
fn policy_ticket_replays_policy_signed() {
    let Some((mut tpm, _guard)) = connect() else {
        return;
    };
    let ext = ExtKey::load_in(&mut tpm, rh::OWNER);
    let policy_ref = b"ticketed-signature";
    let policy = PolicyBuilder::new(Alg::SHA256)
        .unwrap()
        .signed(ext.name.as_slice(), policy_ref)
        .into_digest();
    let parent = srk(&mut tpm);
    let secret = b"opened by a ticket";
    let (obj, name) = seal(&mut tpm, &parent, &policy_sealed(&policy), secret, b"");

    let mut s = policy_session(&mut tpm);
    // No expiration: no ticket.
    let args = PolicyAuthArgs::new()
        .with_nonce_tpm()
        .policy_ref(policy_ref);
    let ahash = policy_signed_ahash(Alg::SHA256, s.nonce_tpm(), 0, &[], policy_ref).unwrap();
    let tk = tpm
        .policy_signed(
            &mut s,
            ext.handle,
            ext.name.as_slice(),
            &args,
            &ext.sign(&ahash),
        )
        .expect("policy_signed");
    assert!(tk.is_null() && tk.timeout.is_empty(), "{tk:?}");
    assert_eq!(unseal_by(&mut tpm, obj, &name, &mut s).unwrap(), secret);

    // Expiration -600: a ticket, valid for ten minutes.
    let args = args.expiration(-600);
    let ahash = policy_signed_ahash(Alg::SHA256, s.nonce_tpm(), -600, &[], policy_ref).unwrap();
    let tk = tpm
        .policy_signed(
            &mut s,
            ext.handle,
            ext.name.as_slice(),
            &args,
            &ext.sign(&ahash),
        )
        .expect("policy_signed with expiration");
    assert!(!tk.is_null(), "{tk:?}");
    assert_eq!(tk.ticket.tag, st::AUTH_SIGNED);
    assert_eq!(tk.ticket.hierarchy, Handle(rh::OWNER));
    assert!(!tk.timeout.is_empty());
    assert_eq!(unseal_by(&mut tpm, obj, &name, &mut s).unwrap(), secret);
    tpm.flush_session(s).unwrap();
    // The signing key is no longer needed.
    tpm.flush_context(ext.handle).unwrap();

    let mut s2 = policy_session(&mut tpm);
    tpm.policy_ticket(&mut s2, &tk, &[], policy_ref, ext.name.as_slice())
        .expect("policy_ticket");
    assert_eq!(
        tpm.policy_get_digest(&mut s2).unwrap(),
        PolicyBuilder::new(Alg::SHA256)
            .unwrap()
            .ticket(tk.ticket.tag, ext.name.as_slice(), policy_ref)
            .unwrap()
            .digest()
    );
    assert_eq!(
        unseal_by(&mut tpm, obj, &name, &mut s2).expect("unseal via ticket"),
        secret
    );
    // The ticket is bound to its policyRef, Name and HMAC.
    let r = tpm.policy_ticket(&mut s2, &tk, &[], b"other-ref", ext.name.as_slice());
    assert!(is_tpm_error(&r), "{r:?}");
    let r = tpm.policy_ticket(&mut s2, &tk, &[], policy_ref, parent.name.as_slice());
    assert!(is_tpm_error(&r), "{r:?}");
    let mut bad = tk.clone();
    bad.ticket.digest.0[0] ^= 1;
    let r = tpm.policy_ticket(&mut s2, &bad, &[], policy_ref, ext.name.as_slice());
    assert!(is_tpm_error(&r), "{r:?}");

    tpm.flush_session(s2).unwrap();
    tpm.flush_context(obj).unwrap();
    tpm.flush_context(parent.handle).unwrap();
}

/// The same for PolicySecret: its ticket stands in for the owner auth.
#[test]
fn policy_ticket_replays_policy_secret() {
    let Some((mut tpm, _guard)) = connect() else {
        return;
    };
    let owner = permanent_name(Handle(rh::OWNER));
    let policy_ref = b"ticketed-secret";
    let policy = PolicyBuilder::new(Alg::SHA256)
        .unwrap()
        .secret(&owner, policy_ref)
        .into_digest();
    let parent = srk(&mut tpm);
    let secret = b"owner secret, by ticket";
    let (obj, name) = seal(&mut tpm, &parent, &policy_sealed(&policy), secret, b"");

    let mut s = policy_session(&mut tpm);
    let tk = tpm
        .policy_secret(
            &mut s,
            Handle(rh::OWNER),
            &owner,
            &PolicyAuthArgs::new()
                .with_nonce_tpm()
                .policy_ref(policy_ref)
                .expiration(-600),
            &mut Auth::Password(b""),
        )
        .expect("policy_secret with expiration");
    assert_eq!(tk.ticket.tag, st::AUTH_SECRET);
    assert!(!tk.is_null(), "{tk:?}");
    assert_eq!(unseal_by(&mut tpm, obj, &name, &mut s).unwrap(), secret);
    tpm.flush_session(s).unwrap();

    let mut s2 = policy_session(&mut tpm);
    tpm.policy_ticket(&mut s2, &tk, &[], policy_ref, &owner)
        .expect("policy_ticket");
    assert_eq!(tpm.policy_get_digest(&mut s2).unwrap(), policy);
    assert_eq!(
        unseal_by(&mut tpm, obj, &name, &mut s2).expect("unseal via ticket"),
        secret
    );
    tpm.flush_session(s2).unwrap();
    tpm.flush_context(obj).unwrap();
    tpm.flush_context(parent.handle).unwrap();
}

/// PolicyTemplate: a storage parent whose USER role only allows creating
/// children from one template.
#[test]
fn policy_template_limits_create() {
    let Some((mut tpm, _guard)) = connect() else {
        return;
    };
    let child = Public::sealed_data(Alg::SHA256);
    let th = template_hash(Alg::SHA256, &child).unwrap();
    let policy = PolicyBuilder::new(Alg::SHA256)
        .unwrap()
        .template(&th)
        .into_digest();
    let mut t = tpm
        .start_trial_session(&SessionOptions::new(Alg::SHA256))
        .unwrap();
    tpm.policy_template(&mut t, &th).unwrap();
    assert_eq!(tpm.policy_get_digest(&mut t).unwrap(), policy);
    tpm.flush_session(t).unwrap();

    let mut tmpl = Public::ecc_storage_parent(Alg::SHA256);
    tmpl.auth_policy = Buffer::from(&policy[..]);
    tmpl.attributes = ObjectAttributes(
        (tmpl.attributes.0 & !ObjectAttributes::USER_WITH_AUTH) | ObjectAttributes::NO_DA,
    );
    let parent = tpm
        .create_primary(
            Handle(rh::OWNER),
            &SensitiveCreate::default(),
            &tmpl,
            &mut Auth::Password(b""),
        )
        .expect("create_primary");
    let sens = SensitiveCreate {
        user_auth: Buffer::empty(),
        data: Buffer::from(&b"templated child"[..]),
    };
    let mut s = policy_session(&mut tpm);
    tpm.policy_template(&mut s, &th).unwrap();
    let mut auth = Auth::Session {
        session: &mut s,
        auth_value: b"",
    };
    tpm.create(
        parent.handle,
        parent.name.as_slice(),
        &sens,
        &child,
        &mut auth,
    )
    .expect("create from the allowed template");

    // Any other template is refused.
    let mut other = Public::sealed_data(Alg::SHA256);
    other.attributes = other.attributes.with(ObjectAttributes::NO_DA);
    tpm.policy_template(&mut s, &th).unwrap();
    let e = tpm
        .create(
            parent.handle,
            parent.name.as_slice(),
            &sens,
            &other,
            &mut Auth::Session {
                session: &mut s,
                auth_value: b"",
            },
        )
        .unwrap_err();
    assert_eq!(rc_base(&e), RC_POLICY_FAIL, "{e}");
    tpm.flush_session(s).unwrap();
    tpm.flush_context(parent.handle).unwrap();
}

/// PolicyCounterTimer: assertions on the TPM's clock and reset counter,
/// checked when asserted.
#[test]
fn policy_counter_timer_checks_clock() {
    let Some((mut tpm, _guard)) = connect() else {
        return;
    };
    // TPMS_TIME_INFO offsets: time 0, clock 8, resetCount 16,
    // restartCount 20, safe 24.
    let zero = 0u64.to_be_bytes();
    let policy = PolicyBuilder::new(Alg::SHA256)
        .unwrap()
        .counter_timer(&zero, 8, NvOp::UnsignedGt)
        .into_digest();
    let parent = srk(&mut tpm);
    let secret = b"while the clock runs";
    let (obj, name) = seal(&mut tpm, &parent, &policy_sealed(&policy), secret, b"");

    let mut s = policy_session(&mut tpm);
    tpm.policy_counter_timer(&mut s, &zero, 8, NvOp::UnsignedGt)
        .expect("clock > 0");
    assert_eq!(unseal_by(&mut tpm, obj, &name, &mut s).unwrap(), secret);

    // A false assertion fails at once.
    let e = tpm.policy_counter_timer(&mut s, &u64::MAX.to_be_bytes(), 8, NvOp::UnsignedGe);
    assert!(is_tpm_error(&e), "{e:?}");
    // resetCount equals the one ReadClock reports.
    let now = tpm.read_clock().unwrap();
    tpm.policy_counter_timer(
        &mut s,
        &now.clock_info.reset_count.to_be_bytes(),
        16,
        NvOp::Eq,
    )
    .expect("resetCount ==");
    let e = tpm.policy_counter_timer(
        &mut s,
        &now.clock_info.reset_count.wrapping_add(1).to_be_bytes(),
        16,
        NvOp::Eq,
    );
    assert!(is_tpm_error(&e), "{e:?}");

    tpm.flush_session(s).unwrap();
    tpm.flush_context(obj).unwrap();
    tpm.flush_context(parent.handle).unwrap();
}

/// `TPM2_DictionaryAttackParameters` round-trips through the TPM
/// properties, and `TPM2_DictionaryAttackLockReset` clears the failure
/// counter left by one wrong password on a DA-protected object.
#[test]
fn dictionary_attack_parameters_and_lock_reset() {
    let Some((mut tpm, _guard)) = connect() else {
        return;
    };
    let prop = |tpm: &mut Tpm<SimulatorTransport>, p: u32| {
        tpm.get_tpm_property(p)
            .expect("get_tpm_property")
            .expect("property reported")
    };
    let max = prop(&mut tpm, pt::MAX_AUTH_FAIL);
    let interval = prop(&mut tpm, pt::LOCKOUT_INTERVAL);
    let recovery = prop(&mut tpm, pt::LOCKOUT_RECOVERY);
    let pw = || Auth::Password(b"");

    tpm.dictionary_attack_parameters(
        &DaParameters::new(max + 5, interval + 1, recovery),
        &mut pw(),
    )
    .expect("set DA parameters");
    let changed = (
        prop(&mut tpm, pt::MAX_AUTH_FAIL),
        prop(&mut tpm, pt::LOCKOUT_INTERVAL),
    );
    tpm.dictionary_attack_parameters(&DaParameters::new(max, interval, recovery), &mut pw())
        .expect("restore DA parameters");
    assert_eq!(changed, (max + 5, interval + 1));
    assert_eq!(prop(&mut tpm, pt::MAX_AUTH_FAIL), max);
    assert_eq!(prop(&mut tpm, pt::LOCKOUT_INTERVAL), interval);
    assert_eq!(prop(&mut tpm, pt::LOCKOUT_RECOVERY), recovery);

    // One deliberate failure on a DA-protected (no noDA) object...
    let parent = srk(&mut tpm);
    let (obj, name) = seal(
        &mut tpm,
        &parent,
        &Public::sealed_data(Alg::SHA256),
        b"DA-protected",
        b"right",
    );
    assert_eq!(prop(&mut tpm, pt::LOCKOUT_COUNTER), 0);
    assert!(
        tpm.unseal(obj, name.as_slice(), &mut Auth::Password(b"wrong"))
            .is_err()
    );
    let counted = prop(&mut tpm, pt::LOCKOUT_COUNTER);
    // ...cleared again by the lockout authority.
    tpm.dictionary_attack_lock_reset(&mut pw())
        .expect("DA lock reset");
    let after = prop(&mut tpm, pt::LOCKOUT_COUNTER);
    let out = tpm.unseal(obj, name.as_slice(), &mut Auth::Password(b"right"));
    tpm.flush_context(obj).unwrap();
    tpm.flush_context(parent.handle).unwrap();
    if interval != 0 {
        assert_eq!(counted, 1, "the failure is counted");
    }
    assert_eq!(after, 0);
    assert_eq!(
        out.expect("unseal with the right password"),
        b"DA-protected"
    );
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
