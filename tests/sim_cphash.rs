//! `cpHash`- and `nameHash`-bound policies against a TPM simulator: the
//! host computes a command's `cpHash` / `nameHash` ahead of time with
//! [`Command`], a policy binds the session to it, and the TPM accepts that
//! exact command (so its own `cpHash` equals the host's) and refuses others
//! with `TPM_RC_POLICY_FAIL`.
//!
//! * `PolicyCommandCode(NV_Write) + PolicyCpHash`, approved through
//!   `PolicyAuthorize`: one NV payload may be written, no other.
//! * `PolicySigned` whose `cpHashA` names one `TPM2_Sign` (or `Unseal`):
//!   the signer authorizes that command only.
//! * `PolicyCommandCode(Duplicate) + PolicyNameHash`, approved through
//!   `PolicyAuthorize`: duplication only to one new parent.
//!
//! An entity's Name covers its `authPolicy`, so the entity's own policy
//! cannot bind a command that names it; the bindings live in the
//! `PolicyAuthorize`-approved policy or in the signed `cpHashA`.
//!
//! Skipped unless `PURECRYPTO_TPM_SIM` names the simulator socket; see
//! `tests/common/mod.rs`. Every test flushes what it loads and undefines
//! the NV index it defines; negative tests only target `noDA` entities.

#![cfg(feature = "simulator")]

mod common;
use common::connect;

use purecrypto_tpm::command::Command;
use purecrypto_tpm::commands::CreateResult;
use purecrypto_tpm::commands::nv::NvAuthHandle;
use purecrypto_tpm::commands::policy::PolicyAuthArgs;
use purecrypto_tpm::policy::{PolicyBuilder, authorize_ahash, name_hash, policy_signed_ahash};
use purecrypto_tpm::session::{Session, SessionOptions};
use purecrypto_tpm::transport::Transport;
use purecrypto_tpm::types::attributes::ObjectAttributes;
use purecrypto_tpm::types::constants::{Alg, cc, rh};
use purecrypto_tpm::types::handles::Handle;
use purecrypto_tpm::types::nv::{NvAttributes, NvPublic, NvType};
use purecrypto_tpm::types::signature::{SigScheme, Signature, Ticket};
use purecrypto_tpm::types::structures::{Buffer, Public, PublicId, SensitiveCreate, SymDefObject};
use purecrypto_tpm::{Auth, Error, Tpm};

/// `TPM_RC_POLICY_FAIL`.
const RC_POLICY_FAIL: u32 = 0x09D;

fn assert_policy_fail<T: core::fmt::Debug>(r: purecrypto_tpm::Result<T>, what: &str) {
    match r {
        Err(Error::Tpm(rc)) if rc.base().raw() == RC_POLICY_FAIL => {}
        other => panic!("{what}: expected TPM_RC_POLICY_FAIL, got {other:?}"),
    }
}

fn policy_session<T: Transport>(tpm: &mut Tpm<T>) -> Session {
    tpm.start_policy_session(&SessionOptions::new(Alg::SHA256))
        .expect("policy session")
}

fn by_session(s: &mut Session) -> Auth<'_> {
    Auth::Session {
        session: s,
        auth_value: b"",
    }
}

/// A host P-256 key loaded public-only under the owner hierarchy (so
/// `TPM2_VerifySignature` returns real tickets), signing ECDSA/SHA-256.
struct Signer {
    sk: purecrypto::ec::ecdsa::EcdsaPrivateKey,
    handle: Handle,
    name: Buffer,
}

impl Signer {
    fn load<T: Transport>(tpm: &mut Tpm<T>) -> Self {
        use purecrypto::hash::Sha256;
        use purecrypto::rng::HmacDrbg;
        let mut rng = HmacDrbg::<Sha256>::new(b"cphash-test-signer", b"nonce", &[]);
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
            .load_external(&public, Handle(rh::OWNER))
            .expect("load_external");
        Signer {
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

    /// Approves `policy` for `PolicyAuthorize(self, policy_ref)`: signs
    /// `aHash` and has the TPM check it, returning the verified ticket.
    fn approve<T: Transport>(&self, tpm: &mut Tpm<T>, policy: &[u8], policy_ref: &[u8]) -> Ticket {
        let ahash = authorize_ahash(Alg::SHA256, policy, policy_ref).unwrap();
        let t = tpm
            .verify_signature(self.handle, &ahash, &self.sign(&ahash))
            .expect("verify_signature");
        assert!(!t.is_null());
        t
    }
}

/// `template` with `authPolicy = policy`, `userWithAuth` clear (only a
/// policy session can use it) and `noDA`.
fn policy_only(mut template: Public, policy: &[u8]) -> Public {
    template.auth_policy = Buffer::from(policy);
    template.attributes = ObjectAttributes(
        (template.attributes.0 & !ObjectAttributes::USER_WITH_AUTH) | ObjectAttributes::NO_DA,
    );
    template
}

fn srk<T: Transport>(tpm: &mut Tpm<T>, template: &Public) -> (Handle, Buffer) {
    let r = tpm
        .create_primary(
            Handle(rh::OWNER),
            &SensitiveCreate::default(),
            template,
            &mut Auth::Password(b""),
        )
        .expect("create_primary");
    (r.handle, r.name)
}

/// Creates a child of `parent` (empty auths) holding `data`.
fn create<T: Transport>(
    tpm: &mut Tpm<T>,
    parent: (Handle, &[u8]),
    template: &Public,
    data: &[u8],
) -> CreateResult {
    tpm.create(
        parent.0,
        parent.1,
        &SensitiveCreate {
            user_auth: Buffer::empty(),
            data: Buffer::from(data),
        },
        template,
        &mut Auth::Password(b""),
    )
    .expect("create")
}

/// Loads a child created by [`create`], returning its handle and Name.
fn load<T: Transport>(
    tpm: &mut Tpm<T>,
    parent: (Handle, &[u8]),
    blob: &CreateResult,
) -> (Handle, Buffer) {
    let l = tpm
        .load(
            parent.0,
            parent.1,
            &blob.private,
            &blob.public,
            &mut Auth::Password(b""),
        )
        .expect("load");
    (l.handle, l.name)
}

/// An NV index whose `authPolicy` is `PolicyAuthorize(signer)`; the signer
/// approves `PolicyCommandCode(NV_Write) + PolicyCpHash(cpHash of writing
/// one payload)`. That payload is written, another is refused, and once
/// the index is written (its Name changes) the same approval no longer
/// matches.
#[test]
fn policy_cp_hash_allows_one_nv_write() {
    let Some((mut tpm, _guard)) = connect() else {
        return;
    };
    let signer = Signer::load(&mut tpm);
    let policy_ref = b"nv-write-approval";
    let policy = PolicyBuilder::new(Alg::SHA256)
        .unwrap()
        .authorize(signer.name.as_slice(), policy_ref)
        .into_digest();
    let attrs = NvAttributes::new(NvType::Ordinary)
        .with(NvAttributes::POLICYWRITE)
        .with(NvAttributes::OWNERREAD)
        .with(NvAttributes::NO_DA);
    let mut idx = tpm
        .nv_define_space(
            Handle(rh::OWNER),
            b"",
            &NvPublic::new(Handle(0x0150_0C01), Alg::SHA256, attrs, 16).with_auth_policy(&policy),
            &mut Auth::Password(b""),
        )
        .expect("define");

    let r = (|| -> purecrypto_tpm::Result<()> {
        let payload = b"approved payload";
        let cp = Command::nv_write(NvAuthHandle::Index, &idx, payload, 0)?.cp_hash(Alg::SHA256)?;
        let approved = PolicyBuilder::new(Alg::SHA256)?
            .command_code(cc::NV_WRITE)
            .cp_hash(&cp)
            .into_digest();

        // The host digest matches a trial session's.
        let mut t = tpm.start_trial_session(&SessionOptions::new(Alg::SHA256))?;
        tpm.policy_command_code(&mut t, cc::NV_WRITE)?;
        tpm.policy_cp_hash(&mut t, &cp)?;
        assert_eq!(tpm.policy_get_digest(&mut t)?, approved);
        tpm.flush_session(t)?;

        let ticket = signer.approve(&mut tpm, &approved, policy_ref);
        let satisfy = |tpm: &mut Tpm<_>| -> purecrypto_tpm::Result<Session> {
            let mut s = policy_session(tpm);
            tpm.policy_command_code(&mut s, cc::NV_WRITE)?;
            tpm.policy_cp_hash(&mut s, &cp)?;
            tpm.policy_authorize(
                &mut s,
                &approved,
                policy_ref,
                signer.name.as_slice(),
                Some(&ticket),
            )?;
            assert_eq!(tpm.policy_get_digest(&mut s)?, policy);
            Ok(s)
        };

        // A different payload (same length, same offset) is refused.
        let mut s = satisfy(&mut tpm)?;
        assert_policy_fail(
            tpm.nv_write(
                NvAuthHandle::Index,
                &mut idx,
                b"another payload!",
                0,
                &mut by_session(&mut s),
            ),
            "NV_Write of a different payload",
        );
        let _ = tpm.flush_session(s);
        // So is the right payload at another offset.
        let mut s = satisfy(&mut tpm)?;
        assert_policy_fail(
            tpm.nv_write(
                NvAuthHandle::Index,
                &mut idx,
                &payload[..8],
                8,
                &mut by_session(&mut s),
            ),
            "NV_Write at another offset",
        );
        let _ = tpm.flush_session(s);

        // The approved write: the TPM's cpHash is the host's.
        let mut s = satisfy(&mut tpm)?;
        tpm.nv_write(
            NvAuthHandle::Index,
            &mut idx,
            payload,
            0,
            &mut by_session(&mut s),
        )?;
        tpm.flush_session(s)?;
        let back = tpm.nv_read(NvAuthHandle::Owner, &idx, 16, 0, &mut Auth::Password(b""))?;
        assert_eq!(back, payload);

        // The index is now WRITTEN: its Name, hence the cpHash, changed, so
        // the approval does not cover even the same payload any more.
        assert_ne!(
            Command::nv_write(NvAuthHandle::Index, &idx, payload, 0)?.cp_hash(Alg::SHA256)?,
            cp
        );
        let mut s = satisfy(&mut tpm)?;
        assert_policy_fail(
            tpm.nv_write(
                NvAuthHandle::Index,
                &mut idx,
                payload,
                0,
                &mut by_session(&mut s),
            ),
            "NV_Write after the Name changed",
        );
        let _ = tpm.flush_session(s);
        Ok(())
    })();
    tpm.nv_undefine_space(Handle(rh::OWNER), &idx, &mut Auth::Password(b""))
        .expect("undefine");
    tpm.flush_context(signer.handle).unwrap();
    r.expect("PolicyCpHash NV_Write flow");
}

/// `PolicySigned` with `cpHashA`: the signer authorizes one `TPM2_Sign`
/// (key and digest) or one `TPM2_Unseal`. The authorized command runs; a
/// different digest, or a different command, is refused.
#[test]
fn policy_signed_cp_hash_a_authorizes_one_command() {
    let Some((mut tpm, _guard)) = connect() else {
        return;
    };
    // The simulator holds three transient objects: learn the signer's Name,
    // then flush it until the key and sealed object are loaded (and their
    // parent flushed). The signer is deterministic, so it reloads as is.
    let signer = Signer::load(&mut tpm);
    let signer_name = signer.name.clone();
    tpm.flush_context(signer.handle).unwrap();
    let policy_ref = b"one-command";
    let policy = PolicyBuilder::new(Alg::SHA256)
        .unwrap()
        .signed(signer_name.as_slice(), policy_ref)
        .into_digest();
    // The key and the sealed object both use the signer's policy (which
    // does not include cpHashA, so no circularity).
    let (parent, parent_name) = srk(&mut tpm, &Public::ecc_storage_parent(Alg::SHA256));
    let p = (parent, parent_name.as_slice());
    let key_blob = create(
        &mut tpm,
        p,
        &policy_only(Public::ecc_signing(Alg::SHA256), &policy),
        b"",
    );
    let secret = b"released for one Unseal";
    let sealed_blob = create(
        &mut tpm,
        p,
        &policy_only(Public::sealed_data(Alg::SHA256), &policy),
        secret,
    );
    let (key, key_name) = load(&mut tpm, p, &key_blob);
    let (sealed, sealed_name) = load(&mut tpm, p, &sealed_blob);
    tpm.flush_context(parent).unwrap();
    let signer = Signer::load(&mut tpm);
    assert_eq!(signer.name, signer_name);

    let r = (|| -> purecrypto_tpm::Result<()> {
        let scheme = SigScheme::Ecdsa { hash: Alg::SHA256 };
        let null = Ticket::null_hashcheck();
        let digest = [0x11u8; 32];
        let sign_cp = Command::sign(key, key_name.as_slice(), &digest, &scheme, &null)?
            .cp_hash(Alg::SHA256)?;
        let unseal_cp = Command::unseal(sealed, sealed_name.as_slice()).cp_hash(Alg::SHA256)?;

        // A policy session in which the signer approved `cp` (bound to the
        // session's nonce).
        let approve = |tpm: &mut Tpm<_>, cp: &[u8]| -> purecrypto_tpm::Result<Session> {
            let mut s = policy_session(tpm);
            let args = PolicyAuthArgs::new()
                .with_nonce_tpm()
                .cp_hash_a(cp)
                .policy_ref(policy_ref);
            let ahash = policy_signed_ahash(Alg::SHA256, s.nonce_tpm(), 0, cp, policy_ref)?;
            tpm.policy_signed(
                &mut s,
                signer.handle,
                signer.name.as_slice(),
                &args,
                &signer.sign(&ahash),
            )?;
            assert_eq!(tpm.policy_get_digest(&mut s)?, policy);
            Ok(s)
        };

        // The approved Sign.
        let mut s = approve(&mut tpm, &sign_cp)?;
        let sig = tpm.sign(
            key,
            key_name.as_slice(),
            &digest,
            &scheme,
            &null,
            &mut by_session(&mut s),
        )?;
        assert!(matches!(sig, Signature::Ecdsa { .. }));
        tpm.flush_session(s)?;

        // The same approval for another digest.
        let mut s = approve(&mut tpm, &sign_cp)?;
        assert_policy_fail(
            tpm.sign(
                key,
                key_name.as_slice(),
                &[0x22u8; 32],
                &scheme,
                &null,
                &mut by_session(&mut s),
            ),
            "Sign of another digest",
        );
        let _ = tpm.flush_session(s);

        // The same approval for another command (and object).
        let mut s = approve(&mut tpm, &sign_cp)?;
        assert_policy_fail(
            tpm.unseal(sealed, sealed_name.as_slice(), &mut by_session(&mut s)),
            "Unseal under a Sign approval",
        );
        let _ = tpm.flush_session(s);

        // An approval for the Unseal, which runs.
        let mut s = approve(&mut tpm, &unseal_cp)?;
        let out = tpm.unseal(sealed, sealed_name.as_slice(), &mut by_session(&mut s))?;
        assert_eq!(out, secret);
        tpm.flush_session(s)?;

        // ...but does not let the key sign.
        let mut s = approve(&mut tpm, &unseal_cp)?;
        assert_policy_fail(
            tpm.sign(
                key,
                key_name.as_slice(),
                &digest,
                &scheme,
                &null,
                &mut by_session(&mut s),
            ),
            "Sign under an Unseal approval",
        );
        let _ = tpm.flush_session(s);
        Ok(())
    })();
    tpm.flush_context(sealed).unwrap();
    tpm.flush_context(key).unwrap();
    tpm.flush_context(signer.handle).unwrap();
    r.expect("PolicySigned cpHashA flow");
}

/// A duplicable key whose `authPolicy` is `PolicyAuthorize(signer)`; the
/// signer approves `PolicyCommandCode(Duplicate) + PolicyNameHash(key, B)`.
/// Duplication to B succeeds; to another parent it is refused.
#[test]
fn policy_name_hash_limits_duplicate_to_one_parent() {
    let Some((mut tpm, _guard)) = connect() else {
        return;
    };
    // B: a storage key whose public area we keep and load public-only later
    // (three transient slots: A, the key and B; the signer is flushed once
    // it has issued the ticket).
    let (b, b_name) = srk(&mut tpm, &Public::srk_rsa2048());
    let b_public = tpm
        .read_public(b)
        .expect("read_public")
        .public_area()
        .unwrap();
    tpm.flush_context(b).unwrap();

    let signer = Signer::load(&mut tpm);
    let policy_ref = b"duplicate-to-B";
    let policy = PolicyBuilder::new(Alg::SHA256)
        .unwrap()
        .authorize(signer.name.as_slice(), policy_ref)
        .into_digest();
    let (a, a_name) = srk(&mut tpm, &Public::srk_ecc_p256());
    let mut template = policy_only(Public::ecc_signing(Alg::SHA256), &policy);
    template.attributes = ObjectAttributes(
        template.attributes.0 & !(ObjectAttributes::FIXED_TPM | ObjectAttributes::FIXED_PARENT),
    );
    let blob = create(&mut tpm, (a, a_name.as_slice()), &template, b"");
    let (key, key_name) = load(&mut tpm, (a, a_name.as_slice()), &blob);

    let nh = name_hash(Alg::SHA256, &[key_name.as_slice(), b_name.as_slice()]).unwrap();
    let to_b = Command::duplicate(
        key,
        key_name.as_slice(),
        Handle(0x8000_00FF), // handles are not hashed, only Names
        b_name.as_slice(),
        &[],
        &SymDefObject::null(),
    )
    .unwrap();
    assert_eq!(to_b.name_hash(Alg::SHA256).unwrap(), nh);
    let approved = PolicyBuilder::new(Alg::SHA256)
        .unwrap()
        .command_code(cc::DUPLICATE)
        .name_hash(&nh)
        .into_digest();
    let ticket = signer.approve(&mut tpm, &approved, policy_ref);
    tpm.flush_context(signer.handle).unwrap();
    let b_ext = tpm
        .load_external(&b_public, Handle(rh::NULL))
        .expect("load B public");
    assert_eq!(b_ext.name, b_name);

    let r = (|| -> purecrypto_tpm::Result<()> {
        let satisfy = |tpm: &mut Tpm<_>| -> purecrypto_tpm::Result<Session> {
            let mut s = policy_session(tpm);
            tpm.policy_command_code(&mut s, cc::DUPLICATE)?;
            tpm.policy_name_hash(&mut s, &nh)?;
            tpm.policy_authorize(
                &mut s,
                &approved,
                policy_ref,
                signer.name.as_slice(),
                Some(&ticket),
            )?;
            assert_eq!(tpm.policy_get_digest(&mut s)?, policy);
            Ok(s)
        };

        // Another new parent (A itself) is refused.
        let mut s = satisfy(&mut tpm)?;
        assert_policy_fail(
            tpm.duplicate(
                key,
                key_name.as_slice(),
                a,
                a_name.as_slice(),
                &[],
                &SymDefObject::null(),
                &mut by_session(&mut s),
            ),
            "Duplicate to a parent outside the nameHash",
        );
        let _ = tpm.flush_session(s);

        // B, with any parameters (nameHash does not cover them).
        for sym in [SymDefObject::null(), SymDefObject::aes128_cfb()] {
            let mut s = satisfy(&mut tpm)?;
            let d = tpm.duplicate(
                key,
                key_name.as_slice(),
                b_ext.handle,
                b_ext.name.as_slice(),
                &[],
                &sym,
                &mut by_session(&mut s),
            )?;
            assert!(!d.out_sym_seed.is_empty(), "outer wrapper to B");
            assert!(!d.duplicate.is_empty());
            tpm.flush_session(s)?;
        }
        Ok(())
    })();
    tpm.flush_context(b_ext.handle).unwrap();
    tpm.flush_context(key).unwrap();
    tpm.flush_context(a).unwrap();
    r.expect("PolicyNameHash Duplicate flow");
}
