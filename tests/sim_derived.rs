//! Derived objects against a TPM simulator: `TPM2_CreateLoaded` under a
//! *derivation parent* with a [`Template::derived`] template.
//!
//! A derivation parent is a restricted, decrypt-only `KEYEDHASH` object with
//! the XOR scheme and `TPM_ALG_KDF1_SP800_108` (Part 1, §27.1.4; Part 2,
//! §12.2.3.12). A child created under it with a `TPMS_DERIVE { label,
//! context }` in place of `unique` gets its private key from the parent's
//! seed, the label and the context, so the same label and context give the
//! same key (and Name) every time, and a different label, context or parent
//! gives a different key.
//!
//! swtpm (libtpms) supports derivation for ECC keys. The derived template
//! must have `sensitiveDataOrigin` clear, or the TPM answers
//! `TPM_RC_ATTRIBUTES` (pinned by the last test).
//!
//! Skipped unless `PURECRYPTO_TPM_SIM` names the simulator socket; see
//! `tests/common/mod.rs`. Every object is transient and flushed.

#![cfg(feature = "simulator")]

mod common;

use common::connect;
use purecrypto_tpm::commands::CreateLoadedResult;
use purecrypto_tpm::session::permanent_name;
use purecrypto_tpm::transport::SimulatorTransport;
use purecrypto_tpm::types::attributes::ObjectAttributes;
use purecrypto_tpm::types::constants::{Alg, ht, rh};
use purecrypto_tpm::types::handles::Handle;
use purecrypto_tpm::types::structures::{
    Buffer, KeyedHashScheme, Public, PublicId, PublicParms, SensitiveCreate, Template,
};
use purecrypto_tpm::{Auth, Error, Tpm};

type Sim = Tpm<SimulatorTransport>;

/// `TPM_RC_ATTRIBUTES`.
const RC_ATTRIBUTES: u32 = 0x082;

/// [`connect`], then flushes any transient objects an earlier failed test
/// left loaded, so a failure does not cascade into `TPM_RC_OBJECT_MEMORY`.
fn connect_clean() -> Option<(Sim, std::sync::MutexGuard<'static, ()>)> {
    let (mut tpm, guard) = connect()?;
    for h in tpm.list_handles(ht::TRANSIENT).unwrap_or_default() {
        let _ = tpm.flush_context(h);
    }
    Some((tpm, guard))
}

/// The derivation-parent template: a restricted decrypt `KEYEDHASH` key with
/// `TPM_ALG_XOR` / `KDF1_SP800_108` (SHA-256) and a TPM-generated seed.
/// `unique` feeds the primary-key derivation, so a different value gives a
/// different parent seed.
fn derivation_parent(unique: &[u8]) -> Public {
    Public {
        name_alg: Alg::SHA256,
        attributes: ObjectAttributes(
            ObjectAttributes::FIXED_TPM
                | ObjectAttributes::FIXED_PARENT
                | ObjectAttributes::SENSITIVE_DATA_ORIGIN
                | ObjectAttributes::USER_WITH_AUTH
                | ObjectAttributes::RESTRICTED
                | ObjectAttributes::DECRYPT,
        ),
        auth_policy: Buffer::empty(),
        parameters: PublicParms::KeyedHash {
            scheme: KeyedHashScheme::Xor {
                hash: Alg::SHA256,
                kdf: Alg::KDF1_SP800_108,
            },
        },
        unique: PublicId::KeyedHash(Buffer::from(unique)),
    }
}

/// Creates a derivation parent as a primary object under the owner
/// hierarchy (with `TPM2_CreateLoaded`, which accepts a hierarchy as the
/// parent).
fn create_parent(tpm: &mut Sim, unique: &[u8]) -> CreateLoadedResult {
    let owner = Handle(rh::OWNER);
    tpm.create_loaded(
        owner,
        &permanent_name(owner),
        &SensitiveCreate::default(),
        &Template::from(&derivation_parent(unique)),
        &mut Auth::Password(b""),
    )
    .expect("create the derivation parent")
}

/// An unrestricted ECC P-256 signing template with `sensitiveDataOrigin`
/// cleared, as a derived object requires.
fn derivable_signing_key() -> Public {
    let mut public = Public::ecc_signing(Alg::SHA256);
    public.attributes.0 &= !ObjectAttributes::SENSITIVE_DATA_ORIGIN;
    public
}

/// Derives an ECC P-256 signing key from `parent` with `label` / `context`
/// and returns its Name and public area, flushing it again.
fn derive(
    tpm: &mut Sim,
    parent: &CreateLoadedResult,
    label: &[u8],
    context: &[u8],
) -> Result<(Buffer, Public), Error> {
    let template = Template::derived(&derivable_signing_key(), label, context)?;
    let child = tpm.create_loaded(
        parent.handle,
        parent.name.as_slice(),
        &SensitiveCreate::default(),
        &template,
        &mut Auth::Password(b""),
    )?;
    let public = child.public_area();
    tpm.flush_context(child.handle)?;
    Ok((child.name, public?))
}

#[test]
fn derived_keys_are_deterministic_per_label_and_context() {
    let Some((mut tpm, _guard)) = connect_clean() else {
        return;
    };
    let parent = create_parent(&mut tpm, b"");

    let (name_a1, pub_a1) = derive(&mut tpm, &parent, b"signing", b"context A").expect("derive A");
    let (name_a2, pub_a2) =
        derive(&mut tpm, &parent, b"signing", b"context A").expect("derive A again");
    let (name_b, pub_b) = derive(&mut tpm, &parent, b"signing", b"context B").expect("derive B");
    let (name_l, _) = derive(&mut tpm, &parent, b"other", b"context A").expect("derive label");

    // Same label and context: the same key, so the same public point and
    // Name.
    assert_eq!(name_a1, name_a2);
    assert_eq!(pub_a1, pub_a2);
    let a = pub_a1.ecc_public_key().expect("ECC key");
    assert!(!a.x.is_empty() && !a.y.is_empty());
    // The returned public area hashes to the returned Name.
    assert_eq!(pub_a1.name().unwrap(), name_a1);

    // A different context, or a different label: a different key.
    assert_ne!(name_a1, name_b);
    assert_ne!(a.x, pub_b.ecc_public_key().unwrap().x);
    assert_ne!(name_a1, name_l);

    tpm.flush_context(parent.handle).unwrap();
}

#[test]
fn derivation_is_tied_to_the_parent_seed() {
    let Some((mut tpm, _guard)) = connect_clean() else {
        return;
    };
    // A primary object comes from the hierarchy seed and its template, so
    // re-creating the same derivation parent yields the same seed, and its
    // children the same keys.
    let p1 = create_parent(&mut tpm, b"");
    let (n1, _) = derive(&mut tpm, &p1, b"signing", b"ctx").expect("derive under p1");
    tpm.flush_context(p1.handle).unwrap();

    let p2 = create_parent(&mut tpm, b"");
    assert_eq!(
        p1.name, p2.name,
        "primary derivation parents are reproducible"
    );
    let (n2, _) = derive(&mut tpm, &p2, b"signing", b"ctx").expect("derive under p2");
    tpm.flush_context(p2.handle).unwrap();
    assert_eq!(n1, n2);

    // A parent from another template (a different `unique`) has another
    // seed: the same label and context derive a different key.
    let p3 = create_parent(&mut tpm, b"another parent");
    assert_ne!(p1.name, p3.name);
    let (n3, _) = derive(&mut tpm, &p3, b"signing", b"ctx").expect("derive under p3");
    tpm.flush_context(p3.handle).unwrap();
    assert_ne!(n1, n3);
}

#[test]
fn derived_template_must_clear_sensitive_data_origin() {
    let Some((mut tpm, _guard)) = connect_clean() else {
        return;
    };
    // The key material comes from the parent's KDF, not from the TPM's RNG,
    // so `sensitiveDataOrigin` (set by the stock signing template) is
    // refused on a derived object.
    let parent = create_parent(&mut tpm, b"");
    let template =
        Template::derived(&Public::ecc_signing(Alg::SHA256), b"signing", b"ctx").unwrap();
    let e = tpm
        .create_loaded(
            parent.handle,
            parent.name.as_slice(),
            &SensitiveCreate::default(),
            &template,
            &mut Auth::Password(b""),
        )
        .unwrap_err();
    assert!(
        matches!(&e, Error::Tpm(rc) if rc.base().raw() == RC_ATTRIBUTES),
        "{e}"
    );
    tpm.flush_context(parent.handle).unwrap();
}
