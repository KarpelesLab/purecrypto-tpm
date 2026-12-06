//! Object-model and object-lifecycle integration tests against a simulator:
//! parsing real `TPMT_PUBLIC`s, Names, `ReadPublic`, `CreateLoaded`,
//! `EvictControl`, `ContextSave`/`ContextLoad`, `ObjectChangeAuth`,
//! `HierarchyChangeAuth`, `Clear` and `LoadExternal`.
//!
//! Skipped unless `PURECRYPTO_TPM_SIM` names the simulator's data socket (see
//! `tests/simulator.rs`). Every test flushes what it loads and evicts what it
//! persists, because the simulator is shared across tests.
#![cfg(feature = "simulator")]

mod common;

use common::connect;
use purecrypto_tpm::marshal::Marshal;
use purecrypto_tpm::session::permanent_name;
use purecrypto_tpm::transport::SimulatorTransport;
use purecrypto_tpm::types::constants::{Alg, rh};
use purecrypto_tpm::types::handles::Handle;
use purecrypto_tpm::types::structures::{
    AsymScheme, Buffer, EK_POLICY_A_SHA256, KeyedHashScheme, Public, PublicParms, SensitiveCreate,
    Template, ecc_curve,
};
use purecrypto_tpm::{Auth, Error, Tpm};

/// A persistent handle in the owner range that nothing else in the test
/// suite uses.
const TEST_PERSISTENT: Handle = Handle(0x8101_0F01);

fn primary(
    tpm: &mut Tpm<SimulatorTransport>,
    hierarchy: u32,
    template: &Public,
) -> (Handle, Buffer, Buffer) {
    let r = tpm
        .create_primary(
            Handle(hierarchy),
            &SensitiveCreate::default(),
            template,
            &mut Auth::Password(b""),
        )
        .expect("create_primary");
    (r.handle, r.name, r.public)
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[test]
fn rsa_primary_parses_and_names_match() {
    let Some((mut tpm, _guard)) = connect() else {
        return;
    };
    let template = Public::srk_rsa2048();
    let res = tpm
        .create_primary(
            Handle(rh::OWNER),
            &SensitiveCreate::default(),
            &template,
            &mut Auth::Password(b""),
        )
        .expect("create_primary");
    eprintln!("RSA SRK public: {}", hex(res.public.as_slice()));
    eprintln!("RSA SRK name:   {}", hex(res.name.as_slice()));

    let public = res.public_area().expect("parse RSA public");
    assert_eq!(public.to_bytes(), res.public.as_slice(), "byte-exact");
    assert_eq!(public.name().unwrap(), res.name);
    assert_eq!(
        Public::name_from_bytes(res.public.as_slice()).unwrap(),
        res.name
    );
    assert_eq!(public.object_type(), Alg::RSA);
    assert_eq!(public.attributes, template.attributes);
    let key = public.rsa_public_key().expect("RSA key");
    assert_eq!(key.modulus.len(), 256);
    assert_eq!(key.exponent, 65537);

    let rp = tpm.read_public(res.handle).expect("read_public");
    assert_eq!(rp.name, res.name);
    assert_eq!(rp.public, res.public);
    assert!(!rp.qualified_name.is_empty());

    tpm.flush_context(res.handle).expect("flush");
}

#[test]
fn ecc_primary_parses_and_names_match() {
    let Some((mut tpm, _guard)) = connect() else {
        return;
    };
    let (h, name, public_bytes) = primary(&mut tpm, rh::OWNER, &Public::srk_ecc_p256());
    eprintln!("ECC SRK public: {}", hex(public_bytes.as_slice()));
    eprintln!("ECC SRK name:   {}", hex(name.as_slice()));

    let public = Public::from_bytes(public_bytes.as_slice()).expect("parse ECC public");
    assert_eq!(public.to_bytes(), public_bytes.as_slice());
    assert_eq!(public.name().unwrap(), name);
    let key = public.ecc_public_key().expect("ECC key");
    assert_eq!(key.curve, ecc_curve::NIST_P256);
    assert_eq!(key.x.len(), 32);
    assert_eq!(key.y.len(), 32);

    let rp = tpm.read_public(h).expect("read_public");
    assert_eq!(rp.name, name);
    assert_eq!(rp.public_area().unwrap(), public);

    tpm.flush_context(h).expect("flush");
}

#[test]
fn ek_templates_create() {
    let Some((mut tpm, _guard)) = connect() else {
        return;
    };
    for template in [Public::ek_rsa2048(), Public::ek_ecc_p256()] {
        let (h, name, public_bytes) = primary(&mut tpm, rh::ENDORSEMENT, &template);
        let public = Public::from_bytes(public_bytes.as_slice()).expect("parse EK");
        assert_eq!(public.auth_policy.as_slice(), &EK_POLICY_A_SHA256);
        assert_eq!(public.attributes.0, 0x0003_00B2);
        assert_eq!(public.name().unwrap(), name);
        tpm.flush_context(h).expect("flush EK");
    }
}

#[test]
fn create_loaded_key_templates() {
    let Some((mut tpm, _guard)) = connect() else {
        return;
    };
    let (parent, parent_name, _) = primary(
        &mut tpm,
        rh::OWNER,
        &Public::rsa_storage_parent(Alg::SHA256),
    );

    let templates = [
        Public::rsa_signing(Alg::SHA256),
        Public::rsa_restricted_signing(Alg::SHA256),
        Public::ecc_signing(Alg::SHA256),
        Public::ecc_restricted_signing(Alg::SHA256),
        Public::ecc_decrypt(Alg::SHA256),
        Public::hmac_key(Alg::SHA256),
        Public::ecc_storage_parent(Alg::SHA256),
    ];
    for template in &templates {
        let res = tpm
            .create_loaded(
                parent,
                parent_name.as_slice(),
                &SensitiveCreate::default(),
                &Template::from(template),
                &mut Auth::Password(b""),
            )
            .unwrap_or_else(|e| panic!("create_loaded {template:?}: {e}"));
        let public = res.public_area().expect("parse");
        assert_eq!(public.to_bytes(), res.public.as_slice());
        assert_eq!(public.name().unwrap(), res.name);
        assert_eq!(public.parameters, template.parameters);
        assert_eq!(public.attributes, template.attributes);
        assert!(!res.private.is_empty());

        // The private/public pair re-loads to the same Name.
        let again = tpm
            .load(
                parent,
                parent_name.as_slice(),
                &res.private,
                &res.public,
                &mut Auth::Password(b""),
            )
            .expect("load");
        assert_eq!(again.name, res.name);
        tpm.flush_context(again.handle).expect("flush reloaded");
        tpm.flush_context(res.handle).expect("flush");
    }

    // A primary via CreateLoaded under a hierarchy.
    let owner = permanent_name(Handle(rh::OWNER));
    let res = tpm
        .create_loaded(
            Handle(rh::OWNER),
            &owner,
            &SensitiveCreate::default(),
            &Template::from(&Public::ecc_storage_parent(Alg::SHA256)),
            &mut Auth::Password(b""),
        )
        .expect("create_loaded primary");
    assert_eq!(res.public_area().unwrap().name().unwrap(), res.name);
    tpm.flush_context(res.handle).expect("flush primary");

    let schemes: Vec<_> = templates
        .iter()
        .filter_map(|t| match t.parameters {
            PublicParms::Rsa { scheme, .. } | PublicParms::Ecc { scheme, .. } => Some(scheme),
            _ => None,
        })
        .collect();
    assert!(schemes.contains(&AsymScheme::Rsassa { hash: Alg::SHA256 }));
    assert!(matches!(
        templates[5].parameters,
        PublicParms::KeyedHash {
            scheme: KeyedHashScheme::Hmac { .. }
        }
    ));

    tpm.flush_context(parent).expect("flush parent");
}

#[test]
fn evict_control_persist_and_evict() {
    let Some((mut tpm, _guard)) = connect() else {
        return;
    };
    // Clean up after an earlier aborted run.
    if let Ok(old) = tpm.read_public(TEST_PERSISTENT) {
        tpm.evict_control(
            Handle(rh::OWNER),
            TEST_PERSISTENT,
            old.name.as_slice(),
            TEST_PERSISTENT,
            &mut Auth::Password(b""),
        )
        .expect("evict leftover");
    }

    let (h, name, _) = primary(
        &mut tpm,
        rh::OWNER,
        &Public::rsa_storage_parent(Alg::SHA256),
    );
    tpm.evict_control(
        Handle(rh::OWNER),
        h,
        name.as_slice(),
        TEST_PERSISTENT,
        &mut Auth::Password(b""),
    )
    .expect("persist");
    tpm.flush_context(h).expect("flush transient copy");

    let rp = tpm.read_public(TEST_PERSISTENT).expect("read persistent");
    assert_eq!(rp.name, name);

    // The persistent key works as a parent.
    tpm.create(
        TEST_PERSISTENT,
        name.as_slice(),
        &SensitiveCreate {
            user_auth: Buffer::empty(),
            data: Buffer::from(&b"x"[..]),
        },
        &Public::sealed_data(Alg::SHA256),
        &mut Auth::Password(b""),
    )
    .expect("create under persistent parent");

    tpm.evict_control(
        Handle(rh::OWNER),
        TEST_PERSISTENT,
        name.as_slice(),
        TEST_PERSISTENT,
        &mut Auth::Password(b""),
    )
    .expect("evict");
    assert!(matches!(
        tpm.read_public(TEST_PERSISTENT),
        Err(Error::Tpm(_))
    ));
}

#[test]
fn context_save_and_load() {
    let Some((mut tpm, _guard)) = connect() else {
        return;
    };
    let (h, name, _) = primary(
        &mut tpm,
        rh::OWNER,
        &Public::ecc_storage_parent(Alg::SHA256),
    );

    let ctx = tpm.context_save(h).expect("context_save");
    assert_eq!(ctx.saved_handle.handle_type(), 0x80);
    assert_eq!(ctx.hierarchy, Handle(rh::OWNER));
    // Survives a byte round trip, as a host would store it.
    let ctx = purecrypto_tpm::types::structures::Context::from_bytes(&ctx.to_bytes()).unwrap();
    tpm.flush_context(h).expect("flush");

    let h2 = tpm.context_load(&ctx).expect("context_load");
    assert!(h2.is_transient());
    assert_eq!(tpm.read_public(h2).expect("read_public").name, name);

    // The reloaded parent is usable.
    tpm.create(
        h2,
        name.as_slice(),
        &SensitiveCreate {
            user_auth: Buffer::empty(),
            data: Buffer::from(&b"y"[..]),
        },
        &Public::sealed_data(Alg::SHA256),
        &mut Auth::Password(b""),
    )
    .expect("create under reloaded parent");
    tpm.flush_context(h2).expect("flush reloaded");
}

#[test]
fn object_change_auth_then_use_new_auth() {
    let Some((mut tpm, _guard)) = connect() else {
        return;
    };
    let (parent, parent_name, _) = primary(
        &mut tpm,
        rh::OWNER,
        &Public::ecc_storage_parent(Alg::SHA256),
    );

    let secret = b"rekeyed secret";
    let blob = tpm
        .create(
            parent,
            parent_name.as_slice(),
            &SensitiveCreate {
                user_auth: Buffer::from(&b"old"[..]),
                data: Buffer::from(&secret[..]),
            },
            &Public::sealed_data(Alg::SHA256),
            &mut Auth::Password(b""),
        )
        .expect("create");
    let obj = tpm
        .load(
            parent,
            parent_name.as_slice(),
            &blob.private,
            &blob.public,
            &mut Auth::Password(b""),
        )
        .expect("load");

    // Authorize the change over an HMAC session, proving the old auth.
    let mut session = tpm.start_hmac_session(Alg::SHA256).expect("session");
    let new_private = tpm
        .object_change_auth(
            obj.handle,
            obj.name.as_slice(),
            parent,
            parent_name.as_slice(),
            b"new",
            &mut Auth::Session {
                session: &mut session,
                auth_value: b"old",
            },
        )
        .expect("object_change_auth");
    tpm.flush_context(session.handle()).expect("flush session");
    tpm.flush_context(obj.handle).expect("flush old copy");

    let obj2 = tpm
        .load(
            parent,
            parent_name.as_slice(),
            &new_private,
            &blob.public,
            &mut Auth::Password(b""),
        )
        .expect("load re-wrapped");
    assert_eq!(obj2.name, obj.name, "public area (and Name) unchanged");
    assert!(
        tpm.unseal(
            obj2.handle,
            obj2.name.as_slice(),
            &mut Auth::Password(b"old")
        )
        .is_err()
    );
    let out = tpm
        .unseal(
            obj2.handle,
            obj2.name.as_slice(),
            &mut Auth::Password(b"new"),
        )
        .expect("unseal with new auth");
    assert_eq!(out, secret);

    tpm.flush_context(obj2.handle).expect("flush");
    tpm.flush_context(parent).expect("flush parent");
}

#[test]
fn hierarchy_change_auth_round_trip() {
    let Some((mut tpm, _guard)) = connect() else {
        return;
    };
    tpm.hierarchy_change_auth(Handle(rh::OWNER), b"owner-pw", &mut Auth::Password(b""))
        .expect("set owner auth");

    let with_old = tpm.create_primary(
        Handle(rh::OWNER),
        &SensitiveCreate::default(),
        &Public::ecc_storage_parent(Alg::SHA256),
        &mut Auth::Password(b""),
    );
    let with_new = tpm.create_primary(
        Handle(rh::OWNER),
        &SensitiveCreate::default(),
        &Public::ecc_storage_parent(Alg::SHA256),
        &mut Auth::Password(b"owner-pw"),
    );

    // Always restore the empty owner auth before asserting.
    tpm.hierarchy_change_auth(Handle(rh::OWNER), b"", &mut Auth::Password(b"owner-pw"))
        .expect("restore owner auth");

    assert!(with_old.is_err(), "old (empty) owner auth must be rejected");
    let p = with_new.expect("new owner auth accepted");
    tpm.flush_context(p.handle).expect("flush");
}

#[test]
fn clear_resets_owner_hierarchy() {
    let Some((mut tpm, _guard)) = connect() else {
        return;
    };
    let template = Public::ecc_storage_parent(Alg::SHA256);
    let (h, before, _) = primary(&mut tpm, rh::OWNER, &template);
    tpm.flush_context(h).expect("flush");

    tpm.clear(Handle(rh::LOCKOUT), &mut Auth::Password(b""))
        .expect("clear");

    // A new storage primary seed means the same template yields a new key.
    let (h, after, _) = primary(&mut tpm, rh::OWNER, &template);
    assert_ne!(before, after);
    tpm.flush_context(h).expect("flush");
}

#[test]
fn load_external_public_only() {
    let Some((mut tpm, _guard)) = connect() else {
        return;
    };
    let (parent, parent_name, _) = primary(
        &mut tpm,
        rh::OWNER,
        &Public::rsa_storage_parent(Alg::SHA256),
    );
    let key = tpm
        .create_loaded(
            parent,
            parent_name.as_slice(),
            &SensitiveCreate::default(),
            &Template::from(&Public::ecc_signing(Alg::SHA256)),
            &mut Auth::Password(b""),
        )
        .expect("create signing key");
    let public = key.public_area().unwrap();

    let ext = tpm
        .load_external(&public, Handle(rh::NULL))
        .expect("load_external");
    assert_eq!(ext.name, key.name);
    let rp = tpm.read_public(ext.handle).expect("read_public external");
    assert_eq!(rp.public, key.public);

    tpm.flush_context(ext.handle).expect("flush external");
    tpm.flush_context(key.handle).expect("flush key");
    tpm.flush_context(parent).expect("flush parent");
}

// ----- HMAC-session variants of the auth-changing commands ----------------
//
// TPM2_HierarchyChangeAuth stores the new auth value before the response is
// built, so the response HMAC is keyed with it (ms-tpm-20-ref
// `ComputeResponseHMAC` re-reads the entity's authValue). A password
// authorization has no response HMAC, so only these variants exercise that.

/// Changes the owner auth `old` -> `new` and back with HMAC sessions made by
/// `start`, checking the new value works in between. The owner auth is
/// restored with a password whatever happens.
fn owner_auth_round_trip(
    tpm: &mut Tpm<SimulatorTransport>,
    mut s: purecrypto_tpm::Session,
    new: &[u8],
) {
    let set = tpm.hierarchy_change_auth(
        Handle(rh::OWNER),
        new,
        &mut Auth::Session {
            session: &mut s,
            auth_value: b"",
        },
    );
    let used = set.as_ref().ok().map(|_| {
        tpm.create_primary(
            Handle(rh::OWNER),
            &SensitiveCreate::default(),
            &Public::ecc_storage_parent(Alg::SHA256),
            &mut Auth::Session {
                session: &mut s,
                auth_value: new,
            },
        )
    });
    let reset = set.as_ref().ok().map(|_| {
        tpm.hierarchy_change_auth(
            Handle(rh::OWNER),
            b"",
            &mut Auth::Session {
                session: &mut s,
                auth_value: new,
            },
        )
    });
    if !matches!(reset, Some(Ok(()))) {
        let _ = tpm.hierarchy_change_auth(Handle(rh::OWNER), b"", &mut Auth::Password(new));
    }
    let _ = tpm.flush_session(s);
    set.expect("set owner auth over an HMAC session");
    let p = used.unwrap().expect("use the new owner auth");
    tpm.flush_context(p.handle).expect("flush");
    reset
        .unwrap()
        .expect("restore owner auth over an HMAC session");
}

#[test]
fn hierarchy_change_auth_hmac_session() {
    let Some((mut tpm, _guard)) = connect() else {
        return;
    };
    let s = tpm.start_hmac_session(Alg::SHA256).expect("session");
    owner_auth_round_trip(&mut tpm, s, b"owner-hmac");
}

#[test]
fn hierarchy_change_auth_bound_encrypting_session() {
    use purecrypto_tpm::session::{SaltKey, SessionCipher, SessionOptions};
    use purecrypto_tpm::types::attributes::SessionAttributes;
    let Some((mut tpm, _guard)) = connect() else {
        return;
    };
    // Bound to the owner hierarchy (with its current, empty auth) and salted,
    // with the new auth value encrypted on the way in.
    let (parent, parent_name, public) = primary(
        &mut tpm,
        rh::OWNER,
        &Public::ecc_storage_parent(Alg::SHA256),
    );
    let salt = SaltKey::try_from(&Public::from_bytes(public.as_slice()).unwrap()).unwrap();
    let owner = permanent_name(Handle(rh::OWNER));
    let s = tpm
        .start_session(
            &SessionOptions::new(Alg::SHA256)
                .cipher(SessionCipher::aes128_cfb())
                .attributes(SessionAttributes::continue_session().with(SessionAttributes::DECRYPT))
                .salted(parent, parent_name.as_slice(), &salt)
                .bound(Handle(rh::OWNER), &owner, b""),
        )
        .expect("bound session");
    owner_auth_round_trip(&mut tpm, s, b"owner-bound");
    tpm.flush_context(parent).expect("flush parent");
}
