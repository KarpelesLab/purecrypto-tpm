//! Simulator integration tests for capability decoding and the small
//! misc/PCR commands (`ReadClock`, `ClockSet`, `GetTestResult`, `TestParms`,
//! `Hash`, `PCR_Event`, `PCR_Reset`).
//!
//! Skipped unless `PURECRYPTO_TPM_SIM` names a simulator data socket; see
//! `tests/common/mod.rs`.
#![cfg(feature = "simulator")]

mod common;

use common::connect;
use purecrypto_tpm::Auth;
use purecrypto_tpm::session::SessionOptions;
use purecrypto_tpm::types::capability::{AlgorithmAttributes, Capabilities};
use purecrypto_tpm::types::constants::{Alg, cap, cc, ht, pt, pt_pcr, rh};
use purecrypto_tpm::types::handles::Handle;
use purecrypto_tpm::types::structures::{
    AsymScheme, KdfScheme, PublicParms, SymDefObject, ecc_curve,
};

#[test]
fn decoded_capabilities() {
    let Some((mut tpm, _guard)) = connect() else {
        return;
    };

    let props = tpm.get_all_properties().expect("get_all_properties");
    // Both property groups are walked via moreData.
    assert!(props.get(pt::MANUFACTURER).is_some());
    assert!(props.get(pt::PERMANENT).is_some(), "PT_VAR group reached");
    let pcr_count = props.get(pt::PCR_COUNT).expect("PCR_COUNT");
    assert!(pcr_count >= 24);

    let m = tpm.manufacturer().expect("manufacturer");
    assert_eq!(Some(m), props.manufacturer());
    assert!(!m.to_string().is_empty());
    let fw = tpm.firmware_version().expect("firmware_version");
    assert_eq!(Some(fw), props.firmware_version());
    let vs = tpm.vendor_string().expect("vendor_string");
    assert_eq!(vs, props.vendor_string());
    assert_eq!(
        tpm.get_tpm_property(pt::PCR_COUNT).unwrap(),
        Some(pcr_count)
    );

    let algs = tpm.supported_algorithms().expect("supported_algorithms");
    let sha256 = algs.iter().find(|a| a.alg == Alg::SHA256).expect("SHA-256");
    assert!(sha256.attributes.contains(AlgorithmAttributes::HASH));
    assert!(algs.windows(2).all(|w| w[0].alg.raw() < w[1].alg.raw()));

    let cmds = tpm.supported_commands().expect("supported_commands");
    let startup = cmds
        .iter()
        .find(|c| c.command_code() == cc::STARTUP)
        .expect("Startup listed");
    assert_eq!(startup.c_handles(), 0);
    let extend = cmds
        .iter()
        .find(|c| c.command_code() == cc::PCR_EXTEND)
        .unwrap();
    assert_eq!(extend.c_handles(), 1);
    // More commands than fit one small page: paging must have worked.
    assert!(cmds.len() > 50, "only {} commands", cmds.len());

    let curves = tpm.ecc_curves().expect("ecc_curves");
    assert!(curves.contains(&ecc_curve::NIST_P256));

    let banks = tpm.pcr_banks().expect("pcr_banks");
    assert!(banks.contains(&Alg::SHA256), "banks: {banks:?}");

    let pcr_props = tpm.pcr_properties().expect("pcr_properties");
    let reset_l0 = pcr_props
        .iter()
        .find(|p| p.tag == pt_pcr::RESET_L0)
        .expect("RESET_L0");
    assert!(reset_l0.is_selected(16));

    // Persistent / transient listing: whatever is there must be in range.
    for h in tpm.list_handles(ht::PERSISTENT).expect("persistent") {
        assert!(h.is_persistent());
    }
    let perm = tpm.list_handles(ht::PERMANENT).expect("permanent");
    assert!(perm.contains(&Handle(rh::OWNER)));
    assert!(perm.iter().all(|h| h.handle_type() == 0x40));

    // Raw and decoded forms agree.
    let raw = tpm.get_capability(cap::ECC_CURVES, 0, 64).unwrap();
    assert_eq!(
        raw.decode().unwrap(),
        Capabilities::EccCurves(curves.clone())
    );
}

#[test]
fn manual_paging_matches_helper() {
    let Some((mut tpm, _guard)) = connect() else {
        return;
    };
    // Walk TPM_CAP_ALGS four entries at a time and compare with the helper.
    let mut paged = Vec::new();
    let mut prop = 0u32;
    loop {
        let page = tpm
            .get_capability_decoded(cap::ALGS, prop, 4)
            .expect("page");
        let Capabilities::Algorithms(v) = page.capabilities else {
            panic!("wrong group")
        };
        assert!(v.len() <= 4);
        let Some(last) = v.last() else { break };
        prop = last.alg.raw() as u32 + 1;
        paged.extend(v);
        if !page.more_data {
            break;
        }
    }
    assert!(paged.len() > 4, "small pages must have needed moreData");
    assert_eq!(paged, tpm.supported_algorithms().unwrap());
}

#[test]
fn clock_and_tests() {
    let Some((mut tpm, _guard)) = connect() else {
        return;
    };

    let t0 = tpm.read_clock().expect("read_clock");
    // Move the clock forward one minute (owner auth is empty on a fresh sim).
    let target = t0.clock_info.clock + 60_000;
    tpm.clock_set(Handle(rh::OWNER), target, &mut Auth::Password(b""))
        .expect("clock_set");
    let t1 = tpm.read_clock().unwrap();
    assert!(t1.clock_info.clock >= target);
    assert_eq!(t1.clock_info.reset_count, t0.clock_info.reset_count);

    // Going backwards is refused.
    assert!(
        tpm.clock_set(Handle(rh::OWNER), 0, &mut Auth::Password(b""))
            .is_err()
    );

    let tr = tpm.get_test_result().expect("get_test_result");
    assert!(tr.test_result.is_success(), "{:?}", tr.test_result);

    tpm.test_parms(
        Alg::ECC,
        &PublicParms::Ecc {
            symmetric: SymDefObject::null(),
            scheme: AsymScheme::Null,
            curve: ecc_curve::NIST_P256,
            kdf: KdfScheme::Null,
        },
    )
    .expect("P-256 supported");
    assert!(
        tpm.test_parms(
            Alg::ECC,
            &PublicParms::Ecc {
                symmetric: SymDefObject::null(),
                scheme: AsymScheme::Null,
                curve: 0x7777,
                kdf: KdfScheme::Null,
            },
        )
        .is_err(),
        "bogus curve rejected"
    );
}

#[test]
fn hash_command() {
    let Some((mut tpm, _guard)) = connect() else {
        return;
    };
    // SHA-256("abc").
    let expect = [
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22,
        0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00,
        0x15, 0xad,
    ];
    let h = tpm
        .hash(b"abc", Alg::SHA256, Handle(rh::NULL))
        .expect("hash");
    assert_eq!(h.digest.as_slice(), &expect);
    assert_eq!(h.validation.hierarchy, Handle(rh::NULL));

    let h = tpm
        .hash(b"abc", Alg::SHA256, Handle(rh::OWNER))
        .expect("hash with ticket");
    assert_eq!(h.validation.hierarchy, Handle(rh::OWNER));
    assert!(!h.validation.digest.is_empty());
}

#[test]
fn pcr_event_and_reset() {
    let Some((mut tpm, _guard)) = connect() else {
        return;
    };
    // PCR 16 (debug) is resettable and extendable at locality 0.
    tpm.pcr_reset(16, &mut Auth::Password(b"")).expect("reset");
    let zero = tpm.pcr_read_one(Alg::SHA256, 16).unwrap().unwrap();
    assert!(zero.as_slice().iter().all(|&b| b == 0));

    let digests = tpm
        .pcr_event(16, b"hello", &mut Auth::Password(b""))
        .expect("pcr_event");
    let d256 = digests
        .iter()
        .find(|d| d.alg == Alg::SHA256)
        .expect("SHA-256 digest");
    let hashed = tpm.hash(b"hello", Alg::SHA256, Handle(rh::NULL)).unwrap();
    assert_eq!(d256.digest, hashed.digest);

    let after = tpm.pcr_read_one(Alg::SHA256, 16).unwrap().unwrap();
    assert_ne!(after, zero);

    tpm.pcr_reset(16, &mut Auth::Password(b"")).unwrap();
    let again = tpm.pcr_read_one(Alg::SHA256, 16).unwrap().unwrap();
    assert_eq!(again, zero);

    // PCR 0 is not resettable from locality 0.
    assert!(tpm.pcr_reset(0, &mut Auth::Password(b"")).is_err());
    // Oversized event data is a usage error caught before sending.
    assert!(
        tpm.pcr_event(16, &[0u8; 1025], &mut Auth::Password(b""))
            .is_err()
    );
}

#[test]
fn pcr_event_with_hmac_session() {
    let Some((mut tpm, _guard)) = connect() else {
        return;
    };
    let mut sess = tpm.start_hmac_session(Alg::SHA256).expect("session");
    tpm.pcr_event(
        16,
        b"via session",
        &mut Auth::Session {
            session: &mut sess,
            auth_value: b"",
        },
    )
    .expect("pcr_event over HMAC session");
    tpm.pcr_reset(
        16,
        &mut Auth::Session {
            session: &mut sess,
            auth_value: b"",
        },
    )
    .expect("pcr_reset over HMAC session");
    tpm.flush_context(sess.handle()).unwrap();
}

/// `list_handles(ht::LOADED_SESSION)` reports policy sessions (handle type
/// `0x03`) as well as HMAC sessions (`0x02`), and paging past a policy
/// session stays in the loaded-session range.
#[test]
fn list_handles_includes_policy_sessions() {
    let Some((mut tpm, _guard)) = connect() else {
        return;
    };
    let opts = SessionOptions::new(Alg::SHA256);
    let policy = tpm.start_policy_session(&opts).expect("policy session");
    let hmac = tpm.start_session(&opts).expect("hmac session");
    let (ph, hh) = (policy.handle(), hmac.handle());
    assert_eq!(ph.handle_type(), 0x03);
    assert_eq!(hh.handle_type(), 0x02);

    let loaded = tpm.list_handles(ht::LOADED_SESSION).expect("loaded");
    assert!(loaded.contains(&ph), "policy session missing: {loaded:x?}");
    assert!(loaded.contains(&hh), "HMAC session missing: {loaded:x?}");
    // Nothing is context-saved, so neither shows up as saved.
    let saved = tpm.list_handles(ht::SAVED_SESSION).expect("saved");
    assert!(!saved.contains(&ph) && !saved.contains(&hh));

    tpm.flush_session(policy).expect("flush policy");
    tpm.flush_session(hmac).expect("flush hmac");
    let loaded = tpm.list_handles(ht::LOADED_SESSION).expect("loaded");
    assert!(!loaded.contains(&ph) && !loaded.contains(&hh));
}
