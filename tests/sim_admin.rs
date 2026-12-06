//! Hierarchy and platform administration against a TPM simulator:
//! `HierarchyControl`, `SetPrimaryPolicy`, `ChangeEPS`/`ChangePPS`,
//! `ClearControl` (and `Clear` by an HMAC-authorized lockout whose auth value
//! the command resets), `PCR_Allocate`, `PCR_SetAuthPolicy`/`SetAuthValue`,
//! `PP_Commands`, `SetAlgorithmSet` and `ClockRateAdjust`.
//!
//! Skipped unless `PURECRYPTO_TPM_SIM` names the simulator socket; see
//! `tests/common/mod.rs`. The simulator is shared with every other test
//! binary, so each test puts back what it changes *before* asserting:
//! hierarchies are re-enabled, primary and PCR policies emptied, PCR auth
//! values emptied (and the PCRs used reset), `TPM2_Clear` re-enabled, the
//! original PCR allocation re-sent, the algorithm set restored and the
//! locality set back to 0. The platform hierarchy itself is never disabled,
//! since only a TPM restart would bring it back.

#![cfg(feature = "simulator")]

mod common;

use purecrypto_tpm::commands::hierarchy::HierarchyEnable;
use purecrypto_tpm::commands::misc::ClockAdjust;
use purecrypto_tpm::policy::PolicyBuilder;
use purecrypto_tpm::session::SessionOptions;
use purecrypto_tpm::transport::{SimulatorTransport, Transport};
use purecrypto_tpm::types::capability::Capabilities;
use purecrypto_tpm::types::constants::{
    Alg, cap, cc, ht, pt, pt_pcr, rh, tpma_permanent, tpma_startup_clear,
};
use purecrypto_tpm::types::handles::Handle;
use purecrypto_tpm::types::structures::{Buffer, Public, SensitiveCreate};
use purecrypto_tpm::{Auth, Error, Result, Session, Tpm};

use std::sync::MutexGuard;

const OWNER: Handle = Handle(rh::OWNER);
const ENDORSEMENT: Handle = Handle(rh::ENDORSEMENT);
const PLATFORM: Handle = Handle(rh::PLATFORM);
const LOCKOUT: Handle = Handle(rh::LOCKOUT);

/// `TPM_RC_HIERARCHY`.
const RC_HIERARCHY: u32 = 0x085;
/// `TPM_RC_DISABLED`.
const RC_DISABLED: u32 = 0x120;
/// `TPM_RC_BAD_AUTH`.
const RC_BAD_AUTH: u32 = 0x0A2;
/// `TPM_RC_POLICY_FAIL`.
const RC_POLICY_FAIL: u32 = 0x09D;
/// `TPM_RC_PP`.
const RC_PP: u32 = 0x090;

/// [`common::connect`], then flush loaded *policy* sessions too:
/// `TPM_CAP_HANDLES` from `TPM_HT_LOADED_SESSION` lists them with their
/// `0x03` handle type, which `Tpm::list_handles` (and so the common
/// cleanup) filters out, so a policy session leaked by a failed run would
/// otherwise keep a session slot.
fn connect() -> Option<(Tpm<SimulatorTransport>, MutexGuard<'static, ()>)> {
    let (mut tpm, guard) = common::connect()?;
    if let Ok(page) = tpm.get_capability_decoded(cap::HANDLES, ht::LOADED_SESSION, 64)
        && let Capabilities::Handles(handles) = page.capabilities
    {
        for h in handles {
            let _ = tpm.flush_context(h);
        }
    }
    Some((tpm, guard))
}

fn rc_base<T: core::fmt::Debug>(r: &Result<T>) -> u32 {
    match r {
        Err(Error::Tpm(rc)) => rc.base().raw(),
        other => panic!("expected a TPM error, got {other:?}"),
    }
}

fn pw() -> Auth<'static> {
    Auth::Password(b"")
}

fn hmac_session<T: Transport>(tpm: &mut Tpm<T>) -> Session {
    tpm.start_hmac_session(Alg::SHA256).expect("HMAC session")
}

/// A SHA-256 policy of `TPM2_PolicyCommandCode(code)` alone.
fn command_code_policy(code: u32) -> Vec<u8> {
    PolicyBuilder::new(Alg::SHA256)
        .unwrap()
        .command_code(code)
        .into_digest()
}

fn property<T: Transport>(tpm: &mut Tpm<T>, p: u32) -> u32 {
    tpm.get_tpm_property(p)
        .expect("property")
        .expect("reported")
}

/// Creates a primary under `hierarchy` and returns its Name, flushing it.
fn primary_name<T: Transport>(
    tpm: &mut Tpm<T>,
    hierarchy: Handle,
    template: &Public,
    auth: &mut Auth<'_>,
) -> Result<Buffer> {
    let p = tpm.create_primary(hierarchy, &SensitiveCreate::default(), template, auth)?;
    tpm.flush_context(p.handle).expect("flush primary");
    Ok(p.name)
}

fn storage_primary<T: Transport>(tpm: &mut Tpm<T>, hierarchy: Handle) -> Result<Buffer> {
    primary_name(
        tpm,
        hierarchy,
        &Public::ecc_storage_parent(Alg::SHA256),
        &mut pw(),
    )
}

fn flush(tpm: &mut Tpm<SimulatorTransport>, s: Session) {
    let _ = tpm.flush_session(s);
}

#[test]
fn hierarchy_control_disables_owner_and_endorsement() {
    let Some((mut tpm, _guard)) = connect() else {
        return;
    };
    let mut s = hmac_session(&mut tpm);

    // The owner disables its own hierarchy (HMAC-authorized) ...
    let disabled = tpm.hierarchy_control(
        OWNER,
        HierarchyEnable::Owner,
        false,
        &mut Auth::Session {
            session: &mut s,
            auth_value: b"",
        },
    );
    let sc = tpm.get_tpm_property(pt::STARTUP_CLEAR);
    let refused = storage_primary(&mut tpm, OWNER);
    // ... and only the platform can enable it again.
    tpm.hierarchy_control(PLATFORM, HierarchyEnable::Owner, true, &mut pw())
        .expect("re-enable owner");

    disabled.expect("owner disables owner");
    let sc = sc.expect("property").expect("reported");
    assert_eq!(sc & tpma_startup_clear::SH_ENABLE, 0, "shEnable still set");
    assert_eq!(rc_base(&refused), RC_HIERARCHY);
    storage_primary(&mut tpm, OWNER).expect("owner usable again");

    // Same for the endorsement hierarchy, authorized by itself.
    let disabled = tpm.hierarchy_control(
        ENDORSEMENT,
        HierarchyEnable::Endorsement,
        false,
        &mut Auth::Session {
            session: &mut s,
            auth_value: b"",
        },
    );
    let sc = tpm.get_tpm_property(pt::STARTUP_CLEAR);
    let refused = primary_name(&mut tpm, ENDORSEMENT, &Public::ek_ecc_p256(), &mut pw());
    tpm.hierarchy_control(PLATFORM, HierarchyEnable::Endorsement, true, &mut pw())
        .expect("re-enable endorsement");

    disabled.expect("endorsement disables endorsement");
    let sc = sc.expect("property").expect("reported");
    assert_eq!(sc & tpma_startup_clear::EH_ENABLE, 0, "ehEnable still set");
    assert_eq!(rc_base(&refused), RC_HIERARCHY);
    primary_name(&mut tpm, ENDORSEMENT, &Public::ek_ecc_p256(), &mut pw())
        .expect("endorsement usable again");

    let sc = property(&mut tpm, pt::STARTUP_CLEAR);
    let all = tpma_startup_clear::PH_ENABLE
        | tpma_startup_clear::SH_ENABLE
        | tpma_startup_clear::EH_ENABLE
        | tpma_startup_clear::PH_ENABLE_NV;
    assert_eq!(sc & all, all, "every hierarchy enabled at the end");
    flush(&mut tpm, s);
}

#[test]
fn set_primary_policy_authorizes_owner_by_policy() {
    let Some((mut tpm, _guard)) = connect() else {
        return;
    };
    let policy = command_code_policy(cc::CREATE_PRIMARY);
    let mut s = hmac_session(&mut tpm);
    let set = tpm.set_primary_policy(
        OWNER,
        &policy,
        Alg::SHA256,
        &mut Auth::Session {
            session: &mut s,
            auth_value: b"",
        },
    );

    // The policy authorizes CreatePrimary on the owner hierarchy; a session
    // that has not satisfied it does not.
    let by_policy = with_policy_session(&mut tpm, Some(cc::CREATE_PRIMARY), storage_primary_with);
    let unsatisfied = with_policy_session(&mut tpm, None, storage_primary_with);

    tpm.set_primary_policy(OWNER, &[], Alg::NULL, &mut pw())
        .expect("remove owner policy");
    let after_removal =
        with_policy_session(&mut tpm, Some(cc::CREATE_PRIMARY), storage_primary_with);

    set.expect("SetPrimaryPolicy");
    by_policy.expect("policy session authorizes the owner");
    assert_eq!(rc_base(&unsatisfied), RC_POLICY_FAIL);
    assert!(
        after_removal.is_err(),
        "policy still accepted after removal"
    );
    flush(&mut tpm, s);
}

/// Starts a policy session, asserts `TPM2_PolicyCommandCode(code)` if
/// given, runs `f` with it and flushes it, whatever the outcome.
fn with_policy_session<R>(
    tpm: &mut Tpm<SimulatorTransport>,
    code: Option<u32>,
    f: impl FnOnce(&mut Tpm<SimulatorTransport>, &mut Session) -> Result<R>,
) -> Result<R> {
    let mut p = tpm.start_policy_session(&SessionOptions::new(Alg::SHA256))?;
    let r = match code {
        Some(c) => tpm.policy_command_code(&mut p, c),
        None => Ok(()),
    }
    .and_then(|()| f(tpm, &mut p));
    let _ = tpm.flush_session(p);
    r
}

fn storage_primary_with(tpm: &mut Tpm<SimulatorTransport>, s: &mut Session) -> Result<Buffer> {
    primary_name(
        tpm,
        OWNER,
        &Public::ecc_storage_parent(Alg::SHA256),
        &mut Auth::Session {
            session: s,
            auth_value: b"",
        },
    )
}

#[test]
fn change_eps_regenerates_ek_and_resets_endorsement_auth() {
    let Some((mut tpm, _guard)) = connect() else {
        return;
    };
    let ek = Public::ek_ecc_p256();
    let before = primary_name(&mut tpm, ENDORSEMENT, &ek, &mut pw()).expect("EK before");

    let mut s = hmac_session(&mut tpm);
    tpm.hierarchy_change_auth(
        ENDORSEMENT,
        b"eh-pw",
        &mut Auth::Session {
            session: &mut s,
            auth_value: b"",
        },
    )
    .expect("set endorsement auth");
    let changed = tpm.change_eps(&mut Auth::Session {
        session: &mut s,
        auth_value: b"",
    });
    if changed.is_err() {
        tpm.hierarchy_change_auth(ENDORSEMENT, b"", &mut Auth::Password(b"eh-pw"))
            .expect("restore endorsement auth");
    }
    changed.expect("ChangeEPS");

    // The endorsement auth is empty again, and the same template now
    // yields a different EK.
    let perm = property(&mut tpm, pt::PERMANENT);
    assert_eq!(perm & tpma_permanent::ENDORSEMENT_AUTH_SET, 0);
    let after = primary_name(&mut tpm, ENDORSEMENT, &ek, &mut pw()).expect("EK after");
    assert_ne!(before, after, "ChangeEPS kept the EK");
    flush(&mut tpm, s);
}

#[test]
fn change_pps_regenerates_platform_primaries_and_resets_policy() {
    let Some((mut tpm, _guard)) = connect() else {
        return;
    };
    let before = storage_primary(&mut tpm, PLATFORM).expect("platform primary before");
    tpm.set_primary_policy(
        PLATFORM,
        &command_code_policy(cc::CREATE_PRIMARY),
        Alg::SHA256,
        &mut pw(),
    )
    .expect("set platform policy");
    let by_policy_before =
        with_policy_session(&mut tpm, Some(cc::CREATE_PRIMARY), platform_primary_with);

    let mut s = hmac_session(&mut tpm);
    let changed = tpm.change_pps(&mut Auth::Session {
        session: &mut s,
        auth_value: b"",
    });
    if changed.is_err() {
        tpm.set_primary_policy(PLATFORM, &[], Alg::NULL, &mut pw())
            .expect("remove platform policy");
    }
    by_policy_before.expect("platform policy authorizes the platform");
    changed.expect("ChangePPS");

    let after = storage_primary(&mut tpm, PLATFORM).expect("platform primary after");
    assert_ne!(before, after, "ChangePPS kept the platform primary");
    // The platform policy is gone: the session that satisfies it is refused.
    let by_policy = with_policy_session(&mut tpm, Some(cc::CREATE_PRIMARY), platform_primary_with);
    assert!(by_policy.is_err(), "platform policy survived ChangePPS");
    flush(&mut tpm, s);
}

fn platform_primary_with(tpm: &mut Tpm<SimulatorTransport>, s: &mut Session) -> Result<Buffer> {
    primary_name(
        tpm,
        PLATFORM,
        &Public::ecc_storage_parent(Alg::SHA256),
        &mut Auth::Session {
            session: s,
            auth_value: b"",
        },
    )
}

#[test]
fn clear_control_disables_clear() {
    let Some((mut tpm, _guard)) = connect() else {
        return;
    };
    let mut s = hmac_session(&mut tpm);
    let disabled = tpm.clear_control(
        LOCKOUT,
        true,
        &mut Auth::Session {
            session: &mut s,
            auth_value: b"",
        },
    );
    let perm = tpm
        .get_tpm_property(pt::PERMANENT)
        .ok()
        .flatten()
        .unwrap_or(0);
    // Only try Clear once disableClear is confirmed, so a broken
    // ClearControl cannot wipe the owner hierarchy here.
    let cleared =
        (perm & tpma_permanent::DISABLE_CLEAR != 0).then(|| tpm.clear(LOCKOUT, &mut pw()));
    let enabled = tpm.clear_control(
        PLATFORM,
        false,
        &mut Auth::Session {
            session: &mut s,
            auth_value: b"",
        },
    );
    if enabled.is_err() {
        tpm.clear_control(PLATFORM, false, &mut pw())
            .expect("re-enable Clear");
    }

    disabled.expect("ClearControl(disable)");
    let cleared = cleared.expect("disableClear set");
    assert_eq!(rc_base(&cleared), RC_DISABLED);
    enabled.expect("ClearControl(enable)");
    let perm = property(&mut tpm, pt::PERMANENT);
    assert_eq!(
        perm & tpma_permanent::DISABLE_CLEAR,
        0,
        "Clear still disabled"
    );
    flush(&mut tpm, s);
}

/// `TPM2_Clear` resets `lockoutAuth`, so an HMAC session authorizing
/// `TPM_RH_LOCKOUT` gets a response keyed by the new, empty value.
#[test]
fn clear_by_lockout_hmac_resets_lockout_auth() {
    let Some((mut tpm, _guard)) = connect() else {
        return;
    };
    tpm.hierarchy_change_auth(LOCKOUT, b"lk-pw", &mut pw())
        .expect("set lockout auth");
    let mut s = hmac_session(&mut tpm);
    let cleared = tpm.clear(
        LOCKOUT,
        &mut Auth::Session {
            session: &mut s,
            auth_value: b"lk-pw",
        },
    );
    let perm = property(&mut tpm, pt::PERMANENT);
    if perm & tpma_permanent::LOCKOUT_AUTH_SET != 0 {
        tpm.hierarchy_change_auth(LOCKOUT, b"", &mut Auth::Password(b"lk-pw"))
            .expect("restore lockout auth");
    }
    cleared.expect("Clear with the response keyed by the reset lockout auth");
    assert_eq!(perm & tpma_permanent::LOCKOUT_AUTH_SET, 0);
    flush(&mut tpm, s);
}

/// A PCR in group `group` (a `pt_pcr` tag) that can be extended and reset
/// from one locality, and that locality.
fn pcr_in_group(tpm: &mut Tpm<SimulatorTransport>, group: u32) -> Option<(u32, u8)> {
    let props = tpm.pcr_properties().expect("pcr properties");
    let has = |tag: u32, pcr: u32| props.iter().any(|p| p.tag == tag && p.is_selected(pcr));
    (0..32).find_map(|pcr| {
        if !has(group, pcr) {
            return None;
        }
        (0u8..=3)
            .find(|&l| {
                has(pt_pcr::EXTEND_L0 + 2 * l as u32, pcr)
                    && has(pt_pcr::RESET_L0 + 2 * l as u32, pcr)
            })
            .map(|l| (pcr, l))
    })
}

const DIGEST: [u8; 32] = [0x5A; 32];

fn extend(tpm: &mut Tpm<SimulatorTransport>, pcr: u32, auth: &mut Auth<'_>) -> Result<()> {
    tpm.pcr_extend(pcr, &[(Alg::SHA256, &DIGEST)], auth)
}

#[test]
fn pcr_set_auth_value_gates_extend() {
    let Some((mut tpm, _guard)) = connect() else {
        return;
    };
    let Some((pcr, locality)) = pcr_in_group(&mut tpm, pt_pcr::AUTH) else {
        eprintln!("no PCR in an auth group is extendable and resettable; skipping");
        return;
    };
    tpm.transport_mut().set_locality(locality);
    let mut s = hmac_session(&mut tpm);

    // Set (with an HMAC session, whose response is keyed by the new value).
    let set = tpm.pcr_set_auth_value(
        pcr,
        b"pcr-pw",
        &mut Auth::Session {
            session: &mut s,
            auth_value: b"",
        },
    );
    let empty = extend(&mut tpm, pcr, &mut pw());
    let by_hmac = extend(
        &mut tpm,
        pcr,
        &mut Auth::Session {
            session: &mut s,
            auth_value: b"pcr-pw",
        },
    );
    let by_password = extend(&mut tpm, pcr, &mut Auth::Password(b"pcr-pw"));

    // Restore the empty auth value (again over HMAC), then the PCR.
    let unset = tpm.pcr_set_auth_value(
        pcr,
        b"",
        &mut Auth::Session {
            session: &mut s,
            auth_value: b"pcr-pw",
        },
    );
    if unset.is_err() {
        let _ = tpm.pcr_set_auth_value(pcr, b"", &mut Auth::Password(b"pcr-pw"));
    }
    let reset = tpm.pcr_reset(pcr, &mut pw());
    tpm.transport_mut().set_locality(0);

    set.expect("PCR_SetAuthValue");
    assert_eq!(rc_base(&empty), RC_BAD_AUTH);
    by_hmac.expect("extend with the PCR auth over HMAC");
    by_password.expect("extend with the PCR auth as a password");
    unset.expect("PCR_SetAuthValue back to empty");
    reset.expect("PCR_Reset with the empty auth again");
    flush(&mut tpm, s);
}

#[test]
fn pcr_set_auth_policy_authorizes_extend() {
    let Some((mut tpm, _guard)) = connect() else {
        return;
    };
    let Some((pcr, locality)) = pcr_in_group(&mut tpm, pt_pcr::POLICY) else {
        eprintln!("no PCR in a policy group is extendable and resettable; skipping");
        return;
    };
    let policy = command_code_policy(cc::PCR_EXTEND);
    let mut s = hmac_session(&mut tpm);
    let set = tpm.pcr_set_auth_policy(
        &policy,
        Alg::SHA256,
        pcr,
        &mut Auth::Session {
            session: &mut s,
            auth_value: b"",
        },
    );

    tpm.transport_mut().set_locality(locality);
    let extend_by_policy = |tpm: &mut Tpm<SimulatorTransport>, p: &mut Session| {
        extend(
            tpm,
            pcr,
            &mut Auth::Session {
                session: p,
                auth_value: b"",
            },
        )
    };
    let by_policy = with_policy_session(&mut tpm, Some(cc::PCR_EXTEND), extend_by_policy);

    let unset = tpm.pcr_set_auth_policy(&[], Alg::NULL, pcr, &mut pw());
    let after_removal = with_policy_session(&mut tpm, Some(cc::PCR_EXTEND), extend_by_policy);
    let reset = tpm.pcr_reset(pcr, &mut pw());
    tpm.transport_mut().set_locality(0);

    set.expect("PCR_SetAuthPolicy");
    by_policy.expect("policy session authorizes PCR_Extend");
    unset.expect("remove PCR policy");
    assert!(
        after_removal.is_err(),
        "PCR policy still accepted after removal"
    );
    reset.expect("PCR_Reset");
    flush(&mut tpm, s);
}

#[test]
fn pcr_allocate_round_trip() {
    let Some((mut tpm, _guard)) = connect() else {
        return;
    };
    let original = tpm.pcr_allocation().expect("allocation");
    let banks = tpm.pcr_banks().expect("banks");
    let mut s = hmac_session(&mut tpm);

    // Re-sending the current allocation is always accepted.
    let same = tpm.pcr_allocate(
        &original,
        &mut Auth::Session {
            session: &mut s,
            auth_value: b"",
        },
    );

    // Drop one bank (if more than one is allocated): accepted, but only for
    // the next TPM Reset.
    let dropped = (banks.len() > 1).then(|| {
        let mut less = original.clone();
        for sel in less.0.iter_mut().filter(|sel| sel.hash == banks[0]) {
            sel.select.iter_mut().for_each(|b| *b = 0);
        }
        tpm.pcr_allocate(&less, &mut pw())
    });
    let banks_meanwhile = tpm.pcr_banks();

    // Put the original allocation back as the pending one.
    let restored = tpm.pcr_allocate(&original, &mut pw());
    let restored = match restored {
        Ok(r) if r.allocation_success => r,
        other => {
            let again = tpm.pcr_allocate(&original, &mut pw());
            panic!("restoring the PCR allocation failed: {other:?} / {again:?}")
        }
    };
    assert_eq!(tpm.pcr_allocation().expect("allocation"), original);

    let same = same.expect("PCR_Allocate (unchanged)");
    assert!(same.allocation_success);
    assert!(same.size_needed <= same.size_available);
    assert_eq!(same.max_pcr, property(&mut tpm, pt::PCR_COUNT));
    assert_eq!(restored, same);
    if let Some(dropped) = dropped {
        let dropped = dropped.expect("PCR_Allocate (one bank fewer)");
        assert!(dropped.allocation_success);
        assert!(dropped.size_needed < same.size_needed);
        // The banks in use do not change until the next TPM Reset.
        assert_eq!(banks_meanwhile.expect("banks"), banks);
    }
    flush(&mut tpm, s);
}

#[test]
fn pp_commands_needs_physical_presence() {
    let Some((mut tpm, _guard)) = connect() else {
        return;
    };
    let pp_list = |tpm: &mut Tpm<SimulatorTransport>| match tpm
        .get_capability_decoded(cap::PP_COMMANDS, 0, 256)
        .expect("PP list")
        .capabilities
    {
        Capabilities::PpCommands(v) => v,
        other => panic!("unexpected capability {other:?}"),
    };
    let before = pp_list(&mut tpm);
    assert!(
        before.contains(&cc::PP_COMMANDS),
        "PP_Commands always needs PP"
    );

    let r = tpm.pp_commands(&[cc::CLOCK_RATE_ADJUST], &[], &mut pw());
    match r {
        Ok(()) => {
            // The platform asserts PP: the command joined the list. Undo.
            let during = pp_list(&mut tpm);
            tpm.pp_commands(&[], &[cc::CLOCK_RATE_ADJUST], &mut pw())
                .expect("PP_Commands clear");
            assert!(during.contains(&cc::CLOCK_RATE_ADJUST));
        }
        Err(_) => {
            // swtpm does not assert physical presence.
            assert_eq!(rc_base(&r), RC_PP);
        }
    }
    assert_eq!(pp_list(&mut tpm), before);
}

#[test]
fn set_algorithm_set_round_trip() {
    let Some((mut tpm, _guard)) = connect() else {
        return;
    };
    let original = property(&mut tpm, pt::ALGORITHM_SET);
    let mut s = hmac_session(&mut tpm);
    let set = tpm.set_algorithm_set(
        original ^ 1,
        &mut Auth::Session {
            session: &mut s,
            auth_value: b"",
        },
    );
    let during = tpm.get_tpm_property(pt::ALGORITHM_SET);
    tpm.set_algorithm_set(original, &mut pw())
        .expect("restore algorithm set");

    set.expect("SetAlgorithmSet");
    assert_eq!(during.expect("property"), Some(original ^ 1));
    assert_eq!(property(&mut tpm, pt::ALGORITHM_SET), original);
    flush(&mut tpm, s);
}

#[test]
fn clock_rate_adjust_steps() {
    let Some((mut tpm, _guard)) = connect() else {
        return;
    };
    let mut s = hmac_session(&mut tpm);
    // Every step is undone by its opposite, so the rate ends at nominal.
    for (up, down) in [
        (ClockAdjust::FineFaster, ClockAdjust::FineSlower),
        (ClockAdjust::MediumSlower, ClockAdjust::MediumFaster),
        (ClockAdjust::CoarseFaster, ClockAdjust::CoarseSlower),
    ] {
        tpm.clock_rate_adjust(
            OWNER,
            up,
            &mut Auth::Session {
                session: &mut s,
                auth_value: b"",
            },
        )
        .expect("ClockRateAdjust (owner)");
        tpm.clock_rate_adjust(PLATFORM, down, &mut pw())
            .expect("ClockRateAdjust (platform)");
    }
    tpm.clock_rate_adjust(OWNER, ClockAdjust::NoChange, &mut pw())
        .expect("ClockRateAdjust (no change)");
    // The clock keeps running.
    let t0 = tpm.read_clock().expect("clock").clock_info.clock;
    std::thread::sleep(std::time::Duration::from_millis(20));
    assert!(tpm.read_clock().expect("clock").clock_info.clock > t0);
    flush(&mut tpm, s);
}
