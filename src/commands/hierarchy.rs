//! Hierarchy administration (Part 3, §24): enable and disable hierarchies
//! ([`Tpm::hierarchy_control`]), set a hierarchy's auth value
//! ([`Tpm::hierarchy_change_auth`]) or policy ([`Tpm::set_primary_policy`]),
//! replace the endorsement and platform primary seeds ([`Tpm::change_eps`],
//! [`Tpm::change_pps`]), and clear the owner hierarchy ([`Tpm::clear`],
//! gated by [`Tpm::clear_control`]).

use alloc::vec::Vec;

use crate::error::{Error, Result};
use crate::marshal::{Marshal, marshal_tpm2b};
use crate::session::permanent_name;
use crate::tpm::{Auth, Tpm};
use crate::transport::Transport;
use crate::types::constants::{Alg, cc, rh};
use crate::types::handles::Handle;

/// What `TPM2_HierarchyControl` switches on or off: its `enable` parameter, a
/// `TPMI_RH_ENABLES` (Part 2, §9.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum HierarchyEnable {
    /// `TPM_RH_OWNER`: `shEnable`, the storage hierarchy.
    Owner,
    /// `TPM_RH_ENDORSEMENT`: `ehEnable`, the endorsement hierarchy.
    Endorsement,
    /// `TPM_RH_PLATFORM`: `phEnable`, the platform hierarchy. Once disabled,
    /// only `TPM2_Startup(CLEAR)` (a TPM Reset or Restart) turns it back on.
    Platform,
    /// `TPM_RH_PLATFORM_NV`: `phEnableNV`, the platform's NV indices.
    PlatformNv,
}

impl HierarchyEnable {
    /// The `TPM_RH_*` handle sent on the wire.
    pub const fn handle(self) -> Handle {
        Handle(match self {
            HierarchyEnable::Owner => rh::OWNER,
            HierarchyEnable::Endorsement => rh::ENDORSEMENT,
            HierarchyEnable::Platform => rh::PLATFORM,
            HierarchyEnable::PlatformNv => rh::PLATFORM_NV,
        })
    }
}

impl<T: Transport> Tpm<T> {
    /// `TPM2_HierarchyChangeAuth` (Part 3, §24.8): set the auth value of
    /// `hierarchy` (`TPM_RH_OWNER`, `TPM_RH_ENDORSEMENT`, `TPM_RH_PLATFORM`
    /// or `TPM_RH_LOCKOUT`) to `new_auth`. `auth` proves the current one.
    ///
    /// `new_auth` may be at most the size of the TPM's largest supported
    /// digest. Prefer an HMAC session with parameter encryption over a
    /// password authorization when the bus is not trusted, because `new_auth`
    /// otherwise travels in the clear.
    pub fn hierarchy_change_auth(
        &mut self,
        hierarchy: Handle,
        new_auth: &[u8],
        auth: &mut Auth<'_>,
    ) -> Result<()> {
        let mut p = Vec::new();
        marshal_tpm2b(new_auth, &mut p).map_err(|_| Error::Usage("new auth value too long"))?;
        let name = permanent_name(hierarchy);
        self.run(
            cc::HIERARCHY_CHANGE_AUTH,
            &[hierarchy],
            &[&name],
            &p,
            auth,
            0,
        )?;
        Ok(())
    }

    /// `TPM2_Clear` (Part 3, §24.6): reset the owner hierarchy.
    ///
    /// This flushes the owner and endorsement transient objects and evicts
    /// their persistent objects. It replaces the storage primary seed, so
    /// every owner key is lost for good. It replaces `shProof` and `ehProof`,
    /// which invalidates saved contexts and tickets of both hierarchies. It
    /// also resets the owner, endorsement and lockout auth values and
    /// policies to empty. The endorsement primary seed is kept, so the EK
    /// can be regenerated. `auth_handle` is `TPM_RH_LOCKOUT` or
    /// `TPM_RH_PLATFORM`, and `auth` authorizes it. Fails with
    /// `TPM_RC_DISABLED` if [`Tpm::clear_control`] has disabled it. With an
    /// HMAC session on `TPM_RH_LOCKOUT` the response is authenticated with
    /// the reset (empty) lockout auth value, which [`Tpm`] accounts for.
    pub fn clear(&mut self, auth_handle: Handle, auth: &mut Auth<'_>) -> Result<()> {
        let name = permanent_name(auth_handle);
        self.run(cc::CLEAR, &[auth_handle], &[&name], &[], auth, 0)?;
        Ok(())
    }

    /// `TPM2_HierarchyControl` (Part 3, §24.2): enable (`state = true`) or
    /// disable (`state = false`) the hierarchy or NV enable `enable`.
    ///
    /// `auth_handle` is `TPM_RH_PLATFORM`, `TPM_RH_OWNER` or
    /// `TPM_RH_ENDORSEMENT`, authorized by `auth`. The TPM only lets
    ///
    /// * the platform enable anything (`state = true` needs
    ///   `TPM_RH_PLATFORM`);
    /// * the owner disable [`HierarchyEnable::Owner`] and the endorsement
    ///   hierarchy disable [`HierarchyEnable::Endorsement`] (the platform may
    ///   disable either);
    /// * only the platform touch [`HierarchyEnable::Platform`] and
    ///   [`HierarchyEnable::PlatformNv`].
    ///
    /// Other combinations fail with `TPM_RC_AUTH_TYPE`. Disabling a hierarchy
    /// flushes its transient objects; its persistent objects stay but cannot
    /// be used, and commands naming it fail with `TPM_RC_HIERARCHY`. The
    /// enables are `TPMA_STARTUP_CLEAR` state (see
    /// [`tpma_startup_clear`](crate::types::constants::tpma_startup_clear)):
    /// `TPM2_Startup(CLEAR)` sets all of them again, and is the only way to
    /// re-enable the platform hierarchy.
    pub fn hierarchy_control(
        &mut self,
        auth_handle: Handle,
        enable: HierarchyEnable,
        state: bool,
        auth: &mut Auth<'_>,
    ) -> Result<()> {
        let mut p = Vec::with_capacity(5);
        enable.handle().marshal(&mut p);
        p.push(state as u8); // TPMI_YES_NO
        let name = permanent_name(auth_handle);
        self.run(cc::HIERARCHY_CONTROL, &[auth_handle], &[&name], &p, auth, 0)?;
        Ok(())
    }

    /// `TPM2_SetPrimaryPolicy` (Part 3, §24.3): set the `authPolicy` of
    /// `hierarchy` (`TPM_RH_OWNER`, `TPM_RH_ENDORSEMENT`, `TPM_RH_PLATFORM`
    /// or `TPM_RH_LOCKOUT`), so that a policy session satisfying
    /// `auth_policy` can authorize it as well as its auth value.
    ///
    /// `hash_alg` is the policy's hash algorithm and `auth_policy` must be
    /// exactly its digest size (else `TPM_RC_SIZE`); pass an empty
    /// `auth_policy` with [`Alg::NULL`] to remove the policy. `auth`
    /// authorizes `hierarchy`. [`Tpm::clear`] resets the owner, endorsement
    /// and lockout policies, [`Tpm::change_eps`] the endorsement policy, and
    /// [`Tpm::change_pps`] the platform policy, which a TPM Reset also
    /// clears (platform firmware is expected to set it at boot).
    pub fn set_primary_policy(
        &mut self,
        hierarchy: Handle,
        auth_policy: &[u8],
        hash_alg: Alg,
        auth: &mut Auth<'_>,
    ) -> Result<()> {
        let mut p = Vec::new();
        marshal_tpm2b(auth_policy, &mut p).map_err(|_| Error::Usage("auth policy too long"))?;
        hash_alg.marshal(&mut p);
        let name = permanent_name(hierarchy);
        self.run(cc::SET_PRIMARY_POLICY, &[hierarchy], &[&name], &p, auth, 0)?;
        Ok(())
    }

    /// `TPM2_ChangeEPS` (Part 3, §24.4): replace the endorsement primary seed
    /// with a fresh random value. `auth` authorizes `TPM_RH_PLATFORM`.
    ///
    /// Every endorsement-hierarchy key derived from the old seed, including
    /// the EK (whose certificate then no longer matches), is lost for good:
    /// its transient and persistent copies are flushed and `ehProof` changes,
    /// so saved contexts cannot be loaded either. The endorsement hierarchy
    /// is re-enabled and its auth value and policy reset to empty.
    pub fn change_eps(&mut self, auth: &mut Auth<'_>) -> Result<()> {
        let platform = Handle(rh::PLATFORM);
        let name = permanent_name(platform);
        self.run(cc::CHANGE_EPS, &[platform], &[&name], &[], auth, 0)?;
        Ok(())
    }

    /// `TPM2_ChangePPS` (Part 3, §24.5): replace the platform primary seed
    /// with a fresh random value. `auth` authorizes `TPM_RH_PLATFORM`.
    ///
    /// Platform-hierarchy objects (transient and persistent) and platform NV
    /// indices are flushed, `phProof` changes (so saved platform contexts
    /// cannot be loaded), and the platform policy and the PCR policies set by
    /// [`Tpm::pcr_set_auth_policy`] are reset to empty. The platform auth
    /// value is kept.
    pub fn change_pps(&mut self, auth: &mut Auth<'_>) -> Result<()> {
        let platform = Handle(rh::PLATFORM);
        let name = permanent_name(platform);
        self.run(cc::CHANGE_PPS, &[platform], &[&name], &[], auth, 0)?;
        Ok(())
    }

    /// `TPM2_ClearControl` (Part 3, §24.7): disable (`disable = true`) or
    /// re-enable [`Tpm::clear`].
    ///
    /// `auth_handle` is `TPM_RH_LOCKOUT` or `TPM_RH_PLATFORM`, authorized by
    /// `auth`. Either may disable `TPM2_Clear`, but only the platform may
    /// enable it again (the lockout authority gets `TPM_RC_AUTH_FAIL`). The
    /// setting is persistent (`TPMA_PERMANENT.disableClear`, see
    /// [`tpma_permanent`](crate::types::constants::tpma_permanent)).
    pub fn clear_control(
        &mut self,
        auth_handle: Handle,
        disable: bool,
        auth: &mut Auth<'_>,
    ) -> Result<()> {
        let p = [disable as u8]; // TPMI_YES_NO
        let name = permanent_name(auth_handle);
        self.run(cc::CLEAR_CONTROL, &[auth_handle], &[&name], &p, auth, 0)?;
        Ok(())
    }
}
