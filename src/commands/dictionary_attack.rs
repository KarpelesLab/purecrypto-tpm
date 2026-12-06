//! Dictionary-attack protection (Part 3, §25; Part 1, §19.8).
//!
//! Every failed authorization of a DA-protected entity (an object without
//! `noDA`, an NV index without `TPMA_NV_NO_DA`, or a hierarchy's auth value)
//! increments the TPM's failure counter. When it reaches `maxTries` the TPM
//! is in *lockout*: authorizations of DA-protected entities fail with
//! `TPM_RC_LOCKOUT` until one failure is forgiven every `recoveryTime`
//! seconds, or until the lockout authority runs
//! [`Tpm::dictionary_attack_lock_reset`].
//!
//! Both commands here authorize `TPM_RH_LOCKOUT`, which has its own lockout:
//! after one failed lockout authorization, further attempts are refused for
//! `lockoutRecovery` seconds (or until the next TPM reset, if it is 0).

use alloc::vec::Vec;

use crate::error::Result;
use crate::marshal::Marshal;
use crate::session::permanent_name;
use crate::tpm::{Auth, Tpm};
use crate::transport::Transport;
use crate::types::constants::{cc, rh};
use crate::types::handles::Handle;

/// The arguments of [`Tpm::dictionary_attack_parameters`] (Part 3, §25.3):
/// the dictionary-attack thresholds, all read back by
/// `TPM2_GetCapability(TPM_PT_MAX_AUTH_FAIL, …)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct DaParameters {
    /// `newMaxTries`: failures before lockout (`TPM_PT_MAX_AUTH_FAIL`). `0`
    /// puts the TPM in lockout at once.
    pub max_tries: u32,
    /// `newRecoveryTime`: seconds after which one failure is forgotten
    /// (`TPM_PT_LOCKOUT_INTERVAL`). `0` disables DA protection.
    pub recovery_time: u32,
    /// `lockoutRecovery`: seconds a failed `TPM_RH_LOCKOUT` authorization
    /// blocks the next one (`TPM_PT_LOCKOUT_RECOVERY`). `0` blocks it until
    /// the next TPM reset.
    pub lockout_recovery: u32,
}

impl DaParameters {
    /// The three thresholds, in the command's order.
    pub const fn new(max_tries: u32, recovery_time: u32, lockout_recovery: u32) -> Self {
        DaParameters {
            max_tries,
            recovery_time,
            lockout_recovery,
        }
    }
}

impl<T: Transport> Tpm<T> {
    /// `TPM2_DictionaryAttackLockReset` (Part 3, §25.2): clear the failure
    /// counter, ending a lockout. `auth` authorizes `TPM_RH_LOCKOUT` (its
    /// auth value, or a policy session satisfying the lockout policy).
    pub fn dictionary_attack_lock_reset(&mut self, auth: &mut Auth<'_>) -> Result<()> {
        let lockout = Handle(rh::LOCKOUT);
        let name = permanent_name(lockout);
        self.run(
            cc::DICTIONARY_ATTACK_LOCK_RESET,
            &[lockout],
            &[&name],
            &[],
            auth,
            0,
        )?;
        Ok(())
    }

    /// `TPM2_DictionaryAttackParameters` (Part 3, §25.3): set the
    /// dictionary-attack thresholds. `auth` authorizes `TPM_RH_LOCKOUT`.
    ///
    /// The TPM may refuse with `TPM_RC_NV_RATE` / `TPM_RC_NV_UNAVAILABLE` if
    /// it cannot write NV right now.
    pub fn dictionary_attack_parameters(
        &mut self,
        params: &DaParameters,
        auth: &mut Auth<'_>,
    ) -> Result<()> {
        let lockout = Handle(rh::LOCKOUT);
        let name = permanent_name(lockout);
        let mut p = Vec::with_capacity(12);
        params.max_tries.marshal(&mut p); // newMaxTries
        params.recovery_time.marshal(&mut p); // newRecoveryTime
        params.lockout_recovery.marshal(&mut p); // lockoutRecovery
        self.run(
            cc::DICTIONARY_ATTACK_PARAMETERS,
            &[lockout],
            &[&name],
            &p,
            auth,
            0,
        )?;
        Ok(())
    }
}
