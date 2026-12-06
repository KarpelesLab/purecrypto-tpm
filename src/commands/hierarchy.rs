//! Hierarchy administration (Part 3, §24): change a hierarchy's auth value,
//! and clear the owner hierarchy.

use alloc::vec::Vec;

use crate::error::{Error, Result};
use crate::marshal::marshal_tpm2b;
use crate::session::permanent_name;
use crate::tpm::{Auth, Tpm};
use crate::transport::Transport;
use crate::types::constants::cc;
use crate::types::handles::Handle;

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
    /// `TPM_RC_DISABLED` if `TPM2_ClearControl` has disabled it.
    pub fn clear(&mut self, auth_handle: Handle, auth: &mut Auth<'_>) -> Result<()> {
        let name = permanent_name(auth_handle);
        self.run(cc::CLEAR, &[auth_handle], &[&name], &[], auth, 0)?;
        Ok(())
    }
}
