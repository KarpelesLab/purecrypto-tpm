//! Context management (Part 3, §28): save and reload object/session
//! contexts, and move objects in and out of persistent storage.
//!
//! A TPM has only a few transient object slots. `ContextSave` swaps a loaded
//! object (or session) out to an encrypted, integrity-protected
//! [`Context`] blob the host keeps, and `ContextLoad` brings it back under a
//! fresh handle. `EvictControl` copies a transient object into NV-backed
//! persistent storage (`0x81xxxxxx`), where it survives resets, or removes it
//! again. `FlushContext` lives with the session commands
//! ([`Tpm::flush_context`]).

use alloc::vec::Vec;

use crate::error::Result;
use crate::marshal::{Marshal, Reader, Unmarshal};
use crate::session::permanent_name;
use crate::tpm::{Auth, Tpm};
use crate::transport::Transport;
use crate::types::constants::cc;
use crate::types::handles::Handle;
use crate::types::structures::Context;

impl<T: Transport> Tpm<T> {
    /// `TPM2_ContextSave` (Part 3, §28.2): save the context of a loaded
    /// transient object or session `handle`. Needs no authorization.
    ///
    /// Saving an object leaves it loaded (flush it separately to free the
    /// slot). Saving a session removes it from TPM memory, so it must be
    /// reloaded before use.
    pub fn context_save(&mut self, handle: Handle) -> Result<Context> {
        let resp = self.run(cc::CONTEXT_SAVE, &[handle], &[], &[], &mut Auth::None, 0)?;
        let mut r = Reader::new(&resp.params);
        Context::unmarshal(&mut r)
    }

    /// `TPM2_ContextLoad` (Part 3, §28.3): reload a saved context, returning
    /// its new handle. Needs no authorization.
    ///
    /// A loaded object keeps its Name. A session keeps its handle and can be
    /// loaded only once per save.
    pub fn context_load(&mut self, context: &Context) -> Result<Handle> {
        let p = context.to_bytes();
        let resp = self.run(cc::CONTEXT_LOAD, &[], &[], &p, &mut Auth::None, 1)?;
        Ok(resp.handles[0])
    }

    /// `TPM2_EvictControl` (Part 3, §28.5): make a transient object
    /// persistent, or evict a persistent one.
    ///
    /// * To **persist**, pass the loaded transient `object` (and its Name) and
    ///   the free persistent handle to occupy (`0x81000000`–`0x817FFFFF` for
    ///   the owner, `0x81800000`–`0x81FFFFFF` for the platform). The
    ///   transient copy stays loaded.
    /// * To **evict**, pass the persistent handle as both `object` and
    ///   `persistent`.
    ///
    /// `provision` is `TPM_RH_OWNER` or `TPM_RH_PLATFORM` and must match the
    /// object's hierarchy. `auth` authorizes it. The object itself needs no
    /// authorization.
    pub fn evict_control(
        &mut self,
        provision: Handle,
        object: Handle,
        object_name: &[u8],
        persistent: Handle,
        auth: &mut Auth<'_>,
    ) -> Result<()> {
        let mut p = Vec::new();
        persistent.marshal(&mut p); // persistentHandle (a parameter)
        let provision_name = permanent_name(provision);
        self.run(
            cc::EVICT_CONTROL,
            &[provision, object],
            &[&provision_name, object_name],
            &p,
            auth,
            0,
        )?;
        Ok(())
    }
}
