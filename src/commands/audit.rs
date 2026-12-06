//! Command audit (Part 3, §21; Part 1, *Command Audit*):
//! `TPM2_SetCommandCodeAuditStatus` and a host-side mirror of the TPM's
//! command-audit digest.
//!
//! The TPM keeps one command-audit digest for the commands on its audit list.
//! After every successful audited command it computes
//!
//! ```text
//! commandAuditDigest_new = H_auditAlg(commandAuditDigest_old || cpHash || rpHash)
//! ```
//!
//! where `cpHash` / `rpHash` are taken with the audit algorithm `auditAlg`
//! (over the parameters as transmitted, i.e. encrypted when parameter
//! encryption is in use). The digest starts from zeros the first time a
//! command is audited after it was cleared; it is cleared by a
//! `TPM2_GetCommandAuditDigest` signed with a key other than `TPM_RH_NULL`,
//! by a change of `auditAlg`, and by a TPM Reset. `TPM2_GetCommandAuditDigest`
//! reports it, together with a digest of the audit list, in a signed
//! [`CommandAuditInfo`].
//!
//! A [`CommandAuditTracker`] installed with
//! [`Tpm::track_command_audit`] repeats that computation for every command
//! sent through the `Tpm`, so [`CommandAuditTracker::check_attestation`] can
//! tell whether a `TPM2_GetCommandAuditDigest` attestation covers exactly the
//! audited commands this host sent. [`Tpm::start_command_audit_tracking`]
//! puts the TPM's digest into its cleared state and installs a matching
//! tracker in one step.
//!
//! [`CommandAuditInfo`]: crate::types::attest::CommandAuditInfo

use alloc::string::String;
use alloc::vec::Vec;

use purecrypto::ct::ConstantTimeEq;

use crate::crypto;
use crate::error::{Error, Result};
use crate::marshal::Marshal;
use crate::tpm::{Auth, Tpm};
use crate::transport::Transport;
use crate::types::attest::{Attest, Attested};
use crate::types::capability::Capabilities;
use crate::types::constants::{Alg, cap, cc, ht, rh};
use crate::types::handles::Handle;

/// `TPM_CC_SetCommandCodeAuditStatus`.
const CC_SET_COMMAND_CODE_AUDIT_STATUS: u32 = 0x0000_0140;

/// Capability entries to ask for per `TPM2_GetCapability` page.
const CAP_PAGE: u32 = 64;
/// Upper bound on capability pages walked (a TPM has a few hundred commands).
const MAX_PAGES: usize = 64;

/// A host-side mirror of the TPM's command-audit digest (Part 1, *Command
/// Audit*).
///
/// It knows the audit algorithm and the set of audited command codes, and
/// extends its digest exactly as the TPM does for each successful audited
/// command it sees. Install it on a [`Tpm`] with
/// [`Tpm::track_command_audit`] and it sees every command that `Tpm` sends;
/// [`Tpm::set_command_code_audit_status`] keeps its algorithm and command
/// list in step, and a `TPM2_GetCommandAuditDigest` signed by a real key
/// clears it as it clears the TPM's.
///
/// The tracker starts out *cleared* (like the TPM's digest after a reset), so
/// install it when the TPM's digest is cleared too — e.g. via
/// [`Tpm::start_command_audit_tracking`] — or the digests will not match.
///
/// It cannot follow commands sent around the `Tpm` (straight to the
/// transport, or by another process), nor TPM Resets. It also needs the Name
/// of every handle of an audited command; for a command whose handles carry
/// no session and are not permanent, PCR or session handles, the `Tpm` has no
/// Name to give it, and the tracker marks itself out of sync
/// ([`is_synchronized`](Self::is_synchronized)).
#[derive(Clone, Debug)]
pub struct CommandAuditTracker {
    alg: Alg,
    /// Empty while cleared.
    digest: Vec<u8>,
    /// Sorted, deduplicated; always includes `TPM2_SetCommandCodeAuditStatus`.
    commands: Vec<u32>,
    in_sync: bool,
    /// The state the most recent `TPM2_GetCommandAuditDigest` reported.
    attested: Option<AttestedState>,
}

/// What a `TPM2_GetCommandAuditDigest` reported, as far as the tracker knew.
#[derive(Clone, Debug)]
struct AttestedState {
    alg: Alg,
    digest: Vec<u8>,
    command_digest: Vec<u8>,
    in_sync: bool,
}

impl CommandAuditTracker {
    /// A cleared tracker for audit algorithm `alg` and the audited command
    /// codes `commands`. `TPM2_SetCommandCodeAuditStatus`, which the TPM
    /// always audits (Part 3, §21.2), is added if missing.
    ///
    /// Fails with [`Error::Usage`] if `alg` is not a supported hash.
    pub fn new(alg: Alg, commands: impl IntoIterator<Item = u32>) -> Result<Self> {
        crypto::digest_size(alg)?;
        let mut t = CommandAuditTracker {
            alg,
            digest: Vec::new(),
            commands: Vec::new(),
            in_sync: true,
            attested: None,
        };
        t.set_audited(commands, true);
        t.set_audited([CC_SET_COMMAND_CODE_AUDIT_STATUS], true);
        Ok(t)
    }

    /// The audit hash algorithm (`auditAlg`).
    pub fn alg(&self) -> Alg {
        self.alg
    }

    /// The current digest, or `None` while cleared (no audited command since
    /// the last clear).
    pub fn digest(&self) -> Option<&[u8]> {
        (!self.digest.is_empty()).then_some(self.digest.as_slice())
    }

    /// The audited command codes, ascending.
    pub fn commands(&self) -> &[u32] {
        &self.commands
    }

    /// Whether command code `code` is on the audit list.
    pub fn is_audited(&self, code: u32) -> bool {
        self.commands.binary_search(&code).is_ok()
    }

    /// `false` once an audited command went by whose `cpHash` could not be
    /// computed (a handle with no known Name): the digest no longer mirrors
    /// the TPM's. Cleared again by [`reset`](Self::reset) (and by everything
    /// that clears the TPM's digest).
    pub fn is_synchronized(&self) -> bool {
        self.in_sync
    }

    /// Clears the digest, as the TPM does after a `TPM2_GetCommandAuditDigest`
    /// signed by a non-`NULL` key, a change of audit algorithm, or a TPM Reset.
    pub fn reset(&mut self) {
        self.digest.clear();
        self.in_sync = true;
    }

    /// Extends the digest with one audited command's `cpHash` and `rpHash`
    /// (both computed with [`alg`](Self::alg)), starting from zeros if
    /// cleared.
    pub fn extend(&mut self, cp_hash: &[u8], rp_hash: &[u8]) -> Result<()> {
        if self.digest.is_empty() {
            self.digest.resize(crypto::digest_size(self.alg)?, 0);
        }
        self.digest = crypto::hash_parts(self.alg, &[&self.digest, cp_hash, rp_hash])?;
        Ok(())
    }

    /// The digest of the audit list that `TPM2_GetCommandAuditDigest` reports
    /// as `commandDigest`: `H_auditAlg` over the audited command codes, each a
    /// big-endian `UINT32`, in ascending order.
    pub fn command_digest(&self) -> Result<Vec<u8>> {
        let mut list = Vec::with_capacity(self.commands.len() * 4);
        for c in &self.commands {
            c.marshal(&mut list);
        }
        crypto::hash(self.alg, &list)
    }

    /// Checks a `TPM2_GetCommandAuditDigest` attestation (Part 3, §18.6)
    /// against the state the tracker recorded when the most recent
    /// `TPM2_GetCommandAuditDigest` went through the `Tpm` (the attestation
    /// covers the digest from just before that command, which then clears
    /// it): it must be a `TPM_ST_ATTEST_COMMAND_AUDIT` with the tracker's
    /// algorithm, an `auditDigest` equal to the tracked digest (empty while
    /// cleared; compared in constant time), and a `commandDigest` equal to
    /// the [`command_digest`](Self::command_digest) of the audit list at the
    /// time. The tracker must have been
    /// [synchronized](Self::is_synchronized) then.
    ///
    /// This does **not** check the signature or nonce: verify those first,
    /// e.g. with [`crate::verify::verify_attestation`]. Returns
    /// [`Error::Protocol`] on any mismatch, or if no
    /// `TPM2_GetCommandAuditDigest` has been observed.
    pub fn check_attestation(&self, attest: &Attest) -> Result<()> {
        let Attested::CommandAudit(info) = &attest.attested else {
            return Err(Error::Protocol(String::from(
                "not a command-audit attestation",
            )));
        };
        let Some(state) = &self.attested else {
            return Err(Error::Protocol(String::from(
                "no TPM2_GetCommandAuditDigest observed by the tracker",
            )));
        };
        if !state.in_sync {
            return Err(Error::Protocol(String::from(
                "command-audit tracker missed an audited command",
            )));
        }
        if info.digest_alg != state.alg {
            return Err(Error::Protocol(String::from(
                "command-audit algorithm differs from the tracker's",
            )));
        }
        let got = info.audit_digest.as_slice();
        if got.len() != state.digest.len() || !bool::from(got.ct_eq(&state.digest)) {
            return Err(Error::Protocol(String::from(
                "command-audit digest differs from the host-tracked value",
            )));
        }
        if !bool::from(info.command_digest.as_slice().ct_eq(&state.command_digest)) {
            return Err(Error::Protocol(String::from(
                "audited command list differs from the tracker's",
            )));
        }
        Ok(())
    }

    /// Adds (`on`) or removes command codes from the audit list. The TPM
    /// never stops auditing `TPM2_SetCommandCodeAuditStatus`.
    fn set_audited(&mut self, codes: impl IntoIterator<Item = u32>, on: bool) {
        for c in codes {
            match self.commands.binary_search(&c) {
                Err(at) if on => self.commands.insert(at, c),
                Ok(at) if !on && c != CC_SET_COMMAND_CODE_AUDIT_STATUS => {
                    self.commands.remove(at);
                }
                _ => {}
            }
        }
    }

    /// Mirrors the TPM's command-audit processing for one successful command
    /// (called by `Tpm::run`): `cp_hash` is `None` when it could not be
    /// computed, `rp_hash` computes the response's `rpHash` for an algorithm.
    pub(crate) fn observe(
        &mut self,
        code: u32,
        handles: &[Handle],
        cp_hash: Option<&[u8]>,
        rp_hash: impl FnOnce(Alg) -> Result<Vec<u8>>,
    ) -> Result<()> {
        // `TPM2_GetCommandAuditDigest` reports the digest, then clears it
        // when signed by a real key (Part 3, §18.6) — before its own audit,
        // if it is audited.
        if code == cc::GET_COMMAND_AUDIT_DIGEST {
            self.attested = Some(AttestedState {
                alg: self.alg,
                digest: self.digest.clone(),
                command_digest: self.command_digest()?,
                in_sync: self.in_sync,
            });
            if handles.get(1) != Some(&Handle(rh::NULL)) {
                self.reset();
            }
        }
        if !self.is_audited(code) {
            return Ok(());
        }
        match cp_hash {
            Some(cp) => {
                let rp = rp_hash(self.alg)?;
                self.extend(cp, &rp)
            }
            None => {
                self.in_sync = false;
                Ok(())
            }
        }
    }
}

/// The Names `cpHash` needs for `handles`: the caller-supplied `names` if
/// there is one per handle, else computed for handles whose Name is the
/// handle itself (permanent, PCR and session handles), else `None`.
pub(crate) fn audit_names(handles: &[Handle], names: &[&[u8]]) -> Option<Vec<Vec<u8>>> {
    if names.len() == handles.len() {
        return Some(names.iter().map(|n| n.to_vec()).collect());
    }
    handles
        .iter()
        .map(|h| {
            matches!(
                h.raw() & 0xFF00_0000,
                ht::PCR | ht::LOADED_SESSION | ht::SAVED_SESSION | ht::PERMANENT
            )
            .then(|| h.raw().to_be_bytes().to_vec())
        })
        .collect()
}

impl<T: Transport> Tpm<T> {
    /// `TPM2_SetCommandCodeAuditStatus` (Part 3, §21.2): change the command
    /// audit algorithm, or the list of audited commands.
    ///
    /// * `auth_handle` — `TPM_RH_OWNER` or `TPM_RH_PLATFORM`, authorized by
    ///   `auth`.
    /// * `audit_alg` — a hash to switch the audit digest to (a different
    ///   algorithm clears the digest; re-selecting the current one does not,
    ///   at least on libtpms/swtpm), or [`Alg::NULL`] to leave it unchanged.
    /// * `set_list` / `clear_list` — command codes to start / stop auditing.
    ///   They must be empty when `audit_alg` is not [`Alg::NULL`] (the TPM
    ///   cannot change both at once). `TPM2_SetCommandCodeAuditStatus` itself
    ///   is always audited and cannot be cleared.
    ///
    /// An installed [`CommandAuditTracker`] follows the change.
    pub fn set_command_code_audit_status(
        &mut self,
        auth_handle: Handle,
        audit_alg: Alg,
        set_list: &[u32],
        clear_list: &[u32],
        auth: &mut Auth<'_>,
    ) -> Result<()> {
        if audit_alg != Alg::NULL && !(set_list.is_empty() && clear_list.is_empty()) {
            return Err(Error::Usage(
                "SetCommandCodeAuditStatus cannot change the algorithm and the list at once",
            ));
        }
        let mut p = Vec::new();
        audit_alg.marshal(&mut p);
        for list in [set_list, clear_list] {
            // TPML_CC
            (list.len() as u32).marshal(&mut p);
            for c in list {
                c.marshal(&mut p);
            }
        }
        let name = auth_handle.raw().to_be_bytes();
        self.run(
            CC_SET_COMMAND_CODE_AUDIT_STATUS,
            &[auth_handle],
            &[&name],
            &p,
            auth,
            0,
        )?;
        if let Some(t) = self.command_audit_mut() {
            if audit_alg != Alg::NULL {
                if audit_alg != t.alg {
                    // A new algorithm clears the digest (and the TPM skips
                    // auditing this command, so drop what `run` added).
                    t.alg = audit_alg;
                    t.reset();
                }
                // Re-selecting the current algorithm is an ordinary audited
                // command that leaves the digest alone (as libtpms/swtpm
                // behaves), already extended by `run`.
            } else {
                t.set_audited(set_list.iter().copied(), true);
                t.set_audited(clear_list.iter().copied(), false);
            }
        }
        Ok(())
    }

    /// The command codes the TPM currently audits
    /// (`TPM2_GetCapability(TPM_CAP_AUDIT_COMMANDS)`), ascending.
    pub fn audited_commands(&mut self) -> Result<Vec<u32>> {
        let mut out: Vec<u32> = Vec::new();
        let mut property = 0u32;
        for _ in 0..MAX_PAGES {
            let page = self.get_capability_decoded(cap::AUDIT_COMMANDS, property, CAP_PAGE)?;
            let Capabilities::AuditCommands(items) = page.capabilities else {
                return Err(Error::Protocol(String::from(
                    "TPM answered TPM_CAP_AUDIT_COMMANDS with another capability",
                )));
            };
            let Some(&last) = items.last() else {
                return Ok(out);
            };
            out.extend(items);
            if !page.more_data {
                return Ok(out);
            }
            match last.checked_add(1) {
                Some(next) if next > property => property = next,
                _ => {
                    return Err(Error::Protocol(String::from(
                        "TPM_CAP_AUDIT_COMMANDS paging made no progress",
                    )));
                }
            }
        }
        Err(Error::Protocol(String::from(
            "too many TPM_CAP_AUDIT_COMMANDS pages",
        )))
    }

    /// Installs `tracker` to follow every command this `Tpm` sends (see
    /// [`CommandAuditTracker`]), returning the previously installed one.
    pub fn track_command_audit(
        &mut self,
        tracker: CommandAuditTracker,
    ) -> Option<CommandAuditTracker> {
        self.command_audit.replace(tracker)
    }

    /// The installed command-audit tracker, if any.
    pub fn command_audit_tracker(&self) -> Option<&CommandAuditTracker> {
        self.command_audit.as_ref()
    }

    /// Removes and returns the installed command-audit tracker.
    pub fn take_command_audit_tracker(&mut self) -> Option<CommandAuditTracker> {
        self.command_audit.take()
    }

    /// Puts the TPM's command-audit digest into its cleared state and starts
    /// tracking it: reads the audit list, installs a matching
    /// [`CommandAuditTracker`], then changes the audit algorithm with
    /// `TPM2_SetCommandCodeAuditStatus` (authorized through `auth_handle` /
    /// `auth`, see
    /// [`set_command_code_audit_status`](Self::set_command_code_audit_status))
    /// — first to some other supported hash, then to `audit_alg` — since only
    /// a *change* of algorithm is guaranteed to clear the digest (Part 3,
    /// §21.2). `auth` is used for both commands, so it must be reusable (a
    /// password, or a session with `continueSession`). On failure the
    /// previous tracker is put back.
    ///
    /// Note that this resets the TPM-wide command-audit log.
    pub fn start_command_audit_tracking(
        &mut self,
        auth_handle: Handle,
        audit_alg: Alg,
        auth: &mut Auth<'_>,
    ) -> Result<()> {
        // Install the tracker first, so it sees everything from the clearing
        // commands on (reading the list may itself be audited).
        let commands = self.audited_commands()?;
        let previous = self
            .command_audit
            .replace(CommandAuditTracker::new(audit_alg, commands)?);
        let r = self.clear_command_audit(auth_handle, audit_alg, auth);
        if r.is_err() {
            self.command_audit = previous;
        }
        r
    }

    /// Switches the audit algorithm to a different hash the TPM accepts and
    /// then to `audit_alg`, which leaves the digest cleared.
    fn clear_command_audit(
        &mut self,
        auth_handle: Handle,
        audit_alg: Alg,
        auth: &mut Auth<'_>,
    ) -> Result<()> {
        let mut hopped = false;
        let mut last_err = Error::Usage("no other hash algorithm to switch through");
        for other in [Alg::SHA1, Alg::SHA384, Alg::SHA512, Alg::SHA256] {
            if other == audit_alg {
                continue;
            }
            match self.set_command_code_audit_status(auth_handle, other, &[], &[], auth) {
                Ok(()) => {
                    hopped = true;
                    break;
                }
                // An algorithm the TPM does not implement (TPM_RC_HASH /
                // TPM_RC_VALUE): try the next one.
                Err(Error::Tpm(rc)) if matches!(rc.base().raw(), 0x083 | 0x084) => {
                    last_err = Error::Tpm(rc);
                }
                Err(e) => return Err(e),
            }
        }
        if !hopped {
            return Err(last_err);
        }
        self.set_command_code_audit_status(auth_handle, audit_alg, &[], &[], auth)
    }

    fn command_audit_mut(&mut self) -> Option<&mut CommandAuditTracker> {
        self.command_audit.as_mut()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tracker_list_and_digest() {
        let mut t = CommandAuditTracker::new(Alg::SHA256, [cc::GET_RANDOM, cc::HMAC]).unwrap();
        assert_eq!(
            t.commands(),
            &[CC_SET_COMMAND_CODE_AUDIT_STATUS, cc::HMAC, cc::GET_RANDOM][..]
        );
        // SetCommandCodeAuditStatus can never be cleared.
        t.set_audited([CC_SET_COMMAND_CODE_AUDIT_STATUS, cc::HMAC], false);
        assert_eq!(
            t.commands(),
            &[CC_SET_COMMAND_CODE_AUDIT_STATUS, cc::GET_RANDOM][..]
        );

        // The first extension starts from a zero digest.
        assert_eq!(t.digest(), None);
        let (cp, rp) = ([1u8; 32], [2u8; 32]);
        t.extend(&cp, &rp).unwrap();
        let first = crypto::hash_parts(Alg::SHA256, &[&[0u8; 32], &cp, &rp]).unwrap();
        assert_eq!(t.digest(), Some(first.as_slice()));

        // An audited command with an unknown Name desynchronizes it; a reset
        // brings it back.
        t.observe(
            cc::GET_RANDOM,
            &[Handle(0x8000_0000)],
            None,
            |_| unreachable!(),
        )
        .unwrap();
        assert!(!t.is_synchronized());
        t.reset();
        assert!(t.is_synchronized());
        assert_eq!(t.digest(), None);
    }

    #[test]
    fn names_for_audit() {
        let h = [Handle(rh::OWNER), Handle(0x0000_0010)];
        assert_eq!(
            audit_names(&h, &[]).unwrap(),
            [
                rh::OWNER.to_be_bytes().to_vec(),
                0x10u32.to_be_bytes().to_vec()
            ]
        );
        assert!(audit_names(&[Handle(0x8000_0001)], &[]).is_none());
        assert_eq!(
            audit_names(&[Handle(0x8000_0001)], &[b"n"]).unwrap(),
            [b"n".to_vec()]
        );
    }
}
