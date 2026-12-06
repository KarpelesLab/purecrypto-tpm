//! Enhanced-authorization (policy) commands (TPM 2.0 Library, Part 3, §23).
//!
//! Each command extends a policy (or trial) session's `policyDigest` and,
//! for a real policy session, checks its assertion now (PCR values,
//! signatures, secrets) or records it for the command the session will
//! authorize (command code, auth value, …). Start the session with
//! [`Tpm::start_policy_session`] / [`Tpm::start_trial_session`], run the
//! assertions, then use the session in an [`Auth::Session`] (with the
//! entity's auth value, needed after [`Tpm::policy_auth_value`] /
//! [`Tpm::policy_password`] and for parameter encryption).
//!
//! The policy session appears here in the *handle area*, not in the
//! authorization area: these commands need no authorization of it. Only
//! [`Tpm::policy_secret`], [`Tpm::policy_nv`] and
//! [`Tpm::policy_authorize_nv`] take an [`Auth`], which authorizes their
//! `authHandle`.
//!
//! The host-side [`PolicyBuilder`](crate::policy::PolicyBuilder) computes
//! the same digests without a TPM.
//!
//! # Signed and delegated policies
//!
//! * [`Tpm::policy_signed`] checks a [`Signature`] over
//!   [`policy_signed_ahash`](crate::policy::policy_signed_ahash) now. With a
//!   negative expiration it also returns an [`AuthTicket`] that
//!   [`Tpm::policy_ticket`] can replay in later sessions (until it expires)
//!   without a new signature; [`Tpm::policy_secret`] does the same for a
//!   secret.
//! * [`Tpm::policy_authorize`] replaces an *approved* policy digest by one
//!   that only names the approving key: sign
//!   [`authorize_ahash`](crate::policy::authorize_ahash) (host-side, or
//!   with a TPM key and [`Tpm::sign`]), have the TPM check that signature
//!   with [`Tpm::verify_signature`] (the key loaded with
//!   [`Tpm::load_external`] in a real hierarchy, not `TPM_RH_NULL`, or as an
//!   ordinary TPM key), and pass the resulting `TPMT_TK_VERIFIED` ticket.
//! * [`Tpm::policy_authorize_nv`] does the same with the approved digest
//!   stored in an NV index instead of signed.
//!
//! # Binding a session to one command
//!
//! [`Tpm::policy_cp_hash`] (or the `cpHashA` of [`PolicyAuthArgs`]) limits
//! the session to one exact command and [`Tpm::policy_name_hash`] to one
//! set of handles. [`Command`](crate::command::Command) computes those
//! hashes ahead of time from the same parameter marshalling the command
//! methods use; see the [`command`](crate::command) module for the caveats
//! (an entity cannot bind its own policy to itself; no `decrypt` session).

use alloc::vec::Vec;

use crate::error::{Error, Result};
use crate::marshal::{Marshal, Reader, Unmarshal, marshal_tpm2b};
use crate::policy::{NvOp, check_or_branches};
use crate::session::{PolicyAuth, Session, permanent_name};
use crate::tpm::{Auth, Tpm};
use crate::transport::Transport;
use crate::types::constants::{cc, rh, st};
use crate::types::handles::Handle;
use crate::types::nv::NvIndex;
use crate::types::signature::{Signature, Ticket};
use crate::types::structures::{Buffer, PcrSelectionList};

use super::nv::NvAuthHandle;

/// The optional arguments of [`Tpm::policy_secret`] and
/// [`Tpm::policy_signed`] (Part 3, §23.3–23.4). The default — no nonce, no
/// `cpHashA`, empty `policyRef`, no expiration — is the plain assertion.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct PolicyAuthArgs<'a> {
    /// Send the policy session's current `nonceTPM`, tying the
    /// authorization to this session (and the expiration to its start).
    pub include_nonce_tpm: bool,
    /// `cpHashA`: limit the session to the command with this `cpHash`
    /// (empty for no limit), from
    /// [`Command::cp_hash`](crate::command::Command::cp_hash) in the policy
    /// session's hash algorithm.
    pub cp_hash_a: &'a [u8],
    /// `policyRef`: a value the authorizer binds to its approval; part of
    /// the policy digest.
    pub policy_ref: &'a [u8],
    /// `expiration` in seconds: `0` for none; negative to also request a
    /// ticket (Part 3, §23.3).
    pub expiration: i32,
}

impl<'a> PolicyAuthArgs<'a> {
    /// The plain assertion: no nonce, `cpHashA`, `policyRef` or expiration.
    pub fn new() -> Self {
        Self::default()
    }

    /// Sends the session's `nonceTPM`.
    pub fn with_nonce_tpm(mut self) -> Self {
        self.include_nonce_tpm = true;
        self
    }

    /// Sets `cpHashA`.
    pub fn cp_hash_a(mut self, cp_hash_a: &'a [u8]) -> Self {
        self.cp_hash_a = cp_hash_a;
        self
    }

    /// Sets `policyRef`.
    pub fn policy_ref(mut self, policy_ref: &'a [u8]) -> Self {
        self.policy_ref = policy_ref;
        self
    }

    /// Sets `expiration`.
    pub fn expiration(mut self, expiration: i32) -> Self {
        self.expiration = expiration;
        self
    }

    /// Marshals `nonceTPM, cpHashA, policyRef, expiration`.
    fn marshal(&self, session: &Session, out: &mut Vec<u8>) -> Result<()> {
        let nonce: &[u8] = if self.include_nonce_tpm {
            session.nonce_tpm()
        } else {
            &[]
        };
        marshal_tpm2b(nonce, out)?;
        marshal_tpm2b(self.cp_hash_a, out)?;
        marshal_tpm2b(self.policy_ref, out)?;
        out.extend_from_slice(&self.expiration.to_be_bytes());
        Ok(())
    }
}

/// The outputs of [`Tpm::policy_secret`] / [`Tpm::policy_signed`] (Part 3,
/// §23.3–23.4): an implementation-specific `timeout` and a `TPMT_TK_AUTH`
/// ticket.
///
/// Both are empty (a null ticket, see [`AuthTicket::is_null`]) unless a
/// negative `expiration` was requested from a real (non-trial) policy
/// session. A real ticket lets [`Tpm::policy_ticket`] repeat the assertion
/// in another session, until `timeout` passes, without the secret or a new
/// signature. A ticket requested without `nonceTPM` also expires at the next
/// TPM reset.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct AuthTicket {
    /// `timeout` (`TPM2B_TIMEOUT` contents): opaque to the caller, handed
    /// back to [`Tpm::policy_ticket`] verbatim.
    pub timeout: Buffer,
    /// The `TPMT_TK_AUTH` (Part 2, §10.7.5): tag [`st::AUTH_SIGNED`] or
    /// [`st::AUTH_SECRET`], the hierarchy of the authorizing entity, and the
    /// ticket HMAC.
    pub ticket: Ticket,
}

impl AuthTicket {
    /// Wraps a `timeout` / ticket pair received from elsewhere (e.g. stored
    /// by an earlier process). Fails with [`Error::Usage`] unless the
    /// ticket's tag is [`st::AUTH_SIGNED`] or [`st::AUTH_SECRET`].
    pub fn new(timeout: Buffer, ticket: Ticket) -> Result<Self> {
        if !matches!(ticket.tag, st::AUTH_SIGNED | st::AUTH_SECRET) {
            return Err(Error::Usage("not a TPMT_TK_AUTH ticket"));
        }
        Ok(AuthTicket { timeout, ticket })
    }

    /// Whether the TPM returned no ticket (`TPM_RH_NULL` hierarchy, empty
    /// HMAC): `expiration` was not negative, or the session was a trial
    /// session.
    pub fn is_null(&self) -> bool {
        self.ticket.is_null()
    }

    /// Parses `TPM2B_TIMEOUT timeout || TPMT_TK_AUTH policyTicket`.
    fn parse(params: &[u8]) -> Result<Self> {
        let mut r = Reader::new(params);
        let timeout = Buffer(r.tpm2b()?.to_vec());
        let tag = r.u16()?;
        if !matches!(tag, st::AUTH_SIGNED | st::AUTH_SECRET) {
            return Err(Error::Malformed("unexpected TPMT_TK_AUTH tag"));
        }
        let hierarchy = Handle::unmarshal(&mut r)?;
        let digest = Buffer::unmarshal(&mut r)?;
        r.expect_end()?;
        Ok(AuthTicket {
            timeout,
            ticket: Ticket {
                tag,
                hierarchy,
                digest,
            },
        })
    }
}

/// Rejects a non-policy or ended session before anything is sent.
fn check_policy(session: &Session) -> Result<()> {
    if !session.is_policy() {
        return Err(Error::Usage(
            "policy commands need a policy or trial session",
        ));
    }
    if !session.is_active() {
        return Err(Error::Usage("session is no longer loaded in the TPM"));
    }
    Ok(())
}

impl<T: Transport> Tpm<T> {
    /// Runs a policy command whose only handle is the policy session.
    fn policy_run(&mut self, code: u32, session: &Session, params: &[u8]) -> Result<Vec<u8>> {
        check_policy(session)?;
        let name = permanent_name(session.handle);
        let resp = self.run(
            code,
            &[session.handle],
            &[&name],
            params,
            &mut Auth::None,
            0,
        )?;
        Ok(resp.params)
    }

    /// `TPM2_PolicyPCR` (Part 3, §23.7): the PCRs in `selection` must hold
    /// the values whose digest (policy hash over their concatenation) is
    /// `pcr_digest`. With an empty `pcr_digest` the TPM uses the current
    /// values, which is how a trial session computes the digest to seal to.
    ///
    /// A later change of any PCR makes the session fail authorization with
    /// `TPM_RC_PCR_CHANGED`.
    pub fn policy_pcr(
        &mut self,
        session: &mut Session,
        selection: &PcrSelectionList,
        pcr_digest: &[u8],
    ) -> Result<()> {
        let mut p = Vec::new();
        marshal_tpm2b(pcr_digest, &mut p)?; // pcrDigest
        selection.marshal(&mut p); // pcrs
        self.policy_run(cc::POLICY_PCR, session, &p)?;
        Ok(())
    }

    /// `TPM2_PolicySecret` (Part 3, §23.4): prove knowledge of the auth
    /// value of `auth_handle` (Name `auth_name`; [`permanent_name`] for a
    /// hierarchy). `auth` authorizes `auth_handle` as usual (a password or
    /// an HMAC session — or another policy session); the policy session
    /// itself is only named in the handle area.
    ///
    /// With `args.expiration < 0` a real session returns an [`AuthTicket`]
    /// for [`policy_ticket`](Tpm::policy_ticket).
    pub fn policy_secret(
        &mut self,
        session: &mut Session,
        auth_handle: Handle,
        auth_name: &[u8],
        args: &PolicyAuthArgs<'_>,
        auth: &mut Auth<'_>,
    ) -> Result<AuthTicket> {
        check_policy(session)?;
        let mut p = Vec::new();
        args.marshal(session, &mut p)?;
        let sname = permanent_name(session.handle);
        let resp = self.run(
            cc::POLICY_SECRET,
            &[auth_handle, session.handle],
            &[auth_name, &sname],
            &p,
            auth,
            0,
        )?;
        AuthTicket::parse(&resp.params)
    }

    /// `TPM2_PolicySigned` (Part 3, §23.3): assert an authorization signed
    /// by the loaded key `auth_object` (Name `auth_object_name`; e.g. a
    /// public key loaded with [`Tpm::load_external`]).
    ///
    /// `signature` is over
    /// [`policy_signed_ahash`](crate::policy::policy_signed_ahash) of the
    /// same `args` (with the session's `nonceTPM` if
    /// `args.include_nonce_tpm`), hashed with the signature's own digest. A
    /// trial session does not check it.
    ///
    /// With `args.expiration < 0` a real session returns an [`AuthTicket`]
    /// for [`policy_ticket`](Tpm::policy_ticket). Its hierarchy is the
    /// `auth_object`'s, so load an external key in a real hierarchy if the
    /// ticket must survive a TPM reset.
    pub fn policy_signed(
        &mut self,
        session: &mut Session,
        auth_object: Handle,
        auth_object_name: &[u8],
        args: &PolicyAuthArgs<'_>,
        signature: &Signature,
    ) -> Result<AuthTicket> {
        check_policy(session)?;
        let mut p = Vec::new();
        args.marshal(session, &mut p)?;
        signature.marshal(&mut p); // auth
        let sname = permanent_name(session.handle);
        let resp = self.run(
            cc::POLICY_SIGNED,
            &[auth_object, session.handle],
            &[auth_object_name, &sname],
            &p,
            &mut Auth::None,
            0,
        )?;
        AuthTicket::parse(&resp.params)
    }

    /// `TPM2_PolicyAuthValue` (Part 3, §23.17): the authorization must also
    /// prove the entity's auth value, by keying the session HMAC with it.
    pub fn policy_auth_value(&mut self, session: &mut Session) -> Result<()> {
        self.policy_run(cc::POLICY_AUTH_VALUE, session, &[])?;
        session.set_policy_auth(PolicyAuth::AuthValue);
        Ok(())
    }

    /// `TPM2_PolicyPassword` (Part 3, §23.18): the authorization must also
    /// carry the entity's auth value — in the clear, as with a password
    /// session (so prefer [`policy_auth_value`](Tpm::policy_auth_value)
    /// unless the bus is trusted). The response then carries no HMAC.
    pub fn policy_password(&mut self, session: &mut Session) -> Result<()> {
        self.policy_run(cc::POLICY_PASSWORD, session, &[])?;
        session.set_policy_auth(PolicyAuth::Password);
        Ok(())
    }

    /// `TPM2_PolicyCommandCode` (Part 3, §23.11): the session may only
    /// authorize command `code` (a `TPM_CC`, e.g.
    /// [`cc::UNSEAL`](crate::types::constants::cc::UNSEAL)).
    pub fn policy_command_code(&mut self, session: &mut Session, code: u32) -> Result<()> {
        self.policy_run(cc::POLICY_COMMAND_CODE, session, &code.to_be_bytes())?;
        Ok(())
    }

    /// `TPM2_PolicyOR` (Part 3, §23.6): if the current digest is one of
    /// `branches` (2 to 8 policy digests), replace it with their OR.
    pub fn policy_or(&mut self, session: &mut Session, branches: &[&[u8]]) -> Result<()> {
        check_or_branches(session.hash_alg, branches)?;
        let mut p = Vec::new();
        (branches.len() as u32).marshal(&mut p); // TPML_DIGEST count
        for b in branches {
            marshal_tpm2b(b, &mut p)?;
        }
        self.policy_run(cc::POLICY_OR, session, &p)?;
        Ok(())
    }

    /// `TPM2_PolicyLocality` (Part 3, §23.8): the authorized command must
    /// come from one of the localities in `locality` (`TPMA_LOCALITY`).
    pub fn policy_locality(&mut self, session: &mut Session, locality: u8) -> Result<()> {
        self.policy_run(cc::POLICY_LOCALITY, session, &[locality])?;
        Ok(())
    }

    /// `TPM2_PolicyCpHash` (Part 3, §23.13): the session may only authorize
    /// the command whose `cpHash` is `cp_hash`, computed with
    /// [`Command::cp_hash`](crate::command::Command::cp_hash) in the
    /// session's hash algorithm. Do not authorize that command with a
    /// `decrypt` session: the TPM hashes the parameters as received.
    pub fn policy_cp_hash(&mut self, session: &mut Session, cp_hash: &[u8]) -> Result<()> {
        let mut p = Vec::new();
        marshal_tpm2b(cp_hash, &mut p)?;
        self.policy_run(cc::POLICY_CP_HASH, session, &p)?;
        Ok(())
    }

    /// `TPM2_PolicyNameHash` (Part 3, §23.14): the authorized command's
    /// handles must have the Names hashing to `name_hash` (see
    /// [`policy::name_hash`](crate::policy::name_hash) /
    /// [`Command::name_hash`](crate::command::Command::name_hash)).
    pub fn policy_name_hash(&mut self, session: &mut Session, name_hash: &[u8]) -> Result<()> {
        let mut p = Vec::new();
        marshal_tpm2b(name_hash, &mut p)?;
        self.policy_run(cc::POLICY_NAME_HASH, session, &p)?;
        Ok(())
    }

    /// `TPM2_PolicyNvWritten` (Part 3, §23.20): the authorized NV index must
    /// (`written`) or must not have been written.
    pub fn policy_nv_written(&mut self, session: &mut Session, written: bool) -> Result<()> {
        self.policy_run(cc::POLICY_NV_WRITTEN, session, &[u8::from(written)])?;
        Ok(())
    }

    /// `TPM2_PolicyNV` (Part 3, §23.9): the contents of NV `index` at
    /// `offset` must compare to `operand_b` under `op`. `auth_handle` and
    /// `auth` authorize reading the index, as for [`Tpm::nv_read`].
    #[allow(clippy::too_many_arguments)] // mirrors the command's own inputs
    pub fn policy_nv(
        &mut self,
        session: &mut Session,
        auth_handle: NvAuthHandle,
        index: &NvIndex,
        operand_b: &[u8],
        offset: u16,
        op: NvOp,
        auth: &mut Auth<'_>,
    ) -> Result<()> {
        check_policy(session)?;
        let mut p = Vec::new();
        marshal_tpm2b(operand_b, &mut p)?; // operandB
        offset.marshal(&mut p); // offset
        op.raw().marshal(&mut p); // operation
        let ah = auth_handle.handle(index);
        let ah_name = auth_handle.name(index);
        let sname = permanent_name(session.handle);
        self.run(
            cc::POLICY_NV,
            &[ah, index.handle(), session.handle],
            &[&ah_name, index.name(), &sname],
            &p,
            auth,
            0,
        )?;
        Ok(())
    }

    /// `TPM2_PolicyDuplicationSelect` (Part 3, §23.15): allow duplication
    /// only to the parent Named `new_parent_name` (and, if
    /// `include_object`, only of the object Named `object_name`).
    pub fn policy_duplication_select(
        &mut self,
        session: &mut Session,
        object_name: &[u8],
        new_parent_name: &[u8],
        include_object: bool,
    ) -> Result<()> {
        let mut p = Vec::new();
        marshal_tpm2b(object_name, &mut p)?;
        marshal_tpm2b(new_parent_name, &mut p)?;
        p.push(u8::from(include_object));
        self.policy_run(cc::POLICY_DUPLICATION_SELECT, session, &p)?;
        Ok(())
    }

    /// `TPM2_PolicyAuthorize` (Part 3, §23.16): if the current digest is
    /// `approved_policy` and `check_ticket` proves that the key Named
    /// `key_sign` signed
    /// [`authorize_ahash`](crate::policy::authorize_ahash)`(approved_policy,
    /// policy_ref)` (hashed with `key_sign`'s Name algorithm), replace the
    /// digest by `PolicyAuthorize(key_sign, policy_ref)`.
    ///
    /// `check_ticket` is the `TPMT_TK_VERIFIED` that
    /// [`verify_signature`](Tpm::verify_signature) returned for that
    /// signature. The key must not be in `TPM_RH_NULL` (load an external key
    /// under [`rh::OWNER`], for example): the TPM issues only null tickets
    /// there. `None` sends a null ticket, which only a trial session
    /// accepts.
    pub fn policy_authorize(
        &mut self,
        session: &mut Session,
        approved_policy: &[u8],
        policy_ref: &[u8],
        key_sign: &[u8],
        check_ticket: Option<&Ticket>,
    ) -> Result<()> {
        let mut p = Vec::new();
        marshal_tpm2b(approved_policy, &mut p)?; // approvedPolicy
        marshal_tpm2b(policy_ref, &mut p)?; // policyRef
        marshal_tpm2b(key_sign, &mut p)?; // keySign
        match check_ticket {
            Some(t) if t.tag != st::VERIFIED => {
                return Err(Error::Usage("PolicyAuthorize needs a TPMT_TK_VERIFIED"));
            }
            Some(t) => t.marshal(&mut p),
            None => Ticket {
                tag: st::VERIFIED,
                hierarchy: Handle(rh::NULL),
                digest: Buffer::empty(),
            }
            .marshal(&mut p),
        }
        self.policy_run(cc::POLICY_AUTHORIZE, session, &p)?;
        Ok(())
    }

    /// `TPM2_PolicyTicket` (Part 3, §23.5): repeat a
    /// [`policy_signed`](Tpm::policy_signed) or
    /// [`policy_secret`](Tpm::policy_secret) assertion with the
    /// [`AuthTicket`] it returned, without the signature or secret.
    ///
    /// `cp_hash_a` and `policy_ref` must be those of the original assertion
    /// and `auth_name` the Name of its authorizing entity (the signing key,
    /// or the entity whose secret was proved). The digest is extended
    /// exactly as by the original command. Fails with `TPM_RC_EXPIRED` once
    /// the ticket's timeout has passed.
    pub fn policy_ticket(
        &mut self,
        session: &mut Session,
        ticket: &AuthTicket,
        cp_hash_a: &[u8],
        policy_ref: &[u8],
        auth_name: &[u8],
    ) -> Result<()> {
        let mut p = Vec::new();
        marshal_tpm2b(ticket.timeout.as_slice(), &mut p)?; // timeout
        marshal_tpm2b(cp_hash_a, &mut p)?; // cpHashA
        marshal_tpm2b(policy_ref, &mut p)?; // policyRef
        marshal_tpm2b(auth_name, &mut p)?; // authName
        ticket.ticket.marshal(&mut p); // ticket
        self.policy_run(cc::POLICY_TICKET, session, &p)?;
        Ok(())
    }

    /// `TPM2_PolicyCounterTimer` (Part 3, §23.10): the TPM's
    /// `TPMS_TIME_INFO` (`time`, then `TPMS_CLOCK_INFO`: `clock`,
    /// `resetCount`, `restartCount`, `safe`; all big-endian), read at byte
    /// `offset`, must compare to `operand_b` under `op`. A real session
    /// checks it now; the comparison is over `operand_b.len()` bytes.
    pub fn policy_counter_timer(
        &mut self,
        session: &mut Session,
        operand_b: &[u8],
        offset: u16,
        op: NvOp,
    ) -> Result<()> {
        let mut p = Vec::new();
        marshal_tpm2b(operand_b, &mut p)?; // operandB
        offset.marshal(&mut p); // offset
        op.raw().marshal(&mut p); // operation
        self.policy_run(cc::POLICY_COUNTER_TIMER, session, &p)?;
        Ok(())
    }

    /// `TPM2_PolicyTemplate` (Part 3, §23.21): the session may only
    /// authorize `TPM2_Create`, `TPM2_CreatePrimary` or `TPM2_CreateLoaded`
    /// of an object whose template hashes to `template_hash` (see
    /// [`template_hash`](crate::policy::template_hash)).
    pub fn policy_template(&mut self, session: &mut Session, template_hash: &[u8]) -> Result<()> {
        let mut p = Vec::new();
        marshal_tpm2b(template_hash, &mut p)?; // templateHash
        self.policy_run(cc::POLICY_TEMPLATE, session, &p)?;
        Ok(())
    }

    /// `TPM2_PolicyPhysicalPresence` (Part 3, §23.12): the authorized
    /// command must be accompanied by physical presence (a
    /// platform-specific signal).
    pub fn policy_physical_presence(&mut self, session: &mut Session) -> Result<()> {
        self.policy_run(cc::POLICY_PHYSICAL_PRESENCE, session, &[])?;
        Ok(())
    }

    /// `TPM2_PolicyAuthorizeNV` (Part 3, §23.22): if NV `index` holds a
    /// `TPMT_HA` (hash algorithm, then digest) equal to the session's
    /// current digest, replace the digest by
    /// `PolicyAuthorizeNV(index Name)`.
    ///
    /// The index must be an ordinary, written index; its Name (which
    /// includes `TPMA_NV_WRITTEN`) is the one the entity's `authPolicy` was
    /// built from. `auth_handle` and `auth` authorize reading the index, as
    /// for [`Tpm::nv_read`].
    pub fn policy_authorize_nv(
        &mut self,
        session: &mut Session,
        auth_handle: NvAuthHandle,
        index: &NvIndex,
        auth: &mut Auth<'_>,
    ) -> Result<()> {
        check_policy(session)?;
        let ah = auth_handle.handle(index);
        let ah_name = auth_handle.name(index);
        let sname = permanent_name(session.handle);
        self.run(
            cc::POLICY_AUTHORIZE_NV,
            &[ah, index.handle(), session.handle],
            &[&ah_name, index.name(), &sname],
            &[],
            auth,
            0,
        )?;
        Ok(())
    }

    /// `TPM2_PolicyGetDigest` (Part 3, §23.19): the session's current
    /// `policyDigest` — for a trial session, the `authPolicy` to give an
    /// object or NV index.
    pub fn policy_get_digest(&mut self, session: &mut Session) -> Result<Vec<u8>> {
        let resp = self.policy_run(cc::POLICY_GET_DIGEST, session, &[])?;
        let mut r = Reader::new(&resp);
        Ok(r.tpm2b()?.to_vec())
    }

    /// `TPM2_PolicyRestart` (Part 3, §11.2): reset the session's policy
    /// (digest and recorded assertions) without ending it, e.g. after a
    /// branch failed.
    pub fn policy_restart(&mut self, session: &mut Session) -> Result<()> {
        self.policy_run(cc::POLICY_RESTART, session, &[])?;
        session.set_policy_auth(PolicyAuth::None);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn auth_ticket_bytes(tag: u16, hierarchy: u32, digest: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        marshal_tpm2b(&[1, 2, 3, 4, 5, 6, 7, 8], &mut v).unwrap(); // timeout
        tag.marshal(&mut v);
        hierarchy.marshal(&mut v);
        marshal_tpm2b(digest, &mut v).unwrap();
        v
    }

    #[test]
    fn auth_ticket_parses_strictly() {
        let v = auth_ticket_bytes(st::AUTH_SIGNED, rh::OWNER, &[9; 32]);
        let t = AuthTicket::parse(&v).unwrap();
        assert_eq!(t.timeout.as_slice(), &[1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(t.ticket.tag, st::AUTH_SIGNED);
        assert_eq!(t.ticket.hierarchy, Handle(rh::OWNER));
        assert!(!t.is_null());
        // Every strict prefix fails, as do trailing bytes.
        for n in 0..v.len() {
            assert!(AuthTicket::parse(&v[..n]).is_err(), "prefix {n}");
        }
        let mut long = v.clone();
        long.push(0);
        assert!(AuthTicket::parse(&long).is_err());

        let null = AuthTicket::parse(&auth_ticket_bytes(st::AUTH_SECRET, rh::NULL, &[])).unwrap();
        assert!(null.is_null());
        // A verified ticket is not a TPMT_TK_AUTH.
        assert!(AuthTicket::parse(&auth_ticket_bytes(st::VERIFIED, rh::OWNER, &[])).is_err());
    }

    #[test]
    fn auth_ticket_new_checks_tag() {
        assert!(AuthTicket::new(Buffer::empty(), Ticket::null_hashcheck()).is_err());
        let t = Ticket {
            tag: st::AUTH_SECRET,
            hierarchy: Handle(rh::OWNER),
            digest: Buffer(alloc::vec![1; 32]),
        };
        assert!(AuthTicket::new(Buffer::empty(), t).is_ok());
    }
}
