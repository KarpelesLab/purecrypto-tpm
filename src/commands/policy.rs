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
//! [`Tpm::policy_secret`] and [`Tpm::policy_nv`] take an [`Auth`], which
//! authorizes their `authHandle`.
//!
//! The host-side [`PolicyBuilder`](crate::policy::PolicyBuilder) computes
//! the same digests without a TPM.

use alloc::vec::Vec;

use crate::error::{Error, Result};
use crate::marshal::{Marshal, Reader, marshal_tpm2b};
use crate::policy::{NvOp, check_or_branches};
use crate::session::{PolicyAuth, Session, permanent_name};
use crate::tpm::{Auth, Tpm};
use crate::transport::Transport;
use crate::types::constants::{cc, rh};
use crate::types::handles::Handle;
use crate::types::nv::NvIndex;
use crate::types::structures::{Buffer, PcrSelectionList};

use super::nv::NvAuthHandle;

/// `TPM_ST_VERIFIED`: the tag of a `TPMT_TK_VERIFIED` ticket.
const ST_VERIFIED: u16 = 0x8022;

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
    /// (empty for no limit).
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

/// The outputs of [`Tpm::policy_secret`] / [`Tpm::policy_signed`]: an
/// implementation-specific `timeout` and a `TPMT_TK_AUTH` ticket, both empty
/// (a null ticket) unless a negative expiration was requested.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct PolicyTicket {
    /// `timeout` (`TPM2B_TIMEOUT` contents).
    pub timeout: Buffer,
    /// The marshalled `TPMT_TK_AUTH` (tag, hierarchy, digest), verbatim.
    pub ticket: Buffer,
}

impl PolicyTicket {
    fn parse(params: &[u8]) -> Result<Self> {
        let mut r = Reader::new(params);
        let timeout = Buffer(r.tpm2b()?.to_vec());
        let start = r.pos();
        let _tag = r.u16()?;
        let _hierarchy = r.u32()?;
        let _digest = r.tpm2b()?;
        let ticket = Buffer(params[start..r.pos()].to_vec());
        Ok(PolicyTicket { timeout, ticket })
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
    pub fn policy_secret(
        &mut self,
        session: &mut Session,
        auth_handle: Handle,
        auth_name: &[u8],
        args: &PolicyAuthArgs<'_>,
        auth: &mut Auth<'_>,
    ) -> Result<PolicyTicket> {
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
        PolicyTicket::parse(&resp.params)
    }

    /// `TPM2_PolicySigned` (Part 3, §23.3): assert an authorization signed
    /// by the loaded key `auth_object` (Name `auth_object_name`; e.g. a
    /// public key loaded with [`Tpm::load_external`]).
    ///
    /// `signature` is the marshalled `TPMT_SIGNATURE` over
    /// [`policy_signed_ahash`](crate::policy::policy_signed_ahash) of the
    /// same `args` (with the session's `nonceTPM` if
    /// `args.include_nonce_tpm`). A trial session does not check it.
    pub fn policy_signed(
        &mut self,
        session: &mut Session,
        auth_object: Handle,
        auth_object_name: &[u8],
        args: &PolicyAuthArgs<'_>,
        signature: &[u8],
    ) -> Result<PolicyTicket> {
        check_policy(session)?;
        let mut p = Vec::new();
        args.marshal(session, &mut p)?;
        p.extend_from_slice(signature); // auth
        let sname = permanent_name(session.handle);
        let resp = self.run(
            cc::POLICY_SIGNED,
            &[auth_object, session.handle],
            &[auth_object_name, &sname],
            &p,
            &mut Auth::None,
            0,
        )?;
        PolicyTicket::parse(&resp.params)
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
    /// the command whose `cpHash` is `cp_hash`.
    pub fn policy_cp_hash(&mut self, session: &mut Session, cp_hash: &[u8]) -> Result<()> {
        let mut p = Vec::new();
        marshal_tpm2b(cp_hash, &mut p)?;
        self.policy_run(cc::POLICY_CP_HASH, session, &p)?;
        Ok(())
    }

    /// `TPM2_PolicyNameHash` (Part 3, §23.14): the authorized command's
    /// handles must have the Names hashing to `name_hash`.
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
        let ah_name = match auth_handle {
            NvAuthHandle::Index => index.name().to_vec(),
            _ => permanent_name(ah),
        };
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
    /// `key_sign` signed `H(approvedPolicy || policyRef)` (a
    /// `TPMT_TK_VERIFIED` from `TPM2_VerifySignature`, marshalled), replace
    /// the digest by `PolicyAuthorize(key_sign, policy_ref)`.
    ///
    /// `check_ticket = None` sends a null ticket, which only a trial session
    /// accepts.
    pub fn policy_authorize(
        &mut self,
        session: &mut Session,
        approved_policy: &[u8],
        policy_ref: &[u8],
        key_sign: &[u8],
        check_ticket: Option<&[u8]>,
    ) -> Result<()> {
        let mut p = Vec::new();
        marshal_tpm2b(approved_policy, &mut p)?;
        marshal_tpm2b(policy_ref, &mut p)?;
        marshal_tpm2b(key_sign, &mut p)?;
        match check_ticket {
            Some(t) => p.extend_from_slice(t),
            None => {
                ST_VERIFIED.marshal(&mut p);
                rh::NULL.marshal(&mut p);
                marshal_tpm2b(&[], &mut p)?;
            }
        }
        self.policy_run(cc::POLICY_AUTHORIZE, session, &p)?;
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

    /// `TPM2_PolicyRestart` (Part 3, §23.5): reset the session's policy
    /// (digest and recorded assertions) without ending it, e.g. after a
    /// branch failed.
    pub fn policy_restart(&mut self, session: &mut Session) -> Result<()> {
        self.policy_run(cc::POLICY_RESTART, session, &[])?;
        session.set_policy_auth(PolicyAuth::None);
        Ok(())
    }
}
