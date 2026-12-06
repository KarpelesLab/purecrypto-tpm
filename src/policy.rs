//! Host-side policy digest calculator (TPM 2.0 Library, Part 1, §19.7 and
//! Part 3, §23).
//!
//! A policy session accumulates a `policyDigest`: each policy command
//! replaces it with a hash of the old value, its own command code and its
//! arguments. An entity whose `authPolicy` equals the final digest can be
//! authorized by that session. [`PolicyBuilder`] computes the same digest a
//! *trial* session would, entirely on the host, so `authPolicy` values can be
//! prepared without a TPM:
//!
//! ```
//! use purecrypto_tpm::policy::PolicyBuilder;
//! use purecrypto_tpm::session::permanent_name;
//! use purecrypto_tpm::types::constants::{Alg, rh};
//! use purecrypto_tpm::types::handles::Handle;
//! use purecrypto_tpm::types::structures::EK_POLICY_A_SHA256;
//!
//! // The TCG EK policy: PolicySecret(TPM_RH_ENDORSEMENT), empty policyRef.
//! let ek_policy = PolicyBuilder::new(Alg::SHA256)?
//!     .secret(&permanent_name(Handle(rh::ENDORSEMENT)), b"")
//!     .digest()
//!     .to_vec();
//! assert_eq!(ek_policy, EK_POLICY_A_SHA256);
//! # Ok::<(), purecrypto_tpm::Error>(())
//! ```
//!
//! The update rules, from Part 3 §23 (`||` is concatenation, `H` the
//! session's hash, `CC` the 4-byte command code of the policy command):
//!
//! | Assertion | `policyDigest` update |
//! |---|---|
//! | `PolicyAuthValue`, `PolicyPassword` | `H(d ‖ CC_PolicyAuthValue)` (both use the same code, §23.18) |
//! | `PolicyCommandCode(code)` | `H(d ‖ CC ‖ code)` |
//! | `PolicyPCR(sel, values)` | `H(d ‖ CC ‖ TPML_PCR_SELECTION ‖ H(values…))` |
//! | `PolicySecret(name, ref)`, `PolicySigned(name, ref)` | `d' = H(d ‖ CC ‖ name)`, then `H(d' ‖ ref)` |
//! | `PolicyOR(d1…dn)` | `H(0…0 ‖ CC ‖ d1 ‖ … ‖ dn)` |
//! | `PolicyAuthorize(keyName, ref)` | `d' = H(0…0 ‖ CC ‖ keyName)`, then `H(d' ‖ ref)` |
//! | `PolicyNV(nvName, operandB, offset, op)` | `H(d ‖ CC ‖ H(operandB ‖ offset ‖ op) ‖ nvName)` |
//! | `PolicyLocality(loc)` | `H(d ‖ CC ‖ loc)` |
//! | `PolicyCpHash(cp)`, `PolicyNameHash(nh)` | `H(d ‖ CC ‖ cp)` / `H(d ‖ CC ‖ nh)` (see [`Command::cp_hash`], [`name_hash`]) |
//! | `PolicyNvWritten(yes)` | `H(d ‖ CC ‖ yes)` |
//! | `PolicyDuplicationSelect(obj, parent, incl)` | `H(d ‖ CC ‖ [obj ‖] parent ‖ incl)` |
//! | `PolicyPhysicalPresence` | `H(d ‖ CC)` |
//! | `PolicyTicket(ticket, name, ref)` | as the `PolicySigned` / `PolicySecret` that issued the ticket |
//! | `PolicyCounterTimer(operandB, offset, op)` | `H(d ‖ CC ‖ H(operandB ‖ offset ‖ op))` |
//! | `PolicyTemplate(templateHash)` | `H(d ‖ CC ‖ templateHash)` |
//! | `PolicyAuthorizeNV(nvName)` | `H(0…0 ‖ CC ‖ nvName)` |
//!
//! [`Command::cp_hash`]: crate::command::Command::cp_hash

use alloc::vec;
use alloc::vec::Vec;

use crate::crypto;
use crate::error::{Error, Result};
use crate::marshal::Marshal;
use crate::types::constants::{Alg, cc, st};
use crate::types::structures::{PcrSelectionList, Public};

/// The comparison `TPM2_PolicyNV` applies between the NV index contents
/// (operand A) and `operandB` (`TPM_EO`, Part 2, §6.8).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum NvOp {
    /// `A == B`.
    Eq,
    /// `A != B`.
    Neq,
    /// `A > B`, signed.
    SignedGt,
    /// `A > B`, unsigned.
    UnsignedGt,
    /// `A < B`, signed.
    SignedLt,
    /// `A < B`, unsigned.
    UnsignedLt,
    /// `A >= B`, signed.
    SignedGe,
    /// `A >= B`, unsigned.
    UnsignedGe,
    /// `A <= B`, signed.
    SignedLe,
    /// `A <= B`, unsigned.
    UnsignedLe,
    /// All bits set in B are set in A.
    BitSet,
    /// All bits set in B are clear in A.
    BitClear,
}

impl NvOp {
    /// The `TPM_EO` value.
    pub const fn raw(self) -> u16 {
        match self {
            NvOp::Eq => 0x0000,
            NvOp::Neq => 0x0001,
            NvOp::SignedGt => 0x0002,
            NvOp::UnsignedGt => 0x0003,
            NvOp::SignedLt => 0x0004,
            NvOp::UnsignedLt => 0x0005,
            NvOp::SignedGe => 0x0006,
            NvOp::UnsignedGe => 0x0007,
            NvOp::SignedLe => 0x0008,
            NvOp::UnsignedLe => 0x0009,
            NvOp::BitSet => 0x000A,
            NvOp::BitClear => 0x000B,
        }
    }
}

/// The most branches `TPM2_PolicyOR` accepts (`TPML_DIGEST` holds at most
/// eight digests, Part 2, §10.9.2).
pub const POLICY_OR_MAX_BRANCHES: usize = 8;

/// Computes a `policyDigest` on the host, one assertion at a time (see the
/// [module docs](self) for the update rules).
///
/// Each method consumes and returns the builder, so policies chain:
///
/// ```
/// use purecrypto_tpm::policy::PolicyBuilder;
/// use purecrypto_tpm::types::constants::{Alg, cc};
///
/// let policy = PolicyBuilder::new(Alg::SHA256)?
///     .auth_value()
///     .command_code(cc::UNSEAL);
/// assert_eq!(policy.digest().len(), 32);
/// # Ok::<(), purecrypto_tpm::Error>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyBuilder {
    alg: Alg,
    digest: Vec<u8>,
}

impl PolicyBuilder {
    /// Starts from the all-zero digest of `alg` (a fresh policy session).
    /// Fails with [`Error::Usage`] if `alg` is not a supported hash.
    pub fn new(alg: Alg) -> Result<Self> {
        let n = crypto::digest_size(alg)?;
        Ok(PolicyBuilder {
            alg,
            digest: vec![0u8; n],
        })
    }

    /// Continues from an existing `digest` of `alg` (e.g. one read back with
    /// `TPM2_PolicyGetDigest`).
    pub fn from_digest(alg: Alg, digest: &[u8]) -> Result<Self> {
        if digest.len() != crypto::digest_size(alg)? {
            return Err(Error::Usage("policy digest size does not match its hash"));
        }
        Ok(PolicyBuilder {
            alg,
            digest: digest.to_vec(),
        })
    }

    /// The policy hash algorithm.
    pub fn alg(&self) -> Alg {
        self.alg
    }

    /// The current `policyDigest`.
    pub fn digest(&self) -> &[u8] {
        &self.digest
    }

    /// Consumes the builder, returning the digest.
    pub fn into_digest(self) -> Vec<u8> {
        self.digest
    }

    /// `H(parts…)` with the policy hash. The algorithm was validated in the
    /// constructor, so this cannot fail.
    fn h(&self, parts: &[&[u8]]) -> Vec<u8> {
        crypto::hash_parts(self.alg, parts).unwrap_or_default()
    }

    /// `d = H(d || CC || parts…)`.
    fn extend(mut self, code: u32, parts: &[&[u8]]) -> Self {
        let code = code.to_be_bytes();
        let mut all: Vec<&[u8]> = Vec::with_capacity(parts.len() + 2);
        all.push(&self.digest);
        all.push(&code);
        all.extend_from_slice(parts);
        self.digest = self.h(&all);
        self
    }

    /// `PolicyUpdate(CC, arg2, arg3)` of Part 3 §23.2.3:
    /// `d' = H(d || CC || arg2)`, then `d = H(d' || arg3)`.
    fn update(self, code: u32, name: &[u8], policy_ref: &[u8]) -> Self {
        let mut s = self.extend(code, &[name]);
        s.digest = s.h(&[&s.digest, policy_ref]);
        s
    }

    /// `TPM2_PolicyAuthValue` (Part 3, §23.17): authorizations must prove
    /// the authValue with an HMAC.
    pub fn auth_value(self) -> Self {
        self.extend(cc::POLICY_AUTH_VALUE, &[])
    }

    /// `TPM2_PolicyPassword` (Part 3, §23.18): authorizations carry the
    /// authValue in the clear. Its digest is identical to
    /// [`auth_value`](Self::auth_value)'s.
    pub fn password(self) -> Self {
        self.extend(cc::POLICY_AUTH_VALUE, &[])
    }

    /// `TPM2_PolicyCommandCode` (Part 3, §23.11): only command `code` may be
    /// authorized.
    pub fn command_code(self, code: u32) -> Self {
        self.extend(cc::POLICY_COMMAND_CODE, &[&code.to_be_bytes()])
    }

    /// `TPM2_PolicyPCR` (Part 3, §23.7) with the expected PCR `values`, one
    /// per selected PCR in selection order (bank by bank, ascending PCR
    /// index within a bank, as `TPM2_PCR_Read` returns them).
    pub fn pcr(self, selection: &PcrSelectionList, values: &[&[u8]]) -> Self {
        let pcr_digest = self.h(values);
        self.pcr_digest(selection, &pcr_digest)
    }

    /// `TPM2_PolicyPCR` with a precomputed `pcrDigest` (the policy-hash
    /// digest of the concatenated selected PCR values).
    pub fn pcr_digest(self, selection: &PcrSelectionList, pcr_digest: &[u8]) -> Self {
        let sel = selection.to_bytes();
        self.extend(cc::POLICY_PCR, &[&sel, pcr_digest])
    }

    /// `TPM2_PolicySecret` (Part 3, §23.4): knowledge of the auth value of
    /// the entity Named `auth_name` (e.g. [`permanent_name`] of a hierarchy),
    /// with reference `policy_ref`.
    ///
    /// [`permanent_name`]: crate::session::permanent_name
    pub fn secret(self, auth_name: &[u8], policy_ref: &[u8]) -> Self {
        self.update(cc::POLICY_SECRET, auth_name, policy_ref)
    }

    /// `TPM2_PolicySigned` (Part 3, §23.3): a signature by the key Named
    /// `key_name`, with reference `policy_ref`.
    pub fn signed(self, key_name: &[u8], policy_ref: &[u8]) -> Self {
        self.update(cc::POLICY_SIGNED, key_name, policy_ref)
    }

    /// `TPM2_PolicyOR` (Part 3, §23.6) over `branches` — the digests of the
    /// alternative policies (2 to [`POLICY_OR_MAX_BRANCHES`] of them, each
    /// the size of the policy hash). The current digest must be one of them
    /// on the TPM; here it is simply replaced, as in a trial session.
    pub fn or(mut self, branches: &[&[u8]]) -> Result<Self> {
        check_or_branches(self.alg, branches)?;
        self.digest.iter_mut().for_each(|b| *b = 0);
        Ok(self.extend(cc::POLICY_OR, branches))
    }

    /// `TPM2_PolicyLocality` (Part 3, §23.8): the command must come from a
    /// locality in `locality` (a `TPMA_LOCALITY` bit field).
    pub fn locality(self, locality: u8) -> Self {
        self.extend(cc::POLICY_LOCALITY, &[&[locality]])
    }

    /// `TPM2_PolicyNV` (Part 3, §23.9): the NV index Named `nv_name`,
    /// read at `offset`, must compare to `operand_b` under `op`.
    pub fn nv(self, nv_name: &[u8], operand_b: &[u8], offset: u16, op: NvOp) -> Self {
        let args = self.h(&[operand_b, &offset.to_be_bytes(), &op.raw().to_be_bytes()]);
        self.extend(cc::POLICY_NV, &[&args, nv_name])
    }

    /// `TPM2_PolicyCpHash` (Part 3, §23.13): only the command whose
    /// `cpHash` is `cp_hash` may be authorized. Compute it with
    /// [`Command::cp_hash`](crate::command::Command::cp_hash), in this
    /// policy's hash algorithm.
    ///
    /// The command's handles include the authorized entity, whose Name
    /// covers its `authPolicy`, so this assertion belongs in a policy
    /// approved through [`authorize`](Self::authorize) /
    /// [`authorize_nv`](Self::authorize_nv) rather than in the entity's own
    /// `authPolicy` (see the [`command`](crate::command) module).
    pub fn cp_hash(self, cp_hash: &[u8]) -> Self {
        self.extend(cc::POLICY_CP_HASH, &[cp_hash])
    }

    /// `TPM2_PolicyNameHash` (Part 3, §23.14): the command's handles must
    /// have the Names hashing to `name_hash` (see [`name_hash`] and
    /// [`Command::name_hash`](crate::command::Command::name_hash)). The same
    /// caveat about the entity's own Name applies as for
    /// [`cp_hash`](Self::cp_hash).
    pub fn name_hash(self, name_hash: &[u8]) -> Self {
        self.extend(cc::POLICY_NAME_HASH, &[name_hash])
    }

    /// `TPM2_PolicyNvWritten` (Part 3, §23.20): the authorized NV index must
    /// (`written`) or must not have been written.
    pub fn nv_written(self, written: bool) -> Self {
        self.extend(cc::POLICY_NV_WRITTEN, &[&[u8::from(written)]])
    }

    /// `TPM2_PolicyPhysicalPresence` (Part 3, §23.12).
    pub fn physical_presence(self) -> Self {
        self.extend(cc::POLICY_PHYSICAL_PRESENCE, &[])
    }

    /// `TPM2_PolicyDuplicationSelect` (Part 3, §23.15): duplication only to
    /// the parent Named `new_parent_name`, and (if `include_object`) only
    /// of the object Named `object_name`.
    pub fn duplication_select(
        self,
        object_name: &[u8],
        new_parent_name: &[u8],
        include_object: bool,
    ) -> Self {
        let incl = [u8::from(include_object)];
        if include_object {
            self.extend(
                cc::POLICY_DUPLICATION_SELECT,
                &[object_name, new_parent_name, &incl],
            )
        } else {
            self.extend(cc::POLICY_DUPLICATION_SELECT, &[new_parent_name, &incl])
        }
    }

    /// `TPM2_PolicyAuthorize` (Part 3, §23.16): any policy approved (signed)
    /// by the key Named `key_name`, with reference `policy_ref`. The digest
    /// is reset first, so this is typically the only assertion of the
    /// entity's `authPolicy`.
    pub fn authorize(mut self, key_name: &[u8], policy_ref: &[u8]) -> Self {
        self.digest.iter_mut().for_each(|b| *b = 0);
        self.update(cc::POLICY_AUTHORIZE, key_name, policy_ref)
    }

    /// `TPM2_PolicyTicket` (Part 3, §23.5): the digest is extended exactly
    /// as by the assertion that issued the ticket, chosen by its tag:
    /// [`st::AUTH_SIGNED`] ([`signed`](Self::signed)) or
    /// [`st::AUTH_SECRET`] ([`secret`](Self::secret)). `auth_name` is the
    /// Name of the signing key or of the entity whose secret was proved.
    ///
    /// Fails with [`Error::Usage`] for any other tag.
    pub fn ticket(self, ticket_tag: u16, auth_name: &[u8], policy_ref: &[u8]) -> Result<Self> {
        match ticket_tag {
            st::AUTH_SIGNED => Ok(self.signed(auth_name, policy_ref)),
            st::AUTH_SECRET => Ok(self.secret(auth_name, policy_ref)),
            _ => Err(Error::Usage("not a TPMT_TK_AUTH tag")),
        }
    }

    /// `TPM2_PolicyCounterTimer` (Part 3, §23.10): the TPM's
    /// `TPMS_TIME_INFO`, read at byte `offset`, must compare to `operand_b`
    /// under `op`.
    pub fn counter_timer(self, operand_b: &[u8], offset: u16, op: NvOp) -> Self {
        let args = self.h(&[operand_b, &offset.to_be_bytes(), &op.raw().to_be_bytes()]);
        self.extend(cc::POLICY_COUNTER_TIMER, &[&args])
    }

    /// `TPM2_PolicyTemplate` (Part 3, §23.21): only the creation of an object
    /// whose template hashes to `template_hash` (see [`template_hash`]) may
    /// be authorized.
    pub fn template(self, template_hash: &[u8]) -> Self {
        self.extend(cc::POLICY_TEMPLATE, &[template_hash])
    }

    /// `TPM2_PolicyAuthorizeNV` (Part 3, §23.22): any policy whose digest is
    /// stored in the NV index Named `nv_name` (the Name of the *written*
    /// index). The digest is reset first, as for
    /// [`authorize`](Self::authorize).
    pub fn authorize_nv(mut self, nv_name: &[u8]) -> Self {
        self.digest.iter_mut().for_each(|b| *b = 0);
        self.extend(cc::POLICY_AUTHORIZE_NV, &[nv_name])
    }
}

/// The `templateHash` of [`PolicyBuilder::template`] /
/// [`Tpm::policy_template`](crate::Tpm::policy_template) for creating objects
/// from `template`: the policy hash `alg` of the marshalled `TPMT_PUBLIC`
/// (the contents of the creation command's `inPublic`, Part 3, §23.21).
pub fn template_hash(alg: Alg, template: &Public) -> Result<Vec<u8>> {
    crypto::hash(alg, &template.to_bytes())
}

/// `nameHash = H_alg(Name1 || Name2 || …)`: the value of
/// [`PolicyBuilder::name_hash`] / `TPM2_PolicyNameHash` (Part 3, §23.14)
/// limiting a policy session to a command whose handles have exactly these
/// `names`, in handle-area order (e.g. `[Name(object), Name(newParent)]`
/// for `TPM2_Duplicate`). `alg` is the policy session's hash.
pub fn name_hash(alg: Alg, names: &[&[u8]]) -> Result<Vec<u8>> {
    crypto::hash_parts(alg, names)
}

/// The contents to write to the NV index of [`PolicyBuilder::authorize_nv`]
/// to approve `policy`: a `TPMT_HA`, the policy hash algorithm `alg`
/// followed by the digest (Part 3, §23.22).
///
/// Fails with [`Error::Usage`] if `policy` is not a digest of `alg`.
pub fn authorize_nv_contents(alg: Alg, policy: &[u8]) -> Result<Vec<u8>> {
    if policy.len() != crypto::digest_size(alg)? {
        return Err(Error::Usage("policy digest size does not match its hash"));
    }
    let mut out = Vec::with_capacity(2 + policy.len());
    alg.marshal(&mut out);
    out.extend_from_slice(policy);
    Ok(out)
}

/// `aHash = H(approvedPolicy || policyRef)`: the digest the authorizing key
/// signs to approve `approved_policy` for `TPM2_PolicyAuthorize` (Part 3,
/// §23.16), using the hash of the signing key's Name algorithm.
pub fn authorize_ahash(alg: Alg, approved_policy: &[u8], policy_ref: &[u8]) -> Result<Vec<u8>> {
    crypto::hash_parts(alg, &[approved_policy, policy_ref])
}

/// `aHash = H(nonceTPM || expiration || cpHashA || policyRef)`: the digest a
/// `TPM2_PolicySigned` authorization signs (Part 3, §23.3), with the hash of
/// the signature scheme. `expiration` is a big-endian `INT32`; `nonce_tpm`
/// is the policy session's current `nonceTPM` (or empty).
pub fn policy_signed_ahash(
    alg: Alg,
    nonce_tpm: &[u8],
    expiration: i32,
    cp_hash_a: &[u8],
    policy_ref: &[u8],
) -> Result<Vec<u8>> {
    crypto::hash_parts(
        alg,
        &[nonce_tpm, &expiration.to_be_bytes(), cp_hash_a, policy_ref],
    )
}

/// Checks a `PolicyOR` branch list: 2..=8 digests of `alg`'s size.
pub(crate) fn check_or_branches(alg: Alg, branches: &[&[u8]]) -> Result<()> {
    if branches.len() < 2 || branches.len() > POLICY_OR_MAX_BRANCHES {
        return Err(Error::Usage("PolicyOR takes 2 to 8 branches"));
    }
    let n = crypto::digest_size(alg)?;
    if branches.iter().any(|b| b.len() != n) {
        return Err(Error::Usage(
            "PolicyOR branches must be digests of the policy hash",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::permanent_name;
    use crate::types::constants::rh;
    use crate::types::handles::Handle;
    use crate::types::structures::{EK_POLICY_A_SHA256, PcrSelection};

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn ek_policy_a_matches_constant() {
        let d = PolicyBuilder::new(Alg::SHA256)
            .unwrap()
            .secret(&permanent_name(Handle(rh::ENDORSEMENT)), b"")
            .into_digest();
        assert_eq!(d, EK_POLICY_A_SHA256);
    }

    #[test]
    fn known_vectors() {
        // PolicyAuthValue / PolicyPassword (sha256), as printed by
        // `tpm2_policyauthvalue` / `tpm2_policypassword`.
        let av = PolicyBuilder::new(Alg::SHA256).unwrap().auth_value();
        assert_eq!(
            av.digest(),
            &hex("8fcd2169ab92694e0c633f1ab772842b8241bbc20288981fc7ac1eddc1fddb0e")[..]
        );
        assert_eq!(
            PolicyBuilder::new(Alg::SHA256).unwrap().password().digest(),
            av.digest()
        );
        // PolicyCommandCode(TPM2_Unseal) (sha256); the simulator tests check
        // the same digest against a TPM trial session.
        let unseal = PolicyBuilder::new(Alg::SHA256)
            .unwrap()
            .command_code(cc::UNSEAL);
        assert_eq!(
            unseal.digest(),
            &hex("e613137076524bde487533865884e9732ebee3aacb095d94a6de492ec06c46fa")[..]
        );
    }

    #[test]
    fn pcr_policy_hashes_values() {
        let sel = PcrSelectionList(vec![PcrSelection::single(Alg::SHA256, 16)]);
        let zero = [0u8; 32];
        let a = PolicyBuilder::new(Alg::SHA256).unwrap().pcr(&sel, &[&zero]);
        let pd = crypto::hash(Alg::SHA256, &zero).unwrap();
        let b = PolicyBuilder::new(Alg::SHA256)
            .unwrap()
            .pcr_digest(&sel, &pd);
        assert_eq!(a, b);
    }

    #[test]
    fn ticket_follows_its_tag() {
        let p = PolicyBuilder::new(Alg::SHA256).unwrap();
        let name = [0x00, 0x0B, 1, 2, 3];
        assert_eq!(
            p.clone().ticket(st::AUTH_SIGNED, &name, b"r").unwrap(),
            p.clone().signed(&name, b"r")
        );
        assert_eq!(
            p.clone().ticket(st::AUTH_SECRET, &name, b"r").unwrap(),
            p.clone().secret(&name, b"r")
        );
        assert!(p.ticket(st::VERIFIED, &name, b"r").is_err());
    }

    #[test]
    fn authorize_nv_resets_and_contents() {
        let name = [0x00, 0x0B, 9, 9];
        let a = PolicyBuilder::new(Alg::SHA256)
            .unwrap()
            .auth_value()
            .authorize_nv(&name);
        let b = PolicyBuilder::new(Alg::SHA256).unwrap().authorize_nv(&name);
        assert_eq!(a, b);
        let cc_be = cc::POLICY_AUTHORIZE_NV.to_be_bytes();
        let zero = [0u8; 32];
        let expect = crypto::hash_parts(Alg::SHA256, &[&zero, &cc_be, &name]).unwrap();
        assert_eq!(a.digest(), &expect[..]);

        let c = authorize_nv_contents(Alg::SHA256, &zero).unwrap();
        assert_eq!(&c[..2], &[0x00, 0x0B]);
        assert_eq!(c.len(), 34);
        assert!(authorize_nv_contents(Alg::SHA256, &zero[..20]).is_err());
    }

    #[test]
    fn or_validates_branches() {
        let p = PolicyBuilder::new(Alg::SHA256).unwrap();
        let d = [0u8; 32];
        assert!(p.clone().or(&[&d]).is_err());
        assert!(p.clone().or(&[&d, &d[..20]]).is_err());
        assert!(p.or(&[&d, &d]).is_ok());
    }
}
