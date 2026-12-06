//! Attestation commands (Part 3, §18, §31.16): `Quote`, `CertifyCreation`,
//! `Certify`, `GetTime`, `GetCommandAuditDigest`, `GetSessionAuditDigest`
//! and `NV_Certify`.
//!
//! Each returns the attestation as the verbatim `TPMS_ATTEST` bytes plus the
//! signature over them ([`AttestResult`]). Check the signature before
//! trusting the parsed body; [`crate::verify::verify_quote`] does that, the
//! nonce check and the PCR-digest check for a quote.
//!
//! `TPM2_Certify`, `TPM2_GetTime`, `TPM2_NV_Certify` and the audit-digest
//! commands need **two** authorizations (the certified object, the privacy
//! administrator or the NV authorization, plus the signing key). Pass them as
//! an [`Auth::Multi`] with one [`AuthEntry`] per authorized handle, in handle
//! order; each entry may be a password or an HMAC session, and an
//! [`AuthEntry::Extra`] session may follow for parameter encryption.
//! [`Tpm::certify_with_passwords`] and [`Tpm::get_time_with_passwords`] are
//! shorthands for the all-password case. [`crate::verify`] checks the
//! results host-side.

use alloc::vec;
use alloc::vec::Vec;

use crate::commands::nv::NvAuthHandle;
use crate::error::{Error, Result};
use crate::marshal::{Marshal, Reader, Unmarshal, marshal_tpm2b};
use crate::session::permanent_name;
use crate::tpm::{Auth, AuthEntry, Tpm};
use crate::transport::Transport;
use crate::types::attest::Attest;
use crate::types::constants::{cc, rh};
use crate::types::handles::Handle;
use crate::types::nv::NvIndex;
use crate::types::signature::{SigScheme, Signature, Ticket};
use crate::types::structures::{Buffer, PcrSelectionList};

/// The outcome of an attestation command (`TPM2_Quote`, `TPM2_Certify`,
/// `TPM2_CertifyCreation`, `TPM2_GetTime`): the signed `TPMS_ATTEST` and its
/// signature.
///
/// [`attest`](Self::attest) parses the body.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct AttestResult {
    /// The `TPM2B_ATTEST` contents (a marshalled `TPMS_ATTEST`), verbatim:
    /// the signature covers exactly these bytes.
    pub attest_bytes: Buffer,
    /// The signature over `attest_bytes` ([`Signature::Null`] if the
    /// signing key was `TPM_RH_NULL`).
    pub signature: Signature,
}

impl AttestResult {
    /// Parses [`attest_bytes`](Self::attest_bytes). The result is only as
    /// trustworthy as the signature, which this does not check.
    pub fn attest(&self) -> Result<Attest> {
        Attest::from_bytes(self.attest_bytes.as_slice())
    }

    fn read(params: &[u8]) -> Result<Self> {
        let mut r = Reader::new(params);
        let attest_bytes = Buffer(r.tpm2b()?.to_vec());
        let signature = Signature::unmarshal(&mut r)?;
        Ok(AttestResult {
            attest_bytes,
            signature,
        })
    }
}

fn data_2b(data: &[u8], out: &mut Vec<u8>) -> Result<()> {
    marshal_tpm2b(data, out).map_err(|_| Error::Usage("qualifying data too long"))
}

impl<T: Transport> Tpm<T> {
    /// `TPM2_Quote` (Part 3, §18.4): sign the current values of the PCRs in
    /// `pcr_select` with the signing key `sign_key` (authorized via `auth`).
    ///
    /// `qualifying_data` (typically a verifier's nonce) is echoed as the
    /// attestation's `extraData`. `scheme` is [`SigScheme::Null`] for a key
    /// with a fixed scheme (every restricted key). The quote's `pcrDigest`
    /// is the hash, with the scheme's digest, of the selected PCRs in
    /// selection order.
    pub fn quote(
        &mut self,
        sign_key: Handle,
        sign_key_name: &[u8],
        qualifying_data: &[u8],
        scheme: &SigScheme,
        pcr_select: &PcrSelectionList,
        auth: &mut Auth<'_>,
    ) -> Result<AttestResult> {
        let mut p = Vec::new();
        data_2b(qualifying_data, &mut p)?;
        scheme.marshal(&mut p);
        pcr_select.marshal(&mut p);
        let resp = self.run(cc::QUOTE, &[sign_key], &[sign_key_name], &p, auth, 0)?;
        AttestResult::read(&resp.params)
    }

    /// `TPM2_CertifyCreation` (Part 3, §18.3): have `sign_key` (authorized
    /// via `auth`) attest that the TPM created the loaded object `object`,
    /// whose creation hash and ticket came from `TPM2_Create` /
    /// `TPM2_CreatePrimary` ([`CreateResult::creation_hash`],
    /// [`CreateResult::creation_ticket`]). `object` needs no authorization,
    /// but its Name is part of the HMAC-session `cpHash`.
    ///
    /// [`CreateResult::creation_hash`]: crate::commands::CreateResult::creation_hash
    /// [`CreateResult::creation_ticket`]: crate::commands::CreateResult::creation_ticket
    #[allow(clippy::too_many_arguments)]
    pub fn certify_creation(
        &mut self,
        sign_key: Handle,
        sign_key_name: &[u8],
        object: Handle,
        object_name: &[u8],
        qualifying_data: &[u8],
        creation_hash: &[u8],
        scheme: &SigScheme,
        creation_ticket: &Ticket,
        auth: &mut Auth<'_>,
    ) -> Result<AttestResult> {
        let mut p = Vec::new();
        data_2b(qualifying_data, &mut p)?;
        marshal_tpm2b(creation_hash, &mut p).map_err(|_| Error::Usage("creation hash too long"))?;
        scheme.marshal(&mut p);
        creation_ticket.marshal(&mut p);
        let resp = self.run(
            cc::CERTIFY_CREATION,
            &[sign_key, object],
            &[sign_key_name, object_name],
            &p,
            auth,
            0,
        )?;
        AttestResult::read(&resp.params)
    }

    /// `TPM2_Certify` (Part 3, §18.2): have `sign_key` attest that the loaded
    /// object `object` is resident in this TPM.
    ///
    /// Two handles need authorization, in this order: `object` (ADMIN role:
    /// its auth value, or a policy session if the object has
    /// `adminWithPolicy`) and `sign_key` (USER role). `auth` therefore carries
    /// two handle authorizations, normally an [`Auth::Multi`] of two
    /// [`AuthEntry`] items (passwords, HMAC sessions or a mix), optionally
    /// followed by an [`AuthEntry::Extra`] session for parameter encryption
    /// of `qualifying_data` / the returned attestation. `object_name` and
    /// `sign_key_name` are the handles' Names (needed by HMAC sessions; may be
    /// empty with passwords only). `sign_key` may be `TPM_RH_NULL` (Name =
    /// [`permanent_name`]) for an unsigned attestation.
    #[allow(clippy::too_many_arguments)]
    pub fn certify(
        &mut self,
        object: Handle,
        object_name: &[u8],
        sign_key: Handle,
        sign_key_name: &[u8],
        qualifying_data: &[u8],
        scheme: &SigScheme,
        auth: &mut Auth<'_>,
    ) -> Result<AttestResult> {
        let mut p = Vec::new();
        data_2b(qualifying_data, &mut p)?;
        scheme.marshal(&mut p);
        let resp = self.run(
            cc::CERTIFY,
            &[object, sign_key],
            &[object_name, sign_key_name],
            &p,
            auth,
            0,
        )?;
        AttestResult::read(&resp.params)
    }

    /// [`certify`](Tpm::certify) with both handles authorized by password
    /// sessions: `object_auth` for the object, `sign_auth` for the signing
    /// key.
    pub fn certify_with_passwords(
        &mut self,
        object: Handle,
        sign_key: Handle,
        qualifying_data: &[u8],
        scheme: &SigScheme,
        object_auth: &[u8],
        sign_auth: &[u8],
    ) -> Result<AttestResult> {
        self.certify(
            object,
            &[],
            sign_key,
            &[],
            qualifying_data,
            scheme,
            &mut two_passwords(object_auth, sign_auth),
        )
    }

    /// `TPM2_GetTime` (Part 3, §18.7): have `sign_key` sign the TPM's current
    /// time and clock.
    ///
    /// Two handles need authorization, in this order: `privacy_admin` (must
    /// be `TPM_RH_ENDORSEMENT`, authorized with the endorsement hierarchy's
    /// auth) and `sign_key` (USER role). See [`certify`](Tpm::certify) for
    /// the shape of `auth`; the privacy administrator's Name is computed
    /// here.
    pub fn get_time(
        &mut self,
        privacy_admin: Handle,
        sign_key: Handle,
        sign_key_name: &[u8],
        qualifying_data: &[u8],
        scheme: &SigScheme,
        auth: &mut Auth<'_>,
    ) -> Result<AttestResult> {
        self.privacy_attest(
            cc::GET_TIME,
            privacy_admin,
            sign_key,
            sign_key_name,
            qualifying_data,
            scheme,
            auth,
        )
    }

    /// [`get_time`](Tpm::get_time) under `TPM_RH_ENDORSEMENT`, with both
    /// handles authorized by password sessions: `endorsement_auth` for the
    /// endorsement hierarchy, `sign_auth` for the signing key.
    pub fn get_time_with_passwords(
        &mut self,
        sign_key: Handle,
        qualifying_data: &[u8],
        scheme: &SigScheme,
        endorsement_auth: &[u8],
        sign_auth: &[u8],
    ) -> Result<AttestResult> {
        self.get_time(
            Handle(rh::ENDORSEMENT),
            sign_key,
            &[],
            qualifying_data,
            scheme,
            &mut two_passwords(endorsement_auth, sign_auth),
        )
    }

    /// `TPM2_GetCommandAuditDigest` (Part 3, §18.6): have `sign_key` sign the
    /// TPM's command-audit digest and the digest of the list of audited
    /// command codes ([`CommandAuditInfo`]).
    ///
    /// Two handles need authorization, in this order: `privacy_handle` (must
    /// be `TPM_RH_ENDORSEMENT`) and `sign_key` (USER role); see
    /// [`certify`](Tpm::certify) for the shape of `auth`. The TPM resets the
    /// audit digest after a report signed by a non-`NULL` key.
    ///
    /// [`CommandAuditInfo`]: crate::types::attest::CommandAuditInfo
    pub fn get_command_audit_digest(
        &mut self,
        privacy_handle: Handle,
        sign_key: Handle,
        sign_key_name: &[u8],
        qualifying_data: &[u8],
        scheme: &SigScheme,
        auth: &mut Auth<'_>,
    ) -> Result<AttestResult> {
        self.privacy_attest(
            cc::GET_COMMAND_AUDIT_DIGEST,
            privacy_handle,
            sign_key,
            sign_key_name,
            qualifying_data,
            scheme,
            auth,
        )
    }

    /// `TPM2_GetSessionAuditDigest` (Part 3, §18.5): have `sign_key` sign the
    /// audit digest of the session `session` (one that has been used with
    /// [`SessionAttributes::AUDIT`]), as a [`SessionAuditInfo`].
    ///
    /// Two handles need authorization, in this order: `privacy_admin` (must be
    /// `TPM_RH_ENDORSEMENT`) and `sign_key` (USER role); see
    /// [`certify`](Tpm::certify) for the shape of `auth`. `session` itself
    /// needs no authorization.
    ///
    /// [`SessionAttributes::AUDIT`]: crate::types::attributes::SessionAttributes::AUDIT
    /// [`SessionAuditInfo`]: crate::types::attest::SessionAuditInfo
    #[allow(clippy::too_many_arguments)]
    pub fn get_session_audit_digest(
        &mut self,
        privacy_admin: Handle,
        sign_key: Handle,
        sign_key_name: &[u8],
        session: Handle,
        qualifying_data: &[u8],
        scheme: &SigScheme,
        auth: &mut Auth<'_>,
    ) -> Result<AttestResult> {
        let mut p = Vec::new();
        data_2b(qualifying_data, &mut p)?;
        scheme.marshal(&mut p);
        // A session's Name is its handle (Part 1, §16), like a permanent
        // handle's.
        let admin_name = permanent_name(privacy_admin);
        let session_name = permanent_name(session);
        let resp = self.run(
            cc::GET_SESSION_AUDIT_DIGEST,
            &[privacy_admin, sign_key, session],
            &[&admin_name, sign_key_name, &session_name],
            &p,
            auth,
            0,
        )?;
        AttestResult::read(&resp.params)
    }

    /// `TPM2_NV_Certify` (Part 3, §31.16): have `sign_key` attest to `size`
    /// bytes of the NV index `index` starting at `offset`
    /// ([`NvCertifyInfo`]).
    ///
    /// Two handles need authorization, in this order: `sign_key` (USER role;
    /// may be `TPM_RH_NULL`) and `auth_handle` (the NV read authorization:
    /// the owner/platform hierarchy or the index itself, as for
    /// [`nv_read`](Tpm::nv_read)). See [`certify`](Tpm::certify) for the
    /// shape of `auth`. The index must have been written and must not be
    /// read-locked. `index` supplies the index's current Name, which is also
    /// the Name the attestation reports.
    ///
    /// With `size` and `offset` both zero, a TPM implementing a recent
    /// enough spec revision returns a [`NvDigestCertifyInfo`] (a digest of
    /// the whole index) instead.
    ///
    /// [`NvCertifyInfo`]: crate::types::attest::NvCertifyInfo
    /// [`NvDigestCertifyInfo`]: crate::types::attest::NvDigestCertifyInfo
    #[allow(clippy::too_many_arguments)]
    pub fn nv_certify(
        &mut self,
        sign_key: Handle,
        sign_key_name: &[u8],
        auth_handle: NvAuthHandle,
        index: &NvIndex,
        qualifying_data: &[u8],
        scheme: &SigScheme,
        size: u16,
        offset: u16,
        auth: &mut Auth<'_>,
    ) -> Result<AttestResult> {
        let mut p = Vec::new();
        data_2b(qualifying_data, &mut p)?;
        scheme.marshal(&mut p);
        size.marshal(&mut p);
        offset.marshal(&mut p);
        let ah = match auth_handle {
            NvAuthHandle::Owner => Handle(rh::OWNER),
            NvAuthHandle::Platform => Handle(rh::PLATFORM),
            NvAuthHandle::Index => index.handle(),
        };
        let ah_name = match auth_handle {
            NvAuthHandle::Index => index.name().to_vec(),
            _ => permanent_name(ah),
        };
        let resp = self.run(
            cc::NV_CERTIFY,
            &[sign_key, ah, index.handle()],
            &[sign_key_name, &ah_name, index.name()],
            &p,
            auth,
            0,
        )?;
        AttestResult::read(&resp.params)
    }

    /// The common shape of `TPM2_GetTime` and `TPM2_GetCommandAuditDigest`:
    /// handles `(privacy, signHandle)`, parameters
    /// `(qualifyingData, inScheme)`, response `(TPM2B_ATTEST, TPMT_SIGNATURE)`.
    #[allow(clippy::too_many_arguments)]
    fn privacy_attest(
        &mut self,
        code: u32,
        privacy: Handle,
        sign_key: Handle,
        sign_key_name: &[u8],
        qualifying_data: &[u8],
        scheme: &SigScheme,
        auth: &mut Auth<'_>,
    ) -> Result<AttestResult> {
        let mut p = Vec::new();
        data_2b(qualifying_data, &mut p)?;
        scheme.marshal(&mut p);
        let privacy_name = permanent_name(privacy);
        let resp = self.run(
            code,
            &[privacy, sign_key],
            &[&privacy_name, sign_key_name],
            &p,
            auth,
            0,
        )?;
        AttestResult::read(&resp.params)
    }
}

/// Two password authorizations, for the first two command handles.
fn two_passwords<'a>(first: &'a [u8], second: &'a [u8]) -> Auth<'a> {
    Auth::Multi(vec![
        AuthEntry::Password(first),
        AuthEntry::Password(second),
    ])
}
