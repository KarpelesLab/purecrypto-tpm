//! Attestation commands (Part 3, §18, §31.16): `Quote`, `CertifyCreation`,
//! `Certify`, `GetTime`, `GetCommandAuditDigest`, `GetSessionAuditDigest`,
//! `NV_Certify` and `CertifyX509`.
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
//!
//! [`Tpm::certify_x509`] is different: instead of a `TPMS_ATTEST` the TPM
//! signs an X.509 `TBSCertificate` assembled from a caller-supplied partial
//! certificate and the fields it adds itself ([`CertifyX509Result`]).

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

/// The outcome of `TPM2_CertifyX509` (Part 3, §18.8).
///
/// The TPM signed the DER `TBSCertificate` made of the caller's
/// `partialCertificate` and [`added_to_certificate`](Self::added_to_certificate);
/// [`tbs_certificate`](Self::tbs_certificate) reassembles it, and
/// [`crate::verify::verify_signature`] over those bytes checks the
/// signature, and [`certificate`](Self::certificate) wraps everything into
/// the complete DER `Certificate`. [`crate::x509::PartialCertificate`]
/// builds the partial certificate.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct CertifyX509Result {
    /// `addedToCertificate`: a DER `SEQUENCE` of the fields the TPM filled
    /// in: `version` (`[0] INTEGER 2`), `serialNumber`, the `signature`
    /// `AlgorithmIdentifier` if the partial certificate had none, and the
    /// certified key's `subjectPublicKeyInfo`.
    pub added_to_certificate: Buffer,
    /// `tbsDigest`: the digest, with the signing scheme's hash, of the DER
    /// `TBSCertificate` that was signed.
    pub tbs_digest: Buffer,
    /// The signature over `tbs_digest`.
    pub signature: Signature,
}

impl CertifyX509Result {
    /// Reassembles the DER `TBSCertificate` the TPM signed, from the
    /// `partial` certificate given to [`Tpm::certify_x509`] and
    /// [`added_to_certificate`](Self::added_to_certificate) (RFC 5280,
    /// §4.1): `version`, `serialNumber`, `signature`, `issuer`, `validity`,
    /// `subject`, `subjectPublicKeyInfo`, `extensions`.
    ///
    /// `partial` is the `SEQUENCE` of an optional `signature`
    /// `AlgorithmIdentifier`, `issuer`, `validity`, `subject` and the
    /// `[3]` extensions, as the TPM requires it. The result's digest with the
    /// signature's hash equals [`tbs_digest`](Self::tbs_digest) for a TPM
    /// that follows the reference implementation; check the signature over
    /// it with [`crate::verify::verify_signature`].
    pub fn tbs_certificate(&self, partial: &[u8]) -> Result<Vec<u8>> {
        let bad = |what| Error::Malformed(what);
        let p = der::children(der::sequence(partial, "partialCertificate")?)?;
        let (seqs, exts): (Vec<&[u8]>, Vec<&[u8]>) =
            p.into_iter().partition(|e| e[0] == der::SEQUENCE);
        if exts.len() != 1 || exts[0][0] != der::EXTENSIONS || !(3..=4).contains(&seqs.len()) {
            return Err(bad(
                "partialCertificate is not [sigAlg] issuer validity subject [3]",
            ));
        }
        let a = der::children(der::sequence(
            self.added_to_certificate.as_slice(),
            "addedToCertificate",
        )?)?;
        // version [0], serialNumber INTEGER, [signature,] subjectPublicKeyInfo.
        let want = if seqs.len() == 3 { 4 } else { 3 };
        if a.len() != want
            || a[0][0] != der::VERSION
            || a[1][0] != der::INTEGER
            || a[2..].iter().any(|e| e[0] != der::SEQUENCE)
        {
            return Err(bad("unexpected addedToCertificate layout"));
        }
        let sig_alg = if seqs.len() == 4 { seqs[0] } else { a[2] };
        let names = &seqs[seqs.len() - 3..];
        let spki = a[a.len() - 1];
        let parts = [
            a[0], a[1], sig_alg, names[0], names[1], names[2], spki, exts[0],
        ];
        let len: usize = parts.iter().map(|e| e.len()).sum();
        let mut out = Vec::with_capacity(len + 6);
        out.push(der::SEQUENCE);
        der::push_len(len, &mut out);
        for e in parts {
            out.extend_from_slice(e);
        }
        Ok(out)
    }

    /// The complete DER X.509 `Certificate` for the certified key (RFC 5280,
    /// §4.1): the [`tbs_certificate`](Self::tbs_certificate) rebuilt from
    /// `partial`, the `signatureAlgorithm` (a copy of the TBS `signature`
    /// field) and the signature as a `BIT STRING`, DER `Ecdsa-Sig-Value`
    /// encoded for ECDSA (and SM2), as is for RSA.
    ///
    /// Fails with [`Error::Usage`] if the signature cannot be expressed in a
    /// certificate (ECDAA, EC-Schnorr, HMAC, none) or does not match the
    /// certificate's signature algorithm. This does not verify the signature;
    /// do that over [`tbs_certificate`](Self::tbs_certificate) with
    /// [`crate::verify::verify_signature`] and the signing key's public area.
    pub fn certificate(&self, partial: &[u8]) -> Result<Vec<u8>> {
        crate::x509::certificate(&self.tbs_certificate(partial)?, &self.signature)
    }
}

/// The few DER operations [`CertifyX509Result::tbs_certificate`] needs:
/// splitting a constructed value into its encoded children. Bounds-checked;
/// only the definite length forms are accepted.
mod der {
    use alloc::vec::Vec;

    use crate::error::{Error, Result};

    pub(super) const INTEGER: u8 = 0x02;
    pub(super) const SEQUENCE: u8 = 0x30;
    /// `[0] EXPLICIT` (the `TBSCertificate` version).
    pub(super) const VERSION: u8 = 0xA0;
    /// `[3] EXPLICIT` (the `TBSCertificate` extensions).
    pub(super) const EXTENSIONS: u8 = 0xA3;

    /// Splits off the first element of `buf`: `(whole element, contents
    /// offset)`.
    fn element(buf: &[u8]) -> Result<(&[u8], usize)> {
        const BAD: Error = Error::Malformed("bad DER element");
        let (&tag, rest) = buf.split_first().ok_or(BAD)?;
        if tag & 0x1F == 0x1F {
            return Err(Error::Malformed("multi-byte DER tags are not supported"));
        }
        let (&l0, rest) = rest.split_first().ok_or(BAD)?;
        let (len, hdr) = if l0 < 0x80 {
            (usize::from(l0), 2)
        } else {
            let n = usize::from(l0 & 0x7F);
            if n == 0 || n > 3 || rest.len() < n {
                return Err(BAD);
            }
            let len = rest[..n]
                .iter()
                .fold(0usize, |acc, &b| acc << 8 | usize::from(b));
            (len, 2 + n)
        };
        let end = hdr.checked_add(len).ok_or(BAD)?;
        let whole = buf.get(..end).ok_or(BAD)?;
        Ok((whole, hdr))
    }

    /// The contents of `buf`, which must be exactly one `SEQUENCE`.
    pub(super) fn sequence<'a>(buf: &'a [u8], what: &'static str) -> Result<&'a [u8]> {
        let (whole, hdr) = element(buf)?;
        if whole[0] != SEQUENCE || whole.len() != buf.len() {
            return Err(Error::Malformed(what));
        }
        Ok(&whole[hdr..])
    }

    /// The encoded elements that make up `contents`.
    pub(super) fn children(mut contents: &[u8]) -> Result<Vec<&[u8]>> {
        let mut v = Vec::new();
        while !contents.is_empty() {
            let (whole, _) = element(contents)?;
            contents = &contents[whole.len()..];
            v.push(whole);
        }
        Ok(v)
    }

    /// Appends a DER definite length.
    pub(super) fn push_len(len: usize, out: &mut Vec<u8>) {
        if len < 0x80 {
            out.push(len as u8);
        } else {
            let bytes = len.to_be_bytes();
            let skip = bytes.iter().take_while(|&&b| b == 0).count();
            out.push(0x80 | (bytes.len() - skip) as u8);
            out.extend_from_slice(&bytes[skip..]);
        }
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

    /// `TPM2_CertifyX509` (Part 3, §18.8): have `sign_key` sign an X.509
    /// certificate for the loaded object `object`.
    ///
    /// `partial_certificate` is a DER `SEQUENCE` holding, in order, an
    /// optional `signature` `AlgorithmIdentifier` (the TPM supplies one if
    /// it is absent), `issuer`, `validity`, `subject` and the `[3]`
    /// `extensions`; the extensions must contain a `keyUsage` consistent
    /// with the object's attributes (and, if present, a TCG `TPMA_OBJECT`
    /// extension equal to them). The TPM adds `version`, a `serialNumber`
    /// derived from the certificate contents and both keys' Names, and the
    /// object's `subjectPublicKeyInfo`, and signs the resulting
    /// `TBSCertificate`; see [`CertifyX509Result::tbs_certificate`] and
    /// [`CertifyX509Result::certificate`]. [`crate::x509::PartialCertificate`]
    /// builds `partial_certificate`.
    ///
    /// Two handles need authorization, in this order: `object` (ADMIN role)
    /// and `sign_key` (USER role); see [`certify`](Tpm::certify) for the
    /// shape of `auth`. The `reserved` parameter (formerly
    /// `qualifyingData`) is sent empty, as the specification requires.
    #[allow(clippy::too_many_arguments)]
    pub fn certify_x509(
        &mut self,
        object: Handle,
        object_name: &[u8],
        sign_key: Handle,
        sign_key_name: &[u8],
        scheme: &SigScheme,
        partial_certificate: &[u8],
        auth: &mut Auth<'_>,
    ) -> Result<CertifyX509Result> {
        let mut p = Vec::new();
        data_2b(&[], &mut p)?; // reserved
        scheme.marshal(&mut p);
        marshal_tpm2b(partial_certificate, &mut p)
            .map_err(|_| Error::Usage("partial certificate too long"))?;
        let resp = self.run(
            cc::CERTIFY_X509,
            &[object, sign_key],
            &[object_name, sign_key_name],
            &p,
            auth,
            0,
        )?;
        let mut r = Reader::new(&resp.params);
        let added_to_certificate = Buffer(r.tpm2b()?.to_vec());
        let tbs_digest = Buffer(r.tpm2b()?.to_vec());
        let signature = Signature::unmarshal(&mut r)?;
        Ok(CertifyX509Result {
            added_to_certificate,
            tbs_digest,
            signature,
        })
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

#[cfg(test)]
mod tests {
    use super::*;

    fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut v = vec![tag];
        der::push_len(content.len(), &mut v);
        v.extend_from_slice(content);
        v
    }

    #[test]
    fn der_lengths() {
        for (len, enc) in [
            (0usize, &[0x00][..]),
            (0x7F, &[0x7F]),
            (0x80, &[0x81, 0x80]),
            (0x1234, &[0x82, 0x12, 0x34]),
        ] {
            let mut v = Vec::new();
            der::push_len(len, &mut v);
            assert_eq!(v, enc);
        }
    }

    #[test]
    fn tbs_reassembly() {
        let alg = tlv(0x30, &tlv(0x06, &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 4, 3, 2]));
        let name = tlv(0x30, &[0xAA; 200]);
        let validity = tlv(0x30, &[0xBB; 3]);
        let exts = tlv(0xA3, &tlv(0x30, &[0xCC; 5]));
        let version = tlv(0xA0, &tlv(0x02, &[2]));
        let serial = tlv(0x02, &[0x11; 20]);
        let spki = tlv(0x30, &[0xDD; 91]);
        let cat = |parts: &[&Vec<u8>]| {
            parts
                .iter()
                .flat_map(|p| p.iter().copied())
                .collect::<Vec<u8>>()
        };
        let expected = tlv(
            0x30,
            &cat(&[
                &version, &serial, &alg, &name, &validity, &name, &spki, &exts,
            ]),
        );

        // The partial certificate has no signature algorithm: the TPM adds it.
        let partial = tlv(0x30, &cat(&[&name, &validity, &name, &exts]));
        let res = CertifyX509Result {
            added_to_certificate: Buffer(tlv(0x30, &cat(&[&version, &serial, &alg, &spki]))),
            tbs_digest: Buffer::empty(),
            signature: Signature::Null,
        };
        assert_eq!(res.tbs_certificate(&partial).unwrap(), expected);

        // The caller supplied it.
        let partial4 = tlv(0x30, &cat(&[&alg, &name, &validity, &name, &exts]));
        let res4 = CertifyX509Result {
            added_to_certificate: Buffer(tlv(0x30, &cat(&[&version, &serial, &spki]))),
            ..res.clone()
        };
        assert_eq!(res4.tbs_certificate(&partial4).unwrap(), expected);

        // Mismatched layouts and truncations fail cleanly.
        assert!(res.tbs_certificate(&partial4).is_err());
        assert!(res4.tbs_certificate(&partial).is_err());
        for n in 0..partial.len() {
            assert!(res.tbs_certificate(&partial[..n]).is_err());
        }
        let mut trailing = partial.clone();
        trailing.push(0);
        assert!(res.tbs_certificate(&trailing).is_err());
        assert!(res.tbs_certificate(&[0x30, 0x80, 0x00, 0x00]).is_err());
        assert!(res.tbs_certificate(&[0x30, 0x84, 0, 0, 0, 1, 0]).is_err());
        assert!(res.tbs_certificate(&[0x3F, 0x00]).is_err());
    }
}
