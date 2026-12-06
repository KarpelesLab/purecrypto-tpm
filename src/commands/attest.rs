//! Attestation commands (Part 3, §18): `Quote`, `CertifyCreation`,
//! `Certify` and `GetTime`.
//!
//! Each returns the attestation as the verbatim `TPMS_ATTEST` bytes plus the
//! signature over them ([`AttestResult`]). Check the signature before
//! trusting the parsed body; [`crate::verify::verify_quote`] does that, the
//! nonce check and the PCR-digest check for a quote.
//!
//! `TPM2_Certify` and `TPM2_GetTime` need **two** authorizations (the
//! certified object or the endorsement hierarchy, and the signing key). Until
//! [`Auth`] can express more than one session, they are offered as
//! [`Tpm::certify_with_passwords`] and [`Tpm::get_time_with_passwords`], which
//! authorize both handles with password sessions.

use alloc::vec::Vec;

use crate::error::{Error, Result};
use crate::marshal::{Marshal, Reader, Unmarshal, marshal_tpm2b};
use crate::tpm::{Auth, Tpm};
use crate::transport::Transport;
use crate::types::attest::Attest;
use crate::types::attributes::SessionAttributes;
use crate::types::constants::{cc, rh, st};
use crate::types::handles::Handle;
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
    /// object `object` is resident in this TPM, authorizing the object (ADMIN
    /// role) with password `object_auth` and the signing key (USER role) with
    /// password `sign_auth`.
    ///
    /// Password-only for now; a variant taking HMAC/policy sessions will
    /// follow once multi-session authorization lands.
    pub fn certify_with_passwords(
        &mut self,
        object: Handle,
        sign_key: Handle,
        qualifying_data: &[u8],
        scheme: &SigScheme,
        object_auth: &[u8],
        sign_auth: &[u8],
    ) -> Result<AttestResult> {
        let mut p = Vec::new();
        data_2b(qualifying_data, &mut p)?;
        scheme.marshal(&mut p);
        let params = self.run_two_passwords(
            cc::CERTIFY,
            [object, sign_key],
            [object_auth, sign_auth],
            &p,
        )?;
        AttestResult::read(&params)
    }

    /// `TPM2_GetTime` (Part 3, §18.7): have `sign_key` sign the TPM's current
    /// time and clock, authorizing the endorsement hierarchy (the privacy
    /// administrator) with password `endorsement_auth` and the signing key
    /// with password `sign_auth`.
    ///
    /// Password-only for now; a variant taking HMAC/policy sessions will
    /// follow once multi-session authorization lands.
    pub fn get_time_with_passwords(
        &mut self,
        sign_key: Handle,
        qualifying_data: &[u8],
        scheme: &SigScheme,
        endorsement_auth: &[u8],
        sign_auth: &[u8],
    ) -> Result<AttestResult> {
        let mut p = Vec::new();
        data_2b(qualifying_data, &mut p)?;
        scheme.marshal(&mut p);
        let params = self.run_two_passwords(
            cc::GET_TIME,
            [Handle(rh::ENDORSEMENT), sign_key],
            [endorsement_auth, sign_auth],
            &p,
        )?;
        AttestResult::read(&params)
    }

    /// Runs a command with two handles, each authorized by a password
    /// session, and returns its response parameter area.
    ///
    /// A stop-gap for the two-authorization attestation commands until
    /// `Tpm::run` accepts several sessions. Password sessions carry no
    /// nonces, so there is no session state to update and no response HMAC
    /// to check.
    fn run_two_passwords(
        &mut self,
        code: u32,
        handles: [Handle; 2],
        auths: [&[u8]; 2],
        params: &[u8],
    ) -> Result<Vec<u8>> {
        let mut area = Vec::new();
        for pw in auths {
            Handle(rh::PW).marshal(&mut area);
            marshal_tpm2b(&[], &mut area)?; // nonceCaller
            area.push(SessionAttributes::CONTINUE_SESSION);
            marshal_tpm2b(pw, &mut area).map_err(|_| Error::Usage("auth value too long"))?;
        }
        let mut body = Vec::new();
        for h in handles {
            h.marshal(&mut body);
        }
        (area.len() as u32).marshal(&mut body);
        body.extend_from_slice(&area);
        body.extend_from_slice(params);

        let total = u32::try_from(10 + body.len()).map_err(|_| Error::Usage("command too long"))?;
        let mut frame = Vec::with_capacity(body.len() + 10);
        st::SESSIONS.marshal(&mut frame);
        total.marshal(&mut frame);
        code.marshal(&mut frame);
        frame.extend_from_slice(&body);

        let mut attempt = 0;
        loop {
            let resp = self.transport_mut().transmit(&frame)?;
            let mut r = Reader::new(&resp);
            let tag = r.u16()?;
            let size = r.u32()? as usize;
            let rc = r.u32()?;
            // TPM_RC_YIELDED / TPM_RC_TESTING / TPM_RC_RETRY: resubmit.
            if matches!(rc, 0x908 | 0x90A | 0x922) && attempt < 12 {
                attempt += 1;
                continue;
            }
            if rc != 0 {
                return Err(Error::Tpm(crate::TpmRc(rc)));
            }
            if size != resp.len() || tag != st::SESSIONS {
                return Err(Error::Protocol(alloc::string::String::from(
                    "malformed two-session response header",
                )));
            }
            let param_size = r.u32()? as usize;
            return Ok(r.take(param_size)?.to_vec());
        }
    }
}
