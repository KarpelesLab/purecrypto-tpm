//! Credential protection (Part 3, §12.5–12.6): `TPM2_MakeCredential` and
//! `TPM2_ActivateCredential`.
//!
//! A credential issuer protects a secret to a TPM's decryption key (normally
//! the Endorsement Key) and binds it to the Name of another object (normally
//! an attestation key). `ActivateCredential` releases the secret only when
//! both are loaded on the same TPM and both are authorized. The issuer side
//! needs no TPM: see [`crate::credential::make_credential_with_rng`]. The TPM's own
//! `MakeCredential` is wrapped here too, as it is handy for cross-checking.

use alloc::vec::Vec;

use purecrypto::zeroize::Zeroizing;

use crate::commands::MakeCredentialResult;
use crate::error::{Error, Result};
use crate::marshal::{Marshal, Reader, marshal_tpm2b};
use crate::tpm::{Auth, Tpm};
use crate::transport::Transport;
use crate::types::constants::cc_credential;
use crate::types::handles::Handle;
use crate::types::structures::Buffer;

impl<T: Transport> Tpm<T> {
    /// `TPM2_MakeCredential` (Part 3, §12.6): have the TPM protect
    /// `credential` to the loaded key `handle` and bind it to `object_name`.
    ///
    /// `handle` only needs its public area loaded (e.g. through
    /// [`load_external`](Tpm::load_external)), and needs no authorization,
    /// so `auth` is normally [`Auth::None`]. Pass an
    /// [`AuthEntry::Extra`](crate::AuthEntry::Extra) session with `decrypt`
    /// to hide `credential` on the bus; `key_name` (the key's Name) is then
    /// needed for the `cpHash`.
    ///
    /// The result is equivalent to the host-side
    /// [`make_credential_with_rng`](crate::credential::make_credential_with_rng) (with a
    /// different random seed).
    pub fn make_credential(
        &mut self,
        handle: Handle,
        key_name: &[u8],
        credential: &[u8],
        object_name: &[u8],
        auth: &mut Auth<'_>,
    ) -> Result<MakeCredentialResult> {
        let mut p = Vec::new();
        marshal_tpm2b(credential, &mut p).map_err(|_| Error::Usage("credential too long"))?;
        marshal_tpm2b(object_name, &mut p).map_err(|_| Error::Usage("object Name too long"))?;
        let resp = self.run(
            cc_credential::MAKE_CREDENTIAL,
            &[handle],
            &[key_name],
            &p,
            auth,
            0,
        )?;
        let mut r = Reader::new(&resp.params);
        let credential_blob = Buffer(r.tpm2b()?.to_vec()); // credentialBlob
        let secret = Buffer(r.tpm2b()?.to_vec()); // secret
        Ok(MakeCredentialResult {
            credential_blob,
            secret,
        })
    }

    /// `TPM2_ActivateCredential` (Part 3, §12.5): recover the credential
    /// protected by `credential` (from `MakeCredential`, host-side or on a
    /// TPM) to the decryption key `key_handle` and bound to the object
    /// `activate_handle`.
    ///
    /// Both handles are authorized, so `auth` is an
    /// [`Auth::Multi`] of two entries, in order:
    ///
    /// 1. `activate_handle` in the **ADMIN** role: its auth value (password
    ///    or HMAC session) if the object's `adminWithPolicy` is clear,
    ///    otherwise a policy session;
    /// 2. `key_handle` in the **USER** role: its auth value if
    ///    `userWithAuth` is set, otherwise a policy session. An Endorsement
    ///    Key made from the TCG templates has `userWithAuth` clear and needs
    ///    a `PolicySecret(TPM_RH_ENDORSEMENT)` session.
    ///
    /// A third entry may be an [`AuthEntry::Extra`](crate::AuthEntry::Extra)
    /// session with `encrypt` set, to hide the returned credential on the
    /// bus.
    ///
    /// Fails with `TPM_RC_INTEGRITY` if the blob was not made for this key
    /// and object Name.
    pub fn activate_credential(
        &mut self,
        activate_handle: Handle,
        activate_name: &[u8],
        key_handle: Handle,
        key_name: &[u8],
        credential: &MakeCredentialResult,
        auth: &mut Auth<'_>,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let mut p = Vec::new();
        credential.credential_blob.marshal(&mut p); // TPM2B_ID_OBJECT
        credential.secret.marshal(&mut p); // TPM2B_ENCRYPTED_SECRET
        let resp = self.run(
            cc_credential::ACTIVATE_CREDENTIAL,
            &[activate_handle, key_handle],
            &[activate_name, key_name],
            &p,
            auth,
            0,
        )?;
        let mut r = Reader::new(&resp.params);
        Ok(Zeroizing::new(r.tpm2b()?.to_vec())) // certInfo
    }
}
