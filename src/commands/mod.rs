//! Typed TPM command wrappers.
//!
//! Each command is a method on [`Tpm`](crate::Tpm), grouped into submodules by
//! area: [`misc`] (startup, randomness, capability), [`pcr`] (PCR read/extend),
//! [`session`] (start/flush authorization sessions), [`object`] (the
//! create / load / unseal object lifecycle, `ReadPublic`, `ObjectChangeAuth`,
//! `LoadExternal`), [`context`] (context save/load, persistence via
//! `EvictControl`), [`hierarchy`] (hierarchy auth, policy, enables, seeds
//! and `Clear`), [`admin`] (`PP_Commands`, `SetAlgorithmSet`),
//! [`dictionary_attack`] (lockout reset and parameters), [`nv`] (NV index
//! storage), [`policy`] (policy assertions on policy and trial sessions),
//! [`sign`] (signing, verification, hashing, HMAC and sequences),
//! [`crypto_ops`] (ECDH, two-phase key exchange, the ECDAA commit, RSA and
//! symmetric encryption), [`attest`] (quotes, certifications, `CertifyX509`
//! and the audit-digest reports), [`audit`] (command audit
//! and its host-side tracker), [`credential`] (`MakeCredential` /
//! `ActivateCredential`) and [`duplication`] (`Duplicate`, `Rewrap`,
//! `Import`). The methods marshal the parameter
//! area, call [`Tpm::run`](crate::Tpm), and unmarshal the reply into the
//! result types defined here (or next to the command, for the newer areas).

use crate::error::Result;
use crate::types::handles::Handle;
use crate::types::signature::Ticket;
use crate::types::structures::{Buffer, Public};

pub mod admin;
pub mod attest;
pub mod audit;
pub mod context;
pub mod credential;
pub mod crypto_ops;
pub mod dictionary_attack;
pub mod duplication;
pub mod hierarchy;
pub mod misc;
pub mod nv;
pub mod object;
pub mod pcr;
pub mod policy;
pub mod session;
pub mod sign;

/// The outcome of `TPM2_CreatePrimary`: the loaded primary's transient handle,
/// its Name, and the public area (kept verbatim for callers that want it).
///
/// [`public_area`](Self::public_area) parses the public area.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct CreatePrimaryResult {
    /// Transient handle of the loaded primary object.
    pub handle: Handle,
    /// The object's Name (`nameAlg || H(public)`), needed to authorize it with
    /// an HMAC session.
    pub name: Buffer,
    /// The `TPMT_PUBLIC` bytes (inner, unprefixed) the TPM returned.
    pub public: Buffer,
    /// `TPM2B_CREATION_DATA` contents (a marshalled `TPMS_CREATION_DATA`):
    /// the environment the object was created in.
    pub creation_data: Buffer,
    /// `creationHash`: the object's `nameAlg` digest of `creation_data`.
    pub creation_hash: Buffer,
    /// The `TPMT_TK_CREATION` ticket that, with `creation_hash`, lets
    /// [`Tpm::certify_creation`](crate::Tpm::certify_creation) attest the
    /// object's creation.
    pub creation_ticket: Ticket,
}

/// The outcome of `TPM2_Create`: the wrapped private blob and matching public
/// area, the pair you re-`Load` under the same parent.
///
/// [`public_area`](Self::public_area) parses the public area.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct CreateResult {
    /// `TPM2B_PRIVATE` inner bytes — the parent-encrypted sensitive blob.
    pub private: Buffer,
    /// `TPM2B_PUBLIC` inner bytes — the object's public area.
    pub public: Buffer,
    /// `TPM2B_CREATION_DATA` contents (a marshalled `TPMS_CREATION_DATA`):
    /// the environment the object was created in.
    pub creation_data: Buffer,
    /// `creationHash`: the object's `nameAlg` digest of `creation_data`.
    pub creation_hash: Buffer,
    /// The `TPMT_TK_CREATION` ticket that, with `creation_hash`, lets
    /// [`Tpm::certify_creation`](crate::Tpm::certify_creation) attest the
    /// object's creation.
    pub creation_ticket: Ticket,
}

/// The outcome of `TPM2_Load` and `TPM2_LoadExternal`: the loaded object's
/// transient handle and Name.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct LoadResult {
    /// Transient handle of the loaded object.
    pub handle: Handle,
    /// The object's Name.
    pub name: Buffer,
}

/// The outcome of `TPM2_CreateLoaded`: the loaded object's handle and Name,
/// plus the private/public pair to re-`Load` it later (for an ordinary
/// object) under the same parent.
///
/// [`public_area`](Self::public_area) parses the public area.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct CreateLoadedResult {
    /// Transient handle of the loaded object.
    pub handle: Handle,
    /// `TPM2B_PRIVATE` inner bytes: the parent-wrapped sensitive area (empty
    /// for a primary object, which cannot be re-loaded).
    pub private: Buffer,
    /// `TPM2B_PUBLIC` inner bytes: the object's public area, verbatim.
    pub public: Buffer,
    /// The object's Name.
    pub name: Buffer,
}

/// The outcome of `TPM2_ReadPublic`.
///
/// Without an authorization session the response is not integrity-protected,
/// so treat it as a claim. [`Public::name_from_bytes`] lets you check that
/// `name` really is the hash of `public`, and comparing `name` with a Name
/// you already trust pins the object.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct ReadPublicResult {
    /// `TPM2B_PUBLIC` inner bytes: the object's public area, verbatim.
    pub public: Buffer,
    /// The object's Name.
    pub name: Buffer,
    /// The object's Qualified Name (Part 1, §16), which chains its ancestors'
    /// Names.
    pub qualified_name: Buffer,
}

macro_rules! public_area_accessor {
    ($($t:ty),*) => {$(
        impl $t {
            /// Parses [`public`](Self::public) into a [`Public`]. The bytes
            /// are kept verbatim because the Name is their hash.
            ///
            /// Fails with [`Error::Malformed`](crate::Error::Malformed) if the
            /// TPM returned a structure this crate does not model.
            pub fn public_area(&self) -> Result<Public> {
                Public::from_bytes(self.public.as_slice())
            }
        }
    )*};
}

public_area_accessor!(
    CreatePrimaryResult,
    CreateResult,
    CreateLoadedResult,
    ReadPublicResult
);

/// The outcome of `TPM2_PCR_Read`.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct PcrReadResult {
    /// The PCR update counter at read time.
    pub update_counter: u32,
    /// The banks/PCRs the TPM actually read back.
    pub selection: crate::types::structures::PcrSelectionList,
    /// The digest values, positionally matching `selection`.
    pub values: alloc::vec::Vec<Buffer>,
}

// ---------------------------------------------------------------------------
// Credential activation and duplication results.
// ---------------------------------------------------------------------------

/// The outcome of `TPM2_MakeCredential` (Part 3, §12.6), or of the host-side
/// [`make_credential_with_rng`](crate::credential::make_credential_with_rng): the two inputs of
/// [`Tpm::activate_credential`](crate::Tpm::activate_credential).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct MakeCredentialResult {
    /// `TPM2B_ID_OBJECT` contents: `TPM2B_DIGEST(integrityHMAC) ||
    /// encIdentity`.
    pub credential_blob: Buffer,
    /// `TPM2B_ENCRYPTED_SECRET` contents: the seed, encrypted to the
    /// protecting key.
    pub secret: Buffer,
}

impl MakeCredentialResult {
    /// Wraps a `credentialBlob` / `secret` pair received from elsewhere (for
    /// example a remote credential issuer).
    pub fn new(credential_blob: Buffer, secret: Buffer) -> Self {
        MakeCredentialResult {
            credential_blob,
            secret,
        }
    }
}

/// The outcome of `TPM2_Duplicate` (Part 3, §13.1).
///
/// [`to_import_blob`](Self::to_import_blob) turns it into the input of
/// [`Tpm::import`](crate::Tpm::import) under the new parent.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct DuplicateResult {
    /// `TPM2B_DATA` contents (`encryptionKeyOut`): the inner-wrapper key the
    /// TPM generated, or empty if the caller supplied one (or there is no
    /// inner wrapper). Secret.
    pub encryption_key_out: Buffer,
    /// `TPM2B_PRIVATE` contents (`duplicate`).
    pub duplicate: Buffer,
    /// `TPM2B_ENCRYPTED_SECRET` contents (`outSymSeed`): the outer-wrapper
    /// seed encrypted to the new parent, or empty for `TPM_RH_NULL`.
    pub out_sym_seed: Buffer,
}

impl DuplicateResult {
    /// The [`ImportBlob`](crate::credential::ImportBlob) for the duplicated
    /// object, whose public area is `public`. `encryption_key` is the inner
    /// key: the one passed to `TPM2_Duplicate`, or `None` to use
    /// [`encryption_key_out`](Self::encryption_key_out). `symmetric_alg` is
    /// the inner cipher that was requested.
    pub fn to_import_blob(
        &self,
        public: Public,
        encryption_key: Option<&[u8]>,
        symmetric_alg: crate::types::structures::SymDefObject,
    ) -> crate::credential::ImportBlob {
        let encryption_key = match encryption_key {
            Some(k) => Buffer::from(k),
            None => self.encryption_key_out.clone(),
        };
        crate::credential::ImportBlob {
            public,
            duplicate: self.duplicate.clone(),
            in_sym_seed: self.out_sym_seed.clone(),
            encryption_key,
            symmetric_alg,
        }
    }
}

impl Drop for DuplicateResult {
    fn drop(&mut self) {
        purecrypto::zeroize::Zeroize::zeroize(&mut self.encryption_key_out.0);
    }
}

/// The outcome of `TPM2_Rewrap` (Part 3, §13.2): the object re-wrapped to
/// the new parent.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct RewrapResult {
    /// `TPM2B_PRIVATE` contents (`outDuplicate`).
    pub duplicate: Buffer,
    /// `TPM2B_ENCRYPTED_SECRET` contents (`outSymSeed`).
    pub out_sym_seed: Buffer,
}
