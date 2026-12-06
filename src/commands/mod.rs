//! Typed TPM command wrappers.
//!
//! Each command is a method on [`Tpm`](crate::Tpm), grouped into submodules by
//! area: [`misc`] (startup, randomness, capability), [`pcr`] (PCR read/extend),
//! [`session`] (start/flush authorization sessions), [`object`] (the
//! create / load / unseal object lifecycle, `ReadPublic`, `ObjectChangeAuth`,
//! `LoadExternal`), [`context`] (context save/load, persistence via
//! `EvictControl`), [`hierarchy`] (`HierarchyChangeAuth`, `Clear`), [`nv`]
//! (NV index storage), [`sign`] (signing, verification, hashing, HMAC and
//! sequences), [`crypto_ops`] (ECDH, RSA and symmetric encryption) and
//! [`attest`] (quotes and certifications). The methods marshal the parameter
//! area, call [`Tpm::run`](crate::Tpm), and unmarshal the reply into the
//! result types defined here (or next to the command, for the newer areas).

use crate::error::Result;
use crate::types::handles::Handle;
use crate::types::signature::Ticket;
use crate::types::structures::{Buffer, Public};

pub mod attest;
pub mod context;
pub mod crypto_ops;
pub mod hierarchy;
pub mod misc;
pub mod nv;
pub mod object;
pub mod pcr;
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
pub struct PcrReadResult {
    /// The PCR update counter at read time.
    pub update_counter: u32,
    /// The banks/PCRs the TPM actually read back.
    pub selection: crate::types::structures::PcrSelectionList,
    /// The digest values, positionally matching `selection`.
    pub values: alloc::vec::Vec<Buffer>,
}
