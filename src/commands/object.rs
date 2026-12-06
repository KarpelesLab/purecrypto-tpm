//! The object lifecycle (Part 3, §12): create a primary, create a child, load
//! it, unseal it, plus `CreateLoaded`, `ReadPublic`, `ObjectChangeAuth` and
//! `LoadExternal`.
//!
//! Together these implement the canonical **sealing** flow: create a restricted
//! storage parent under a hierarchy, `Create` a sealed-data object under that
//! parent, `Load` it back, then `Unseal` to recover the secret — each step
//! authorized by a password or HMAC session.

use alloc::vec::Vec;

use crate::command::Command;
use crate::commands::{
    CreateLoadedResult, CreatePrimaryResult, CreateResult, LoadResult, ReadPublicResult,
};
use crate::error::{Error, Result};
use crate::marshal::{Marshal, Reader, marshal_tpm2b};
use crate::session::permanent_name;
use crate::tpm::{Auth, Tpm};
use crate::transport::Transport;
use crate::types::constants::{cc, st};
use crate::types::handles::Handle;
use crate::types::signature::Ticket;
use crate::types::structures::{Buffer, PcrSelectionList, Public, SensitiveCreate, Template};

impl<T: Transport> Tpm<T> {
    /// `TPM2_CreatePrimary` — create and load a primary object directly under
    /// `hierarchy` (e.g. [`rh::OWNER`](crate::types::constants::rh::OWNER) or
    /// [`rh::NULL`](crate::types::constants::rh::NULL)).
    ///
    /// `sensitive` carries the new object's auth value (and, for sealed data,
    /// the data to seal); `public` is the object template. `auth` authorizes
    /// the hierarchy.
    pub fn create_primary(
        &mut self,
        hierarchy: Handle,
        sensitive: &SensitiveCreate,
        public: &Public,
        auth: &mut Auth<'_>,
    ) -> Result<CreatePrimaryResult> {
        let p = create_params(sensitive, public);
        let name = permanent_name(hierarchy);
        let resp = self.run(cc::CREATE_PRIMARY, &[hierarchy], &[&name], &p, auth, 1)?;

        let handle = resp.handles[0];
        let mut r = Reader::new(&resp.params);
        let out_public = Buffer(r.tpm2b()?.to_vec()); // outPublic
        let creation_data = Buffer(r.tpm2b()?.to_vec()); // creationData
        let creation_hash = Buffer(r.tpm2b()?.to_vec()); // creationHash
        let creation_ticket = Ticket::unmarshal_tagged(&mut r, st::CREATION)?; // creationTicket
        let obj_name = Buffer(r.tpm2b()?.to_vec()); // name

        Ok(CreatePrimaryResult {
            handle,
            name: obj_name,
            public: out_public,
            creation_data,
            creation_hash,
            creation_ticket,
        })
    }

    /// `TPM2_Create` — create a child object under loaded parent `parent`
    /// (authorized via `auth` with the parent's Name `parent_name`).
    ///
    /// Returns the wrapped private blob and public area to feed to
    /// [`load`](Tpm::load), plus the creation data, hash and ticket that
    /// [`certify_creation`](Tpm::certify_creation) consumes. Nothing is
    /// recorded about the creation environment: `outsideInfo` and
    /// `creationPCR` are sent empty.
    pub fn create(
        &mut self,
        parent: Handle,
        parent_name: &[u8],
        sensitive: &SensitiveCreate,
        public: &Public,
        auth: &mut Auth<'_>,
    ) -> Result<CreateResult> {
        let p = create_params(sensitive, public);
        let resp = self.run(cc::CREATE, &[parent], &[parent_name], &p, auth, 0)?;

        let mut r = Reader::new(&resp.params);
        let private = Buffer(r.tpm2b()?.to_vec()); // outPrivate
        let public = Buffer(r.tpm2b()?.to_vec()); // outPublic
        let creation_data = Buffer(r.tpm2b()?.to_vec()); // creationData
        let creation_hash = Buffer(r.tpm2b()?.to_vec()); // creationHash
        let creation_ticket = Ticket::unmarshal_tagged(&mut r, st::CREATION)?; // creationTicket
        Ok(CreateResult {
            private,
            public,
            creation_data,
            creation_hash,
            creation_ticket,
        })
    }

    /// `TPM2_Load` — load a child object created by [`create`](Tpm::create)
    /// back under its parent, returning its transient handle and Name.
    ///
    /// `in_private` / `in_public` are the [`CreateResult`] buffers; `auth`
    /// authorizes the parent.
    pub fn load(
        &mut self,
        parent: Handle,
        parent_name: &[u8],
        in_private: &Buffer,
        in_public: &Buffer,
        auth: &mut Auth<'_>,
    ) -> Result<LoadResult> {
        let mut p = Vec::new();
        in_private.marshal(&mut p); // TPM2B_PRIVATE
        in_public.marshal(&mut p); // TPM2B_PUBLIC
        let resp = self.run(cc::LOAD, &[parent], &[parent_name], &p, auth, 1)?;

        let handle = resp.handles[0];
        let mut r = Reader::new(&resp.params);
        let name = Buffer(r.tpm2b()?.to_vec());
        Ok(LoadResult { handle, name })
    }

    /// `TPM2_Unseal` — recover the sensitive data of a loaded sealed object
    /// `item` (authorized via `auth` with the item's Name `item_name`).
    pub fn unseal(
        &mut self,
        item: Handle,
        item_name: &[u8],
        auth: &mut Auth<'_>,
    ) -> Result<Vec<u8>> {
        let resp = self.run_command(&Command::unseal(item, item_name), auth, 0)?;
        let mut r = Reader::new(&resp.params);
        Ok(r.tpm2b()?.to_vec())
    }

    /// `TPM2_ReadPublic` (Part 3, §12.4): read the public area, Name and
    /// Qualified Name of a loaded or persistent object. Needs no
    /// authorization.
    ///
    /// This is how you learn the Name of an object you did not just create
    /// (e.g. a persistent SRK) before authorizing it with an HMAC session.
    /// The unauthenticated response should be checked against a trusted Name
    /// where that matters (see [`ReadPublicResult`]).
    pub fn read_public(&mut self, object: Handle) -> Result<ReadPublicResult> {
        let resp = self.run(cc::READ_PUBLIC, &[object], &[], &[], &mut Auth::None, 0)?;
        let mut r = Reader::new(&resp.params);
        let public = Buffer(r.tpm2b()?.to_vec()); // outPublic
        let name = Buffer(r.tpm2b()?.to_vec()); // name
        let qualified_name = Buffer(r.tpm2b()?.to_vec()); // qualifiedName
        Ok(ReadPublicResult {
            public,
            name,
            qualified_name,
        })
    }

    /// `TPM2_CreateLoaded` (Part 3, §12.9): create an object and load it in
    /// one step.
    ///
    /// `parent` may be a hierarchy (making a primary object, with
    /// `parent_name` the hierarchy's [`permanent_name`]), a storage parent
    /// (an ordinary object), or a derivation parent (a derived object, with a
    /// [`Template::derived`] template). `auth` authorizes the parent.
    ///
    /// Build `template` from a [`Public`] with `Template::from(&public)`.
    pub fn create_loaded(
        &mut self,
        parent: Handle,
        parent_name: &[u8],
        sensitive: &SensitiveCreate,
        template: &Template,
        auth: &mut Auth<'_>,
    ) -> Result<CreateLoadedResult> {
        let mut p = Vec::new();
        sensitive.wrap_2b(&mut p); // TPM2B_SENSITIVE_CREATE
        template.marshal(&mut p); // TPM2B_TEMPLATE
        let resp = self.run(cc::CREATE_LOADED, &[parent], &[parent_name], &p, auth, 1)?;

        let handle = resp.handles[0];
        let mut r = Reader::new(&resp.params);
        let private = Buffer(r.tpm2b()?.to_vec()); // outPrivate
        let public = Buffer(r.tpm2b()?.to_vec()); // outPublic
        let name = Buffer(r.tpm2b()?.to_vec()); // name
        Ok(CreateLoadedResult {
            handle,
            private,
            public,
            name,
        })
    }

    /// `TPM2_ObjectChangeAuth` (Part 3, §12.8): re-wrap loaded object
    /// `object` under its parent `parent` with the new auth value `new_auth`.
    ///
    /// The loaded copy keeps its old auth. The returned `TPM2B_PRIVATE` must
    /// be [`load`](Tpm::load)ed (with the object's unchanged public area) to
    /// use the new one, and the old private blob should be discarded. `auth`
    /// authorizes `object` in the ADMIN role, which with `adminWithPolicy`
    /// clear means its current auth value. `parent` needs no authorization.
    ///
    /// `new_auth` may be at most the size of the object's `nameAlg` digest.
    pub fn object_change_auth(
        &mut self,
        object: Handle,
        object_name: &[u8],
        parent: Handle,
        parent_name: &[u8],
        new_auth: &[u8],
        auth: &mut Auth<'_>,
    ) -> Result<Buffer> {
        let mut p = Vec::new();
        marshal_tpm2b(new_auth, &mut p).map_err(|_| Error::Usage("new auth value too long"))?;
        let resp = self.run(
            cc::OBJECT_CHANGE_AUTH,
            &[object, parent],
            &[object_name, parent_name],
            &p,
            auth,
            0,
        )?;
        let mut r = Reader::new(&resp.params);
        Ok(Buffer(r.tpm2b()?.to_vec())) // outPrivate
    }

    /// `TPM2_LoadExternal` (Part 3, §12.3) of a public area only: load
    /// `public` into `hierarchy` (normally
    /// [`rh::NULL`](crate::types::constants::rh::NULL)) so it can verify
    /// signatures, act as an encryption target, or be named in a policy.
    /// Needs no authorization.
    ///
    /// The public area is re-marshalled from `public`. A [`Public`] parsed
    /// from TPM output reproduces the original bytes, so the Name is
    /// preserved.
    pub fn load_external(&mut self, public: &Public, hierarchy: Handle) -> Result<LoadResult> {
        let mut p = Vec::new();
        marshal_tpm2b(&[], &mut p)?; // inPrivate: empty TPM2B_SENSITIVE
        public.wrap_2b(&mut p); // inPublic
        hierarchy.marshal(&mut p); // hierarchy
        let resp = self.run(cc::LOAD_EXTERNAL, &[], &[], &p, &mut Auth::None, 1)?;

        let handle = resp.handles[0];
        let mut r = Reader::new(&resp.params);
        let name = Buffer(r.tpm2b()?.to_vec());
        Ok(LoadResult { handle, name })
    }
}

/// The shared parameter prefix of `Create`/`CreatePrimary`:
/// `inSensitive || inPublic || outsideInfo(empty) || creationPCR(empty)`.
fn create_params(sensitive: &SensitiveCreate, public: &Public) -> Vec<u8> {
    let mut p = Vec::new();
    sensitive.wrap_2b(&mut p); // TPM2B_SENSITIVE_CREATE
    public.wrap_2b(&mut p); // TPM2B_PUBLIC
    marshal_tpm2b(&[], &mut p).ok(); // outsideInfo: empty TPM2B_DATA
    PcrSelectionList::default().marshal(&mut p); // creationPCR: count 0
    p
}
