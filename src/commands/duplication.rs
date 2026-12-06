//! Duplication (Part 3, §13): `TPM2_Duplicate`, `TPM2_Rewrap` and
//! `TPM2_Import`.
//!
//! Duplication moves an object (one without `fixedTPM` / `fixedParent`) from
//! one parent to another, possibly on another TPM. `Duplicate` wraps it to
//! the new parent, `Rewrap` moves an already-wrapped object from one parent
//! to another without exposing it, and `Import` turns a wrapped object into
//! a private blob that [`load`](crate::Tpm::load) accepts under the new
//! parent. A host can also build the wrapped object itself (importing an
//! externally generated key): see [`crate::credential::create_import_blob_with_rng`].

use alloc::vec::Vec;

use crate::commands::{DuplicateResult, RewrapResult};
use crate::credential::ImportBlob;
use crate::error::{Error, Result};
use crate::marshal::{Marshal, Reader, marshal_tpm2b};
use crate::tpm::{Auth, Tpm};
use crate::transport::Transport;
use crate::types::constants::cc_credential;
use crate::types::handles::Handle;
use crate::types::structures::{Buffer, SymDefObject};

impl<T: Transport> Tpm<T> {
    /// `TPM2_Import` (Part 3, §13.3): unwrap `blob` under the loaded storage
    /// parent `parent` and re-wrap it as an ordinary child of that parent.
    ///
    /// Returns the `TPM2B_PRIVATE` to pass to [`load`](Tpm::load) together
    /// with the object's public area (`blob.public`, marshalled with
    /// [`Public::wrap_2b`](crate::types::Public::wrap_2b) or
    /// [`to_bytes`](crate::marshal::Marshal::to_bytes)). `auth` authorizes
    /// `parent` in the USER role. As `encryptionKey` is the first parameter,
    /// a session with `decrypt` set hides the inner-wrapper key on the bus.
    pub fn import(
        &mut self,
        parent: Handle,
        parent_name: &[u8],
        blob: &ImportBlob,
        auth: &mut Auth<'_>,
    ) -> Result<Buffer> {
        let mut p = Vec::new();
        marshal_tpm2b(blob.encryption_key.as_slice(), &mut p)?; // encryptionKey
        blob.public.wrap_2b(&mut p); // objectPublic
        marshal_tpm2b(blob.duplicate.as_slice(), &mut p)?; // duplicate
        marshal_tpm2b(blob.in_sym_seed.as_slice(), &mut p)?; // inSymSeed
        blob.symmetric_alg.marshal(&mut p); // symmetricAlg
        let resp = self.run(
            cc_credential::IMPORT,
            &[parent],
            &[parent_name],
            &p,
            auth,
            0,
        );
        purecrypto::zeroize::Zeroize::zeroize(&mut p);
        let resp = resp?;
        let mut r = Reader::new(&resp.params);
        Ok(Buffer(r.tpm2b()?.to_vec())) // outPrivate
    }

    /// `TPM2_Duplicate` (Part 3, §13.1): wrap the loaded object `object` to
    /// the loaded storage key `new_parent` (or to
    /// [`rh::NULL`](crate::types::constants::rh::NULL) for no outer
    /// wrapper).
    ///
    /// * `encryption_key_in`: the inner-wrapper key, or empty to have the
    ///   TPM generate one (returned in
    ///   [`DuplicateResult::encryption_key_out`]) when `symmetric_alg` is not
    ///   null.
    /// * `symmetric_alg`: the inner-wrapper cipher, or
    ///   [`SymDefObject::null`] for no inner wrapper.
    ///
    /// `auth` authorizes `object` in the **DUP** role, which is always a
    /// policy session whose digest includes
    /// `PolicyCommandCode(TPM_CC_Duplicate)` (normally via
    /// `PolicyDuplicationSelect`) and which matches the object's
    /// `authPolicy`. `new_parent` needs no authorization.
    #[allow(clippy::too_many_arguments)]
    pub fn duplicate(
        &mut self,
        object: Handle,
        object_name: &[u8],
        new_parent: Handle,
        new_parent_name: &[u8],
        encryption_key_in: &[u8],
        symmetric_alg: &SymDefObject,
        auth: &mut Auth<'_>,
    ) -> Result<DuplicateResult> {
        let mut p = Vec::new();
        marshal_tpm2b(encryption_key_in, &mut p)
            .map_err(|_| Error::Usage("encryption key too long"))?; // encryptionKeyIn
        symmetric_alg.marshal(&mut p); // symmetricAlg
        let resp = self.run(
            cc_credential::DUPLICATE,
            &[object, new_parent],
            &[object_name, new_parent_name],
            &p,
            auth,
            0,
        );
        purecrypto::zeroize::Zeroize::zeroize(&mut p);
        let resp = resp?;
        let mut r = Reader::new(&resp.params);
        let encryption_key_out = Buffer(r.tpm2b()?.to_vec()); // encryptionKeyOut
        let duplicate = Buffer(r.tpm2b()?.to_vec()); // duplicate
        let out_sym_seed = Buffer(r.tpm2b()?.to_vec()); // outSymSeed
        Ok(DuplicateResult {
            encryption_key_out,
            duplicate,
            out_sym_seed,
        })
    }

    /// `TPM2_Rewrap` (Part 3, §13.2): move a duplicated object from the outer
    /// wrapper of `old_parent` to that of `new_parent`, without exposing it.
    ///
    /// `in_duplicate` / `in_sym_seed` are the object's current `duplicate`
    /// and `inSymSeed` (wrapped to `old_parent`) and `name` is its Name.
    /// `old_parent` must be a loaded storage key (authorized by `auth` in the
    /// USER role); `new_parent` may be a public-only loaded key, or
    /// [`rh::NULL`](crate::types::constants::rh::NULL) to strip the outer
    /// wrapper. An object with an inner wrapper keeps it.
    #[allow(clippy::too_many_arguments)]
    pub fn rewrap(
        &mut self,
        old_parent: Handle,
        old_parent_name: &[u8],
        new_parent: Handle,
        new_parent_name: &[u8],
        in_duplicate: &Buffer,
        name: &[u8],
        in_sym_seed: &Buffer,
        auth: &mut Auth<'_>,
    ) -> Result<RewrapResult> {
        let mut p = Vec::new();
        in_duplicate.marshal(&mut p); // inDuplicate
        marshal_tpm2b(name, &mut p).map_err(|_| Error::Usage("Name too long"))?; // name
        in_sym_seed.marshal(&mut p); // inSymSeed
        let resp = self.run(
            cc_credential::REWRAP,
            &[old_parent, new_parent],
            &[old_parent_name, new_parent_name],
            &p,
            auth,
            0,
        )?;
        let mut r = Reader::new(&resp.params);
        let duplicate = Buffer(r.tpm2b()?.to_vec()); // outDuplicate
        let out_sym_seed = Buffer(r.tpm2b()?.to_vec()); // outSymSeed
        Ok(RewrapResult {
            duplicate,
            out_sym_seed,
        })
    }
}
