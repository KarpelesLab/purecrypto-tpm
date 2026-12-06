//! Commands as values: a command's code, handles, handle Names and
//! parameter bytes, so its `cpHash` (and `nameHash`) can be computed ahead
//! of time, on the host, without sending it.
//!
//! `TPM2_PolicyCpHash` (Part 3, §23.13) and the `cpHashA` of
//! `TPM2_PolicySigned` / `TPM2_PolicySecret` / `TPM2_PolicyTicket` limit a
//! policy session to one exact command, identified by its *command
//! parameter hash* (Part 1, §16.7 and §18.7):
//!
//! ```text
//! cpHash   = H(commandCode || Name(handle1) || … || parameters)
//! nameHash = H(Name(handle1) || Name(handle2) || …)
//! ```
//!
//! taken with the policy session's hash algorithm. `TPM2_PolicyNameHash`
//! (Part 3, §23.14) uses `nameHash` to limit the session to the command's
//! handles but not its parameters.
//!
//! A [`Command`] holds exactly what goes into these hashes. The typed
//! constructors ([`Command::unseal`], [`Command::nv_write`],
//! [`Command::duplicate`], [`Command::sign`], …) marshal the parameter area
//! with the same code the corresponding [`Tpm`](crate::Tpm) method sends, so
//! the host-side hash is the one the TPM computes when the command is later
//! run; [`Command::new`] builds any other command by hand.
//!
//! ```
//! use purecrypto_tpm::command::Command;
//! use purecrypto_tpm::policy::PolicyBuilder;
//! use purecrypto_tpm::types::constants::{Alg, cc};
//! use purecrypto_tpm::types::handles::Handle;
//!
//! // Only TPM2_Unseal of the object Named `name` may be authorized.
//! let name = [0x00, 0x0B, 0x5A, 0x5A /* … the object's Name … */];
//! let cp = Command::unseal(Handle(0x8000_0001), &name).cp_hash(Alg::SHA256)?;
//! let approved = PolicyBuilder::new(Alg::SHA256)?
//!     .command_code(cc::UNSEAL)
//!     .cp_hash(&cp)
//!     .into_digest();
//! assert_eq!(approved.len(), 32);
//! # Ok::<(), purecrypto_tpm::Error>(())
//! ```
//!
//! # Things to keep in mind
//!
//! * **Names, not handles.** Only the handles' *Names* enter the hash, so a
//!   binding survives reloading an object at another handle. An NV index's
//!   Name changes when it is first written (and when it is locked): hash an
//!   `NV_Write` with the [`NvIndex`] in the state it will have *when the
//!   command runs*.
//! * **No self-reference.** An entity's Name covers its `authPolicy`, so
//!   the entity's own policy cannot contain a `cpHash` or `nameHash` of a
//!   command naming it. Put the binding in a policy approved later, through
//!   `TPM2_PolicyAuthorize` / `TPM2_PolicyAuthorizeNV`, or in the `cpHashA`
//!   of a signed (or secret-proved) authorization, which is not part of the
//!   policy digest.
//! * **Parameter encryption.** The TPM hashes the parameter area as it
//!   arrives, so with a `decrypt` session the first parameter is ciphertext
//!   under fresh nonces, and no precomputed `cpHash` can match. Do not use
//!   a `decrypt` session for a command authorized through a `cpHash`
//!   binding (a `nameHash` is unaffected; an `encrypt`-only session is
//!   fine).
//! * **Chunking.** [`Tpm::nv_write`](crate::Tpm::nv_write) and
//!   [`Tpm::nv_read`](crate::Tpm::nv_read) split transfers larger than
//!   `TPM_PT_NV_BUFFER_MAX`; a `cpHash` of [`Command::nv_write`] /
//!   [`Command::nv_read`] describes a single command, so it only matches a
//!   transfer that fits in one.

use alloc::vec::Vec;
use core::fmt;

use purecrypto::zeroize::Zeroizing;

use crate::commands::nv::NvAuthHandle;
use crate::crypto;
use crate::error::{Error, Result};
use crate::marshal::{Marshal, marshal_tpm2b};
use crate::types::constants::{Alg, cc};
use crate::types::handles::Handle;
use crate::types::nv::NvIndex;
use crate::types::signature::{SigScheme, Ticket};
use crate::types::structures::{Buffer, SymDefObject};

/// One TPM command: its code, its handle area with the Name of each handle,
/// and its marshalled parameter area (in the clear).
///
/// See the [module docs](self). The parameter bytes may be secret (NV data,
/// an inner-wrapper key) and are wiped when the `Command` is dropped; the
/// `Debug` output shows only their length.
pub struct Command {
    code: u32,
    handles: Vec<Handle>,
    names: Vec<Buffer>,
    params: Zeroizing<Vec<u8>>,
}

impl Clone for Command {
    fn clone(&self) -> Self {
        Command {
            code: self.code,
            handles: self.handles.clone(),
            names: self.names.clone(),
            params: Zeroizing::new(self.params.to_vec()),
        }
    }
}

impl PartialEq for Command {
    fn eq(&self, other: &Self) -> bool {
        self.code == other.code
            && self.handles == other.handles
            && self.names == other.names
            && self.params.as_slice() == other.params.as_slice()
    }
}

impl Eq for Command {}

impl fmt::Debug for Command {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Command")
            .field("code", &format_args!("{:#010x}", self.code))
            .field("handles", &self.handles)
            .field("names", &self.names)
            .field("params_len", &self.params.len())
            .finish()
    }
}

impl Command {
    /// A command with code `code` (a `TPM_CC`), no handles and an empty
    /// parameter area; add them with [`with_handle`](Self::with_handle) and
    /// [`with_params`](Self::with_params).
    pub fn new(code: u32) -> Self {
        Command {
            code,
            handles: Vec::new(),
            names: Vec::new(),
            params: Zeroizing::new(Vec::new()),
        }
    }

    /// Appends a handle to the handle area, with its Name (the object's or
    /// NV index's Name, or
    /// [`permanent_name`](crate::session::permanent_name) for a permanent,
    /// PCR or session handle). Handles go in the order of the command's
    /// handle area (Part 3).
    pub fn with_handle(mut self, handle: Handle, name: &[u8]) -> Self {
        self.handles.push(handle);
        self.names.push(Buffer::from(name));
        self
    }

    /// Sets the marshalled parameter area: the command's parameters in
    /// order, unencrypted.
    pub fn with_params(mut self, params: &[u8]) -> Self {
        self.params = Zeroizing::new(params.to_vec());
        self
    }

    /// Sets the parameter area from an owned buffer.
    fn params_vec(mut self, params: Vec<u8>) -> Self {
        self.params = Zeroizing::new(params);
        self
    }

    /// The command code.
    pub fn code(&self) -> u32 {
        self.code
    }

    /// The handle area.
    pub fn handles(&self) -> &[Handle] {
        &self.handles
    }

    /// The Name of each handle, positionally.
    pub fn names(&self) -> &[Buffer] {
        &self.names
    }

    /// The marshalled parameter area, in the clear.
    pub fn params(&self) -> &[u8] {
        &self.params
    }

    /// The Names as slices, for [`Tpm::run`](crate::Tpm).
    pub(crate) fn name_slices(&self) -> Vec<&[u8]> {
        self.names.iter().map(Buffer::as_slice).collect()
    }

    /// `cpHash = H_alg(commandCode || Name(handle1) || … || parameters)`
    /// (Part 1, §18.7): the value for
    /// [`PolicyBuilder::cp_hash`](crate::policy::PolicyBuilder::cp_hash) /
    /// [`Tpm::policy_cp_hash`](crate::Tpm::policy_cp_hash) or the `cpHashA`
    /// of a signed authorization. `alg` is the policy session's hash.
    pub fn cp_hash(&self, alg: Alg) -> Result<Vec<u8>> {
        cp_hash(alg, self.code, &self.name_slices(), &self.params)
    }

    /// `nameHash = H_alg(Name(handle1) || Name(handle2) || …)` (Part 3,
    /// §23.14) of this command's handles; see
    /// [`policy::name_hash`](crate::policy::name_hash).
    pub fn name_hash(&self, alg: Alg) -> Result<Vec<u8>> {
        crate::policy::name_hash(alg, &self.name_slices())
    }

    /// `TPM2_Unseal(itemHandle)` (Part 3, §12.7), as sent by
    /// [`Tpm::unseal`](crate::Tpm::unseal). No parameters.
    pub fn unseal(item: Handle, item_name: &[u8]) -> Self {
        Command::new(cc::UNSEAL).with_handle(item, item_name)
    }

    /// An NV command whose handle area is `authHandle, nvIndex`, with the
    /// current Names of both.
    pub(crate) fn nv(
        code: u32,
        auth_handle: NvAuthHandle,
        index: &NvIndex,
        params: Vec<u8>,
    ) -> Self {
        let ah = auth_handle.handle(index);
        Command::new(code)
            .with_handle(ah, &auth_handle.name(index))
            .with_handle(index.handle(), index.name())
            .params_vec(params)
    }

    /// `TPM2_NV_Write(authHandle, nvIndex, data, offset)` (Part 3, §31.7),
    /// one command as sent by [`Tpm::nv_write`](crate::Tpm::nv_write) (which
    /// sends exactly this when `data` fits one `TPM_PT_NV_BUFFER_MAX`
    /// chunk). The Names are `index`'s current ones; see the
    /// [module docs](self) about the `WRITTEN` attribute.
    pub fn nv_write(
        auth_handle: NvAuthHandle,
        index: &NvIndex,
        data: &[u8],
        offset: u16,
    ) -> Result<Self> {
        if offset as usize + data.len() > u16::MAX as usize {
            return Err(Error::Usage("NV write extends past 65535 bytes"));
        }
        let mut p = Vec::with_capacity(data.len() + 4);
        marshal_tpm2b(data, &mut p)?; // data
        offset.marshal(&mut p); // offset
        Ok(Command::nv(cc::NV_WRITE, auth_handle, index, p))
    }

    /// `TPM2_NV_Read(authHandle, nvIndex, size, offset)` (Part 3, §31.13),
    /// one command as sent by [`Tpm::nv_read`](crate::Tpm::nv_read).
    pub fn nv_read(auth_handle: NvAuthHandle, index: &NvIndex, size: u16, offset: u16) -> Self {
        let mut p = Vec::with_capacity(4);
        size.marshal(&mut p); // size
        offset.marshal(&mut p); // offset
        Command::nv(cc::NV_READ, auth_handle, index, p)
    }

    /// `TPM2_NV_Increment(authHandle, nvIndex)` (Part 3, §31.8), as sent by
    /// [`Tpm::nv_increment`](crate::Tpm::nv_increment).
    pub fn nv_increment(auth_handle: NvAuthHandle, index: &NvIndex) -> Self {
        Command::nv(cc::NV_INCREMENT, auth_handle, index, Vec::new())
    }

    /// `TPM2_NV_Extend(authHandle, nvIndex, data)` (Part 3, §31.9), as sent
    /// by [`Tpm::nv_extend`](crate::Tpm::nv_extend).
    pub fn nv_extend(auth_handle: NvAuthHandle, index: &NvIndex, data: &[u8]) -> Result<Self> {
        let mut p = Vec::with_capacity(data.len() + 2);
        marshal_tpm2b(data, &mut p)?; // data
        Ok(Command::nv(cc::NV_EXTEND, auth_handle, index, p))
    }

    /// `TPM2_NV_SetBits(authHandle, nvIndex, bits)` (Part 3, §31.10), as
    /// sent by [`Tpm::nv_set_bits`](crate::Tpm::nv_set_bits).
    pub fn nv_set_bits(auth_handle: NvAuthHandle, index: &NvIndex, bits: u64) -> Self {
        Command::nv(
            cc::NV_SET_BITS,
            auth_handle,
            index,
            bits.to_be_bytes().to_vec(),
        )
    }

    /// `TPM2_Duplicate(objectHandle, newParentHandle, encryptionKeyIn,
    /// symmetricAlg)` (Part 3, §13.1), as sent by
    /// [`Tpm::duplicate`](crate::Tpm::duplicate). Its
    /// [`name_hash`](Self::name_hash) is `H(Name(object) ||
    /// Name(newParent))`, the usual `PolicyNameHash` for "duplicate only to
    /// this parent".
    pub fn duplicate(
        object: Handle,
        object_name: &[u8],
        new_parent: Handle,
        new_parent_name: &[u8],
        encryption_key_in: &[u8],
        symmetric_alg: &SymDefObject,
    ) -> Result<Self> {
        let mut p = Zeroizing::new(Vec::new());
        marshal_tpm2b(encryption_key_in, &mut p)
            .map_err(|_| Error::Usage("encryption key too long"))?; // encryptionKeyIn
        symmetric_alg.marshal(&mut p); // symmetricAlg
        Ok(Command::new(cc::DUPLICATE)
            .with_handle(object, object_name)
            .with_handle(new_parent, new_parent_name)
            .params_vec(core::mem::take(&mut *p)))
    }

    /// `TPM2_Sign(keyHandle, digest, inScheme, validation)` (Part 3,
    /// §20.2), with the parameters [`Tpm::sign`](crate::Tpm::sign) sends
    /// (`validation` is usually
    /// [`Ticket::null_hashcheck`]). Binding a signing key's use to one
    /// digest this way lets a policy approve signing exactly that message.
    pub fn sign(
        key: Handle,
        key_name: &[u8],
        digest: &[u8],
        scheme: &SigScheme,
        validation: &Ticket,
    ) -> Result<Self> {
        // `Tpm::sign` sends exactly this. An ECDAA scheme carries its
        // `TPM2_Commit` counter inside `inScheme`.
        let mut p = Vec::new();
        marshal_tpm2b(digest, &mut p).map_err(|_| Error::Usage("digest too long"))?; // digest
        scheme.marshal(&mut p); // inScheme
        validation.marshal(&mut p); // validation
        Ok(Command::new(cc::SIGN)
            .with_handle(key, key_name)
            .params_vec(p))
    }
}

/// `cpHash = H(commandCode || Name(handle)... || parameters)`: the one
/// implementation shared by [`Command::cp_hash`] and the dispatcher's
/// session HMACs and audit digests.
pub(crate) fn cp_hash(alg: Alg, code: u32, names: &[&[u8]], params: &[u8]) -> Result<Vec<u8>> {
    let code_be = code.to_be_bytes();
    let mut parts: Vec<&[u8]> = Vec::with_capacity(names.len() + 2);
    parts.push(&code_be);
    parts.extend_from_slice(names);
    parts.push(params);
    crypto::hash_parts(alg, &parts)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::constants::rh;

    #[test]
    fn cp_hash_is_code_names_params() {
        let cmd = Command::new(0x0000_0153)
            .with_handle(Handle(rh::OWNER), &[0x40, 0, 0, 1])
            .with_handle(Handle(0x8000_0000), &[0x00, 0x0B, 7, 7])
            .with_params(&[1, 2, 3]);
        let expect = crypto::hash(
            Alg::SHA256,
            &[0, 0, 1, 0x53, 0x40, 0, 0, 1, 0, 0x0B, 7, 7, 1, 2, 3],
        )
        .unwrap();
        assert_eq!(cmd.cp_hash(Alg::SHA256).unwrap(), expect);
        let nh = crypto::hash(Alg::SHA256, &[0x40, 0, 0, 1, 0, 0x0B, 7, 7]).unwrap();
        assert_eq!(cmd.name_hash(Alg::SHA256).unwrap(), nh);
        assert_eq!(cmd.clone(), cmd);
        assert!(!alloc::format!("{cmd:?}").contains("[1, 2, 3]"));
    }

    #[test]
    fn typed_constructors_marshal_parameters() {
        let u = Command::unseal(Handle(0x8000_0001), &[0, 0x0B, 1]);
        assert_eq!(u.code(), cc::UNSEAL);
        assert!(u.params().is_empty());

        let d = Command::duplicate(
            Handle(0x8000_0001),
            b"obj",
            Handle(0x8000_0002),
            b"par",
            &[],
            &SymDefObject::null(),
        )
        .unwrap();
        // encryptionKeyIn (empty TPM2B) || TPMT_SYM_DEF_OBJECT(TPM_ALG_NULL)
        assert_eq!(d.params(), &[0, 0, 0x00, 0x10]);
        assert_eq!(d.names()[1].as_slice(), b"par");

        let s = Command::sign(
            Handle(0x8000_0003),
            b"key",
            &[0xAA; 2],
            &SigScheme::Null,
            &Ticket::null_hashcheck(),
        )
        .unwrap();
        let mut expect = alloc::vec![0, 2, 0xAA, 0xAA, 0x00, 0x10];
        Ticket::null_hashcheck().marshal(&mut expect);
        assert_eq!(s.params(), expect.as_slice());
    }
}
