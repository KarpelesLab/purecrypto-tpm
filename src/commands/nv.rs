//! NV storage commands (TPM 2.0 Library, Part 3, §31).
//!
//! Define an index with [`Tpm::nv_define_space`], move data with
//! [`Tpm::nv_write`] / [`Tpm::nv_read`] (chunked automatically at
//! `TPM_PT_NV_BUFFER_MAX`), drive counter / bit-field / extend indices with
//! [`Tpm::nv_increment`] / [`Tpm::nv_set_bits`] / [`Tpm::nv_extend`], lock
//! with [`Tpm::nv_write_lock`] / [`Tpm::nv_read_lock`] /
//! [`Tpm::nv_global_write_lock`], inspect with [`Tpm::nv_read_public`],
//! change an index's auth value with [`Tpm::nv_change_auth`] and delete with
//! [`Tpm::nv_undefine_space`] (or, for a `POLICY_DELETE` index,
//! [`Tpm::nv_undefine_space_special`]).
//!
//! # Authorization
//!
//! Data commands name an `authHandle` (a `TPMI_RH_NV_AUTH`, chosen by
//! [`NvAuthHandle`]) separately from the index: the owner or platform
//! hierarchy (if the index's `OWNER*`/`PP*` attributes allow it), or the
//! index itself (`AUTH*` attributes), authorized by the index's auth value.
//! The [`Auth`] passed alongside carries the matching secret — the hierarchy's
//! auth for `Owner`/`Platform`, the index's auth for `Index` — as a password
//! or through an HMAC session.
//!
//! # Names
//!
//! An index's Name hashes its attributes, so it changes when the TPM sets
//! `WRITTEN` (first write), `WRITELOCKED` or `READLOCKED`. HMAC sessions bind
//! the Names of all command handles into `cpHash`, so the commands here take
//! an [`NvIndex`] and update it (attributes and Name) after each success —
//! including between the chunks of one [`Tpm::nv_write`]. Changes the host
//! cannot see (see [`NvIndex`]) require a refresh via [`Tpm::nv_read_public`].
//!
//! # Policy authorization
//!
//! `POLICYWRITE` / `POLICYREAD` indices, and the ADMIN-role commands
//! `TPM2_NV_ChangeAuth` and `TPM2_NV_UndefineSpaceSpecial`, are authorized
//! with a policy session ([`Tpm::start_policy_session`]) satisfying the
//! index's `authPolicy`, passed as an [`Auth::Session`] with
//! [`NvAuthHandle::Index`] (see [`crate::commands::policy`]).
//!
//! # Not covered
//!
//! `TPM2_NV_Certify` lives with the attestation commands: see
//! [`Tpm::nv_certify`].

use alloc::vec::Vec;

use crate::error::{Error, Result};
use crate::marshal::{Marshal, Reader, marshal_tpm2b};
use crate::session::permanent_name;
use crate::tpm::{Auth, Tpm};
use crate::transport::Transport;
use crate::types::constants::{cap, cc, pt, rh};
use crate::types::handles::Handle;
use crate::types::nv::{NvAttributes, NvIndex, NvPublic};

/// The chunk size used when the TPM does not report a usable
/// `TPM_PT_NV_BUFFER_MAX`.
///
/// 512 is below every `MAX_NV_BUFFER_SIZE` seen in practice (the reference
/// implementation and swtpm use 1024; discrete TPMs commonly 768 or 1024) and
/// is the floor PC Client platform TPMs must support, so it is safe while
/// keeping round trips few.
pub const DEFAULT_NV_BUFFER_MAX: u16 = 512;

/// Who authorizes an NV data command: the `authHandle` of `TPM2_NV_Read`,
/// `TPM2_NV_Write` and friends (`TPMI_RH_NV_AUTH`, Part 2, §9).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum NvAuthHandle {
    /// `TPM_RH_OWNER`, allowed by `OWNERWRITE` / `OWNERREAD`.
    Owner,
    /// `TPM_RH_PLATFORM`, allowed by `PPWRITE` / `PPREAD`.
    Platform,
    /// The index itself (`authHandle == nvIndex`), authorized by its auth
    /// value; allowed by `AUTHWRITE` / `AUTHREAD`.
    Index,
}

impl NvAuthHandle {
    pub(crate) fn handle(self, index: &NvIndex) -> Handle {
        match self {
            NvAuthHandle::Owner => Handle(rh::OWNER),
            NvAuthHandle::Platform => Handle(rh::PLATFORM),
            NvAuthHandle::Index => index.handle(),
        }
    }
}

impl<T: Transport> Tpm<T> {
    /// Queries `TPM_PT_NV_BUFFER_MAX` — the most data one `NV_Read` /
    /// `NV_Write` moves — via `TPM2_GetCapability`.
    ///
    /// If the TPM refuses the query or does not report the property (or
    /// reports 0), returns [`DEFAULT_NV_BUFFER_MAX`]. Transport and parse
    /// errors are propagated.
    pub fn nv_buffer_max(&mut self) -> Result<u16> {
        let caps = match self.get_capability(cap::TPM_PROPERTIES, pt::NV_BUFFER_MAX, 1) {
            Ok(c) => c,
            Err(Error::Tpm(_)) => return Ok(DEFAULT_NV_BUFFER_MAX),
            Err(e) => return Err(e),
        };
        // TPML_TAGGED_TPM_PROPERTY: count, then (property, value) pairs.
        let mut r = Reader::new(&caps.data);
        let count = r.u32()?;
        for _ in 0..count {
            let (prop, value) = (r.u32()?, r.u32()?);
            if prop == pt::NV_BUFFER_MAX {
                let v = u16::try_from(value).unwrap_or(u16::MAX);
                return Ok(if v == 0 { DEFAULT_NV_BUFFER_MAX } else { v });
            }
        }
        Ok(DEFAULT_NV_BUFFER_MAX)
    }

    /// `TPM2_NV_DefineSpace` (Part 3, §31.3) — reserve an NV index described
    /// by `public`, with auth value `auth_value` (at most the `name_alg`
    /// digest size; may be empty).
    ///
    /// `auth_handle` is the provisioning hierarchy, [`rh::OWNER`] or
    /// [`rh::PLATFORM`] (the latter requires
    /// [`NvAttributes::PLATFORMCREATE`]); `auth` authorizes it. The state bits
    /// ([`NvAttributes::STATE`]) must be clear. Returns the [`NvIndex`] to
    /// pass to the other NV commands.
    pub fn nv_define_space(
        &mut self,
        auth_handle: Handle,
        auth_value: &[u8],
        public: &NvPublic,
        auth: &mut Auth<'_>,
    ) -> Result<NvIndex> {
        if public.attributes.0 & NvAttributes::STATE.0 != 0 {
            return Err(Error::Usage(
                "WRITTEN/WRITELOCKED/READLOCKED cannot be set at define time",
            ));
        }
        let index = NvIndex::from_public(public.clone())?;
        let mut p = Vec::new();
        marshal_tpm2b(auth_value, &mut p).map_err(|_| Error::Usage("NV auth value too long"))?; // auth
        public.marshal_2b(&mut p)?; // publicInfo
        let name = permanent_name(auth_handle);
        self.run(cc::NV_DEFINE_SPACE, &[auth_handle], &[&name], &p, auth, 0)?;
        Ok(index)
    }

    /// `TPM2_NV_UndefineSpace` (Part 3, §31.4) — delete `index`, authorized
    /// by the hierarchy that created it (`auth_handle`: [`rh::OWNER`], or
    /// [`rh::PLATFORM`] for a `PLATFORMCREATE` index). Indices with
    /// [`NvAttributes::POLICY_DELETE`] need
    /// [`nv_undefine_space_special`](Tpm::nv_undefine_space_special).
    pub fn nv_undefine_space(
        &mut self,
        auth_handle: Handle,
        index: &NvIndex,
        auth: &mut Auth<'_>,
    ) -> Result<()> {
        let name = permanent_name(auth_handle);
        self.run(
            cc::NV_UNDEFINE_SPACE,
            &[auth_handle, index.handle()],
            &[&name, index.name()],
            &[],
            auth,
            0,
        )?;
        Ok(())
    }

    /// `TPM2_NV_UndefineSpaceSpecial` (Part 3, §31.5) — delete a
    /// [`NvAttributes::POLICY_DELETE`] (and `PLATFORMCREATE`) index.
    ///
    /// Two authorizations are needed, so `auth` must be an [`Auth::Multi`]:
    /// first a **policy session** satisfying the index's `authPolicy` (ADMIN
    /// role; its `authPolicy` usually includes
    /// `PolicyCommandCode(TPM_CC_NV_UndefineSpaceSpecial)`), with the
    /// index's auth value; then the platform authorization (`TPM_RH_PLATFORM`,
    /// password or HMAC session).
    ///
    /// The index is gone by the time the TPM computes the response, so the
    /// policy session's response HMAC uses an empty auth value (handled by
    /// the session layer).
    pub fn nv_undefine_space_special(
        &mut self,
        index: &NvIndex,
        auth: &mut Auth<'_>,
    ) -> Result<()> {
        let platform = Handle(rh::PLATFORM);
        let pname = permanent_name(platform);
        self.run(
            cc::NV_UNDEFINE_SPACE_SPECIAL,
            &[index.handle(), platform],
            &[index.name(), &pname],
            &[],
            auth,
            0,
        )?;
        Ok(())
    }

    /// `TPM2_NV_ChangeAuth` (Part 3, §31.15) — set the auth value of `index`
    /// to `new_auth` (at most the index `nameAlg` digest size).
    ///
    /// The command needs the ADMIN role, which for an NV index is **always**
    /// a policy session (Part 3, §31.15): `auth` must be an
    /// [`Auth::Session`] with a policy session satisfying the index's
    /// `authPolicy` (usually including
    /// `PolicyCommandCode(TPM_CC_NV_ChangeAuth)`) and the index's *current*
    /// auth value. The TPM computes the response HMAC with the new auth value
    /// (it updates the index first); the session layer accounts for that.
    ///
    /// Use a session with [`SessionAttributes::DECRYPT`] to keep `new_auth`
    /// off the bus.
    ///
    /// [`SessionAttributes::DECRYPT`]: crate::types::attributes::SessionAttributes::DECRYPT
    pub fn nv_change_auth(
        &mut self,
        index: &NvIndex,
        new_auth: &[u8],
        auth: &mut Auth<'_>,
    ) -> Result<()> {
        let mut p = Vec::new();
        marshal_tpm2b(new_auth, &mut p).map_err(|_| Error::Usage("new auth value too long"))?;
        self.run(
            cc::NV_CHANGE_AUTH,
            &[index.handle()],
            &[index.name()],
            &p,
            auth,
            0,
        )?;
        Ok(())
    }

    /// `TPM2_NV_ReadPublic` (Part 3, §31.6) — read the public area of
    /// `nv_index` (no authorization needed).
    ///
    /// The TPM's reported Name is checked against the one computed from the
    /// returned public area; a mismatch is a [`Error::Protocol`] error. Use
    /// this to (re)synchronize an [`NvIndex`] with the TPM.
    pub fn nv_read_public(&mut self, nv_index: Handle) -> Result<NvIndex> {
        let resp = self.run(
            cc::NV_READ_PUBLIC,
            &[nv_index],
            &[],
            &[],
            &mut Auth::None,
            0,
        )?;
        let mut r = Reader::new(&resp.params);
        let public = NvPublic::unmarshal_2b(&mut r)?; // nvPublic
        let tpm_name = r.tpm2b()?; // nvName
        if public.nv_index != nv_index {
            return Err(Error::Protocol(alloc::string::String::from(
                "NV_ReadPublic returned a different index",
            )));
        }
        let index = NvIndex::from_public(public)?;
        if index.name() != tpm_name {
            return Err(Error::Protocol(alloc::string::String::from(
                "NV_ReadPublic Name does not match the public area",
            )));
        }
        Ok(index)
    }

    /// `TPM2_NV_Write` (Part 3, §31.7) — write `data` into an ordinary index
    /// at byte `offset`.
    ///
    /// Data longer than [`nv_buffer_max`](Tpm::nv_buffer_max) is split into
    /// consecutive `NV_Write` commands (so an interrupted call can leave a
    /// partial write; with [`NvAttributes::WRITEALL`] the data must fit one
    /// chunk). `index` is marked `WRITTEN` after the first chunk, updating its
    /// Name, so the same HMAC session authorizes the remaining chunks.
    pub fn nv_write(
        &mut self,
        auth_handle: NvAuthHandle,
        index: &mut NvIndex,
        data: &[u8],
        offset: u16,
        auth: &mut Auth<'_>,
    ) -> Result<()> {
        if offset as usize + data.len() > u16::MAX as usize {
            return Err(Error::Usage("NV write extends past 65535 bytes"));
        }
        let max = self.nv_buffer_max()? as usize;
        let mut pos = 0usize;
        loop {
            let chunk = &data[pos..data.len().min(pos + max)];
            let mut p = Vec::with_capacity(chunk.len() + 4);
            marshal_tpm2b(chunk, &mut p)?; // data
            ((offset as usize + pos) as u16).marshal(&mut p); // offset
            self.nv_run(cc::NV_WRITE, auth_handle, index, &p, auth)?;
            index.set_state(NvAttributes::WRITTEN)?;
            pos += chunk.len();
            if pos >= data.len() {
                return Ok(());
            }
        }
    }

    /// `TPM2_NV_Read` (Part 3, §31.13) — read `size` bytes from `offset`,
    /// split into commands of at most [`nv_buffer_max`](Tpm::nv_buffer_max)
    /// bytes.
    ///
    /// The index must have been written. Works for every index type (a
    /// counter or bit field is 8 big-endian bytes; see
    /// [`nv_read_u64`](Tpm::nv_read_u64)).
    pub fn nv_read(
        &mut self,
        auth_handle: NvAuthHandle,
        index: &NvIndex,
        size: u16,
        offset: u16,
        auth: &mut Auth<'_>,
    ) -> Result<Vec<u8>> {
        if offset as usize + size as usize > u16::MAX as usize {
            return Err(Error::Usage("NV read extends past 65535 bytes"));
        }
        let max = self.nv_buffer_max()?;
        let mut out = Vec::with_capacity(size as usize);
        let mut done: u16 = 0;
        loop {
            let want = (size - done).min(max);
            let mut p = Vec::with_capacity(4);
            want.marshal(&mut p); // size
            (offset + done).marshal(&mut p); // offset
            let resp = self.nv_run(cc::NV_READ, auth_handle, index, &p, auth)?;
            let mut r = Reader::new(&resp);
            let got = r.tpm2b()?; // data
            if got.len() != want as usize {
                return Err(Error::Protocol(alloc::string::String::from(
                    "NV_Read returned a different amount than requested",
                )));
            }
            out.extend_from_slice(got);
            done += want;
            if done >= size {
                return Ok(out);
            }
        }
    }

    /// Reads an 8-byte counter, bit-field or pin index as the big-endian
    /// `u64` it holds (counter and bit-field values are `UINT64`; Part 3,
    /// §31.8 and §31.10).
    pub fn nv_read_u64(
        &mut self,
        auth_handle: NvAuthHandle,
        index: &NvIndex,
        auth: &mut Auth<'_>,
    ) -> Result<u64> {
        let v = self.nv_read(auth_handle, index, 8, 0, auth)?;
        let b: [u8; 8] = v
            .as_slice()
            .try_into()
            .map_err(|_| Error::Malformed("NV counter is not 8 bytes"))?;
        Ok(u64::from_be_bytes(b))
    }

    /// `TPM2_NV_Increment` (Part 3, §31.8) — advance a counter index by one.
    /// Marks `index` `WRITTEN`.
    pub fn nv_increment(
        &mut self,
        auth_handle: NvAuthHandle,
        index: &mut NvIndex,
        auth: &mut Auth<'_>,
    ) -> Result<()> {
        self.nv_run(cc::NV_INCREMENT, auth_handle, index, &[], auth)?;
        index.set_state(NvAttributes::WRITTEN)
    }

    /// `TPM2_NV_Extend` (Part 3, §31.9) — extend `data` into an extend index:
    /// `value = H_nameAlg(value || data)`. `data` goes in one command, so it
    /// must fit [`nv_buffer_max`](Tpm::nv_buffer_max). Marks `index`
    /// `WRITTEN`.
    pub fn nv_extend(
        &mut self,
        auth_handle: NvAuthHandle,
        index: &mut NvIndex,
        data: &[u8],
        auth: &mut Auth<'_>,
    ) -> Result<()> {
        let mut p = Vec::with_capacity(data.len() + 2);
        marshal_tpm2b(data, &mut p)?; // data
        self.nv_run(cc::NV_EXTEND, auth_handle, index, &p, auth)?;
        index.set_state(NvAttributes::WRITTEN)
    }

    /// `TPM2_NV_SetBits` (Part 3, §31.10) — OR `bits` into a bit-field index.
    /// Marks `index` `WRITTEN`.
    pub fn nv_set_bits(
        &mut self,
        auth_handle: NvAuthHandle,
        index: &mut NvIndex,
        bits: u64,
        auth: &mut Auth<'_>,
    ) -> Result<()> {
        self.nv_run(
            cc::NV_SET_BITS,
            auth_handle,
            index,
            &bits.to_be_bytes(),
            auth,
        )?;
        index.set_state(NvAttributes::WRITTEN)
    }

    /// `TPM2_NV_WriteLock` (Part 3, §31.11) — lock writes to `index` until the
    /// next `TPM2_Startup(CLEAR)` ([`NvAttributes::WRITE_STCLEAR`]) or for
    /// good once written ([`NvAttributes::WRITEDEFINE`]). Marks `index`
    /// `WRITELOCKED`.
    pub fn nv_write_lock(
        &mut self,
        auth_handle: NvAuthHandle,
        index: &mut NvIndex,
        auth: &mut Auth<'_>,
    ) -> Result<()> {
        self.nv_run(cc::NV_WRITE_LOCK, auth_handle, index, &[], auth)?;
        index.set_state(NvAttributes::WRITELOCKED)
    }

    /// `TPM2_NV_ReadLock` (Part 3, §31.14) — lock reads of a
    /// [`NvAttributes::READ_STCLEAR`] index until the next
    /// `TPM2_Startup(CLEAR)`. Marks `index` `READLOCKED`.
    pub fn nv_read_lock(
        &mut self,
        auth_handle: NvAuthHandle,
        index: &mut NvIndex,
        auth: &mut Auth<'_>,
    ) -> Result<()> {
        self.nv_run(cc::NV_READ_LOCK, auth_handle, index, &[], auth)?;
        index.set_state(NvAttributes::READLOCKED)
    }

    /// `TPM2_NV_GlobalWriteLock` (Part 3, §31.12) — write-lock every index
    /// with [`NvAttributes::GLOBALLOCK`] until the next `TPM2_Startup(CLEAR)`,
    /// authorized by `auth_handle` ([`rh::OWNER`] or [`rh::PLATFORM`]).
    ///
    /// This changes the Name of each affected index without the host's
    /// [`NvIndex`] values knowing; refresh them with
    /// [`nv_read_public`](Tpm::nv_read_public) before HMAC-authorizing them.
    pub fn nv_global_write_lock(&mut self, auth_handle: Handle, auth: &mut Auth<'_>) -> Result<()> {
        let name = permanent_name(auth_handle);
        self.run(
            cc::NV_GLOBAL_WRITE_LOCK,
            &[auth_handle],
            &[&name],
            &[],
            auth,
            0,
        )?;
        Ok(())
    }

    /// Runs an NV command whose handle area is `authHandle, nvIndex`, with
    /// the current Names of both, returning the response parameters.
    fn nv_run(
        &mut self,
        code: u32,
        auth_handle: NvAuthHandle,
        index: &NvIndex,
        params: &[u8],
        auth: &mut Auth<'_>,
    ) -> Result<Vec<u8>> {
        let ah = auth_handle.handle(index);
        let ah_name = match auth_handle {
            NvAuthHandle::Index => index.name().to_vec(),
            _ => permanent_name(ah),
        };
        let resp = self.run(
            code,
            &[ah, index.handle()],
            &[&ah_name, index.name()],
            params,
            auth,
            0,
        )?;
        Ok(resp.params)
    }
}
