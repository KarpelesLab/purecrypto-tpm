//! NV storage types: `TPMA_NV`, `TPM_NT`, `TPMS_NV_PUBLIC` / `TPM2B_NV_PUBLIC`
//! and NV index Names (TPM 2.0 Library, Part 2, §13).
//!
//! An NV index is a small piece of TPM-resident non-volatile memory addressed
//! by a handle in the `TPM_HT_NV_INDEX` (`0x01xxxxxx`) range. Its public area
//! ([`NvPublic`]) fixes the index's type, access controls and size; its
//! **Name** is `nameAlg || H_nameAlg(TPMS_NV_PUBLIC)` (Part 1, §16).
//!
//! Because the Name covers the attributes, it **changes whenever the TPM flips
//! a state bit** in them: [`NvAttributes::WRITTEN`] after the first successful
//! write, [`NvAttributes::WRITELOCKED`] / [`NvAttributes::READLOCKED`] after a
//! lock. HMAC sessions bind each command to the Names of its handles (via
//! `cpHash`), so a stale Name makes the TPM reject the HMAC. [`NvIndex`]
//! pairs a handle with its public area and keeps the Name in step as the
//! [`Tpm`](crate::Tpm) NV commands change it.

use alloc::vec::Vec;
use core::ops::{BitOr, BitOrAssign};

use crate::error::{Error, Result};
use crate::marshal::{Marshal, Reader, Unmarshal, marshal_tpm2b};
use crate::types::constants::Alg;
use crate::types::handles::Handle;

/// `TPM_HT_NV_INDEX` — the handle type (high byte) of an NV index.
pub const HT_NV_INDEX: u8 = 0x01;

/// The largest digest any supported name algorithm produces
/// (`sizeof(TPMU_HA)`, SHA-512), which bounds a `TPM2B_DIGEST` `authPolicy`.
const MAX_DIGEST: usize = 64;

/// `TPM_NT` — the type of an NV index (Part 2, §13.2), held in bits 7:4 of
/// [`NvAttributes`].
///
/// The type fixes which commands apply: ordinary indices take
/// `NV_Write`, counters `NV_Increment`, bit fields `NV_SetBits`, extend
/// indices `NV_Extend`; all of them read back with `NV_Read`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum NvType {
    /// `TPM_NT_ORDINARY` — arbitrary data written with `NV_Write`.
    Ordinary,
    /// `TPM_NT_COUNTER` — a monotonic 64-bit counter advanced by
    /// `NV_Increment`; `dataSize` must be 8.
    Counter,
    /// `TPM_NT_BITS` — a 64-bit field whose bits can only be set, by
    /// `NV_SetBits`; `dataSize` must be 8.
    Bits,
    /// `TPM_NT_EXTEND` — a digest of `nameAlg` size extended like a PCR by
    /// `NV_Extend`.
    Extend,
    /// `TPM_NT_PIN_FAIL` — a `TPMS_NV_PIN_COUNTER_PARAMETERS` pin-fail
    /// counter (8 bytes).
    PinFail,
    /// `TPM_NT_PIN_PASS` — a `TPMS_NV_PIN_COUNTER_PARAMETERS` pin-pass
    /// counter (8 bytes).
    PinPass,
}

impl NvType {
    /// The 4-bit `TPM_NT` value.
    pub const fn raw(self) -> u8 {
        match self {
            NvType::Ordinary => 0x0,
            NvType::Counter => 0x1,
            NvType::Bits => 0x2,
            NvType::Extend => 0x4,
            NvType::PinFail => 0x8,
            NvType::PinPass => 0x9,
        }
    }

    /// Decodes a 4-bit `TPM_NT` value, or `None` for a reserved one.
    pub const fn from_raw(nt: u8) -> Option<Self> {
        Some(match nt {
            0x0 => NvType::Ordinary,
            0x1 => NvType::Counter,
            0x2 => NvType::Bits,
            0x4 => NvType::Extend,
            0x8 => NvType::PinFail,
            0x9 => NvType::PinPass,
            _ => return None,
        })
    }
}

/// `TPMA_NV` — the attributes of an NV index (a `UINT32`; Part 2, §13.4).
///
/// The named constants are typed, so attribute sets compose with `|`:
///
/// ```
/// use purecrypto_tpm::types::nv::{NvAttributes, NvType};
///
/// let attrs = NvAttributes::new(NvType::Counter)
///     | NvAttributes::OWNERWRITE
///     | NvAttributes::OWNERREAD
///     | NvAttributes::NO_DA;
/// assert_eq!(attrs.nv_type(), Some(NvType::Counter));
/// assert!(attrs.contains(NvAttributes::OWNERREAD));
/// ```
///
/// [`WRITTEN`](Self::WRITTEN), [`WRITELOCKED`](Self::WRITELOCKED) and
/// [`READLOCKED`](Self::READLOCKED) are *state* bits the TPM maintains; they
/// must be clear in a `TPM2_NV_DefineSpace` template.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct NvAttributes(pub u32);

impl NvAttributes {
    /// `TPMA_NV_PPWRITE` — the platform authorization may write.
    pub const PPWRITE: Self = Self(1 << 0);
    /// `TPMA_NV_OWNERWRITE` — the owner authorization may write.
    pub const OWNERWRITE: Self = Self(1 << 1);
    /// `TPMA_NV_AUTHWRITE` — the index's own auth value may authorize writes.
    pub const AUTHWRITE: Self = Self(1 << 2);
    /// `TPMA_NV_POLICYWRITE` — the index's `authPolicy` may authorize writes.
    pub const POLICYWRITE: Self = Self(1 << 3);
    /// `TPMA_NV_POLICY_DELETE` — the index can only be deleted by
    /// `TPM2_NV_UndefineSpaceSpecial` (policy + platform).
    pub const POLICY_DELETE: Self = Self(1 << 10);
    /// `TPMA_NV_WRITELOCKED` — (state) writes are locked.
    pub const WRITELOCKED: Self = Self(1 << 11);
    /// `TPMA_NV_WRITEALL` — a partial write is not allowed; each write must
    /// cover the whole index.
    pub const WRITEALL: Self = Self(1 << 12);
    /// `TPMA_NV_WRITEDEFINE` — `TPM2_NV_WriteLock` locks the index
    /// permanently (once written).
    pub const WRITEDEFINE: Self = Self(1 << 13);
    /// `TPMA_NV_WRITE_STCLEAR` — `TPM2_NV_WriteLock` locks writes until the
    /// next `TPM2_Startup(CLEAR)`.
    pub const WRITE_STCLEAR: Self = Self(1 << 14);
    /// `TPMA_NV_GLOBALLOCK` — `TPM2_NV_GlobalWriteLock` write-locks this
    /// index.
    pub const GLOBALLOCK: Self = Self(1 << 15);
    /// `TPMA_NV_PPREAD` — the platform authorization may read.
    pub const PPREAD: Self = Self(1 << 16);
    /// `TPMA_NV_OWNERREAD` — the owner authorization may read.
    pub const OWNERREAD: Self = Self(1 << 17);
    /// `TPMA_NV_AUTHREAD` — the index's own auth value may authorize reads.
    pub const AUTHREAD: Self = Self(1 << 18);
    /// `TPMA_NV_POLICYREAD` — the index's `authPolicy` may authorize reads.
    pub const POLICYREAD: Self = Self(1 << 19);
    /// `TPMA_NV_NO_DA` — authorization failures do not count towards
    /// dictionary-attack lockout.
    pub const NO_DA: Self = Self(1 << 25);
    /// `TPMA_NV_ORDERLY` — the index's data may be cached in RAM and is only
    /// guaranteed persisted on an orderly shutdown.
    pub const ORDERLY: Self = Self(1 << 26);
    /// `TPMA_NV_CLEAR_STCLEAR` — `WRITTEN` is cleared by
    /// `TPM2_Startup(CLEAR)`.
    pub const CLEAR_STCLEAR: Self = Self(1 << 27);
    /// `TPMA_NV_READLOCKED` — (state) reads are locked.
    pub const READLOCKED: Self = Self(1 << 28);
    /// `TPMA_NV_WRITTEN` — (state) the index has been written.
    pub const WRITTEN: Self = Self(1 << 29);
    /// `TPMA_NV_PLATFORMCREATE` — the index was defined with platform
    /// authorization (and is deleted by it). Must be set iff `NV_DefineSpace`
    /// is authorized by `TPM_RH_PLATFORM`.
    pub const PLATFORMCREATE: Self = Self(1 << 30);
    /// `TPMA_NV_READ_STCLEAR` — `TPM2_NV_ReadLock` locks reads until the next
    /// `TPM2_Startup(CLEAR)`.
    pub const READ_STCLEAR: Self = Self(1 << 31);

    /// The mask of the 4-bit `TPM_NT` field (bits 7:4).
    pub const TYPE_MASK: u32 = 0xF << 4;
    /// The state bits the TPM owns: `WRITTEN`, `WRITELOCKED`, `READLOCKED`.
    pub const STATE: Self = Self(Self::WRITTEN.0 | Self::WRITELOCKED.0 | Self::READLOCKED.0);

    /// An attribute set with only the type field set to `nv_type`.
    pub const fn new(nv_type: NvType) -> Self {
        Self((nv_type.raw() as u32) << 4)
    }

    /// An empty attribute set (type [`NvType::Ordinary`], no bits).
    pub const fn empty() -> Self {
        Self(0)
    }

    /// The raw `UINT32`.
    pub const fn bits(self) -> u32 {
        self.0
    }

    /// The index type, or `None` if the field holds a reserved value.
    pub const fn nv_type(self) -> Option<NvType> {
        NvType::from_raw(((self.0 & Self::TYPE_MASK) >> 4) as u8)
    }

    /// Returns a copy with the type field replaced by `nv_type`.
    pub const fn with_nv_type(self, nv_type: NvType) -> Self {
        Self((self.0 & !Self::TYPE_MASK) | ((nv_type.raw() as u32) << 4))
    }

    /// Whether every bit of `other` is set in `self`.
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    /// Returns a copy with the bits of `other` set.
    pub const fn with(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Returns a copy with the bits of `other` cleared.
    pub const fn without(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }
}

impl BitOr for NvAttributes {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self {
        self.with(rhs)
    }
}

impl BitOrAssign for NvAttributes {
    fn bitor_assign(&mut self, rhs: Self) {
        *self = self.with(rhs);
    }
}

impl core::fmt::Debug for NvAttributes {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "NvAttributes(0x{:08x})", self.0)
    }
}

impl crate::marshal::Sealed for NvAttributes {}

impl Marshal for NvAttributes {
    #[inline]
    fn marshal(&self, out: &mut Vec<u8>) {
        self.0.marshal(out);
    }
}

impl Unmarshal for NvAttributes {
    #[inline]
    fn unmarshal(r: &mut Reader<'_>) -> Result<Self> {
        Ok(NvAttributes(r.u32()?))
    }
}

/// `TPMS_NV_PUBLIC` — the public area of an NV index (Part 2, §13.5).
///
/// On the wire it is `nvIndex (TPMI_RH_NV_INDEX) || nameAlg (TPMI_ALG_HASH)
/// || attributes (TPMA_NV) || authPolicy (TPM2B_DIGEST) || dataSize
/// (UINT16)`; [`Marshal`] writes that, and
/// [`marshal_2b`](Self::marshal_2b) / [`unmarshal_2b`](Self::unmarshal_2b)
/// handle the `TPM2B_NV_PUBLIC` size-prefixed form (§13.6).
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct NvPublic {
    /// The index handle (`0x01xxxxxx`).
    pub nv_index: Handle,
    /// The hash that computes the index's Name (and, for an extend index,
    /// the extend digest).
    pub name_alg: Alg,
    /// The index attributes, including its [`NvType`].
    pub attributes: NvAttributes,
    /// The authorization policy digest (empty for none). At most 64 bytes;
    /// otherwise the digest size of `name_alg`.
    pub auth_policy: Vec<u8>,
    /// The size of the index's data in bytes (8 for counter/bits/pin
    /// indices, the `name_alg` digest size for an extend index).
    pub data_size: u16,
}

impl NvPublic {
    /// A public area with no authorization policy.
    pub fn new(nv_index: Handle, name_alg: Alg, attributes: NvAttributes, data_size: u16) -> Self {
        NvPublic {
            nv_index,
            name_alg,
            attributes,
            auth_policy: Vec::new(),
            data_size,
        }
    }

    /// Returns `self` with `auth_policy` set.
    pub fn with_auth_policy(mut self, auth_policy: &[u8]) -> Self {
        self.auth_policy = auth_policy.to_vec();
        self
    }

    /// Checks the invariants the wire format and Name computation need:
    /// an NV-index handle, a hash `name_alg` and an `auth_policy` of at most
    /// 64 bytes.
    pub fn validate(&self) -> Result<()> {
        if self.nv_index.handle_type() != HT_NV_INDEX {
            return Err(Error::Usage("NV index handle must be 0x01xxxxxx"));
        }
        if !matches!(self.name_alg.digest_size(), Some(n) if n > 0) {
            return Err(Error::Usage("NV nameAlg must be a hash algorithm"));
        }
        if self.auth_policy.len() > MAX_DIGEST {
            return Err(Error::Usage("NV authPolicy longer than any digest"));
        }
        Ok(())
    }

    /// The index's Name: `nameAlg || H_nameAlg(TPMS_NV_PUBLIC)` (Part 1,
    /// §16). This is what HMAC sessions bind into `cpHash`, so recompute it
    /// whenever the attributes change (see the [module docs](self)).
    pub fn name(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let body = self.to_bytes();
        let digest = crate::crypto::hash_parts(self.name_alg, &[&body])?;
        let mut name = Vec::with_capacity(2 + digest.len());
        self.name_alg.marshal(&mut name);
        name.extend_from_slice(&digest);
        Ok(name)
    }

    /// Appends the `TPM2B_NV_PUBLIC` form: a `UINT16` size, then the
    /// `TPMS_NV_PUBLIC`.
    pub fn marshal_2b(&self, out: &mut Vec<u8>) -> Result<()> {
        self.validate()?;
        marshal_tpm2b(&self.to_bytes(), out)
    }

    /// Parses a `TPM2B_NV_PUBLIC`. The size prefix must be non-zero and
    /// account for exactly one `TPMS_NV_PUBLIC` (Part 2, §13.6: otherwise
    /// `TPM_RC_SIZE`).
    pub fn unmarshal_2b(r: &mut Reader<'_>) -> Result<Self> {
        let inner = r.tpm2b()?;
        if inner.is_empty() {
            return Err(Error::Malformed("empty TPM2B_NV_PUBLIC"));
        }
        let mut ir = Reader::new(inner);
        let public = NvPublic::unmarshal(&mut ir)?;
        if !ir.is_empty() {
            return Err(Error::Malformed("TPM2B_NV_PUBLIC size mismatch"));
        }
        Ok(public)
    }
}

impl crate::marshal::Sealed for NvPublic {}

impl Marshal for NvPublic {
    /// Writes the `TPMS_NV_PUBLIC`. An `auth_policy` over 65535 bytes (never
    /// valid; see [`NvPublic::validate`]) is truncated so the framing stays
    /// self-consistent.
    fn marshal(&self, out: &mut Vec<u8>) {
        self.nv_index.marshal(out);
        self.name_alg.marshal(out);
        self.attributes.marshal(out);
        let n = self.auth_policy.len().min(u16::MAX as usize);
        marshal_tpm2b(&self.auth_policy[..n], out).ok();
        self.data_size.marshal(out);
    }
}

impl Unmarshal for NvPublic {
    /// Parses a `TPMS_NV_PUBLIC`, rejecting a non-NV-index handle
    /// (`TPMI_RH_NV_INDEX`) and an `authPolicy` larger than any digest
    /// (`TPM2B_DIGEST` is bounded by `sizeof(TPMU_HA)`).
    fn unmarshal(r: &mut Reader<'_>) -> Result<Self> {
        let nv_index = Handle::unmarshal(r)?;
        if nv_index.handle_type() != HT_NV_INDEX {
            return Err(Error::Malformed("TPMS_NV_PUBLIC handle is not an NV index"));
        }
        let name_alg = Alg::unmarshal(r)?;
        let attributes = NvAttributes::unmarshal(r)?;
        let policy = r.tpm2b()?;
        if policy.len() > MAX_DIGEST {
            return Err(Error::Malformed("TPMS_NV_PUBLIC authPolicy too large"));
        }
        let data_size = r.u16()?;
        Ok(NvPublic {
            nv_index,
            name_alg,
            attributes,
            auth_policy: policy.to_vec(),
            data_size,
        })
    }
}

/// An NV index as the host currently understands it: its public area and the
/// matching Name.
///
/// The NV commands on [`Tpm`](crate::Tpm) take an `NvIndex` (by `&mut` for
/// those that change state) and keep it current: after a successful write,
/// increment, extend or set-bits they set [`NvAttributes::WRITTEN`], after a
/// write/read lock [`NvAttributes::WRITELOCKED`] /
/// [`NvAttributes::READLOCKED`], and recompute the Name — so an HMAC session
/// can keep authorizing the index across the change.
///
/// State the host cannot observe — another process writing the index,
/// `TPM2_NV_GlobalWriteLock`, a `TPM2_Startup(CLEAR)` clearing
/// `WRITE_STCLEAR` locks — leaves it stale. Re-read it with
/// [`Tpm::nv_read_public`](crate::Tpm::nv_read_public) when in doubt. (A
/// stale Name only matters to HMAC sessions; a password authorization does not
/// use Names. Note that a rejected HMAC counts as an authorization failure
/// for dictionary-attack purposes unless the index is
/// [`NO_DA`](NvAttributes::NO_DA).)
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct NvIndex {
    public: NvPublic,
    name: Vec<u8>,
}

impl NvIndex {
    /// Wraps a public area, computing its Name.
    pub fn from_public(public: NvPublic) -> Result<Self> {
        let name = public.name()?;
        Ok(NvIndex { public, name })
    }

    /// The index handle.
    pub fn handle(&self) -> Handle {
        self.public.nv_index
    }

    /// The public area.
    pub fn public(&self) -> &NvPublic {
        &self.public
    }

    /// The index attributes.
    pub fn attributes(&self) -> NvAttributes {
        self.public.attributes
    }

    /// The index's current Name.
    pub fn name(&self) -> &[u8] {
        &self.name
    }

    /// Sets `bits` in the attributes (if not already set) and recomputes the
    /// Name.
    pub(crate) fn set_state(&mut self, bits: NvAttributes) -> Result<()> {
        if !self.public.attributes.contains(bits) {
            let mut public = self.public.clone();
            public.attributes |= bits;
            self.name = public.name()?;
            self.public = public;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn sample() -> NvPublic {
        NvPublic::new(
            Handle(0x0150_0001),
            Alg::SHA256,
            NvAttributes::new(NvType::Ordinary)
                | NvAttributes::OWNERWRITE
                | NvAttributes::OWNERREAD,
            32,
        )
    }

    #[test]
    fn nv_type_field() {
        for t in [
            NvType::Ordinary,
            NvType::Counter,
            NvType::Bits,
            NvType::Extend,
            NvType::PinFail,
            NvType::PinPass,
        ] {
            let a = NvAttributes::new(t) | NvAttributes::AUTHREAD;
            assert_eq!(a.nv_type(), Some(t));
            assert_eq!(NvType::from_raw(t.raw()), Some(t));
        }
        assert_eq!(NvAttributes(0x30).nv_type(), None);
        let a = NvAttributes::new(NvType::Counter).with_nv_type(NvType::Extend);
        assert_eq!(a.0, 0x40);
        assert_eq!(NvAttributes::new(NvType::PinPass).0, 0x90);
    }

    #[test]
    fn attribute_bits_match_spec() {
        assert_eq!(NvAttributes::OWNERWRITE.0, 0x0000_0002);
        assert_eq!(NvAttributes::OWNERREAD.0, 0x0002_0000);
        assert_eq!(NvAttributes::WRITTEN.0, 0x2000_0000);
        assert_eq!(NvAttributes::READ_STCLEAR.0, 0x8000_0000);
        let a = NvAttributes::OWNERREAD | NvAttributes::WRITTEN;
        assert_eq!(a.without(NvAttributes::WRITTEN), NvAttributes::OWNERREAD);
    }

    #[test]
    fn public_round_trip() {
        let p = sample().with_auth_policy(&[0xAB; 32]);
        let mut out = Vec::new();
        p.marshal_2b(&mut out).unwrap();
        // size(2) + handle(4) + alg(2) + attrs(4) + policy(2+32) + size(2)
        assert_eq!(out.len(), 2 + 4 + 2 + 4 + 34 + 2);
        assert_eq!(&out[..2], &[0, 46]);
        let mut r = Reader::new(&out);
        assert_eq!(NvPublic::unmarshal_2b(&mut r).unwrap(), p);
        assert!(r.is_empty());
    }

    #[test]
    fn unmarshal_rejects_bad_input() {
        let mut good = Vec::new();
        sample().marshal_2b(&mut good).unwrap();
        // Every truncation fails cleanly.
        for n in 0..good.len() {
            assert!(NvPublic::unmarshal_2b(&mut Reader::new(&good[..n])).is_err());
        }
        // Size prefix larger than the TPMS (trailing junk inside).
        let mut long = good.clone();
        long[1] += 1;
        long.push(0);
        assert!(NvPublic::unmarshal_2b(&mut Reader::new(&long)).is_err());
        // Zero size.
        assert!(NvPublic::unmarshal_2b(&mut Reader::new(&[0, 0])).is_err());
        // Non-NV handle.
        let mut bad = good.clone();
        bad[2] = 0x81;
        assert!(NvPublic::unmarshal_2b(&mut Reader::new(&bad)).is_err());
        // Oversized authPolicy.
        let mut big = vec![0u8, 0];
        let mut tpms = Vec::new();
        Handle(0x0150_0001).marshal(&mut tpms);
        Alg::SHA256.marshal(&mut tpms);
        0u32.marshal(&mut tpms);
        marshal_tpm2b(&[0u8; 65], &mut tpms).unwrap();
        0u16.marshal(&mut tpms);
        big[1] = tpms.len() as u8;
        big.extend_from_slice(&tpms);
        assert!(NvPublic::unmarshal_2b(&mut Reader::new(&big)).is_err());
    }

    #[test]
    fn name_tracks_state_bits() {
        let p = sample();
        let mut idx = NvIndex::from_public(p.clone()).unwrap();
        let n0 = idx.name().to_vec();
        assert_eq!(n0.len(), 2 + 32);
        assert_eq!(&n0[..2], &[0x00, 0x0B]);
        let expect = crate::crypto::hash(Alg::SHA256, &p.to_bytes()).unwrap();
        assert_eq!(&n0[2..], &expect[..]);

        idx.set_state(NvAttributes::WRITTEN).unwrap();
        assert!(idx.attributes().contains(NvAttributes::WRITTEN));
        assert_ne!(idx.name(), &n0[..]);
        let n1 = idx.name().to_vec();
        idx.set_state(NvAttributes::WRITTEN).unwrap();
        assert_eq!(idx.name(), &n1[..]);
    }

    #[test]
    fn validate_rejects_misuse() {
        let mut p = sample();
        p.nv_index = Handle(0x8100_0001);
        assert!(p.name().is_err());
        let mut p = sample();
        p.name_alg = Alg::NULL;
        assert!(p.name().is_err());
        let p = sample().with_auth_policy(&[0; 65]);
        assert!(p.marshal_2b(&mut Vec::new()).is_err());
    }
}
