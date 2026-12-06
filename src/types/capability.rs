//! Decoded `TPM2_GetCapability` results (Part 2, §10.10).
//!
//! `TPM2_GetCapability` (Part 3, §30.2) answers with a `TPMI_YES_NO moreData`
//! flag followed by a `TPMS_CAPABILITY_DATA`: a `TPM_CAP` selector and the
//! matching member of the `TPMU_CAPABILITIES` union. [`Capabilities`] models
//! that union as an enum, one variant per list type; [`CapabilityPage`] adds
//! the `moreData` flag.
//!
//! Every list is parsed from untrusted device bytes: element counts are
//! checked against the bytes actually present (see
//! [`Reader::list_count`]) before anything is allocated, and a reply that
//! does not fill its buffer exactly is rejected.
//!
//! The paging helpers that drive `moreData` to completion
//! ([`Tpm::get_all_properties`](crate::Tpm::get_all_properties),
//! [`Tpm::list_handles`](crate::Tpm::list_handles), …) live in
//! [`commands::misc`](crate::commands::misc).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::error::{Error, Result};
use crate::marshal::{Reader, Unmarshal};
use crate::types::constants::{Alg, cap, pt};
use crate::types::handles::Handle;
use crate::types::structures::PcrSelectionList;

/// `TPMA_ALGORITHM` — what an algorithm is and can do (Part 2, §8.2).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct AlgorithmAttributes(pub u32);

impl AlgorithmAttributes {
    /// `asymmetric` — an asymmetric algorithm (RSA, ECC).
    pub const ASYMMETRIC: u32 = 1 << 0;
    /// `symmetric` — a symmetric block cipher.
    pub const SYMMETRIC: u32 = 1 << 1;
    /// `hash` — a hash algorithm.
    pub const HASH: u32 = 1 << 2;
    /// `object` — usable as an object type.
    pub const OBJECT: u32 = 1 << 3;
    /// `signing` — a signing scheme.
    pub const SIGNING: u32 = 1 << 8;
    /// `encrypting` — an encryption/decryption scheme.
    pub const ENCRYPTING: u32 = 1 << 9;
    /// `method` — a method such as a KDF or a cipher mode.
    pub const METHOD: u32 = 1 << 10;

    /// `true` if every bit of `mask` is set.
    #[inline]
    pub const fn contains(self, mask: u32) -> bool {
        self.0 & mask == mask
    }
}

/// `TPMS_ALG_PROPERTY` — one implemented algorithm and its attributes
/// (Part 2, §10.8.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct AlgProperty {
    /// The algorithm identifier.
    pub alg: Alg,
    /// Its `TPMA_ALGORITHM` attributes.
    pub attributes: AlgorithmAttributes,
}

impl crate::marshal::Sealed for AlgProperty {}

impl Unmarshal for AlgProperty {
    fn unmarshal(r: &mut Reader<'_>) -> Result<Self> {
        Ok(AlgProperty {
            alg: Alg::unmarshal(r)?,
            attributes: AlgorithmAttributes(r.u32()?),
        })
    }
}

/// `TPMA_CC` — the attributes of one implemented command (Part 2, §8.9).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct CommandAttributes(pub u32);

impl CommandAttributes {
    /// `nv` — the command may write NV.
    pub const NV: u32 = 1 << 22;
    /// `extensive` — the command may flush many objects.
    pub const EXTENSIVE: u32 = 1 << 23;
    /// `flushed` — the command flushes its context.
    pub const FLUSHED: u32 = 1 << 24;
    /// `rHandle` — the response carries a handle.
    pub const R_HANDLE: u32 = 1 << 28;
    /// `V` — a vendor-specific command.
    pub const VENDOR: u32 = 1 << 29;

    /// `commandIndex` — the low 16 bits of the command code.
    #[inline]
    pub const fn command_index(self) -> u16 {
        self.0 as u16
    }

    /// The full `TPM_CC` this entry describes: `commandIndex` plus the vendor
    /// bit (`TPM_CC` bit 29, mirrored from `V`).
    #[inline]
    pub const fn command_code(self) -> u32 {
        (self.0 & 0xFFFF) | (self.0 & Self::VENDOR)
    }

    /// `cHandles` — the number of handles in the command's handle area.
    #[inline]
    pub const fn c_handles(self) -> u8 {
        ((self.0 >> 25) & 0x7) as u8
    }

    /// `true` if every bit of `mask` is set.
    #[inline]
    pub const fn contains(self, mask: u32) -> bool {
        self.0 & mask == mask
    }
}

impl fmt::Debug for CommandAttributes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CommandAttributes(0x{:08x})", self.0)
    }
}

impl crate::marshal::Sealed for CommandAttributes {}

impl Unmarshal for CommandAttributes {
    fn unmarshal(r: &mut Reader<'_>) -> Result<Self> {
        Ok(CommandAttributes(r.u32()?))
    }
}

/// `TPMS_TAGGED_PROPERTY` — a `TPM_PT` tag and its value (Part 2, §10.8.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct TaggedProperty {
    /// The property tag (a [`pt`] constant).
    pub property: u32,
    /// Its value.
    pub value: u32,
}

impl crate::marshal::Sealed for TaggedProperty {}

impl Unmarshal for TaggedProperty {
    fn unmarshal(r: &mut Reader<'_>) -> Result<Self> {
        Ok(TaggedProperty {
            property: r.u32()?,
            value: r.u32()?,
        })
    }
}

/// `TPMS_TAGGED_PCR_SELECT` — a `TPM_PT_PCR` tag and the PCRs that have that
/// property (Part 2, §10.8.3).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct TaggedPcrSelect {
    /// The property tag (a [`pt_pcr`](crate::types::constants::pt_pcr)
    /// constant).
    pub tag: u32,
    /// The PCR bitmap; PCR *n* is bit `n & 7` of byte `n >> 3`.
    pub select: Vec<u8>,
}

impl TaggedPcrSelect {
    /// Whether PCR `pcr` has this property.
    pub fn is_selected(&self, pcr: u32) -> bool {
        let byte = (pcr / 8) as usize;
        self.select
            .get(byte)
            .is_some_and(|b| b & (1 << (pcr % 8)) != 0)
    }

    /// The indices of the PCRs that have this property, ascending.
    pub fn pcrs(&self) -> impl Iterator<Item = u32> + '_ {
        self.select.iter().enumerate().flat_map(|(i, &b)| {
            (0..8u32).filter_map(move |bit| (b & (1 << bit) != 0).then_some(i as u32 * 8 + bit))
        })
    }
}

impl crate::marshal::Sealed for TaggedPcrSelect {}

impl Unmarshal for TaggedPcrSelect {
    fn unmarshal(r: &mut Reader<'_>) -> Result<Self> {
        let tag = r.u32()?;
        let size = r.u8()? as usize;
        let select = r.take(size)?.to_vec();
        Ok(TaggedPcrSelect { tag, select })
    }
}

/// `TPMU_CAPABILITIES` — the decoded body of a `TPMS_CAPABILITY_DATA`
/// (Part 2, §10.10.1–2), selected by its `TPM_CAP` code.
///
/// Capability groups this crate does not model yet (`TPM_CAP_AUTH_POLICIES`,
/// `TPM_CAP_ACT`, vendor capabilities) decode to [`Capabilities::Other`] with
/// the undecoded bytes, so a newer TPM never makes decoding fail.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Capabilities {
    /// `TPM_CAP_ALGS` → `TPML_ALG_PROPERTY`.
    Algorithms(Vec<AlgProperty>),
    /// `TPM_CAP_HANDLES` → `TPML_HANDLE`.
    Handles(Vec<Handle>),
    /// `TPM_CAP_COMMANDS` → `TPML_CCA`.
    Commands(Vec<CommandAttributes>),
    /// `TPM_CAP_PP_COMMANDS` → `TPML_CC`: commands needing physical presence.
    PpCommands(Vec<u32>),
    /// `TPM_CAP_AUDIT_COMMANDS` → `TPML_CC`: commands being audited.
    AuditCommands(Vec<u32>),
    /// `TPM_CAP_PCRS` → `TPML_PCR_SELECTION`: the current PCR allocation.
    Pcrs(PcrSelectionList),
    /// `TPM_CAP_TPM_PROPERTIES` → `TPML_TAGGED_TPM_PROPERTY`.
    TpmProperties(Vec<TaggedProperty>),
    /// `TPM_CAP_PCR_PROPERTIES` → `TPML_TAGGED_PCR_PROPERTY`.
    PcrProperties(Vec<TaggedPcrSelect>),
    /// `TPM_CAP_ECC_CURVES` → `TPML_ECC_CURVE` (`TPM_ECC_CURVE` ids).
    EccCurves(Vec<u16>),
    /// A capability group not modelled here, with its raw union bytes.
    Other {
        /// The `TPM_CAP` code.
        capability: u32,
        /// The undecoded `TPMU_CAPABILITIES` bytes.
        data: Vec<u8>,
    },
}

/// Reads a `TPML_*` of fixed-minimum-size elements, the count bounded by the
/// remaining input.
fn read_list<T: Unmarshal>(r: &mut Reader<'_>, min_elem: usize) -> Result<Vec<T>> {
    let count = r.list_count(min_elem)?;
    let mut v = Vec::with_capacity(count);
    for _ in 0..count {
        v.push(T::unmarshal(r)?);
    }
    Ok(v)
}

impl Capabilities {
    /// The `TPM_CAP` code of this capability group.
    pub fn capability(&self) -> u32 {
        match self {
            Capabilities::Algorithms(_) => cap::ALGS,
            Capabilities::Handles(_) => cap::HANDLES,
            Capabilities::Commands(_) => cap::COMMANDS,
            Capabilities::PpCommands(_) => cap::PP_COMMANDS,
            Capabilities::AuditCommands(_) => cap::AUDIT_COMMANDS,
            Capabilities::Pcrs(_) => cap::PCRS,
            Capabilities::TpmProperties(_) => cap::TPM_PROPERTIES,
            Capabilities::PcrProperties(_) => cap::PCR_PROPERTIES,
            Capabilities::EccCurves(_) => cap::ECC_CURVES,
            Capabilities::Other { capability, .. } => *capability,
        }
    }

    /// Decodes the `TPMU_CAPABILITIES` member selected by `capability` from
    /// `data`, which must contain exactly that member and nothing else.
    pub fn decode(capability: u32, data: &[u8]) -> Result<Self> {
        let mut r = Reader::new(data);
        let c = Self::unmarshal_body(capability, &mut r)?;
        r.expect_end()?;
        Ok(c)
    }

    /// Reads the union member selected by `capability` from `r`. An unmodelled
    /// capability consumes the rest of `r`.
    fn unmarshal_body(capability: u32, r: &mut Reader<'_>) -> Result<Self> {
        Ok(match capability {
            cap::ALGS => Capabilities::Algorithms(read_list(r, 6)?),
            cap::HANDLES => Capabilities::Handles(read_list(r, 4)?),
            cap::COMMANDS => Capabilities::Commands(read_list(r, 4)?),
            cap::PP_COMMANDS => Capabilities::PpCommands(read_list(r, 4)?),
            cap::AUDIT_COMMANDS => Capabilities::AuditCommands(read_list(r, 4)?),
            cap::PCRS => Capabilities::Pcrs(PcrSelectionList::unmarshal(r)?),
            cap::TPM_PROPERTIES => Capabilities::TpmProperties(read_list(r, 8)?),
            // tag (4) + sizeofSelect (1) at minimum.
            cap::PCR_PROPERTIES => Capabilities::PcrProperties(read_list(r, 5)?),
            cap::ECC_CURVES => Capabilities::EccCurves(read_list(r, 2)?),
            other => Capabilities::Other {
                capability: other,
                data: r.take(r.remaining())?.to_vec(),
            },
        })
    }
}

/// `TPMS_CAPABILITY_DATA`: the `TPM_CAP` selector followed by the union
/// member. An unmodelled capability consumes the rest of the reader.
impl crate::marshal::Sealed for Capabilities {}

impl Unmarshal for Capabilities {
    fn unmarshal(r: &mut Reader<'_>) -> Result<Self> {
        let capability = r.u32()?;
        Self::unmarshal_body(capability, r)
    }
}

/// One decoded `TPM2_GetCapability` response: the `moreData` flag and the
/// `capabilityData` (Part 3, §30.2).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct CapabilityPage {
    /// `moreData` — `true` if the TPM has further entries past the last one
    /// returned; ask again starting after it.
    pub more_data: bool,
    /// The decoded `capabilityData`.
    pub capabilities: Capabilities,
}

impl CapabilityPage {
    /// Parses a complete `TPM2_GetCapability` response parameter area,
    /// rejecting trailing bytes and a `moreData` that is not `0`/`1`.
    pub fn from_response(params: &[u8]) -> Result<Self> {
        let mut r = Reader::new(params);
        let page = Self::unmarshal(&mut r)?;
        r.expect_end()?;
        Ok(page)
    }
}

impl crate::marshal::Sealed for CapabilityPage {}

impl Unmarshal for CapabilityPage {
    fn unmarshal(r: &mut Reader<'_>) -> Result<Self> {
        let more_data = read_yes_no(r)?;
        let capabilities = Capabilities::unmarshal(r)?;
        Ok(CapabilityPage {
            more_data,
            capabilities,
        })
    }
}

/// Reads a `TPMI_YES_NO` (Part 2, §9.2), which admits only `0` and `1`.
pub(crate) fn read_yes_no(r: &mut Reader<'_>) -> Result<bool> {
    match r.u8()? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(Error::Malformed("TPMI_YES_NO is neither 0 nor 1")),
    }
}

/// A set of `TPM_PT` properties, e.g. as collected by
/// [`Tpm::get_all_properties`](crate::Tpm::get_all_properties).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TpmPropertyList(pub Vec<TaggedProperty>);

impl TpmPropertyList {
    /// The value of property `property` (a [`pt`] constant), if present.
    pub fn get(&self, property: u32) -> Option<u32> {
        self.0
            .iter()
            .find(|p| p.property == property)
            .map(|p| p.value)
    }

    /// `TPM_PT_MANUFACTURER`, if present.
    pub fn manufacturer(&self) -> Option<Manufacturer> {
        self.get(pt::MANUFACTURER).map(Manufacturer)
    }

    /// `TPM_PT_FIRMWARE_VERSION_1`/`_2`, if both are present.
    pub fn firmware_version(&self) -> Option<FirmwareVersion> {
        Some(FirmwareVersion {
            high: self.get(pt::FIRMWARE_VERSION_1)?,
            low: self.get(pt::FIRMWARE_VERSION_2)?,
        })
    }

    /// `TPM_PT_VENDOR_STRING_1..4` decoded as text: each word carries four
    /// big-endian ASCII octets (Part 2, §6.13); absent words count as empty,
    /// NULs are dropped, other non-printable octets become `?`, and trailing
    /// whitespace is trimmed.
    pub fn vendor_string(&self) -> String {
        vendor_string_from_words(&[
            self.get(pt::VENDOR_STRING_1).unwrap_or(0),
            self.get(pt::VENDOR_STRING_2).unwrap_or(0),
            self.get(pt::VENDOR_STRING_3).unwrap_or(0),
            self.get(pt::VENDOR_STRING_4).unwrap_or(0),
        ])
    }
}

/// Decodes `TPM_PT_VENDOR_STRING_*`-style words: each `UINT32` carries four
/// big-endian ASCII octets, with unused octets zero (Part 2, §6.13). NULs are
/// dropped, other non-printable octets become `?`, and trailing whitespace is
/// trimmed.
pub(crate) fn vendor_string_from_words(words: &[u32]) -> String {
    let mut s = String::new();
    for w in words {
        for b in w.to_be_bytes() {
            match b {
                0 => {}
                0x20..=0x7E => s.push(b as char),
                _ => s.push('?'),
            }
        }
    }
    let trimmed = s.trim_end().len();
    s.truncate(trimmed);
    s
}

/// `TPM_PT_MANUFACTURER` — the vendor id, four ASCII octets such as `"IBM "`
/// or `"INTC"` (Part 2, §6.13; TCG Vendor ID Registry).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Manufacturer(pub u32);

impl Manufacturer {
    /// The four raw octets, in wire order.
    pub const fn to_bytes(self) -> [u8; 4] {
        self.0.to_be_bytes()
    }
}

impl fmt::Display for Manufacturer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&vendor_string_from_words(&[self.0]))
    }
}

impl fmt::Debug for Manufacturer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = vendor_string_from_words(&[self.0]);
        write!(f, "Manufacturer(0x{:08x} {text:?})", self.0)
    }
}

/// `TPM_PT_FIRMWARE_VERSION_1` and `_2` — the vendor-defined firmware
/// version (Part 2, §6.13). The meaning of the words is vendor-specific;
/// many vendors put `major.minor` in the 16-bit halves of `high`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct FirmwareVersion {
    /// `TPM_PT_FIRMWARE_VERSION_1`.
    pub high: u32,
    /// `TPM_PT_FIRMWARE_VERSION_2`.
    pub low: u32,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::marshal::Marshal;
    use alloc::string::ToString;

    fn page(more: u8, capability: u32, body: &[u8]) -> Vec<u8> {
        let mut v = alloc::vec![more];
        capability.marshal(&mut v);
        v.extend_from_slice(body);
        v
    }

    #[test]
    fn decode_algorithms() {
        let body = [
            0, 0, 0, 2, 0x00, 0x0B, 0, 0, 0, 0x04, 0x00, 0x01, 0, 0, 0, 0x09,
        ];
        let p = CapabilityPage::from_response(&page(1, cap::ALGS, &body)).unwrap();
        assert!(p.more_data);
        let Capabilities::Algorithms(a) = p.capabilities else {
            panic!("wrong variant")
        };
        assert_eq!(a.len(), 2);
        assert_eq!(a[0].alg, Alg::SHA256);
        assert!(a[0].attributes.contains(AlgorithmAttributes::HASH));
        assert!(
            a[1].attributes
                .contains(AlgorithmAttributes::ASYMMETRIC | AlgorithmAttributes::OBJECT)
        );
    }

    #[test]
    fn decode_handles_commands_curves() {
        let body = [0, 0, 0, 1, 0x81, 0, 0, 1];
        let c = Capabilities::decode(cap::HANDLES, &body).unwrap();
        assert_eq!(c, Capabilities::Handles(alloc::vec![Handle(0x8100_0001)]));

        // TPM2_Startup (0x144) with cHandles=0, plus a vendor command.
        let body = [0, 0, 0, 2, 0, 0, 0x01, 0x44, 0x22, 0, 0x00, 0x01];
        let Capabilities::Commands(cc) = Capabilities::decode(cap::COMMANDS, &body).unwrap() else {
            panic!()
        };
        assert_eq!(cc[0].command_code(), 0x144);
        assert_eq!(cc[1].command_code(), 0x2000_0001);
        assert!(cc[1].contains(CommandAttributes::VENDOR));
        assert_eq!(cc[1].c_handles(), 1);

        let body = [0, 0, 0, 2, 0, 3, 0, 4];
        let c = Capabilities::decode(cap::ECC_CURVES, &body).unwrap();
        assert_eq!(c, Capabilities::EccCurves(alloc::vec![3, 4]));
        assert_eq!(c.capability(), cap::ECC_CURVES);
    }

    #[test]
    fn decode_properties_and_pcrs() {
        let body = [0, 0, 0, 1, 0, 0, 1, 5, 0x49, 0x42, 0x4D, 0x20];
        let Capabilities::TpmProperties(props) =
            Capabilities::decode(cap::TPM_PROPERTIES, &body).unwrap()
        else {
            panic!()
        };
        let list = TpmPropertyList(props);
        assert_eq!(list.manufacturer().unwrap().to_string(), "IBM");
        assert_eq!(list.get(pt::MANUFACTURER), Some(0x49424D20));
        assert!(list.firmware_version().is_none());

        let body = [0, 0, 0, 1, 0, 0, 0, 2, 3, 0x01, 0x80, 0x00];
        let Capabilities::PcrProperties(p) =
            Capabilities::decode(cap::PCR_PROPERTIES, &body).unwrap()
        else {
            panic!()
        };
        assert!(p[0].is_selected(0) && p[0].is_selected(15) && !p[0].is_selected(16));
        assert!(!p[0].is_selected(1000));
        assert_eq!(p[0].pcrs().collect::<Vec<_>>(), [0, 15]);

        let body = [0, 0, 0, 1, 0x00, 0x0B, 3, 0xFF, 0xFF, 0xFF];
        let Capabilities::Pcrs(sel) = Capabilities::decode(cap::PCRS, &body).unwrap() else {
            panic!()
        };
        assert_eq!(sel.0[0].hash, Alg::SHA256);
    }

    #[test]
    fn unknown_capability_kept_raw() {
        let c = Capabilities::decode(cap::ACT, &[1, 2, 3]).unwrap();
        assert_eq!(
            c,
            Capabilities::Other {
                capability: cap::ACT,
                data: alloc::vec![1, 2, 3]
            }
        );
    }

    #[test]
    fn hostile_inputs_rejected() {
        // Count far beyond the bytes present.
        assert!(Capabilities::decode(cap::HANDLES, &[0xFF, 0xFF, 0xFF, 0xFF]).is_err());
        assert!(
            Capabilities::decode(cap::TPM_PROPERTIES, &[0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0])
                .is_err()
        );
        // Trailing garbage.
        assert!(Capabilities::decode(cap::ECC_CURVES, &[0, 0, 0, 0, 9]).is_err());
        // Truncated count.
        assert!(Capabilities::decode(cap::ALGS, &[0, 0]).is_err());
        // PCR property whose select runs off the end.
        assert!(
            Capabilities::decode(cap::PCR_PROPERTIES, &[0, 0, 0, 1, 0, 0, 0, 0, 9, 1]).is_err()
        );
        // moreData must be a TPMI_YES_NO.
        assert!(CapabilityPage::from_response(&page(2, cap::ECC_CURVES, &[0, 0, 0, 0])).is_err());
        assert!(CapabilityPage::from_response(&[]).is_err());
    }

    #[test]
    fn vendor_strings() {
        assert_eq!(
            vendor_string_from_words(&[0x53575450, 0x4D000000, 0, 0]),
            "SWTPM"
        );
        assert_eq!(vendor_string_from_words(&[0x41FF2020]), "A?");
        assert_eq!(vendor_string_from_words(&[]), "");
    }
}
