//! Attestation structures: `TPMS_ATTEST` and the `TPMU_ATTEST` union (Part 2,
//! §10.12).
//!
//! Every TPM attestation (`TPM2_Quote`, `TPM2_Certify`,
//! `TPM2_CertifyCreation`, `TPM2_GetTime`, `TPM2_NV_Certify`, the audit
//! digests) signs a marshalled `TPMS_ATTEST`. It begins with
//! [`TPM_GENERATED_VALUE`], which a restricted signing key refuses to sign
//! over any externally supplied data, so a valid signature over such a
//! structure proves the TPM produced its contents.
//!
//! Commands return the attestation as `TPM2B_ATTEST` bytes: keep those bytes
//! verbatim (the signature covers them) and parse them with
//! [`Attest::from_bytes`].

use alloc::vec::Vec;

use crate::error::{Error, Result};
use crate::marshal::{Marshal, Reader, Unmarshal};
use crate::types::constants::{Alg, st};
use crate::types::structures::{Buffer, PcrSelectionList};

/// `TPM_GENERATED_VALUE` (Part 2, §6.2): the magic that starts every
/// `TPMS_ATTEST` the TPM creates (`0xFF 'T' 'C' 'G'`).
pub const TPM_GENERATED_VALUE: u32 = 0xFF54_4347;

/// Reads a `TPMI_YES_NO`, rejecting anything but 0 and 1.
fn read_yes_no(r: &mut Reader<'_>) -> Result<bool> {
    match r.u8()? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(Error::Malformed("TPMI_YES_NO is neither 0 nor 1")),
    }
}

/// `TPMS_CLOCK_INFO` (Part 2, §10.11.1): the TPM clock at the time of the
/// attestation.
///
/// In an attestation by a key outside the endorsement and platform
/// hierarchies, `reset_count`, `restart_count` and the firmware version are
/// obfuscated by the TPM (Part 1, §36.7), so only compare them between
/// attestations by the same key.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ClockInfo {
    /// Milliseconds the TPM has been powered since its clock was last set.
    pub clock: u64,
    /// Number of TPM resets since the last `TPM2_Clear`.
    pub reset_count: u32,
    /// Number of restarts / resumes since the last reset.
    pub restart_count: u32,
    /// `true` if `clock` has not gone backwards since it was last reported
    /// (no unorderly shutdown lost an update).
    pub safe: bool,
}

impl crate::marshal::Sealed for ClockInfo {}

impl Marshal for ClockInfo {
    fn marshal(&self, out: &mut Vec<u8>) {
        self.clock.marshal(out);
        self.reset_count.marshal(out);
        self.restart_count.marshal(out);
        (self.safe as u8).marshal(out);
    }
}

impl Unmarshal for ClockInfo {
    fn unmarshal(r: &mut Reader<'_>) -> Result<Self> {
        Ok(ClockInfo {
            clock: r.u64()?,
            reset_count: r.u32()?,
            restart_count: r.u32()?,
            safe: read_yes_no(r)?,
        })
    }
}

/// `TPMS_QUOTE_INFO` (Part 2, §10.12.4): what a `TPM2_Quote` attests.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct QuoteInfo {
    /// The PCRs that were quoted.
    pub pcr_select: PcrSelectionList,
    /// The hash, with the signing scheme's digest, of the selected PCR
    /// values concatenated in selection order.
    pub pcr_digest: Buffer,
}

/// `TPMS_CERTIFY_INFO` (Part 2, §10.12.3): what a `TPM2_Certify` attests.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct CertifyInfo {
    /// Name of the certified object.
    pub name: Buffer,
    /// Qualified Name of the certified object.
    pub qualified_name: Buffer,
}

/// `TPMS_CREATION_INFO` (Part 2, §10.12.7): what a `TPM2_CertifyCreation`
/// attests.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct CreationInfo {
    /// Name of the object.
    pub object_name: Buffer,
    /// `creationHash`: the hash of the object's `TPMS_CREATION_DATA`.
    pub creation_hash: Buffer,
}

/// `TPMS_COMMAND_AUDIT_INFO` (Part 2, §10.12.5).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct CommandAuditInfo {
    /// The monotonic audit counter.
    pub audit_counter: u64,
    /// Hash algorithm of the audit digest.
    pub digest_alg: Alg,
    /// The current command-audit digest.
    pub audit_digest: Buffer,
    /// Digest of the list of audited command codes.
    pub command_digest: Buffer,
}

/// `TPMS_SESSION_AUDIT_INFO` (Part 2, §10.12.6).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct SessionAuditInfo {
    /// `true` if every command in the audit was executed exclusively in the
    /// session.
    pub exclusive_session: bool,
    /// The session's audit digest.
    pub session_digest: Buffer,
}

/// `TPMS_TIME_ATTEST_INFO` (Part 2, §10.12.2): what a `TPM2_GetTime`
/// attests.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct TimeAttestInfo {
    /// `TPMS_TIME_INFO.time`: milliseconds since the last TPM reset.
    pub time: u64,
    /// `TPMS_TIME_INFO.clockInfo`.
    pub clock_info: ClockInfo,
    /// The firmware version (not obfuscated here, unlike in the enclosing
    /// header).
    pub firmware_version: u64,
}

/// `TPMS_NV_CERTIFY_INFO` (Part 2, §10.12.8): what a `TPM2_NV_Certify`
/// attests.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct NvCertifyInfo {
    /// Name of the NV index.
    pub index_name: Buffer,
    /// Offset of the certified range within the index.
    pub offset: u16,
    /// The certified contents.
    pub nv_contents: Buffer,
}

/// `TPMS_NV_DIGEST_CERTIFY_INFO` (Part 2, §10.12.9): an NV certification
/// that carries a digest of the whole index instead of its contents.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct NvDigestCertifyInfo {
    /// Name of the NV index.
    pub index_name: Buffer,
    /// Digest of the index contents.
    pub nv_digest: Buffer,
}

/// `TPMU_ATTEST` (Part 2, §10.12.11), selected by the `TPMI_ST_ATTEST`
/// type of the enclosing [`Attest`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Attested {
    /// `TPM_ST_ATTEST_CERTIFY`.
    Certify(CertifyInfo),
    /// `TPM_ST_ATTEST_CREATION`.
    Creation(CreationInfo),
    /// `TPM_ST_ATTEST_QUOTE`.
    Quote(QuoteInfo),
    /// `TPM_ST_ATTEST_COMMAND_AUDIT`.
    CommandAudit(CommandAuditInfo),
    /// `TPM_ST_ATTEST_SESSION_AUDIT`.
    SessionAudit(SessionAuditInfo),
    /// `TPM_ST_ATTEST_TIME`.
    Time(TimeAttestInfo),
    /// `TPM_ST_ATTEST_NV`.
    Nv(NvCertifyInfo),
    /// `TPM_ST_ATTEST_NV_DIGEST`.
    NvDigest(NvDigestCertifyInfo),
}

impl Attested {
    /// The `TPMI_ST_ATTEST` type of this member (a [`st`] constant).
    pub const fn attest_type(&self) -> u16 {
        match self {
            Attested::Certify(_) => st::ATTEST_CERTIFY,
            Attested::Creation(_) => st::ATTEST_CREATION,
            Attested::Quote(_) => st::ATTEST_QUOTE,
            Attested::CommandAudit(_) => st::ATTEST_COMMAND_AUDIT,
            Attested::SessionAudit(_) => st::ATTEST_SESSION_AUDIT,
            Attested::Time(_) => st::ATTEST_TIME,
            Attested::Nv(_) => st::ATTEST_NV,
            Attested::NvDigest(_) => st::ATTEST_NV_DIGEST,
        }
    }

    fn unmarshal_for(type_: u16, r: &mut Reader<'_>) -> Result<Self> {
        Ok(match type_ {
            st::ATTEST_CERTIFY => Attested::Certify(CertifyInfo {
                name: Buffer::unmarshal(r)?,
                qualified_name: Buffer::unmarshal(r)?,
            }),
            st::ATTEST_CREATION => Attested::Creation(CreationInfo {
                object_name: Buffer::unmarshal(r)?,
                creation_hash: Buffer::unmarshal(r)?,
            }),
            st::ATTEST_QUOTE => Attested::Quote(QuoteInfo {
                pcr_select: PcrSelectionList::unmarshal(r)?,
                pcr_digest: Buffer::unmarshal(r)?,
            }),
            st::ATTEST_COMMAND_AUDIT => Attested::CommandAudit(CommandAuditInfo {
                audit_counter: r.u64()?,
                digest_alg: Alg::unmarshal(r)?,
                audit_digest: Buffer::unmarshal(r)?,
                command_digest: Buffer::unmarshal(r)?,
            }),
            st::ATTEST_SESSION_AUDIT => Attested::SessionAudit(SessionAuditInfo {
                exclusive_session: read_yes_no(r)?,
                session_digest: Buffer::unmarshal(r)?,
            }),
            st::ATTEST_TIME => Attested::Time(TimeAttestInfo {
                time: r.u64()?,
                clock_info: ClockInfo::unmarshal(r)?,
                firmware_version: r.u64()?,
            }),
            st::ATTEST_NV => Attested::Nv(NvCertifyInfo {
                index_name: Buffer::unmarshal(r)?,
                offset: r.u16()?,
                nv_contents: Buffer::unmarshal(r)?,
            }),
            st::ATTEST_NV_DIGEST => Attested::NvDigest(NvDigestCertifyInfo {
                index_name: Buffer::unmarshal(r)?,
                nv_digest: Buffer::unmarshal(r)?,
            }),
            _ => return Err(Error::Malformed("unknown TPMS_ATTEST type")),
        })
    }
}

impl crate::marshal::Sealed for Attested {}

impl Marshal for Attested {
    fn marshal(&self, out: &mut Vec<u8>) {
        match self {
            Attested::Certify(c) => {
                c.name.marshal(out);
                c.qualified_name.marshal(out);
            }
            Attested::Creation(c) => {
                c.object_name.marshal(out);
                c.creation_hash.marshal(out);
            }
            Attested::Quote(q) => {
                q.pcr_select.marshal(out);
                q.pcr_digest.marshal(out);
            }
            Attested::CommandAudit(a) => {
                a.audit_counter.marshal(out);
                a.digest_alg.marshal(out);
                a.audit_digest.marshal(out);
                a.command_digest.marshal(out);
            }
            Attested::SessionAudit(a) => {
                (a.exclusive_session as u8).marshal(out);
                a.session_digest.marshal(out);
            }
            Attested::Time(t) => {
                t.time.marshal(out);
                t.clock_info.marshal(out);
                t.firmware_version.marshal(out);
            }
            Attested::Nv(n) => {
                n.index_name.marshal(out);
                n.offset.marshal(out);
                n.nv_contents.marshal(out);
            }
            Attested::NvDigest(n) => {
                n.index_name.marshal(out);
                n.nv_digest.marshal(out);
            }
        }
    }
}

/// `TPMS_ATTEST` (Part 2, §10.12.12): the signed body of every attestation.
///
/// The `magic` is not stored: parsing rejects anything but
/// [`TPM_GENERATED_VALUE`], and marshalling always writes it. The `type` is
/// implied by [`attested`](Self::attested) (see [`Attest::attest_type`]).
///
/// A parsed `Attest` says nothing until its signature is checked; see
/// [`crate::verify`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Attest {
    /// Qualified Name of the signing key (empty when signed with a `NULL`
    /// key).
    pub qualified_signer: Buffer,
    /// The caller's `qualifyingData` (e.g. a freshness nonce), echoed back.
    pub extra_data: Buffer,
    /// The TPM clock.
    pub clock_info: ClockInfo,
    /// TPM-vendor-specific firmware version (obfuscated for keys outside
    /// the endorsement and platform hierarchies).
    pub firmware_version: u64,
    /// The type-specific body.
    pub attested: Attested,
}

impl Attest {
    /// The `TPMI_ST_ATTEST` type (a [`st`] constant).
    pub const fn attest_type(&self) -> u16 {
        self.attested.attest_type()
    }

    /// Parses a complete `TPMS_ATTEST`, e.g. the contents of the
    /// `TPM2B_ATTEST` a quote returned. Trailing bytes are an error, so a
    /// successful parse re-marshals to exactly `bytes`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes);
        let a = Attest::unmarshal(&mut r)?;
        if !r.is_empty() {
            return Err(Error::Malformed("trailing bytes after TPMS_ATTEST"));
        }
        Ok(a)
    }

    /// The quote body, if this is a quote.
    pub fn quote(&self) -> Option<&QuoteInfo> {
        match &self.attested {
            Attested::Quote(q) => Some(q),
            _ => None,
        }
    }
}

impl crate::marshal::Sealed for Attest {}

impl Marshal for Attest {
    fn marshal(&self, out: &mut Vec<u8>) {
        TPM_GENERATED_VALUE.marshal(out);
        self.attest_type().marshal(out);
        self.qualified_signer.marshal(out);
        self.extra_data.marshal(out);
        self.clock_info.marshal(out);
        self.firmware_version.marshal(out);
        self.attested.marshal(out);
    }
}

impl Unmarshal for Attest {
    fn unmarshal(r: &mut Reader<'_>) -> Result<Self> {
        if r.u32()? != TPM_GENERATED_VALUE {
            return Err(Error::Malformed(
                "TPMS_ATTEST magic is not TPM_GENERATED_VALUE",
            ));
        }
        let type_ = r.u16()?;
        let qualified_signer = Buffer::unmarshal(r)?;
        let extra_data = Buffer::unmarshal(r)?;
        let clock_info = ClockInfo::unmarshal(r)?;
        let firmware_version = r.u64()?;
        let attested = Attested::unmarshal_for(type_, r)?;
        Ok(Attest {
            qualified_signer,
            extra_data,
            clock_info,
            firmware_version,
            attested,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::structures::PcrSelection;

    fn header(attested: Attested) -> Attest {
        Attest {
            qualified_signer: Buffer(alloc::vec![0x00, 0x0B, 1, 2, 3]),
            extra_data: Buffer(alloc::vec![0xAA; 16]),
            clock_info: ClockInfo {
                clock: 0x0102_0304_0506_0708,
                reset_count: 3,
                restart_count: 4,
                safe: true,
            },
            firmware_version: 0x2019_1023_0016_3636,
            attested,
        }
    }

    fn all() -> Vec<Attest> {
        let b = |n: usize, v: u8| Buffer(alloc::vec![v; n]);
        alloc::vec![
            header(Attested::Quote(QuoteInfo {
                pcr_select: PcrSelectionList(alloc::vec![
                    PcrSelection::single(Alg::SHA256, 0),
                    PcrSelection::single(Alg::SHA1, 7),
                ]),
                pcr_digest: b(32, 1),
            })),
            header(Attested::Certify(CertifyInfo {
                name: b(34, 2),
                qualified_name: b(34, 3),
            })),
            header(Attested::Creation(CreationInfo {
                object_name: b(34, 4),
                creation_hash: b(32, 5),
            })),
            header(Attested::CommandAudit(CommandAuditInfo {
                audit_counter: 9,
                digest_alg: Alg::SHA256,
                audit_digest: b(32, 6),
                command_digest: b(32, 7),
            })),
            header(Attested::SessionAudit(SessionAuditInfo {
                exclusive_session: true,
                session_digest: b(32, 8),
            })),
            header(Attested::Time(TimeAttestInfo {
                time: 12345,
                clock_info: ClockInfo::default(),
                firmware_version: 42,
            })),
            header(Attested::Nv(NvCertifyInfo {
                index_name: b(34, 9),
                offset: 4,
                nv_contents: b(8, 10),
            })),
            header(Attested::NvDigest(NvDigestCertifyInfo {
                index_name: b(34, 11),
                nv_digest: b(32, 12),
            })),
        ]
    }

    #[test]
    fn round_trips_every_type() {
        for a in all() {
            let bytes = a.to_bytes();
            assert_eq!(&bytes[..4], &[0xFF, 0x54, 0x43, 0x47]);
            assert_eq!(u16::from_be_bytes([bytes[4], bytes[5]]), a.attest_type());
            assert_eq!(Attest::from_bytes(&bytes).unwrap(), a);
        }
    }

    #[test]
    fn truncation_is_rejected() {
        for a in all() {
            let bytes = a.to_bytes();
            for n in 0..bytes.len() {
                assert!(Attest::from_bytes(&bytes[..n]).is_err(), "prefix {n}");
            }
        }
    }

    #[test]
    fn trailing_bytes_rejected() {
        let mut bytes = all()[0].to_bytes();
        bytes.push(0);
        assert!(Attest::from_bytes(&bytes).is_err());
    }

    #[test]
    fn bad_magic_rejected() {
        let mut bytes = all()[0].to_bytes();
        bytes[0] = 0xFE;
        assert!(Attest::from_bytes(&bytes).is_err());
    }

    #[test]
    fn bad_type_rejected() {
        let mut bytes = all()[0].to_bytes();
        // TPM_ST_CREATION is a ticket tag, not an attestation type.
        bytes[4..6].copy_from_slice(&st::CREATION.to_be_bytes());
        assert!(Attest::from_bytes(&bytes).is_err());
    }

    #[test]
    fn bad_yes_no_rejected() {
        let a = header(Attested::Time(TimeAttestInfo::default()));
        let mut bytes = a.to_bytes();
        // clockInfo.safe sits right after magic, type, the two TPM2Bs, clock,
        // resetCount and restartCount.
        let safe_at = 4 + 2 + (2 + 5) + (2 + 16) + 8 + 4 + 4;
        assert_eq!(bytes[safe_at], 1);
        bytes[safe_at] = 2;
        assert!(Attest::from_bytes(&bytes).is_err());
    }

    #[test]
    fn quote_accessor() {
        let v = all();
        assert!(v[0].quote().is_some());
        assert!(v[1].quote().is_none());
    }
}
