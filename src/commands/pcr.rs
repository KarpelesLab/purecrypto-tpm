//! PCR commands: read banks, extend, event and reset a PCR.

use alloc::vec::Vec;

use crate::commands::PcrReadResult;
use crate::error::{Error, Result};
use crate::marshal::{Marshal, Reader, Unmarshal, marshal_tpm2b};
use crate::session::permanent_name;
use crate::tpm::{Auth, Tpm};
use crate::transport::Transport;
use crate::types::constants::{Alg, cc};
use crate::types::handles::Handle;
use crate::types::structures::{Buffer, PcrSelection, PcrSelectionList, read_digest_list};

impl<T: Transport> Tpm<T> {
    /// `TPM2_PCR_Read` — read the PCRs named by `selection`.
    pub fn pcr_read(&mut self, selection: &PcrSelectionList) -> Result<PcrReadResult> {
        let mut p = Vec::new();
        selection.marshal(&mut p);
        let resp = self.run(cc::PCR_READ, &[], &[], &p, &mut Auth::None, 0)?;
        let mut r = Reader::new(&resp.params);
        let update_counter = r.u32()?;
        let selection = PcrSelectionList::unmarshal(&mut r)?;
        let values = read_digest_list(&mut r)?;
        Ok(PcrReadResult {
            update_counter,
            selection,
            values,
        })
    }

    /// Convenience: read one PCR from one bank, returning its digest (or
    /// `None` if the TPM read back no value, e.g. an unallocated bank).
    pub fn pcr_read_one(&mut self, bank: Alg, pcr: u8) -> Result<Option<Buffer>> {
        let sel = PcrSelectionList(alloc::vec![PcrSelection::single(bank, pcr)]);
        let res = self.pcr_read(&sel)?;
        Ok(res.values.into_iter().next())
    }

    /// `TPM2_PCR_Extend` — extend `pcr` with one digest per bank in `digests`
    /// (`(bankAlg, digest)` pairs; each digest must be the bank hash's size).
    ///
    /// The PCR's auth is usually empty; pass `Auth::Password(b"")` for that.
    pub fn pcr_extend(
        &mut self,
        pcr: u32,
        digests: &[(Alg, &[u8])],
        auth: &mut Auth<'_>,
    ) -> Result<()> {
        let handle = Handle(pcr);
        // TPML_DIGEST_VALUES: count, then each TPMT_HA (alg || fixed digest).
        let mut p = Vec::new();
        (digests.len() as u32).marshal(&mut p);
        for (alg, dig) in digests {
            alg.marshal(&mut p);
            p.extend_from_slice(dig);
        }
        let name = permanent_name(handle);
        self.run(cc::PCR_EXTEND, &[handle], &[&name], &p, auth, 0)?;
        Ok(())
    }

    /// `TPM2_PCR_Reset` — reset `pcr` to its default value in every bank
    /// (Part 3, §22.8).
    ///
    /// Only PCRs the platform marks resettable from the current locality
    /// (see [`pt_pcr::RESET_L0`](crate::types::constants::pt_pcr::RESET_L0) in
    /// [`Tpm::pcr_properties`]) can be reset — on a PC-client TPM at locality
    /// 0 that is PCR 16 (debug) and 23 (application). Others fail with
    /// `TPM_RC_LOCALITY`. The PCR's auth is usually empty;
    /// pass `Auth::Password(b"")` for that.
    pub fn pcr_reset(&mut self, pcr: u32, auth: &mut Auth<'_>) -> Result<()> {
        let handle = Handle(pcr);
        let name = permanent_name(handle);
        self.run(cc::PCR_RESET, &[handle], &[&name], &[], auth, 0)?;
        Ok(())
    }

    /// `TPM2_PCR_Event` — have the TPM hash `event_data` with every bank's
    /// algorithm and extend each digest into `pcr` (Part 3, §22.5).
    ///
    /// Returns the digests computed (one per implemented hash, whether or not
    /// that bank is allocated). `event_data` is a `TPM2B_EVENT`, at most 1024
    /// bytes. Pass `TPM_RH_NULL`'s number (`0x4000_0007`) as `pcr` to only
    /// compute the digests without extending.
    pub fn pcr_event(
        &mut self,
        pcr: u32,
        event_data: &[u8],
        auth: &mut Auth<'_>,
    ) -> Result<Vec<TaggedDigest>> {
        if event_data.len() > MAX_EVENT_SIZE {
            return Err(Error::Usage("PCR_Event data exceeds 1024 bytes"));
        }
        let handle = Handle(pcr);
        let mut p = Vec::new();
        marshal_tpm2b(event_data, &mut p)?;
        let name = permanent_name(handle);
        let resp = self.run(cc::PCR_EVENT, &[handle], &[&name], &p, auth, 0)?;
        let mut r = Reader::new(&resp.params);
        let digests = read_digest_values(&mut r)?;
        r.expect_end()?;
        Ok(digests)
    }
}

/// The capacity of a `TPM2B_EVENT` buffer (Part 2, §10.4.7).
const MAX_EVENT_SIZE: usize = 1024;

/// `TPMT_HA` — a digest tagged with its hash algorithm (Part 2, §10.3.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TaggedDigest {
    /// `hashAlg`.
    pub alg: Alg,
    /// The digest, exactly `alg`'s digest size.
    pub digest: Buffer,
}

impl Unmarshal for TaggedDigest {
    /// Fails with [`Error::Malformed`] for a hash algorithm whose digest size
    /// this crate does not know, since the encoding is not self-delimiting.
    fn unmarshal(r: &mut Reader<'_>) -> Result<Self> {
        let alg = Alg::unmarshal(r)?;
        let size = alg
            .digest_size()
            .ok_or(Error::Malformed("TPMT_HA with an unknown hash algorithm"))?;
        Ok(TaggedDigest {
            alg,
            digest: Buffer(r.take(size)?.to_vec()),
        })
    }
}

/// Reads a `TPML_DIGEST_VALUES` (Part 2, §10.9.7): a counted list of
/// [`TaggedDigest`]s.
pub fn read_digest_values(r: &mut Reader<'_>) -> Result<Vec<TaggedDigest>> {
    // Each TPMT_HA is at least its 2-byte algorithm id.
    let count = r.list_count(2)?;
    let mut v = Vec::with_capacity(count);
    for _ in 0..count {
        v.push(TaggedDigest::unmarshal(r)?);
    }
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digest_values_parse() {
        let mut b = alloc::vec![0, 0, 0, 2, 0x00, 0x04];
        b.extend_from_slice(&[0x11; 20]);
        b.extend_from_slice(&[0x00, 0x0B]);
        b.extend_from_slice(&[0x22; 32]);
        let mut r = Reader::new(&b);
        let v = read_digest_values(&mut r).unwrap();
        assert!(r.is_empty());
        assert_eq!(v[0].alg, Alg::SHA1);
        assert_eq!(v[0].digest.len(), 20);
        assert_eq!(v[1].alg, Alg::SHA256);

        // Truncated digest, unknown algorithm, hostile count.
        assert!(read_digest_values(&mut Reader::new(&b[..b.len() - 1])).is_err());
        assert!(read_digest_values(&mut Reader::new(&[0, 0, 0, 1, 0x12, 0x34])).is_err());
        assert!(read_digest_values(&mut Reader::new(&[0xFF, 0xFF, 0xFF, 0xFF])).is_err());
    }
}
