//! Signing, signature verification, hashing and HMAC (Part 3, §15.4, §15.5,
//! §17, §20).
//!
//! * [`Tpm::sign`] / [`Tpm::verify_signature`] (§20.2, §20.1).
//! * [`Tpm::hash_with_ticket`] (§15.4) hashes up to one `TPM2B_MAX_BUFFER`
//!   and returns the hash-check ticket a *restricted* signing key needs.
//! * The hash sequence commands ([`Tpm::hash_sequence_start`],
//!   [`Tpm::sequence_update`], [`Tpm::sequence_complete`], §17) do the same
//!   for data of any length; [`Tpm::event_sequence_complete`] (§17.6)
//!   finishes an event sequence by extending a PCR.
//! * [`Tpm::hmac`] (§15.5) and [`Tpm::hmac_start`] (§17.2) compute an HMAC
//!   with a loaded keyed-hash key, in one shot or as a sequence.
//!
//! The TPM checks every hashed buffer: if it begins with
//! [`TPM_GENERATED_VALUE`](crate::types::attest::TPM_GENERATED_VALUE), the
//! returned ticket is null, so a restricted key cannot be tricked into signing
//! a forged attestation.

use alloc::vec::Vec;

use crate::command::Command;
use crate::commands::pcr::{TaggedDigest, read_digest_values};
use crate::error::{Error, Result};
use crate::marshal::{Marshal, Reader, Unmarshal, marshal_tpm2b};
use crate::session::permanent_name;
use crate::tpm::{Auth, Tpm};
use crate::transport::Transport;
use crate::types::constants::{Alg, cc, st};
use crate::types::handles::Handle;
use crate::types::signature::{SigScheme, Signature, Ticket};
use crate::types::structures::Buffer;

/// A digest computed by the TPM together with its `TPMT_TK_HASHCHECK`
/// ticket: the outcome of [`Tpm::hash_with_ticket`] and
/// [`Tpm::sequence_complete`].
///
/// Pass `digest` and `validation` to [`Tpm::sign`] to sign with a restricted
/// key. The ticket is null (see [`Ticket::is_null`]) when the hierarchy was
/// `TPM_RH_NULL`, the data began with `TPM_GENERATED_VALUE`, or the sequence
/// was an HMAC sequence.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct TicketedDigest {
    /// The digest (or HMAC, for an HMAC sequence).
    pub digest: Buffer,
    /// The hash-check ticket.
    pub validation: Ticket,
}

/// The Name of a hash, HMAC or event sequence object, as bound into an HMAC
/// session's `cpHash`: the Empty Buffer. A sequence has no public area to
/// hash (its `nameAlg` is `TPM_ALG_NULL`), and unlike permanent handles its
/// Name is not its handle value (Part 1, §16; the reference implementation's
/// `EntityGetName` returns an empty Name for such an object).
const SEQUENCE_NAME: &[u8] = &[];

fn tpm2b(data: &[u8], out: &mut Vec<u8>, what: &'static str) -> Result<()> {
    marshal_tpm2b(data, out).map_err(|_| Error::Usage(what))
}

impl<T: Transport> Tpm<T> {
    /// `TPM2_Sign` (Part 3, §20.2): sign `digest` with the loaded key `key`
    /// (authorized via `auth`, with the key's Name `key_name`).
    ///
    /// `scheme` must be concrete when the key's own scheme is `NULL`, and
    /// [`SigScheme::Null`] or identical to the key's scheme otherwise.
    /// `validation` is [`Ticket::null_hashcheck`] for an unrestricted key; a
    /// restricted key requires the ticket from [`hash_with_ticket`] or
    /// [`sequence_complete`] proving the TPM computed `digest` itself.
    ///
    /// [`hash_with_ticket`]: Tpm::hash_with_ticket
    /// [`sequence_complete`]: Tpm::sequence_complete
    pub fn sign(
        &mut self,
        key: Handle,
        key_name: &[u8],
        digest: &[u8],
        scheme: &SigScheme,
        validation: &Ticket,
        auth: &mut Auth<'_>,
    ) -> Result<Signature> {
        // One marshalling path with `Command::sign`, whose cpHash a policy
        // may have bound.
        let cmd = Command::sign(key, key_name, digest, scheme, validation)?;
        let resp = self.run_command(&cmd, auth, 0)?;
        let mut r = Reader::new(&resp.params);
        Signature::unmarshal(&mut r)
    }

    /// `TPM2_VerifySignature` (Part 3, §20.1): have the TPM check `signature`
    /// over `digest` with the loaded public key `key`. Needs no
    /// authorization.
    ///
    /// Returns the `TPMT_TK_VERIFIED` ticket on success. A bad signature is a
    /// TPM error (`TPM_RC_SIGNATURE`).
    pub fn verify_signature(
        &mut self,
        key: Handle,
        digest: &[u8],
        signature: &Signature,
    ) -> Result<Ticket> {
        let mut p = Vec::new();
        tpm2b(digest, &mut p, "digest too long")?;
        signature.marshal(&mut p);
        let resp = self.run(cc::VERIFY_SIGNATURE, &[key], &[], &p, &mut Auth::None, 0)?;
        let mut r = Reader::new(&resp.params);
        Ticket::unmarshal_tagged(&mut r, st::VERIFIED)
    }

    /// `TPM2_Hash` (Part 3, §15.4): hash `data` (at most one
    /// `TPM2B_MAX_BUFFER`, usually 1024 bytes) with `hash_alg`, returning the
    /// digest and a hash-check ticket for `hierarchy`. Needs no
    /// authorization.
    ///
    /// Pass a real hierarchy (e.g. [`rh::OWNER`]) to get a ticket that lets a
    /// restricted key in that hierarchy sign the digest, or [`rh::NULL`] for
    /// a plain digest. Use the hash sequence commands for longer data.
    ///
    /// [`rh::OWNER`]: crate::types::constants::rh::OWNER
    /// [`rh::NULL`]: crate::types::constants::rh::NULL
    pub fn hash_with_ticket(
        &mut self,
        data: &[u8],
        hash_alg: Alg,
        hierarchy: Handle,
    ) -> Result<TicketedDigest> {
        let mut p = Vec::new();
        tpm2b(data, &mut p, "data too long")?;
        hash_alg.marshal(&mut p);
        hierarchy.marshal(&mut p);
        let resp = self.run(cc::HASH, &[], &[], &p, &mut Auth::None, 0)?;
        read_ticketed_digest(&resp.params)
    }

    /// `TPM2_HashSequenceStart` (Part 3, §17.3): start a hash sequence with
    /// `hash_alg`, returning the sequence object's handle. Needs no
    /// authorization.
    ///
    /// `seq_auth` becomes the sequence's auth value, which
    /// [`sequence_update`](Tpm::sequence_update) and
    /// [`sequence_complete`](Tpm::sequence_complete) must present.
    /// `TPM_ALG_NULL` starts an *event* sequence, which hashes with every
    /// implemented algorithm and is finished by
    /// [`event_sequence_complete`](Tpm::event_sequence_complete).
    pub fn hash_sequence_start(&mut self, seq_auth: &[u8], hash_alg: Alg) -> Result<Handle> {
        let mut p = Vec::new();
        tpm2b(seq_auth, &mut p, "sequence auth too long")?;
        hash_alg.marshal(&mut p);
        let resp = self.run(cc::HASH_SEQUENCE_START, &[], &[], &p, &mut Auth::None, 1)?;
        Ok(resp.handles[0])
    }

    /// `TPM2_HMAC_Start` (Part 3, §17.2): start an HMAC sequence with the
    /// loaded keyed-hash key `key` (authorized via `auth`), returning the
    /// sequence handle.
    ///
    /// `hash_alg` may be `TPM_ALG_NULL` to use the key's own scheme hash.
    /// `seq_auth` becomes the sequence's auth value. The result from
    /// [`sequence_complete`](Tpm::sequence_complete) is the HMAC, with a null
    /// ticket.
    pub fn hmac_start(
        &mut self,
        key: Handle,
        key_name: &[u8],
        seq_auth: &[u8],
        hash_alg: Alg,
        auth: &mut Auth<'_>,
    ) -> Result<Handle> {
        let mut p = Vec::new();
        tpm2b(seq_auth, &mut p, "sequence auth too long")?;
        hash_alg.marshal(&mut p);
        let resp = self.run(cc::HMAC_START, &[key], &[key_name], &p, auth, 1)?;
        Ok(resp.handles[0])
    }

    /// `TPM2_SequenceUpdate` (Part 3, §17.4): feed `data` (at most one
    /// `TPM2B_MAX_BUFFER`) into the hash or HMAC sequence `sequence`,
    /// authorized via `auth` with the sequence's auth value.
    pub fn sequence_update(
        &mut self,
        sequence: Handle,
        data: &[u8],
        auth: &mut Auth<'_>,
    ) -> Result<()> {
        let mut p = Vec::new();
        tpm2b(data, &mut p, "data too long")?;
        self.run(
            cc::SEQUENCE_UPDATE,
            &[sequence],
            &[SEQUENCE_NAME],
            &p,
            auth,
            0,
        )?;
        Ok(())
    }

    /// `TPM2_SequenceComplete` (Part 3, §17.5): add the final `data` (may be
    /// empty) to `sequence` and return the digest (or HMAC). The sequence
    /// object is flushed.
    ///
    /// For a hash sequence the ticket is a hash-check ticket for
    /// `hierarchy`, as from [`hash_with_ticket`](Tpm::hash_with_ticket).
    pub fn sequence_complete(
        &mut self,
        sequence: Handle,
        data: &[u8],
        hierarchy: Handle,
        auth: &mut Auth<'_>,
    ) -> Result<TicketedDigest> {
        let mut p = Vec::new();
        tpm2b(data, &mut p, "data too long")?;
        hierarchy.marshal(&mut p);
        let resp = self.run(
            cc::SEQUENCE_COMPLETE,
            &[sequence],
            &[SEQUENCE_NAME],
            &p,
            auth,
            0,
        )?;
        read_ticketed_digest(&resp.params)
    }

    /// `TPM2_EventSequenceComplete` (Part 3, §17.6): add the final `data`
    /// (may be empty) to the event sequence `sequence` (one started by
    /// [`hash_sequence_start`](Tpm::hash_sequence_start) with
    /// `TPM_ALG_NULL`), extend the resulting digests into `pcr`, and return
    /// one digest per hash algorithm the TPM implements. The sequence
    /// object is flushed.
    ///
    /// Each allocated PCR bank of `pcr` is extended with the digest of its
    /// algorithm. `pcr` may be `TPM_RH_NULL` to only compute the digests.
    ///
    /// Two handles need authorization, in this order: `pcr` (its auth value,
    /// usually empty) and `sequence` (the `seq_auth` given at start). `auth`
    /// carries both, normally as an [`Auth::Multi`] of two
    /// [`AuthEntry`](crate::AuthEntry) items.
    pub fn event_sequence_complete(
        &mut self,
        pcr: Handle,
        sequence: Handle,
        data: &[u8],
        auth: &mut Auth<'_>,
    ) -> Result<Vec<TaggedDigest>> {
        let mut p = Vec::new();
        tpm2b(data, &mut p, "data too long")?;
        let pcr_name = permanent_name(pcr);
        let resp = self.run(
            cc::EVENT_SEQUENCE_COMPLETE,
            &[pcr, sequence],
            &[&pcr_name, SEQUENCE_NAME],
            &p,
            auth,
            0,
        )?;
        let mut r = Reader::new(&resp.params);
        let digests = read_digest_values(&mut r)?;
        r.expect_end()?;
        Ok(digests)
    }

    /// `TPM2_HMAC` (Part 3, §15.5): HMAC `data` (at most one
    /// `TPM2B_MAX_BUFFER`) with the loaded keyed-hash key `key` (authorized
    /// via `auth`). `hash_alg` may be `TPM_ALG_NULL` to use the key's scheme
    /// hash.
    pub fn hmac(
        &mut self,
        key: Handle,
        key_name: &[u8],
        data: &[u8],
        hash_alg: Alg,
        auth: &mut Auth<'_>,
    ) -> Result<Buffer> {
        let mut p = Vec::new();
        tpm2b(data, &mut p, "data too long")?;
        hash_alg.marshal(&mut p);
        let resp = self.run(cc::HMAC, &[key], &[key_name], &p, auth, 0)?;
        let mut r = Reader::new(&resp.params);
        Ok(Buffer(r.tpm2b()?.to_vec()))
    }
}

/// `TPM2B_DIGEST || TPMT_TK_HASHCHECK`.
fn read_ticketed_digest(params: &[u8]) -> Result<TicketedDigest> {
    let mut r = Reader::new(params);
    let digest = Buffer(r.tpm2b()?.to_vec());
    let validation = Ticket::unmarshal_tagged(&mut r, st::HASHCHECK)?;
    Ok(TicketedDigest { digest, validation })
}
