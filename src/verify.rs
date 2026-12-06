//! Host-side verification of TPM signatures and quotes, without a TPM.
//!
//! A relying party that receives a signature or a quote checks it against the
//! signing key's public area ([`Public`]) using [`purecrypto`]:
//!
//! * [`verify_signature`] / [`verify_digest`] check a [`Signature`] made by
//!   `TPM2_Sign`, `TPM2_Quote`, `TPM2_Certify`, … over a message or a
//!   digest. RSASSA (PKCS#1 v1.5) and RSA-PSS with SHA-1/SHA-256/SHA-384/
//!   SHA-512, and ECDSA and EC-Schnorr on NIST P-256, P-384 and P-521 (and
//!   EC-Schnorr on the SM2 curve), are supported.
//! * [`verify_ecdaa`] checks an ECDAA signature (`TPM2_Commit` + `TPM2_Sign`)
//!   against the commitments the TPM returned, and
//!   [`ecdaa_basename_point`] computes the basename point `TPM2_Commit`
//!   derives from `s2`.
//! * [`verify_hmac`] checks an HMAC "signature" for a caller who knows the
//!   key.
//! * [`verify_quote`] checks a `TPM2_Quote`: the signature over the
//!   attestation, the freshness nonce, the PCR selection and the PCR digest
//!   recomputed from expected PCR values ([`pcr_digest`]).
//! * [`verify_certify`], [`verify_nv_certify`] and [`verify_time`] check a
//!   `TPM2_Certify`, `TPM2_NV_Certify` (contents or digest form) or
//!   `TPM2_GetTime` result: the signature, the nonce, the attestation type
//!   and (for the certifications) the certified Name and contents. [`verify_attestation`] does the
//!   type-independent part for any other attestation (e.g. the audit
//!   digests).
//!
//! What these functions do **not** decide is whether the key deserves trust.
//! For attestation the key must be a restricted signing key (an AK) that you
//! have tied to a genuine TPM, e.g. via an EK credential and
//! `TPM2_ActivateCredential`, or a `TPM2_Certify` by a key you already
//! trust. A signature by an unrestricted key proves nothing about the TPM's
//! state, because such a key will sign any digest, including one of a forged
//! `TPMS_ATTEST`.
//!
//! # EC-Schnorr
//!
//! The TPM's EC-Schnorr (Part 1, §C.4.3; the reference implementation's
//! `SignEcSchnorr`) signs as `R = [k]G`, `r = H(x(R) || digest)` truncated
//! to the byte length of the group order `n`, `s = k + r·d mod n`; it is
//! verified by recomputing `x([s]G - [r]Q)`. The point arithmetic for this
//! (and for [`verify_ecdaa`]) is done here on public values only, not in
//! constant time.
//!
//! # RSA-PSS salt length
//!
//! TPMs differ on the PSS salt length (the reference implementation uses the
//! digest size; older ones use the largest salt the modulus allows), so
//! the salt length is recovered from the signature, as RFC 8017 §9.1.2
//! permits.

use alloc::vec::Vec;
use core::fmt;

use purecrypto::bignum::BoxedUint;
use purecrypto::ec::BoxedCurve;
use purecrypto::ec::{BoxedEcdsaPublicKey, BoxedEcdsaSignature, CurveId};
use purecrypto::hash::{Sha1, Sha256, Sha384, Sha512};
use purecrypto::rsa::{BoxedRsaPublicKey, Pkcs1Digest};

use crate::crypto;
use crate::error::Error;
use crate::types::attest::{Attest, Attested};
use crate::types::attributes::ObjectAttributes;
use crate::types::constants::Alg;
use crate::types::nv::NvPublic;
use crate::types::signature::{EccPoint, Signature};
use crate::types::structures::{
    Buffer, EccPublicKey, PcrSelectionList, Public, RsaPublicKey, ecc_curve,
};

/// Why a host-side verification failed.
#[derive(Debug)]
#[non_exhaustive]
pub enum VerifyError {
    /// The signature is invalid for this key and data.
    BadSignature,
    /// The signature kind does not fit the key (e.g. an ECDSA signature with
    /// an RSA key), or the key cannot sign.
    KeyMismatch(&'static str),
    /// The key, curve, scheme or hash is one this module does not verify.
    Unsupported(&'static str),
    /// The digest is not the size of the signature's hash.
    DigestLength,
    /// The attestation is not of the expected type (e.g. not a quote).
    WrongAttestType,
    /// The attestation's `extraData` is not the expected nonce.
    NonceMismatch,
    /// The quote covers different PCRs than expected, or the number of PCR
    /// values given does not match the selection.
    PcrSelectionMismatch,
    /// The quote's `pcrDigest` does not match the expected PCR values.
    PcrDigestMismatch,
    /// The certified object or NV index is not the expected one (its Name
    /// differs).
    NameMismatch,
    /// The certified NV range (offset or contents) is not the expected one.
    NvContentsMismatch,
    /// A point is not on the key's curve, or (for
    /// [`ecdaa_basename_point`]) the basename's X coordinate has no point.
    NotOnCurve,
    /// The attestation or a key could not be parsed.
    Malformed(Error),
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            VerifyError::BadSignature => f.write_str("signature verification failed"),
            VerifyError::KeyMismatch(s) => write!(f, "signature does not fit the key: {s}"),
            VerifyError::Unsupported(s) => write!(f, "unsupported: {s}"),
            VerifyError::DigestLength => f.write_str("digest length does not match its hash"),
            VerifyError::WrongAttestType => f.write_str("unexpected attestation type"),
            VerifyError::NonceMismatch => f.write_str("attestation nonce mismatch"),
            VerifyError::PcrSelectionMismatch => f.write_str("quoted PCR selection mismatch"),
            VerifyError::PcrDigestMismatch => f.write_str("quoted PCR digest mismatch"),
            VerifyError::NameMismatch => f.write_str("certified Name mismatch"),
            VerifyError::NvContentsMismatch => f.write_str("certified NV contents mismatch"),
            VerifyError::NotOnCurve => f.write_str("point not on the curve"),
            VerifyError::Malformed(e) => write!(f, "malformed input: {e}"),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for VerifyError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            VerifyError::Malformed(e) => Some(e),
            _ => None,
        }
    }
}

impl From<Error> for VerifyError {
    fn from(e: Error) -> Self {
        VerifyError::Malformed(e)
    }
}

/// The verification result alias.
pub type Result<T> = core::result::Result<T, VerifyError>;

fn hash(alg: Alg, data: &[u8]) -> Result<Vec<u8>> {
    crypto::hash_parts(alg, &[data]).map_err(|_| VerifyError::Unsupported("hash algorithm"))
}

/// Verifies `signature` over `message` with the key `public`: hashes
/// `message` with the signature's digest and calls [`verify_digest`].
///
/// This is the check for an attestation (pass the `TPMS_ATTEST` bytes) or
/// for a `TPM2_Sign` whose digest the caller computed from `message`.
pub fn verify_signature(public: &Public, message: &[u8], signature: &Signature) -> Result<()> {
    let alg = signature
        .hash()
        .ok_or(VerifyError::Unsupported("NULL signature"))?;
    verify_digest(public, &hash(alg, message)?, signature)
}

/// Verifies `signature` over the precomputed `digest` with the key
/// `public`, as `TPM2_Sign` produced it from that digest.
///
/// `digest` must be exactly the size of the signature's hash. Supports
/// RSASSA, RSA-PSS (any salt length), and ECDSA and EC-Schnorr on
/// P-256/P-384/P-521 (EC-Schnorr also on the SM2 curve). The key must have
/// the `sign` attribute. ECDAA signatures need the commitment: use
/// [`verify_ecdaa`].
pub fn verify_digest(public: &Public, digest: &[u8], signature: &Signature) -> Result<()> {
    if !public.attributes.contains(ObjectAttributes::SIGN_ENCRYPT) {
        return Err(VerifyError::KeyMismatch("key is not a signing key"));
    }
    match signature {
        Signature::RsaSsa { hash, sig } | Signature::RsaPss { hash, sig } => {
            let key = public
                .rsa_public_key()
                .ok_or(VerifyError::KeyMismatch("RSA signature with a non-RSA key"))?;
            check_digest_len(*hash, digest)?;
            let pss = matches!(signature, Signature::RsaPss { .. });
            rsa_verify(&key, pss, *hash, digest, sig.as_slice())
        }
        Signature::Ecdsa { hash, r, s } => {
            let key = public.ecc_public_key().ok_or(VerifyError::KeyMismatch(
                "ECDSA signature with a non-ECC key",
            ))?;
            check_digest_len(*hash, digest)?;
            ecdsa_verify(&key, digest, r.as_slice(), s.as_slice())
        }
        Signature::EcSchnorr { hash, r, s } => {
            let key = public.ecc_public_key().ok_or(VerifyError::KeyMismatch(
                "EC-Schnorr signature with a non-ECC key",
            ))?;
            check_digest_len(*hash, digest)?;
            ecschnorr_verify(&key, *hash, digest, r.as_slice(), s.as_slice())
        }
        Signature::Ecdaa { .. } => Err(VerifyError::Unsupported(
            "ECDAA signatures need the commitment; use verify_ecdaa",
        )),
        Signature::Hmac { .. } => Err(VerifyError::Unsupported(
            "HMAC signatures need the key; use verify_hmac",
        )),
        Signature::Null => Err(VerifyError::Unsupported("NULL signature")),
        _ => Err(VerifyError::Unsupported("signature scheme")),
    }
}

/// Verifies an HMAC "signature" (a `TPM_ALG_HMAC` [`Signature`]) over
/// `message` with the HMAC key `key`. The comparison is constant-time.
pub fn verify_hmac(key: &[u8], message: &[u8], signature: &Signature) -> Result<()> {
    let Signature::Hmac { hash, digest } = signature else {
        return Err(VerifyError::KeyMismatch("not an HMAC signature"));
    };
    let mac = crypto::hmac_parts(*hash, key, &[message])
        .map_err(|_| VerifyError::Unsupported("hash algorithm"))?;
    if ct_eq(&mac, digest.as_slice()) {
        Ok(())
    } else {
        Err(VerifyError::BadSignature)
    }
}

/// The PCR digest a quote reports (Part 3, §18.4): `hash_alg` over the PCR
/// `values` concatenated in selection order (banks in the order of the
/// `TPML_PCR_SELECTION`, PCRs in ascending index within each bank).
/// `hash_alg` is the quote's signing-scheme digest.
pub fn pcr_digest<V: AsRef<[u8]>>(hash_alg: Alg, values: &[V]) -> Result<Vec<u8>> {
    let parts: Vec<&[u8]> = values.iter().map(AsRef::as_ref).collect();
    crypto::hash_parts(hash_alg, &parts).map_err(|_| VerifyError::Unsupported("hash algorithm"))
}

/// Verifies a `TPM2_Quote` result and returns the parsed attestation.
///
/// Checks, in order:
///
/// 1. `signature` is valid over `attest_bytes` for the key `public`;
/// 2. `attest_bytes` is a well-formed quote attestation;
/// 3. its `extraData` equals `nonce`;
/// 4. it covers exactly the PCRs of `expected_pcrs`, in that order (a bank
///    listed twice, or bitmap bytes beyond the last selected PCR, do not
///    matter as long as the ordered list of `(bank, PCR)` pairs agrees);
/// 5. its `pcrDigest` equals [`pcr_digest`] of `pcr_values` (one value per
///    selected PCR, in selection order) with the signature's digest.
///
/// The key itself must already be trusted as an attestation key; see the
/// [module documentation](self).
pub fn verify_quote<V: AsRef<[u8]>>(
    public: &Public,
    attest_bytes: &[u8],
    signature: &Signature,
    nonce: &[u8],
    expected_pcrs: &PcrSelectionList,
    pcr_values: &[V],
) -> Result<Attest> {
    let attest = verify_attestation(public, attest_bytes, signature, nonce)?;
    let quote = attest.quote().ok_or(VerifyError::WrongAttestType)?;
    let selected = selected_pcrs(&quote.pcr_select);
    if selected != selected_pcrs(expected_pcrs) || selected.len() != pcr_values.len() {
        return Err(VerifyError::PcrSelectionMismatch);
    }
    // verify_signature succeeded, so the signature has a hash.
    let alg = signature
        .hash()
        .ok_or(VerifyError::Unsupported("NULL signature"))?;
    if pcr_digest(alg, pcr_values)? != quote.pcr_digest.as_slice() {
        return Err(VerifyError::PcrDigestMismatch);
    }
    Ok(attest)
}

/// Verifies any signed attestation and returns the parsed body: checks that
/// `signature` is valid over `attest_bytes` for the key `public`, that the
/// bytes are a well-formed `TPMS_ATTEST` (magic `TPM_GENERATED_VALUE`,
/// Part 2, §10.12.12), and that its `extraData` equals `nonce`.
///
/// The type-specific checks are the caller's; [`verify_quote`],
/// [`verify_certify`], [`verify_nv_certify`] and [`verify_time`] add them for
/// their attestation types. Use this directly for, e.g., the
/// `TPM2_GetCommandAuditDigest` / `TPM2_GetSessionAuditDigest` results.
pub fn verify_attestation(
    public: &Public,
    attest_bytes: &[u8],
    signature: &Signature,
    nonce: &[u8],
) -> Result<Attest> {
    verify_signature(public, attest_bytes, signature)?;
    let attest = Attest::from_bytes(attest_bytes)?;
    if !ct_eq(attest.extra_data.as_slice(), nonce) {
        return Err(VerifyError::NonceMismatch);
    }
    Ok(attest)
}

/// The entity an attestation is expected to name, for [`verify_certify`] and
/// [`verify_nv_certify`]: a Name, or a public area from which it is computed
/// (`nameAlg || H(public)`, Part 1, §16).
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub enum ExpectedName<'a> {
    /// The Name itself (e.g. [`CreatePrimaryResult::name`] or
    /// [`NvIndex::name`]).
    ///
    /// [`CreatePrimaryResult::name`]: crate::commands::CreatePrimaryResult::name
    /// [`NvIndex::name`]: crate::types::nv::NvIndex::name
    Name(&'a [u8]),
    /// An object's public area.
    Public(&'a Public),
    /// An NV index's public area. Its attributes must reflect the index's
    /// state when it was certified (in particular `WRITTEN`), since they are
    /// part of the Name.
    Nv(&'a NvPublic),
}

impl ExpectedName<'_> {
    fn name(&self) -> Result<Vec<u8>> {
        Ok(match self {
            ExpectedName::Name(n) => n.to_vec(),
            ExpectedName::Public(p) => p.name()?.0,
            ExpectedName::Nv(p) => p.name()?,
        })
    }
}

impl<'a> From<&'a [u8]> for ExpectedName<'a> {
    fn from(name: &'a [u8]) -> Self {
        ExpectedName::Name(name)
    }
}

impl<'a> From<&'a Public> for ExpectedName<'a> {
    fn from(public: &'a Public) -> Self {
        ExpectedName::Public(public)
    }
}

impl<'a> From<&'a NvPublic> for ExpectedName<'a> {
    fn from(public: &'a NvPublic) -> Self {
        ExpectedName::Nv(public)
    }
}

/// Verifies a `TPM2_Certify` result (Part 3, §18.2) and returns the parsed
/// attestation.
///
/// Checks [`verify_attestation`] (signature, structure, nonce), that it is a
/// certify attestation (`TPM_ST_ATTEST_CERTIFY`), and that the certified
/// object's Name is `expected`. A matching Name binds the certified object's
/// whole public area (key, attributes, policy) to the signer.
///
/// As with quotes, this proves something only if `public` is a key you
/// already trust as an attestation key; see the [module documentation](self).
pub fn verify_certify<'a>(
    public: &Public,
    attest_bytes: &[u8],
    signature: &Signature,
    nonce: &[u8],
    expected: impl Into<ExpectedName<'a>>,
) -> Result<Attest> {
    let attest = verify_attestation(public, attest_bytes, signature, nonce)?;
    let Attested::Certify(info) = &attest.attested else {
        return Err(VerifyError::WrongAttestType);
    };
    if info.name.as_slice() != expected.into().name()?.as_slice() {
        return Err(VerifyError::NameMismatch);
    }
    Ok(attest)
}

/// Verifies a `TPM2_NV_Certify` result (Part 3, §31.16) and returns the
/// parsed attestation.
///
/// Checks [`verify_attestation`] (signature, structure, nonce), that it is
/// an NV attestation, that the index's Name is `expected_index`, and the
/// certified data:
///
/// * for a `TPM_ST_ATTEST_NV` attestation ([`Attested::Nv`]), that the
///   certified range starts at `offset` and holds exactly `contents`;
/// * for the digest form, `TPM_ST_ATTEST_NV_DIGEST`
///   ([`Attested::NvDigest`], what the TPM returns when `NV_Certify` is
///   called with `size` and `offset` both zero), that `offset` is 0 and the
///   attested `nvDigest` is the digest of `contents`, which must be the
///   index's **entire** data. The digest is taken with the signing scheme's
///   hash, i.e. the signature's hash (Part 2, §10.12.9; the reference
///   implementation hashes all `dataSize` bytes with
///   `inScheme.details.any.hashAlg`).
pub fn verify_nv_certify<'a>(
    public: &Public,
    attest_bytes: &[u8],
    signature: &Signature,
    nonce: &[u8],
    expected_index: impl Into<ExpectedName<'a>>,
    offset: u16,
    contents: &[u8],
) -> Result<Attest> {
    let attest = verify_attestation(public, attest_bytes, signature, nonce)?;
    let (index_name, contents_ok) = match &attest.attested {
        Attested::Nv(info) => (
            &info.index_name,
            info.offset == offset && info.nv_contents.as_slice() == contents,
        ),
        Attested::NvDigest(info) => {
            // verify_attestation succeeded, so the signature has a hash.
            let alg = signature
                .hash()
                .ok_or(VerifyError::Unsupported("NULL signature"))?;
            (
                &info.index_name,
                offset == 0 && hash(alg, contents)? == info.nv_digest.as_slice(),
            )
        }
        _ => return Err(VerifyError::WrongAttestType),
    };
    if index_name.as_slice() != expected_index.into().name()?.as_slice() {
        return Err(VerifyError::NameMismatch);
    }
    if !contents_ok {
        return Err(VerifyError::NvContentsMismatch);
    }
    Ok(attest)
}

/// Verifies a `TPM2_GetTime` result (Part 3, §18.7) and returns the parsed
/// attestation: [`verify_attestation`] (signature, structure, nonce) plus a
/// check that it is a time attestation (`TPM_ST_ATTEST_TIME`). The time
/// values are in its [`Attested::Time`] body.
pub fn verify_time(
    public: &Public,
    attest_bytes: &[u8],
    signature: &Signature,
    nonce: &[u8],
) -> Result<Attest> {
    let attest = verify_attestation(public, attest_bytes, signature, nonce)?;
    if !matches!(attest.attested, Attested::Time(_)) {
        return Err(VerifyError::WrongAttestType);
    }
    Ok(attest)
}

/// The ordered `(bank, PCR index)` pairs a selection names.
fn selected_pcrs(sel: &PcrSelectionList) -> Vec<(u16, usize)> {
    let mut v = Vec::new();
    for s in &sel.0 {
        for (byte_idx, byte) in s.select.iter().enumerate() {
            for bit in 0..8 {
                if byte & (1 << bit) != 0 {
                    v.push((s.hash.raw(), byte_idx * 8 + bit));
                }
            }
        }
    }
    v
}

fn check_digest_len(alg: Alg, digest: &[u8]) -> Result<()> {
    match alg.digest_size() {
        Some(n) if n > 0 && n == digest.len() => Ok(()),
        Some(n) if n > 0 => Err(VerifyError::DigestLength),
        _ => Err(VerifyError::Unsupported("hash algorithm")),
    }
}

/// Equality without an early exit, for comparing secrets or MACs.
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

// ---------------------------------------------------------------------------
// RSA
// ---------------------------------------------------------------------------

/// The DER `DigestInfo` prefix for an RSASSA-PKCS1-v1_5 signature over a
/// digest of `alg`.
fn digest_info_prefix(alg: Alg) -> Result<&'static [u8]> {
    Ok(match alg {
        Alg::SHA1 => Sha1::DIGEST_INFO_PREFIX,
        Alg::SHA256 => Sha256::DIGEST_INFO_PREFIX,
        Alg::SHA384 => Sha384::DIGEST_INFO_PREFIX,
        Alg::SHA512 => Sha512::DIGEST_INFO_PREFIX,
        _ => return Err(VerifyError::Unsupported("hash algorithm for RSA")),
    })
}

/// RSASSA-PKCS1-v1_5 or RSASSA-PSS verification over a precomputed digest
/// (RFC 8017 §8.2.2, §8.1.2).
///
/// purecrypto 0.10's RSA verifiers take the message, not its digest, so the
/// signature is opened with the raw public operation (RSAVP1) and the
/// encoding is checked here: rebuilt and compared for PKCS#1 v1.5,
/// EMSA-PSS-VERIFY for PSS.
fn rsa_verify(
    key: &RsaPublicKey<'_>,
    pss: bool,
    alg: Alg,
    digest: &[u8],
    sig: &[u8],
) -> Result<()> {
    let n = BoxedUint::from_be_bytes(key.modulus);
    let mod_bits = n.bit_len();
    let k = mod_bits.div_ceil(8);
    let pk = BoxedRsaPublicKey::try_new(n, BoxedUint::from_u64(u64::from(key.exponent)))
        .map_err(|_| VerifyError::Unsupported("RSA key size or exponent"))?;
    // RSAVP1 step 1: the signature is exactly k octets.
    if sig.len() != k {
        return Err(VerifyError::BadSignature);
    }
    let em = pk.raw_public(sig).map_err(|_| VerifyError::BadSignature)?;
    let ok = if pss {
        emsa_pss_verify(alg, digest, &em, mod_bits - 1)?
    } else {
        let prefix = digest_info_prefix(alg)?;
        let t_len = prefix.len() + digest.len();
        if k < t_len + 11 {
            return Err(VerifyError::Unsupported(
                "RSA modulus too small for the digest",
            ));
        }
        let mut expected = Vec::with_capacity(k);
        expected.extend_from_slice(&[0x00, 0x01]);
        expected.resize(k - t_len - 1, 0xFF);
        expected.push(0x00);
        expected.extend_from_slice(prefix);
        expected.extend_from_slice(digest);
        em == expected
    };
    if ok {
        Ok(())
    } else {
        Err(VerifyError::BadSignature)
    }
}

/// MGF1 (RFC 8017 §B.2.1) with `alg`, `len` bytes of mask from `seed`.
fn mgf1(alg: Alg, seed: &[u8], len: usize) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(len + 64);
    let mut counter = 0u32;
    while out.len() < len {
        let block = crypto::hash_parts(alg, &[seed, &counter.to_be_bytes()])
            .map_err(|_| VerifyError::Unsupported("hash algorithm"))?;
        out.extend_from_slice(&block);
        counter += 1;
    }
    out.truncate(len);
    Ok(out)
}

/// EMSA-PSS-VERIFY (RFC 8017 §9.1.2) with MGF1 over the same hash and the
/// salt length recovered from the encoding. `em_full` is the `k`-octet
/// RSAVP1 output, `em_bits` is `modBits - 1`.
fn emsa_pss_verify(alg: Alg, m_hash: &[u8], em_full: &[u8], em_bits: usize) -> Result<bool> {
    let h_len = m_hash.len();
    let em_len = em_bits.div_ceil(8);
    // RSAVP1 yields k octets. When modBits ≡ 1 (mod 8), emLen = k - 1 and
    // the leading octet must be zero.
    let em = match em_full.len() - em_len {
        0 => em_full,
        1 if em_full[0] == 0 => &em_full[1..],
        _ => return Ok(false),
    };
    if em_len < h_len + 2 || em[em_len - 1] != 0xBC {
        return Ok(false);
    }
    let (masked_db, rest) = em.split_at(em_len - h_len - 1);
    let h = &rest[..h_len];
    let zero_bits = 8 * em_len - em_bits;
    let top_mask = 0xFFu8.checked_shr(zero_bits as u32).unwrap_or(0);
    if masked_db[0] & !top_mask != 0 {
        return Ok(false);
    }
    let mask = mgf1(alg, h, masked_db.len())?;
    let mut db: Vec<u8> = masked_db.iter().zip(&mask).map(|(a, b)| a ^ b).collect();
    db[0] &= top_mask;
    // DB = PS (zeros) || 0x01 || salt.
    let Some(one) = db.iter().position(|&b| b != 0) else {
        return Ok(false);
    };
    if db[one] != 0x01 {
        return Ok(false);
    }
    let salt = &db[one + 1..];
    let h2 = crypto::hash_parts(alg, &[&[0u8; 8], m_hash, salt])
        .map_err(|_| VerifyError::Unsupported("hash algorithm"))?;
    Ok(h2 == h)
}

// ---------------------------------------------------------------------------
// ECDSA
// ---------------------------------------------------------------------------

/// Strips leading zeros from `v` and left-pads it to `len` bytes, or `None`
/// if the value does not fit.
fn fixed_width(v: &[u8], len: usize) -> Option<Vec<u8>> {
    let start = v.iter().position(|&b| b != 0).unwrap_or(v.len());
    let v = &v[start..];
    if v.len() > len {
        return None;
    }
    let mut out = alloc::vec![0u8; len - v.len()];
    out.extend_from_slice(v);
    Some(out)
}

fn ecdsa_verify(key: &EccPublicKey<'_>, digest: &[u8], r: &[u8], s: &[u8]) -> Result<()> {
    let (curve, flen) = match key.curve {
        ecc_curve::NIST_P256 => (CurveId::P256, 32),
        ecc_curve::NIST_P384 => (CurveId::P384, 48),
        ecc_curve::NIST_P521 => (CurveId::P521, 66),
        _ => return Err(VerifyError::Unsupported("ECC curve")),
    };
    let bad_point = VerifyError::KeyMismatch("invalid ECC public point");
    let mut sec1 = Vec::with_capacity(1 + 2 * flen);
    sec1.push(0x04);
    sec1.extend_from_slice(&fixed_width(key.x, flen).ok_or(VerifyError::KeyMismatch(
        "ECC coordinate too long for the curve",
    ))?);
    sec1.extend_from_slice(&fixed_width(key.y, flen).ok_or(VerifyError::KeyMismatch(
        "ECC coordinate too long for the curve",
    ))?);
    let pk = BoxedEcdsaPublicKey::from_sec1(curve, &sec1).map_err(|_| bad_point)?;
    if fixed_width(r, flen).is_none() || fixed_width(s, flen).is_none() {
        return Err(VerifyError::BadSignature);
    }
    let sig = BoxedEcdsaSignature::from_components(
        BoxedUint::from_be_bytes(r),
        BoxedUint::from_be_bytes(s),
    );
    pk.verify_prehash(digest, &sig)
        .map_err(|_| VerifyError::BadSignature)
}

// ---------------------------------------------------------------------------
// EC-Schnorr and ECDAA
// ---------------------------------------------------------------------------

/// The curve arithmetic for a TPM curve identifier, if supported.
fn curve_for(tpm_curve: u16) -> Result<ecc_math::Curve> {
    use purecrypto::ec::CurveId;
    let id = match tpm_curve {
        ecc_curve::NIST_P256 => CurveId::P256,
        ecc_curve::NIST_P384 => CurveId::P384,
        ecc_curve::NIST_P521 => CurveId::P521,
        ecc_curve::SM2_P256 => CurveId::Sm2p256v1,
        _ => return Err(VerifyError::Unsupported("ECC curve")),
    };
    ecc_math::Curve::new(BoxedCurve::from(id)).ok_or(VerifyError::Unsupported("ECC curve"))
}

/// The key's public point, validated.
fn key_point(curve: &ecc_math::Curve, key: &EccPublicKey<'_>) -> Result<ecc_math::Point> {
    curve.point(key.x, key.y).ok_or(VerifyError::NotOnCurve)
}

/// EC-Schnorr verification as the reference implementation's
/// `ValidateSignatureEcSchnorr`: `x(E) = x([s]G + [n - (r mod n)]Q)`, then
/// `H(x(E) || digest)`, truncated to the order's byte length, must equal
/// `r`.
fn ecschnorr_verify(
    key: &EccPublicKey<'_>,
    alg: Alg,
    digest: &[u8],
    r: &[u8],
    s: &[u8],
) -> Result<()> {
    let curve = curve_for(key.curve)?;
    let q = key_point(&curve, key)?;
    let n = curve.order();
    let r_int = BoxedUint::from_be_bytes(r);
    let s_int = BoxedUint::from_be_bytes(s);
    if s_int.is_zero() || !s_int.lt(n) {
        return Err(VerifyError::BadSignature);
    }
    let r_mod = r_int.reduce(n);
    if r_mod.is_zero() {
        return Err(VerifyError::BadSignature);
    }
    let rn = n.sub(&r_mod);
    let e = curve.add(&curve.mul_g(&s_int), &curve.mul(&rn, &q));
    let ex = curve
        .x_bytes(&e, curve.order_len())
        .ok_or(VerifyError::BadSignature)?;
    let mut h = hash(alg, &[ex.as_slice(), digest].concat())?;
    h.truncate(curve.order_len());
    if BoxedUint::from_be_bytes(&h) == r_int {
        Ok(())
    } else {
        Err(VerifyError::BadSignature)
    }
}

/// Verifies an ECDAA signature made by `TPM2_Sign` with the counter of a
/// `TPM2_Commit`, against the commitment that `TPM2_Commit` returned.
///
/// The TPM signs as `T = H(signatureR || digest)` (with `signatureR` the
/// random nonce it returns in the signature) and `s = r + T·d mod n`, where
/// `r` is the committed nonce (Part 1, §C.4.2; the reference
/// implementation's `SignEcdaa`). This checks the resulting relation
/// `[s]B = C + [T]K`:
///
/// * `basename = None`: `B` is the generator, `C` is `commitment` = the
///   commit's `E` from a `TPM2_Commit` without `P1`, and `K` is the key's
///   public point `Q` (from `public`);
/// * `basename = Some((p2, k))`: `B` is the basename point `P2` (see
///   [`ecdaa_basename_point`]), `C` is `commitment` = the commit's `L`, and
///   `K` is the commit's `K = [d]P2`.
///
/// This is the TPM-side proof of knowledge only, for a verifier that knows
/// the commitment (e.g. a DAA issuer during the join, or a test). Full DAA
/// verification against an issuer credential (which needs pairings on a BN
/// curve) is outside this crate. Supports the curves of
/// [`verify_digest`]'s EC-Schnorr; `digest` must be the size of the
/// signature's hash.
pub fn verify_ecdaa(
    public: &Public,
    digest: &[u8],
    signature: &Signature,
    commitment: &EccPoint,
    basename: Option<(&EccPoint, &EccPoint)>,
) -> Result<()> {
    if !public.attributes.contains(ObjectAttributes::SIGN_ENCRYPT) {
        return Err(VerifyError::KeyMismatch("key is not a signing key"));
    }
    let Signature::Ecdaa { hash: alg, r, s } = signature else {
        return Err(VerifyError::KeyMismatch("not an ECDAA signature"));
    };
    let key = public.ecc_public_key().ok_or(VerifyError::KeyMismatch(
        "ECDAA signature with a non-ECC key",
    ))?;
    check_digest_len(*alg, digest)?;
    let curve = curve_for(key.curve)?;
    let point = |p: &EccPoint| {
        curve
            .point(p.x.as_slice(), p.y.as_slice())
            .ok_or(VerifyError::NotOnCurve)
    };
    let (base, k) = match basename {
        None => (curve.generator(), key_point(&curve, &key)?),
        Some((p2, k)) => (point(p2)?, point(k)?),
    };
    let c = point(commitment)?;
    let n = curve.order();
    let s_int = BoxedUint::from_be_bytes(s.as_slice());
    if s_int.is_zero() || !s_int.lt(n) {
        return Err(VerifyError::BadSignature);
    }
    let t = BoxedUint::from_be_bytes(&hash(*alg, &[r.as_slice(), digest].concat())?).reduce(n);
    let lhs = curve.mul(&s_int, &base);
    let rhs = curve.add(&c, &curve.mul(&t, &k));
    if !t.is_zero() && !lhs.is_infinity() && lhs == rhs {
        Ok(())
    } else {
        Err(VerifyError::BadSignature)
    }
}

/// The basename point `P2` that `TPM2_Commit` derives from `s2` (Part 3,
/// §19.2): `x2 = H_nameAlg(s2) mod p` (`name_alg` is the signing key's Name
/// algorithm) and a `y2` with `(x2, y2)` on `curve` (an [`ecc_curve`]
/// value). Pass `s2` and the returned point's `y` to
/// [`Tpm::commit`](crate::Tpm::commit).
///
/// Either square root makes a valid point; this returns one of them. About
/// half of all `s2` values give an `x2` with no point
/// ([`VerifyError::NotOnCurve`]): pick another `s2` then. Supports the
/// curves of [`verify_ecdaa`].
pub fn ecdaa_basename_point(name_alg: Alg, curve: u16, s2: &[u8]) -> Result<EccPoint> {
    let c = curve_for(curve)?;
    let x = BoxedUint::from_be_bytes(&hash(name_alg, s2)?).reduce(c.field());
    let y = c.lift_x(&x).ok_or(VerifyError::NotOnCurve)?;
    let flen = c.field_len();
    Ok(EccPoint {
        x: Buffer(x.to_be_bytes(flen)),
        y: Buffer(y.to_be_bytes(flen)),
    })
}

/// Affine short-Weierstrass arithmetic over a purecrypto curve, for the
/// verification of EC-Schnorr and ECDAA (purecrypto 0.10 exposes point
/// addition and `[k]G`, but no full `[k]P` for an arbitrary point).
///
/// Variable time: only for public inputs.
mod ecc_math {
    use purecrypto::bignum::{BoxedMontModulus, BoxedUint};
    use purecrypto::ec::BoxedCurve;

    /// A point: the identity or an affine `(x, y)` with reduced
    /// coordinates.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub(super) enum Point {
        Infinity,
        Affine(BoxedUint, BoxedUint),
    }

    impl Point {
        pub(super) fn is_infinity(&self) -> bool {
            matches!(self, Point::Infinity)
        }
    }

    /// `y² = x³ + a·x + b` over `F_p`, with a generator `g` of prime order
    /// `n`.
    pub(super) struct Curve {
        fp: BoxedMontModulus,
        p: BoxedUint,
        a: BoxedUint,
        b: BoxedUint,
        n: BoxedUint,
        g: Point,
        flen: usize,
        nlen: usize,
    }

    impl Curve {
        /// The arithmetic for `curve`, or `None` if its field is not
        /// `p ≡ 3 (mod 4)` (needed by [`lift_x`](Self::lift_x)) or its
        /// cofactor is not 1.
        pub(super) fn new(curve: BoxedCurve) -> Option<Self> {
            let p = curve.p();
            if p.as_limbs().first().copied().unwrap_or(0) & 3 != 3
                || curve.cofactor() != BoxedUint::from_u64(1)
            {
                return None;
            }
            let (a, b) = curve.coefficients();
            let (gx, gy) = curve.generator();
            Some(Curve {
                fp: BoxedMontModulus::new(&p),
                p,
                a,
                b,
                n: curve.order(),
                g: Point::Affine(gx, gy),
                flen: curve.field_len(),
                nlen: curve.order_len(),
            })
        }

        pub(super) fn order(&self) -> &BoxedUint {
            &self.n
        }

        pub(super) fn field(&self) -> &BoxedUint {
            &self.p
        }

        pub(super) fn order_len(&self) -> usize {
            self.nlen
        }

        pub(super) fn field_len(&self) -> usize {
            self.flen
        }

        pub(super) fn generator(&self) -> Point {
            self.g.clone()
        }

        /// `x³ + a·x + b`.
        fn rhs(&self, x: &BoxedUint) -> BoxedUint {
            let f = &self.fp;
            let x3 = f.mul_mod(&f.mul_mod(x, x), x);
            f.add_mod(&f.add_mod(&x3, &f.mul_mod(&self.a, x)), &self.b)
        }

        /// Parses big-endian coordinates into a point, checking that they
        /// are reduced and on the curve.
        pub(super) fn point(&self, x: &[u8], y: &[u8]) -> Option<Point> {
            if x.len() > self.flen + 8 || y.len() > self.flen + 8 {
                return None;
            }
            let x = BoxedUint::from_be_bytes(x);
            let y = BoxedUint::from_be_bytes(y);
            if !x.lt(&self.p) || !y.lt(&self.p) {
                return None;
            }
            if self.fp.mul_mod(&y, &y) != self.rhs(&x) {
                return None;
            }
            Some(Point::Affine(x, y))
        }

        /// A `y` with `(x, y)` on the curve, if there is one (`x < p`).
        pub(super) fn lift_x(&self, x: &BoxedUint) -> Option<BoxedUint> {
            let rhs = self.rhs(x);
            // p ≡ 3 (mod 4): sqrt(a) = a^((p+1)/4) when a is a square.
            let e = self.p.add(&BoxedUint::from_u64(1)).shr_bits(2);
            let y = self.fp.pow(&rhs, &e);
            (self.fp.mul_mod(&y, &y) == rhs).then_some(y)
        }

        /// The X coordinate, big-endian in `len` bytes, or `None` for the
        /// identity.
        pub(super) fn x_bytes(&self, p: &Point, len: usize) -> Option<alloc::vec::Vec<u8>> {
            match p {
                Point::Infinity => None,
                Point::Affine(x, _) => {
                    let v = x.to_be_bytes(self.flen);
                    super::fixed_width(&v, len)
                }
            }
        }

        fn inv(&self, a: &BoxedUint) -> BoxedUint {
            // Fermat: a^(p-2); a is nonzero wherever this is called.
            self.fp.pow(a, &self.p.sub(&BoxedUint::from_u64(2)))
        }

        fn double(&self, pt: &Point) -> Point {
            let f = &self.fp;
            let Point::Affine(x, y) = pt else {
                return Point::Infinity;
            };
            if y.is_zero() {
                return Point::Infinity;
            }
            // λ = (3x² + a) / 2y
            let x2 = f.mul_mod(x, x);
            let num = f.add_mod(&f.add_mod(&f.add_mod(&x2, &x2), &x2), &self.a);
            let lambda = f.mul_mod(&num, &self.inv(&f.add_mod(y, y)));
            self.finish(&lambda, x, x, y)
        }

        /// `x3 = λ² - x1 - x2`, `y3 = λ(x1 - x3) - y1`.
        fn finish(
            &self,
            lambda: &BoxedUint,
            x1: &BoxedUint,
            x2: &BoxedUint,
            y1: &BoxedUint,
        ) -> Point {
            let f = &self.fp;
            let x3 = f.sub_mod(&f.sub_mod(&f.mul_mod(lambda, lambda), x1), x2);
            let y3 = f.sub_mod(&f.mul_mod(lambda, &f.sub_mod(x1, &x3)), y1);
            Point::Affine(x3, y3)
        }

        pub(super) fn add(&self, p: &Point, q: &Point) -> Point {
            let f = &self.fp;
            match (p, q) {
                (Point::Infinity, _) => q.clone(),
                (_, Point::Infinity) => p.clone(),
                (Point::Affine(x1, y1), Point::Affine(x2, y2)) => {
                    if x1 == x2 {
                        return if y1 == y2 {
                            self.double(p)
                        } else {
                            Point::Infinity
                        };
                    }
                    let lambda = f.mul_mod(&f.sub_mod(y2, y1), &self.inv(&f.sub_mod(x2, x1)));
                    self.finish(&lambda, x1, x2, y1)
                }
            }
        }

        /// `[k]P` (`k` is reduced mod `n` first).
        pub(super) fn mul(&self, k: &BoxedUint, p: &Point) -> Point {
            let k = k.reduce(&self.n);
            let mut acc = Point::Infinity;
            for byte in k.to_be_bytes(self.nlen) {
                for bit in (0..8).rev() {
                    acc = self.double(&acc);
                    if byte >> bit & 1 == 1 {
                        acc = self.add(&acc, p);
                    }
                }
            }
            acc
        }

        /// `[k]G`.
        pub(super) fn mul_g(&self, k: &BoxedUint) -> Point {
            self.mul(k, &self.g)
        }
    }
}

#[cfg(all(test, feature = "std"))]
mod tests {
    use super::*;
    use crate::marshal::Marshal;
    use crate::types::attest::{
        CertifyInfo, ClockInfo, NvCertifyInfo, NvDigestCertifyInfo, QuoteInfo, TimeAttestInfo,
    };
    use crate::types::structures::{Buffer, PcrSelection, PublicId};
    use purecrypto::ec::BoxedEcdsaPrivateKey;
    use purecrypto::rng::OsRng;
    use purecrypto::rsa::BoxedRsaPrivateKey;

    /// A `Public` for host-generated RSA key `sk`.
    fn rsa_public(sk: &BoxedRsaPrivateKey) -> Public {
        let mut p = Public::rsa_signing(Alg::SHA256);
        let n = sk.public_key().modulus().to_be_bytes(128);
        let n = n[n.iter().position(|&b| b != 0).unwrap()..].to_vec();
        p.unique = PublicId::Rsa(Buffer(n));
        p
    }

    fn ecc_public(sk: &BoxedEcdsaPrivateKey) -> Public {
        let mut p = Public::ecc_signing(Alg::SHA256);
        let sec1 = sk.public_key().to_sec1();
        p.unique = PublicId::Ecc {
            x: Buffer(sec1[1..33].to_vec()),
            y: Buffer(sec1[33..].to_vec()),
        };
        p
    }

    fn rsa_key() -> BoxedRsaPrivateKey {
        BoxedRsaPrivateKey::generate(1024, BoxedUint::from_u64(65537), &mut OsRng, 20)
    }

    #[test]
    fn rsa_pkcs1v15_and_pss() {
        let sk = rsa_key();
        let public = rsa_public(&sk);
        let msg = b"attest me";
        let digest = hash(Alg::SHA256, msg).unwrap();

        let sig = sk.sign_pkcs1v15::<Sha256>(msg).unwrap();
        let s = Signature::RsaSsa {
            hash: Alg::SHA256,
            sig: Buffer(sig.clone()),
        };
        verify_signature(&public, msg, &s).unwrap();
        verify_digest(&public, &digest, &s).unwrap();
        assert!(matches!(
            verify_signature(&public, b"other", &s),
            Err(VerifyError::BadSignature)
        ));
        // Same bytes claimed as PSS must fail.
        let wrong = Signature::RsaPss {
            hash: Alg::SHA256,
            sig: Buffer(sig),
        };
        assert!(verify_signature(&public, msg, &wrong).is_err());

        for salt in [0usize, 20, 32, 94] {
            let sig = sk
                .sign_pss_with_salt_len::<Sha256, _>(msg, salt, &mut OsRng)
                .unwrap();
            let s = Signature::RsaPss {
                hash: Alg::SHA256,
                sig: Buffer(sig.clone()),
            };
            verify_signature(&public, msg, &s).unwrap();
            let mut bad = sig;
            bad[10] ^= 1;
            let s = Signature::RsaPss {
                hash: Alg::SHA256,
                sig: Buffer(bad),
            };
            assert!(matches!(
                verify_signature(&public, msg, &s),
                Err(VerifyError::BadSignature)
            ));
        }
    }

    #[test]
    fn ecdsa_p256_and_p384() {
        for (curve, tpm_curve, flen, alg) in [
            (CurveId::P256, ecc_curve::NIST_P256, 32, Alg::SHA256),
            (CurveId::P384, ecc_curve::NIST_P384, 48, Alg::SHA384),
        ] {
            let sk = BoxedEcdsaPrivateKey::generate(curve, &mut OsRng);
            let mut public = ecc_public(&sk);
            let sec1 = sk.public_key().to_sec1();
            public.unique = PublicId::Ecc {
                x: Buffer(sec1[1..1 + flen].to_vec()),
                y: Buffer(sec1[1 + flen..].to_vec()),
            };
            if let crate::types::structures::PublicParms::Ecc { curve, .. } = &mut public.parameters
            {
                *curve = tpm_curve;
            }
            let msg = b"quote body";
            let digest = hash(alg, msg).unwrap();
            let sig = sk.sign_prehash::<Sha256>(&digest).unwrap();
            let s = Signature::Ecdsa {
                hash: alg,
                r: Buffer(sig.r_bytes(curve)),
                s: Buffer(sig.s_bytes(curve)),
            };
            verify_signature(&public, msg, &s).unwrap();
            verify_digest(&public, &digest, &s).unwrap();
            assert!(matches!(
                verify_signature(&public, b"tampered", &s),
                Err(VerifyError::BadSignature)
            ));
            // Wrong digest length.
            assert!(matches!(
                verify_digest(&public, &digest[1..], &s),
                Err(VerifyError::DigestLength)
            ));
            // An ECDSA signature against an RSA key.
            let rsa = Public::rsa_signing(Alg::SHA256);
            assert!(matches!(
                verify_signature(&rsa, msg, &s),
                Err(VerifyError::KeyMismatch(_))
            ));
        }
    }

    #[test]
    fn hmac() {
        let key = b"k3y";
        let mac = crypto::hmac_parts(Alg::SHA256, key, &[b"data"]).unwrap();
        let s = Signature::Hmac {
            hash: Alg::SHA256,
            digest: Buffer(mac),
        };
        verify_hmac(key, b"data", &s).unwrap();
        assert!(verify_hmac(b"other", b"data", &s).is_err());
    }

    /// Signs `attested` (with `nonce` as extraData) with a fresh P-256 key.
    fn signed(attested: Attested, nonce: &[u8]) -> (Public, Vec<u8>, Signature) {
        let sk = BoxedEcdsaPrivateKey::generate(CurveId::P256, &mut OsRng);
        let attest = Attest {
            qualified_signer: Buffer::empty(),
            extra_data: Buffer::from(nonce),
            clock_info: ClockInfo::default(),
            firmware_version: 0,
            attested,
        };
        let bytes = attest.to_bytes();
        let sig = sk.sign::<Sha256>(&bytes).unwrap();
        let s = Signature::Ecdsa {
            hash: Alg::SHA256,
            r: Buffer(sig.r_bytes(CurveId::P256)),
            s: Buffer(sig.s_bytes(CurveId::P256)),
        };
        (ecc_public(&sk), bytes, s)
    }

    #[test]
    fn certify_checks() {
        let object = Public::ecc_signing(Alg::SHA256);
        let name = object.name().unwrap();
        let (public, bytes, s) = signed(
            Attested::Certify(CertifyInfo {
                name: name.clone(),
                qualified_name: Buffer(alloc::vec![0x00, 0x0B, 9, 9]),
            }),
            b"n",
        );
        verify_certify(&public, &bytes, &s, b"n", name.as_slice()).unwrap();
        verify_certify(&public, &bytes, &s, b"n", &object).unwrap();
        assert!(matches!(
            verify_certify(&public, &bytes, &s, b"n", &Public::rsa_signing(Alg::SHA256)),
            Err(VerifyError::NameMismatch)
        ));
        assert!(matches!(
            verify_certify(&public, &bytes, &s, b"m", &object),
            Err(VerifyError::NonceMismatch)
        ));
        assert!(matches!(
            verify_time(&public, &bytes, &s, b"n"),
            Err(VerifyError::WrongAttestType)
        ));
        assert!(matches!(
            verify_certify(&object, &bytes, &s, b"n", &object),
            Err(VerifyError::KeyMismatch(_) | VerifyError::BadSignature)
        ));
    }

    #[test]
    fn nv_certify_checks() {
        use crate::types::handles::Handle;
        use crate::types::nv::{NvAttributes, NvPublic};
        let nv = NvPublic::new(
            Handle(0x0150_0020),
            Alg::SHA256,
            NvAttributes::AUTHREAD | NvAttributes::AUTHWRITE | NvAttributes::WRITTEN,
            16,
        );
        let (public, bytes, s) = signed(
            Attested::Nv(NvCertifyInfo {
                index_name: Buffer(nv.name().unwrap()),
                offset: 2,
                nv_contents: Buffer::from(&b"abcd"[..]),
            }),
            b"",
        );
        verify_nv_certify(&public, &bytes, &s, b"", &nv, 2, b"abcd").unwrap();
        assert!(matches!(
            verify_nv_certify(&public, &bytes, &s, b"", &nv, 0, b"abcd"),
            Err(VerifyError::NvContentsMismatch)
        ));
        assert!(matches!(
            verify_nv_certify(&public, &bytes, &s, b"", &nv, 2, b"abce"),
            Err(VerifyError::NvContentsMismatch)
        ));
        let mut unwritten = nv.clone();
        unwritten.attributes = NvAttributes::AUTHREAD | NvAttributes::AUTHWRITE;
        assert!(matches!(
            verify_nv_certify(&public, &bytes, &s, b"", &unwritten, 2, b"abcd"),
            Err(VerifyError::NameMismatch)
        ));
    }

    /// A P-256 signing `Public` for the scalar `d`, and the scalar.
    fn p256_key(d: &[u8]) -> (Public, BoxedUint) {
        let sk = BoxedEcdsaPrivateKey::from_bytes(CurveId::P256, d).unwrap();
        (ecc_public(&sk), BoxedUint::from_be_bytes(d))
    }

    fn scalar(seed: u8) -> Vec<u8> {
        hash(Alg::SHA256, &[seed]).unwrap()
    }

    #[test]
    fn ecc_math_matches_purecrypto() {
        let curve = curve_for(ecc_curve::NIST_P256).unwrap();
        let to_point = |pk: &BoxedEcdsaPublicKey| {
            let sec1 = pk.to_sec1();
            curve.point(&sec1[1..33], &sec1[33..]).unwrap()
        };
        let a = BoxedEcdsaPrivateKey::from_bytes(CurveId::P256, &scalar(1)).unwrap();
        let b = BoxedEcdsaPrivateKey::from_bytes(CurveId::P256, &scalar(2)).unwrap();
        let pa = curve.mul_g(&BoxedUint::from_be_bytes(&scalar(1)));
        assert_eq!(pa, to_point(&a.public_key()));
        let pb = to_point(&b.public_key());
        let sum = a.public_key().add(&b.public_key()).unwrap();
        assert_eq!(curve.add(&pa, &pb), to_point(&sum));
        assert_eq!(
            curve.add(&pa, &pa),
            curve.mul_g(&BoxedUint::from_u64(2).mul(&BoxedUint::from_be_bytes(&scalar(1))))
        );
        // [b]([a]G) agrees with ECDH's X coordinate.
        let shared = curve.mul(&BoxedUint::from_be_bytes(&scalar(2)), &pa);
        let ecdh = purecrypto::ec::BoxedEcdhPrivateKey::from_bytes(CurveId::P256, &scalar(2))
            .unwrap()
            .diffie_hellman(&a.public_key())
            .unwrap();
        assert_eq!(curve.x_bytes(&shared, 32).unwrap(), ecdh);
        // [n]G is the identity; P + (-P) too.
        assert!(curve.mul_g(curve.order()).is_infinity());
        let n_minus_1 = curve.order().sub(&BoxedUint::from_u64(1));
        assert!(
            curve
                .add(&curve.mul_g(&n_minus_1), &curve.generator())
                .is_infinity()
        );
        // Off-curve and unreduced points are rejected.
        assert!(curve.point(&[1; 32], &[2; 32]).is_none());
        assert!(curve.point(&[0xFF; 32], &[0xFF; 32]).is_none());
    }

    /// Signs as the TPM's EC-Schnorr, with nonce `k`.
    fn schnorr_sign(d: &BoxedUint, k: &[u8], digest: &[u8]) -> Signature {
        let curve = curve_for(ecc_curve::NIST_P256).unwrap();
        let n = curve.order();
        let rx = curve
            .x_bytes(&curve.mul_g(&BoxedUint::from_be_bytes(k)), 32)
            .unwrap();
        let r = hash(Alg::SHA256, &[rx.as_slice(), digest].concat()).unwrap();
        let rr = BoxedUint::from_be_bytes(&r).reduce(n);
        let s = rr.mul(d).add(&BoxedUint::from_be_bytes(k)).reduce(n);
        Signature::EcSchnorr {
            hash: Alg::SHA256,
            r: Buffer(r),
            s: Buffer(s.to_be_bytes(32)),
        }
    }

    #[test]
    fn ecschnorr() {
        let (public, d) = p256_key(&scalar(7));
        let digest = hash(Alg::SHA256, b"schnorr").unwrap();
        let sig = schnorr_sign(&d, &scalar(8), &digest);
        verify_digest(&public, &digest, &sig).unwrap();
        verify_signature(&public, b"schnorr", &sig).unwrap();
        assert!(matches!(
            verify_signature(&public, b"other", &sig),
            Err(VerifyError::BadSignature)
        ));
        let Signature::EcSchnorr { hash: h, r, s } = &sig else {
            unreachable!()
        };
        let mut bad = s.clone();
        bad.0[31] ^= 1;
        let tampered = Signature::EcSchnorr {
            hash: *h,
            r: r.clone(),
            s: bad,
        };
        assert!(matches!(
            verify_digest(&public, &digest, &tampered),
            Err(VerifyError::BadSignature)
        ));
        let (other, _) = p256_key(&scalar(9));
        assert!(matches!(
            verify_digest(&other, &digest, &sig),
            Err(VerifyError::BadSignature)
        ));
    }

    #[test]
    fn ecdaa() {
        let curve = curve_for(ecc_curve::NIST_P256).unwrap();
        let n = curve.order().clone();
        let (public, d) = p256_key(&scalar(11));
        let digest = hash(Alg::SHA256, b"anonymous").unwrap();
        // The commit: nonce r, E = [r]G; basename P2, K = [d]P2, L = [r]P2.
        let r = BoxedUint::from_be_bytes(&scalar(12));
        let to_ecc = |p: &ecc_math::Point| {
            let ecc_math::Point::Affine(x, y) = p else {
                unreachable!()
            };
            EccPoint {
                x: Buffer(x.to_be_bytes(32)),
                y: Buffer(y.to_be_bytes(32)),
            }
        };
        let e = to_ecc(&curve.mul_g(&r));
        let p2 = (0u8..)
            .find_map(|i| ecdaa_basename_point(Alg::SHA256, ecc_curve::NIST_P256, &[i]).ok())
            .unwrap();
        let p2_pt = curve.point(p2.x.as_slice(), p2.y.as_slice()).unwrap();
        let k = to_ecc(&curve.mul(&d, &p2_pt));
        let l = to_ecc(&curve.mul(&r, &p2_pt));
        // The signature: random signatureR, T = H(signatureR || digest),
        // s = r + T·d.
        let nonce = scalar(13);
        let t = BoxedUint::from_be_bytes(
            &hash(Alg::SHA256, &[nonce.as_slice(), &digest].concat()).unwrap(),
        )
        .reduce(&n);
        let s = t.mul(&d).add(&r).reduce(&n);
        let sig = Signature::Ecdaa {
            hash: Alg::SHA256,
            r: Buffer(nonce),
            s: Buffer(s.to_be_bytes(32)),
        };
        verify_ecdaa(&public, &digest, &sig, &e, None).unwrap();
        verify_ecdaa(&public, &digest, &sig, &l, Some((&p2, &k))).unwrap();
        assert!(matches!(
            verify_ecdaa(&public, &digest, &sig, &l, None),
            Err(VerifyError::BadSignature)
        ));
        let other = hash(Alg::SHA256, b"other").unwrap();
        assert!(matches!(
            verify_ecdaa(&public, &other, &sig, &e, None),
            Err(VerifyError::BadSignature)
        ));
        assert!(matches!(
            verify_digest(&public, &digest, &sig),
            Err(VerifyError::Unsupported(_))
        ));
        let off = EccPoint {
            x: Buffer(alloc::vec![1; 32]),
            y: Buffer(alloc::vec![2; 32]),
        };
        assert!(matches!(
            verify_ecdaa(&public, &digest, &sig, &off, None),
            Err(VerifyError::NotOnCurve)
        ));
    }

    #[test]
    fn nv_digest_certify_checks() {
        use crate::types::handles::Handle;
        use crate::types::nv::{NvAttributes, NvPublic};
        let nv = NvPublic::new(
            Handle(0x0150_0021),
            Alg::SHA256,
            NvAttributes::AUTHREAD | NvAttributes::AUTHWRITE | NvAttributes::WRITTEN,
            8,
        );
        let data = b"8 bytes!";
        let (public, bytes, s) = signed(
            Attested::NvDigest(NvDigestCertifyInfo {
                index_name: Buffer(nv.name().unwrap()),
                nv_digest: Buffer(hash(Alg::SHA256, data).unwrap()),
            }),
            b"d",
        );
        verify_nv_certify(&public, &bytes, &s, b"d", &nv, 0, data).unwrap();
        assert!(matches!(
            verify_nv_certify(&public, &bytes, &s, b"d", &nv, 0, b"8 bytes?"),
            Err(VerifyError::NvContentsMismatch)
        ));
        assert!(matches!(
            verify_nv_certify(&public, &bytes, &s, b"d", &nv, 1, data),
            Err(VerifyError::NvContentsMismatch)
        ));
        let other = NvPublic::new(Handle(0x0150_0022), Alg::SHA256, nv.attributes, 8);
        assert!(matches!(
            verify_nv_certify(&public, &bytes, &s, b"d", &other, 0, data),
            Err(VerifyError::NameMismatch)
        ));
    }

    #[test]
    fn time_checks() {
        let (public, bytes, s) = signed(
            Attested::Time(TimeAttestInfo {
                time: 5,
                clock_info: ClockInfo::default(),
                firmware_version: 1,
            }),
            b"t",
        );
        let a = verify_time(&public, &bytes, &s, b"t").unwrap();
        assert!(matches!(a.attested, Attested::Time(t) if t.time == 5));
        assert!(matches!(
            verify_certify(&public, &bytes, &s, b"t", &b""[..]),
            Err(VerifyError::WrongAttestType)
        ));
    }

    #[test]
    fn quote_checks() {
        let sk = BoxedEcdsaPrivateKey::generate(CurveId::P256, &mut OsRng);
        let public = ecc_public(&sk);
        let sel = PcrSelectionList(alloc::vec![PcrSelection {
            hash: Alg::SHA256,
            select: alloc::vec![0b0000_0101, 0, 0],
        }]);
        let values = [[1u8; 32], [2u8; 32]];
        let nonce = b"fresh nonce";
        let attest = Attest {
            qualified_signer: Buffer::empty(),
            extra_data: Buffer::from(&nonce[..]),
            clock_info: ClockInfo::default(),
            firmware_version: 0,
            attested: Attested::Quote(QuoteInfo {
                pcr_select: sel.clone(),
                pcr_digest: Buffer(pcr_digest(Alg::SHA256, &values).unwrap()),
            }),
        };
        let bytes = attest.to_bytes();
        let sig = sk.sign::<Sha256>(&bytes).unwrap();
        let s = Signature::Ecdsa {
            hash: Alg::SHA256,
            r: Buffer(sig.r_bytes(CurveId::P256)),
            s: Buffer(sig.s_bytes(CurveId::P256)),
        };

        let got = verify_quote(&public, &bytes, &s, nonce, &sel, &values).unwrap();
        assert_eq!(got, attest);

        // Equivalent selection with a shorter bitmap.
        let short = PcrSelectionList(alloc::vec![PcrSelection {
            hash: Alg::SHA256,
            select: alloc::vec![0b0000_0101],
        }]);
        verify_quote(&public, &bytes, &s, nonce, &short, &values).unwrap();

        assert!(matches!(
            verify_quote(&public, &bytes, &s, b"stale", &sel, &values),
            Err(VerifyError::NonceMismatch)
        ));
        assert!(matches!(
            verify_quote(&public, &bytes, &s, nonce, &sel, &values[..1]),
            Err(VerifyError::PcrSelectionMismatch)
        ));
        let other = PcrSelectionList(alloc::vec![PcrSelection::single(Alg::SHA256, 0)]);
        assert!(matches!(
            verify_quote(&public, &bytes, &s, nonce, &other, &values[..1]),
            Err(VerifyError::PcrSelectionMismatch)
        ));
        let swapped = [values[1], values[0]];
        assert!(matches!(
            verify_quote(&public, &bytes, &s, nonce, &sel, &swapped),
            Err(VerifyError::PcrDigestMismatch)
        ));
        let mut tampered = bytes.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        assert!(matches!(
            verify_quote(&public, &tampered, &s, nonce, &sel, &values),
            Err(VerifyError::BadSignature)
        ));
    }
}
