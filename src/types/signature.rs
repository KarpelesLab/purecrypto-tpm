//! Signatures, signature schemes, tickets and the other small structures the
//! key-operation commands exchange (Part 2, §10.6, §10.7, §11.2, §11.3).
//!
//! * [`SigScheme`] is a `TPMT_SIG_SCHEME`: what a `TPM2_Sign`, `TPM2_Quote`
//!   or `TPM2_Certify` caller asks for.
//! * [`Signature`] is a `TPMT_SIGNATURE`: what those commands return and
//!   what `TPM2_VerifySignature` consumes.
//! * [`Ticket`] covers `TPMT_TK_HASHCHECK`, `TPMT_TK_VERIFIED` and
//!   `TPMT_TK_CREATION`, which share one layout.
//! * [`EccPoint`] is a `TPMS_ECC_POINT` (`TPM2_ECDH_ZGen` / `ECDH_KeyGen`,
//!   `TPM2_Commit`, `TPM2_EC_Ephemeral`, `TPM2_ZGen_2Phase`).
//! * [`RsaDecryptScheme`] is a `TPMT_RSA_DECRYPT` (`TPM2_RSA_Encrypt` /
//!   `RSA_Decrypt`).
//! * [`KeyExchangeScheme`] is a `TPMI_ECC_KEY_EXCHANGE`
//!   (`TPM2_ZGen_2Phase`).
//!
//! All of them marshal, and unmarshal strictly: an unknown selector or tag is
//! rejected with [`Error::Malformed`].

use alloc::vec::Vec;

use crate::error::{Error, Result};
use crate::marshal::{Marshal, Reader, Unmarshal, marshal_tpm2b};
use crate::types::constants::{Alg, rh, st};
use crate::types::handles::Handle;
use crate::types::structures::Buffer;

/// Reads a hash selector that must name a real digest (`TPMI_ALG_HASH`, which
/// excludes `TPM_ALG_NULL`).
fn read_hash(r: &mut Reader<'_>) -> Result<Alg> {
    let hash = Alg::unmarshal(r)?;
    if hash == Alg::NULL {
        return Err(Error::Malformed("TPM_ALG_NULL where a hash is required"));
    }
    Ok(hash)
}

// ---------------------------------------------------------------------------
// TPMT_SIG_SCHEME
// ---------------------------------------------------------------------------

/// `TPMT_SIG_SCHEME`: the signing scheme a command should use (Part 2,
/// §11.2.1.5).
///
/// A key whose own scheme is fixed (every restricted signing key) must be
/// used with [`Null`](Self::Null) or the identical scheme. A key created
/// with a `NULL` scheme (such as [`Public::rsa_signing`]) needs a concrete
/// scheme here.
///
/// [`Public::rsa_signing`]: crate::types::Public::rsa_signing
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SigScheme {
    /// `TPM_ALG_NULL`: use the key's scheme.
    Null,
    /// `TPM_ALG_RSASSA` (PKCS#1 v1.5) with the given digest.
    Rsassa {
        /// Digest algorithm.
        hash: Alg,
    },
    /// `TPM_ALG_RSAPSS` with the given digest.
    Rsapss {
        /// Digest algorithm.
        hash: Alg,
    },
    /// `TPM_ALG_ECDSA` with the given digest.
    Ecdsa {
        /// Digest algorithm.
        hash: Alg,
    },
    /// `TPM_ALG_ECDAA` (`TPMS_SCHEME_ECDAA`).
    Ecdaa {
        /// Digest algorithm.
        hash: Alg,
        /// The `TPM2_Commit` counter value.
        count: u16,
    },
    /// `TPM_ALG_SM2` with the given digest.
    Sm2 {
        /// Digest algorithm.
        hash: Alg,
    },
    /// `TPM_ALG_ECSCHNORR` with the given digest.
    EcSchnorr {
        /// Digest algorithm.
        hash: Alg,
    },
    /// `TPM_ALG_HMAC` (an HMAC "signature" with a keyed-hash key).
    Hmac {
        /// Digest algorithm.
        hash: Alg,
    },
}

impl SigScheme {
    /// The scheme selector (`TPMI_ALG_SIG_SCHEME`).
    pub const fn alg(&self) -> Alg {
        match self {
            SigScheme::Null => Alg::NULL,
            SigScheme::Rsassa { .. } => Alg::RSASSA,
            SigScheme::Rsapss { .. } => Alg::RSAPSS,
            SigScheme::Ecdsa { .. } => Alg::ECDSA,
            SigScheme::Ecdaa { .. } => Alg::ECDAA,
            SigScheme::Sm2 { .. } => Alg::SM2,
            SigScheme::EcSchnorr { .. } => Alg::ECSCHNORR,
            SigScheme::Hmac { .. } => Alg::HMAC,
        }
    }

    /// The scheme's digest, or `None` for [`Null`](Self::Null).
    pub const fn hash(&self) -> Option<Alg> {
        match *self {
            SigScheme::Null => None,
            SigScheme::Rsassa { hash }
            | SigScheme::Rsapss { hash }
            | SigScheme::Ecdsa { hash }
            | SigScheme::Ecdaa { hash, .. }
            | SigScheme::Sm2 { hash }
            | SigScheme::EcSchnorr { hash }
            | SigScheme::Hmac { hash } => Some(hash),
        }
    }
}

impl crate::marshal::Sealed for SigScheme {}

impl Marshal for SigScheme {
    fn marshal(&self, out: &mut Vec<u8>) {
        self.alg().marshal(out);
        if let Some(hash) = self.hash() {
            hash.marshal(out);
        }
        if let SigScheme::Ecdaa { count, .. } = self {
            count.marshal(out);
        }
    }
}

impl Unmarshal for SigScheme {
    fn unmarshal(r: &mut Reader<'_>) -> Result<Self> {
        Ok(match Alg::unmarshal(r)? {
            Alg::NULL => SigScheme::Null,
            Alg::RSASSA => SigScheme::Rsassa {
                hash: read_hash(r)?,
            },
            Alg::RSAPSS => SigScheme::Rsapss {
                hash: read_hash(r)?,
            },
            Alg::ECDSA => SigScheme::Ecdsa {
                hash: read_hash(r)?,
            },
            Alg::ECDAA => SigScheme::Ecdaa {
                hash: read_hash(r)?,
                count: r.u16()?,
            },
            Alg::SM2 => SigScheme::Sm2 {
                hash: read_hash(r)?,
            },
            Alg::ECSCHNORR => SigScheme::EcSchnorr {
                hash: read_hash(r)?,
            },
            Alg::HMAC => SigScheme::Hmac {
                hash: read_hash(r)?,
            },
            _ => return Err(Error::Malformed("unknown signature scheme")),
        })
    }
}

// ---------------------------------------------------------------------------
// TPMT_SIGNATURE
// ---------------------------------------------------------------------------

/// `TPMT_SIGNATURE`: a signature and the scheme that produced it (Part 2,
/// §11.3.4).
///
/// RSA signatures carry the `TPMS_SIGNATURE_RSA` octet string. ECC
/// signatures carry the big-endian `r` and `s` scalars of
/// `TPMS_SIGNATURE_ECC`, exactly as the TPM sent them (normally zero-padded
/// to the curve size). An HMAC "signature" is a `TPMT_HA`.
///
/// [`crate::verify`] checks RSA and ECDSA signatures host-side.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Signature {
    /// `TPM_ALG_NULL`: no signature (e.g. a quote requested with a `NULL`
    /// signing key).
    Null,
    /// `TPM_ALG_RSASSA` (PKCS#1 v1.5).
    RsaSsa {
        /// Digest the signature covers.
        hash: Alg,
        /// The signature, as long as the modulus.
        sig: Buffer,
    },
    /// `TPM_ALG_RSAPSS`.
    RsaPss {
        /// Digest the signature covers.
        hash: Alg,
        /// The signature, as long as the modulus.
        sig: Buffer,
    },
    /// `TPM_ALG_ECDSA`.
    Ecdsa {
        /// Digest the signature covers.
        hash: Alg,
        /// `signatureR`.
        r: Buffer,
        /// `signatureS`.
        s: Buffer,
    },
    /// `TPM_ALG_ECDAA`.
    Ecdaa {
        /// Digest the signature covers.
        hash: Alg,
        /// `signatureR`.
        r: Buffer,
        /// `signatureS`.
        s: Buffer,
    },
    /// `TPM_ALG_SM2`.
    Sm2 {
        /// Digest the signature covers.
        hash: Alg,
        /// `signatureR`.
        r: Buffer,
        /// `signatureS`.
        s: Buffer,
    },
    /// `TPM_ALG_ECSCHNORR`.
    EcSchnorr {
        /// Digest the signature covers.
        hash: Alg,
        /// `signatureR`.
        r: Buffer,
        /// `signatureS`.
        s: Buffer,
    },
    /// `TPM_ALG_HMAC`: a `TPMT_HA`, whose digest is exactly the size of
    /// `hash`.
    Hmac {
        /// HMAC digest algorithm.
        hash: Alg,
        /// The HMAC value.
        digest: Buffer,
    },
}

impl Signature {
    /// The signature algorithm selector (`TPMI_ALG_SIG_SCHEME`).
    pub const fn alg(&self) -> Alg {
        match self {
            Signature::Null => Alg::NULL,
            Signature::RsaSsa { .. } => Alg::RSASSA,
            Signature::RsaPss { .. } => Alg::RSAPSS,
            Signature::Ecdsa { .. } => Alg::ECDSA,
            Signature::Ecdaa { .. } => Alg::ECDAA,
            Signature::Sm2 { .. } => Alg::SM2,
            Signature::EcSchnorr { .. } => Alg::ECSCHNORR,
            Signature::Hmac { .. } => Alg::HMAC,
        }
    }

    /// The digest the signature covers, or `None` for [`Null`](Self::Null).
    pub const fn hash(&self) -> Option<Alg> {
        match *self {
            Signature::Null => None,
            Signature::RsaSsa { hash, .. }
            | Signature::RsaPss { hash, .. }
            | Signature::Ecdsa { hash, .. }
            | Signature::Ecdaa { hash, .. }
            | Signature::Sm2 { hash, .. }
            | Signature::EcSchnorr { hash, .. }
            | Signature::Hmac { hash, .. } => Some(hash),
        }
    }

    /// The scheme that would make the TPM produce this kind of signature
    /// (`count` is reported as 0 for ECDAA, which the signature does not
    /// record).
    pub const fn scheme(&self) -> SigScheme {
        match *self {
            Signature::Null => SigScheme::Null,
            Signature::RsaSsa { hash, .. } => SigScheme::Rsassa { hash },
            Signature::RsaPss { hash, .. } => SigScheme::Rsapss { hash },
            Signature::Ecdsa { hash, .. } => SigScheme::Ecdsa { hash },
            Signature::Ecdaa { hash, .. } => SigScheme::Ecdaa { hash, count: 0 },
            Signature::Sm2 { hash, .. } => SigScheme::Sm2 { hash },
            Signature::EcSchnorr { hash, .. } => SigScheme::EcSchnorr { hash },
            Signature::Hmac { hash, .. } => SigScheme::Hmac { hash },
        }
    }

    /// Parses a complete `TPMT_SIGNATURE`. Trailing bytes are an error.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes);
        let s = Signature::unmarshal(&mut r)?;
        if !r.is_empty() {
            return Err(Error::Malformed("trailing bytes after TPMT_SIGNATURE"));
        }
        Ok(s)
    }
}

impl crate::marshal::Sealed for Signature {}

impl Marshal for Signature {
    fn marshal(&self, out: &mut Vec<u8>) {
        self.alg().marshal(out);
        match self {
            Signature::Null => {}
            Signature::RsaSsa { hash, sig } | Signature::RsaPss { hash, sig } => {
                hash.marshal(out);
                sig.marshal(out);
            }
            Signature::Ecdsa { hash, r, s }
            | Signature::Ecdaa { hash, r, s }
            | Signature::Sm2 { hash, r, s }
            | Signature::EcSchnorr { hash, r, s } => {
                hash.marshal(out);
                r.marshal(out);
                s.marshal(out);
            }
            Signature::Hmac { hash, digest } => {
                // TPMT_HA: the digest is a fixed-size array, not a TPM2B.
                hash.marshal(out);
                out.extend_from_slice(digest.as_slice());
            }
        }
    }
}

impl Unmarshal for Signature {
    fn unmarshal(r: &mut Reader<'_>) -> Result<Self> {
        fn ecc(r: &mut Reader<'_>) -> Result<(Alg, Buffer, Buffer)> {
            Ok((read_hash(r)?, Buffer::unmarshal(r)?, Buffer::unmarshal(r)?))
        }
        Ok(match Alg::unmarshal(r)? {
            Alg::NULL => Signature::Null,
            Alg::RSASSA => Signature::RsaSsa {
                hash: read_hash(r)?,
                sig: Buffer::unmarshal(r)?,
            },
            Alg::RSAPSS => Signature::RsaPss {
                hash: read_hash(r)?,
                sig: Buffer::unmarshal(r)?,
            },
            Alg::ECDSA => {
                let (hash, r, s) = ecc(r)?;
                Signature::Ecdsa { hash, r, s }
            }
            Alg::ECDAA => {
                let (hash, r, s) = ecc(r)?;
                Signature::Ecdaa { hash, r, s }
            }
            Alg::SM2 => {
                let (hash, r, s) = ecc(r)?;
                Signature::Sm2 { hash, r, s }
            }
            Alg::ECSCHNORR => {
                let (hash, r, s) = ecc(r)?;
                Signature::EcSchnorr { hash, r, s }
            }
            Alg::HMAC => {
                let hash = read_hash(r)?;
                let size = hash
                    .digest_size()
                    .ok_or(Error::Malformed("unknown HMAC signature digest"))?;
                Signature::Hmac {
                    hash,
                    digest: Buffer(r.take(size)?.to_vec()),
                }
            }
            _ => return Err(Error::Malformed("unknown signature algorithm")),
        })
    }
}

// ---------------------------------------------------------------------------
// Tickets
// ---------------------------------------------------------------------------

/// A TPM ticket: `TPMT_TK_HASHCHECK`, `TPMT_TK_VERIFIED` or
/// `TPMT_TK_CREATION` (Part 2, §10.7.3–10.7.6). All three are a tag, the
/// hierarchy whose proof keyed the ticket's HMAC, and that HMAC.
///
/// A ticket is the TPM's proof, to itself, that it performed some earlier
/// operation: that it hashed data which did not start with
/// `TPM_GENERATED_VALUE` (hash check, consumed by `TPM2_Sign` with a
/// restricted key), that a signature verified (verified), or that it created
/// an object (creation, consumed by `TPM2_CertifyCreation`).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Ticket {
    /// The structure tag: [`st::HASHCHECK`], [`st::VERIFIED`] or
    /// [`st::CREATION`].
    pub tag: u16,
    /// The hierarchy (`TPMI_RH_HIERARCHY`).
    pub hierarchy: Handle,
    /// The ticket HMAC (`TPM2B_DIGEST`).
    pub digest: Buffer,
}

impl Ticket {
    /// A ticket from its parts (e.g. one stored after the TPM issued it).
    pub fn new(tag: u16, hierarchy: Handle, digest: Buffer) -> Self {
        Ticket {
            tag,
            hierarchy,
            digest,
        }
    }

    /// The "null" hash-check ticket (`TPM_ST_HASHCHECK`, `TPM_RH_NULL`, empty
    /// digest): what `TPM2_Sign` takes with an unrestricted key.
    pub fn null_hashcheck() -> Self {
        Ticket {
            tag: st::HASHCHECK,
            hierarchy: Handle(rh::NULL),
            digest: Buffer::empty(),
        }
    }

    /// Whether this is a null ticket (`TPM_RH_NULL` hierarchy and an empty
    /// digest). The TPM returns one when the data was ineligible (for a
    /// hash check: it began with `TPM_GENERATED_VALUE`, or the hierarchy was
    /// `TPM_RH_NULL`).
    pub fn is_null(&self) -> bool {
        self.hierarchy == Handle(rh::NULL) && self.digest.is_empty()
    }

    /// Reads a ticket that must carry tag `tag`.
    pub fn unmarshal_tagged(r: &mut Reader<'_>, tag: u16) -> Result<Self> {
        let t = Ticket::unmarshal(r)?;
        if t.tag != tag {
            return Err(Error::Malformed("unexpected ticket tag"));
        }
        Ok(t)
    }
}

impl crate::marshal::Sealed for Ticket {}

impl Marshal for Ticket {
    fn marshal(&self, out: &mut Vec<u8>) {
        self.tag.marshal(out);
        self.hierarchy.marshal(out);
        self.digest.marshal(out);
    }
}

impl Unmarshal for Ticket {
    /// Reads any of the three ticket kinds; other tags are rejected.
    fn unmarshal(r: &mut Reader<'_>) -> Result<Self> {
        let tag = r.u16()?;
        if !matches!(tag, st::HASHCHECK | st::VERIFIED | st::CREATION) {
            return Err(Error::Malformed("unknown ticket tag"));
        }
        Ok(Ticket {
            tag,
            hierarchy: Handle::unmarshal(r)?,
            digest: Buffer::unmarshal(r)?,
        })
    }
}

// ---------------------------------------------------------------------------
// TPMS_ECC_POINT
// ---------------------------------------------------------------------------

/// `TPMS_ECC_POINT`: an affine point with big-endian coordinates (Part 2,
/// §11.2.5.2). Commands exchange it as a `TPM2B_ECC_POINT` (see
/// [`wrap_2b`](Self::wrap_2b) / [`unmarshal_2b`](Self::unmarshal_2b)).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct EccPoint {
    /// X coordinate.
    pub x: Buffer,
    /// Y coordinate.
    pub y: Buffer,
}

impl EccPoint {
    /// The point `(x, y)`, coordinates big-endian.
    pub fn new(x: Buffer, y: Buffer) -> Self {
        EccPoint { x, y }
    }

    /// Whether both coordinates are empty: the "no point" a TPM returns for
    /// an output it did not compute (e.g. `K` and `L` of a `TPM2_Commit`
    /// without `s2`), and what [`Default`] gives. It marshals as
    /// `TPM2B_ECC_POINT` size 4, the form the TPM accepts for an absent
    /// point.
    pub fn is_empty(&self) -> bool {
        self.x.is_empty() && self.y.is_empty()
    }

    /// Emits the `TPM2B_ECC_POINT` form (size-prefixed).
    pub fn wrap_2b(&self, out: &mut Vec<u8>) -> Result<()> {
        marshal_tpm2b(&self.to_bytes(), out)
    }

    /// Reads a `TPM2B_ECC_POINT`. The point must fill the declared size
    /// exactly.
    pub fn unmarshal_2b(r: &mut Reader<'_>) -> Result<Self> {
        let mut inner = Reader::new(r.tpm2b()?);
        let p = EccPoint::unmarshal(&mut inner)?;
        if !inner.is_empty() {
            return Err(Error::Malformed("trailing bytes in TPM2B_ECC_POINT"));
        }
        Ok(p)
    }
}

impl crate::marshal::Sealed for EccPoint {}

impl Marshal for EccPoint {
    fn marshal(&self, out: &mut Vec<u8>) {
        self.x.marshal(out);
        self.y.marshal(out);
    }
}

impl Unmarshal for EccPoint {
    fn unmarshal(r: &mut Reader<'_>) -> Result<Self> {
        Ok(EccPoint {
            x: Buffer::unmarshal(r)?,
            y: Buffer::unmarshal(r)?,
        })
    }
}

// ---------------------------------------------------------------------------
// TPMI_ECC_KEY_EXCHANGE
// ---------------------------------------------------------------------------

/// `TPMI_ECC_KEY_EXCHANGE`: the two-phase key-exchange scheme of
/// `TPM2_ZGen_2Phase` (Part 2, §11.2.3.1; Part 1, §C.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyExchangeScheme {
    /// `TPM_ALG_ECDH`: two independent Diffie-Hellman products, one with the
    /// static keys and one with the ephemeral keys (SP 800-56A C(2e, 2s)).
    Ecdh,
    /// `TPM_ALG_ECMQV`: the MQV primitive (SP 800-56A C(2e, 2s, ECC MQV)).
    Ecmqv,
    /// `TPM_ALG_SM2`: the SM2 key-exchange primitive (GM/T 0003.3).
    Sm2,
}

impl KeyExchangeScheme {
    /// The scheme selector.
    pub const fn alg(&self) -> Alg {
        match self {
            KeyExchangeScheme::Ecdh => Alg::ECDH,
            KeyExchangeScheme::Ecmqv => Alg::ECMQV,
            KeyExchangeScheme::Sm2 => Alg::SM2,
        }
    }
}

impl crate::marshal::Sealed for KeyExchangeScheme {}

impl Marshal for KeyExchangeScheme {
    fn marshal(&self, out: &mut Vec<u8>) {
        self.alg().marshal(out);
    }
}

impl Unmarshal for KeyExchangeScheme {
    fn unmarshal(r: &mut Reader<'_>) -> Result<Self> {
        Ok(match Alg::unmarshal(r)? {
            Alg::ECDH => KeyExchangeScheme::Ecdh,
            Alg::ECMQV => KeyExchangeScheme::Ecmqv,
            Alg::SM2 => KeyExchangeScheme::Sm2,
            _ => return Err(Error::Malformed("unknown key-exchange scheme")),
        })
    }
}

// ---------------------------------------------------------------------------
// TPMT_RSA_DECRYPT
// ---------------------------------------------------------------------------

/// `TPMT_RSA_DECRYPT`: the padding for `TPM2_RSA_Encrypt` /
/// `TPM2_RSA_Decrypt` (Part 2, §11.2.4.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RsaDecryptScheme {
    /// `TPM_ALG_NULL`: use the key's scheme. If the key has none either, the
    /// TPM performs raw (unpadded) RSA.
    Null,
    /// `TPM_ALG_RSAES`: PKCS#1 v1.5 encryption padding.
    Rsaes,
    /// `TPM_ALG_OAEP` with the given digest (also used for MGF1).
    Oaep {
        /// Digest algorithm.
        hash: Alg,
    },
}

impl crate::marshal::Sealed for RsaDecryptScheme {}

impl Marshal for RsaDecryptScheme {
    fn marshal(&self, out: &mut Vec<u8>) {
        match self {
            RsaDecryptScheme::Null => Alg::NULL.marshal(out),
            RsaDecryptScheme::Rsaes => Alg::RSAES.marshal(out),
            RsaDecryptScheme::Oaep { hash } => {
                Alg::OAEP.marshal(out);
                hash.marshal(out);
            }
        }
    }
}

impl Unmarshal for RsaDecryptScheme {
    fn unmarshal(r: &mut Reader<'_>) -> Result<Self> {
        Ok(match Alg::unmarshal(r)? {
            Alg::NULL => RsaDecryptScheme::Null,
            Alg::RSAES => RsaDecryptScheme::Rsaes,
            Alg::OAEP => RsaDecryptScheme::Oaep {
                hash: read_hash(r)?,
            },
            _ => return Err(Error::Malformed("unknown RSA decryption scheme")),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rt<T: Marshal + Unmarshal + PartialEq + core::fmt::Debug>(v: &T) {
        let bytes = v.to_bytes();
        let mut r = Reader::new(&bytes);
        assert_eq!(&T::unmarshal(&mut r).unwrap(), v);
        assert!(r.is_empty());
        // Every strict prefix must fail cleanly.
        for n in 0..bytes.len() {
            let mut r = Reader::new(&bytes[..n]);
            assert!(T::unmarshal(&mut r).is_err(), "prefix {n} parsed");
        }
    }

    #[test]
    fn sig_scheme_round_trips() {
        for s in [
            SigScheme::Null,
            SigScheme::Rsassa { hash: Alg::SHA256 },
            SigScheme::Rsapss { hash: Alg::SHA384 },
            SigScheme::Ecdsa { hash: Alg::SHA256 },
            SigScheme::Ecdaa {
                hash: Alg::SHA256,
                count: 7,
            },
            SigScheme::Sm2 { hash: Alg::SM3_256 },
            SigScheme::EcSchnorr { hash: Alg::SHA256 },
            SigScheme::Hmac { hash: Alg::SHA1 },
        ] {
            rt(&s);
        }
        assert_eq!(
            SigScheme::Ecdsa { hash: Alg::SHA256 }.to_bytes(),
            [0x00, 0x18, 0x00, 0x0B]
        );
    }

    #[test]
    fn signature_round_trips() {
        let b = |n: usize, v: u8| Buffer(alloc::vec![v; n]);
        for s in [
            Signature::Null,
            Signature::RsaSsa {
                hash: Alg::SHA256,
                sig: b(256, 1),
            },
            Signature::RsaPss {
                hash: Alg::SHA256,
                sig: b(256, 2),
            },
            Signature::Ecdsa {
                hash: Alg::SHA256,
                r: b(32, 3),
                s: b(32, 4),
            },
            Signature::EcSchnorr {
                hash: Alg::SHA384,
                r: b(48, 5),
                s: b(48, 6),
            },
            Signature::Hmac {
                hash: Alg::SHA256,
                digest: b(32, 7),
            },
        ] {
            rt(&s);
            assert_eq!(Signature::from_bytes(&s.to_bytes()).unwrap(), s);
        }
    }

    #[test]
    fn signature_rejects_bad_input() {
        // Unknown selector.
        assert!(Signature::from_bytes(&[0x00, 0x99]).is_err());
        // RSAES is an encryption scheme, not a signature.
        assert!(Signature::from_bytes(&[0x00, 0x15]).is_err());
        // NULL hash inside an ECDSA signature.
        assert!(Signature::from_bytes(&[0x00, 0x18, 0x00, 0x10, 0, 0, 0, 0]).is_err());
        // HMAC with an unknown digest size.
        assert!(Signature::from_bytes(&[0x00, 0x05, 0x12, 0x34]).is_err());
        // Trailing bytes.
        assert!(Signature::from_bytes(&[0x00, 0x10, 0x00]).is_err());
        // Truncated HMAC digest.
        let mut v = alloc::vec![0x00, 0x05, 0x00, 0x0B];
        v.extend_from_slice(&[0; 31]);
        assert!(Signature::from_bytes(&v).is_err());
    }

    #[test]
    fn tickets() {
        let t = Ticket::null_hashcheck();
        assert!(t.is_null());
        assert_eq!(
            t.to_bytes(),
            [0x80, 0x24, 0x40, 0x00, 0x00, 0x07, 0x00, 0x00]
        );
        rt(&t);
        rt(&Ticket {
            tag: st::CREATION,
            hierarchy: Handle(rh::OWNER),
            digest: Buffer(alloc::vec![9; 32]),
        });
        // Unknown tag.
        let mut r = Reader::new(&[0x80, 0x01, 0x40, 0, 0, 7, 0, 0]);
        assert!(Ticket::unmarshal(&mut r).is_err());
        // Wrong tag for the context.
        let bytes = t.to_bytes();
        let mut r = Reader::new(&bytes);
        assert!(Ticket::unmarshal_tagged(&mut r, st::VERIFIED).is_err());
    }

    #[test]
    fn ecc_point_2b() {
        let p = EccPoint {
            x: Buffer(alloc::vec![1; 32]),
            y: Buffer(alloc::vec![2; 32]),
        };
        rt(&p);
        let mut out = Vec::new();
        p.wrap_2b(&mut out).unwrap();
        assert_eq!(&out[..2], &[0, 68]);
        let mut r = Reader::new(&out);
        assert_eq!(EccPoint::unmarshal_2b(&mut r).unwrap(), p);
        // A size prefix larger than the point leaves trailing bytes.
        let mut bad = alloc::vec![0, 5, 0, 0, 0, 0, 0xFF];
        let mut r = Reader::new(&bad);
        assert!(EccPoint::unmarshal_2b(&mut r).is_err());
        bad[1] = 4;
        let mut r = Reader::new(&bad);
        assert!(EccPoint::unmarshal_2b(&mut r).is_ok());
    }

    #[test]
    fn key_exchange_scheme() {
        for s in [
            KeyExchangeScheme::Ecdh,
            KeyExchangeScheme::Ecmqv,
            KeyExchangeScheme::Sm2,
        ] {
            rt(&s);
        }
        assert_eq!(KeyExchangeScheme::Ecmqv.to_bytes(), [0x00, 0x1D]);
        let mut r = Reader::new(&[0x00, 0x18]);
        assert!(KeyExchangeScheme::unmarshal(&mut r).is_err());
    }

    #[test]
    fn rsa_decrypt_scheme() {
        rt(&RsaDecryptScheme::Null);
        rt(&RsaDecryptScheme::Rsaes);
        rt(&RsaDecryptScheme::Oaep { hash: Alg::SHA256 });
        let mut r = Reader::new(&[0x00, 0x14, 0x00, 0x0B]);
        assert!(RsaDecryptScheme::unmarshal(&mut r).is_err());
    }
}
