//! The TPM structure subset this crate models (Part 2, §10–15).
//!
//! Design notes:
//!
//! * **`TPM2B_*` buffers are [`Buffer`]**: a length-prefixed byte vector. A
//!   digest, a private blob, a Name, an auth value and sealed data are all
//!   `Buffer`s. Their meaning comes from context, not from distinct types.
//! * **`TPMT_PUBLIC` is fully modelled.** [`Public`] marshals *and*
//!   unmarshals every object type (RSA, ECC, KEYEDHASH, SYMCIPHER) together
//!   with its `TPMU_PUBLIC_PARMS` and `TPMU_PUBLIC_ID` unions. Commands that
//!   return a public area still hand back the exact bytes the TPM produced (as
//!   a [`Buffer`]), because an object's Name is a hash of those exact bytes and
//!   `TPM2_Load` wants them verbatim. Parse them on demand with
//!   [`Public::from_bytes`]. A parsed area re-marshals to the same bytes.
//! * **Unions are enums, structures are structs.** A selector-keyed `TPMU_*`
//!   union becomes a Rust enum whose variants carry the selected member. These
//!   enums are `#[non_exhaustive]`, since new algorithms add variants. The
//!   plain `TPMS_*` members are exhaustive structs with public fields because
//!   the specification fixes their layout.
//! * **Unmarshalling is strict.** Device output is untrusted. Every read is
//!   bounds-checked, allocation is bounded by the 16-bit `TPM2B` sizes, and
//!   an unknown union selector is rejected with [`Error::Malformed`] rather
//!   than guessed at.

use alloc::vec::Vec;

use crate::crypto;
use crate::error::{Error, Result};
use crate::marshal::{Marshal, Reader, Unmarshal, marshal_tpm2b};
use crate::types::attributes::ObjectAttributes;
use crate::types::constants::Alg;
use crate::types::handles::Handle;

/// `TPM_ECC_CURVE` identifiers (Part 2, §6.4).
pub mod ecc_curve {
    /// NIST P-192 (`TPM_ECC_NIST_P192`).
    pub const NIST_P192: u16 = 0x0001;
    /// NIST P-224 (`TPM_ECC_NIST_P224`).
    pub const NIST_P224: u16 = 0x0002;
    /// NIST P-256 (`TPM_ECC_NIST_P256`).
    pub const NIST_P256: u16 = 0x0003;
    /// NIST P-384 (`TPM_ECC_NIST_P384`).
    pub const NIST_P384: u16 = 0x0004;
    /// NIST P-521 (`TPM_ECC_NIST_P521`).
    pub const NIST_P521: u16 = 0x0005;
    /// Barreto-Naehrig 256-bit curve (`TPM_ECC_BN_P256`).
    pub const BN_P256: u16 = 0x0010;
    /// Barreto-Naehrig 638-bit curve (`TPM_ECC_BN_P638`).
    pub const BN_P638: u16 = 0x0011;
    /// The SM2 curve (`TPM_ECC_SM2_P256`).
    pub const SM2_P256: u16 = 0x0020;
}

/// A `TPM2B_*` buffer: a `UINT16`-length-prefixed byte string.
///
/// Used for every sized buffer the spec gives a distinct `TPM2B_*` name:
/// digests, auth values, Names, private blobs, sealed data, the opaque
/// `TPM2B_PUBLIC` re-load blob, and so on.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Buffer(pub Vec<u8>);

impl Buffer {
    /// An empty buffer (marshals as the two bytes `00 00`).
    pub fn empty() -> Self {
        Buffer(Vec::new())
    }

    /// Borrows the contained bytes.
    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }

    /// Consumes the buffer, yielding its bytes.
    pub fn into_vec(self) -> Vec<u8> {
        self.0
    }

    /// The byte length.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether the buffer is empty.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl AsRef<[u8]> for Buffer {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl From<Vec<u8>> for Buffer {
    fn from(v: Vec<u8>) -> Self {
        Buffer(v)
    }
}

impl From<&[u8]> for Buffer {
    fn from(v: &[u8]) -> Self {
        Buffer(v.to_vec())
    }
}

impl core::fmt::Debug for Buffer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Buffer({} bytes)", self.0.len())
    }
}

impl crate::marshal::Sealed for Buffer {}

impl Marshal for Buffer {
    fn marshal(&self, out: &mut Vec<u8>) {
        // A Buffer never exceeds 2^16-1 in practice; if it somehow did, emit a
        // truncated-but-consistent length rather than panic. Callers building
        // oversized buffers are a usage bug caught elsewhere.
        marshal_tpm2b(&self.0, out).ok();
    }
}

impl Unmarshal for Buffer {
    fn unmarshal(r: &mut Reader<'_>) -> Result<Self> {
        Ok(Buffer(r.tpm2b()?.to_vec()))
    }
}

// ---------------------------------------------------------------------------
// Symmetric definition and scheme unions
// ---------------------------------------------------------------------------

/// `TPMT_SYM_DEF_OBJECT`: the symmetric algorithm of a storage key's child
/// protection, or of a `SYMCIPHER` object (Part 2, §11.1.7).
///
/// When `algorithm` is `TPM_ALG_NULL`, only the selector is on the wire and
/// `key_bits`/`mode` are ignored when marshalling (and read back as `0` /
/// `TPM_ALG_NULL`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct SymDefObject {
    /// The symmetric algorithm (`TPMI_ALG_SYM_OBJECT`: `TPM_ALG_AES`,
    /// `TPM_ALG_SM4`, `TPM_ALG_CAMELLIA`, or `TPM_ALG_NULL` for none).
    pub algorithm: Alg,
    /// Key size in bits (`TPMU_SYM_KEY_BITS`).
    pub key_bits: u16,
    /// Block-cipher mode (`TPMU_SYM_MODE`, e.g. `TPM_ALG_CFB`, which a storage
    /// key requires).
    pub mode: Alg,
}

impl SymDefObject {
    /// `algorithm` with a `key_bits`-bit key in block mode `mode`.
    pub const fn new(algorithm: Alg, key_bits: u16, mode: Alg) -> Self {
        SymDefObject {
            algorithm,
            key_bits,
            mode,
        }
    }

    /// AES-128 in CFB mode: the standard child-protection cipher for a
    /// storage parent.
    pub const fn aes128_cfb() -> Self {
        SymDefObject {
            algorithm: Alg::AES,
            key_bits: 128,
            mode: Alg::CFB,
        }
    }

    /// AES-256 in CFB mode.
    pub const fn aes256_cfb() -> Self {
        SymDefObject {
            algorithm: Alg::AES,
            key_bits: 256,
            mode: Alg::CFB,
        }
    }

    /// No symmetric algorithm (`TPM_ALG_NULL`).
    pub const fn null() -> Self {
        SymDefObject {
            algorithm: Alg::NULL,
            key_bits: 0,
            mode: Alg::NULL,
        }
    }
}

impl crate::marshal::Sealed for SymDefObject {}

impl Marshal for SymDefObject {
    fn marshal(&self, out: &mut Vec<u8>) {
        self.algorithm.marshal(out);
        if self.algorithm != Alg::NULL {
            // TPMU_SYM_KEY_BITS / TPMU_SYM_MODE for a block-cipher object.
            self.key_bits.marshal(out);
            self.mode.marshal(out);
        }
    }
}

impl Unmarshal for SymDefObject {
    fn unmarshal(r: &mut Reader<'_>) -> Result<Self> {
        let algorithm = Alg::unmarshal(r)?;
        match algorithm {
            Alg::NULL => Ok(SymDefObject::null()),
            Alg::AES | Alg::SM4 | Alg::CAMELLIA => {
                let key_bits = r.u16()?;
                let mode = Alg::unmarshal(r)?;
                Ok(SymDefObject {
                    algorithm,
                    key_bits,
                    mode,
                })
            }
            _ => Err(Error::Malformed("unknown TPMT_SYM_DEF_OBJECT algorithm")),
        }
    }
}

/// `TPMT_RSA_SCHEME` / `TPMT_ECC_SCHEME`: an asymmetric key's scheme and its
/// `TPMU_ASYM_SCHEME` details (Part 2, §11.2.3–11.2.5).
///
/// RSA keys accept [`Null`](Self::Null), [`Rsassa`](Self::Rsassa),
/// [`Rsapss`](Self::Rsapss), [`Rsaes`](Self::Rsaes) and [`Oaep`](Self::Oaep).
/// ECC keys accept [`Null`](Self::Null), [`Ecdsa`](Self::Ecdsa),
/// [`Ecdaa`](Self::Ecdaa), [`Sm2`](Self::Sm2), [`EcSchnorr`](Self::EcSchnorr),
/// [`Ecdh`](Self::Ecdh) and [`Ecmqv`](Self::Ecmqv). Parsing a public area
/// rejects a scheme that does not belong to the key type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum AsymScheme {
    /// `TPM_ALG_NULL`: no scheme is fixed at creation; the command using the
    /// key picks one. Restricted keys may not use it.
    Null,
    /// `TPM_ALG_RSASSA` (PKCS#1 v1.5 signatures) with the given hash.
    Rsassa {
        /// Digest algorithm.
        hash: Alg,
    },
    /// `TPM_ALG_RSAPSS` signatures with the given hash.
    Rsapss {
        /// Digest algorithm.
        hash: Alg,
    },
    /// `TPM_ALG_ECDSA` signatures with the given hash.
    Ecdsa {
        /// Digest algorithm.
        hash: Alg,
    },
    /// `TPM_ALG_ECDAA` anonymous signatures (`TPMS_SCHEME_ECDAA`).
    Ecdaa {
        /// Digest algorithm.
        hash: Alg,
        /// The `TPM2_Commit` counter value.
        count: u16,
    },
    /// `TPM_ALG_SM2` signatures with the given hash.
    Sm2 {
        /// Digest algorithm.
        hash: Alg,
    },
    /// `TPM_ALG_ECSCHNORR` signatures with the given hash.
    EcSchnorr {
        /// Digest algorithm.
        hash: Alg,
    },
    /// `TPM_ALG_RSAES` (PKCS#1 v1.5 encryption). Carries no details.
    Rsaes,
    /// `TPM_ALG_OAEP` encryption with the given hash.
    Oaep {
        /// Digest algorithm.
        hash: Alg,
    },
    /// `TPM_ALG_ECDH` key exchange with the given KDF hash.
    Ecdh {
        /// Digest algorithm.
        hash: Alg,
    },
    /// `TPM_ALG_ECMQV` key exchange with the given KDF hash.
    Ecmqv {
        /// Digest algorithm.
        hash: Alg,
    },
}

impl AsymScheme {
    /// The scheme selector (`TPM_ALG_*`).
    pub const fn alg(&self) -> Alg {
        match self {
            AsymScheme::Null => Alg::NULL,
            AsymScheme::Rsassa { .. } => Alg::RSASSA,
            AsymScheme::Rsapss { .. } => Alg::RSAPSS,
            AsymScheme::Ecdsa { .. } => Alg::ECDSA,
            AsymScheme::Ecdaa { .. } => Alg::ECDAA,
            AsymScheme::Sm2 { .. } => Alg::SM2,
            AsymScheme::EcSchnorr { .. } => Alg::ECSCHNORR,
            AsymScheme::Rsaes => Alg::RSAES,
            AsymScheme::Oaep { .. } => Alg::OAEP,
            AsymScheme::Ecdh { .. } => Alg::ECDH,
            AsymScheme::Ecmqv { .. } => Alg::ECMQV,
        }
    }

    /// The scheme's hash algorithm, or `None` for [`Null`](Self::Null) and
    /// [`Rsaes`](Self::Rsaes), which carry none.
    pub const fn hash(&self) -> Option<Alg> {
        match *self {
            AsymScheme::Null | AsymScheme::Rsaes => None,
            AsymScheme::Rsassa { hash }
            | AsymScheme::Rsapss { hash }
            | AsymScheme::Ecdsa { hash }
            | AsymScheme::Ecdaa { hash, .. }
            | AsymScheme::Sm2 { hash }
            | AsymScheme::EcSchnorr { hash }
            | AsymScheme::Oaep { hash }
            | AsymScheme::Ecdh { hash }
            | AsymScheme::Ecmqv { hash } => Some(hash),
        }
    }

    /// Whether this scheme is valid in a `TPMT_RSA_SCHEME`
    /// (`TPMI_ALG_RSA_SCHEME`).
    pub const fn is_rsa_scheme(&self) -> bool {
        matches!(
            self,
            AsymScheme::Null
                | AsymScheme::Rsassa { .. }
                | AsymScheme::Rsapss { .. }
                | AsymScheme::Rsaes
                | AsymScheme::Oaep { .. }
        )
    }

    /// Whether this scheme is valid in a `TPMT_ECC_SCHEME`
    /// (`TPMI_ALG_ECC_SCHEME`).
    pub const fn is_ecc_scheme(&self) -> bool {
        matches!(
            self,
            AsymScheme::Null
                | AsymScheme::Ecdsa { .. }
                | AsymScheme::Ecdaa { .. }
                | AsymScheme::Sm2 { .. }
                | AsymScheme::EcSchnorr { .. }
                | AsymScheme::Ecdh { .. }
                | AsymScheme::Ecmqv { .. }
        )
    }
}

impl crate::marshal::Sealed for AsymScheme {}

impl Marshal for AsymScheme {
    fn marshal(&self, out: &mut Vec<u8>) {
        self.alg().marshal(out);
        if let Some(hash) = self.hash() {
            hash.marshal(out);
        }
        if let AsymScheme::Ecdaa { count, .. } = self {
            count.marshal(out);
        }
    }
}

impl Unmarshal for AsymScheme {
    /// Reads any `TPMI_ALG_ASYM_SCHEME` member. The enclosing RSA/ECC
    /// parameters narrow it further.
    fn unmarshal(r: &mut Reader<'_>) -> Result<Self> {
        let alg = Alg::unmarshal(r)?;
        Ok(match alg {
            Alg::NULL => AsymScheme::Null,
            Alg::RSAES => AsymScheme::Rsaes,
            Alg::RSASSA => AsymScheme::Rsassa {
                hash: Alg::unmarshal(r)?,
            },
            Alg::RSAPSS => AsymScheme::Rsapss {
                hash: Alg::unmarshal(r)?,
            },
            Alg::ECDSA => AsymScheme::Ecdsa {
                hash: Alg::unmarshal(r)?,
            },
            Alg::ECDAA => AsymScheme::Ecdaa {
                hash: Alg::unmarshal(r)?,
                count: r.u16()?,
            },
            Alg::SM2 => AsymScheme::Sm2 {
                hash: Alg::unmarshal(r)?,
            },
            Alg::ECSCHNORR => AsymScheme::EcSchnorr {
                hash: Alg::unmarshal(r)?,
            },
            Alg::OAEP => AsymScheme::Oaep {
                hash: Alg::unmarshal(r)?,
            },
            Alg::ECDH => AsymScheme::Ecdh {
                hash: Alg::unmarshal(r)?,
            },
            Alg::ECMQV => AsymScheme::Ecmqv {
                hash: Alg::unmarshal(r)?,
            },
            _ => return Err(Error::Malformed("unknown asymmetric scheme")),
        })
    }
}

/// `TPMT_KEYEDHASH_SCHEME`: the scheme of a `KEYEDHASH` object (Part 2,
/// §11.1.23).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyedHashScheme {
    /// `TPM_ALG_NULL`: a sealed data object (or an unrestricted key whose
    /// scheme is picked at use).
    Null,
    /// `TPM_ALG_HMAC`: an HMAC key (`TPMS_SCHEME_HMAC`).
    Hmac {
        /// HMAC digest algorithm.
        hash: Alg,
    },
    /// `TPM_ALG_XOR`: an XOR obfuscation / derivation key
    /// (`TPMS_SCHEME_XOR`).
    Xor {
        /// Hash used by the KDF.
        hash: Alg,
        /// The KDF (`TPMI_ALG_KDF`, e.g. `TPM_ALG_KDF1_SP800_108`).
        kdf: Alg,
    },
}

impl KeyedHashScheme {
    /// The scheme selector (`TPM_ALG_*`).
    pub const fn alg(&self) -> Alg {
        match self {
            KeyedHashScheme::Null => Alg::NULL,
            KeyedHashScheme::Hmac { .. } => Alg::HMAC,
            KeyedHashScheme::Xor { .. } => Alg::XOR,
        }
    }
}

impl crate::marshal::Sealed for KeyedHashScheme {}

impl Marshal for KeyedHashScheme {
    fn marshal(&self, out: &mut Vec<u8>) {
        self.alg().marshal(out);
        match self {
            KeyedHashScheme::Null => {}
            KeyedHashScheme::Hmac { hash } => hash.marshal(out),
            KeyedHashScheme::Xor { hash, kdf } => {
                hash.marshal(out);
                kdf.marshal(out);
            }
        }
    }
}

impl Unmarshal for KeyedHashScheme {
    fn unmarshal(r: &mut Reader<'_>) -> Result<Self> {
        Ok(match Alg::unmarshal(r)? {
            Alg::NULL => KeyedHashScheme::Null,
            Alg::HMAC => KeyedHashScheme::Hmac {
                hash: Alg::unmarshal(r)?,
            },
            Alg::XOR => KeyedHashScheme::Xor {
                hash: Alg::unmarshal(r)?,
                kdf: Alg::unmarshal(r)?,
            },
            _ => return Err(Error::Malformed("unknown keyed-hash scheme")),
        })
    }
}

/// `TPMT_KDF_SCHEME`: the key-derivation function of an ECC key (Part 2,
/// §11.2.3.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum KdfScheme {
    /// `TPM_ALG_NULL`: no KDF.
    Null,
    /// `TPM_ALG_MGF1` (IEEE 1363a) with the given hash.
    Mgf1 {
        /// Digest algorithm.
        hash: Alg,
    },
    /// `TPM_ALG_KDF1_SP800_56A` with the given hash.
    Kdf1Sp800_56a {
        /// Digest algorithm.
        hash: Alg,
    },
    /// `TPM_ALG_KDF2` (IEEE 1363a) with the given hash.
    Kdf2 {
        /// Digest algorithm.
        hash: Alg,
    },
    /// `TPM_ALG_KDF1_SP800_108` with the given hash.
    Kdf1Sp800_108 {
        /// Digest algorithm.
        hash: Alg,
    },
}

impl KdfScheme {
    /// The KDF selector (`TPM_ALG_*`).
    pub const fn alg(&self) -> Alg {
        match self {
            KdfScheme::Null => Alg::NULL,
            KdfScheme::Mgf1 { .. } => Alg::MGF1,
            KdfScheme::Kdf1Sp800_56a { .. } => Alg::KDF1_SP800_56A,
            KdfScheme::Kdf2 { .. } => Alg::KDF2,
            KdfScheme::Kdf1Sp800_108 { .. } => Alg::KDF1_SP800_108,
        }
    }
}

impl crate::marshal::Sealed for KdfScheme {}

impl Marshal for KdfScheme {
    fn marshal(&self, out: &mut Vec<u8>) {
        self.alg().marshal(out);
        match *self {
            KdfScheme::Null => {}
            KdfScheme::Mgf1 { hash }
            | KdfScheme::Kdf1Sp800_56a { hash }
            | KdfScheme::Kdf2 { hash }
            | KdfScheme::Kdf1Sp800_108 { hash } => hash.marshal(out),
        }
    }
}

impl Unmarshal for KdfScheme {
    fn unmarshal(r: &mut Reader<'_>) -> Result<Self> {
        Ok(match Alg::unmarshal(r)? {
            Alg::NULL => KdfScheme::Null,
            Alg::MGF1 => KdfScheme::Mgf1 {
                hash: Alg::unmarshal(r)?,
            },
            Alg::KDF1_SP800_56A => KdfScheme::Kdf1Sp800_56a {
                hash: Alg::unmarshal(r)?,
            },
            Alg::KDF2 => KdfScheme::Kdf2 {
                hash: Alg::unmarshal(r)?,
            },
            Alg::KDF1_SP800_108 => KdfScheme::Kdf1Sp800_108 {
                hash: Alg::unmarshal(r)?,
            },
            _ => return Err(Error::Malformed("unknown KDF scheme")),
        })
    }
}

// ---------------------------------------------------------------------------
// TPMU_PUBLIC_PARMS / TPMU_PUBLIC_ID / TPMT_PUBLIC
// ---------------------------------------------------------------------------

/// `TPMU_PUBLIC_PARMS`: the algorithm-specific parameters of a `TPMT_PUBLIC`
/// (Part 2, §12.2.3.7). The variant also determines the object's `type`.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PublicParms {
    /// `TPMS_KEYEDHASH_PARMS` (`TPM_ALG_KEYEDHASH`). `scheme` is
    /// [`KeyedHashScheme::Null`] for a sealed data object.
    KeyedHash {
        /// The keyed-hash scheme.
        scheme: KeyedHashScheme,
    },
    /// `TPMS_SYMCIPHER_PARMS` (`TPM_ALG_SYMCIPHER`): a symmetric key.
    SymCipher {
        /// The cipher, key size and mode.
        sym: SymDefObject,
    },
    /// `TPMS_RSA_PARMS` (`TPM_ALG_RSA`).
    Rsa {
        /// Child-protection cipher for a restricted decryption (storage) key.
        /// Must be [`SymDefObject::null`] otherwise.
        symmetric: SymDefObject,
        /// Key-use scheme (must satisfy [`AsymScheme::is_rsa_scheme`]).
        scheme: AsymScheme,
        /// Modulus size in bits (e.g. 2048).
        key_bits: u16,
        /// Public exponent. `0` means the default 2<sup>16</sup>+1.
        exponent: u32,
    },
    /// `TPMS_ECC_PARMS` (`TPM_ALG_ECC`).
    Ecc {
        /// Child-protection cipher for a restricted decryption (storage) key.
        /// Must be [`SymDefObject::null`] otherwise.
        symmetric: SymDefObject,
        /// Key-use scheme (must satisfy [`AsymScheme::is_ecc_scheme`]).
        scheme: AsymScheme,
        /// `TPM_ECC_CURVE` (see [`ecc_curve`]).
        curve: u16,
        /// KDF scheme ([`KdfScheme::Null`] for most keys).
        kdf: KdfScheme,
    },
}

impl PublicParms {
    /// The `TPMI_ALG_PUBLIC` object type these parameters belong to.
    pub const fn object_type(&self) -> Alg {
        match self {
            PublicParms::KeyedHash { .. } => Alg::KEYEDHASH,
            PublicParms::SymCipher { .. } => Alg::SYMCIPHER,
            PublicParms::Rsa { .. } => Alg::RSA,
            PublicParms::Ecc { .. } => Alg::ECC,
        }
    }

    /// Reads the union member selected by object type `type_`.
    fn unmarshal_for(type_: Alg, r: &mut Reader<'_>) -> Result<Self> {
        Ok(match type_ {
            Alg::KEYEDHASH => PublicParms::KeyedHash {
                scheme: KeyedHashScheme::unmarshal(r)?,
            },
            Alg::SYMCIPHER => PublicParms::SymCipher {
                sym: SymDefObject::unmarshal(r)?,
            },
            Alg::RSA => {
                let symmetric = SymDefObject::unmarshal(r)?;
                let scheme = AsymScheme::unmarshal(r)?;
                if !scheme.is_rsa_scheme() {
                    return Err(Error::Malformed("scheme not valid for an RSA key"));
                }
                PublicParms::Rsa {
                    symmetric,
                    scheme,
                    key_bits: r.u16()?,
                    exponent: r.u32()?,
                }
            }
            Alg::ECC => {
                let symmetric = SymDefObject::unmarshal(r)?;
                let scheme = AsymScheme::unmarshal(r)?;
                if !scheme.is_ecc_scheme() {
                    return Err(Error::Malformed("scheme not valid for an ECC key"));
                }
                PublicParms::Ecc {
                    symmetric,
                    scheme,
                    curve: r.u16()?,
                    kdf: KdfScheme::unmarshal(r)?,
                }
            }
            _ => return Err(Error::Malformed("unknown TPMT_PUBLIC type")),
        })
    }
}

impl crate::marshal::Sealed for PublicParms {}

impl Marshal for PublicParms {
    fn marshal(&self, out: &mut Vec<u8>) {
        match self {
            PublicParms::KeyedHash { scheme } => scheme.marshal(out),
            PublicParms::SymCipher { sym } => sym.marshal(out),
            PublicParms::Rsa {
                symmetric,
                scheme,
                key_bits,
                exponent,
            } => {
                symmetric.marshal(out);
                scheme.marshal(out);
                key_bits.marshal(out);
                exponent.marshal(out);
            }
            PublicParms::Ecc {
                symmetric,
                scheme,
                curve,
                kdf,
            } => {
                symmetric.marshal(out);
                scheme.marshal(out);
                curve.marshal(out);
                kdf.marshal(out);
            }
        }
    }
}

/// `TPMU_PUBLIC_ID`: the unique/identity field of a `TPMT_PUBLIC` (Part 2,
/// §12.2.3.2). In a creation template it is normally empty (the TPM fills it
/// in). In a created object it holds the public key.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PublicId {
    /// `TPM2B_DIGEST` unique value of a `KEYEDHASH` object.
    KeyedHash(Buffer),
    /// `TPM2B_DIGEST` unique value of a `SYMCIPHER` object.
    SymCipher(Buffer),
    /// `TPM2B_PUBLIC_KEY_RSA`: the RSA modulus, big-endian.
    Rsa(Buffer),
    /// `TPMS_ECC_POINT` (`x`, `y`) of an ECC key, big-endian coordinates.
    Ecc {
        /// X coordinate.
        x: Buffer,
        /// Y coordinate.
        y: Buffer,
    },
}

impl PublicId {
    /// The `TPMI_ALG_PUBLIC` object type this identity belongs to.
    pub const fn object_type(&self) -> Alg {
        match self {
            PublicId::KeyedHash(_) => Alg::KEYEDHASH,
            PublicId::SymCipher(_) => Alg::SYMCIPHER,
            PublicId::Rsa(_) => Alg::RSA,
            PublicId::Ecc { .. } => Alg::ECC,
        }
    }

    /// The empty identity for object type `type_` (what a creation template
    /// normally carries), or `None` for an unknown type.
    pub fn empty_for(type_: Alg) -> Option<Self> {
        Some(match type_ {
            Alg::KEYEDHASH => PublicId::KeyedHash(Buffer::empty()),
            Alg::SYMCIPHER => PublicId::SymCipher(Buffer::empty()),
            Alg::RSA => PublicId::Rsa(Buffer::empty()),
            Alg::ECC => PublicId::Ecc {
                x: Buffer::empty(),
                y: Buffer::empty(),
            },
            _ => return None,
        })
    }

    /// Reads the union member selected by object type `type_`.
    fn unmarshal_for(type_: Alg, r: &mut Reader<'_>) -> Result<Self> {
        Ok(match type_ {
            Alg::KEYEDHASH => PublicId::KeyedHash(Buffer::unmarshal(r)?),
            Alg::SYMCIPHER => PublicId::SymCipher(Buffer::unmarshal(r)?),
            Alg::RSA => PublicId::Rsa(Buffer::unmarshal(r)?),
            Alg::ECC => PublicId::Ecc {
                x: Buffer::unmarshal(r)?,
                y: Buffer::unmarshal(r)?,
            },
            _ => return Err(Error::Malformed("unknown TPMT_PUBLIC type")),
        })
    }
}

impl crate::marshal::Sealed for PublicId {}

impl Marshal for PublicId {
    fn marshal(&self, out: &mut Vec<u8>) {
        match self {
            PublicId::KeyedHash(d) | PublicId::SymCipher(d) | PublicId::Rsa(d) => d.marshal(out),
            PublicId::Ecc { x, y } => {
                x.marshal(out);
                y.marshal(out);
            }
        }
    }
}

/// An ECC public key borrowed from a [`Public`] area (see
/// [`Public::ecc_public_key`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct EccPublicKey<'a> {
    /// `TPM_ECC_CURVE` of the key (see [`ecc_curve`]).
    pub curve: u16,
    /// Big-endian X coordinate, exactly as the TPM returned it.
    pub x: &'a [u8],
    /// Big-endian Y coordinate, exactly as the TPM returned it.
    pub y: &'a [u8],
}

/// An RSA public key borrowed from a [`Public`] area (see
/// [`Public::rsa_public_key`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct RsaPublicKey<'a> {
    /// Big-endian modulus.
    pub modulus: &'a [u8],
    /// The public exponent, with the TPM's "0 = default" encoding already
    /// resolved to 65537.
    pub exponent: u32,
}

/// The `TPM_RH_ENDORSEMENT` `PolicySecret` digest (SHA-256) that the TCG EK
/// templates use as their `authPolicy`. This is the "Policy A" of the *TCG EK
/// Credential Profile* (§B.3.3, B.3.4): satisfied by proving knowledge of the
/// endorsement hierarchy's auth.
pub const EK_POLICY_A_SHA256: [u8; 32] = [
    0x83, 0x71, 0x97, 0x67, 0x44, 0x84, 0xB3, 0xF8, 0x1A, 0x90, 0xCC, 0x8D, 0x46, 0xA5, 0xD7, 0x24,
    0xFD, 0x52, 0xD7, 0x6E, 0x06, 0x52, 0x0B, 0x64, 0xF2, 0xA1, 0xDA, 0x1B, 0x33, 0x14, 0x69, 0xAA,
];

/// `TPMT_PUBLIC`: the public area of an object (Part 2, §12.2.4).
///
/// The object `type` is not stored separately: it is implied by
/// [`parameters`](Self::parameters) (see [`Public::object_type`]). `unique`
/// must be the matching [`PublicId`] variant, or the TPM rejects the area.
///
/// Build one from a template constructor ([`Public::rsa_storage_parent`],
/// [`Public::ek_rsa2048`], …) or parse TPM output with
/// [`Public::from_bytes`]. Use [`Public::wrap_2b`] to emit the `TPM2B_PUBLIC`
/// (size-prefixed) form that commands expect.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Public {
    /// Name algorithm: the hash that computes this object's Name.
    pub name_alg: Alg,
    /// Object attributes (`TPMA_OBJECT`).
    pub attributes: ObjectAttributes,
    /// Authorization policy digest (`TPM2B_DIGEST`; empty for none).
    pub auth_policy: Buffer,
    /// Algorithm parameters. Their variant determines the object type.
    pub parameters: PublicParms,
    /// Unique/identity field (empty in most creation templates).
    pub unique: PublicId,
}

impl crate::marshal::Sealed for Public {}

impl Marshal for Public {
    fn marshal(&self, out: &mut Vec<u8>) {
        self.marshal_head(out);
        self.unique.marshal(out);
    }
}

impl Unmarshal for Public {
    /// Reads a bare `TPMT_PUBLIC` (no size prefix).
    fn unmarshal(r: &mut Reader<'_>) -> Result<Self> {
        let type_ = Alg::unmarshal(r)?;
        let name_alg = Alg::unmarshal(r)?;
        let attributes = ObjectAttributes::unmarshal(r)?;
        let auth_policy = Buffer::unmarshal(r)?;
        let parameters = PublicParms::unmarshal_for(type_, r)?;
        let unique = PublicId::unmarshal_for(type_, r)?;
        Ok(Public {
            name_alg,
            attributes,
            auth_policy,
            parameters,
            unique,
        })
    }
}

impl Public {
    /// A public area from its parts, with an empty
    /// [`auth_policy`](Self::auth_policy) (assign the field to set one).
    /// `unique` must be the [`PublicId`] variant matching `parameters`;
    /// the template constructors ([`Public::rsa_storage_parent`], …)
    /// cover the usual objects.
    pub fn new(
        name_alg: Alg,
        attributes: ObjectAttributes,
        parameters: PublicParms,
        unique: PublicId,
    ) -> Self {
        Public {
            name_alg,
            attributes,
            auth_policy: Buffer::empty(),
            parameters,
            unique,
        }
    }

    /// The object type (`TPM_ALG_RSA`, `TPM_ALG_ECC`, `TPM_ALG_KEYEDHASH` or
    /// `TPM_ALG_SYMCIPHER`), as implied by [`parameters`](Self::parameters).
    pub const fn object_type(&self) -> Alg {
        self.parameters.object_type()
    }

    /// Everything but `unique`: shared by `TPMT_PUBLIC` and the derivation
    /// form of `TPM2B_TEMPLATE`.
    fn marshal_head(&self, out: &mut Vec<u8>) {
        self.object_type().marshal(out);
        self.name_alg.marshal(out);
        self.attributes.marshal(out);
        self.auth_policy.marshal(out);
        self.parameters.marshal(out);
    }

    /// Emits the `TPM2B_PUBLIC` form: a `UINT16` size prefix over the marshalled
    /// `TPMT_PUBLIC`.
    pub fn wrap_2b(&self, out: &mut Vec<u8>) {
        let inner = self.to_bytes();
        marshal_tpm2b(&inner, out).ok();
    }

    /// Parses a bare `TPMT_PUBLIC`, such as the contents of a `TPM2B_PUBLIC`
    /// a command returned (e.g. [`CreatePrimaryResult::public`]).
    ///
    /// The whole slice must be consumed. Trailing bytes are an error, so a
    /// successful parse re-marshals to exactly `bytes`.
    ///
    /// [`CreatePrimaryResult::public`]: crate::commands::CreatePrimaryResult::public
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes);
        let p = Public::unmarshal(&mut r)?;
        if !r.is_empty() {
            return Err(Error::Malformed("trailing bytes after TPMT_PUBLIC"));
        }
        Ok(p)
    }

    /// Reads a `TPM2B_PUBLIC` (size-prefixed `TPMT_PUBLIC`) from `r`. The
    /// inner structure must fill the declared size exactly.
    pub fn unmarshal_2b(r: &mut Reader<'_>) -> Result<Self> {
        Public::from_bytes(r.tpm2b()?)
    }

    /// This object's Name: `nameAlg || H_nameAlg(TPMT_PUBLIC)` (Part 1, §16).
    ///
    /// An object whose `nameAlg` is `TPM_ALG_NULL` has an empty Name. Fails
    /// with [`Error::Usage`] if `nameAlg` is a hash this crate does not
    /// implement.
    pub fn name(&self) -> Result<Buffer> {
        compute_name(self.name_alg, &self.to_bytes())
    }

    /// The Name of the object whose bare `TPMT_PUBLIC` bytes are `bytes`,
    /// hashing them exactly as given (no parse/re-marshal round trip). The
    /// `nameAlg` is read from the bytes.
    pub fn name_from_bytes(bytes: &[u8]) -> Result<Buffer> {
        let mut r = Reader::new(bytes);
        let _type = r.u16()?;
        let name_alg = Alg::unmarshal(&mut r)?;
        compute_name(name_alg, bytes)
    }

    /// The ECC public point, if this is an ECC object.
    ///
    /// The coordinates are the TPM's own big-endian encoding (normally
    /// zero-padded to the curve size). They are empty in a template that was
    /// never sent to a TPM.
    pub fn ecc_public_key(&self) -> Option<EccPublicKey<'_>> {
        match (&self.parameters, &self.unique) {
            (PublicParms::Ecc { curve, .. }, PublicId::Ecc { x, y }) => Some(EccPublicKey {
                curve: *curve,
                x: x.as_slice(),
                y: y.as_slice(),
            }),
            _ => None,
        }
    }

    /// The RSA modulus and public exponent, if this is an RSA object.
    pub fn rsa_public_key(&self) -> Option<RsaPublicKey<'_>> {
        match (&self.parameters, &self.unique) {
            (PublicParms::Rsa { exponent, .. }, PublicId::Rsa(n)) => Some(RsaPublicKey {
                modulus: n.as_slice(),
                exponent: if *exponent == 0 { 65537 } else { *exponent },
            }),
            _ => None,
        }
    }

    // ----- templates -------------------------------------------------------

    /// A restricted ECC (P-256) storage-parent template: the standard parent
    /// under which sealed blobs and child keys are created, AES-128-CFB child
    /// protection, authorised by its auth value.
    pub fn ecc_storage_parent(name_alg: Alg) -> Self {
        Public::ecc(
            name_alg,
            ObjectAttributes::storage_parent(),
            SymDefObject::aes128_cfb(),
            AsymScheme::Null,
            ecc_curve::NIST_P256,
        )
    }

    /// A restricted RSA-2048 storage-parent template, the RSA counterpart of
    /// [`ecc_storage_parent`](Self::ecc_storage_parent): AES-128-CFB child
    /// protection, default exponent, authorised by its auth value.
    pub fn rsa_storage_parent(name_alg: Alg) -> Self {
        Public::rsa2048(
            name_alg,
            ObjectAttributes::storage_parent(),
            SymDefObject::aes128_cfb(),
            AsymScheme::Null,
        )
    }

    /// An unrestricted RSA-2048 signing key. The scheme is left `NULL` so
    /// each `TPM2_Sign` chooses RSASSA or RSAPSS and the digest.
    pub fn rsa_signing(name_alg: Alg) -> Self {
        Public::rsa2048(
            name_alg,
            signing_attributes(),
            SymDefObject::null(),
            AsymScheme::Null,
        )
    }

    /// A restricted RSA-2048 signing key (an attestation key): RSASSA with
    /// `name_alg` as the digest. A restricted key only signs digests the TPM
    /// computed itself (quotes, certifications, ticketed hashes).
    pub fn rsa_restricted_signing(name_alg: Alg) -> Self {
        Public::rsa2048(
            name_alg,
            signing_attributes().with(ObjectAttributes::RESTRICTED),
            SymDefObject::null(),
            AsymScheme::Rsassa { hash: name_alg },
        )
    }

    /// An unrestricted ECC P-256 signing key. The scheme is left `NULL` so
    /// each `TPM2_Sign` chooses it (normally ECDSA) and the digest.
    pub fn ecc_signing(name_alg: Alg) -> Self {
        Public::ecc(
            name_alg,
            signing_attributes(),
            SymDefObject::null(),
            AsymScheme::Null,
            ecc_curve::NIST_P256,
        )
    }

    /// A restricted ECC P-256 signing key (an attestation key): ECDSA with
    /// `name_alg` as the digest.
    pub fn ecc_restricted_signing(name_alg: Alg) -> Self {
        Public::ecc(
            name_alg,
            signing_attributes().with(ObjectAttributes::RESTRICTED),
            SymDefObject::null(),
            AsymScheme::Ecdsa { hash: name_alg },
            ecc_curve::NIST_P256,
        )
    }

    /// An unrestricted ECC P-256 decryption key, usable for ECDH key
    /// agreement (`TPM2_ECDH_ZGen`). The scheme is left `NULL`.
    pub fn ecc_decrypt(name_alg: Alg) -> Self {
        Public::ecc(
            name_alg,
            decrypt_attributes(),
            SymDefObject::null(),
            AsymScheme::Null,
            ecc_curve::NIST_P256,
        )
    }

    /// A TPM-generated HMAC key (`KEYEDHASH` with the HMAC scheme over
    /// `name_alg`), for `TPM2_HMAC`.
    pub fn hmac_key(name_alg: Alg) -> Self {
        Public {
            name_alg,
            attributes: signing_attributes(),
            auth_policy: Buffer::empty(),
            parameters: PublicParms::KeyedHash {
                scheme: KeyedHashScheme::Hmac { hash: name_alg },
            },
            unique: PublicId::KeyedHash(Buffer::empty()),
        }
    }

    /// An unrestricted RSA-2048 decryption key for `TPM2_RSA_Encrypt` /
    /// `TPM2_RSA_Decrypt`. The scheme is left `NULL` so each command picks
    /// OAEP or RSAES.
    pub fn rsa_decrypt(name_alg: Alg) -> Self {
        Public::rsa2048(
            name_alg,
            decrypt_attributes(),
            SymDefObject::null(),
            AsymScheme::Null,
        )
    }

    /// An unrestricted symmetric-cipher key (`SYMCIPHER`, Part 2,
    /// §12.2.3.7) for `TPM2_EncryptDecrypt2`, with both `decrypt` and `sign`
    /// set so it can encrypt as well as decrypt. `sym` fixes the cipher, key
    /// size and mode ([`SymDefObject::aes128_cfb`], …). Its mode may be
    /// `TPM_ALG_NULL` to let each command choose one.
    ///
    /// `sensitiveDataOrigin` is set (the TPM generates the key). Clear it to
    /// import a key supplied in [`SensitiveCreate::data`].
    pub fn symmetric_cipher(name_alg: Alg, sym: SymDefObject) -> Self {
        Public {
            name_alg,
            attributes: signing_attributes().with(ObjectAttributes::DECRYPT),
            auth_policy: Buffer::empty(),
            parameters: PublicParms::SymCipher { sym },
            unique: PublicId::SymCipher(Buffer::empty()),
        }
    }

    /// A sealed-data (`keyedhash`, no scheme) template, authorised by its auth
    /// value. The data to seal is supplied separately via
    /// [`SensitiveCreate`].
    pub fn sealed_data(name_alg: Alg) -> Self {
        Public {
            name_alg,
            attributes: ObjectAttributes::sealed_data(),
            auth_policy: Buffer::empty(),
            parameters: PublicParms::KeyedHash {
                scheme: KeyedHashScheme::Null,
            },
            unique: PublicId::KeyedHash(Buffer::empty()),
        }
    }

    /// The default RSA-2048 Endorsement Key template, "Template L-1" of the
    /// *TCG EK Credential Profile for TPM Family 2.0* (§B.3.3).
    ///
    /// SHA-256 name, attributes `0x000300B2` (fixedTPM, fixedParent,
    /// sensitiveDataOrigin, adminWithPolicy, restricted, decrypt), authPolicy
    /// [`EK_POLICY_A_SHA256`], AES-128-CFB, a 2048-bit key with the default
    /// exponent, and a unique field of 256 zero bytes. Create it with
    /// `TPM2_CreatePrimary` under `TPM_RH_ENDORSEMENT` to regenerate the EK
    /// whose certificate the manufacturer issued.
    pub fn ek_rsa2048() -> Self {
        Public {
            unique: PublicId::Rsa(Buffer(alloc::vec![0u8; 256])),
            ..Public::rsa2048(
                Alg::SHA256,
                ek_attributes(),
                SymDefObject::aes128_cfb(),
                AsymScheme::Null,
            )
            .with_policy(&EK_POLICY_A_SHA256)
        }
    }

    /// The default ECC NIST P-256 Endorsement Key template, "Template L-2"
    /// of the *TCG EK Credential Profile for TPM Family 2.0* (§B.3.4).
    ///
    /// The same as [`ek_rsa2048`](Self::ek_rsa2048) but an ECC P-256 key with
    /// no KDF and a unique point of two 32-byte zero coordinates.
    pub fn ek_ecc_p256() -> Self {
        Public {
            unique: PublicId::Ecc {
                x: Buffer(alloc::vec![0u8; 32]),
                y: Buffer(alloc::vec![0u8; 32]),
            },
            ..Public::ecc(
                Alg::SHA256,
                ek_attributes(),
                SymDefObject::aes128_cfb(),
                AsymScheme::Null,
                ecc_curve::NIST_P256,
            )
            .with_policy(&EK_POLICY_A_SHA256)
        }
    }

    /// The RSA-2048 Storage Root Key template of the *TCG TPM v2.0
    /// Provisioning Guidance* (§7.5.1).
    ///
    /// SHA-256 name, attributes `0x00030472` (fixedTPM, fixedParent,
    /// sensitiveDataOrigin, userWithAuth, noDA, restricted, decrypt), empty
    /// authPolicy, AES-128-CFB, a 2048-bit key with the default exponent and
    /// an empty unique field. Create it under `TPM_RH_OWNER` (and typically
    /// persist it at `0x81000001`).
    pub fn srk_rsa2048() -> Self {
        Public::rsa2048(
            Alg::SHA256,
            srk_attributes(),
            SymDefObject::aes128_cfb(),
            AsymScheme::Null,
        )
    }

    /// The ECC NIST P-256 Storage Root Key template of the *TCG TPM v2.0
    /// Provisioning Guidance* (§7.5.1): the same as
    /// [`srk_rsa2048`](Self::srk_rsa2048) but an ECC P-256 key with no KDF
    /// (typically persisted at `0x81000002`).
    pub fn srk_ecc_p256() -> Self {
        Public::ecc(
            Alg::SHA256,
            srk_attributes(),
            SymDefObject::aes128_cfb(),
            AsymScheme::Null,
            ecc_curve::NIST_P256,
        )
    }

    /// An RSA-2048, default-exponent template with an empty unique field.
    fn rsa2048(
        name_alg: Alg,
        attributes: ObjectAttributes,
        symmetric: SymDefObject,
        scheme: AsymScheme,
    ) -> Self {
        Public {
            name_alg,
            attributes,
            auth_policy: Buffer::empty(),
            parameters: PublicParms::Rsa {
                symmetric,
                scheme,
                key_bits: 2048,
                exponent: 0,
            },
            unique: PublicId::Rsa(Buffer::empty()),
        }
    }

    /// An ECC template without KDF and with an empty unique point.
    fn ecc(
        name_alg: Alg,
        attributes: ObjectAttributes,
        symmetric: SymDefObject,
        scheme: AsymScheme,
        curve: u16,
    ) -> Self {
        Public {
            name_alg,
            attributes,
            auth_policy: Buffer::empty(),
            parameters: PublicParms::Ecc {
                symmetric,
                scheme,
                curve,
                kdf: KdfScheme::Null,
            },
            unique: PublicId::Ecc {
                x: Buffer::empty(),
                y: Buffer::empty(),
            },
        }
    }

    fn with_policy(mut self, policy: &[u8]) -> Self {
        self.auth_policy = Buffer::from(policy);
        self
    }
}

/// `nameAlg || H_nameAlg(public_bytes)`, or empty for `TPM_ALG_NULL`.
fn compute_name(name_alg: Alg, public_bytes: &[u8]) -> Result<Buffer> {
    if name_alg == Alg::NULL {
        return Ok(Buffer::empty());
    }
    let digest = crypto::hash_parts(name_alg, &[public_bytes])?;
    let mut name = Vec::with_capacity(2 + digest.len());
    name_alg.marshal(&mut name);
    name.extend_from_slice(&digest);
    Ok(Buffer(name))
}

/// fixedTPM | fixedParent | sensitiveDataOrigin | userWithAuth | sign.
const fn signing_attributes() -> ObjectAttributes {
    ObjectAttributes(
        ObjectAttributes::FIXED_TPM
            | ObjectAttributes::FIXED_PARENT
            | ObjectAttributes::SENSITIVE_DATA_ORIGIN
            | ObjectAttributes::USER_WITH_AUTH
            | ObjectAttributes::SIGN_ENCRYPT,
    )
}

/// fixedTPM | fixedParent | sensitiveDataOrigin | userWithAuth | decrypt.
const fn decrypt_attributes() -> ObjectAttributes {
    ObjectAttributes(
        ObjectAttributes::FIXED_TPM
            | ObjectAttributes::FIXED_PARENT
            | ObjectAttributes::SENSITIVE_DATA_ORIGIN
            | ObjectAttributes::USER_WITH_AUTH
            | ObjectAttributes::DECRYPT,
    )
}

/// The EK Credential Profile attributes, `0x000300B2`.
const fn ek_attributes() -> ObjectAttributes {
    ObjectAttributes(
        ObjectAttributes::FIXED_TPM
            | ObjectAttributes::FIXED_PARENT
            | ObjectAttributes::SENSITIVE_DATA_ORIGIN
            | ObjectAttributes::ADMIN_WITH_POLICY
            | ObjectAttributes::RESTRICTED
            | ObjectAttributes::DECRYPT,
    )
}

/// The Provisioning Guidance SRK attributes, `0x00030472`.
const fn srk_attributes() -> ObjectAttributes {
    ObjectAttributes(ObjectAttributes::storage_parent().0 | ObjectAttributes::NO_DA)
}

/// The maximum size of a `TPM2B_LABEL` (`TPM_LABEL_MAX_BUFFER`, Part 2,
/// §10.4.10).
pub const LABEL_MAX_BUFFER: usize = 32;

/// The contents of a `TPM2B_TEMPLATE`, the `inPublic` of `TPM2_CreateLoaded`
/// (Part 2, §12.2.6).
///
/// For an ordinary or primary object this is just a marshalled `TPMT_PUBLIC`
/// ([`Template::from`] a [`Public`]). When the parent is a *derivation
/// parent*, the `unique` field is replaced by a `TPMS_DERIVE` (`label`,
/// `context`) that seeds the KDF ([`Template::derived`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Template(Buffer);

impl Template {
    /// A template for an ordinary (or primary) object.
    pub fn from_public(public: &Public) -> Self {
        Template(Buffer(public.to_bytes()))
    }

    /// A template for an object derived from a derivation parent: `public`
    /// with its `unique` field replaced by `TPMS_DERIVE { label, context }`
    /// (Part 2, §12.2.3.12).
    ///
    /// The derived key comes from the parent's KDF, so `public` must have
    /// [`ObjectAttributes::SENSITIVE_DATA_ORIGIN`] **clear**: the TPM answers
    /// `TPM_RC_ATTRIBUTES` otherwise. The stock templates
    /// ([`Public::ecc_signing`], …) set it.
    ///
    /// Fails with [`Error::Usage`] if `label` or `context` exceeds
    /// [`LABEL_MAX_BUFFER`] bytes.
    pub fn derived(public: &Public, label: &[u8], context: &[u8]) -> Result<Self> {
        if label.len() > LABEL_MAX_BUFFER || context.len() > LABEL_MAX_BUFFER {
            return Err(Error::Usage("TPMS_DERIVE label/context exceeds 32 bytes"));
        }
        let mut v = Vec::new();
        public.marshal_head(&mut v);
        marshal_tpm2b(label, &mut v)?;
        marshal_tpm2b(context, &mut v)?;
        Ok(Template(Buffer(v)))
    }

    /// The template bytes (without the `TPM2B` size prefix).
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_slice()
    }
}

impl From<&Public> for Template {
    fn from(public: &Public) -> Self {
        Template::from_public(public)
    }
}

impl crate::marshal::Sealed for Template {}

impl Marshal for Template {
    /// Emits the `TPM2B_TEMPLATE` (size-prefixed) form.
    fn marshal(&self, out: &mut Vec<u8>) {
        self.0.marshal(out);
    }
}

/// `TPMS_CONTEXT`: a saved object or session context, as produced by
/// `TPM2_ContextSave` and consumed by `TPM2_ContextLoad` (Part 2, §14.5).
///
/// The blob is integrity-protected and encrypted by the TPM. Use
/// [`Marshal::to_bytes`] and [`Context::from_bytes`] to store it.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Context {
    /// The context sequence number (anti-replay for sessions).
    pub sequence: u64,
    /// The handle the context was saved from (`TPMI_DH_SAVED`): a transient
    /// object, a session, or one of the special `0x80000000`–`0x80000002`
    /// values.
    pub saved_handle: Handle,
    /// The hierarchy the context belongs to (`TPMI_RH_HIERARCHY`).
    pub hierarchy: Handle,
    /// The protected context data (`TPM2B_CONTEXT_DATA`).
    pub blob: Buffer,
}

impl Context {
    /// A context from its parts, e.g. ones stored separately; the TPM
    /// checks the integrity of `blob` when it is loaded.
    pub fn new(sequence: u64, saved_handle: Handle, hierarchy: Handle, blob: Buffer) -> Self {
        Context {
            sequence,
            saved_handle,
            hierarchy,
            blob,
        }
    }

    /// Parses a marshalled `TPMS_CONTEXT`, which must fill `bytes` exactly.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes);
        let c = Context::unmarshal(&mut r)?;
        if !r.is_empty() {
            return Err(Error::Malformed("trailing bytes after TPMS_CONTEXT"));
        }
        Ok(c)
    }
}

impl crate::marshal::Sealed for Context {}

impl Marshal for Context {
    fn marshal(&self, out: &mut Vec<u8>) {
        self.sequence.marshal(out);
        self.saved_handle.marshal(out);
        self.hierarchy.marshal(out);
        self.blob.marshal(out);
    }
}

impl Unmarshal for Context {
    fn unmarshal(r: &mut Reader<'_>) -> Result<Self> {
        Ok(Context {
            sequence: r.u64()?,
            saved_handle: Handle::unmarshal(r)?,
            hierarchy: Handle::unmarshal(r)?,
            blob: Buffer::unmarshal(r)?,
        })
    }
}

/// `TPMS_SENSITIVE_CREATE` — the caller-supplied secret half at creation: an
/// auth value and (for sealed data) the data to protect.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct SensitiveCreate {
    /// The object's auth value (`TPM2B_AUTH`).
    pub user_auth: Buffer,
    /// Externally-supplied sensitive data (`TPM2B_SENSITIVE_DATA`); empty for
    /// keys whose secret the TPM generates.
    pub data: Buffer,
}

impl SensitiveCreate {
    /// An auth value and data to seal (empty `data` for a key whose secret
    /// the TPM generates). [`Default`] gives both empty.
    pub fn new(user_auth: Buffer, data: Buffer) -> Self {
        SensitiveCreate { user_auth, data }
    }

    /// Emits the `TPM2B_SENSITIVE_CREATE` form: a `UINT16` size prefix over the
    /// marshalled `TPMS_SENSITIVE_CREATE`.
    pub fn wrap_2b(&self, out: &mut Vec<u8>) {
        let mut inner = Vec::new();
        self.user_auth.marshal(&mut inner);
        self.data.marshal(&mut inner);
        marshal_tpm2b(&inner, out).ok();
    }
}

/// One `TPMS_PCR_SELECTION`: a bank (`hash`) plus a bitmap selecting PCRs.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct PcrSelection {
    /// The PCR bank's hash algorithm.
    pub hash: Alg,
    /// The selection bitmap; PCR *n* is bit `n & 7` of byte `n >> 3`.
    pub select: Vec<u8>,
}

impl PcrSelection {
    /// A selection over bank `hash` with the raw bitmap `select` (PCR *n* is
    /// bit `n & 7` of byte `n >> 3`; TPMs expect at least 3 bytes).
    pub fn new(hash: Alg, select: Vec<u8>) -> Self {
        PcrSelection { hash, select }
    }

    /// Builds a selection over a single PCR index in the given bank.
    pub fn single(hash: Alg, pcr: u8) -> Self {
        let byte = (pcr / 8) as usize;
        let mut select = alloc::vec![0u8; byte + 1];
        select[byte] = 1 << (pcr % 8);
        // The TPM expects at least the standard 3-byte (24-PCR) map shape.
        if select.len() < 3 {
            select.resize(3, 0);
        }
        PcrSelection { hash, select }
    }
}

impl crate::marshal::Sealed for PcrSelection {}

impl Marshal for PcrSelection {
    fn marshal(&self, out: &mut Vec<u8>) {
        self.hash.marshal(out);
        (self.select.len() as u8).marshal(out);
        out.extend_from_slice(&self.select);
    }
}

impl Unmarshal for PcrSelection {
    fn unmarshal(r: &mut Reader<'_>) -> Result<Self> {
        let hash = Alg::unmarshal(r)?;
        let size = r.u8()? as usize;
        let select = r.take(size)?.to_vec();
        Ok(PcrSelection { hash, select })
    }
}

/// `TPML_PCR_SELECTION` — a counted list of [`PcrSelection`]s.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PcrSelectionList(pub Vec<PcrSelection>);

impl crate::marshal::Sealed for PcrSelectionList {}

impl Marshal for PcrSelectionList {
    fn marshal(&self, out: &mut Vec<u8>) {
        (self.0.len() as u32).marshal(out);
        for s in &self.0 {
            s.marshal(out);
        }
    }
}

impl Unmarshal for PcrSelectionList {
    fn unmarshal(r: &mut Reader<'_>) -> Result<Self> {
        let count = r.u32()? as usize;
        let mut v = Vec::with_capacity(count.min(16));
        for _ in 0..count {
            v.push(PcrSelection::unmarshal(r)?);
        }
        Ok(PcrSelectionList(v))
    }
}

/// Reads a counted (`UINT32`) list of `TPM2B` digests, as in a `PCR_Read`
/// response's `pcrValues`.
pub(crate) fn read_digest_list(r: &mut Reader<'_>) -> Result<Vec<Buffer>> {
    let count = r.u32()? as usize;
    if count > 0xFFFF {
        return Err(Error::Malformed("absurd digest-list count"));
    }
    let mut v = Vec::with_capacity(count.min(64));
    for _ in 0..count {
        v.push(Buffer(r.tpm2b()?.to_vec()));
    }
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    // Captured from swtpm: `TPM2_CreatePrimary(TPM_RH_OWNER, srk_ecc_p256())`
    // outPublic contents and the returned Name.
    const SWTPM_ECC_SRK: &str = "0023000b000304720000000600800043001000030010002053321285d163d518201b72ec4525fde252a20f688bff4847586b7f411a4efc900020eb8e21e0b8f07fe9e5f8aaeca39d6ed77e7d5be790a2c19e0be929132b22b088";
    const SWTPM_ECC_SRK_NAME: &str =
        "000bd967c64082482c8e803b888f7f5f7281f6a30fee5de00c0d787189b80535dc5d";

    // Captured from swtpm: `TPM2_CreatePrimary(TPM_RH_OWNER, srk_rsa2048())`.
    const SWTPM_RSA_SRK: &str = "0001000b00030472000000060080004300100800000000000100c2fd93604b7ef2084b8ff3a9d916c447c714b1e03acc7f5a6e2fa57727085e7f840833ab44b42372eafe8c375f96fb8d3fe17e98c6d65544babdc37e2233d7c16f2489bf2588c75a57459a72d9f4a7607421ccdc009981a3438f191cf4aeea4591a6d289bec817ce3b1aab710b630c7cc1166cf1bd456f466d4e0ade7f84d68dd9df75a3a078f13e6f732d2f3f2f1e82473b16057436bee3228c9a0782fd40db30fc45b04da2a68ed27a8d66e037afe6445d59c25f2646e483c42e57e9c0989a6cb88eb7fca58636cf7c7dfb57eabe08e8f85de7eebdf024f1585d397a14567e6353bb09b3d4e1b20aa88b5481c8b6609f2f1d2a9f3d4d7a337766f2d2727a11";
    const SWTPM_RSA_SRK_NAME: &str =
        "000bc986213d63cb39301140ff401ec7510f0379df8bb932aa43b66917c1feb40e12";

    #[test]
    fn parses_swtpm_ecc_srk() {
        let raw = unhex(SWTPM_ECC_SRK);
        let p = Public::from_bytes(&raw).unwrap();
        assert_eq!(p.object_type(), Alg::ECC);
        assert_eq!(p.name_alg, Alg::SHA256);
        assert_eq!(p.attributes.0, 0x0003_0472);
        assert!(p.auth_policy.is_empty());
        assert_eq!(p.parameters, Public::srk_ecc_p256().parameters);
        let k = p.ecc_public_key().unwrap();
        assert_eq!(k.curve, ecc_curve::NIST_P256);
        assert_eq!(k.x, &raw[raw.len() - 66..raw.len() - 34]);
        assert_eq!(k.y, &raw[raw.len() - 32..]);
        assert!(p.rsa_public_key().is_none());
        assert_eq!(p.to_bytes(), raw);
        let name = unhex(SWTPM_ECC_SRK_NAME);
        assert_eq!(p.name().unwrap().as_slice(), name.as_slice());
        assert_eq!(Public::name_from_bytes(&raw).unwrap().as_slice(), name);
    }

    #[test]
    fn parses_swtpm_rsa_srk() {
        let raw = unhex(SWTPM_RSA_SRK);
        let p = Public::from_bytes(&raw).unwrap();
        assert_eq!(p.object_type(), Alg::RSA);
        assert_eq!(p.parameters, Public::srk_rsa2048().parameters);
        let k = p.rsa_public_key().unwrap();
        assert_eq!(k.modulus.len(), 256);
        assert_eq!(k.modulus, &raw[raw.len() - 256..]);
        assert_eq!(k.exponent, 65537);
        assert!(p.ecc_public_key().is_none());
        assert_eq!(p.to_bytes(), raw);
        assert_eq!(
            p.name().unwrap().as_slice(),
            unhex(SWTPM_RSA_SRK_NAME).as_slice()
        );
    }

    #[test]
    fn templates_round_trip() {
        let mut all = alloc::vec![
            Public::ecc_storage_parent(Alg::SHA256),
            Public::rsa_storage_parent(Alg::SHA384),
            Public::rsa_signing(Alg::SHA256),
            Public::rsa_restricted_signing(Alg::SHA256),
            Public::ecc_signing(Alg::SHA256),
            Public::ecc_restricted_signing(Alg::SHA256),
            Public::ecc_decrypt(Alg::SHA256),
            Public::rsa_decrypt(Alg::SHA256),
            Public::symmetric_cipher(Alg::SHA256, SymDefObject::aes128_cfb()),
            Public::hmac_key(Alg::SHA256),
            Public::sealed_data(Alg::SHA256),
            Public::ek_rsa2048(),
            Public::ek_ecc_p256(),
            Public::srk_rsa2048(),
            Public::srk_ecc_p256(),
        ];
        // Exercise every union member the templates don't.
        all.push(Public {
            name_alg: Alg::SHA256,
            attributes: ObjectAttributes(0x0006_0072),
            auth_policy: Buffer(alloc::vec![0xAB; 32]),
            parameters: PublicParms::SymCipher {
                sym: SymDefObject::aes256_cfb(),
            },
            unique: PublicId::SymCipher(Buffer(alloc::vec![1; 32])),
        });
        all.push(Public {
            parameters: PublicParms::KeyedHash {
                scheme: KeyedHashScheme::Xor {
                    hash: Alg::SHA256,
                    kdf: Alg::KDF1_SP800_108,
                },
            },
            ..Public::sealed_data(Alg::SHA1)
        });
        for scheme in [
            AsymScheme::Rsapss { hash: Alg::SHA256 },
            AsymScheme::Rsaes,
            AsymScheme::Oaep { hash: Alg::SHA1 },
        ] {
            let mut p = Public::rsa_signing(Alg::SHA256);
            if let PublicParms::Rsa { scheme: s, .. } = &mut p.parameters {
                *s = scheme;
            }
            all.push(p);
        }
        for (scheme, kdf) in [
            (
                AsymScheme::Ecdaa {
                    hash: Alg::SHA256,
                    count: 7,
                },
                KdfScheme::Mgf1 { hash: Alg::SHA256 },
            ),
            (
                AsymScheme::Sm2 { hash: Alg::SM3_256 },
                KdfScheme::Kdf1Sp800_56a { hash: Alg::SHA256 },
            ),
            (
                AsymScheme::EcSchnorr { hash: Alg::SHA256 },
                KdfScheme::Kdf2 { hash: Alg::SHA256 },
            ),
            (
                AsymScheme::Ecdh { hash: Alg::SHA256 },
                KdfScheme::Kdf1Sp800_108 { hash: Alg::SHA256 },
            ),
            (AsymScheme::Ecmqv { hash: Alg::SHA384 }, KdfScheme::Null),
        ] {
            let mut p = Public::ecc_decrypt(Alg::SHA256);
            if let PublicParms::Ecc {
                scheme: s, kdf: k, ..
            } = &mut p.parameters
            {
                *s = scheme;
                *k = kdf;
            }
            p.unique = PublicId::Ecc {
                x: Buffer(alloc::vec![2; 32]),
                y: Buffer(alloc::vec![3; 32]),
            };
            all.push(p);
        }

        for p in &all {
            let bytes = p.to_bytes();
            let back = Public::from_bytes(&bytes).unwrap();
            assert_eq!(&back, p);
            assert_eq!(back.to_bytes(), bytes);
            assert_eq!(p.name().unwrap(), Public::name_from_bytes(&bytes).unwrap());
            // TPM2B form.
            let mut b2 = Vec::new();
            p.wrap_2b(&mut b2);
            assert_eq!(Public::unmarshal_2b(&mut Reader::new(&b2)).unwrap(), *p);
        }
    }

    #[test]
    fn known_template_encodings() {
        // TCG EK Credential Profile template L-2, byte for byte.
        let mut expect = unhex("0023000b000300b20020");
        expect.extend_from_slice(&EK_POLICY_A_SHA256);
        expect.extend_from_slice(&unhex("0006008000430010000300100020"));
        expect.extend_from_slice(&[0; 32]);
        expect.extend_from_slice(&[0, 0x20]);
        expect.extend_from_slice(&[0; 32]);
        assert_eq!(Public::ek_ecc_p256().to_bytes(), expect);

        // Template L-1 header and size: type, nameAlg, attrs, policy,
        // AES-128-CFB, NULL scheme, 2048 bits, exponent 0, 256-byte unique.
        let ek = Public::ek_rsa2048().to_bytes();
        assert_eq!(ek.len(), 2 + 2 + 4 + 34 + 6 + 2 + 2 + 4 + 2 + 256);
        assert_eq!(&ek[..10], &unhex("0001000b000300b20020")[..]);
        assert_eq!(&ek[42..58], &unhex("00060080004300100800000000000100")[..]);
    }

    /// `EK_POLICY_A_SHA256` is `TPM2_PolicySecret(TPM_RH_ENDORSEMENT)` from
    /// a zero digest with an empty policyRef (Part 3, §23.4).
    #[test]
    fn ek_policy_is_policy_secret_endorsement() {
        let mut step = alloc::vec![0u8; 32];
        step.extend_from_slice(&0x0000_0151u32.to_be_bytes()); // TPM_CC_PolicySecret
        step.extend_from_slice(&0x4000_000Bu32.to_be_bytes()); // Name(TPM_RH_ENDORSEMENT)
        let d = crypto::hash(Alg::SHA256, &step).unwrap();
        let d = crypto::hash(Alg::SHA256, &d).unwrap(); // || policyRef (empty)
        assert_eq!(d, EK_POLICY_A_SHA256);
    }

    #[test]
    fn rejects_bad_input_without_panicking() {
        let raw = unhex(SWTPM_RSA_SRK);
        // Every truncation fails cleanly.
        for n in 0..raw.len() {
            assert!(Public::from_bytes(&raw[..n]).is_err(), "prefix {n}");
        }
        // Trailing garbage is rejected.
        let mut long = raw.clone();
        long.push(0);
        assert!(Public::from_bytes(&long).is_err());
        // Unknown object type.
        let mut bad = raw.clone();
        bad[1] = 0x99;
        assert!(Public::from_bytes(&bad).is_err());
        // Unknown symmetric algorithm (offset 10: after type/nameAlg/attrs/
        // empty policy).
        let mut bad = raw.clone();
        bad[10..12].copy_from_slice(&0x00FFu16.to_be_bytes());
        assert!(Public::from_bytes(&bad).is_err());
        // An ECC-only scheme on an RSA key.
        let mut bad = raw.clone();
        bad[16..18].copy_from_slice(&Alg::ECDSA.0.to_be_bytes());
        assert!(Public::from_bytes(&bad).is_err());
        // Unknown KDF on an ECC key (offset 20).
        let mut bad = unhex(SWTPM_ECC_SRK);
        bad[20..22].copy_from_slice(&0x7777u16.to_be_bytes());
        assert!(Public::from_bytes(&bad).is_err());
        // Unknown keyed-hash scheme.
        let mut bad = Public::sealed_data(Alg::SHA256).to_bytes();
        bad[10..12].copy_from_slice(&0x7777u16.to_be_bytes());
        assert!(Public::from_bytes(&bad).is_err());
        // Byte-flip sweep: every single-byte corruption parses or errors.
        for i in 0..raw.len() {
            let mut m = raw.clone();
            m[i] ^= 0xFF;
            let _ = Public::from_bytes(&m);
        }
    }

    #[test]
    fn null_name_alg_gives_empty_name() {
        let p = Public {
            name_alg: Alg::NULL,
            ..Public::ecc_signing(Alg::SHA256)
        };
        assert!(p.name().unwrap().is_empty());
        let unknown = Public {
            name_alg: Alg(0x7777),
            ..p
        };
        assert!(unknown.name().is_err());
    }

    #[test]
    fn derived_template_layout() {
        let p = Public::hmac_key(Alg::SHA256);
        let t = Template::derived(&p, b"label", b"ctx").unwrap();
        let mut expect = p.to_bytes();
        expect.truncate(expect.len() - 2); // drop the empty unique digest
        expect.extend_from_slice(&[0, 5]);
        expect.extend_from_slice(b"label");
        expect.extend_from_slice(&[0, 3]);
        expect.extend_from_slice(b"ctx");
        assert_eq!(t.as_bytes(), expect.as_slice());
        assert!(Template::derived(&p, &[0; 33], b"").is_err());
        assert_eq!(Template::from(&p).as_bytes(), p.to_bytes().as_slice());
        let mut wire = Vec::new();
        Template::from(&p).marshal(&mut wire);
        assert_eq!(&wire[2..], p.to_bytes().as_slice());
    }

    #[test]
    fn context_round_trip() {
        let c = Context {
            sequence: 0x0102_0304_0506_0708,
            saved_handle: Handle(0x8000_0000),
            hierarchy: Handle(0x4000_0001),
            blob: Buffer(alloc::vec![9; 100]),
        };
        let b = c.to_bytes();
        assert_eq!(b.len(), 8 + 4 + 4 + 2 + 100);
        assert_eq!(Context::from_bytes(&b).unwrap(), c);
        assert!(Context::from_bytes(&b[..b.len() - 1]).is_err());
        let mut long = b.clone();
        long.push(0);
        assert!(Context::from_bytes(&long).is_err());
    }
}
