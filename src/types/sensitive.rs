//! `TPMT_SENSITIVE`: the secret half of an object (Part 2, §12.3.2.5).
//!
//! The TPM never returns this structure in the clear, but a host that builds
//! an object for `TPM2_Import` (or reads back a duplication blob it can
//! unwrap) must marshal or parse it: an import blob is a wrapped
//! `TPM2B_SENSITIVE` (Part 1, §23.3). See [`crate::credential`] for the
//! wrapping itself.
//!
//! Every byte buffer in a [`Sensitive`] is secret, so the structure wipes
//! them when dropped and its `Debug` output redacts them.

use alloc::vec::Vec;

use purecrypto::zeroize::Zeroize;

use crate::error::{Error, Result};
use crate::marshal::{Marshal, Reader, Unmarshal, marshal_tpm2b};
use crate::types::constants::Alg;
use crate::types::structures::Buffer;

/// `TPMU_SENSITIVE_COMPOSITE`: the type-specific private value of an object
/// (Part 2, §12.3.2.3). The variant determines the object type
/// (`sensitiveType`).
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SensitiveComposite {
    /// `TPM2B_PRIVATE_KEY_RSA` (`TPM_ALG_RSA`): one of the two primes of the
    /// modulus, big-endian. The TPM recovers the other by division.
    Rsa(Buffer),
    /// `TPM2B_ECC_PARAMETER` (`TPM_ALG_ECC`): the private scalar, big-endian.
    Ecc(Buffer),
    /// `TPM2B_SENSITIVE_DATA` (`TPM_ALG_KEYEDHASH`): an HMAC key, or the data
    /// of a sealed-data object.
    Bits(Buffer),
    /// `TPM2B_SYM_KEY` (`TPM_ALG_SYMCIPHER`): a symmetric key.
    Sym(Buffer),
}

impl SensitiveComposite {
    /// The `TPMI_ALG_PUBLIC` object type this value belongs to.
    pub const fn object_type(&self) -> Alg {
        match self {
            SensitiveComposite::Rsa(_) => Alg::RSA,
            SensitiveComposite::Ecc(_) => Alg::ECC,
            SensitiveComposite::Bits(_) => Alg::KEYEDHASH,
            SensitiveComposite::Sym(_) => Alg::SYMCIPHER,
        }
    }

    /// The secret bytes, whatever the type.
    pub fn as_slice(&self) -> &[u8] {
        self.buffer().as_slice()
    }

    fn buffer(&self) -> &Buffer {
        match self {
            SensitiveComposite::Rsa(b)
            | SensitiveComposite::Ecc(b)
            | SensitiveComposite::Bits(b)
            | SensitiveComposite::Sym(b) => b,
        }
    }

    fn buffer_mut(&mut self) -> &mut Buffer {
        match self {
            SensitiveComposite::Rsa(b)
            | SensitiveComposite::Ecc(b)
            | SensitiveComposite::Bits(b)
            | SensitiveComposite::Sym(b) => b,
        }
    }

    /// Reads the union member selected by `type_`.
    fn unmarshal_for(type_: Alg, r: &mut Reader<'_>) -> Result<Self> {
        let b = Buffer::unmarshal(r)?;
        Ok(match type_ {
            Alg::RSA => SensitiveComposite::Rsa(b),
            Alg::ECC => SensitiveComposite::Ecc(b),
            Alg::KEYEDHASH => SensitiveComposite::Bits(b),
            Alg::SYMCIPHER => SensitiveComposite::Sym(b),
            _ => {
                let mut b = b;
                b.0.zeroize();
                return Err(Error::Malformed("unknown TPMT_SENSITIVE type"));
            }
        })
    }
}

impl core::fmt::Debug for SensitiveComposite {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "SensitiveComposite({:?}, {} bytes redacted)",
            self.object_type(),
            self.as_slice().len()
        )
    }
}

/// `TPMT_SENSITIVE`: an object's private area (Part 2, §12.3.2.5).
///
/// * `auth_value`: the object's auth value (`TPM2B_AUTH`), at most one
///   digest of its `nameAlg`.
/// * `seed_value`: `TPM2B_DIGEST`. For a storage parent (a restricted
///   decryption key) it is the seed protecting its children; for a
///   `KEYEDHASH` or `SYMCIPHER` object it is the obfuscation value hashed
///   into `unique` (`unique = H_nameAlg(seedValue || sensitive)`, Part 1,
///   §27.2.4). In both cases it is one digest of `nameAlg` long.
/// * `sensitive`: the private key, HMAC key, sealed data or symmetric key.
///
/// The buffers are wiped when the value is dropped.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Sensitive {
    /// The object's auth value.
    pub auth_value: Buffer,
    /// The seed / obfuscation value.
    pub seed_value: Buffer,
    /// The type-specific secret.
    pub sensitive: SensitiveComposite,
}

impl Sensitive {
    /// A sensitive area from its parts; the object type follows from
    /// `sensitive`.
    pub fn new(auth_value: Buffer, seed_value: Buffer, sensitive: SensitiveComposite) -> Self {
        Sensitive {
            auth_value,
            seed_value,
            sensitive,
        }
    }

    /// The object type (`sensitiveType`), as implied by
    /// [`sensitive`](Self::sensitive).
    pub const fn object_type(&self) -> Alg {
        self.sensitive.object_type()
    }

    /// Parses a bare `TPMT_SENSITIVE`. The whole slice must be consumed.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes);
        let s = Sensitive::unmarshal(&mut r)?;
        if !r.is_empty() {
            return Err(Error::Malformed("trailing bytes after TPMT_SENSITIVE"));
        }
        Ok(s)
    }

    /// Reads a `TPM2B_SENSITIVE` (size-prefixed `TPMT_SENSITIVE`) from `r`.
    /// The inner structure must fill the declared size exactly.
    pub fn unmarshal_2b(r: &mut Reader<'_>) -> Result<Self> {
        Sensitive::from_bytes(r.tpm2b()?)
    }

    /// Emits the `TPM2B_SENSITIVE` form: a `UINT16` size prefix over the
    /// marshalled `TPMT_SENSITIVE`.
    ///
    /// Fails if the structure exceeds 65535 bytes.
    pub fn wrap_2b(&self, out: &mut Vec<u8>) -> Result<()> {
        let mut inner = self.to_bytes();
        let r = marshal_tpm2b(&inner, out);
        inner.zeroize();
        r
    }
}

impl crate::marshal::Sealed for Sensitive {}

impl Marshal for Sensitive {
    fn marshal(&self, out: &mut Vec<u8>) {
        self.object_type().marshal(out);
        self.auth_value.marshal(out);
        self.seed_value.marshal(out);
        self.sensitive.buffer().marshal(out);
    }
}

impl Unmarshal for Sensitive {
    /// Reads a bare `TPMT_SENSITIVE` (no size prefix).
    fn unmarshal(r: &mut Reader<'_>) -> Result<Self> {
        let type_ = Alg::unmarshal(r)?;
        let auth_value = Buffer::unmarshal(r)?;
        let seed_value = Buffer::unmarshal(r)?;
        let mut s = Sensitive {
            auth_value,
            seed_value,
            // Placeholder so the partial value is still wiped on error.
            sensitive: SensitiveComposite::Bits(Buffer::empty()),
        };
        s.sensitive = SensitiveComposite::unmarshal_for(type_, r)?;
        Ok(s)
    }
}

impl Drop for Sensitive {
    fn drop(&mut self) {
        self.auth_value.0.zeroize();
        self.seed_value.0.zeroize();
        self.sensitive.buffer_mut().0.zeroize();
    }
}

impl core::fmt::Debug for Sensitive {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Sensitive")
            .field("auth_value", &"<redacted>")
            .field("seed_value_len", &self.seed_value.len())
            .field("sensitive", &self.sensitive)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn round_trips_each_type() {
        for comp in [
            SensitiveComposite::Rsa(Buffer(vec![0xAA; 128])),
            SensitiveComposite::Ecc(Buffer(vec![0x11; 32])),
            SensitiveComposite::Bits(Buffer(b"sealed".to_vec())),
            SensitiveComposite::Sym(Buffer(vec![0x42; 16])),
        ] {
            let s = Sensitive {
                auth_value: Buffer(b"pw".to_vec()),
                seed_value: Buffer(vec![7; 32]),
                sensitive: comp,
            };
            let bytes = s.to_bytes();
            assert_eq!(&bytes[..2], &s.object_type().0.to_be_bytes());
            let back = Sensitive::from_bytes(&bytes).unwrap();
            assert_eq!(back, s);

            let mut b2 = Vec::new();
            s.wrap_2b(&mut b2).unwrap();
            assert_eq!(&b2[2..], &bytes[..]);
            let back = Sensitive::unmarshal_2b(&mut Reader::new(&b2)).unwrap();
            assert_eq!(back, s);
        }
    }

    #[test]
    fn exact_layout() {
        let s = Sensitive {
            auth_value: Buffer(vec![1]),
            seed_value: Buffer::empty(),
            sensitive: SensitiveComposite::Ecc(Buffer(vec![9, 9])),
        };
        assert_eq!(
            s.to_bytes(),
            [0x00, 0x23, 0x00, 0x01, 0x01, 0x00, 0x00, 0x00, 0x02, 9, 9]
        );
    }

    #[test]
    fn rejects_bad_input() {
        // Unknown type.
        assert!(Sensitive::from_bytes(&[0x00, 0x99, 0, 0, 0, 0, 0, 0]).is_err());
        // Truncated.
        assert!(Sensitive::from_bytes(&[0x00, 0x23, 0x00, 0x05, 1]).is_err());
        // Trailing bytes.
        assert!(Sensitive::from_bytes(&[0x00, 0x08, 0, 0, 0, 0, 0, 0, 0xFF]).is_err());
        // Every prefix of a valid structure fails cleanly.
        let s = Sensitive {
            auth_value: Buffer(b"x".to_vec()),
            seed_value: Buffer(vec![3; 4]),
            sensitive: SensitiveComposite::Bits(Buffer(vec![5; 6])),
        };
        let bytes = s.to_bytes();
        for n in 0..bytes.len() {
            assert!(Sensitive::from_bytes(&bytes[..n]).is_err());
        }
    }

    #[test]
    fn debug_redacts() {
        let s = Sensitive {
            auth_value: Buffer(b"topsecret".to_vec()),
            seed_value: Buffer::empty(),
            sensitive: SensitiveComposite::Bits(Buffer(b"hunter2".to_vec())),
        };
        let d = alloc::format!("{s:?}");
        assert!(!d.contains("topsecret") && !d.contains("hunter2"));
        assert!(!d.contains("116")); // 't' as a decimal byte
    }
}
