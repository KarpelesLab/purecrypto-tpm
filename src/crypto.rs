//! The crypto the session layer needs, dispatched by `TPM_ALG_ID` over the
//! sibling [`purecrypto`] crate.
//!
//! TPM authorization is hash-agile: the name algorithm and a session's hash
//! pick which digest computes object Names, `cpHash`/`rpHash`, HMAC keys and
//! KDFa output. These helpers fan a runtime [`Alg`] out to the right
//! compile-time `purecrypto` type, and implement **KDFa** / **KDFe** (TPM 2.0
//! Library, Part 1, §11.4.10.2 / §11.4.10.3), the **AES-CFB** and **XOR**
//! parameter-encryption transforms (Part 1, §21) and the two salt-encryption
//! primitives for salted sessions (ECDH, Part 1 Annex C.6.1, and RSA-OAEP,
//! Part 1 Annex B.10.3) on top.

use alloc::vec::Vec;

use purecrypto::bignum::BoxedUint;
use purecrypto::cipher::{Aes128, Aes256, Cfb};
use purecrypto::ec::{BoxedEcdhPrivateKey, BoxedEcdsaPublicKey, CurveId};
use purecrypto::hash::{Digest, Hmac, Sha1, Sha256, Sha384, Sha512, Sm3};
use purecrypto::rng::{CryptoRng, RngCore};
use purecrypto::rsa::BoxedRsaPublicKey;
use purecrypto::zeroize::{Zeroize, Zeroizing};

use crate::error::{Error, Result};
use crate::types::constants::Alg;

/// Hashes the concatenation of `parts` with `alg`. Used for object Names,
/// `cpHash`/`rpHash` and policy digests, all of which hash several fields in
/// sequence.
pub fn hash_parts(alg: Alg, parts: &[&[u8]]) -> Result<Vec<u8>> {
    fn run<D: Digest>(parts: &[&[u8]]) -> Vec<u8> {
        let mut h = D::new();
        for p in parts {
            h.update(p);
        }
        h.finalize().as_ref().to_vec()
    }
    Ok(match alg {
        Alg::SHA1 => run::<Sha1>(parts),
        Alg::SHA256 => run::<Sha256>(parts),
        Alg::SHA384 => run::<Sha384>(parts),
        Alg::SHA512 => run::<Sha512>(parts),
        Alg::SM3_256 => run::<Sm3>(parts),
        _ => return Err(Error::Usage("unsupported hash algorithm")),
    })
}

/// Convenience: hash a single byte string with `alg`.
#[allow(dead_code)] // used by tests and forthcoming policy helpers
pub fn hash(alg: Alg, data: &[u8]) -> Result<Vec<u8>> {
    hash_parts(alg, &[data])
}

/// HMAC over the concatenation of `parts`, keyed by `key`, using `alg`'s hash.
pub fn hmac_parts(alg: Alg, key: &[u8], parts: &[&[u8]]) -> Result<Vec<u8>> {
    fn run<D: Digest>(key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
        let mut m = Hmac::<D>::new(key);
        for p in parts {
            m.update(p);
        }
        m.finalize().as_ref().to_vec()
    }
    Ok(match alg {
        Alg::SHA1 => run::<Sha1>(key, parts),
        Alg::SHA256 => run::<Sha256>(key, parts),
        Alg::SHA384 => run::<Sha384>(key, parts),
        Alg::SHA512 => run::<Sha512>(key, parts),
        Alg::SM3_256 => run::<Sm3>(key, parts),
        _ => return Err(Error::Usage("unsupported HMAC hash algorithm")),
    })
}

/// The digest size of `alg` in bytes, or a usage error for a non-hash alg.
pub fn digest_size(alg: Alg) -> Result<usize> {
    alg.digest_size()
        .filter(|&n| n > 0)
        .ok_or(Error::Usage("not a hash algorithm"))
}

/// **KDFa** — the TPM's SP 800-108 counter-mode KDF (Part 1, §11.4.10.2).
///
/// Produces `bits` bits of key material:
///
/// ```text
/// K_i = HMAC_alg(key, UINT32(i) || label || 0x00 || context_u || context_v || UINT32(bits))
/// ```
///
/// for `i = 1, 2, …`, concatenated and truncated to `ceil(bits/8)` bytes; if
/// `bits` is not a multiple of 8 the surplus high bits of the leading octet
/// are masked off. A `0x00` terminator is appended to `label` per spec.
pub fn kdfa(
    alg: Alg,
    key: &[u8],
    label: &[u8],
    context_u: &[u8],
    context_v: &[u8],
    bits: u32,
) -> Result<Vec<u8>> {
    let out_len = (bits as usize).div_ceil(8);
    let mut out = Vec::with_capacity(out_len);
    let bits_be = bits.to_be_bytes();
    let mut counter: u32 = 0;
    while out.len() < out_len {
        counter += 1;
        let ctr_be = counter.to_be_bytes();
        let block = hmac_parts(
            alg,
            key,
            &[&ctr_be, label, &[0x00], context_u, context_v, &bits_be],
        )?;
        out.extend_from_slice(&block);
    }
    out.truncate(out_len);
    // Mask surplus high bits of the leading octet when bits isn't byte-aligned.
    let rem = bits % 8;
    if rem != 0 && !out.is_empty() {
        out[0] &= 0xFFu8 >> (8 - rem);
    }
    Ok(out)
}

/// In-place AES-CFB transform for session parameter encryption (`TPM_ALG_CFB`).
///
/// `key` selects AES-128 or AES-256 by length; `iv` is the 16-byte CFB IV that
/// KDFa derives alongside the key. `encrypt` chooses direction. Any other key
/// length is a usage error.
pub fn aes_cfb(key: &[u8], iv: &[u8; 16], data: &mut [u8], encrypt: bool) -> Result<()> {
    match key.len() {
        16 => {
            let mut c = Cfb::new(Aes128::new(key.try_into().expect("16")), iv);
            if encrypt {
                c.encrypt(data);
            } else {
                c.decrypt(data);
            }
        }
        32 => {
            let mut c = Cfb::new(Aes256::new(key.try_into().expect("32")), iv);
            if encrypt {
                c.encrypt(data);
            } else {
                c.decrypt(data);
            }
        }
        _ => return Err(Error::Usage("unsupported AES key size for CFB")),
    }
    Ok(())
}

/// **KDFe** — the TPM's SP 800-56A concatenation KDF (Part 1, §11.4.10.3),
/// used to turn an ECDH shared secret `Z` into key material:
///
/// ```text
/// K_i = H_alg(UINT32(i) || Z || label || 0x00 || party_u || party_v)
/// ```
///
/// for `i = 1, 2, …`, concatenated and truncated to `ceil(bits/8)` bytes, with
/// the surplus high bits of the leading octet masked off as for [`kdfa`]. As
/// with [`kdfa`], `label` is given *without* its terminating `0x00`, which is
/// appended here.
pub fn kdfe(
    alg: Alg,
    z: &[u8],
    label: &[u8],
    party_u: &[u8],
    party_v: &[u8],
    bits: u32,
) -> Result<Vec<u8>> {
    let out_len = (bits as usize).div_ceil(8);
    let mut out = Vec::with_capacity(out_len);
    let mut counter: u32 = 0;
    while out.len() < out_len {
        counter += 1;
        let ctr_be = counter.to_be_bytes();
        let block = hash_parts(alg, &[&ctr_be, z, label, &[0x00], party_u, party_v])?;
        out.extend_from_slice(&block);
    }
    out.truncate(out_len);
    let rem = bits % 8;
    if rem != 0 && !out.is_empty() {
        out[0] &= 0xFFu8 >> (8 - rem);
    }
    Ok(out)
}

/// In-place **XOR obfuscation** (`TPM_ALG_XOR`, Part 1, §21.2): XORs `data`
/// with a KDFa mask of the same length,
///
/// ```text
/// mask = KDFa(alg, key, "XOR", nonce_newer, nonce_older, len(data) * 8)
/// ```
///
/// The transform is its own inverse.
pub fn xor_obfuscate(
    alg: Alg,
    key: &[u8],
    nonce_newer: &[u8],
    nonce_older: &[u8],
    data: &mut [u8],
) -> Result<()> {
    if data.is_empty() {
        return Ok(());
    }
    let bits = u32::try_from(data.len() * 8).map_err(|_| Error::Usage("XOR input too long"))?;
    let mut mask = kdfa(alg, key, b"XOR", nonce_newer, nonce_older, bits)?;
    for (d, m) in data.iter_mut().zip(mask.iter()) {
        *d ^= *m;
    }
    mask.zeroize();
    Ok(())
}

/// Maps a `TPM_ECC_CURVE` to the `purecrypto` curve, for the curves both
/// sides support.
fn curve_id(curve: u16) -> Result<CurveId> {
    Ok(match curve {
        0x0003 => CurveId::P256,      // TPM_ECC_NIST_P256
        0x0004 => CurveId::P384,      // TPM_ECC_NIST_P384
        0x0005 => CurveId::P521,      // TPM_ECC_NIST_P521
        0x0020 => CurveId::Sm2p256v1, // TPM_ECC_SM2_P256
        _ => return Err(Error::Usage("unsupported ECC curve for a salted session")),
    })
}

/// The output of [`ecdh_ephemeral`]: the shared secret `Z` (wiped on drop)
/// and the ephemeral public point to send to the TPM.
pub struct EcdhOutput {
    /// `Z`, the x-coordinate of `d_e · Q_sB`, padded to the field length.
    pub z: Zeroizing<Vec<u8>>,
    /// `Q_e.x`, padded to the field length.
    pub qx: Vec<u8>,
    /// `Q_e.y`, padded to the field length.
    pub qy: Vec<u8>,
}

/// One-pass ECDH against a TPM key's public point (Part 1 Annex C.6.1):
/// generates an ephemeral key `(d_e, Q_e)` on `curve` and computes the shared
/// secret with the TPM key's point `(x, y)`. A point that is not on the curve
/// is rejected.
pub fn ecdh_ephemeral<R: RngCore + CryptoRng>(
    curve: u16,
    x: &[u8],
    y: &[u8],
    rng: &mut R,
) -> Result<EcdhOutput> {
    let id = curve_id(curve)?;
    let flen = id.field_len();
    if x.len() > flen || y.len() > flen {
        return Err(Error::Usage("ECC point coordinate longer than the curve"));
    }
    // Uncompressed SEC1: 0x04 || X || Y, each left-padded to the field length.
    let mut sec1 = alloc::vec![0u8; 1 + 2 * flen];
    sec1[0] = 0x04;
    sec1[1 + flen - x.len()..1 + flen].copy_from_slice(x);
    sec1[1 + 2 * flen - y.len()..].copy_from_slice(y);
    let peer = BoxedEcdsaPublicKey::from_sec1(id, &sec1)
        .map_err(|_| Error::Usage("TPM key point is not on its curve"))?;

    let eph = BoxedEcdhPrivateKey::generate(id, rng);
    let z = Zeroizing::new(
        eph.diffie_hellman(&peer)
            .map_err(|_| Error::Usage("ECDH produced the point at infinity"))?,
    );
    let q = eph.public_key().to_sec1();
    Ok(EcdhOutput {
        z,
        qx: q[1..1 + flen].to_vec(),
        qy: q[1 + flen..].to_vec(),
    })
}

/// RSAES-OAEP encryption of `msg` to the RSA public key `(n, e)` (Part 1
/// Annex B.10.3), with the OAEP/MGF1 hash `alg` and `label` (which, per the
/// TPM convention, must already include its terminating `0x00`).
///
/// `e == 0` means the TPM default exponent 65537 (Part 2, §12.2.3.5).
pub fn rsa_oaep_encrypt<R: RngCore + CryptoRng>(
    alg: Alg,
    n: &[u8],
    e: u32,
    msg: &[u8],
    label: &[u8],
    rng: &mut R,
) -> Result<Vec<u8>> {
    let e = if e == 0 { 65537 } else { e };
    let key = BoxedRsaPublicKey::try_new(
        BoxedUint::from_be_bytes(n),
        BoxedUint::from_be_bytes(&e.to_be_bytes()),
    )
    .map_err(|_| Error::Usage("invalid RSA public key for a salted session"))?;
    let r = match alg {
        Alg::SHA1 => key.encrypt_oaep::<Sha1, R>(msg, label, rng),
        Alg::SHA256 => key.encrypt_oaep::<Sha256, R>(msg, label, rng),
        Alg::SHA384 => key.encrypt_oaep::<Sha384, R>(msg, label, rng),
        Alg::SHA512 => key.encrypt_oaep::<Sha512, R>(msg, label, rng),
        _ => return Err(Error::Usage("unsupported OAEP hash algorithm")),
    };
    r.map_err(|_| Error::Usage("RSA-OAEP encryption failed (key too small?)"))
}

#[cfg(test)]
mod tests {
    use super::*;

    // SHA-256 of "abc" (FIPS 180-4 worked example).
    #[test]
    fn sha256_abc() {
        let d = hash(Alg::SHA256, b"abc").unwrap();
        assert_eq!(
            d,
            [
                0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
                0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
                0xf2, 0x00, 0x15, 0xad
            ]
        );
    }

    // KDFa is SP 800-108 counter mode; the output length and bit-masking are
    // the parts most likely to regress. Spot-check both.
    #[test]
    fn kdfa_length_and_masking() {
        let k = kdfa(Alg::SHA256, b"key", b"LABEL", b"", b"", 128).unwrap();
        assert_eq!(k.len(), 16);

        // 12 bits => 2 bytes, top 4 bits of the leading octet cleared.
        let k = kdfa(Alg::SHA256, b"key", b"LABEL", b"", b"", 12).unwrap();
        assert_eq!(k.len(), 2);
        assert_eq!(k[0] & 0xF0, 0);

        // Output longer than one SHA-256 block must span multiple HMAC calls
        // and still be exact length.
        let k = kdfa(Alg::SHA256, b"key", b"LABEL", b"ctx", b"", 512).unwrap();
        assert_eq!(k.len(), 64);
    }

    #[test]
    fn aes_cfb_round_trips() {
        let key = [0x42u8; 16];
        let iv = [0x24u8; 16];
        let mut buf = *b"sixteen byte msg";
        let orig = buf;
        aes_cfb(&key, &iv, &mut buf, true).unwrap();
        assert_ne!(buf, orig);
        aes_cfb(&key, &iv, &mut buf, false).unwrap();
        assert_eq!(buf, orig);
    }
}
