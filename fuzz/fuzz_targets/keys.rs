//! Host-side crypto over key material a TPM handed back: signature,
//! attestation, quote, certify, NV-certify, time and ECDAA verification
//! (`verify`), salt encryption to a TPM key (`SaltKey`), and credential /
//! import-blob wrapping and import-object construction (`credential`).
//!
//! Keys are built either from a stock template with fuzz-chosen key bits,
//! curve, exponent and public point / modulus (well-formed but hostile), or
//! parsed raw from the input. Signatures, attestation bytes, nonces and
//! digests come from the input. Invariant: nothing panics.

#![no_main]

#[path = "common/mod.rs"]
mod common;

use common::{FixedRng, Picker, hash_alg};
use libfuzzer_sys::fuzz_target;
use purecrypto_tpm::credential;
use purecrypto_tpm::marshal::{Reader, Unmarshal};
use purecrypto_tpm::session::SaltKey;
use purecrypto_tpm::types::constants::Alg;
use purecrypto_tpm::types::handles::Handle;
use purecrypto_tpm::types::nv::{NvAttributes, NvPublic, NvType};
use purecrypto_tpm::types::sensitive::Sensitive;
use purecrypto_tpm::types::signature::{EccPoint, Signature};
use purecrypto_tpm::types::structures::{
    Buffer, PcrSelectionList, Public, PublicId, PublicParms, SymDefObject, ecc_curve,
};
use purecrypto_tpm::verify;

const CURVES: [u16; 6] = [
    ecc_curve::NIST_P256,
    ecc_curve::NIST_P384,
    ecc_curve::NIST_P521,
    ecc_curve::SM2_P256,
    ecc_curve::BN_P256,
    0x7777,
];

/// A public area: a patched stock template, or raw bytes.
fn public(p: &mut Picker<'_>) -> Option<Public> {
    let sel = p.u8();
    if sel & 0x80 != 0 {
        let n = p.u16() as usize % 1200;
        let raw = p.bytes(n.min(255));
        return Public::from_bytes(raw).ok();
    }
    let alg = hash_alg(p.u8());
    let mut public = match sel % 12 {
        0 => Public::rsa_signing(alg),
        1 => Public::rsa_restricted_signing(alg),
        2 => Public::ecc_signing(alg),
        3 => Public::ecc_restricted_signing(alg),
        4 => Public::ecc_storage_parent(alg),
        5 => Public::rsa_storage_parent(alg),
        6 => Public::ek_rsa2048(),
        7 => Public::ek_ecc_p256(),
        8 => Public::ecc_decrypt(alg),
        9 => Public::rsa_decrypt(alg),
        10 => Public::hmac_key(alg),
        _ => Public::sealed_data(alg),
    };
    if p.bool() {
        public.attributes.0 ^= u32::from(p.u16()) << (p.u8() % 16);
    }
    match &mut public.parameters {
        PublicParms::Rsa {
            key_bits, exponent, ..
        } => {
            if p.bool() {
                *key_bits = p.u16();
                *exponent = u32::from(p.u16()) | u32::from(p.u8()) << 16;
            }
            let modulus = p.bytes(255).repeat(1 + p.u8() as usize % 8);
            public.unique = PublicId::Rsa(Buffer(modulus));
        }
        PublicParms::Ecc { curve, .. } => {
            *curve = CURVES[p.u8() as usize % CURVES.len()];
            let x = p.bytes(70).to_vec();
            let y = p.bytes(70).to_vec();
            public.unique = PublicId::Ecc {
                x: Buffer(x),
                y: Buffer(y),
            };
        }
        _ => {
            public.unique = PublicId::KeyedHash(Buffer(p.bytes(64).to_vec()));
        }
    }
    Some(public)
}

fn signature(p: &mut Picker<'_>) -> Signature {
    let alg = hash_alg(p.u8());
    let a = Buffer(p.bytes(255).to_vec());
    let b = Buffer(p.bytes(80).to_vec());
    match p.u8() % 8 {
        0 => Signature::RsaSsa { hash: alg, sig: a },
        1 => Signature::RsaPss { hash: alg, sig: a },
        2 => Signature::Ecdsa {
            hash: alg,
            r: a,
            s: b,
        },
        3 => Signature::EcSchnorr {
            hash: alg,
            r: a,
            s: b,
        },
        4 => Signature::Ecdaa {
            hash: alg,
            r: a,
            s: b,
        },
        5 => Signature::Sm2 {
            hash: alg,
            r: a,
            s: b,
        },
        6 => Signature::Hmac {
            hash: alg,
            digest: a,
        },
        _ => Signature::unmarshal(&mut Reader::new(a.as_slice())).unwrap_or(Signature::Null),
    }
}

fn point(p: &mut Picker<'_>) -> EccPoint {
    EccPoint {
        x: Buffer(p.bytes(70).to_vec()),
        y: Buffer(p.bytes(70).to_vec()),
    }
}

fuzz_target!(|data: &[u8]| {
    let mut p = Picker(data);
    let op = p.u8();
    let Some(key) = public(&mut p) else {
        return;
    };
    match op % 16 {
        0 => {
            let sig = signature(&mut p);
            let _ = verify::verify_signature(&key, p.rest(), &sig);
        }
        1 => {
            let sig = signature(&mut p);
            let _ = verify::verify_digest(&key, p.rest(), &sig);
        }
        2 => {
            let sig = signature(&mut p);
            let k = p.bytes(64);
            let _ = verify::verify_hmac(k, p.rest(), &sig);
        }
        3 => {
            let sig = signature(&mut p);
            let nonce = p.bytes(32);
            let r = verify::verify_attestation(&key, p.rest(), &sig, nonce);
            if let Err(e) = r {
                let _ = format!("{e} {e:?}");
            }
        }
        4 => {
            let sig = signature(&mut p);
            let nonce = p.bytes(32);
            let sel =
                PcrSelectionList::unmarshal(&mut Reader::new(p.bytes(32))).unwrap_or_default();
            let values: Vec<&[u8]> = (0..p.u8() % 8).map(|_| p.bytes(64)).collect();
            let _ = verify::verify_quote(&key, p.rest(), &sig, nonce, &sel, &values);
            let _ = verify::pcr_digest(sig.hash().unwrap_or(Alg::SHA256), &values);
        }
        5 => {
            let sig = signature(&mut p);
            let nonce = p.bytes(32);
            let other = public(&mut p).unwrap_or_else(|| Public::rsa_signing(Alg::SHA256));
            let _ = verify::verify_certify(&key, p.rest(), &sig, nonce, &other);
        }
        6 => {
            let sig = signature(&mut p);
            let nonce = p.bytes(32);
            let nv = NvPublic::new(
                Handle(0x0100_0000 | u32::from(p.u16())),
                hash_alg(p.u8()),
                NvAttributes::new(NvType::Ordinary) | NvAttributes(u32::from(p.u16()) << 16),
                p.u16(),
            );
            let offset = p.u16();
            let contents = p.bytes(64);
            let _ = verify::verify_nv_certify(&key, p.rest(), &sig, nonce, &nv, offset, contents);
        }
        7 => {
            let sig = signature(&mut p);
            let nonce = p.bytes(32);
            let _ = verify::verify_time(&key, p.rest(), &sig, nonce);
        }
        8 => {
            let sig = signature(&mut p);
            let c = point(&mut p);
            let base = if p.bool() {
                Some((point(&mut p), point(&mut p)))
            } else {
                None
            };
            let digest = p.rest();
            let _ =
                verify::verify_ecdaa(&key, digest, &sig, &c, base.as_ref().map(|(a, b)| (a, b)));
        }
        9 => {
            let alg = hash_alg(p.u8());
            let curve = CURVES[p.u8() as usize % CURVES.len()];
            if let Ok(pt) = verify::ecdaa_basename_point(alg, curve, p.rest()) {
                assert!(!pt.is_empty());
            }
        }
        10 => {
            if let Ok(k) = SaltKey::try_from(&key) {
                let _ = purecrypto_tpm::__fuzz::encrypt_salt(&k, &mut FixedRng(p.u8() | 1));
            }
        }
        11 => {
            let name = p.bytes(34);
            let _ = credential::make_credential_with_rng(&key, name, p.rest(), &mut FixedRng(9));
        }
        12 => {
            let object = public(&mut p).unwrap_or_else(|| Public::ecc_signing(Alg::SHA256));
            let secret = Buffer(p.bytes(64).to_vec());
            let sensitive = Sensitive::from_bytes(p.bytes(255)).ok();
            let inner = if p.bool() {
                Some(
                    SymDefObject::unmarshal(&mut Reader::new(p.bytes(6)))
                        .unwrap_or(SymDefObject::aes128_cfb()),
                )
            } else {
                None
            };
            let sens = match sensitive {
                Some(s) => s,
                None => match credential::keyed_object_from_secret_with_rng(
                    &Public::hmac_key(Alg::SHA256),
                    secret.as_slice(),
                    b"",
                    &mut FixedRng(1),
                ) {
                    Ok((_, s)) => s,
                    Err(_) => return,
                },
            };
            let _ = credential::create_import_blob_with_rng(
                &key,
                &object,
                &sens,
                inner,
                &mut FixedRng(2),
            );
        }
        13 => {
            let scalar = p.bytes(80);
            let _ = credential::ecc_object_from_scalar(&key, scalar, p.rest());
        }
        14 => {
            let modulus = p.bytes(255).repeat(1 + p.u8() as usize % 4);
            let prime = p.bytes(255).repeat(1 + p.u8() as usize % 2);
            let _ = credential::rsa_object_from_prime(&key, &modulus, &prime, p.rest());
        }
        _ => {
            let secret = p.bytes(128);
            let _ = credential::keyed_object_from_secret_with_rng(
                &key,
                secret,
                p.rest(),
                &mut FixedRng(4),
            );
        }
    }
});
