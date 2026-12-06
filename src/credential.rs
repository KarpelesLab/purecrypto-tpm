//! Host-side credential protection and import-blob construction: the parts of
//! credential activation and duplication that need no TPM.
//!
//! # Credentials (Part 1, §24)
//!
//! A credential issuer (a privacy CA, an enrolment server) that trusts a
//! TPM's decryption key (normally its Endorsement Key) and wants to know
//! whether an object with Name `objectName` lives on that same TPM calls
//! [`make_credential_with_rng`] with the key's public area. The result,
//! `credentialBlob` + `secret`, can only be opened by that TPM, with
//! `TPM2_ActivateCredential`, and only if the object is loaded next to the
//! key. The TPM then releases the credential value (typically a key that
//! decrypts a certificate).
//!
//! # Import blobs (Part 1, §23.3)
//!
//! [`create_import_blob_with_rng`] wraps a host-made object (an ECC or RSA private
//! key, an HMAC key, sealed data or a symmetric key; see
//! [`ecc_object_from_scalar`], [`rsa_object_from_prime`] and
//! [`keyed_object_from_secret_with_rng`]) to a TPM storage parent's public key, so
//! that `TPM2_Import` turns it into a loadable private blob under that
//! parent. The private key never needs to exist on the TPM before, and the
//! host never sees the parent's private key.
//!
//! # Secret protection
//!
//! Both use the same construction (Part 1, §22–24, Annex B.10.4 / C.6.4):
//!
//! ```text
//! seed       RSA: random digestSize(nameAlg) bytes, RSAES-OAEP(nameAlg) to the
//!                 key with label "IDENTITY\0" or "DUPLICATE\0"
//!            ECC: ephemeral (d_e, Q_e), Z = x(d_e * Q_key),
//!                 seed = KDFe(nameAlg, Z, label, Q_e.x, Q_key.x, digestBits)
//! symKey   = KDFa(nameAlg, seed, "STORAGE", name, "", symKeyBits)
//! HMACkey  = KDFa(nameAlg, seed, "INTEGRITY", "", "", digestBits)
//! enc      = AES-CFB(symKey, IV = 0, plaintext)
//! blob     = TPM2B_DIGEST(HMAC(HMACkey, enc || name)) || enc
//! ```
//!
//! where `nameAlg` and the symmetric algorithm are the protecting key's and
//! `name` is the Name of the credentialed / imported object.

use alloc::vec;
use alloc::vec::Vec;

use purecrypto::bignum::BoxedUint;
use purecrypto::ec::{BoxedEcdsaPrivateKey, CurveId};
use purecrypto::rng::{CryptoRng, RngCore};
use purecrypto::zeroize::{Zeroize, Zeroizing};

use crate::commands::MakeCredentialResult;
use crate::crypto;
use crate::error::{Error, Result};
use crate::marshal::marshal_tpm2b;
use crate::types::attributes::ObjectAttributes;
use crate::types::constants::Alg;
use crate::types::sensitive::{Sensitive, SensitiveComposite};
use crate::types::structures::{Buffer, Public, PublicId, PublicParms, SymDefObject};

/// The KDF label of a credential seed (Part 1, §24.4).
const IDENTITY: &[u8] = b"IDENTITY";
/// The KDF label of a duplication / import seed (Part 1, §23.3.2.4).
const DUPLICATE: &[u8] = b"DUPLICATE";

// ---------------------------------------------------------------------------
// Seed protection (Annex B.10.4 / C.6.4)
// ---------------------------------------------------------------------------

/// A freshly generated seed and its encryption to a protecting key, the
/// contents of a `TPM2B_ENCRYPTED_SECRET`.
pub(crate) struct ProtectedSeed {
    /// The seed (wiped on drop).
    pub seed: Zeroizing<Vec<u8>>,
    /// The `TPM2B_ENCRYPTED_SECRET` payload: a marshalled `TPMS_ECC_POINT`
    /// for ECC, the OAEP ciphertext for RSA.
    pub encrypted: Vec<u8>,
}

/// Generates a seed and encrypts it to `key` under `label` (given without
/// its terminating `0x00`), per Part 1 Annex B.10.4 (RSA) / C.6.4 (ECC).
pub(crate) fn protect_seed<R: RngCore + CryptoRng>(
    key: &Public,
    label: &[u8],
    rng: &mut R,
) -> Result<ProtectedSeed> {
    let name_alg = key.name_alg;
    let n = crypto::digest_size(name_alg)?;
    if let Some(ecc) = key.ecc_public_key() {
        if ecc.x.is_empty() || ecc.y.is_empty() {
            return Err(Error::Usage("protecting ECC key has no public point"));
        }
        let ecdh = crypto::ecdh_ephemeral(ecc.curve, ecc.x, ecc.y, rng)?;
        let seed = Zeroizing::new(crypto::kdfe(
            name_alg,
            &ecdh.z,
            label,
            &ecdh.qx,
            ecc.x,
            (n * 8) as u32,
        )?);
        let mut encrypted = Vec::with_capacity(4 + ecdh.qx.len() + ecdh.qy.len());
        marshal_tpm2b(&ecdh.qx, &mut encrypted)?;
        marshal_tpm2b(&ecdh.qy, &mut encrypted)?;
        Ok(ProtectedSeed { seed, encrypted })
    } else if let Some(rsa) = key.rsa_public_key() {
        if rsa.modulus.is_empty() {
            return Err(Error::Usage("protecting RSA key has no modulus"));
        }
        let mut seed = Zeroizing::new(vec![0u8; n]);
        rng.fill_bytes(&mut seed);
        let mut oaep_label = Vec::with_capacity(label.len() + 1);
        oaep_label.extend_from_slice(label);
        oaep_label.push(0);
        let encrypted =
            crypto::rsa_oaep_encrypt(name_alg, rsa.modulus, rsa.exponent, &seed, &oaep_label, rng)?;
        Ok(ProtectedSeed { seed, encrypted })
    } else {
        Err(Error::Usage("protecting key must be an RSA or ECC key"))
    }
}

/// The child-protection cipher of a storage key / credential-protecting key,
/// which must be AES in CFB mode.
fn protection_cipher(key: &Public) -> Result<SymDefObject> {
    let sym = match &key.parameters {
        PublicParms::Rsa { symmetric, .. } | PublicParms::Ecc { symmetric, .. } => *symmetric,
        _ => return Err(Error::Usage("protecting key must be an RSA or ECC key")),
    };
    check_aes_cfb(&sym)?;
    Ok(sym)
}

fn check_aes_cfb(sym: &SymDefObject) -> Result<()> {
    if sym.algorithm == Alg::NULL {
        return Err(Error::Usage(
            "protecting key has no symmetric algorithm (not a restricted decryption key)",
        ));
    }
    if sym.algorithm != Alg::AES || sym.mode != Alg::CFB || !matches!(sym.key_bits, 128 | 256) {
        return Err(Error::Usage("only AES-128/256-CFB protection is supported"));
    }
    Ok(())
}

/// The outer wrapper of Part 1, §23.3.2.2 / §24.4–24.5: CFB-encrypts
/// `plaintext` under `symKey`, then prepends `TPM2B_DIGEST(outerHMAC)`.
fn outer_wrap(
    protector: &Public,
    seed: &[u8],
    name: &[u8],
    mut plaintext: Zeroizing<Vec<u8>>,
) -> Result<Vec<u8>> {
    let sym = protection_cipher(protector)?;
    let name_alg = protector.name_alg;
    let digest_bits = (crypto::digest_size(name_alg)? * 8) as u32;

    let sym_key = Zeroizing::new(crypto::kdfa(
        name_alg,
        seed,
        b"STORAGE",
        name,
        &[],
        u32::from(sym.key_bits),
    )?);
    crypto::aes_cfb(&sym_key, &[0u8; 16], &mut plaintext, true)?;
    let enc = plaintext; // now ciphertext

    let hmac_key = Zeroizing::new(crypto::kdfa(
        name_alg,
        seed,
        b"INTEGRITY",
        &[],
        &[],
        digest_bits,
    )?);
    let integrity = crypto::hmac_parts(name_alg, &hmac_key, &[&enc, name])?;

    let mut out = Vec::with_capacity(2 + integrity.len() + enc.len());
    marshal_tpm2b(&integrity, &mut out)?;
    out.extend_from_slice(&enc);
    Ok(out)
}

/// Checks that `key` can protect a seed: an RSA or ECC decryption key with
/// an AES-CFB child-protection cipher.
fn check_protector(key: &Public) -> Result<()> {
    if !key.attributes.contains(ObjectAttributes::DECRYPT) {
        return Err(Error::Usage("protecting key is not a decryption key"));
    }
    protection_cipher(key).map(|_| ())
}

// ---------------------------------------------------------------------------
// MakeCredential (Part 1, §24; Part 3, §12.6)
// ---------------------------------------------------------------------------

/// Host-side `TPM2_MakeCredential` (Part 1, §24.4–24.5): protects
/// `credential` so that only the TPM holding `key`'s private half can recover
/// it, and only with the object named `object_name` loaded.
///
/// * `key`: the public area of the TPM's decryption key, typically its
///   Endorsement Key ([`Public::ek_rsa2048`] / [`Public::ek_ecc_p256`] as
///   read back from the TPM), or any other restricted RSA / ECC decryption
///   key. Its `nameAlg` drives the KDFs and OAEP, its symmetric algorithm
///   (AES-CFB) encrypts the credential.
/// * `object_name`: the Name of the object being credentialed (as the issuer
///   computed it from the object's public area).
/// * `credential`: the value to protect, at most one digest of `key`'s
///   `nameAlg` (the size `TPM2_MakeCredential` accepts).
///
/// The returned [`MakeCredentialResult`] holds the `TPM2B_ID_OBJECT` and
/// `TPM2B_ENCRYPTED_SECRET` contents to pass to
/// [`Tpm::activate_credential`](crate::Tpm::activate_credential).
///
/// The credential is bound to the *exact* key: check `key` (e.g. against an
/// EK certificate) before trusting the activation.
pub fn make_credential_with_rng<R: RngCore + CryptoRng>(
    key: &Public,
    object_name: &[u8],
    credential: &[u8],
    rng: &mut R,
) -> Result<MakeCredentialResult> {
    check_protector(key)?;
    if credential.len() > crypto::digest_size(key.name_alg)? {
        return Err(Error::Usage(
            "credential longer than the protecting key's nameAlg digest",
        ));
    }
    if object_name.is_empty() {
        return Err(Error::Usage("empty object Name"));
    }
    let seed = protect_seed(key, IDENTITY, rng)?;

    // encIdentity = CFB(symKey, 0, TPM2B_DIGEST(credential)) (Part 1, §24.4).
    let mut plaintext = Zeroizing::new(Vec::with_capacity(2 + credential.len()));
    marshal_tpm2b(credential, &mut plaintext)?;
    let blob = outer_wrap(key, &seed.seed, object_name, plaintext)?;

    Ok(MakeCredentialResult {
        credential_blob: Buffer(blob),
        secret: Buffer(seed.encrypted),
    })
}

/// [`make_credential_with_rng`] using the OS CSPRNG.
#[cfg(feature = "std")]
pub fn make_credential(
    key: &Public,
    object_name: &[u8],
    credential: &[u8],
) -> Result<MakeCredentialResult> {
    make_credential_with_rng(key, object_name, credential, &mut purecrypto::rng::OsRng)
}

// ---------------------------------------------------------------------------
// Import blobs (Part 1, §23.3; Part 3, §13.3)
// ---------------------------------------------------------------------------

/// The inputs of `TPM2_Import` (Part 3, §13.3): an object wrapped to a
/// storage parent. Produced by [`create_import_blob_with_rng`], or assembled from a
/// `TPM2_Duplicate` result.
///
/// `encryption_key` is secret (it unlocks the inner wrapper) and is wiped on
/// drop.
#[derive(Clone)]
#[non_exhaustive]
pub struct ImportBlob {
    /// The object's public area (`objectPublic`). Its Name binds every layer
    /// of wrapping.
    pub public: Public,
    /// `TPM2B_PRIVATE` contents (`duplicate`): the wrapped `TPM2B_SENSITIVE`.
    pub duplicate: Buffer,
    /// `TPM2B_ENCRYPTED_SECRET` contents (`inSymSeed`): the outer-wrapper
    /// seed encrypted to the parent; empty if there is no outer wrapper.
    pub in_sym_seed: Buffer,
    /// `TPM2B_DATA` contents (`encryptionKey`): the inner-wrapper key; empty
    /// if there is no inner wrapper.
    pub encryption_key: Buffer,
    /// The inner-wrapper cipher (`symmetricAlg`);
    /// [`SymDefObject::null`] if there is no inner wrapper.
    pub symmetric_alg: SymDefObject,
}

impl ImportBlob {
    /// The `TPM2_Import` inputs from their parts, e.g. from a
    /// [`DuplicateResult`](crate::commands::DuplicateResult) and the
    /// duplicated object's public area. Use [`Buffer::empty`] and
    /// [`SymDefObject::null`] for an absent wrapper layer.
    pub fn new(
        public: Public,
        duplicate: Buffer,
        in_sym_seed: Buffer,
        encryption_key: Buffer,
        symmetric_alg: SymDefObject,
    ) -> Self {
        ImportBlob {
            public,
            duplicate,
            in_sym_seed,
            encryption_key,
            symmetric_alg,
        }
    }
}

impl Drop for ImportBlob {
    fn drop(&mut self) {
        self.encryption_key.0.zeroize();
    }
}

impl core::fmt::Debug for ImportBlob {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ImportBlob")
            .field("public", &self.public)
            .field("duplicate", &self.duplicate)
            .field("in_sym_seed", &self.in_sym_seed)
            .field("encryption_key", &"<redacted>")
            .field("symmetric_alg", &self.symmetric_alg)
            .finish()
    }
}

/// Wraps the object (`public`, `sensitive`) for `TPM2_Import` under the
/// storage parent whose public area is `parent` (Part 1, §23.3.2).
///
/// * **Outer wrapper** (always): a seed is encrypted to `parent` (RSA-OAEP
///   label `"DUPLICATE\0"`, or ECDH + KDFe label `"DUPLICATE"`), and the
///   sensitive area is AES-CFB encrypted and HMACed with keys derived from
///   it and the object's Name.
/// * **Inner wrapper** (when `inner` is `Some`, e.g.
///   [`SymDefObject::aes128_cfb`]): before the outer wrapper the sensitive
///   area is prefixed with `innerIntegrity = H_nameAlg(TPM2B_SENSITIVE ||
///   name)` and AES-CFB encrypted with a fresh random `encryptionKey`
///   (returned in the blob). Required by objects with `encryptedDuplication`.
///
/// `parent` must be a restricted RSA or ECC decryption key with an AES-CFB
/// symmetric algorithm (a storage parent such as [`Public::srk_rsa2048`]),
/// as returned by the TPM (with its public key filled in). `public` must not
/// have `fixedTPM` or `fixedParent` set (the TPM rejects importing those),
/// and its `unique` must match `sensitive`: build the pair with
/// [`ecc_object_from_scalar`], [`rsa_object_from_prime`] or
/// [`keyed_object_from_secret_with_rng`].
pub fn create_import_blob_with_rng<R: RngCore + CryptoRng>(
    parent: &Public,
    public: &Public,
    sensitive: &Sensitive,
    inner: Option<SymDefObject>,
    rng: &mut R,
) -> Result<ImportBlob> {
    check_protector(parent)?;
    if !parent.attributes.contains(ObjectAttributes::RESTRICTED) {
        return Err(Error::Usage(
            "import parent is not a restricted (storage) key",
        ));
    }
    if public.object_type() != sensitive.object_type() {
        return Err(Error::Usage("public and sensitive object types differ"));
    }
    if public.attributes.0 & (ObjectAttributes::FIXED_TPM | ObjectAttributes::FIXED_PARENT) != 0 {
        return Err(Error::Usage(
            "an imported object cannot have fixedTPM or fixedParent",
        ));
    }
    if inner.is_none()
        && public
            .attributes
            .contains(ObjectAttributes::ENCRYPTED_DUPLICATION)
    {
        return Err(Error::Usage(
            "an encryptedDuplication object needs an inner wrapper",
        ));
    }
    let name = public.name()?;
    let name = name.as_slice();

    // TPM2B_SENSITIVE.
    let mut sens = Zeroizing::new(Vec::new());
    sensitive.wrap_2b(&mut sens)?;

    let (plaintext, encryption_key, symmetric_alg) = match inner {
        Some(sym) => {
            check_aes_cfb(&sym)?;
            let mut key = Zeroizing::new(vec![0u8; usize::from(sym.key_bits) / 8]);
            rng.fill_bytes(&mut key);
            // innerIntegrity = H_nameAlg(TPM2B_SENSITIVE || name) (§23.3.2.3).
            let integrity = crypto::hash_parts(public.name_alg, &[&sens, name])?;
            let mut buf = Zeroizing::new(Vec::with_capacity(2 + integrity.len() + sens.len()));
            marshal_tpm2b(&integrity, &mut buf)?;
            buf.extend_from_slice(&sens);
            crypto::aes_cfb(&key, &[0u8; 16], &mut buf, true)?;
            (buf, Buffer(key.to_vec()), sym)
        }
        None => (sens, Buffer::empty(), SymDefObject::null()),
    };

    let seed = protect_seed(parent, DUPLICATE, rng)?;
    let duplicate = outer_wrap(parent, &seed.seed, name, plaintext)?;

    Ok(ImportBlob {
        public: public.clone(),
        duplicate: Buffer(duplicate),
        in_sym_seed: Buffer(seed.encrypted),
        encryption_key,
        symmetric_alg,
    })
}

/// [`create_import_blob_with_rng`] using the OS CSPRNG.
#[cfg(feature = "std")]
pub fn create_import_blob(
    parent: &Public,
    public: &Public,
    sensitive: &Sensitive,
    inner: Option<SymDefObject>,
) -> Result<ImportBlob> {
    create_import_blob_with_rng(
        parent,
        public,
        sensitive,
        inner,
        &mut purecrypto::rng::OsRng,
    )
}

// ---------------------------------------------------------------------------
// Host-made objects
// ---------------------------------------------------------------------------

/// The attributes the TPM refuses on an imported object (`fixedTPM`,
/// `fixedParent`) plus `sensitiveDataOrigin`, which would falsely claim the
/// TPM generated the secret.
const NOT_IMPORTABLE: u32 = ObjectAttributes::FIXED_TPM
    | ObjectAttributes::FIXED_PARENT
    | ObjectAttributes::SENSITIVE_DATA_ORIGIN;

fn importable(template: &Public) -> Public {
    let mut p = template.clone();
    p.attributes = ObjectAttributes(p.attributes.0 & !NOT_IMPORTABLE);
    p
}

fn check_auth(template: &Public, auth: &[u8]) -> Result<()> {
    if auth.len() > crypto::digest_size(template.name_alg)? {
        return Err(Error::Usage("auth value longer than the nameAlg digest"));
    }
    Ok(())
}

fn curve_id(curve: u16) -> Result<CurveId> {
    use crate::types::structures::ecc_curve;
    Ok(match curve {
        ecc_curve::NIST_P256 => CurveId::P256,
        ecc_curve::NIST_P384 => CurveId::P384,
        ecc_curve::NIST_P521 => CurveId::P521,
        ecc_curve::SM2_P256 => CurveId::Sm2p256v1,
        _ => return Err(Error::Usage("unsupported ECC curve")),
    })
}

/// Builds the public and sensitive areas of an ECC key from its private
/// scalar, ready for [`create_import_blob_with_rng`].
///
/// `template` supplies everything but the key itself (curve, scheme,
/// attributes, `nameAlg`, policy), e.g. [`Public::ecc_signing`]. The public
/// point is computed from `scalar` (big-endian, at most the curve size) and
/// placed in `unique`. `fixedTPM`, `fixedParent` and `sensitiveDataOrigin`
/// are cleared, as an imported object requires. `auth` becomes the object's
/// auth value.
///
/// `seedValue` is left empty, which suits a key that is not a parent. For a
/// storage parent set [`Sensitive::seed_value`] to `digestSize(nameAlg)`
/// random bytes before wrapping.
pub fn ecc_object_from_scalar(
    template: &Public,
    scalar: &[u8],
    auth: &[u8],
) -> Result<(Public, Sensitive)> {
    let PublicParms::Ecc { curve, .. } = template.parameters else {
        return Err(Error::Usage("template is not an ECC key"));
    };
    check_auth(template, auth)?;
    let id = curve_id(curve)?;
    let flen = id.field_len();
    if scalar.len() > flen {
        return Err(Error::Usage("ECC private scalar longer than the curve"));
    }
    let key = BoxedEcdsaPrivateKey::from_bytes(id, scalar)
        .map_err(|_| Error::Usage("invalid ECC private scalar"))?;
    let q = key.public_key().to_sec1();
    let d = key.to_bytes();

    let mut public = importable(template);
    public.unique = PublicId::Ecc {
        x: Buffer(q[1..1 + flen].to_vec()),
        y: Buffer(q[1 + flen..].to_vec()),
    };
    let sensitive = Sensitive {
        auth_value: Buffer::from(auth),
        seed_value: Buffer::empty(),
        sensitive: SensitiveComposite::Ecc(Buffer(d.to_vec())),
    };
    Ok((public, sensitive))
}

/// Builds the public and sensitive areas of an RSA key from its modulus and
/// one of its primes, ready for [`create_import_blob_with_rng`].
///
/// `template` supplies everything but the key (attributes, scheme,
/// `nameAlg`, policy, the public exponent and the key size), e.g.
/// [`Public::rsa_signing`]; its `key_bits` must match the modulus and its
/// exponent must be the key's. `fixedTPM`, `fixedParent` and
/// `sensitiveDataOrigin` are cleared. `auth` becomes the object's auth
/// value. The TPM recomputes the other prime and rejects a prime that does
/// not divide the modulus (`TPM_RC_BINDING` at load time).
///
/// As with [`ecc_object_from_scalar`], `seedValue` is left empty.
pub fn rsa_object_from_prime(
    template: &Public,
    modulus: &[u8],
    prime: &[u8],
    auth: &[u8],
) -> Result<(Public, Sensitive)> {
    let PublicParms::Rsa { key_bits, .. } = template.parameters else {
        return Err(Error::Usage("template is not an RSA key"));
    };
    check_auth(template, auth)?;
    let n = BoxedUint::from_be_bytes(modulus);
    if n.bit_len() != usize::from(key_bits) {
        return Err(Error::Usage(
            "modulus size does not match the template's keyBits",
        ));
    }
    let p = BoxedUint::from_be_bytes(prime);
    let half = usize::from(key_bits) / 2;
    if p.is_zero() || p.bit_len() > half {
        return Err(Error::Usage("RSA prime has the wrong size"));
    }
    let mut public = importable(template);
    public.unique = PublicId::Rsa(Buffer(n.to_be_bytes(usize::from(key_bits) / 8)));
    let sensitive = Sensitive {
        auth_value: Buffer::from(auth),
        seed_value: Buffer::empty(),
        sensitive: SensitiveComposite::Rsa(Buffer(p.to_be_bytes(half.div_ceil(8)))),
    };
    Ok((public, sensitive))
}

/// Builds the public and sensitive areas of a `KEYEDHASH` object (an HMAC
/// key, or sealed data for a [`Public::sealed_data`] template) or a
/// `SYMCIPHER` key from its secret, ready for [`create_import_blob_with_rng`].
///
/// A random `seedValue` of one `nameAlg` digest is drawn from `rng` and the
/// `unique` field set to `H_nameAlg(seedValue || secret)` (Part 1, §27.2.4),
/// which the TPM verifies on load. `fixedTPM`, `fixedParent` and
/// `sensitiveDataOrigin` are cleared. `auth` becomes the object's auth value.
pub fn keyed_object_from_secret_with_rng<R: RngCore + CryptoRng>(
    template: &Public,
    secret: &[u8],
    auth: &[u8],
    rng: &mut R,
) -> Result<(Public, Sensitive)> {
    check_auth(template, auth)?;
    let n = crypto::digest_size(template.name_alg)?;
    let mut seed = vec![0u8; n];
    rng.fill_bytes(&mut seed);
    let unique = Buffer(crypto::hash_parts(template.name_alg, &[&seed, secret])?);
    let mut public = importable(template);
    let comp = match template.parameters {
        PublicParms::KeyedHash { .. } => {
            public.unique = PublicId::KeyedHash(unique);
            SensitiveComposite::Bits(Buffer::from(secret))
        }
        PublicParms::SymCipher { sym } => {
            if usize::from(sym.key_bits) != secret.len() * 8 {
                seed.zeroize();
                return Err(Error::Usage(
                    "symmetric key size does not match the template",
                ));
            }
            public.unique = PublicId::SymCipher(unique);
            SensitiveComposite::Sym(Buffer::from(secret))
        }
        _ => {
            seed.zeroize();
            return Err(Error::Usage(
                "template is not a KEYEDHASH or SYMCIPHER object",
            ));
        }
    };
    Ok((
        public,
        Sensitive {
            auth_value: Buffer::from(auth),
            seed_value: Buffer(seed),
            sensitive: comp,
        },
    ))
}

/// [`keyed_object_from_secret_with_rng`] using the OS CSPRNG.
#[cfg(feature = "std")]
pub fn keyed_object_from_secret(
    template: &Public,
    secret: &[u8],
    auth: &[u8],
) -> Result<(Public, Sensitive)> {
    keyed_object_from_secret_with_rng(template, secret, auth, &mut purecrypto::rng::OsRng)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::marshal::{Marshal, Reader};
    use crate::types::structures::ecc_curve;
    use purecrypto::ec::{BoxedEcdhPrivateKey, BoxedEcdsaPublicKey};
    use purecrypto::hash::Sha256;
    use purecrypto::rng::HmacDrbg;
    use purecrypto::rsa::BoxedRsaPrivateKey;

    fn rng(tag: &[u8]) -> HmacDrbg<Sha256> {
        HmacDrbg::<Sha256>::new(tag, b"credential-tests", &[])
    }

    /// The private half of a protecting key, so the tests can play the TPM.
    enum Priv {
        Ecc(BoxedEcdhPrivateKey),
        Rsa(alloc::boxed::Box<BoxedRsaPrivateKey>),
    }

    fn ecc_protector(r: &mut HmacDrbg<Sha256>) -> (Public, Priv) {
        let sk = BoxedEcdhPrivateKey::generate(CurveId::P256, r);
        let q = sk.public_key().to_sec1();
        let mut p = Public::srk_ecc_p256();
        p.unique = PublicId::Ecc {
            x: Buffer(q[1..33].to_vec()),
            y: Buffer(q[33..].to_vec()),
        };
        (p, Priv::Ecc(sk))
    }

    fn rsa_protector(r: &mut HmacDrbg<Sha256>) -> (Public, Priv) {
        let sk = BoxedRsaPrivateKey::generate(1024, BoxedUint::from_u64(65537), r, 20);
        let mut p = Public::srk_rsa2048();
        if let PublicParms::Rsa { key_bits, .. } = &mut p.parameters {
            *key_bits = 1024;
        }
        p.unique = PublicId::Rsa(Buffer(sk.modulus().to_be_bytes(128)));
        (p, Priv::Rsa(alloc::boxed::Box::new(sk)))
    }

    /// Recovers the seed as the TPM does (Part 1 Annex B.10.4 / C.6.4).
    fn recover_seed(key: &Public, sk: &Priv, label: &[u8], secret: &[u8]) -> Vec<u8> {
        match sk {
            Priv::Rsa(sk) => {
                let mut l = label.to_vec();
                l.push(0);
                sk.decrypt_oaep::<Sha256>(secret, &l).unwrap().to_vec()
            }
            Priv::Ecc(sk) => {
                let mut r = Reader::new(secret);
                let qx = r.tpm2b().unwrap().to_vec();
                let qy = r.tpm2b().unwrap().to_vec();
                assert!(r.is_empty());
                let mut sec1 = vec![0x04];
                sec1.extend_from_slice(&qx);
                sec1.extend_from_slice(&qy);
                let qe = BoxedEcdsaPublicKey::from_sec1(CurveId::P256, &sec1).unwrap();
                let z = sk.diffie_hellman(&qe).unwrap();
                let kx = key.ecc_public_key().unwrap().x;
                crypto::kdfe(key.name_alg, &z, label, &qx, kx, 256).unwrap()
            }
        }
    }

    /// Checks the outer HMAC and decrypts, as the TPM does.
    fn unwrap_outer(key: &Public, seed: &[u8], name: &[u8], blob: &[u8]) -> Result<Vec<u8>> {
        let mut r = Reader::new(blob);
        let hmac = r.tpm2b()?.to_vec();
        let mut enc = blob[r.pos()..].to_vec();
        let hk = crypto::kdfa(key.name_alg, seed, b"INTEGRITY", &[], &[], 256)?;
        let expect = crypto::hmac_parts(key.name_alg, &hk, &[&enc, name])?;
        if expect != hmac {
            return Err(Error::Usage("integrity"));
        }
        let sk = crypto::kdfa(key.name_alg, seed, b"STORAGE", name, &[], 128)?;
        crypto::aes_cfb(&sk, &[0u8; 16], &mut enc, false)?;
        Ok(enc)
    }

    fn name_of(tag: u8) -> Vec<u8> {
        let mut n = vec![0x00, 0x0B];
        n.extend_from_slice(&[tag; 32]);
        n
    }

    #[test]
    fn make_credential_round_trips_ecc_and_rsa() {
        let mut r = rng(b"mc");
        for (key, sk) in [ecc_protector(&mut r), rsa_protector(&mut r)] {
            let name = name_of(0x5A);
            let cred = b"0123456789abcdef0123456789abcdef";
            let out = make_credential_with_rng(&key, &name, cred, &mut r).unwrap();
            let seed = recover_seed(&key, &sk, b"IDENTITY", out.secret.as_slice());
            assert_eq!(seed.len(), 32);
            let pt = unwrap_outer(&key, &seed, &name, out.credential_blob.as_slice()).unwrap();
            // encIdentity is a marshalled TPM2B_DIGEST.
            let mut rd = Reader::new(&pt);
            assert_eq!(rd.tpm2b().unwrap(), cred);
            assert!(rd.is_empty());
            // Bound to the Name: another object's Name fails the HMAC.
            let blob = out.credential_blob.as_slice();
            assert!(unwrap_outer(&key, &seed, &name_of(1), blob).is_err());
            // A seed under the wrong label is different.
            if let Priv::Ecc(_) = sk {
                let other = recover_seed(&key, &sk, b"DUPLICATE", out.secret.as_slice());
                assert_ne!(other, seed);
            }
        }
    }

    #[test]
    fn make_credential_validates_inputs() {
        let mut r = rng(b"mc-bad");
        let (key, _) = ecc_protector(&mut r);
        let name = name_of(1);
        assert!(make_credential_with_rng(&key, &name, &[0; 33], &mut r).is_err());
        assert!(make_credential_with_rng(&key, &[], b"x", &mut r).is_err());
        // An unrestricted decryption key has no symmetric algorithm.
        let mut unrestricted = Public::ecc_decrypt(Alg::SHA256);
        unrestricted.unique = key.unique.clone();
        assert!(make_credential_with_rng(&unrestricted, &name, b"x", &mut r).is_err());
        // A signing key cannot protect anything.
        let mut signer = Public::ecc_signing(Alg::SHA256);
        signer.unique = key.unique.clone();
        assert!(make_credential_with_rng(&signer, &name, b"x", &mut r).is_err());
        // A template without a public point.
        let template = Public::srk_ecc_p256();
        assert!(make_credential_with_rng(&template, &name, b"x", &mut r).is_err());
    }

    fn check_import(parent: &Public, sk: &Priv, public: &Public, sens: &Sensitive, inner: bool) {
        let mut r = rng(b"import-check");
        let inner_alg = inner.then(SymDefObject::aes128_cfb);
        let blob = create_import_blob_with_rng(parent, public, sens, inner_alg, &mut r).unwrap();
        let name = public.name().unwrap();
        let seed = recover_seed(parent, sk, b"DUPLICATE", blob.in_sym_seed.as_slice());
        let dup = blob.duplicate.as_slice();
        let mut pt = unwrap_outer(parent, &seed, name.as_slice(), dup).unwrap();
        if inner {
            assert_eq!(blob.encryption_key.len(), 16);
            assert_eq!(blob.symmetric_alg, SymDefObject::aes128_cfb());
            crypto::aes_cfb(blob.encryption_key.as_slice(), &[0; 16], &mut pt, false).unwrap();
            let mut rd = Reader::new(&pt);
            let integrity = rd.tpm2b().unwrap().to_vec();
            let rest = &pt[rd.pos()..];
            let expect = crypto::hash_parts(public.name_alg, &[rest, name.as_slice()]).unwrap();
            assert_eq!(integrity, expect);
            pt = rest.to_vec();
        } else {
            assert!(blob.encryption_key.is_empty());
            assert_eq!(blob.symmetric_alg, SymDefObject::null());
        }
        let back = Sensitive::unmarshal_2b(&mut Reader::new(&pt)).unwrap();
        assert_eq!(&back, sens);
        assert_eq!(&blob.public, public);
    }

    #[test]
    fn import_blob_unwraps_to_the_sensitive_area() {
        let mut r = rng(b"import");
        let signing = Public::ecc_signing(Alg::SHA256);
        let (ecc_pub, ecc_sens) = ecc_object_from_scalar(&signing, &[0x11; 32], b"pw").unwrap();
        let sealed = Public::sealed_data(Alg::SHA256);
        let (seal_pub, seal_sens) =
            keyed_object_from_secret_with_rng(&sealed, b"sealed secret", b"", &mut r).unwrap();
        for (parent, sk) in [ecc_protector(&mut r), rsa_protector(&mut r)] {
            for inner in [false, true] {
                check_import(&parent, &sk, &ecc_pub, &ecc_sens, inner);
                check_import(&parent, &sk, &seal_pub, &seal_sens, inner);
            }
        }
    }

    #[test]
    fn import_blob_validates_inputs() {
        let mut r = rng(b"import-bad");
        let (parent, _) = ecc_protector(&mut r);
        let signing = Public::ecc_signing(Alg::SHA256);
        let (public, sens) = ecc_object_from_scalar(&signing, &[7; 32], b"").unwrap();
        // fixedTPM objects cannot be imported.
        let mut fixed = public.clone();
        fixed.attributes = fixed.attributes.with(ObjectAttributes::FIXED_TPM);
        assert!(create_import_blob_with_rng(&parent, &fixed, &sens, None, &mut r).is_err());
        // encryptedDuplication needs an inner wrapper.
        let mut ed = public.clone();
        ed.attributes = ed.attributes.with(ObjectAttributes::ENCRYPTED_DUPLICATION);
        assert!(create_import_blob_with_rng(&parent, &ed, &sens, None, &mut r).is_err());
        let aes = Some(SymDefObject::aes128_cfb());
        assert!(create_import_blob_with_rng(&parent, &ed, &sens, aes, &mut r).is_ok());
        // Mismatched types.
        let sealed = Public::sealed_data(Alg::SHA256);
        let (seal, _) = keyed_object_from_secret_with_rng(&sealed, b"x", b"", &mut r).unwrap();
        assert!(create_import_blob_with_rng(&parent, &seal, &sens, None, &mut r).is_err());
        // The parent must be a restricted decryption key.
        let mut unrestricted = Public::ecc_decrypt(Alg::SHA256);
        unrestricted.unique = parent.unique.clone();
        assert!(create_import_blob_with_rng(&unrestricted, &public, &sens, None, &mut r).is_err());
    }

    #[test]
    fn ecc_object_matches_the_scalar() {
        let mut r = rng(b"ecc-obj");
        let sk = BoxedEcdsaPrivateKey::generate(CurveId::P256, &mut r);
        let d = sk.to_bytes();
        let q = sk.public_key().to_sec1();
        let tmpl = Public::ecc_signing(Alg::SHA256);
        let (public, sens) = ecc_object_from_scalar(&tmpl, &d, b"auth").unwrap();
        let k = public.ecc_public_key().unwrap();
        assert_eq!(k.curve, ecc_curve::NIST_P256);
        assert_eq!(k.x, &q[1..33]);
        assert_eq!(k.y, &q[33..]);
        assert_eq!(sens.sensitive, SensitiveComposite::Ecc(Buffer(d.to_vec())));
        assert_eq!(sens.auth_value.as_slice(), b"auth");
        assert!(sens.seed_value.is_empty());
        assert_eq!(public.attributes.0 & NOT_IMPORTABLE, 0);
        assert!(public.attributes.contains(ObjectAttributes::SIGN_ENCRYPT));
        // Bad inputs.
        assert!(ecc_object_from_scalar(&tmpl, &[0; 32], b"").is_err());
        assert!(ecc_object_from_scalar(&tmpl, &[1; 33], b"").is_err());
        assert!(ecc_object_from_scalar(&tmpl, &[1; 32], &[0; 33]).is_err());
        let rsa = Public::rsa_signing(Alg::SHA256);
        assert!(ecc_object_from_scalar(&rsa, &[1; 32], b"").is_err());
    }

    #[test]
    fn rsa_object_carries_modulus_and_prime() {
        let mut r = rng(b"rsa-obj");
        let sk = BoxedRsaPrivateKey::generate(1024, BoxedUint::from_u64(65537), &mut r, 20);
        let (p, _q) = sk.primes().unwrap();
        let p = p.to_be_bytes(64);
        let n = sk.modulus().to_be_bytes(128);
        let mut tmpl = Public::rsa_signing(Alg::SHA256);
        if let PublicParms::Rsa { key_bits, .. } = &mut tmpl.parameters {
            *key_bits = 1024;
        }
        let (public, sens) = rsa_object_from_prime(&tmpl, &n, &p, b"").unwrap();
        assert_eq!(public.rsa_public_key().unwrap().modulus, &n[..]);
        assert_eq!(sens.sensitive, SensitiveComposite::Rsa(Buffer(p.clone())));
        // Wrong modulus size for the template.
        let rsa2048 = Public::rsa_signing(Alg::SHA256);
        assert!(rsa_object_from_prime(&rsa2048, &n, &p, b"").is_err());
        // A "prime" as big as the modulus.
        assert!(rsa_object_from_prime(&tmpl, &n, &n, b"").is_err());
    }

    #[test]
    fn keyed_object_unique_is_hash_of_seed_and_secret() {
        let mut r = rng(b"keyed");
        let hmac = Public::hmac_key(Alg::SHA256);
        let (public, sens) = keyed_object_from_secret_with_rng(&hmac, b"k", b"", &mut r).unwrap();
        let PublicId::KeyedHash(u) = &public.unique else {
            panic!("keyed hash unique");
        };
        assert_eq!(sens.seed_value.len(), 32);
        let expect = crypto::hash_parts(Alg::SHA256, &[sens.seed_value.as_slice(), b"k"]).unwrap();
        assert_eq!(u.as_slice(), &expect[..]);
        assert_eq!(sens.sensitive.as_slice(), b"k");
        let ecc = Public::ecc_signing(Alg::SHA256);
        assert!(keyed_object_from_secret_with_rng(&ecc, b"k", b"", &mut r).is_err());
    }

    #[test]
    fn import_blob_debug_redacts_key() {
        let mut r = rng(b"dbg");
        let (parent, _) = ecc_protector(&mut r);
        let sealed = Public::sealed_data(Alg::SHA256);
        let (public, sens) = keyed_object_from_secret_with_rng(&sealed, b"x", b"", &mut r).unwrap();
        let aes = Some(SymDefObject::aes128_cfb());
        let blob = create_import_blob_with_rng(&parent, &public, &sens, aes, &mut r).unwrap();
        assert!(alloc::format!("{blob:?}").contains("<redacted>"));
        assert_eq!(blob.public.to_bytes(), public.to_bytes());
    }
}
