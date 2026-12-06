//! Asymmetric and symmetric primitives with loaded keys (Part 3, §14, §15.3):
//! ECDH key agreement, RSA encryption and decryption, and symmetric
//! encryption with a `SYMCIPHER` key.

use alloc::vec::Vec;

use crate::error::{Error, Result};
use crate::marshal::{Marshal, Reader, marshal_tpm2b};
use crate::tpm::{Auth, Tpm};
use crate::transport::Transport;
use crate::types::constants::{Alg, cc};
use crate::types::handles::Handle;
use crate::types::signature::{EccPoint, RsaDecryptScheme};
use crate::types::structures::Buffer;

/// The outcome of `TPM2_ECDH_KeyGen`: an ephemeral key's public point and
/// the shared point it makes with the loaded key.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct EcdhKeyGenResult {
    /// `zPoint`: the shared point `[d_ephemeral] Q_key`. Its X coordinate is
    /// the ECDH shared secret `Z`.
    pub z_point: EccPoint,
    /// `pubPoint`: the ephemeral public point, for the holder of the loaded
    /// key's private part to recompute `Z` (e.g. with `TPM2_ECDH_ZGen`).
    pub pub_point: EccPoint,
}

/// The outcome of `TPM2_EncryptDecrypt2`.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct EncryptDecryptResult {
    /// The encrypted or decrypted data.
    pub data: Buffer,
    /// The chaining value to pass as the IV of the next call when
    /// processing a long message in pieces.
    pub iv: Buffer,
}

impl<T: Transport> Tpm<T> {
    /// `TPM2_ECDH_KeyGen` (Part 3, §14.4): generate an ephemeral key pair on
    /// the curve of the loaded ECC public key `key` and return the shared
    /// point with it. Needs no authorization.
    pub fn ecdh_keygen(&mut self, key: Handle) -> Result<EcdhKeyGenResult> {
        let resp = self.run(cc::ECDH_KEYGEN, &[key], &[], &[], &mut Auth::None, 0)?;
        let mut r = Reader::new(&resp.params);
        let z_point = EccPoint::unmarshal_2b(&mut r)?;
        let pub_point = EccPoint::unmarshal_2b(&mut r)?;
        Ok(EcdhKeyGenResult { z_point, pub_point })
    }

    /// `TPM2_ECDH_ZGen` (Part 3, §14.5): multiply `in_point` by the private
    /// part of the loaded ECC decryption key `key` (authorized via `auth`).
    ///
    /// The X coordinate of the returned point is the ECDH shared secret `Z`
    /// that the holder of `in_point`'s private key computes with this key's
    /// public point. The key must have `decrypt` set and a `NULL` or `ECDH`
    /// scheme (see [`Public::ecc_decrypt`]).
    ///
    /// [`Public::ecc_decrypt`]: crate::types::Public::ecc_decrypt
    pub fn ecdh_zgen(
        &mut self,
        key: Handle,
        key_name: &[u8],
        in_point: &EccPoint,
        auth: &mut Auth<'_>,
    ) -> Result<EccPoint> {
        let mut p = Vec::new();
        in_point
            .wrap_2b(&mut p)
            .map_err(|_| Error::Usage("ECC point too long"))?;
        let resp = self.run(cc::ECDH_ZGEN, &[key], &[key_name], &p, auth, 0)?;
        let mut r = Reader::new(&resp.params);
        EccPoint::unmarshal_2b(&mut r)
    }

    /// `TPM2_RSA_Encrypt` (Part 3, §14.2): encrypt `message` with the loaded
    /// RSA public key `key`. Needs no authorization.
    ///
    /// `scheme` may be [`RsaDecryptScheme::Null`] only if the key has its own
    /// scheme. With OAEP, `label` is the OAEP label. It must be empty or a
    /// NUL-terminated string whose terminator is included (e.g.
    /// `b"label\0"`); the TPM rejects any other label with `TPM_RC_VALUE`
    /// (Part 1, §B.4; Part 3, §14.2). The label bytes, terminator included,
    /// are what a host decrypting the result must use.
    pub fn rsa_encrypt(
        &mut self,
        key: Handle,
        message: &[u8],
        scheme: &RsaDecryptScheme,
        label: &[u8],
    ) -> Result<Vec<u8>> {
        let p = rsa_params(message, scheme, label)?;
        let resp = self.run(cc::RSA_ENCRYPT, &[key], &[], &p, &mut Auth::None, 0)?;
        let mut r = Reader::new(&resp.params);
        Ok(r.tpm2b()?.to_vec())
    }

    /// `TPM2_RSA_Decrypt` (Part 3, §14.3): decrypt `ciphertext` with the
    /// loaded RSA decryption key `key` (authorized via `auth`). `scheme` and
    /// `label` must match those used to encrypt; `label` must be empty or
    /// NUL-terminated, as for [`rsa_encrypt`](Tpm::rsa_encrypt).
    pub fn rsa_decrypt(
        &mut self,
        key: Handle,
        key_name: &[u8],
        ciphertext: &[u8],
        scheme: &RsaDecryptScheme,
        label: &[u8],
        auth: &mut Auth<'_>,
    ) -> Result<Vec<u8>> {
        let p = rsa_params(ciphertext, scheme, label)?;
        let resp = self.run(cc::RSA_DECRYPT, &[key], &[key_name], &p, auth, 0)?;
        let mut r = Reader::new(&resp.params);
        Ok(r.tpm2b()?.to_vec())
    }

    /// `TPM2_EncryptDecrypt2` (Part 3, §15.3): encrypt (or, with `decrypt`,
    /// decrypt) `data` with the loaded symmetric key `key` (authorized via
    /// `auth`).
    ///
    /// `mode` is the block-cipher mode (`TPM_ALG_CFB`, `TPM_ALG_CBC`, …) or
    /// `TPM_ALG_NULL` to use the key's. If the key fixes a mode, `mode` must
    /// be that mode or `NULL`. `iv` is the initial chaining value (one block,
    /// or empty for ECB). Encrypting requires the key's `sign` attribute and
    /// decrypting its `decrypt` attribute (both are set by
    /// [`Public::symmetric_cipher`]).
    ///
    /// The TPM may refuse this command for keys it was not configured to
    /// allow it for. `TPM2_EncryptDecrypt` (§15.2) is the older variant with
    /// the data last; this crate only offers `EncryptDecrypt2`, whose first
    /// parameter is the data so that it can be session-encrypted.
    ///
    /// [`Public::symmetric_cipher`]: crate::types::Public::symmetric_cipher
    #[allow(clippy::too_many_arguments)]
    pub fn encrypt_decrypt2(
        &mut self,
        key: Handle,
        key_name: &[u8],
        data: &[u8],
        decrypt: bool,
        mode: Alg,
        iv: &[u8],
        auth: &mut Auth<'_>,
    ) -> Result<EncryptDecryptResult> {
        let mut p = Vec::new();
        marshal_tpm2b(data, &mut p).map_err(|_| Error::Usage("data too long"))?;
        (decrypt as u8).marshal(&mut p);
        mode.marshal(&mut p);
        marshal_tpm2b(iv, &mut p).map_err(|_| Error::Usage("IV too long"))?;
        let resp = self.run(cc::ENCRYPT_DECRYPT2, &[key], &[key_name], &p, auth, 0)?;
        let mut r = Reader::new(&resp.params);
        let data = Buffer(r.tpm2b()?.to_vec());
        let iv = Buffer(r.tpm2b()?.to_vec());
        Ok(EncryptDecryptResult { data, iv })
    }
}

/// `TPM2B_PUBLIC_KEY_RSA || TPMT_RSA_DECRYPT || TPM2B_DATA`, shared by
/// `RSA_Encrypt` and `RSA_Decrypt`.
fn rsa_params(data: &[u8], scheme: &RsaDecryptScheme, label: &[u8]) -> Result<Vec<u8>> {
    let mut p = Vec::new();
    marshal_tpm2b(data, &mut p).map_err(|_| Error::Usage("RSA input too long"))?;
    scheme.marshal(&mut p);
    marshal_tpm2b(label, &mut p).map_err(|_| Error::Usage("OAEP label too long"))?;
    Ok(p)
}
