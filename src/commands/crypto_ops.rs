//! Asymmetric and symmetric primitives with loaded keys (Part 3, §14, §15.2,
//! §15.3, §19): ECDH key agreement, two-phase ECC key exchange, the ECC
//! commit for anonymous signing, RSA encryption and decryption, and
//! symmetric encryption with a `SYMCIPHER` key.
//!
//! # Two-phase key exchange
//!
//! [`Tpm::ec_ephemeral`] (§19.3) makes the TPM generate an ephemeral key
//! `deA` and return its public point `QeA` and a commit counter; the private
//! scalar never leaves the TPM. The peer sends its static and ephemeral
//! public points, and [`Tpm::zgen_2phase`] (§14.7) combines them with the
//! loaded static key `dsA` and the ephemeral key named by the counter (each
//! counter value works once). The [`KeyExchangeScheme`] selects plain
//! two-pass ECDH (two points, `[dsA]QsB` and `[deA]QeB`), ECMQV or SM2 (one
//! point each). The caller derives keys from the X coordinates with the KDF
//! the protocol calls for.
//!
//! # Anonymous (ECDAA) signing
//!
//! A `TPM2_Sign` with a [`SigScheme::Ecdaa`] scheme needs the counter of an
//! earlier [`Tpm::commit`] (§19.2), which fixed the signing nonce `r` and
//! returned its commitments `E = [r]P1` (and, with a basename,
//! `K = [ds]P2` and `L = [r]P2`). Each counter value signs once.
//! [`verify_ecdaa`] checks the resulting signature against those
//! commitments.
//!
//! [`SigScheme::Ecdaa`]: crate::types::signature::SigScheme::Ecdaa
//! [`verify_ecdaa`]: crate::verify::verify_ecdaa

use alloc::vec::Vec;

use crate::error::{Error, Result};
use crate::marshal::{Marshal, Reader, marshal_tpm2b};
use crate::tpm::{Auth, Tpm};
use crate::transport::Transport;
use crate::types::constants::{Alg, cc};
use crate::types::handles::Handle;
use crate::types::signature::{EccPoint, KeyExchangeScheme, RsaDecryptScheme};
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

/// The outcome of `TPM2_Commit`: the commitments to the signing nonce `r`
/// of the next ECDAA signature, and the counter that names it.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct CommitResult {
    /// `K = [ds]P2`, the key's private scalar times the basename point
    /// `P2`. Empty (see [`EccPoint::is_empty`]) without a basename.
    pub k: EccPoint,
    /// `L = [r]P2`. Empty without a basename.
    pub l: EccPoint,
    /// `E = [r]P1`, or `[r]G` when `P1` was not given. Empty when a basename
    /// was given without `P1`.
    pub e: EccPoint,
    /// The commit counter: pass it as the `count` of
    /// [`SigScheme::Ecdaa`](crate::types::signature::SigScheme::Ecdaa).
    pub counter: u16,
}

/// The outcome of `TPM2_EC_Ephemeral`: the public point of a TPM-held
/// ephemeral key, and the counter that names it in
/// [`Tpm::zgen_2phase`].
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct EcEphemeralResult {
    /// `Q = [r]G`, the ephemeral public point to send to the peer.
    pub q: EccPoint,
    /// The commit counter of the ephemeral private scalar `r`.
    pub counter: u16,
}

/// The outcome of `TPM2_ZGen_2Phase`: the shared point(s). Their X
/// coordinates are the shared secret `Z` (for ECDH, `Z = x(z1) || x(z2)`
/// per SP 800-56A C(2e, 2s)). The coordinates are wiped on drop.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct ZGen2PhaseResult {
    /// `outZ1`: `[dsA]QsB` for ECDH, the single shared point for ECMQV and
    /// SM2.
    pub z1: EccPoint,
    /// `outZ2`: `[deA]QeB` for ECDH; empty for ECMQV and SM2.
    pub z2: EccPoint,
}

impl Drop for ZGen2PhaseResult {
    fn drop(&mut self) {
        use purecrypto::zeroize::Zeroize;
        for b in [
            &mut self.z1.x,
            &mut self.z1.y,
            &mut self.z2.x,
            &mut self.z2.y,
        ] {
            b.0.zeroize();
        }
    }
}

/// The outcome of `TPM2_EncryptDecrypt` and `TPM2_EncryptDecrypt2`.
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

    /// `TPM2_Commit` (Part 3, §19.2): have the loaded ECDAA signing key
    /// `key` (authorized via `auth`) pick the nonce `r` of its next
    /// anonymous signature and commit to it.
    ///
    /// `p1` is the point `P1` for `E = [r]P1` (`None`: the generator, as for
    /// a plain ECDAA signature). `s2` and `y2` (both empty, or both given)
    /// describe the basename point `P2 = (H_nameAlg(s2) mod p, y2)`, for
    /// which `K = [ds]P2` and `L = [r]P2` are returned; see
    /// [`ecdaa_basename_point`](crate::verify::ecdaa_basename_point) for
    /// computing `y2`. The key's scheme must be anonymous (ECDAA).
    ///
    /// Pass the returned counter in the
    /// [`SigScheme::Ecdaa`](crate::types::signature::SigScheme::Ecdaa) of
    /// the [`sign`](Tpm::sign) that uses this commitment.
    pub fn commit(
        &mut self,
        key: Handle,
        key_name: &[u8],
        p1: Option<&EccPoint>,
        s2: &[u8],
        y2: &[u8],
        auth: &mut Auth<'_>,
    ) -> Result<CommitResult> {
        let mut p = Vec::new();
        // An absent P1 is the empty point (size 4): the TPM rejects a
        // zero-sized TPM2B_ECC_POINT.
        p1.unwrap_or(&EccPoint::default())
            .wrap_2b(&mut p)
            .map_err(|_| Error::Usage("P1 too long"))?;
        marshal_tpm2b(s2, &mut p).map_err(|_| Error::Usage("s2 too long"))?;
        marshal_tpm2b(y2, &mut p).map_err(|_| Error::Usage("y2 too long"))?;
        let resp = self.run(cc::COMMIT, &[key], &[key_name], &p, auth, 0)?;
        let mut r = Reader::new(&resp.params);
        let k = EccPoint::unmarshal_2b(&mut r)?;
        let l = EccPoint::unmarshal_2b(&mut r)?;
        let e = EccPoint::unmarshal_2b(&mut r)?;
        let counter = r.u16()?;
        Ok(CommitResult { k, l, e, counter })
    }

    /// `TPM2_EC_Ephemeral` (Part 3, §19.3): have the TPM generate an
    /// ephemeral key on `curve` (an [`ecc_curve`] value) for a later
    /// [`zgen_2phase`](Tpm::zgen_2phase). Needs no authorization.
    ///
    /// [`ecc_curve`]: crate::types::structures::ecc_curve
    pub fn ec_ephemeral(&mut self, curve: u16) -> Result<EcEphemeralResult> {
        let mut p = Vec::new();
        curve.marshal(&mut p);
        let resp = self.run(cc::EC_EPHEMERAL, &[], &[], &p, &mut Auth::None, 0)?;
        let mut r = Reader::new(&resp.params);
        let q = EccPoint::unmarshal_2b(&mut r)?;
        let counter = r.u16()?;
        Ok(EcEphemeralResult { q, counter })
    }

    /// `TPM2_ZGen_2Phase` (Part 3, §14.7): the TPM's half of a two-phase key
    /// exchange, with the loaded static key `key_a` (an unrestricted ECC
    /// decryption key, authorized via `auth`), the ephemeral key of
    /// `counter` (from [`ec_ephemeral`](Tpm::ec_ephemeral)), and the peer's
    /// static and ephemeral public points `qs_b` and `qe_b`.
    ///
    /// `scheme` must equal the key's scheme unless that is `NULL`. The
    /// ephemeral key is consumed: a counter works once.
    ///
    /// Beware of ECMQV on swtpm/libtpms: its MQV primitive uses an
    /// uninitialized group order and puts the TPM into failure mode.
    #[allow(clippy::too_many_arguments)]
    pub fn zgen_2phase(
        &mut self,
        key_a: Handle,
        key_a_name: &[u8],
        qs_b: &EccPoint,
        qe_b: &EccPoint,
        scheme: KeyExchangeScheme,
        counter: u16,
        auth: &mut Auth<'_>,
    ) -> Result<ZGen2PhaseResult> {
        let mut p = Vec::new();
        qs_b.wrap_2b(&mut p)
            .map_err(|_| Error::Usage("ECC point too long"))?;
        qe_b.wrap_2b(&mut p)
            .map_err(|_| Error::Usage("ECC point too long"))?;
        scheme.marshal(&mut p);
        counter.marshal(&mut p);
        let resp = self.run(cc::ZGEN_2PHASE, &[key_a], &[key_a_name], &p, auth, 0)?;
        let mut r = Reader::new(&resp.params);
        let z1 = EccPoint::unmarshal_2b(&mut r)?;
        let z2 = EccPoint::unmarshal_2b(&mut r)?;
        Ok(ZGen2PhaseResult { z1, z2 })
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
    /// allow it for. [`encrypt_decrypt`](Tpm::encrypt_decrypt) is the older
    /// variant (§15.2) with the data last; prefer this one, whose first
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

impl<T: Transport> Tpm<T> {
    /// `TPM2_EncryptDecrypt` (Part 3, §15.2): the original form of
    /// [`encrypt_decrypt2`](Tpm::encrypt_decrypt2), with the same arguments
    /// and result but `data` marshalled last.
    ///
    /// Because `data` is not the first parameter, it cannot be protected by
    /// parameter encryption; use `encrypt_decrypt2` for secret data unless
    /// the TPM lacks it. Some TPMs leave this command out
    /// (`TPM_RC_COMMAND_CODE`).
    #[allow(clippy::too_many_arguments)]
    pub fn encrypt_decrypt(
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
        (decrypt as u8).marshal(&mut p);
        mode.marshal(&mut p);
        marshal_tpm2b(iv, &mut p).map_err(|_| Error::Usage("IV too long"))?;
        marshal_tpm2b(data, &mut p).map_err(|_| Error::Usage("data too long"))?;
        let resp = self.run(cc::ENCRYPT_DECRYPT, &[key], &[key_name], &p, auth, 0)?;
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
