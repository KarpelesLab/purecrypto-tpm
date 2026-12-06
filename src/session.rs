//! Authorization sessions.
//!
//! Every TPM command that touches a protected object carries an *authorization
//! area*. The simplest entry is a **password** (`TPM_RS_PW`): the auth value in
//! the clear, fine over a trusted local bus. An **HMAC session** instead proves
//! knowledge of the auth value without sending it, and binds each use to the
//! exact command via a rolling pair of nonces — defeating replay and, for a
//! salted/bound session, enabling parameter encryption.
//!
//! This module implements both. The HMAC computation follows TPM 2.0 Library
//! Part 1, §19.6:
//!
//! ```text
//! cpHash   = H(commandCode || Names(handles) || parameters)
//! rpHash   = H(responseCode || commandCode  || parameters)
//! authHMAC = HMAC(sessionKey || authValue,
//!                 pHash || nonceNewer || nonceOlder
//!                       [|| nonceTPMdecrypt] [|| nonceTPMencrypt] || attributes)
//! ```
//!
//! with `nonceNewer/nonceOlder` = `nonceCaller/nonceTPM` for a command and the
//! reverse for the response. The bracketed nonces appear only in the *first*
//! session's command HMAC, when a different session of the same command does
//! parameter encryption (§19.6.5). The `sessionKey` is fixed at session start
//! by KDFa over the bind entity's auth value and the salt (both empty for an
//! unsalted, unbound session, giving an empty `sessionKey`).
//!
//! # Bound sessions (§19.6.10–11)
//!
//! A session started with a bind entity remembers that entity as
//! `Name XOR authValue`. When the session later authorizes an entity whose
//! `Name XOR authValue` is the same — the bind entity, with its auth value
//! unchanged — the `authValue` is *not* appended to the HMAC key (it is
//! already folded into `sessionKey`). For any other entity it is.
//!
//! # Parameter encryption (§21)
//!
//! A session started with a symmetric algorithm ([`SessionCipher`]) can set
//! [`SessionAttributes::DECRYPT`] (the caller encrypts the first command
//! parameter, which must be a `TPM2B`) and/or [`SessionAttributes::ENCRYPT`]
//! (the TPM encrypts the first response parameter). The key is derived from
//! `sessionValue = sessionKey || authValue` and both nonces. The bind-entity
//! exception above does **not** apply here: a bound session authorizing its
//! own bind entity still appends that entity's authValue to the encryption
//! key (as the reference implementation does), while a session that
//! authorizes no handle uses `sessionKey` alone. Encryption is applied before
//! `cpHash` is computed, and the response is decrypted only after its HMAC
//! (over the ciphertext) verifies. A `decrypt` request is ignored for a
//! command with no parameters (e.g. `TPM2_Unseal`), so one session can keep
//! both attributes across commands.
//!
//! # Salted sessions (§19.6.13)
//!
//! A [`SaltKey`] describes a loaded TPM key to which a random salt is
//! encrypted (ECDH + KDFe for an ECC key, RSA-OAEP for an RSA key). The salt
//! feeds the `sessionKey`, so an eavesdropper who knows no auth value still
//! cannot derive the session's HMAC or encryption keys.
//! [`SaltKey::try_from`] takes the key from a parsed [`Public`];
//! [`SaltKey::from_public_checked`] also checks it against a trusted Name.
//!
//! # Policy sessions (§19.7)
//!
//! A session started as [`SessionType::Policy`] authorizes an entity when its
//! `policyDigest`, built by the policy commands
//! ([`crate::commands::policy`]), equals the entity's `authPolicy`. Its
//! authorization HMAC (still computed and checked, ms-tpm-20-ref
//! `SessionProcess.c`) is keyed with
//!
//! * `sessionKey` alone, by default — the authValue is not needed;
//! * `sessionKey || authValue` after `TPM2_PolicyAuthValue`;
//! * nothing: after `TPM2_PolicyPassword` the authValue is sent in the
//!   clear in the HMAC field and the response carries no HMAC.
//!
//! A policy session has no bind-entity exception (binding only feeds the
//! `sessionKey`), and its parameter-encryption key appends the authorized
//! entity's authValue exactly as for an HMAC session, whatever the policy.
//! The TPM resets a policy session's policy after each successful
//! authorization, so the assertions are repeated for every use.
//! [`SessionType::Trial`] sessions only compute a digest; the host-side
//! [`crate::policy::PolicyBuilder`] computes the same digest without a TPM.
//!
//! # Commands that change the authorizing entity's auth value
//!
//! The TPM reads the authorized entity's authValue again when it builds the
//! response HMAC. For `TPM2_HierarchyChangeAuth` and `TPM2_NV_ChangeAuth`
//! that is the *new* value; for `TPM2_NV_UndefineSpaceSpecial` (the index is
//! gone) it is empty. [`Tpm`](crate::Tpm) handles both by command code.
//! `TPM2_ObjectChangeAuth` leaves the loaded object unchanged, so the old
//! value is right there.
//!
//! # Status
//!
//! Implemented and tested against a simulator: password authorization; HMAC
//! sessions (unbound, bound, salted with RSA or ECC keys); policy and trial
//! sessions (unbound, bound, salted) with PolicyPCR, PolicySecret,
//! PolicySigned, PolicyAuthValue, PolicyPassword, PolicyCommandCode,
//! PolicyOR, PolicyNV, PolicyLocality, PolicyCpHash, PolicyNameHash,
//! PolicyNvWritten, PolicyDuplicationSelect, PolicyAuthorize (with a real
//! `TPM2_VerifySignature` ticket, or a null one in a trial session),
//! PolicyTicket, PolicyCounterTimer, PolicyTemplate, PolicyAuthorizeNV,
//! PolicyPhysicalPresence, PolicyGetDigest and PolicyRestart (see
//! [`crate::commands::policy`]); up to three sessions per command,
//! including encryption/audit-only sessions; session audit digests; AES-CFB and XOR parameter encryption in
//! both directions through HMAC or policy sessions; the new-auth response
//! HMAC of the auth-changing commands. Session nonces come from the OS
//! CSPRNG under `std`, or from an RNG set with
//! [`Tpm::set_rng`](crate::Tpm::set_rng) (required without `std`).
//!
//! # Audit sessions (Part 1, §32.3; Part 3, §18.5)
//!
//! A session with [`SessionAttributes::AUDIT`] set — authorizing a handle or
//! present only for audit ([`AuthEntry::Extra`](crate::AuthEntry::Extra)) —
//! has the TPM extend a running digest after each successful command:
//!
//! ```text
//! auditDigest_new = H_authHash(auditDigest_old || cpHash || rpHash)
//! ```
//!
//! starting from a zero digest the first time the session audits a command,
//! or when the command carries [`SessionAttributes::AUDIT_RESET`]. `cpHash`
//! and `rpHash` are the ones the session's HMACs cover (over the encrypted
//! parameters, when parameter encryption is in use). [`Tpm`](crate::Tpm)
//! tracks the same digest host-side ([`Session::audit_digest`]), along with
//! the TPM's report of whether the session is still the *exclusive* audit
//! session ([`Session::audit_exclusive`]: no command ran outside it since it
//! last audited one). [`Session::check_audit_attestation`] compares both with a
//! (signature-checked) `TPM2_GetSessionAuditDigest` attestation.
//! [`SessionAttributes::AUDIT_EXCLUSIVE`] asks the TPM to fail the command
//! with `TPM_RC_EXCLUSIVE` unless the session is still exclusive. At most one
//! session per command may audit, and the TPM only audits through HMAC
//! sessions.
//!
//! `cpHash`- and `nameHash`-limited policies (PolicyCpHash, PolicyNameHash,
//! the `cpHashA` of PolicySigned / PolicySecret / PolicyTicket) get their
//! hashes from [`Command`](crate::command::Command), computed ahead of time.

use alloc::string::String;
#[cfg(test)]
use alloc::vec;
use alloc::vec::Vec;

use purecrypto::ct::ConstantTimeEq;
use purecrypto::rng::{CryptoRng, RngCore};
use purecrypto::zeroize::{Zeroize, Zeroizing};

use crate::crypto;
use crate::error::{Error, Result};
use crate::marshal::{Marshal, marshal_tpm2b};
use crate::types::attest::{Attest, Attested};
use crate::types::attributes::{ObjectAttributes, SessionAttributes};
use crate::types::constants::Alg;
use crate::types::handles::Handle;
use crate::types::structures::Public;

/// The Name of a permanent/PCR handle (one with no public area) is just the
/// 4-byte handle value. Object handles use the Name returned at load time.
pub fn permanent_name(handle: Handle) -> Vec<u8> {
    handle.raw().to_be_bytes().to_vec()
}

/// The symmetric algorithm a session uses for parameter encryption — the
/// `symmetric` (`TPMT_SYM_DEF`) argument of `TPM2_StartAuthSession` (Part 2,
/// §11.1.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SessionCipher {
    /// `TPM_ALG_NULL`: the session cannot encrypt parameters.
    Null,
    /// AES in CFB mode (Part 1, §21.3) with a `key_bits`-bit key (128 or 256).
    AesCfb {
        /// AES key size in bits.
        key_bits: u16,
    },
    /// XOR obfuscation (Part 1, §21.2) with a KDFa mask over `hash`. Cheap,
    /// but only obfuscation: prefer AES-CFB unless the TPM lacks it.
    Xor {
        /// The hash KDFa uses to generate the mask.
        hash: Alg,
    },
}

impl SessionCipher {
    /// AES-128-CFB — the cipher every TPM 2.0 implements.
    pub const fn aes128_cfb() -> Self {
        SessionCipher::AesCfb { key_bits: 128 }
    }
}

impl crate::marshal::Sealed for SessionCipher {}

impl Marshal for SessionCipher {
    fn marshal(&self, out: &mut Vec<u8>) {
        match *self {
            SessionCipher::Null => Alg::NULL.marshal(out),
            SessionCipher::AesCfb { key_bits } => {
                Alg::AES.marshal(out);
                key_bits.marshal(out);
                Alg::CFB.marshal(out);
            }
            SessionCipher::Xor { hash } => {
                // TPMU_SYM_KEY_BITS.xor is the hash; TPMU_SYM_MODE is empty.
                Alg::XOR.marshal(out);
                hash.marshal(out);
            }
        }
    }
}

/// The kind of session `TPM2_StartAuthSession` creates (`TPM_SE`, Part 2,
/// §6.11).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SessionType {
    /// `TPM_SE_HMAC`: authorizes by an HMAC keyed with the entity's auth
    /// value (Part 1, §19.6).
    Hmac,
    /// `TPM_SE_POLICY`: authorizes when the session's `policyDigest`, built
    /// by policy commands, matches the entity's `authPolicy` (Part 1,
    /// §19.7).
    Policy,
    /// `TPM_SE_TRIAL`: a policy session that only computes a `policyDigest`
    /// (the policy assertions are not checked) and cannot authorize
    /// anything. Read the result with
    /// [`Tpm::policy_get_digest`](crate::Tpm::policy_get_digest).
    Trial,
}

impl SessionType {
    /// The `TPM_SE` value sent in `TPM2_StartAuthSession`.
    pub const fn raw(self) -> u8 {
        match self {
            SessionType::Hmac => 0x00,
            SessionType::Policy => 0x01,
            SessionType::Trial => 0x03,
        }
    }

    /// Whether this is a policy (or trial policy) session.
    pub const fn is_policy(self) -> bool {
        matches!(self, SessionType::Policy | SessionType::Trial)
    }
}

/// Which auth-value proof a policy session's policy has asked for, mirroring
/// the TPM's `isAuthValueNeeded` / `isPasswordNeeded` session flags (Part 1,
/// §19.7.11–12).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PolicyAuth {
    /// Neither `TPM2_PolicyAuthValue` nor `TPM2_PolicyPassword` has run: the
    /// authorization HMAC is keyed with the `sessionKey` alone.
    None,
    /// After `TPM2_PolicyAuthValue`: the HMAC key includes the authValue.
    AuthValue,
    /// After `TPM2_PolicyPassword`: the authValue goes in the clear in the
    /// HMAC field, and the response carries no HMAC.
    Password,
}

/// The public part of a loaded TPM key used to **salt** a session (the
/// `tpmKey` of `TPM2_StartAuthSession`, Part 1, §19.6.13).
///
/// The fields mirror the key's `TPMT_PUBLIC`: its `nameAlg` (which sizes the
/// salt and drives KDFe / OAEP), and its public point or modulus.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SaltKey {
    /// An ECC key (`TPM_ALG_ECC` with the `decrypt` attribute). The salt is
    /// shared by one-pass ECDH (Part 1 Annex C.6.1). Supported curves: NIST
    /// P-256, P-384, P-521 and SM2-P256.
    Ecc {
        /// `TPM_ECC_CURVE` (see
        /// [`ecc_curve`](crate::types::structures::ecc_curve)).
        curve: u16,
        /// The key's public point x-coordinate (`unique.ecc.x`), big-endian.
        x: Vec<u8>,
        /// The key's public point y-coordinate (`unique.ecc.y`), big-endian.
        y: Vec<u8>,
        /// The key's `nameAlg`.
        name_alg: Alg,
    },
    /// An RSA key (`TPM_ALG_RSA` with the `decrypt` attribute). The salt is
    /// RSA-OAEP encrypted with label `"SECRET\0"` (Part 1 Annex B.10.3).
    Rsa {
        /// The modulus (`unique.rsa`), big-endian.
        modulus: Vec<u8>,
        /// The public exponent (`parameters.rsaDetail.exponent`); `0` means
        /// the default 65537.
        exponent: u32,
        /// The key's `nameAlg`.
        name_alg: Alg,
    },
}

impl TryFrom<&Public> for SaltKey {
    type Error = Error;

    /// Takes the salt key from a parsed public area, typically
    /// [`ReadPublicResult::public_area`] or
    /// [`CreatePrimaryResult::public_area`]:
    ///
    /// ```no_run
    /// # use purecrypto::rng::{CryptoRng, RngCore};
    /// # fn f<T: purecrypto_tpm::transport::Transport>(tpm: &mut purecrypto_tpm::Tpm<T>,
    /// #      srk: purecrypto_tpm::types::handles::Handle,
    /// #      rng: &mut (impl RngCore + CryptoRng)) -> purecrypto_tpm::Result<()> {
    /// use purecrypto_tpm::session::{SaltKey, SessionOptions};
    /// use purecrypto_tpm::types::constants::Alg;
    ///
    /// let rp = tpm.read_public(srk)?;
    /// let key = SaltKey::try_from(&rp.public_area()?)?;
    /// // `start_session` (std) does the same with the OS CSPRNG.
    /// let s = tpm.start_session_with_rng(
    ///     &SessionOptions::new(Alg::SHA256).salted(srk, rp.name.as_slice(), &key),
    ///     rng,
    /// )?;
    /// # let _ = s; Ok(()) }
    /// ```
    ///
    /// Fails with [`Error::Usage`] unless the object is an RSA or ECC key
    /// with the `decrypt` attribute and a populated `unique` field.
    ///
    /// This does not prove that the public area belongs to the TPM object
    /// you will name as `tpmKey`: see [`SaltKey::from_public_checked`].
    ///
    /// [`ReadPublicResult::public_area`]: crate::commands::ReadPublicResult::public_area
    /// [`CreatePrimaryResult::public_area`]: crate::commands::CreatePrimaryResult::public_area
    fn try_from(public: &Public) -> Result<Self> {
        if !public.attributes.contains(ObjectAttributes::DECRYPT) {
            return Err(Error::Usage("a salt key needs the `decrypt` attribute"));
        }
        if let Some(k) = public.ecc_public_key() {
            if k.x.is_empty() || k.y.is_empty() {
                return Err(Error::Usage("salt key has no public point"));
            }
            return Ok(SaltKey::Ecc {
                curve: k.curve,
                x: k.x.to_vec(),
                y: k.y.to_vec(),
                name_alg: public.name_alg,
            });
        }
        if let Some(k) = public.rsa_public_key() {
            if k.modulus.is_empty() {
                return Err(Error::Usage("salt key has no modulus"));
            }
            return Ok(SaltKey::Rsa {
                modulus: k.modulus.to_vec(),
                exponent: k.exponent,
                name_alg: public.name_alg,
            });
        }
        Err(Error::Usage("a salt key must be an RSA or ECC key"))
    }
}

impl SaltKey {
    /// Like [`SaltKey::try_from`], but first checks that `public` hashes to
    /// `name` (Part 1, §16), the Name you will pass as the salt key's Name.
    ///
    /// # Why the Name matters
    ///
    /// `TPM2_StartAuthSession` itself never checks that the public key used
    /// to encrypt the salt belongs to `tpmKey`: the Name only enters that
    /// command's (unauthorized) `cpHash`. If the key does not match, the TPM
    /// derives a different salt and the session's first HMAC fails, so a
    /// mismatch fails closed. The danger is an attacker on the bus who
    /// answers `TPM2_ReadPublic` with *their* key: the salt is then
    /// encrypted to them. Compare against a Name you already trust (one
    /// pinned at provisioning, or computed from a certified public key) to
    /// rule that out; comparing with the Name returned by the same
    /// unauthenticated `ReadPublic` only checks consistency.
    pub fn from_public_checked(public: &Public, name: &[u8]) -> Result<Self> {
        let computed = public.name()?;
        if computed.as_slice() != name {
            return Err(Error::Usage(
                "salt key public area does not match the given Name",
            ));
        }
        SaltKey::try_from(public)
    }
}

/// A freshly generated session salt and its encryption to a [`SaltKey`].
pub(crate) struct EncryptedSalt {
    /// The plaintext salt (wiped on drop).
    pub(crate) salt: Zeroizing<Vec<u8>>,
    /// The `TPM2B_ENCRYPTED_SECRET` payload (without its size prefix): a
    /// marshalled `TPMS_ECC_POINT` for ECC, the OAEP ciphertext for RSA.
    pub(crate) encrypted: Vec<u8>,
}

impl SaltKey {
    /// The key's `nameAlg`.
    pub fn name_alg(&self) -> Alg {
        match self {
            SaltKey::Ecc { name_alg, .. } | SaltKey::Rsa { name_alg, .. } => *name_alg,
        }
    }

    /// Generates a salt and encrypts it to this key (Part 1 Annex B.10.3 /
    /// C.6.1).
    ///
    /// * **ECC:** an ephemeral key `(d_e, Q_e)` is drawn on the key's curve,
    ///   `Z = x(d_e · Q_key)`, and
    ///   `salt = KDFe(nameAlg, Z, "SECRET", Q_e.x, Q_key.x, digestBits)`;
    ///   the encrypted form is `Q_e` as a `TPMS_ECC_POINT`.
    /// * **RSA:** `salt` is `digestSize(nameAlg)` random bytes, encrypted with
    ///   RSAES-OAEP(nameAlg) under label `"SECRET\0"`.
    pub(crate) fn encrypt_salt<R: RngCore + CryptoRng>(
        &self,
        rng: &mut R,
    ) -> Result<EncryptedSalt> {
        let name_alg = self.name_alg();
        let n = crypto::digest_size(name_alg)?;
        match self {
            SaltKey::Ecc { curve, x, y, .. } => {
                let ecdh = crypto::ecdh_ephemeral(*curve, x, y, rng)?;
                let salt = Zeroizing::new(crypto::kdfe(
                    name_alg,
                    &ecdh.z,
                    b"SECRET",
                    &ecdh.qx,
                    x,
                    (n * 8) as u32,
                )?);
                let mut encrypted = Vec::with_capacity(4 + ecdh.qx.len() + ecdh.qy.len());
                marshal_tpm2b(&ecdh.qx, &mut encrypted)?;
                marshal_tpm2b(&ecdh.qy, &mut encrypted)?;
                Ok(EncryptedSalt { salt, encrypted })
            }
            SaltKey::Rsa {
                modulus, exponent, ..
            } => {
                let mut salt = Zeroizing::new(alloc::vec![0u8; n]);
                rng.fill_bytes(&mut salt);
                let encrypted = crypto::rsa_oaep_encrypt(
                    name_alg,
                    modulus,
                    *exponent,
                    &salt,
                    b"SECRET\0",
                    rng,
                )?;
                Ok(EncryptedSalt { salt, encrypted })
            }
        }
    }
}

/// The `tpmKey` of a salted session: a loaded key's handle, its Name and its
/// public key material.
#[derive(Clone, Copy, Debug)]
pub(crate) struct SaltParams<'a> {
    /// The loaded key's handle.
    pub(crate) handle: Handle,
    /// The key's Name (as returned by `CreatePrimary` / `Load`).
    pub(crate) name: &'a [u8],
    /// The key's public part, to encrypt the salt to.
    pub(crate) key: &'a SaltKey,
}

/// The `bind` entity of a bound session: its handle, Name and auth value.
#[derive(Clone, Copy)]
pub(crate) struct BindParams<'a> {
    /// The bind entity's handle (an object, NV index or hierarchy).
    pub(crate) handle: Handle,
    /// Its Name ([`permanent_name`] for a hierarchy).
    pub(crate) name: &'a [u8],
    /// Its auth value.
    pub(crate) auth: &'a [u8],
}

impl core::fmt::Debug for BindParams<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BindParams")
            .field("handle", &self.handle)
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

/// How to start a session with
/// [`Tpm::start_typed_session`](crate::Tpm::start_typed_session) (Part 3,
/// `TPM2_StartAuthSession`).
///
/// ```
/// use purecrypto_tpm::session::{SessionCipher, SessionOptions};
/// use purecrypto_tpm::types::attributes::SessionAttributes;
/// use purecrypto_tpm::types::constants::Alg;
///
/// // An unsalted, unbound session that encrypts both directions.
/// let opts = SessionOptions::new(Alg::SHA256)
///     .cipher(SessionCipher::aes128_cfb())
///     .attributes(SessionAttributes::continue_session()
///         .with(SessionAttributes::DECRYPT | SessionAttributes::ENCRYPT));
/// # let _ = opts;
/// ```
#[derive(Clone, Copy, Debug)]
pub struct SessionOptions<'a> {
    /// The session hash (`authHash`).
    pub(crate) hash_alg: Alg,
    /// The parameter-encryption algorithm (`symmetric`).
    pub(crate) cipher: SessionCipher,
    /// The attributes the returned [`Session`] starts with.
    pub(crate) attributes: SessionAttributes,
    /// The salting key, if the session is salted.
    pub(crate) salt: Option<SaltParams<'a>>,
    /// The bind entity, if the session is bound.
    pub(crate) bind: Option<BindParams<'a>>,
}

impl<'a> SessionOptions<'a> {
    /// An unsalted, unbound session over `hash_alg` with no cipher, carrying
    /// `continueSession`.
    pub fn new(hash_alg: Alg) -> Self {
        SessionOptions {
            hash_alg,
            cipher: SessionCipher::Null,
            attributes: SessionAttributes::continue_session(),
            salt: None,
            bind: None,
        }
    }

    /// Sets the parameter-encryption algorithm.
    pub fn cipher(mut self, cipher: SessionCipher) -> Self {
        self.cipher = cipher;
        self
    }

    /// Sets the session's initial attributes.
    pub fn attributes(mut self, attributes: SessionAttributes) -> Self {
        self.attributes = attributes;
        self
    }

    /// Salts the session with loaded key `handle` (Name `name`, public part
    /// `key`).
    pub fn salted(mut self, handle: Handle, name: &'a [u8], key: &'a SaltKey) -> Self {
        self.salt = Some(SaltParams { handle, name, key });
        self
    }

    /// Binds the session to entity `handle` (Name `name`, auth value `auth`).
    pub fn bound(mut self, handle: Handle, name: &'a [u8], auth: &'a [u8]) -> Self {
        self.bind = Some(BindParams { handle, name, auth });
        self
    }
}

/// One established authorization session.
///
/// Hold onto it across commands (with [`SessionAttributes::CONTINUE_SESSION`])
/// to reuse the rolling-nonce chain; the TPM flushes a session without that
/// attribute after one successful use, after which [`is_active`] turns false
/// and the session can no longer be used. Release a live session with
/// [`Tpm::flush_session`](crate::Tpm::flush_session).
///
/// The `sessionKey` is wiped when the `Session` is dropped.
///
/// [`is_active`]: Session::is_active
pub struct Session {
    /// The session handle returned by `TPM2_StartAuthSession`.
    pub(crate) handle: Handle,
    /// The session's hash algorithm (`authHash`).
    pub(crate) hash_alg: Alg,
    /// The session's attribute bits applied to each command. Set
    /// [`SessionAttributes::DECRYPT`] / [`SessionAttributes::ENCRYPT`] here to
    /// request parameter encryption (the session needs a non-null
    /// [`SessionCipher`]); clear `continueSession` to have the TPM end the
    /// session after its next use.
    pub(crate) attributes: SessionAttributes,
    /// The parameter-encryption algorithm fixed at session start.
    cipher: SessionCipher,
    /// KDFa-derived session key (empty for an unsalted, unbound session).
    session_key: Vec<u8>,
    /// Latest `nonceTPM` (seeded from `StartAuthSession`, updated each reply).
    nonce_tpm: Vec<u8>,
    /// `nonceCaller` sent with the most recent command, kept to verify the
    /// matching response HMAC.
    nonce_caller: Vec<u8>,
    /// The bind entity as the TPM records it — `Name XOR authValue` (Part 1,
    /// §19.6.10) — or empty if the session is unbound.
    bound_entity: Vec<u8>,
    /// `false` once the TPM has flushed the session (a successful command
    /// without `continueSession`) or it was flushed explicitly.
    active: bool,
    /// HMAC, policy or trial.
    session_type: SessionType,
    /// For a policy session: whether the policy so far has asked for the
    /// authValue (HMAC-keyed) or a password (cleartext).
    policy_auth: PolicyAuth,
    /// The host-tracked session audit digest; empty until the session first
    /// audits a command.
    audit_digest: Vec<u8>,
    /// The `auditExclusive` attribute of the last audited command's response.
    audit_exclusive: bool,
}

impl Drop for Session {
    fn drop(&mut self) {
        self.session_key.zeroize();
        self.bound_entity.zeroize();
    }
}

impl core::fmt::Debug for Session {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // Deliberately omits the session key and bind entity.
        f.debug_struct("Session")
            .field("handle", &self.handle)
            .field("hash_alg", &self.hash_alg)
            .field("attributes", &self.attributes)
            .field("session_type", &self.session_type)
            .field("cipher", &self.cipher)
            .field("bound", &!self.bound_entity.is_empty())
            .field("active", &self.active)
            .field("audit_digest", &self.audit_digest)
            .field("audit_exclusive", &self.audit_exclusive)
            .finish_non_exhaustive()
    }
}

/// A command authorization-area entry to be marshalled into a request.
pub(crate) struct AuthCommand {
    /// The authorizing session (or `TPM_RS_PW`).
    pub(crate) session_handle: Handle,
    /// `nonceCaller` (empty for a password authorization).
    pub(crate) nonce_caller: Vec<u8>,
    /// Session attributes for this command.
    pub(crate) attributes: SessionAttributes,
    /// The HMAC (or, for a password authorization, the auth value).
    pub(crate) hmac: Vec<u8>,
}

impl AuthCommand {
    /// Appends this entry as a `TPMS_AUTH_COMMAND` (Part 2, §10.13.2).
    pub(crate) fn marshal_into(&self, out: &mut Vec<u8>) -> Result<()> {
        self.session_handle.marshal(out);
        marshal_tpm2b(&self.nonce_caller, out)?;
        self.attributes.marshal(out);
        marshal_tpm2b(&self.hmac, out)
    }
}

/// A response authorization-area entry parsed from a reply.
pub(crate) struct AuthResponse {
    /// The fresh `nonceTPM`.
    pub(crate) nonce_tpm: Vec<u8>,
    /// Session attributes echoed by the TPM.
    pub(crate) attributes: SessionAttributes,
    /// The response HMAC (empty for a password authorization).
    pub(crate) hmac: Vec<u8>,
}

/// TPM-stored auth values have trailing zero octets removed (Part 1, §19.6.4
/// / Part 3, `TPM2_Create`), so the HMAC key and bind-entity computations use
/// the stripped form.
fn strip_trailing_zeros(auth: &[u8]) -> &[u8] {
    let end = auth.iter().rposition(|&b| b != 0).map_or(0, |i| i + 1);
    &auth[..end]
}

/// `Name XOR authValue` over the first `min(len)` octets, Name-sized — the
/// TPM's bind-entity fingerprint (ms-tpm-20-ref `ComputeBoundEntity`).
fn bound_entity(name: &[u8], auth: &[u8]) -> Vec<u8> {
    let auth = strip_trailing_zeros(auth);
    let mut e = name.to_vec();
    for (b, a) in e.iter_mut().zip(auth.iter()) {
        *b ^= *a;
    }
    e
}

impl Session {
    /// Builds a session handle from the pieces `TPM2_StartAuthSession` returns,
    /// deriving the `sessionKey` by KDFa over `bind_auth || salt` (Part 1,
    /// §19.6.8).
    ///
    /// * `bind_auth` — the bind entity's auth value, or empty if unbound.
    /// * `bind_name` — the bind entity's Name, or empty if unbound.
    /// * `salt` — the (decrypted) salt, or empty if unsalted.
    ///
    /// With everything empty this yields an unsalted, unbound session whose
    /// `sessionKey` is empty (authorization still benefits from rolling
    /// nonces and `cpHash` binding). The session starts with no
    /// parameter-encryption cipher; see [`with_cipher`](Self::with_cipher).
    #[allow(clippy::too_many_arguments)] // mirrors StartAuthSession's own inputs
    pub(crate) fn new(
        handle: Handle,
        hash_alg: Alg,
        nonce_tpm: Vec<u8>,
        nonce_caller: Vec<u8>,
        attributes: SessionAttributes,
        bind_auth: &[u8],
        bind_name: &[u8],
        salt: &[u8],
    ) -> Result<Self> {
        let bits = (crypto::digest_size(hash_alg)? * 8) as u32;
        let bind_auth_s = strip_trailing_zeros(bind_auth);
        let session_key = if bind_auth_s.is_empty() && salt.is_empty() {
            Vec::new()
        } else {
            let mut key_in = Zeroizing::new(Vec::with_capacity(bind_auth_s.len() + salt.len()));
            key_in.extend_from_slice(bind_auth_s);
            key_in.extend_from_slice(salt);
            crypto::kdfa(hash_alg, &key_in, b"ATH", &nonce_tpm, &nonce_caller, bits)?
        };
        let bound_entity = if bind_name.is_empty() {
            Vec::new()
        } else {
            bound_entity(bind_name, bind_auth)
        };
        Ok(Session {
            handle,
            hash_alg,
            attributes,
            cipher: SessionCipher::Null,
            session_key,
            nonce_tpm,
            nonce_caller,
            bound_entity,
            active: true,
            session_type: SessionType::Hmac,
            policy_auth: PolicyAuth::None,
            audit_digest: Vec::new(),
            audit_exclusive: false,
        })
    }

    /// Records the session type the session was started with (it must match
    /// the `sessionType` the TPM saw). [`Session::new`] assumes
    /// [`SessionType::Hmac`].
    ///
    /// A policy session started with a bind entity keeps the bind auth in
    /// its `sessionKey`, but the bind-entity HMAC exception of an HMAC
    /// session does not apply to it (the TPM clears `isBound` for policy
    /// sessions; ms-tpm-20-ref `SessionProcess.c`), so the bind fingerprint
    /// is dropped here.
    pub(crate) fn with_type(mut self, session_type: SessionType) -> Self {
        self.session_type = session_type;
        if session_type.is_policy() {
            self.bound_entity.zeroize();
            self.bound_entity = Vec::new();
        }
        self
    }

    /// The session handle returned by `TPM2_StartAuthSession`.
    pub fn handle(&self) -> Handle {
        self.handle
    }

    /// The session's hash algorithm (`authHash`).
    pub fn hash_alg(&self) -> Alg {
        self.hash_alg
    }

    /// The session's attribute bits applied to each command.
    pub fn attributes(&self) -> SessionAttributes {
        self.attributes
    }

    /// Sets the attribute bits applied to each following command. Set
    /// [`SessionAttributes::DECRYPT`] / [`SessionAttributes::ENCRYPT`] to
    /// request parameter encryption (the session needs a non-null
    /// [`SessionCipher`]); clear `continueSession` to have the TPM end the
    /// session after its next use.
    pub fn set_attributes(&mut self, attributes: SessionAttributes) {
        self.attributes = attributes;
    }

    /// The session type.
    pub fn session_type(&self) -> SessionType {
        self.session_type
    }

    /// Whether this is a policy or trial session.
    pub fn is_policy(&self) -> bool {
        self.session_type.is_policy()
    }

    /// Whether this policy session's policy so far includes
    /// `TPM2_PolicyAuthValue` (so authorizations are HMACs keyed with the
    /// authValue).
    pub fn policy_auth_value_needed(&self) -> bool {
        self.policy_auth == PolicyAuth::AuthValue
    }

    /// Whether this policy session's policy so far includes
    /// `TPM2_PolicyPassword` (so the authValue is sent in the clear).
    pub fn policy_password_needed(&self) -> bool {
        self.policy_auth == PolicyAuth::Password
    }

    /// Records that a `TPM2_PolicyAuthValue` / `TPM2_PolicyPassword` was
    /// accepted (each clears the other's flag, as the TPM does).
    pub(crate) fn set_policy_auth(&mut self, auth: PolicyAuth) {
        self.policy_auth = auth;
    }

    /// Whether this session, authorizing an entity (`Some((authValue,
    /// Name))`) or none (`None`), puts the authValue into the HMAC key — the
    /// TPM's `includeAuth` (ms-tpm-20-ref `SessionProcess.c`): for an HMAC
    /// session unless the entity is the bind entity (Part 1, §19.6.11); for a
    /// policy session only after `TPM2_PolicyAuthValue` or
    /// `TPM2_PolicyPassword` (Part 1, §19.7.11–12).
    pub(crate) fn include_auth(&self, auth: Option<(&[u8], &[u8])>) -> bool {
        let Some((auth_value, name)) = auth else {
            return false;
        };
        if self.is_policy() {
            return self.policy_auth != PolicyAuth::None;
        }
        let is_bind_entity = self.is_bound() && {
            let e = bound_entity(name, auth_value);
            e.len() == self.bound_entity.len() && bool::from(e.ct_eq(&self.bound_entity))
        };
        !is_bind_entity
    }

    /// `sessionKey`, followed by `auth_value` (trailing zeros stripped) if
    /// `include` is set.
    pub(crate) fn hmac_key_with(&self, include: bool, auth_value: &[u8]) -> Zeroizing<Vec<u8>> {
        let mut k = Zeroizing::new(self.session_key.clone());
        if include {
            k.extend_from_slice(strip_trailing_zeros(auth_value));
        }
        k
    }

    /// Records the parameter-encryption algorithm the session was started
    /// with (it must match the `symmetric` argument the TPM saw).
    pub(crate) fn with_cipher(mut self, cipher: SessionCipher) -> Self {
        self.cipher = cipher;
        self
    }

    /// The parameter-encryption algorithm fixed at session start.
    pub fn cipher(&self) -> SessionCipher {
        self.cipher
    }

    /// Whether the session is bound to an entity.
    pub fn is_bound(&self) -> bool {
        !self.bound_entity.is_empty()
    }

    /// Whether the session is still loaded in the TPM, as far as this side
    /// knows: `false` after a successful command sent without
    /// `continueSession`, or after [`Tpm::flush_session`](crate::Tpm::flush_session).
    pub fn is_active(&self) -> bool {
        self.active
    }

    /// Marks the session as no longer loaded.
    pub(crate) fn deactivate(&mut self) {
        self.active = false;
    }

    /// The current `nonceTPM` (the TPM's most recent nonce).
    pub fn nonce_tpm(&self) -> &[u8] {
        &self.nonce_tpm
    }

    /// The HMAC key used when this session authorizes an entity with auth
    /// value `auth_value` and Name `name` — `sessionKey || authValue`,
    /// dropping `authValue` when that entity is the session's bind entity
    /// (Part 1, §19.6.11). `None` means the session authorizes no handle (an
    /// audit/encryption-only session): the key is `sessionKey`.
    ///
    /// For a policy session the authValue is appended only after
    /// `TPM2_PolicyAuthValue` / `TPM2_PolicyPassword`; see
    /// [`include_auth`](Self::include_auth).
    #[cfg(test)]
    pub(crate) fn hmac_key(&self, auth: Option<(&[u8], &[u8])>) -> Zeroizing<Vec<u8>> {
        let include = self.include_auth(auth);
        self.hmac_key_with(include, auth.map_or(&[][..], |(a, _)| a))
    }

    /// The parameter-encryption `sessionValue` (Part 1, §21.1) when this
    /// session authorizes an entity with auth value `auth_value` (`None` for
    /// a session that authorizes no handle): `sessionKey || authValue`.
    ///
    /// Unlike [`hmac_key`](Self::hmac_key) there is **no** bind-entity
    /// exception: the reference implementation (`SessionProcess.c`, the
    /// `extraKey` passed to `CryptParameterDecryption` /
    /// `CryptParameterEncryption`) always appends the authorized entity's
    /// authValue, bound or not — and so does a policy session, whether or
    /// not its policy includes `TPM2_PolicyAuthValue`.
    pub(crate) fn encryption_key(&self, auth_value: Option<&[u8]>) -> Zeroizing<Vec<u8>> {
        let mut k = Zeroizing::new(self.session_key.clone());
        if let Some(a) = auth_value {
            k.extend_from_slice(strip_trailing_zeros(a));
        }
        k
    }

    /// Records the `nonceCaller` for the command about to be sent.
    pub(crate) fn set_nonce_caller(&mut self, nonce_caller: Vec<u8>) {
        self.nonce_caller = nonce_caller;
    }

    /// The command HMAC (Part 1, §19.6.5) under `key`, with the optional
    /// `nonceTPMdecrypt` / `nonceTPMencrypt` of *other* sessions in `extra`,
    /// sending `attributes` (the session's attributes as adjusted for this
    /// command).
    pub(crate) fn command_hmac(
        &self,
        key: &[u8],
        cp_hash: &[u8],
        extra: &[&[u8]],
        attributes: SessionAttributes,
    ) -> Result<AuthCommand> {
        let mut parts: Vec<&[u8]> = Vec::with_capacity(6);
        parts.push(cp_hash);
        parts.push(&self.nonce_caller);
        parts.push(&self.nonce_tpm);
        parts.extend_from_slice(extra);
        let attrs = [attributes.0];
        parts.push(&attrs);
        let hmac = crypto::hmac_parts(self.hash_alg, key, &parts)?;
        Ok(AuthCommand {
            session_handle: self.handle,
            nonce_caller: self.nonce_caller.clone(),
            attributes,
            hmac,
        })
    }

    /// The command authorization entry of a policy session whose policy
    /// includes `TPM2_PolicyPassword`: the authValue in the clear in the
    /// HMAC field (Part 1, §19.7.12), with this session's handle and nonce.
    pub(crate) fn password_entry(
        &self,
        auth_value: &[u8],
        attributes: SessionAttributes,
    ) -> AuthCommand {
        AuthCommand {
            session_handle: self.handle,
            nonce_caller: self.nonce_caller.clone(),
            attributes,
            hmac: auth_value.to_vec(),
        }
    }

    /// Checks a response HMAC (Part 1, §19.6.5) under `key` in constant time,
    /// without absorbing the new nonce.
    pub(crate) fn check_response(
        &self,
        key: &[u8],
        rp_hash: &[u8],
        resp: &AuthResponse,
    ) -> Result<()> {
        if self.policy_password_needed() {
            // After TPM2_PolicyPassword the response HMAC is empty (Part 1,
            // §19.7.12; ms-tpm-20-ref `BuildSingleResponseAuth`): there is
            // nothing to verify.
            if !resp.hmac.is_empty() {
                return Err(Error::Protocol(alloc::string::String::from(
                    "unexpected response HMAC for a PolicyPassword session",
                )));
            }
            return Ok(());
        }
        let expected = crypto::hmac_parts(
            self.hash_alg,
            key,
            &[
                rp_hash,
                &resp.nonce_tpm,
                &self.nonce_caller,
                &[resp.attributes.0],
            ],
        )?;
        if expected.len() != resp.hmac.len() || !bool::from(expected.ct_eq(&resp.hmac)) {
            return Err(Error::Protocol(alloc::string::String::from(
                "response HMAC verification failed",
            )));
        }
        Ok(())
    }

    /// Absorbs a verified response: takes the new `nonceTPM` and notes
    /// whether the TPM kept the session loaded.
    ///
    /// A policy session's policy data (`policyDigest` and the
    /// authValue/password flags) is reset by the TPM after each successful
    /// authorization it took part in (Part 1, §19.7.1; ms-tpm-20-ref
    /// `UpdateInternalSession`), so the local flags are cleared too.
    pub(crate) fn absorb_response(&mut self, resp: &AuthResponse) {
        self.nonce_tpm = resp.nonce_tpm.clone();
        if self.is_policy() {
            self.policy_auth = PolicyAuth::None;
        }
        if !resp
            .attributes
            .contains(SessionAttributes::CONTINUE_SESSION)
        {
            self.active = false;
        }
    }

    /// Produces the command authorization entry for a command whose `cpHash`
    /// is given, authorizing object `object_name` with `auth_value`.
    ///
    /// `nonce_caller` must be supplied by the caller; it is recorded for response verification. This is the
    /// single-session building block; [`Tpm`](crate::Tpm) commands use it
    /// internally and also handle multi-session nonce rules and parameter
    /// encryption.
    #[cfg(test)]
    pub(crate) fn command_auth(
        &mut self,
        cp_hash: &[u8],
        auth_value: &[u8],
        object_name: &[u8],
        nonce_caller: Vec<u8>,
    ) -> Result<AuthCommand> {
        self.set_nonce_caller(nonce_caller);
        if self.policy_password_needed() {
            return Ok(self.password_entry(auth_value, self.attributes));
        }
        let key = self.hmac_key(Some((auth_value, object_name)));
        self.command_hmac(&key, cp_hash, &[], self.attributes)
    }

    /// Verifies a response authorization entry against `rp_hash` and absorbs
    /// the new `nonceTPM`. Returns [`Error::Protocol`] on HMAC mismatch.
    #[cfg(test)]
    pub(crate) fn verify_response(
        &mut self,
        rp_hash: &[u8],
        auth_value: &[u8],
        object_name: &[u8],
        resp: &AuthResponse,
    ) -> Result<()> {
        let key = self.hmac_key(Some((auth_value, object_name)));
        self.check_response(&key, rp_hash, resp)?;
        self.absorb_response(resp);
        Ok(())
    }

    /// Derives the parameter-encryption transform for one direction and
    /// applies it to `data` in place (Part 1, §21.2–21.3). For a command
    /// (`command == true`) `nonceNewer = nonceCaller`, `nonceOlder =
    /// nonceTPM`; for a response, the reverse (using the response's new
    /// `nonceTPM`, which must already be absorbed).
    pub(crate) fn crypt_param(
        &self,
        session_value: &[u8],
        data: &mut [u8],
        command: bool,
    ) -> Result<()> {
        let (newer, older) = if command {
            (&self.nonce_caller, &self.nonce_tpm)
        } else {
            (&self.nonce_tpm, &self.nonce_caller)
        };
        match self.cipher {
            SessionCipher::Null => Err(Error::Usage(
                "parameter encryption requested on a session started without a cipher",
            )),
            SessionCipher::AesCfb { key_bits } => {
                if key_bits != 128 && key_bits != 256 {
                    return Err(Error::Usage("unsupported AES key size for CFB"));
                }
                let kb = key_bits as usize / 8;
                let bits = key_bits as u32 + 128;
                let mut kiv = Zeroizing::new(crypto::kdfa(
                    self.hash_alg,
                    session_value,
                    b"CFB",
                    newer,
                    older,
                    bits,
                )?);
                let (key, iv) = kiv.split_at_mut(kb);
                let iv: &[u8; 16] = (&*iv).try_into().expect("128-bit IV");
                // Command parameters are encrypted by us; response parameters
                // were encrypted by the TPM.
                crypto::aes_cfb(key, iv, data, command)
            }
            SessionCipher::Xor { hash } => {
                crypto::xor_obfuscate(hash, session_value, newer, older, data)
            }
        }
    }

    /// The session audit digest as tracked on this side, or `None` if the
    /// session has not audited a command yet (Part 1, §32.3).
    ///
    /// Each successful command sent with [`SessionAttributes::AUDIT`] extends
    /// it as `H(digest || cpHash || rpHash)` with the session's hash
    /// algorithm, after resetting it to zeros on first use or when the command
    /// also had [`SessionAttributes::AUDIT_RESET`] — exactly as the TPM does
    /// (ms-tpm-20-ref `SessionProcess.c`, `UpdateAuditSessionStatus` and
    /// `Audit`). Commands sent outside [`Tpm`](crate::Tpm) (or failed ones,
    /// which the TPM does not audit) leave it unchanged.
    pub fn audit_digest(&self) -> Option<&[u8]> {
        (!self.audit_digest.is_empty()).then_some(self.audit_digest.as_slice())
    }

    /// Whether the TPM reported this session as the exclusive audit session
    /// (the `auditExclusive` attribute of the last audited command's
    /// response): no command has run outside it since it started auditing.
    /// `false` if the session has not audited anything.
    pub fn audit_exclusive(&self) -> bool {
        self.audit_exclusive
    }

    /// Extends the host-side audit digest with one audited command
    /// (`reset`: the command carried `auditReset`; `exclusive`: the
    /// response's `auditExclusive` attribute).
    pub(crate) fn record_audit(
        &mut self,
        reset: bool,
        cp_hash: &[u8],
        rp_hash: &[u8],
        exclusive: bool,
    ) -> Result<()> {
        let n = crypto::digest_size(self.hash_alg)?;
        if reset || self.audit_digest.len() != n {
            self.audit_digest.clear();
            self.audit_digest.resize(n, 0);
        }
        self.audit_digest =
            crypto::hash_parts(self.hash_alg, &[&self.audit_digest, cp_hash, rp_hash])?;
        self.audit_exclusive = exclusive;
        Ok(())
    }

    /// Checks a `TPM2_GetSessionAuditDigest` attestation (Part 3, §18.5)
    /// against this session's host-tracked audit state: it must be a
    /// `TPM_ST_ATTEST_SESSION_AUDIT` whose `sessionDigest` equals
    /// [`audit_digest`](Self::audit_digest) (compared in constant time) and
    /// whose `exclusiveSession` equals
    /// [`audit_exclusive`](Self::audit_exclusive).
    ///
    /// This does **not** check the signature or nonce: verify those first,
    /// e.g. with [`crate::verify::verify_attestation`], and pass the parsed
    /// result here. Returns [`Error::Protocol`] on any mismatch.
    pub fn check_audit_attestation(&self, attest: &Attest) -> Result<()> {
        let Attested::SessionAudit(info) = &attest.attested else {
            return Err(Error::Protocol(String::from(
                "not a session-audit attestation",
            )));
        };
        let got = info.session_digest.as_slice();
        if got.len() != self.audit_digest.len() || !bool::from(got.ct_eq(&self.audit_digest)) {
            return Err(Error::Protocol(String::from(
                "session audit digest differs from the host-tracked value",
            )));
        }
        if info.exclusive_session != self.audit_exclusive {
            return Err(Error::Protocol(String::from(
                "session audit exclusivity differs from the host-tracked value",
            )));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn permanent_name_is_handle_bytes() {
        let h = Handle(0x4000_0001);
        assert_eq!(permanent_name(h), [0x40, 0x00, 0x00, 0x01]);
    }

    #[test]
    fn unbound_unsalted_session_has_empty_key() {
        let s = Session::new(
            Handle(0x0200_0000),
            Alg::SHA256,
            vec![0u8; 32],
            vec![0u8; 32],
            SessionAttributes::continue_session(),
            b"",
            b"",
            b"",
        )
        .unwrap();
        assert!(s.session_key.is_empty());
        assert!(!s.is_bound());
    }

    #[test]
    fn command_and_response_hmac_round_trip() {
        // A self-consistency check: a "TPM" that holds the same key would
        // produce the rpHash HMAC we verify. We simulate that by computing the
        // expected response HMAC with the same routine.
        let mut s = Session::new(
            Handle(0x0200_0000),
            Alg::SHA256,
            vec![0xAA; 32],
            vec![0xBB; 32],
            SessionAttributes::continue_session(),
            b"bindauth",
            b"\x00\x0bobjectname",
            b"",
        )
        .unwrap();
        let auth = b"objauth";
        let other_name = b"\x00\x0bsomeothernm";
        let cp = [0x11u8; 32];
        let nc = vec![0xCC; 32];
        let cmd = s.command_auth(&cp, auth, other_name, nc.clone()).unwrap();
        assert_eq!(cmd.nonce_caller, nc);
        assert_eq!(cmd.hmac.len(), 32);

        // Build the matching response HMAC the way the TPM would, then verify.
        let rp = [0x22u8; 32];
        let new_tpm = vec![0xDD; 32];
        let key = s.hmac_key(Some((auth, other_name)));
        let resp_hmac =
            crypto::hmac_parts(Alg::SHA256, &key, &[&rp, &new_tpm, &nc, &[s.attributes.0]])
                .unwrap();
        let resp = AuthResponse {
            nonce_tpm: new_tpm.clone(),
            attributes: s.attributes,
            hmac: resp_hmac,
        };
        s.verify_response(&rp, auth, other_name, &resp).unwrap();
        assert_eq!(s.nonce_tpm, new_tpm);
        assert!(s.is_active());

        // A tampered HMAC must be rejected.
        let bad = AuthResponse {
            nonce_tpm: new_tpm,
            attributes: s.attributes,
            hmac: vec![0u8; 32],
        };
        assert!(s.verify_response(&rp, auth, other_name, &bad).is_err());
    }

    #[test]
    fn bound_object_drops_auth_value_from_key() {
        let s = Session::new(
            Handle(0x0200_0000),
            Alg::SHA256,
            vec![0xAA; 32],
            vec![0xBB; 32],
            SessionAttributes::empty(),
            b"bindauth",
            b"boundname",
            b"",
        )
        .unwrap();
        // For the bind entity (same Name and auth), key == sessionKey.
        let k_bound = s.hmac_key(Some((b"bindauth", b"boundname")));
        assert_eq!(&*k_bound, &s.session_key[..]);
        // Same Name but a changed auth value: no longer the bind entity.
        let k_changed = s.hmac_key(Some((b"newauth", b"boundname")));
        assert_eq!(k_changed.len(), s.session_key.len() + 7);
        // For any other object, the auth value is appended.
        let k_other = s.hmac_key(Some((b"xyz", b"other")));
        assert_eq!(k_other.len(), s.session_key.len() + 3);
        // An encryption-only use appends nothing.
        assert_eq!(&*s.hmac_key(None), &s.session_key[..]);
    }

    #[test]
    fn policy_session_key_follows_policy_flags() {
        let mut s = Session::new(
            Handle(0x0300_0000),
            Alg::SHA256,
            vec![0xAA; 32],
            vec![0xBB; 32],
            SessionAttributes::continue_session(),
            b"bindauth",
            b"boundname",
            b"",
        )
        .unwrap()
        .with_type(SessionType::Policy);
        assert!(s.is_policy());
        // No bind-entity exception for policy sessions.
        assert!(!s.is_bound());
        let auth = Some((&b"objauth"[..], &b"name"[..]));
        // Default: sessionKey alone.
        assert_eq!(&*s.hmac_key(auth), &s.session_key[..]);
        // After PolicyAuthValue: sessionKey || authValue.
        s.set_policy_auth(PolicyAuth::AuthValue);
        assert_eq!(s.hmac_key(auth).len(), s.session_key.len() + 7);
        // Encryption always appends the authValue.
        assert_eq!(
            s.encryption_key(Some(b"objauth")).len(),
            s.session_key.len() + 7
        );
        // After PolicyPassword: cleartext entry, empty response HMAC.
        s.set_policy_auth(PolicyAuth::Password);
        s.set_nonce_caller(vec![0xCC; 32]);
        let e = s.password_entry(b"objauth", s.attributes);
        assert_eq!(e.hmac, b"objauth");
        let resp = AuthResponse {
            nonce_tpm: vec![1; 32],
            attributes: SessionAttributes::continue_session(),
            hmac: vec![],
        };
        s.check_response(&[], &[0; 32], &resp).unwrap();
        // A successful use resets the policy flags.
        s.absorb_response(&resp);
        assert!(!s.policy_password_needed());
        assert!(s.is_active());
    }

    #[test]
    fn salt_key_from_public() {
        use crate::types::structures::PublicId;
        let mut p = Public::ecc_storage_parent(Alg::SHA256);
        // A template has no public point yet.
        assert!(SaltKey::try_from(&p).is_err());
        p.unique = PublicId::Ecc {
            x: vec![1u8; 32].into(),
            y: vec![2u8; 32].into(),
        };
        let k = SaltKey::try_from(&p).unwrap();
        assert!(matches!(k, SaltKey::Ecc { curve: 0x0003, .. }));
        let name = p.name().unwrap();
        assert_eq!(
            SaltKey::from_public_checked(&p, name.as_slice()).unwrap(),
            k
        );
        assert!(SaltKey::from_public_checked(&p, &name.as_slice()[..10]).is_err());
        // A signing key cannot salt.
        assert!(SaltKey::try_from(&Public::ecc_signing(Alg::SHA256)).is_err());
    }

    #[test]
    fn trailing_zeros_are_stripped_from_auth() {
        assert_eq!(strip_trailing_zeros(b"ab\0\0"), b"ab");
        assert_eq!(strip_trailing_zeros(b"\0\0"), b"");
        assert_eq!(strip_trailing_zeros(b"a\0b"), b"a\0b");
    }

    #[test]
    fn session_cipher_marshalling() {
        assert_eq!(SessionCipher::Null.to_bytes(), [0x00, 0x10]);
        assert_eq!(
            SessionCipher::aes128_cfb().to_bytes(),
            [0x00, 0x06, 0x00, 0x80, 0x00, 0x43]
        );
        assert_eq!(
            SessionCipher::Xor { hash: Alg::SHA256 }.to_bytes(),
            [0x00, 0x0A, 0x00, 0x0B]
        );
    }

    fn param_session(cipher: SessionCipher) -> Session {
        let mut s = Session::new(
            Handle(0x0200_0000),
            Alg::SHA256,
            vec![0xAA; 32],
            vec![0xBB; 32],
            SessionAttributes::continue_session(),
            b"",
            b"",
            b"salt",
        )
        .unwrap()
        .with_cipher(cipher);
        s.set_nonce_caller(vec![0xCC; 32]);
        s
    }

    #[test]
    fn cfb_param_encryption_matches_spec_derivation() {
        let s = param_session(SessionCipher::aes128_cfb());
        let sv = s.hmac_key(Some((b"auth", b"name")));
        let mut data = *b"the secret parameter";
        s.crypt_param(&sv, &mut data, true).unwrap();
        // Independently: KDFa(..., "CFB", nonceCaller, nonceTPM, 256) -> key||iv.
        let kiv = crypto::kdfa(Alg::SHA256, &sv, b"CFB", &[0xCC; 32], &[0xAA; 32], 256).unwrap();
        let mut expect = *b"the secret parameter";
        crypto::aes_cfb(&kiv[..16], kiv[16..].try_into().unwrap(), &mut expect, true).unwrap();
        assert_eq!(data, expect);
    }

    #[test]
    fn xor_param_encryption_round_trips() {
        let s = param_session(SessionCipher::Xor { hash: Alg::SHA256 });
        let sv = s.hmac_key(None);
        let mut data = *b"obfuscate me";
        s.crypt_param(&sv, &mut data, true).unwrap();
        assert_ne!(&data, b"obfuscate me");
        s.crypt_param(&sv, &mut data, true).unwrap();
        assert_eq!(&data, b"obfuscate me");
    }

    #[test]
    fn null_cipher_refuses_param_encryption() {
        let s = param_session(SessionCipher::Null);
        assert!(s.crypt_param(&[], &mut [0u8; 4], true).is_err());
    }

    #[test]
    fn non_continue_response_deactivates() {
        let mut s = param_session(SessionCipher::Null);
        s.absorb_response(&AuthResponse {
            nonce_tpm: vec![1; 32],
            attributes: SessionAttributes::empty(),
            hmac: vec![],
        });
        assert!(!s.is_active());
    }

    #[test]
    fn rsa_salt_decrypts_with_secret_label() {
        use purecrypto::bignum::BoxedUint;
        use purecrypto::hash::Sha256;
        use purecrypto::rng::HmacDrbg;
        use purecrypto::rsa::BoxedRsaPrivateKey;

        let mut rng = HmacDrbg::<Sha256>::new(b"rsa-salt-test", b"nonce", &[]);
        let sk = BoxedRsaPrivateKey::generate(1024, BoxedUint::from_u64(65537), &mut rng, 20);
        let n = sk.modulus().to_be_bytes(128);
        let key = SaltKey::Rsa {
            modulus: n,
            exponent: 0,
            name_alg: Alg::SHA256,
        };
        let es = key.encrypt_salt(&mut rng).unwrap();
        assert_eq!(es.salt.len(), 32);
        assert_eq!(es.encrypted.len(), 128);
        let pt = sk
            .decrypt_oaep::<Sha256>(&es.encrypted, b"SECRET\0")
            .unwrap();
        assert_eq!(&pt[..], &es.salt[..]);
    }

    #[test]
    fn ecc_salt_is_kdfe_of_ecdh_secret() {
        use purecrypto::ec::{BoxedEcdhPrivateKey, CurveId};
        use purecrypto::hash::Sha256;
        use purecrypto::rng::HmacDrbg;

        // Play the TPM: a static P-256 key whose private half we hold.
        let mut rng = HmacDrbg::<Sha256>::new(b"salt-test", b"nonce", &[]);
        let tpm_key = BoxedEcdhPrivateKey::generate(CurveId::P256, &mut rng);
        let pubk = tpm_key.public_key().to_sec1();
        let key = SaltKey::Ecc {
            curve: 0x0003,
            x: pubk[1..33].to_vec(),
            y: pubk[33..].to_vec(),
            name_alg: Alg::SHA256,
        };
        let es = key.encrypt_salt(&mut rng).unwrap();
        assert_eq!(es.salt.len(), 32);

        // Decrypt as the TPM does (Part 1 Annex C.6.1): parse Q_e, recompute.
        let mut r = crate::marshal::Reader::new(&es.encrypted);
        let qx = r.tpm2b().unwrap().to_vec();
        let qy = r.tpm2b().unwrap().to_vec();
        assert!(r.is_empty());
        let mut sec1 = vec![0x04];
        sec1.extend_from_slice(&qx);
        sec1.extend_from_slice(&qy);
        let qe = purecrypto::ec::BoxedEcdsaPublicKey::from_sec1(CurveId::P256, &sec1).unwrap();
        let z = tpm_key.diffie_hellman(&qe).unwrap();
        let salt = crypto::kdfe(Alg::SHA256, &z, b"SECRET", &qx, &pubk[1..33], 256).unwrap();
        assert_eq!(&*es.salt, &salt[..]);
    }
}
