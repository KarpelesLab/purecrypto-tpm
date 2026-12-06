//! Session lifecycle: start an HMAC, policy or trial session
//! (`TPM2_StartAuthSession`, Part 3, §11.1), flush a handle.

use alloc::vec::Vec;

use purecrypto::rng::{CryptoRng, RngCore};

use crate::error::Result;
use crate::marshal::{Marshal, Reader, marshal_tpm2b};
use crate::session::{Session, SessionOptions, SessionType, permanent_name};
use crate::tpm::{Auth, Tpm};
use crate::transport::Transport;
use crate::types::constants::{Alg, cc, rh};
use crate::types::handles::Handle;

impl<T: Transport> Tpm<T> {
    /// `TPM2_StartAuthSession` — start an **unsalted, unbound HMAC session**
    /// over `hash_alg`, with no parameter-encryption cipher.
    ///
    /// `nonce_caller` seeds the rolling-nonce chain and must be at least 16
    /// bytes; under `std` use `Tpm::start_hmac_session` to have one generated
    /// for you. The returned [`Session`] carries
    /// [`CONTINUE_SESSION`](crate::types::attributes::SessionAttributes::CONTINUE_SESSION)
    /// so it survives across commands until you
    /// [`flush`](Tpm::flush_session) it. For salted, bound or encrypting
    /// sessions see [`Tpm::start_session_with_rng`].
    pub fn start_auth_session(&mut self, hash_alg: Alg, nonce_caller: Vec<u8>) -> Result<Session> {
        self.start_session_raw(
            SessionType::Hmac,
            &SessionOptions::new(hash_alg),
            nonce_caller,
            None,
        )
    }

    /// Like [`start_auth_session`](Tpm::start_auth_session) but draws the
    /// initial `nonceCaller` from the OS CSPRNG.
    #[cfg(feature = "std")]
    pub fn start_hmac_session(&mut self, hash_alg: Alg) -> Result<Session> {
        self.start_session(&SessionOptions::new(hash_alg))
    }

    /// `TPM2_StartAuthSession` — start an HMAC session as described by
    /// `opts`: optionally **salted** with a loaded TPM key (Part 1,
    /// §19.6.13), optionally **bound** to an entity (§19.6.10), and with a
    /// parameter-encryption cipher (§21).
    ///
    /// `rng` (a CSPRNG) supplies the initial `nonceCaller` (one digest of
    /// `opts.hash_alg`) and the salt / ephemeral key. The `sessionKey` is
    /// `KDFa(hash, bindAuth || salt, "ATH", nonceTPM, nonceCaller)`.
    ///
    /// The salting key's Name is used only for the command's `cpHash`; it is
    /// *not* checked against the supplied public key, so take the
    /// [`SaltKey`](crate::session::SaltKey) from a trusted source (e.g. the
    /// `CreatePrimary` reply you just received).
    pub fn start_session_with_rng<R: RngCore + CryptoRng>(
        &mut self,
        opts: &SessionOptions<'_>,
        rng: &mut R,
    ) -> Result<Session> {
        self.start_typed_session_with_rng(SessionType::Hmac, opts, rng)
    }

    /// `TPM2_StartAuthSession` of the given [`SessionType`] — an HMAC,
    /// **policy** or **trial** session — as described by `opts` (salt, bind
    /// entity, cipher, attributes; see
    /// [`start_session_with_rng`](Tpm::start_session_with_rng)).
    ///
    /// A policy session starts with an all-zero `policyDigest`; drive it
    /// with the policy commands (`Tpm::policy_*`), then pass it in an
    /// [`Auth::Session`] to authorize an entity whose `authPolicy` matches
    /// (Part 1, §19.7). Salting or binding a policy session only feeds its
    /// `sessionKey` (used for the authorization HMAC and parameter
    /// encryption); unlike an HMAC session, a bound policy session gets no
    /// bind-entity exception.
    pub fn start_typed_session_with_rng<R: RngCore + CryptoRng>(
        &mut self,
        session_type: SessionType,
        opts: &SessionOptions<'_>,
        rng: &mut R,
    ) -> Result<Session> {
        let n = crate::crypto::digest_size(opts.hash_alg)?;
        let mut nonce = alloc::vec![0u8; n];
        rng.fill_bytes(&mut nonce);
        let salt = match &opts.salt {
            Some(s) => Some(s.key.encrypt_salt(rng)?),
            None => None,
        };
        self.start_session_raw(session_type, opts, nonce, salt)
    }

    /// [`start_typed_session_with_rng`](Tpm::start_typed_session_with_rng)
    /// using this `Tpm`'s RNG (see [`Tpm::set_rng`]), or the OS CSPRNG under
    /// `std` if none was set. Without `std` and without an RNG it fails with
    /// [`Error::Usage`](crate::Error::Usage).
    pub fn start_typed_session(
        &mut self,
        session_type: SessionType,
        opts: &SessionOptions<'_>,
    ) -> Result<Session> {
        match self.take_rng() {
            Some(mut rng) => {
                let mut r: &mut (dyn purecrypto::rng::CryptoRngCore + Send + Sync) = &mut *rng;
                let r = self.start_typed_session_with_rng(session_type, opts, &mut r);
                self.put_rng(Some(rng));
                r
            }
            None => self.start_typed_session_os(session_type, opts),
        }
    }

    #[cfg(feature = "std")]
    fn start_typed_session_os(
        &mut self,
        session_type: SessionType,
        opts: &SessionOptions<'_>,
    ) -> Result<Session> {
        self.start_typed_session_with_rng(session_type, opts, &mut purecrypto::rng::OsRng)
    }

    #[cfg(not(feature = "std"))]
    fn start_typed_session_os(
        &mut self,
        _session_type: SessionType,
        _opts: &SessionOptions<'_>,
    ) -> Result<Session> {
        Err(crate::Error::Usage(
            "no random source: call `Tpm::set_rng` or use `start_typed_session_with_rng`",
        ))
    }

    /// Starts a **policy session** ([`SessionType::Policy`]) as described by
    /// `opts`, drawing randomness as
    /// [`start_typed_session`](Tpm::start_typed_session) does.
    pub fn start_policy_session(&mut self, opts: &SessionOptions<'_>) -> Result<Session> {
        self.start_typed_session(SessionType::Policy, opts)
    }

    /// Starts a **trial policy session** ([`SessionType::Trial`]): policy
    /// commands only accumulate the `policyDigest`, which
    /// [`policy_get_digest`](Tpm::policy_get_digest) returns. Useful to
    /// compute an `authPolicy` on the TPM.
    pub fn start_trial_session(&mut self, opts: &SessionOptions<'_>) -> Result<Session> {
        self.start_typed_session(SessionType::Trial, opts)
    }

    /// [`start_session_with_rng`](Tpm::start_session_with_rng) using this
    /// `Tpm`'s RNG if one was set ([`Tpm::set_rng`]), else the OS CSPRNG.
    #[cfg(feature = "std")]
    pub fn start_session(&mut self, opts: &SessionOptions<'_>) -> Result<Session> {
        self.start_typed_session(SessionType::Hmac, opts)
    }

    fn start_session_raw(
        &mut self,
        session_type: SessionType,
        opts: &SessionOptions<'_>,
        nonce_caller: Vec<u8>,
        salt: Option<crate::session::EncryptedSalt>,
    ) -> Result<Session> {
        // Handle area: tpmKey (NULL = unsalted), bind (NULL = unbound).
        let null_name = permanent_name(Handle(rh::NULL));
        let (key_h, key_name) = match &opts.salt {
            Some(s) => (s.handle, s.name),
            None => (Handle(rh::NULL), null_name.as_slice()),
        };
        let (bind_h, bind_name) = match &opts.bind {
            Some(b) => (b.handle, b.name),
            None => (Handle(rh::NULL), null_name.as_slice()),
        };
        let handles = [key_h, bind_h];

        let mut p = Vec::new();
        marshal_tpm2b(&nonce_caller, &mut p)?; // nonceCaller
        let encrypted: &[u8] = salt.as_ref().map_or(&[], |s| &s.encrypted);
        marshal_tpm2b(encrypted, &mut p)?; // encryptedSalt
        p.push(session_type.raw()); // sessionType
        opts.cipher.marshal(&mut p); // symmetric
        opts.hash_alg.marshal(&mut p); // authHash

        let resp = self.run(
            cc::START_AUTH_SESSION,
            &handles,
            &[key_name, bind_name],
            &p,
            &mut Auth::None,
            1,
        )?;
        let session_handle = resp.handles[0];
        let mut r = Reader::new(&resp.params);
        let nonce_tpm = r.tpm2b()?.to_vec();

        let (bind_auth, bind_name): (&[u8], &[u8]) = match &opts.bind {
            Some(b) => (b.auth, b.name),
            None => (b"", b""),
        };
        let salt_bytes: &[u8] = salt.as_ref().map_or(&[], |s| &s.salt);
        Ok(Session::new(
            session_handle,
            opts.hash_alg,
            nonce_tpm,
            nonce_caller,
            opts.attributes,
            bind_auth,
            bind_name,
            salt_bytes,
        )?
        .with_cipher(opts.cipher)
        .with_type(session_type))
    }

    /// `TPM2_FlushContext` — evict a transient object or session handle from
    /// TPM memory. `flushHandle` is a parameter, so no authorization is needed.
    pub fn flush_context(&mut self, handle: Handle) -> Result<()> {
        let mut p = Vec::new();
        handle.marshal(&mut p);
        self.run(cc::FLUSH_CONTEXT, &[], &[], &p, &mut Auth::None, 0)?;
        Ok(())
    }

    /// Ends `session`: flushes it from the TPM if it is still loaded, and is
    /// a no-op for a session the TPM already ended (one last used without
    /// `continueSession`, see [`Session::is_active`]).
    pub fn flush_session(&mut self, mut session: Session) -> Result<()> {
        if session.is_active() {
            self.flush_context(session.handle)?;
            session.deactivate();
        }
        Ok(())
    }
}
