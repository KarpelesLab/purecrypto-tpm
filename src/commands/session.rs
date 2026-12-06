//! Session lifecycle: start an authorization session, flush a handle.

use alloc::vec::Vec;

use purecrypto::rng::{CryptoRng, RngCore};

use crate::error::Result;
use crate::marshal::{Marshal, Reader, marshal_tpm2b};
use crate::session::{Session, SessionOptions, permanent_name};
use crate::tpm::{Auth, Tpm};
use crate::transport::Transport;
use crate::types::constants::{Alg, cc, rh, se};
use crate::types::handles::Handle;

impl<T: Transport> Tpm<T> {
    /// `TPM2_StartAuthSession` — start an **unsalted, unbound HMAC session**
    /// over `hash_alg`, with no parameter-encryption cipher.
    ///
    /// `nonce_caller` seeds the rolling-nonce chain and must be at least 16
    /// bytes; under `std` use [`Tpm::start_hmac_session`] to have one generated
    /// for you. The returned [`Session`] carries
    /// [`CONTINUE_SESSION`](crate::types::attributes::SessionAttributes::CONTINUE_SESSION)
    /// so it survives across commands until you
    /// [`flush`](Tpm::flush_session) it. For salted, bound or encrypting
    /// sessions see [`Tpm::start_session_with_rng`].
    pub fn start_auth_session(&mut self, hash_alg: Alg, nonce_caller: Vec<u8>) -> Result<Session> {
        self.start_session_raw(&SessionOptions::new(hash_alg), nonce_caller, None)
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
        let n = crate::crypto::digest_size(opts.hash_alg)?;
        let mut nonce = alloc::vec![0u8; n];
        rng.fill_bytes(&mut nonce);
        let salt = match &opts.salt {
            Some(s) => Some(s.key.encrypt_salt(rng)?),
            None => None,
        };
        self.start_session_raw(opts, nonce, salt)
    }

    /// [`start_session_with_rng`](Tpm::start_session_with_rng) using the OS
    /// CSPRNG.
    #[cfg(feature = "std")]
    pub fn start_session(&mut self, opts: &SessionOptions<'_>) -> Result<Session> {
        self.start_session_with_rng(opts, &mut purecrypto::rng::OsRng)
    }

    fn start_session_raw(
        &mut self,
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
        p.push(se::HMAC); // sessionType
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
        .with_cipher(opts.cipher))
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
