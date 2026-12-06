//! `purecrypto-tpm` — a pure-Rust TPM 2.0 stack.
//!
//! This crate speaks the TPM 2.0 command/response wire protocol (TCG *TPM 2.0
//! Library Specification*, Parts 1–4) directly, with no `tpm2-tss`, no C, and
//! no foreign code. The cryptography it needs (SHA-2 for object Names and
//! `cpHash`/`rpHash`, HMAC, KDFa/KDFe, AES-CFB parameter encryption, ECDH
//! and RSA-OAEP for salted sessions and credentials, ECDSA/RSA signature
//! verification) is drawn from the sibling [`purecrypto`] crate.
//!
//! # Layers
//!
//! 1. **Marshalling** ([`marshal`]): the big-endian
//!    [`Marshal`](marshal::Marshal)/[`Unmarshal`](marshal::Unmarshal) traits
//!    every TPM structure is built from, over a bounds-checked
//!    [`Reader`](marshal::Reader).
//! 2. **Types** ([`types`]): the TPM constants (`TPM_CC`, `TPM_ST`,
//!    `TPM_ALG_ID`, handles, …) and the structures: the full `TPMT_PUBLIC`
//!    with Names and key templates, NV public areas, signatures and tickets,
//!    `TPMS_ATTEST`, decoded capabilities and `TPMT_SENSITIVE`.
//! 3. **Transport** ([`transport`]): a [`Transport`](transport::Transport)
//!    trait with two `std` backends: the Linux character device
//!    ([`DeviceTransport`]) and the Microsoft/swtpm simulator socket
//!    ([`SimulatorTransport`]).
//! 4. **Sessions** ([`session`]): HMAC, policy and trial sessions, unbound
//!    or bound, unsalted or salted ([`SaltKey`](session::SaltKey)), with
//!    AES-CFB or XOR parameter encryption, up to three per command.
//! 5. **Commands** ([`commands`]): typed methods on [`Tpm`] for objects and
//!    sealing, contexts and persistence, hierarchies, NV storage, PCRs,
//!    policy assertions, signing and hashing, ECDH/RSA/symmetric operations,
//!    attestation, credential activation and duplication. [`Auth`] describes
//!    each command's authorization area.
//!
//! Host-side helpers that need no TPM:
//!
//! * [`policy`]: [`PolicyBuilder`](policy::PolicyBuilder) computes policy
//!   digests (an object's or NV index's `authPolicy`).
//! * [`verify`]: checks signatures, quotes, certifications and time
//!   attestations against a key's public area.
//! * [`credential`]: `MakeCredential` for a credential issuer, and import
//!   blobs that wrap an externally generated key to a TPM storage parent.
//! * [`x509`]: builds the partial certificate `TPM2_CertifyX509` takes; the
//!   result's [`certificate`](commands::attest::CertifyX509Result::certificate)
//!   is the finished DER X.509 certificate.
//!
//! # Status
//!
//! The protocol, sessions and most of the command set an application needs
//! are implemented and tested against swtpm: sealing (to an auth value or a
//! policy), salted and encrypted sessions, the common policy assertions, NV
//! storage, signing, quotes and certifications with host-side verification,
//! credential activation and import. Not covered yet: some policy
//! assertions (see [`session`]), field upgrade, ECDAA /
//! two-phase key exchange, and transports beyond Linux devices and the TCP
//! simulator. The API may still change between 0.x releases.
//!
//! # `no_std`
//!
//! The marshalling, session and command core is `#![no_std]` + `alloc`. The
//! OS transports (and `std::error::Error`) require the default `std` feature;
//! build with `default-features = false` to drive your own
//! [`Transport`](transport::Transport) on bare metal. (The crate always needs
//! `alloc`.)
//!
//! # Stability
//!
//! The crate follows semver for 0.x: a breaking change bumps the minor
//! version (0.2 to 0.3); a patch release only adds. These can grow without a
//! breaking change, so code should leave room for them:
//!
//! * **Fields** of the `#[non_exhaustive]` structs (`Public`,
//!   `SensitiveCreate`, the command results, …). Their fields are public to
//!   read and assign, but build them with their constructor (`new`,
//!   `Default`, the templates), not a struct literal.
//! * **Variants** of the `#[non_exhaustive]` enums ([`Error`], [`Auth`],
//!   the scheme and capability enums, …): match them with a `_` arm.
//! * **Methods**: inherent methods anywhere; methods of
//!   [`Transport`](transport::Transport), which will always come with a
//!   default implementation; methods of the sealed
//!   [`Marshal`](marshal::Marshal) / [`Unmarshal`](marshal::Unmarshal) traits
//!   (only this crate implements them).
//! * New modules, functions, types and constants.
//!
//! These are commitments:
//!
//! * The code-point newtypes expose their integer, sized as the TPM
//!   specification fixes it: [`Alg`](types::Alg), [`Handle`](types::Handle),
//!   [`TpmRc`], [`ObjectAttributes`](types::ObjectAttributes),
//!   [`SessionAttributes`](types::SessionAttributes),
//!   [`NvAttributes`](types::NvAttributes), the `capability` attribute and
//!   manufacturer words, and [`x509::KeyUsage`].
//! * [`Buffer`](types::structures::Buffer) is a `Vec<u8>`,
//!   [`PcrSelectionList`](types::structures::PcrSelectionList) and
//!   [`TpmPropertyList`](types::capability::TpmPropertyList) are `Vec`s.
//! * [`error::ArgKind`] is exhaustive: a format-one response code can only
//!   name a handle, a parameter or a session.
//! * The derives and auto traits in place: every public type is
//!   `Send + Sync` (`Tpm<T>` when `T` is), and the `Copy`, `Eq`, `Hash` and
//!   `Default` impls stay. The crate's `tests/api.rs` checks them.
//!
//! The only public dependency is [`purecrypto`], re-exported so you can name
//! the exact version this crate uses: its
//! [`RngCore`](purecrypto::rng::RngCore) and
//! [`CryptoRng`](purecrypto::rng::CryptoRng) traits bound the RNG arguments
//! ([`Tpm::with_rng`], [`Tpm::set_rng`], `Tpm::start_session_with_rng`, the
//! `credential::*_with_rng` functions), and
//! [`Zeroizing`](purecrypto::zeroize::Zeroizing) wraps the secret
//! [`Tpm::activate_credential`] returns. A semver-incompatible `purecrypto`
//! upgrade is a breaking release of this crate.
//!
// The OS transports only exist with their features; without them (e.g. a
// `--no-default-features` doc build) point the links at docs.rs instead.
#![cfg_attr(
    feature = "device",
    doc = "[`DeviceTransport`]: transport::DeviceTransport"
)]
#![cfg_attr(
    not(feature = "device"),
    doc = "[`DeviceTransport`]: https://docs.rs/purecrypto-tpm/latest/purecrypto_tpm/transport/struct.DeviceTransport.html"
)]
#![cfg_attr(
    feature = "simulator",
    doc = "[`SimulatorTransport`]: transport::SimulatorTransport"
)]
#![cfg_attr(
    not(feature = "simulator"),
    doc = "[`SimulatorTransport`]: https://docs.rs/purecrypto-tpm/latest/purecrypto_tpm/transport/struct.SimulatorTransport.html"
)]
#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

#[cfg(feature = "std")]
extern crate std;

pub mod command;
pub mod error;
pub mod marshal;
pub mod policy;
pub mod session;
pub mod transport;
pub mod types;
pub mod verify;
pub mod x509;

pub mod commands;
pub mod credential;

mod crypto;
mod tpm;

pub use error::{Error, Result, TpmRc};

/// The `purecrypto` version this crate is built on, whose RNG traits and
/// `Zeroizing` appear in its API (see [Stability](crate#stability)).
pub use purecrypto;

/// Hooks for the `fuzz/` harness, compiled only under `--cfg fuzzing` (which
/// `cargo fuzz` sets). Not part of the API: no stability promise.
#[cfg(fuzzing)]
#[doc(hidden)]
pub mod __fuzz {
    use alloc::vec::Vec;

    use crate::session::{SaltKey, Session, SessionCipher, SessionType};
    use crate::types::attributes::SessionAttributes;
    use crate::types::constants::Alg;
    use crate::types::handles::Handle;

    /// A session with chosen nonces, bind entity and salt, so a harness can
    /// compute the matching session key and response HMACs.
    #[allow(clippy::too_many_arguments)]
    pub fn session(
        handle: Handle,
        hash_alg: Alg,
        nonce_tpm: Vec<u8>,
        nonce_caller: Vec<u8>,
        attributes: SessionAttributes,
        bind_auth: &[u8],
        bind_name: &[u8],
        salt: &[u8],
        cipher: SessionCipher,
        session_type: SessionType,
    ) -> crate::Result<Session> {
        Ok(Session::new(
            handle,
            hash_alg,
            nonce_tpm,
            nonce_caller,
            attributes,
            bind_auth,
            bind_name,
            salt,
        )?
        .with_cipher(cipher)
        .with_type(session_type))
    }

    /// [`SaltKey`] salt encryption: `(salt, encrypted salt)`.
    pub fn encrypt_salt<R: purecrypto::rng::RngCore + purecrypto::rng::CryptoRng>(
        key: &SaltKey,
        rng: &mut R,
    ) -> crate::Result<(Vec<u8>, Vec<u8>)> {
        let es = key.encrypt_salt(rng)?;
        Ok((es.salt.to_vec(), es.encrypted))
    }
}
pub use session::Session;
pub use tpm::{Auth, AuthEntry, Tpm};

// Compile the README's Rust code blocks as doctests (they open OS transports
// and use `std`, so only with the default features).
#[cfg(all(doctest, feature = "device", feature = "simulator"))]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;
