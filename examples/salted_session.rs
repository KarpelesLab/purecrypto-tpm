//! Seal and unseal a secret over a **salted, encrypting** HMAC session.
//!
//! The session is salted to the storage parent (the SRK), so its keys depend
//! on a secret only this TPM can decrypt, and it has both `decrypt` and
//! `encrypt` set: the secret travels to the TPM encrypted inside
//! `TPM2_Create`'s first parameter, and comes back encrypted in
//! `TPM2_Unseal`'s response. Someone snooping the TPM bus sees neither.
//!
//! Assumes an empty owner-hierarchy auth value (true for a fresh simulator;
//! many real machines too). Everything created here is transient and is
//! flushed before exit.
//!
//! ```text
//! PURECRYPTO_TPM_SIM=127.0.0.1:2321 cargo run --example salted_session
//! ```

mod common;

use purecrypto_tpm::Auth;
use purecrypto_tpm::session::{SaltKey, SessionCipher, SessionOptions};
use purecrypto_tpm::types::attributes::SessionAttributes;
use purecrypto_tpm::types::constants::{Alg, rh};
use purecrypto_tpm::types::handles::Handle;
use purecrypto_tpm::types::structures::{Buffer, Public, SensitiveCreate};

fn main() -> Result<(), purecrypto_tpm::Error> {
    let secret = b"never on the bus in the clear";
    let seal_auth = b"seal-pw";

    common::with_tpm(|tpm| {
        // The SRK: a restricted ECC P-256 storage key. It doubles as the
        // salt key (it has the `decrypt` attribute).
        let srk = tpm.create_primary(
            Handle(rh::OWNER),
            &SensitiveCreate::default(),
            &Public::ecc_storage_parent(Alg::SHA256),
            &mut Auth::Password(b""),
        )?;
        println!("SRK:            {:?}", srk.handle);

        // The salt is encrypted to the SRK's public key (ECDH + KDFe). For a
        // persistent SRK you would `read_public` it and check its Name
        // against a pinned value (`SaltKey::from_public_checked`).
        let salt_key = SaltKey::try_from(&srk.public_area()?)?;
        let opts = SessionOptions::new(Alg::SHA256)
            .salted(srk.handle, srk.name.as_slice(), &salt_key)
            .cipher(SessionCipher::aes128_cfb())
            .attributes(
                SessionAttributes::continue_session()
                    .with(SessionAttributes::DECRYPT | SessionAttributes::ENCRYPT),
            );
        let mut sess = tpm.start_session(&opts)?;
        println!(
            "salted session: {:?} (AES-128-CFB both ways)",
            sess.handle()
        );

        // TPM2_Create: the TPM2B_SENSITIVE_CREATE (auth value + secret) is
        // the first parameter, so `decrypt` encrypts it. The session also
        // authorizes the SRK (empty auth).
        let blob = tpm.create(
            srk.handle,
            srk.name.as_slice(),
            &SensitiveCreate {
                user_auth: Buffer::from(&seal_auth[..]),
                data: Buffer::from(&secret[..]),
            },
            &Public::sealed_data(Alg::SHA256),
            &mut Auth::Session {
                session: &mut sess,
                auth_value: b"",
            },
        )?;
        let obj = tpm.load(
            srk.handle,
            srk.name.as_slice(),
            &blob.private,
            &blob.public,
            &mut Auth::Session {
                session: &mut sess,
                auth_value: b"",
            },
        )?;
        println!("sealed object:  {:?}", obj.handle);

        // TPM2_Unseal: the returned secret is the first response parameter,
        // so `encrypt` has the TPM encrypt it; the session decrypts it after
        // checking the response HMAC.
        let out = tpm.unseal(
            obj.handle,
            obj.name.as_slice(),
            &mut Auth::Session {
                session: &mut sess,
                auth_value: seal_auth,
            },
        )?;
        println!("unsealed:       {:?}", String::from_utf8_lossy(&out));
        assert_eq!(out, secret);

        tpm.flush_session(sess)?;
        tpm.flush_context(obj.handle)?;
        tpm.flush_context(srk.handle)?;
        Ok(())
    })
}
