//! Seal a secret under a transient ECC storage parent and unseal it again,
//! the last step authorized with an HMAC session.
//!
//! Assumes an empty owner-hierarchy auth value (true for a fresh simulator;
//! many real machines too). Every object created here is transient and
//! flushed before exit, so the TPM is left as it was.
//!
//! ```text
//! PURECRYPTO_TPM_SIM=127.0.0.1:2321 cargo run --example seal_unseal
//! ```

mod common;

use purecrypto_tpm::Auth;
use purecrypto_tpm::types::constants::{Alg, rh};
use purecrypto_tpm::types::handles::Handle;
use purecrypto_tpm::types::structures::{Buffer, Public, SensitiveCreate};

fn main() -> Result<(), purecrypto_tpm::Error> {
    let secret = b"correct horse battery staple";
    let seal_auth = b"seal-pw";

    common::with_tpm(|tpm| {
        let parent = tpm.create_primary(
            Handle(rh::OWNER),
            &SensitiveCreate::default(),
            &Public::ecc_storage_parent(Alg::SHA256),
            &mut Auth::Password(b""),
        )?;
        println!("storage parent: {:?}", parent.handle);

        let sensitive = SensitiveCreate {
            user_auth: Buffer::from(&seal_auth[..]),
            data: Buffer::from(&secret[..]),
        };
        let blob = tpm.create(
            parent.handle,
            parent.name.as_slice(),
            &sensitive,
            &Public::sealed_data(Alg::SHA256),
            &mut Auth::Password(b""),
        )?;
        println!(
            "sealed blob:    {} private + {} public bytes",
            blob.private.len(),
            blob.public.len()
        );

        let obj = tpm.load(
            parent.handle,
            parent.name.as_slice(),
            &blob.private,
            &blob.public,
            &mut Auth::Password(b""),
        )?;
        let mut sess = tpm.start_hmac_session(Alg::SHA256)?;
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

        tpm.flush_context(sess.handle())?;
        tpm.flush_context(obj.handle)?;
        tpm.flush_context(parent.handle)?;
        Ok(())
    })
}
