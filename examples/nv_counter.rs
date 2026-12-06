//! A monotonic counter in TPM NV storage.
//!
//! Defines an NV counter index (`TPM_NT_COUNTER`) at owner-range handle
//! `0x01500100`, protected by its own auth value, increments it a few times
//! and reads it back, once with a password and once through an HMAC session.
//! A TPM counter never goes backwards: on first use it starts at the largest
//! value any counter on this TPM has reached, not at zero. The index is
//! deleted at the end (and any leftover copy at the start).
//!
//! Assumes an empty owner-hierarchy auth value.
//!
//! ```text
//! PURECRYPTO_TPM_SIM=127.0.0.1:2321 cargo run --example nv_counter
//! ```

mod common;

use purecrypto_tpm::Auth;
use purecrypto_tpm::commands::nv::NvAuthHandle;
use purecrypto_tpm::types::constants::{Alg, rh};
use purecrypto_tpm::types::handles::Handle;
use purecrypto_tpm::types::nv::{NvAttributes, NvPublic, NvType};

const INDEX: Handle = Handle(0x0150_0100);
const OWNER: Handle = Handle(rh::OWNER);

fn main() -> Result<(), purecrypto_tpm::Error> {
    let counter_auth = b"counter-pw";

    common::with_tpm(|tpm| {
        // Remove a leftover index from an earlier, interrupted run.
        if let Ok(old) = tpm.nv_read_public(INDEX) {
            tpm.nv_undefine_space(OWNER, &old, &mut Auth::Password(b""))?;
        }

        // An 8-byte counter the index's own auth value may read and
        // increment. NO_DA keeps a wrong password from counting towards
        // dictionary-attack lockout (fine for a demo, not for a PIN).
        let attrs = NvAttributes::new(NvType::Counter)
            | NvAttributes::AUTHWRITE
            | NvAttributes::AUTHREAD
            | NvAttributes::NO_DA;
        let public = NvPublic::new(INDEX, Alg::SHA256, attrs, 8);
        let mut idx =
            tpm.nv_define_space(OWNER, counter_auth, &public, &mut Auth::Password(b""))?;
        println!("defined counter {:?}", idx.handle());

        // The NvIndex tracks the WRITTEN bit (and so the Name) as it changes.
        for _ in 0..3 {
            tpm.nv_increment(
                NvAuthHandle::Index,
                &mut idx,
                &mut Auth::Password(counter_auth),
            )?;
        }
        let v = tpm.nv_read_u64(NvAuthHandle::Index, &idx, &mut Auth::Password(counter_auth))?;
        println!("after 3 increments:  {v}");

        // Same again, but the auth value never crosses the bus: an HMAC
        // session proves knowledge of it over a cpHash that covers the index's
        // current Name.
        let mut sess = tpm.start_hmac_session(Alg::SHA256)?;
        tpm.nv_increment(
            NvAuthHandle::Index,
            &mut idx,
            &mut Auth::Session {
                session: &mut sess,
                auth_value: counter_auth,
            },
        )?;
        let v2 = tpm.nv_read_u64(
            NvAuthHandle::Index,
            &idx,
            &mut Auth::Session {
                session: &mut sess,
                auth_value: counter_auth,
            },
        )?;
        println!("after one more (HMAC session): {v2}");
        assert_eq!(v2, v + 1);

        // A wrong auth value is refused.
        assert!(
            tpm.nv_increment(NvAuthHandle::Index, &mut idx, &mut Auth::Password(b"wrong"))
                .is_err()
        );
        println!("wrong auth value refused");

        tpm.flush_session(sess)?;
        tpm.nv_undefine_space(OWNER, &idx, &mut Auth::Password(b""))?;
        println!("undefined {:?}", idx.handle());
        Ok(())
    })
}
