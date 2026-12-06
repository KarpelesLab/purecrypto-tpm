//! Seal a secret to the value of PCR 16 and unseal it with a policy session.
//!
//! 1. Reset PCR 16 (the debug PCR, resettable from locality 0) and read it.
//! 2. Compute `authPolicy = PolicyPCR(sha256:16 = value)` on the host with
//!    [`PolicyBuilder`] — no trial session needed.
//! 3. Seal a secret with that `authPolicy` and `userWithAuth` clear, so only
//!    a policy session can unseal it (a password is refused).
//! 4. Unseal through a policy session that asserts `TPM2_PolicyPCR`.
//! 5. Extend PCR 16, then show that the same policy no longer unseals.
//! 6. Reset PCR 16 again so the TPM is left as found.
//!
//! Assumes an empty owner-hierarchy auth value, and that PCR 16 is
//! resettable at locality 0 with an empty PCR auth value (true for
//! PC-Client TPMs and the simulator). Everything created here is transient.
//!
//! ```text
//! PURECRYPTO_TPM_SIM=127.0.0.1:2321 cargo run --example pcr_policy_seal
//! ```

mod common;

use purecrypto_tpm::policy::PolicyBuilder;
use purecrypto_tpm::session::SessionOptions;
use purecrypto_tpm::types::attributes::ObjectAttributes;
use purecrypto_tpm::types::constants::{Alg, rh};
use purecrypto_tpm::types::handles::Handle;
use purecrypto_tpm::types::structures::{
    Buffer, PcrSelection, PcrSelectionList, Public, SensitiveCreate,
};
use purecrypto_tpm::{Auth, Error};

const PCR: u8 = 16;

fn main() -> Result<(), Error> {
    let secret = b"only while PCR 16 is pristine";

    common::with_tpm(|tpm| {
        // PCR_Reset is authorized by the PCR's own auth value, normally
        // empty.
        tpm.pcr_reset(PCR.into(), &mut Auth::Password(b""))?;
        let value = tpm
            .pcr_read_one(Alg::SHA256, PCR)?
            .ok_or(Error::Usage("no SHA-256 PCR bank"))?;
        println!("PCR 16 (reset): {}", hex(value.as_slice()));

        // The policy: PolicyPCR over sha256:16 with its current value.
        let sel = PcrSelectionList(vec![PcrSelection::single(Alg::SHA256, PCR)]);
        let policy = PolicyBuilder::new(Alg::SHA256)?
            .pcr(&sel, &[value.as_slice()])
            .into_digest();
        println!("authPolicy:     {}", hex(&policy));

        // A sealed-data object carrying that policy. Clearing userWithAuth
        // means the USER role (Unseal) can only be authorized by a policy
        // session; noDA keeps the failures below from counting towards
        // dictionary-attack lockout.
        let mut template = Public::sealed_data(Alg::SHA256);
        template.auth_policy = Buffer::from(policy.as_slice());
        template.attributes = ObjectAttributes(
            (template.attributes.0 & !ObjectAttributes::USER_WITH_AUTH) | ObjectAttributes::NO_DA,
        );

        let srk = tpm.create_primary(
            Handle(rh::OWNER),
            &SensitiveCreate::default(),
            &Public::ecc_storage_parent(Alg::SHA256),
            &mut Auth::Password(b""),
        )?;
        let blob = tpm.create(
            srk.handle,
            srk.name.as_slice(),
            &SensitiveCreate {
                user_auth: Buffer::empty(),
                data: Buffer::from(&secret[..]),
            },
            &template,
            &mut Auth::Password(b""),
        )?;
        let obj = tpm.load(
            srk.handle,
            srk.name.as_slice(),
            &blob.private,
            &blob.public,
            &mut Auth::Password(b""),
        )?;

        // A password cannot unseal it.
        assert!(
            tpm.unseal(obj.handle, obj.name.as_slice(), &mut Auth::Password(b""))
                .is_err()
        );
        println!("password unseal: refused (userWithAuth is clear)");

        // A policy session asserting PolicyPCR can. With an empty pcrDigest
        // the TPM uses the PCRs' current values.
        let mut sess = tpm.start_policy_session(&SessionOptions::new(Alg::SHA256))?;
        tpm.policy_pcr(&mut sess, &sel, &[])?;
        assert_eq!(tpm.policy_get_digest(&mut sess)?, policy);
        let out = tpm.unseal(
            obj.handle,
            obj.name.as_slice(),
            &mut Auth::Session {
                session: &mut sess,
                auth_value: b"",
            },
        )?;
        println!("policy unseal:   {:?}", String::from_utf8_lossy(&out));
        assert_eq!(out, secret);
        tpm.flush_session(sess)?;

        // Measure "something else" into PCR 16.
        tpm.pcr_extend(
            PCR.into(),
            &[(Alg::SHA256, &[0x42u8; 32])],
            &mut Auth::Password(b""),
        )?;
        let changed = tpm.pcr_read_one(Alg::SHA256, PCR)?.unwrap_or_default();
        println!("PCR 16 (extended): {}", hex(changed.as_slice()));

        // The policy session's digest now differs from authPolicy, so the
        // TPM refuses the unseal (TPM_RC_POLICY_FAIL).
        let mut sess = tpm.start_policy_session(&SessionOptions::new(Alg::SHA256))?;
        tpm.policy_pcr(&mut sess, &sel, &[])?;
        let err = tpm
            .unseal(
                obj.handle,
                obj.name.as_slice(),
                &mut Auth::Session {
                    session: &mut sess,
                    auth_value: b"",
                },
            )
            .expect_err("unseal must fail once PCR 16 changed");
        println!("policy unseal after extend: refused ({err})");
        tpm.flush_session(sess)?;

        tpm.flush_context(obj.handle)?;
        tpm.flush_context(srk.handle)?;
        tpm.pcr_reset(PCR.into(), &mut Auth::Password(b""))?;
        println!("PCR 16 reset again");
        Ok(())
    })
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
