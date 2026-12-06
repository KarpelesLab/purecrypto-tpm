//! Print random bytes and a summary of the TPM's capabilities.
//!
//! ```text
//! PURECRYPTO_TPM_SIM=127.0.0.1:2321 cargo run --example tpm_info
//! cargo run --example tpm_info -- dev:/dev/tpmrm0
//! ```

mod common;

use purecrypto_tpm::types::capability::AlgorithmAttributes;
use purecrypto_tpm::types::constants::{ht, pt};

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn main() -> Result<(), purecrypto_tpm::Error> {
    common::with_tpm(|tpm| {
        let rnd = tpm.get_random(16)?;
        println!("random:        {}", hex(&rnd));

        println!("manufacturer:  {}", tpm.manufacturer()?);
        println!("vendor string: {:?}", tpm.vendor_string()?);
        let fw = tpm.firmware_version()?;
        println!("firmware:      {:08x}.{:08x}", fw.high, fw.low);

        let props = tpm.get_all_properties()?;
        if let (Some(level), Some(rev)) = (props.get(pt::LEVEL), props.get(pt::REVISION)) {
            println!(
                "spec:          level {level}, revision {}.{:02}",
                rev / 100,
                rev % 100
            );
        }
        println!("properties:    {} reported", props.0.len());
        if let Some(n) = props.get(pt::PCR_COUNT) {
            println!("PCRs:          {n}");
        }

        let banks = tpm.pcr_banks()?;
        println!("PCR banks:     {banks:?}");

        let algs = tpm.supported_algorithms()?;
        let hashes: Vec<_> = algs
            .iter()
            // Pure hash functions: HMAC, MGF1, KDFs etc. also carry `hash`
            // alongside another attribute.
            .filter(|a| a.attributes.0 == AlgorithmAttributes::HASH)
            .map(|a| a.alg)
            .collect();
        println!("algorithms:    {} (hashes: {hashes:?})", algs.len());

        println!("commands:      {}", tpm.supported_commands()?.len());
        println!("ECC curves:    {:04x?}", tpm.ecc_curves()?);

        let persistent = tpm.list_handles(ht::PERSISTENT)?;
        println!("persistent:    {persistent:?}");
        let transient = tpm.list_handles(ht::TRANSIENT)?;
        println!("transient:     {transient:?}");

        let t = tpm.read_clock()?;
        println!(
            "clock:         {} ms (resets {}, restarts {}, safe {})",
            t.clock_info.clock,
            t.clock_info.reset_count,
            t.clock_info.restart_count,
            t.clock_info.safe
        );
        Ok(())
    })
}
