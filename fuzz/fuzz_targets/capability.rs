//! `TPM2_GetCapability` response decoding: the full parameter area
//! (`moreData || TPMS_CAPABILITY_DATA`) and each `TPMU_CAPABILITIES` member
//! decoded directly under every capability selector.
//!
//! Invariants: nothing panics, and a successfully decoded page reports the
//! capability code it was decoded from.

#![no_main]

use libfuzzer_sys::fuzz_target;
use purecrypto_tpm::types::capability::{Capabilities, CapabilityPage, TpmPropertyList};

fuzz_target!(|data: &[u8]| {
    if let Ok(page) = CapabilityPage::from_response(data) {
        let code = u32::from_be_bytes([data[1], data[2], data[3], data[4]]);
        assert_eq!(page.capabilities.capability(), code);
        if let Capabilities::TpmProperties(v) = page.capabilities {
            let list = TpmPropertyList(v);
            let _ = list.vendor_string();
            let _ = list.manufacturer().map(|m| m.to_string());
            let _ = list.firmware_version();
        } else if let Capabilities::PcrProperties(v) = page.capabilities {
            for p in &v {
                let _ = p.pcrs().count();
                let _ = p.is_selected(u32::MAX);
            }
        }
    }

    // The union body alone, under every modelled selector plus one unknown.
    for cap in 0u32..=0x0B {
        if let Ok(c) = Capabilities::decode(cap, data) {
            assert_eq!(c.capability(), cap);
        }
    }
});
