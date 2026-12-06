//! Drives one `Reader` through an input-chosen sequence of `Unmarshal` impls
//! and `Reader` primitives until the input runs out or a parse fails.
//!
//! Invariants checked: nothing panics, the cursor never moves backwards or
//! past the end, and every type that also implements `Marshal` re-encodes to
//! exactly the bytes it consumed.

#![no_main]

use libfuzzer_sys::fuzz_target;
use purecrypto_tpm::commands::misc::{
    ClockInfo, HashResult, HashcheckTicket, TestResult, TimeInfo,
};
use purecrypto_tpm::commands::pcr::{TaggedDigest, read_digest_values};
use purecrypto_tpm::marshal::{Marshal, Reader, Unmarshal};
use purecrypto_tpm::types::attributes::{ObjectAttributes, SessionAttributes};
use purecrypto_tpm::types::capability::{
    AlgProperty, Capabilities, CapabilityPage, CommandAttributes, TaggedPcrSelect, TaggedProperty,
};
use purecrypto_tpm::types::constants::Alg;
use purecrypto_tpm::types::handles::Handle;
use purecrypto_tpm::types::structures::{Buffer, PcrSelection, PcrSelectionList};

/// Parses a `T` and, on success, checks it re-marshals to the consumed bytes.
fn round_trip<T: Unmarshal + Marshal>(r: &mut Reader<'_>, all: &[u8]) -> bool {
    let start = r.pos();
    match T::unmarshal(r) {
        Ok(v) => {
            assert_eq!(v.to_bytes(), &all[start..r.pos()], "round-trip mismatch");
            true
        }
        Err(_) => false,
    }
}

fn parse<T: Unmarshal>(r: &mut Reader<'_>) -> bool {
    T::unmarshal(r).is_ok()
}

/// Applies one operation; returns `false` once a parse fails.
fn step(op: u8, r: &mut Reader<'_>, all: &[u8]) -> bool {
    match op % 30 {
        0 => round_trip::<u8>(r, all),
        1 => round_trip::<u16>(r, all),
        2 => round_trip::<u32>(r, all),
        3 => round_trip::<u64>(r, all),
        4 => round_trip::<Alg>(r, all),
        5 => round_trip::<Handle>(r, all),
        6 => round_trip::<ObjectAttributes>(r, all),
        7 => round_trip::<SessionAttributes>(r, all),
        8 => round_trip::<Buffer>(r, all),
        9 => round_trip::<PcrSelection>(r, all),
        10 => round_trip::<PcrSelectionList>(r, all),
        11 => parse::<AlgProperty>(r),
        12 => parse::<CommandAttributes>(r),
        13 => parse::<TaggedProperty>(r),
        14 => parse::<TaggedPcrSelect>(r),
        15 => parse::<Capabilities>(r),
        16 => parse::<CapabilityPage>(r),
        17 => parse::<ClockInfo>(r),
        18 => parse::<TimeInfo>(r),
        19 => parse::<TestResult>(r),
        20 => parse::<HashcheckTicket>(r),
        21 => parse::<HashResult>(r),
        22 => parse::<TaggedDigest>(r),
        23 => read_digest_values(r).is_ok(),
        24 => r.tpm2b().is_ok(),
        25 => match r.tpm2b_reader() {
            // Recurse into the nested buffer with the remaining ops it holds.
            Ok(mut sub) => {
                let inner = sub.take(sub.remaining()).unwrap();
                run(inner);
                true
            }
            Err(_) => false,
        },
        26 => r.list_count(4).is_ok(),
        27 => {
            let n = r.u8().map(usize::from).unwrap_or(0);
            r.sub(n).is_ok()
        }
        28 => {
            let _ = r.expect_end();
            true
        }
        _ => r.take(1).is_ok(),
    }
}

/// Interprets `data` as `op, payload...`: the first byte picks the operation
/// sequence seed, the rest is parsed.
fn run(data: &[u8]) {
    let Some((&ops, body)) = data.split_first() else {
        return;
    };
    let mut r = Reader::new(body);
    let mut op = ops;
    let mut last = 0;
    for _ in 0..64 {
        if !step(op, &mut r, body) {
            break;
        }
        assert!(r.pos() >= last && r.pos() <= body.len());
        assert_eq!(r.remaining(), body.len() - r.pos());
        last = r.pos();
        if r.is_empty() {
            break;
        }
        // Next op: mix in the byte under the cursor so different inputs take
        // different paths.
        op = op.wrapping_mul(31).wrapping_add(body[r.pos()]);
    }
}

fuzz_target!(|data: &[u8]| run(data));
