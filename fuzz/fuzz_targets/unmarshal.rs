//! Drives one `Reader` through an input-chosen sequence of `Unmarshal` impls
//! and `Reader` primitives until the input runs out or a parse fails.
//!
//! Covers every `Unmarshal` impl in the crate (primitives, attributes,
//! capability data, the `TPMT_PUBLIC` / `TPMT_SENSITIVE` / `TPMS_NV_PUBLIC` /
//! `TPMS_CONTEXT` structures and their scheme unions, `TPMS_ATTEST`,
//! `TPMT_SIGNATURE`, tickets, ECC points, PCR results) plus the
//! size-prefixed `unmarshal_2b` readers and `Ticket::unmarshal_tagged`.
//!
//! Invariants checked: nothing panics, the cursor never moves backwards or
//! past the end, and every type that also implements `Marshal` re-encodes to
//! exactly the bytes it consumed (for the `TPM2B` readers, including the
//! size prefix).

#![no_main]

use libfuzzer_sys::fuzz_target;
use purecrypto_tpm::commands::misc::{
    ClockInfo, HashResult, HashcheckTicket, TestResult, TimeInfo,
};
use purecrypto_tpm::commands::pcr::{PcrAllocateResult, TaggedDigest, read_digest_values};
use purecrypto_tpm::marshal::{Marshal, Reader, Unmarshal};
use purecrypto_tpm::types::attest::{self, Attest};
use purecrypto_tpm::types::attributes::{ObjectAttributes, SessionAttributes};
use purecrypto_tpm::types::capability::{
    AlgProperty, Capabilities, CapabilityPage, CommandAttributes, TaggedPcrSelect, TaggedProperty,
};
use purecrypto_tpm::types::constants::{Alg, st};
use purecrypto_tpm::types::handles::Handle;
use purecrypto_tpm::types::nv::{NvAttributes, NvPublic};
use purecrypto_tpm::types::sensitive::Sensitive;
use purecrypto_tpm::types::signature::{
    EccPoint, KeyExchangeScheme, RsaDecryptScheme, SigScheme, Signature, Ticket,
};
use purecrypto_tpm::types::structures::{
    AsymScheme, Buffer, Context, KdfScheme, KeyedHashScheme, PcrSelection, PcrSelectionList,
    Public, SymDefObject,
};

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

/// A size-prefixed (`TPM2B_*`) parse: on success, `wrap` must re-emit
/// exactly the consumed bytes, size prefix included.
fn round_trip_2b<T>(
    r: &mut Reader<'_>,
    all: &[u8],
    parse: impl FnOnce(&mut Reader<'_>) -> purecrypto_tpm::Result<T>,
    wrap: impl FnOnce(&T, &mut Vec<u8>) -> bool,
) -> bool {
    let start = r.pos();
    match parse(r) {
        Ok(v) => {
            let mut out = Vec::new();
            if wrap(&v, &mut out) {
                assert_eq!(out, &all[start..r.pos()], "2B round-trip mismatch");
            }
            true
        }
        Err(_) => false,
    }
}

/// Applies one operation; returns `false` once a parse fails.
fn step(op: u8, r: &mut Reader<'_>, all: &[u8]) -> bool {
    match op % 54 {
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
        29 => r.take(2).is_ok(),
        30 => round_trip::<SymDefObject>(r, all),
        31 => round_trip::<AsymScheme>(r, all),
        32 => round_trip::<KeyedHashScheme>(r, all),
        33 => round_trip::<KdfScheme>(r, all),
        34 => round_trip::<Public>(r, all),
        35 => round_trip::<Context>(r, all),
        36 => round_trip::<NvAttributes>(r, all),
        37 => round_trip::<NvPublic>(r, all),
        38 => round_trip::<Sensitive>(r, all),
        39 => round_trip::<SigScheme>(r, all),
        40 => round_trip::<Signature>(r, all),
        41 => round_trip::<Ticket>(r, all),
        42 => round_trip::<EccPoint>(r, all),
        43 => round_trip::<KeyExchangeScheme>(r, all),
        44 => round_trip::<RsaDecryptScheme>(r, all),
        45 => round_trip::<attest::ClockInfo>(r, all),
        46 => round_trip::<Attest>(r, all),
        47 => parse::<PcrAllocateResult>(r),
        48 => round_trip_2b(r, all, Public::unmarshal_2b, |p, out| {
            p.wrap_2b(out);
            true
        }),
        49 => round_trip_2b(r, all, NvPublic::unmarshal_2b, |p, out| {
            p.marshal_2b(out).is_ok()
        }),
        50 => round_trip_2b(r, all, Sensitive::unmarshal_2b, |s, out| {
            s.wrap_2b(out).is_ok()
        }),
        51 => round_trip_2b(r, all, EccPoint::unmarshal_2b, |p, out| {
            p.wrap_2b(out).is_ok()
        }),
        52 => {
            // The tag to demand comes from the input too.
            let tag = match r.u8() {
                Ok(b) => {
                    [st::HASHCHECK, st::VERIFIED, st::CREATION, st::AUTH_SECRET][b as usize % 4]
                }
                Err(_) => return false,
            };
            let start = r.pos();
            match Ticket::unmarshal_tagged(r, tag) {
                Ok(t) => {
                    assert_eq!(t.tag, tag);
                    assert_eq!(t.to_bytes(), &all[start..r.pos()]);
                    true
                }
                Err(_) => false,
            }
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
