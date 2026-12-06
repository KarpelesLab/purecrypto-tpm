//! Shared pieces of the fuzz targets: a scripted transport that replays
//! response frames cut from the fuzz input, a deterministic RNG, and fixed
//! arguments for the command methods.
//!
//! Included with `#[path = "common/mod.rs"] mod common;` (each fuzz target is
//! its own binary), so not every target uses every item.

#![allow(dead_code)]

use purecrypto::rng::{CryptoRng, RngCore};
use purecrypto_tpm::session::{Session, SessionCipher, SessionType};
use purecrypto_tpm::transport::Transport;
use purecrypto_tpm::types::attributes::SessionAttributes;
use purecrypto_tpm::types::constants::Alg;
use purecrypto_tpm::types::handles::Handle;
use purecrypto_tpm::types::nv::{NvAttributes, NvIndex, NvPublic, NvType};
use purecrypto_tpm::{Error, Result};

/// A transport that answers each command with the next frame of a script.
///
/// The script is the fuzz input cut into frames by each frame's own
/// `responseSize` header field (bytes 2..6), clamped to what is left, so a
/// valid TPM response is a valid one-frame script and several concatenated
/// responses drive a multi-command method. Once the script runs out the last
/// frame is replayed forever: paging and retry loops must stop on their own.
pub struct Script<'a> {
    rest: &'a [u8],
    last: Option<&'a [u8]>,
    /// How many commands were sent.
    pub sent: usize,
}

impl<'a> Script<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Script {
            rest: data,
            last: None,
            sent: 0,
        }
    }

    /// The next response frame.
    pub fn next_frame(&mut self) -> Option<&'a [u8]> {
        if !self.rest.is_empty() {
            let declared = match self.rest.get(2..6) {
                Some(b) => u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as usize,
                None => self.rest.len(),
            };
            let n = declared.clamp(1, self.rest.len());
            let (frame, rest) = self.rest.split_at(n);
            self.rest = rest;
            self.last = Some(frame);
        }
        self.last
    }
}

impl Transport for Script<'_> {
    fn transmit(&mut self, _command: &[u8]) -> Result<Vec<u8>> {
        self.sent += 1;
        // No method needs anywhere near this many commands (the largest,
        // a 64 KiB NV read in minimal chunks, takes a few hundred): more
        // means a loop that only an I/O error would stop.
        assert!(self.sent <= 5_000, "runaway command loop");
        self.next_frame()
            .map(<[u8]>::to_vec)
            .ok_or_else(|| Error::Transport(String::from("script: no response")))
    }
}

/// An "RNG" that returns a fixed byte. Deterministic, so fuzz runs are
/// reproducible, and predictable, so a harness can recompute the
/// `nonceCaller`s a command carried.
#[derive(Clone, Copy)]
pub struct FixedRng(pub u8);

impl RngCore for FixedRng {
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        dest.fill(self.0);
    }
}

impl CryptoRng for FixedRng {}

/// The byte [`FixedRng`] fills nonces with in the response targets.
pub const NONCE_BYTE: u8 = 0x5A;

/// Builds a valid response frame: `tag || size || TPM_RC_SUCCESS || body`.
pub fn frame(tag: u16, body: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(10 + body.len());
    v.extend_from_slice(&tag.to_be_bytes());
    v.extend_from_slice(&((10 + body.len()) as u32).to_be_bytes());
    v.extend_from_slice(&0u32.to_be_bytes());
    v.extend_from_slice(body);
    v
}

/// A small cursor over fuzz bytes for picking options; reads past the end
/// yield zeros.
pub struct Picker<'a>(pub &'a [u8]);

impl<'a> Picker<'a> {
    pub fn u8(&mut self) -> u8 {
        match self.0.split_first() {
            Some((&b, rest)) => {
                self.0 = rest;
                b
            }
            None => 0,
        }
    }

    pub fn u16(&mut self) -> u16 {
        u16::from_be_bytes([self.u8(), self.u8()])
    }

    pub fn bool(&mut self) -> bool {
        self.u8() & 1 != 0
    }

    /// Up to `max` bytes, length taken from the next byte.
    pub fn bytes(&mut self, max: usize) -> &'a [u8] {
        let n = (self.u8() as usize % (max + 1)).min(self.0.len());
        let (b, rest) = self.0.split_at(n);
        self.0 = rest;
        b
    }

    pub fn rest(&mut self) -> &'a [u8] {
        core::mem::take(&mut self.0)
    }
}

/// A hash algorithm from a selector byte (mostly valid ones).
pub fn hash_alg(sel: u8) -> Alg {
    match sel % 6 {
        0 => Alg::SHA1,
        1 | 5 => Alg::SHA256,
        2 => Alg::SHA384,
        3 => Alg::SHA512,
        _ => Alg::SM3_256,
    }
}

/// A fixed, valid NV index (ordinary, owner read/write).
pub fn nv_index(t: NvType) -> NvIndex {
    let attrs = NvAttributes::new(t)
        | NvAttributes::OWNERWRITE
        | NvAttributes::OWNERREAD
        | NvAttributes::AUTHREAD
        | NvAttributes::AUTHWRITE;
    let size = match t {
        NvType::Ordinary => 64,
        NvType::Extend => 32,
        _ => 8,
    };
    NvIndex::from_public(NvPublic::new(Handle(0x0150_0001), Alg::SHA256, attrs, size))
        .expect("valid NV public")
}

/// A fixed session with a non-empty session key (bound auth + salt).
pub fn session(kind: SessionType, attrs: SessionAttributes, cipher: SessionCipher) -> Session {
    purecrypto_tpm::__fuzz::session(
        Handle(0x0300_0000),
        Alg::SHA256,
        vec![0x11; 32],
        vec![0x22; 32],
        attrs,
        b"bind",
        &[],
        b"salt",
        cipher,
        kind,
    )
    .expect("valid session")
}

/// Exercises `Display`/`Debug` of an error (cheap, and they format
/// device-supplied strings).
pub fn touch<T>(r: &Result<T>) {
    match r {
        Err(e) => {
            let s = format!("{e} {e:?}");
            // `FUZZ_DEBUG=1` shows each outcome, to check a harness reaches
            // the paths it means to when running single inputs.
            if std::env::var_os("FUZZ_DEBUG").is_some() {
                eprintln!("-> {s}");
            }
        }
        Ok(_) => {
            if std::env::var_os("FUZZ_DEBUG").is_some() {
                eprintln!("-> ok");
            }
        }
    }
}

pub mod drivers;

/// The layout of a response-target input: `which || flags || n || extra[n]
/// || script`. `which` picks the command method, `flags` toggles harness
/// options, `extra` is a fuzz-chosen argument for the few methods that take
/// one, and the script is the TPM's replies (see [`Script`]).
pub struct Input<'a> {
    pub which: u8,
    pub flags: u8,
    pub extra: &'a [u8],
    pub script: &'a [u8],
}

impl<'a> Input<'a> {
    pub fn parse(data: &'a [u8]) -> Option<Self> {
        let (&which, rest) = data.split_first()?;
        let (&flags, rest) = rest.split_first()?;
        let (&n, rest) = rest.split_first()?;
        let n = (n as usize).min(rest.len());
        let (extra, script) = rest.split_at(n);
        Some(Input {
            which,
            flags,
            extra,
            script,
        })
    }

    /// The inverse of [`parse`](Self::parse), for building seeds.
    pub fn encode(which: u8, flags: u8, extra: &[u8], script: &[u8]) -> Vec<u8> {
        let extra = &extra[..extra.len().min(255)];
        let mut v = vec![which, flags, extra.len() as u8];
        v.extend_from_slice(extra);
        v.extend_from_slice(script);
        v
    }
}

/// A `Tpm` over a [`Script`] with the fixed RNG installed.
pub fn scripted_tpm(script: &[u8]) -> purecrypto_tpm::Tpm<Script<'_>> {
    purecrypto_tpm::Tpm::new(Script::new(script)).with_rng(FixedRng(NONCE_BYTE))
}
