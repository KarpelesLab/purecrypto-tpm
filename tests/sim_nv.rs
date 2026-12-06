//! NV storage integration tests against a running TPM simulator.
//!
//! Skipped unless `PURECRYPTO_TPM_SIM` names the simulator's data socket (see
//! `tests/simulator.rs`). Each test uses its own owner-range index and
//! deletes any leftover copy first, so the suite is re-runnable even after an
//! earlier run failed midway.
#![cfg(feature = "simulator")]

mod common;

use common::connect;
use purecrypto::hash::{Digest, Sha256};
use purecrypto_tpm::commands::nv::NvAuthHandle;
use purecrypto_tpm::transport::SimulatorTransport;
use purecrypto_tpm::types::constants::{Alg, rh};
use purecrypto_tpm::types::handles::Handle;
use purecrypto_tpm::types::nv::{NvAttributes, NvIndex, NvPublic, NvType};
use purecrypto_tpm::{Auth, Error, Tpm};

/// `TPM_RC_NV_LOCKED` (Part 2, §6.6.3).
const RC_NV_LOCKED: u32 = 0x148;

const OWNER: Handle = Handle(rh::OWNER);

/// Deletes `handle` if it exists (owner-authorized), then defines `public`.
fn fresh(tpm: &mut Tpm<SimulatorTransport>, public: &NvPublic, auth_value: &[u8]) -> NvIndex {
    if let Ok(old) = tpm.nv_read_public(public.nv_index) {
        tpm.nv_undefine_space(OWNER, &old, &mut Auth::Password(b""))
            .expect("undefine leftover index");
    }
    tpm.nv_define_space(OWNER, auth_value, public, &mut Auth::Password(b""))
        .expect("nv_define_space")
}

fn undefine(tpm: &mut Tpm<SimulatorTransport>, index: &NvIndex) {
    tpm.nv_undefine_space(OWNER, index, &mut Auth::Password(b""))
        .expect("nv_undefine_space");
    assert!(tpm.nv_read_public(index.handle()).is_err());
}

fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 7 + i / 251) as u8).collect()
}

fn is_rc(e: &Error, rc: u32) -> bool {
    matches!(e, Error::Tpm(r) if r.base().raw() == rc)
}

/// Asserts the TPM's view of `index` (attributes and Name) matches ours.
fn assert_synced(tpm: &mut Tpm<SimulatorTransport>, index: &NvIndex) {
    let tpm_view = tpm.nv_read_public(index.handle()).expect("nv_read_public");
    assert_eq!(tpm_view.public(), index.public());
    assert_eq!(tpm_view.name(), index.name());
}

#[test]
fn ordinary_multi_chunk_owner_password() {
    let Some((mut tpm, _guard)) = connect() else {
        return;
    };
    let max = tpm.nv_buffer_max().expect("nv_buffer_max") as usize;
    assert!(max > 0);
    eprintln!("TPM_PT_NV_BUFFER_MAX = {max}");
    // More than one chunk, but within swtpm's 2048-byte MAX_NV_INDEX_SIZE.
    let size = (max + max / 2 + 3).min(2048);
    assert!(size > max);

    let attrs = NvAttributes::new(NvType::Ordinary)
        | NvAttributes::OWNERWRITE
        | NvAttributes::OWNERREAD
        | NvAttributes::NO_DA;
    let public = NvPublic::new(Handle(0x0150_0010), Alg::SHA256, attrs, size as u16);
    let mut idx = fresh(&mut tpm, &public, b"");

    // Public area and Name before any write.
    assert_synced(&mut tpm, &idx);
    assert!(!idx.attributes().contains(NvAttributes::WRITTEN));
    let name_before = idx.name().to_vec();

    let data = pattern(size);
    let pw = &mut Auth::Password(b"");
    tpm.nv_write(NvAuthHandle::Owner, &mut idx, &data, 0, pw)
        .expect("nv_write");
    assert!(idx.attributes().contains(NvAttributes::WRITTEN));
    assert_ne!(idx.name(), &name_before[..], "WRITTEN must change the Name");
    assert_synced(&mut tpm, &idx);

    let back = tpm
        .nv_read(NvAuthHandle::Owner, &idx, size as u16, 0, pw)
        .expect("nv_read");
    assert_eq!(back, data);

    // Partial overwrite and a read straddling the chunk boundary.
    let patch = [0xA5u8; 40];
    let off = max - 20;
    tpm.nv_write(NvAuthHandle::Owner, &mut idx, &patch, off as u16, pw)
        .expect("nv_write patch");
    let mid = tpm
        .nv_read(NvAuthHandle::Owner, &idx, 60, (off - 10) as u16, pw)
        .expect("nv_read mid");
    assert_eq!(&mid[..10], &data[off - 10..off]);
    assert_eq!(&mid[10..50], &patch);
    assert_eq!(&mid[50..], &data[off + 40..off + 50]);

    undefine(&mut tpm, &idx);
}

#[test]
fn counter_increments() {
    let Some((mut tpm, _guard)) = connect() else {
        return;
    };
    let attrs = NvAttributes::new(NvType::Counter)
        | NvAttributes::OWNERWRITE
        | NvAttributes::OWNERREAD
        | NvAttributes::NO_DA;
    let public = NvPublic::new(Handle(0x0150_0011), Alg::SHA256, attrs, 8);
    let mut idx = fresh(&mut tpm, &public, b"");
    let pw = &mut Auth::Password(b"");

    // An unwritten counter cannot be read.
    assert!(tpm.nv_read_u64(NvAuthHandle::Owner, &idx, pw).is_err());

    tpm.nv_increment(NvAuthHandle::Owner, &mut idx, pw)
        .expect("increment");
    let v1 = tpm
        .nv_read_u64(NvAuthHandle::Owner, &idx, pw)
        .expect("read");
    tpm.nv_increment(NvAuthHandle::Owner, &mut idx, pw)
        .expect("increment");
    tpm.nv_increment(NvAuthHandle::Owner, &mut idx, pw)
        .expect("increment");
    let v3 = tpm
        .nv_read_u64(NvAuthHandle::Owner, &idx, pw)
        .expect("read");
    assert_eq!(v3, v1 + 2);
    // The raw bytes are the big-endian encoding.
    let raw = tpm
        .nv_read(NvAuthHandle::Owner, &idx, 8, 0, pw)
        .expect("raw read");
    assert_eq!(raw, v3.to_be_bytes());
    assert_synced(&mut tpm, &idx);

    undefine(&mut tpm, &idx);
}

#[test]
fn extend_index() {
    let Some((mut tpm, _guard)) = connect() else {
        return;
    };
    let attrs = NvAttributes::new(NvType::Extend)
        | NvAttributes::OWNERWRITE
        | NvAttributes::OWNERREAD
        | NvAttributes::NO_DA;
    let public = NvPublic::new(Handle(0x0150_0012), Alg::SHA256, attrs, 32);
    let mut idx = fresh(&mut tpm, &public, b"");
    let pw = &mut Auth::Password(b"");

    let mut expect = [0u8; 32];
    for msg in [&b"first"[..], &b"second measurement"[..]] {
        tpm.nv_extend(NvAuthHandle::Owner, &mut idx, msg, pw)
            .expect("extend");
        let mut h = Sha256::new();
        h.update(&expect);
        h.update(msg);
        expect.copy_from_slice(h.finalize().as_ref());
    }
    let v = tpm
        .nv_read(NvAuthHandle::Owner, &idx, 32, 0, pw)
        .expect("read");
    assert_eq!(v, expect);
    assert_synced(&mut tpm, &idx);

    undefine(&mut tpm, &idx);
}

#[test]
fn bits_index() {
    let Some((mut tpm, _guard)) = connect() else {
        return;
    };
    let attrs = NvAttributes::new(NvType::Bits)
        | NvAttributes::OWNERWRITE
        | NvAttributes::OWNERREAD
        | NvAttributes::NO_DA;
    let public = NvPublic::new(Handle(0x0150_0013), Alg::SHA256, attrs, 8);
    let mut idx = fresh(&mut tpm, &public, b"");
    let pw = &mut Auth::Password(b"");

    tpm.nv_set_bits(NvAuthHandle::Owner, &mut idx, 0x1, pw)
        .expect("set bits");
    tpm.nv_set_bits(NvAuthHandle::Owner, &mut idx, 0x8000_0000_0000_0100, pw)
        .expect("set bits");
    let v = tpm
        .nv_read_u64(NvAuthHandle::Owner, &idx, pw)
        .expect("read");
    assert_eq!(v, 0x8000_0000_0000_0101);

    undefine(&mut tpm, &idx);
}

#[test]
fn write_and_read_locks() {
    let Some((mut tpm, _guard)) = connect() else {
        return;
    };
    let attrs = NvAttributes::new(NvType::Ordinary)
        | NvAttributes::OWNERWRITE
        | NvAttributes::OWNERREAD
        | NvAttributes::WRITE_STCLEAR
        | NvAttributes::READ_STCLEAR
        | NvAttributes::NO_DA;
    let public = NvPublic::new(Handle(0x0150_0014), Alg::SHA256, attrs, 16);
    let mut idx = fresh(&mut tpm, &public, b"");
    let pw = &mut Auth::Password(b"");

    tpm.nv_write(NvAuthHandle::Owner, &mut idx, b"before the lock!", 0, pw)
        .expect("write");
    tpm.nv_write_lock(NvAuthHandle::Owner, &mut idx, pw)
        .expect("write lock");
    assert!(idx.attributes().contains(NvAttributes::WRITELOCKED));
    assert_synced(&mut tpm, &idx);

    let e = tpm
        .nv_write(NvAuthHandle::Owner, &mut idx, b"after", 0, pw)
        .expect_err("write after lock must fail");
    assert!(is_rc(&e, RC_NV_LOCKED), "{e}");
    // Still readable.
    let v = tpm
        .nv_read(NvAuthHandle::Owner, &idx, 16, 0, pw)
        .expect("read");
    assert_eq!(v, b"before the lock!");

    tpm.nv_read_lock(NvAuthHandle::Owner, &mut idx, pw)
        .expect("read lock");
    assert!(idx.attributes().contains(NvAttributes::READLOCKED));
    assert_synced(&mut tpm, &idx);
    let e = tpm
        .nv_read(NvAuthHandle::Owner, &idx, 16, 0, pw)
        .expect_err("read after lock must fail");
    assert!(is_rc(&e, RC_NV_LOCKED), "{e}");

    undefine(&mut tpm, &idx);
}

#[test]
fn global_write_lock() {
    let Some((mut tpm, _guard)) = connect() else {
        return;
    };
    let attrs = NvAttributes::new(NvType::Ordinary)
        | NvAttributes::OWNERWRITE
        | NvAttributes::OWNERREAD
        | NvAttributes::GLOBALLOCK
        | NvAttributes::NO_DA;
    let public = NvPublic::new(Handle(0x0150_0015), Alg::SHA256, attrs, 8);
    let mut idx = fresh(&mut tpm, &public, b"");
    let pw = &mut Auth::Password(b"");

    tpm.nv_write(NvAuthHandle::Owner, &mut idx, b"12345678", 0, pw)
        .expect("write");
    tpm.nv_global_write_lock(OWNER, pw)
        .expect("global write lock");
    // The host copy cannot know; the TPM now reports WRITELOCKED.
    let mut idx = tpm.nv_read_public(idx.handle()).expect("refresh");
    assert!(idx.attributes().contains(NvAttributes::WRITELOCKED));
    let e = tpm
        .nv_write(NvAuthHandle::Owner, &mut idx, b"x", 0, pw)
        .expect_err("write after global lock must fail");
    assert!(is_rc(&e, RC_NV_LOCKED), "{e}");

    undefine(&mut tpm, &idx);
}

#[test]
fn index_auth_password() {
    let Some((mut tpm, _guard)) = connect() else {
        return;
    };
    let attrs = NvAttributes::new(NvType::Ordinary)
        | NvAttributes::AUTHWRITE
        | NvAttributes::AUTHREAD
        | NvAttributes::NO_DA;
    let public = NvPublic::new(Handle(0x0150_0016), Alg::SHA256, attrs, 32);
    let mut idx = fresh(&mut tpm, &public, b"nv-secret");

    let data = pattern(32);
    tpm.nv_write(
        NvAuthHandle::Index,
        &mut idx,
        &data,
        0,
        &mut Auth::Password(b"nv-secret"),
    )
    .expect("write with index auth");
    let v = tpm
        .nv_read(
            NvAuthHandle::Index,
            &idx,
            32,
            0,
            &mut Auth::Password(b"nv-secret"),
        )
        .expect("read with index auth");
    assert_eq!(v, data);

    // Wrong auth is rejected (NO_DA keeps this from tripping the lockout).
    assert!(
        tpm.nv_read(
            NvAuthHandle::Index,
            &idx,
            32,
            0,
            &mut Auth::Password(b"wrong")
        )
        .is_err()
    );
    // Owner may not read: OWNERREAD is not set.
    assert!(
        tpm.nv_read(NvAuthHandle::Owner, &idx, 32, 0, &mut Auth::Password(b""))
            .is_err()
    );

    undefine(&mut tpm, &idx);
}

/// Shared body for the HMAC tests: a multi-chunk first write (so the Name
/// changes between chunks of one call), a second write, and a read — all over
/// one HMAC session.
fn hmac_round_trip(handle: u32, auth_handle: NvAuthHandle, index_auth: &[u8], hmac_auth: &[u8]) {
    let Some((mut tpm, _guard)) = connect() else {
        return;
    };
    let max = tpm.nv_buffer_max().expect("nv_buffer_max") as usize;
    let size = (max + 100).min(2048);
    let attrs = NvAttributes::new(NvType::Ordinary)
        | NvAttributes::OWNERWRITE
        | NvAttributes::OWNERREAD
        | NvAttributes::AUTHWRITE
        | NvAttributes::AUTHREAD
        | NvAttributes::NO_DA;
    let public = NvPublic::new(Handle(handle), Alg::SHA256, attrs, size as u16);
    let mut idx = fresh(&mut tpm, &public, index_auth);
    let name_before = idx.name().to_vec();

    let mut session = tpm.start_hmac_session(Alg::SHA256).expect("session");
    let data = pattern(size);
    {
        let mut auth = Auth::Session {
            session: &mut session,
            auth_value: hmac_auth,
        };
        tpm.nv_write(auth_handle, &mut idx, &data, 0, &mut auth)
            .expect("hmac write (Name changes after first chunk)");
        assert_ne!(idx.name(), &name_before[..]);
        tpm.nv_write(auth_handle, &mut idx, b"again", 3, &mut auth)
            .expect("hmac write with the written Name");
        let back = tpm
            .nv_read(auth_handle, &idx, size as u16, 0, &mut auth)
            .expect("hmac read");
        let mut expect = data.clone();
        expect[3..8].copy_from_slice(b"again");
        assert_eq!(back, expect);
    }
    assert_synced(&mut tpm, &idx);
    tpm.flush_context(session.handle()).expect("flush session");

    // Undefine over an HMAC session too: owner auth, both Names in cpHash.
    let mut session = tpm.start_hmac_session(Alg::SHA256).expect("session");
    tpm.nv_undefine_space(
        OWNER,
        &idx,
        &mut Auth::Session {
            session: &mut session,
            auth_value: b"",
        },
    )
    .expect("hmac undefine");
    tpm.flush_context(session.handle()).expect("flush session");
    assert!(tpm.nv_read_public(idx.handle()).is_err());
}

#[test]
fn owner_auth_hmac_session() {
    hmac_round_trip(0x0150_0017, NvAuthHandle::Owner, b"unused-idx-pw", b"");
}

#[test]
fn index_auth_hmac_session() {
    hmac_round_trip(0x0150_0018, NvAuthHandle::Index, b"idx-hmac", b"idx-hmac");
}

#[test]
fn define_rejects_state_bits() {
    let Some((mut tpm, _guard)) = connect() else {
        return;
    };
    let attrs = NvAttributes::new(NvType::Ordinary)
        | NvAttributes::OWNERWRITE
        | NvAttributes::OWNERREAD
        | NvAttributes::WRITTEN;
    let public = NvPublic::new(Handle(0x0150_0019), Alg::SHA256, attrs, 8);
    assert!(matches!(
        tpm.nv_define_space(OWNER, b"", &public, &mut Auth::Password(b"")),
        Err(Error::Usage(_))
    ));
}
