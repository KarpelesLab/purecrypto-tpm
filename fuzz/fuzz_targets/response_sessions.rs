//! The response authorization area of `Tpm::run` with HMAC and policy
//! sessions active: response HMAC verification, the nonce chain, the
//! `continueSession` bookkeeping, response parameter decryption (AES-CFB
//! and XOR) and the session / command audit digests.
//!
//! Fuzz bytes configure the sessions (type, hash, cipher, attributes, salt,
//! bind, a `PolicyAuthValue` / `PolicyPassword` prelude, an extra
//! encryption/audit session) and pick a command. The transport plays the
//! TPM: it mirrors the session keys (the RNG is fixed, so the
//! `nonceCaller`s are known) and, for each reply, either sends raw fuzz
//! bytes or builds a well-formed reply from fuzz-chosen handles, parameters,
//! nonces and attributes with *correct* response HMACs and optionally
//! encrypted first parameter, then optionally corrupts it. So the HMAC
//! check passes often enough for the decrypt, audit and result-parsing
//! paths behind it to be reached. Invariant: nothing panics.

#![no_main]

#[path = "common/mod.rs"]
mod common;

use common::{NONCE_BYTE, Picker, drivers::NAME, hash_alg, nv_index, touch};
use libfuzzer_sys::fuzz_target;
use purecrypto::cipher::{Aes128, Aes256, Cfb};
use purecrypto::hash::{Digest, Hmac, Sha1, Sha256, Sha384, Sha512, Sm3};
use purecrypto_tpm::commands::audit::CommandAuditTracker;
use purecrypto_tpm::commands::nv::NvAuthHandle;
use purecrypto_tpm::commands::policy::PolicyAuthArgs;
use purecrypto_tpm::session::{Session, SessionCipher, SessionType, permanent_name};
use purecrypto_tpm::transport::Transport;
use purecrypto_tpm::types::attributes::SessionAttributes;
use purecrypto_tpm::types::constants::{Alg, cc, rh, st};
use purecrypto_tpm::types::handles::Handle;
use purecrypto_tpm::types::nv::NvType;
use purecrypto_tpm::types::signature::{SigScheme, Ticket};
use purecrypto_tpm::types::structures::{
    Buffer, PcrSelection, PcrSelectionList, Public, SensitiveCreate,
};
use purecrypto_tpm::{Auth, Error, Result, Tpm};

// ----- harness-side crypto (the TPM's half) --------------------------------

fn hmac(alg: Alg, key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
    fn run<D: Digest>(key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
        let mut m = Hmac::<D>::new(key);
        for p in parts {
            m.update(p);
        }
        m.finalize().as_ref().to_vec()
    }
    match alg {
        Alg::SHA1 => run::<Sha1>(key, parts),
        Alg::SHA384 => run::<Sha384>(key, parts),
        Alg::SHA512 => run::<Sha512>(key, parts),
        Alg::SM3_256 => run::<Sm3>(key, parts),
        _ => run::<Sha256>(key, parts),
    }
}

fn hash(alg: Alg, parts: &[&[u8]]) -> Vec<u8> {
    fn run<D: Digest>(parts: &[&[u8]]) -> Vec<u8> {
        let mut h = D::new();
        for p in parts {
            h.update(p);
        }
        h.finalize().as_ref().to_vec()
    }
    match alg {
        Alg::SHA1 => run::<Sha1>(parts),
        Alg::SHA384 => run::<Sha384>(parts),
        Alg::SHA512 => run::<Sha512>(parts),
        Alg::SM3_256 => run::<Sm3>(parts),
        _ => run::<Sha256>(parts),
    }
}

fn kdfa(alg: Alg, key: &[u8], label: &[u8], u: &[u8], v: &[u8], bits: u32) -> Vec<u8> {
    let len = (bits as usize).div_ceil(8);
    let mut out = Vec::new();
    let mut i = 0u32;
    while out.len() < len {
        i += 1;
        out.extend(hmac(
            alg,
            key,
            &[&i.to_be_bytes(), label, &[0], u, v, &bits.to_be_bytes()],
        ));
    }
    out.truncate(len);
    if bits % 8 != 0 {
        out[0] &= 0xFF >> (8 - bits % 8);
    }
    out
}

fn strip(a: &[u8]) -> &[u8] {
    let end = a.iter().rposition(|&b| b != 0).map_or(0, |i| i + 1);
    &a[..end]
}

fn bound_entity(name: &[u8], auth: &[u8]) -> Vec<u8> {
    let mut e = name.to_vec();
    for (b, a) in e.iter_mut().zip(strip(auth)) {
        *b ^= a;
    }
    e
}

fn digest_len(alg: Alg) -> usize {
    alg.digest_size().filter(|&n| n > 0).unwrap_or(32)
}

// ----- the session mirror ---------------------------------------------------

/// What the harness knows about one session.
#[derive(Clone)]
struct Mirror {
    hash: Alg,
    cipher: SessionCipher,
    key: Vec<u8>,
    /// `Name XOR authValue` of the bind entity, for HMAC sessions.
    bound: Option<Vec<u8>>,
    is_policy: bool,
    policy: Prelude,
}

#[derive(Clone, Copy, PartialEq)]
enum Prelude {
    None,
    AuthValue,
    Password,
}

/// Builds a session from fuzz bytes and its mirror.
fn make_session(p: &mut Picker<'_>, handle: u32, allow_policy: bool) -> (Session, Mirror) {
    let cfg = p.u8();
    let hash = hash_alg(p.u8());
    let kind = if allow_policy && cfg & 1 != 0 {
        SessionType::Policy
    } else {
        SessionType::Hmac
    };
    let cipher = match (cfg >> 1) % 4 {
        0 => SessionCipher::Null,
        1 => SessionCipher::aes128_cfb(),
        2 => SessionCipher::AesCfb { key_bits: 256 },
        _ => SessionCipher::Xor {
            hash: hash_alg(p.u8()),
        },
    };
    let attrs = SessionAttributes(p.u8() | SessionAttributes::CONTINUE_SESSION);
    let bind = cfg & 0x08 != 0;
    let bind_auth: &[u8] = if bind { b"bind\0" } else { b"" };
    let bind_name: &[u8] = if bind { NAME } else { b"" };
    let salt = p.bytes(16);
    let nonce_tpm = p.bytes(64).to_vec();
    let nonce_caller = vec![0x22; digest_len(hash)];
    let s = purecrypto_tpm::__fuzz::session(
        Handle(handle),
        hash,
        nonce_tpm.clone(),
        nonce_caller.clone(),
        attrs,
        bind_auth,
        bind_name,
        salt,
        cipher,
        kind,
    )
    .expect("hash algorithms are valid");
    let key = if strip(bind_auth).is_empty() && salt.is_empty() {
        Vec::new()
    } else {
        let input = [strip(bind_auth), salt].concat();
        let bits = (digest_len(hash) * 8) as u32;
        kdfa(hash, &input, b"ATH", &nonce_tpm, &nonce_caller, bits)
    };
    let policy = if kind == SessionType::Policy {
        match (cfg >> 4) % 3 {
            0 => Prelude::None,
            1 => Prelude::AuthValue,
            _ => Prelude::Password,
        }
    } else {
        Prelude::None
    };
    let m = Mirror {
        hash,
        cipher,
        key,
        bound: (bind && kind == SessionType::Hmac).then(|| bound_entity(NAME, bind_auth)),
        is_policy: kind == SessionType::Policy,
        policy,
    };
    (s, m)
}

/// One authorization slot as the harness models it.
enum Slot {
    Password,
    Hmac {
        m: Mirror,
        /// The authorized entity's auth value and Name, or `None` for an
        /// encryption/audit-only session.
        auth: Option<(&'static [u8], Vec<u8>)>,
    },
}

/// The fake TPM.
struct SessionTpm<'a> {
    p: Picker<'a>,
    slots: Vec<Slot>,
    /// For commands that change the authorized entity's auth: the value the
    /// first slot's response HMAC uses.
    resp_auth: Option<&'static [u8]>,
    resp_handles: usize,
    sent: usize,
}

impl SessionTpm<'_> {
    fn reply(&mut self, code: u32) -> Vec<u8> {
        let mode = self.p.u8();
        if mode & 3 == 0 {
            // Raw: the device answers anything at all.
            let n = self.p.u16() as usize;
            return self.p.bytes(n.min(255)).to_vec();
        }
        let mut handles = Vec::new();
        for _ in 0..self.resp_handles {
            handles.extend_from_slice(&(0x8000_0000u32 | u32::from(self.p.u16())).to_be_bytes());
        }
        let n = self.p.u8() as usize * 2;
        let mut params = self.p.bytes(n.min(255)).to_vec();
        if mode & 4 != 0 {
            // Give the parameters a well-formed leading TPM2B.
            let mut v = (params.len() as u16).to_be_bytes().to_vec();
            v.extend_from_slice(&params);
            v.extend_from_slice(self.p.bytes(16));
            params = v;
        }
        // Per slot: the TPM's new nonce and the attributes it echoes.
        let mut entries = Vec::new();
        for _ in &self.slots {
            let nonce = self.p.bytes(64).to_vec();
            let attrs = self.p.u8();
            entries.push((nonce, attrs));
        }
        // Encrypt the first parameter as the TPM would, so the library
        // decrypts it back to fuzz-chosen plaintext.
        if mode & 8 != 0 {
            self.encrypt(&mut params, &entries);
        }
        let mut auth_area = Vec::new();
        for (i, (slot, (nonce, attrs))) in self.slots.iter().zip(&entries).enumerate() {
            let hmac_v = match slot {
                Slot::Password => Vec::new(),
                Slot::Hmac { m, auth } => {
                    if m.policy == Prelude::Password && auth.is_some() {
                        Vec::new()
                    } else {
                        // The TPM's `includeAuth`.
                        let include = match auth {
                            None => false,
                            Some(_) if m.is_policy => m.policy != Prelude::None,
                            Some((a, name)) => m.bound.as_ref() != Some(&bound_entity(name, a)),
                        };
                        let mut key = m.key.clone();
                        if include {
                            let a = match (i, self.resp_auth) {
                                (0, Some(new)) => new,
                                _ => auth.as_ref().unwrap().0,
                            };
                            key.extend_from_slice(strip(a));
                        }
                        let rp = hash(m.hash, &[&0u32.to_be_bytes(), &code.to_be_bytes(), &params]);
                        let nc = vec![NONCE_BYTE; digest_len(m.hash)];
                        hmac(m.hash, &key, &[&rp, nonce, &nc, &[*attrs]])
                    }
                }
            };
            auth_area.extend_from_slice(&(nonce.len() as u16).to_be_bytes());
            auth_area.extend_from_slice(nonce);
            auth_area.push(*attrs);
            auth_area.extend_from_slice(&(hmac_v.len() as u16).to_be_bytes());
            auth_area.extend_from_slice(&hmac_v);
        }
        let mut body = handles;
        body.extend_from_slice(&(params.len() as u32).to_be_bytes());
        body.extend_from_slice(&params);
        body.extend_from_slice(&auth_area);
        let mut f = common::frame(st::SESSIONS, &body);
        if mode & 0x10 != 0 && !f.is_empty() {
            // Corrupt one byte.
            let at = self.p.u16() as usize % f.len();
            f[at] ^= self.p.u8() | 1;
        }
        f
    }

    fn encrypt(&self, params: &mut [u8], entries: &[(Vec<u8>, u8)]) {
        if params.len() < 2 {
            return;
        }
        let len = u16::from_be_bytes([params[0], params[1]]) as usize;
        if params.len() < 2 + len {
            return;
        }
        let data = &mut params[2..2 + len];
        for (slot, (nonce, _)) in self.slots.iter().zip(entries) {
            let Slot::Hmac { m, auth } = slot else {
                continue;
            };
            let mut key = m.key.clone();
            if let Some((a, _)) = auth {
                key.extend_from_slice(strip(a));
            }
            let nc = vec![NONCE_BYTE; digest_len(m.hash)];
            match m.cipher {
                SessionCipher::AesCfb { key_bits } => {
                    let kb = key_bits as usize / 8;
                    let kiv = kdfa(m.hash, &key, b"CFB", nonce, &nc, key_bits as u32 + 128);
                    let iv: [u8; 16] = kiv[kb..].try_into().unwrap();
                    if kb == 16 {
                        Cfb::new(Aes128::new(kiv[..16].try_into().unwrap()), &iv).encrypt(data);
                    } else {
                        Cfb::new(Aes256::new(kiv[..32].try_into().unwrap()), &iv).encrypt(data);
                    }
                }
                SessionCipher::Xor { hash } if !data.is_empty() => {
                    let mask = kdfa(hash, &key, b"XOR", nonce, &nc, (data.len() * 8) as u32);
                    for (d, k) in data.iter_mut().zip(mask) {
                        *d ^= k;
                    }
                }
                _ => continue,
            }
            // Only the first encrypting session's cipher applies; the
            // library picks the session with `encrypt` set, which the fuzz
            // input may or may not match.
            return;
        }
    }
}

impl Transport for SessionTpm<'_> {
    fn transmit(&mut self, command: &[u8]) -> Result<Vec<u8>> {
        self.sent += 1;
        if self.sent > 64 || self.p.0.is_empty() {
            return Err(Error::Transport(String::from("script exhausted")));
        }
        let code = u32::from_be_bytes(command[6..10].try_into().unwrap());
        Ok(match code {
            cc::POLICY_AUTH_VALUE | cc::POLICY_PASSWORD => common::frame(st::NO_SESSIONS, &[]),
            // nv_buffer_max: an error makes it fall back to the default.
            cc::GET_CAPABILITY => {
                let mut f = common::frame(st::NO_SESSIONS, &[]);
                f[9] = 0x01;
                f
            }
            _ => self.reply(code),
        })
    }
}

// ----- the commands ---------------------------------------------------------

/// The commands: `(first authorized handle's Name, new auth for the
/// response HMAC, response handle count)` and the call.
fn command_info(which: u8) -> (Vec<u8>, Option<&'static [u8]>, usize) {
    let idx = nv_index(NvType::Ordinary);
    match which {
        1 => (permanent_name(Handle(rh::OWNER)), Some(b"newauth"), 0),
        2 => (idx.name().to_vec(), Some(b"nv-new\0"), 0),
        3 => (permanent_name(Handle(rh::LOCKOUT)), Some(b""), 0),
        4 => (permanent_name(Handle(rh::OWNER)), None, 1),
        6 | 10 => (
            idx.name().to_vec(),
            if which == 10 { Some(b"") } else { None },
            0,
        ),
        7 => (permanent_name(Handle(16)), None, 0),
        9 => (permanent_name(Handle(16)), Some(b"pcr-auth"), 0),
        13 => (permanent_name(Handle(rh::OWNER)), None, 0),
        _ => (NAME.to_vec(), None, 0),
    }
}

const COMMANDS: u8 = 14;

fn run<T: Transport>(tpm: &mut Tpm<T>, which: u8, auth: &mut Auth<'_>) {
    const KEY: Handle = Handle(0x8000_0001);
    let mut idx = nv_index(NvType::Ordinary);
    match which {
        0 => touch(&tpm.unseal(KEY, NAME, auth)),
        1 => touch(&tpm.hierarchy_change_auth(Handle(rh::OWNER), b"newauth", auth)),
        2 => touch(&tpm.nv_change_auth(&idx, b"nv-new\0", auth)),
        3 => touch(&tpm.clear(Handle(rh::LOCKOUT), auth)),
        4 => {
            let sens = SensitiveCreate {
                user_auth: Buffer(b"a".to_vec()),
                data: Buffer::empty(),
            };
            let r = tpm.create_primary(
                Handle(rh::OWNER),
                &sens,
                &Public::ecc_signing(Alg::SHA256),
                auth,
            );
            touch(&r);
            if let Ok(r) = r {
                touch(&r.public_area());
            }
        }
        5 => touch(&tpm.sign(
            KEY,
            NAME,
            &[0; 32],
            &SigScheme::Ecdsa { hash: Alg::SHA256 },
            &Ticket::null_hashcheck(),
            auth,
        )),
        6 => touch(&tpm.nv_read(NvAuthHandle::Index, &idx, 16, 0, auth)),
        7 => touch(&tpm.pcr_event(16, b"event", auth)),
        8 => touch(&tpm.hmac(KEY, NAME, b"data", Alg::SHA256, auth)),
        9 => touch(&tpm.pcr_set_auth_value(16, b"pcr-auth", auth)),
        10 => touch(&tpm.nv_undefine_space_special(&idx, auth)),
        11 => touch(&tpm.nv_write(NvAuthHandle::Index, &mut idx, b"hello", 0, auth)),
        12 => {
            let pcrs = PcrSelectionList(vec![PcrSelection::single(Alg::SHA256, 0)]);
            let r = tpm.quote(KEY, NAME, b"nonce", &SigScheme::Null, &pcrs, auth);
            touch(&r);
            if let Ok(a) = r {
                let _ = a.attest();
            }
        }
        _ => {
            let mut target = common::session(
                SessionType::Policy,
                SessionAttributes::continue_session(),
                SessionCipher::Null,
            );
            let owner = permanent_name(Handle(rh::OWNER));
            let args = PolicyAuthArgs::new().expiration(-1);
            touch(&tpm.policy_secret(&mut target, Handle(rh::OWNER), &owner, &args, auth));
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let mut p = Picker(data);
    let which = p.u8() % COMMANDS;
    let layout = p.u8();
    let auth_value: &'static [u8] = match p.u8() % 4 {
        0 => b"",
        1 => b"bind",
        2 => b"pw\0\0",
        _ => b"secret",
    };
    let (mut s1, m1) = make_session(&mut p, 0x0300_0001, true);
    let (mut s2, m2) = make_session(&mut p, 0x0200_0002, false);
    let audit = p.u8();
    let (name, resp_auth, resp_handles) = command_info(which);

    let slots = match layout % 3 {
        0 => vec![Slot::Hmac {
            m: m1.clone(),
            auth: Some((auth_value, name.clone())),
        }],
        1 => vec![
            Slot::Hmac {
                m: m1.clone(),
                auth: Some((auth_value, name.clone())),
            },
            Slot::Hmac { m: m2, auth: None },
        ],
        _ => vec![Slot::Password, Slot::Hmac { m: m2, auth: None }],
    };
    let script = p.rest();
    let transport = SessionTpm {
        p: Picker(script),
        slots,
        resp_auth,
        resp_handles,
        sent: 0,
    };
    let mut tpm = Tpm::new(transport).with_rng(common::FixedRng(NONCE_BYTE));
    if audit & 1 != 0 {
        let codes = [
            cc::UNSEAL,
            cc::HIERARCHY_CHANGE_AUTH,
            cc::PCR_EVENT,
            cc::NV_READ,
            cc::CLEAR,
        ];
        tpm.track_command_audit(CommandAuditTracker::new(hash_alg(audit >> 1), codes).unwrap());
    }

    // Twice, so the second command runs on the nonces the first absorbed.
    for _ in 0..2 {
        if s1.is_policy() {
            // The policy prelude is reset by every authorization.
            let r = match m1.policy {
                Prelude::AuthValue => tpm.policy_auth_value(&mut s1),
                Prelude::Password => tpm.policy_password(&mut s1),
                Prelude::None => Ok(()),
            };
            touch(&r);
        }
        let mut auth = match layout % 3 {
            0 => Auth::Session {
                session: &mut s1,
                auth_value,
            },
            1 => Auth::Session {
                session: &mut s1,
                auth_value,
            }
            .with_extra(&mut s2),
            _ => Auth::Password(auth_value).with_extra(&mut s2),
        };
        run(&mut tpm, which, &mut auth);
        drop(auth);
        let _ = (
            s1.audit_digest(),
            s1.audit_exclusive(),
            s2.audit_digest(),
            s1.nonce_tpm(),
        );
        if let Some(t) = tpm.command_audit_tracker() {
            let _ = (t.digest(), t.is_synchronized());
        }
    }
});
