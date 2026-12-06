//! One call per command method, with fixed arguments, for the response
//! targets: `which` picks the method, the transport supplies the reply.
//! Every result that has a parse-on-demand accessor (`attest()`,
//! `public_area()`, `decode()`, `tbs_certificate()`) gets it called too.

use purecrypto_tpm::commands::MakeCredentialResult;
use purecrypto_tpm::commands::attest::AttestResult;
use purecrypto_tpm::commands::audit::CommandAuditTracker;
use purecrypto_tpm::commands::dictionary_attack::DaParameters;
use purecrypto_tpm::commands::hierarchy::HierarchyEnable;
use purecrypto_tpm::commands::misc::ClockAdjust;
use purecrypto_tpm::commands::nv::NvAuthHandle;
use purecrypto_tpm::commands::policy::{AuthTicket, PolicyAuthArgs};
use purecrypto_tpm::credential::ImportBlob;
use purecrypto_tpm::policy::NvOp;
use purecrypto_tpm::session::{
    SaltKey, Session, SessionCipher, SessionOptions, SessionType, permanent_name,
};
use purecrypto_tpm::transport::Transport;
use purecrypto_tpm::types::attributes::SessionAttributes;
use purecrypto_tpm::types::constants::{Alg, cap, cc, ht, pt, rh, st};
use purecrypto_tpm::types::handles::Handle;
use purecrypto_tpm::types::nv::{NvAttributes, NvPublic, NvType};
use purecrypto_tpm::types::signature::{
    EccPoint, KeyExchangeScheme, RsaDecryptScheme, SigScheme, Signature, Ticket,
};
use purecrypto_tpm::types::structures::{
    Buffer, Context, PcrSelection, PcrSelectionList, Public, SensitiveCreate, SymDefObject,
    Template, ecc_curve,
};
use purecrypto_tpm::{Auth, AuthEntry, Result, Tpm};

use super::{FixedRng, NONCE_BYTE, nv_index, session, touch};

/// A plausible object Name (SHA-256 nameAlg).
pub const NAME: &[u8] = &[
    0x00, 0x0B, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23,
    24, 25, 26, 27, 28, 29, 30, 31, 32,
];
const KEY: Handle = Handle(0x8000_0001);
const KEY2: Handle = Handle(0x8000_0002);

fn pw() -> Auth<'static> {
    Auth::Password(b"")
}

fn pw2() -> Auth<'static> {
    Auth::Multi(vec![AuthEntry::Password(b""), AuthEntry::Password(b"pw")])
}

fn pcrs() -> PcrSelectionList {
    PcrSelectionList(vec![
        PcrSelection::single(Alg::SHA256, 0),
        PcrSelection::single(Alg::SHA1, 7),
    ])
}

fn attest_result(r: Result<AttestResult>) {
    touch(&r);
    if let Ok(a) = r {
        let _ = a.attest();
    }
}

fn point() -> EccPoint {
    EccPoint {
        x: Buffer(vec![1; 32]),
        y: Buffer(vec![2; 32]),
    }
}

/// A minimal DER `partialCertificate`: `SEQUENCE { issuer, validity,
/// subject, [3] extensions }` (contents are not checked by the parser).
pub const PARTIAL_CERT: &[u8] = &[
    0x30, 0x0C, 0x30, 0x00, 0x30, 0x00, 0x30, 0x00, 0xA3, 0x04, 0x30, 0x02, 0x30, 0x00,
];

/// Number of [`basic`] methods.
pub const BASIC: u8 = 60;

/// Misc, PCR, capability, clock, hierarchy, dictionary-attack, admin,
/// audit, context and session-management commands.
pub fn basic<T: Transport>(tpm: &mut Tpm<T>, which: u8, extra: &[u8]) {
    match which % BASIC {
        0 => touch(&tpm.get_random(32)),
        1 => {
            let r = tpm.get_capability(cap::TPM_PROPERTIES, pt::FIXED, 8);
            touch(&r);
            if let Ok(c) = r {
                touch(&c.decode());
            }
        }
        2 => touch(&tpm.get_capability_decoded(cap::ALGS, 0, 8)),
        3 => touch(&tpm.get_capability_decoded(cap::PCRS, 0, 1)),
        4 => touch(&tpm.read_clock()),
        5 => touch(&tpm.get_test_result()),
        6 => touch(&tpm.hash(b"abc", Alg::SHA256, Handle(rh::NULL))),
        7 => touch(&tpm.pcr_event(16, b"x", &mut pw())),
        8 => touch(&tpm.pcr_reset(16, &mut pw())),
        9 => touch(&tpm.pcr_extend(16, &[(Alg::SHA256, &[0u8; 32])], &mut pw())),
        10 => {
            let r = tpm.pcr_read(&pcrs());
            touch(&r);
        }
        11 => touch(&tpm.clock_set(Handle(rh::OWNER), 1, &mut pw())),
        12 => touch(&tpm.startup(0)),
        // Paging helpers: they loop on moreData.
        13 => touch(&tpm.get_all_properties()),
        14 => touch(&tpm.list_handles(ht::PERSISTENT)),
        15 => touch(&tpm.supported_algorithms()),
        16 => touch(&tpm.supported_commands()),
        17 => touch(&tpm.pcr_properties()),
        18 => touch(&tpm.ecc_curves()),
        19 => touch(&tpm.manufacturer()),
        20 => touch(&tpm.vendor_string()),
        21 => touch(&tpm.firmware_version()),
        22 => touch(&tpm.pcr_banks()),
        23 => touch(&tpm.pcr_allocation()),
        24 => touch(&tpm.get_tpm_property(pt::FIXED)),
        25 => touch(&tpm.shutdown(0)),
        26 => touch(&tpm.self_test(true)),
        27 => touch(&tpm.stir_random(b"entropy")),
        28 => touch(&tpm.clock_rate_adjust(Handle(rh::OWNER), ClockAdjust::FineFaster, &mut pw())),
        29 => {
            let p = Public::rsa_signing(Alg::SHA256);
            touch(&tpm.test_parms(Alg::RSA, &p.parameters));
        }
        30 => touch(&tpm.pcr_read_one(Alg::SHA256, 3)),
        31 => touch(&tpm.pcr_allocate(&pcrs(), &mut pw())),
        32 => touch(&tpm.pcr_set_auth_policy(&[0; 32], Alg::SHA256, 16, &mut pw())),
        33 => touch(&tpm.pcr_set_auth_value(16, b"auth", &mut pw())),
        34 => touch(&tpm.hierarchy_change_auth(Handle(rh::OWNER), b"new", &mut pw())),
        35 => touch(&tpm.clear(Handle(rh::LOCKOUT), &mut pw())),
        36 => touch(&tpm.hierarchy_control(
            Handle(rh::PLATFORM),
            HierarchyEnable::Endorsement,
            false,
            &mut pw(),
        )),
        37 => touch(&tpm.set_primary_policy(Handle(rh::OWNER), &[0; 32], Alg::SHA256, &mut pw())),
        38 => touch(&tpm.change_eps(&mut pw())),
        39 => touch(&tpm.change_pps(&mut pw())),
        40 => touch(&tpm.clear_control(Handle(rh::PLATFORM), true, &mut pw())),
        41 => touch(&tpm.dictionary_attack_lock_reset(&mut pw())),
        42 => touch(&tpm.dictionary_attack_parameters(&DaParameters::new(3, 10, 20), &mut pw())),
        43 => touch(&tpm.pp_commands(&[cc::CLEAR], &[], &mut pw())),
        44 => touch(&tpm.set_algorithm_set(0, &mut pw())),
        45 => touch(&tpm.set_command_code_audit_status(
            Handle(rh::OWNER),
            Alg::SHA256,
            &[cc::GET_RANDOM],
            &[],
            &mut pw(),
        )),
        46 => touch(&tpm.audited_commands()),
        47 => {
            // Installs a tracker, then audits one command through it.
            let r = tpm.start_command_audit_tracking(Handle(rh::OWNER), Alg::SHA256, &mut pw());
            touch(&r);
            touch(&tpm.get_random(8));
            if let Some(t) = tpm.command_audit_tracker() {
                let _ = (t.digest(), t.is_synchronized(), t.command_digest());
            }
        }
        48 => {
            let r = tpm.context_save(KEY);
            touch(&r);
            if let Ok(c) = r {
                touch(&tpm.context_load(&c));
            }
        }
        49 => {
            let c = Context {
                sequence: 1,
                saved_handle: KEY,
                hierarchy: Handle(rh::OWNER),
                blob: Buffer(extra.to_vec()),
            };
            touch(&tpm.context_load(&c));
        }
        50 => {
            touch(&tpm.evict_control(Handle(rh::OWNER), KEY, NAME, Handle(0x8100_0001), &mut pw()))
        }
        51 => touch(&tpm.start_auth_session(Alg::SHA256, vec![NONCE_BYTE; 32])),
        52 => touch(&tpm.start_typed_session(SessionType::Hmac, &SessionOptions::new(Alg::SHA256))),
        53 => touch(&tpm.start_policy_session(&SessionOptions::new(Alg::SHA1))),
        54 => touch(&tpm.start_trial_session(&SessionOptions::new(Alg::SHA384))),
        55 => {
            // Salted with an ECC key, bound, AES: the salt and key
            // derivation run before the reply is parsed.
            let p = Public::srk_ecc_p256();
            let key = ecc_salt_key();
            let name = p.name().unwrap();
            let owner = permanent_name(Handle(rh::OWNER));
            let opts = SessionOptions::new(Alg::SHA256)
                .cipher(SessionCipher::aes128_cfb())
                .salted(KEY, name.as_slice(), &key)
                .bound(Handle(rh::OWNER), &owner, b"owner");
            touch(&tpm.start_session_with_rng(&opts, &mut FixedRng(7)));
        }
        56 => {
            let opts =
                SessionOptions::new(Alg::SHA256).cipher(SessionCipher::Xor { hash: Alg::SHA256 });
            touch(&tpm.start_typed_session_with_rng(SessionType::Policy, &opts, &mut FixedRng(3)));
        }
        57 => touch(&tpm.flush_context(KEY)),
        58 => {
            let s = session(
                SessionType::Hmac,
                SessionAttributes::continue_session(),
                SessionCipher::Null,
            );
            touch(&tpm.flush_session(s));
        }
        _ => {
            let t = CommandAuditTracker::new(Alg::SHA256, [cc::GET_RANDOM, cc::PCR_READ]).unwrap();
            tpm.track_command_audit(t);
            touch(&tpm.get_random(16));
            touch(&tpm.pcr_read(&pcrs()));
            if let Some(t) = tpm.take_command_audit_tracker() {
                let _ = t.command_digest();
            }
        }
    }
}

/// The ECC salt key of `Public::srk_ecc_p256()` with a real P-256 point
/// (the generator), so salt encryption succeeds.
pub fn ecc_salt_key() -> SaltKey {
    SaltKey::Ecc {
        curve: ecc_curve::NIST_P256,
        x: vec![
            0x6B, 0x17, 0xD1, 0xF2, 0xE1, 0x2C, 0x42, 0x47, 0xF8, 0xBC, 0xE6, 0xE5, 0x63, 0xA4,
            0x40, 0xF2, 0x77, 0x03, 0x7D, 0x81, 0x2D, 0xEB, 0x33, 0xA0, 0xF4, 0xA1, 0x39, 0x45,
            0xD8, 0x98, 0xC2, 0x96,
        ],
        y: vec![
            0x4F, 0xE3, 0x42, 0xE2, 0xFE, 0x1A, 0x7F, 0x9B, 0x8E, 0xE7, 0xEB, 0x4A, 0x7C, 0x0F,
            0x9E, 0x16, 0x2B, 0xCE, 0x33, 0x57, 0x6B, 0x31, 0x5E, 0xCE, 0xCB, 0xB6, 0x40, 0x68,
            0x37, 0xBF, 0x51, 0xF5,
        ],
        name_alg: Alg::SHA256,
    }
}

/// Number of [`objects`] methods.
pub const OBJECTS: u8 = 70;

/// Object, NV, credential, duplication, signing/hash/HMAC, attestation and
/// asymmetric/symmetric crypto commands.
pub fn objects<T: Transport>(tpm: &mut Tpm<T>, which: u8, extra: &[u8]) {
    let sens = SensitiveCreate {
        user_auth: Buffer(b"auth".to_vec()),
        data: Buffer::empty(),
    };
    match which % OBJECTS {
        0 => {
            let r =
                tpm.create_primary(Handle(rh::OWNER), &sens, &Public::srk_ecc_p256(), &mut pw());
            touch(&r);
            if let Ok(r) = r {
                touch(&r.public_area());
            }
        }
        1 => {
            let r = tpm.create(
                KEY,
                NAME,
                &sens,
                &Public::rsa_signing(Alg::SHA256),
                &mut pw(),
            );
            touch(&r);
            if let Ok(r) = r {
                touch(&r.public_area());
            }
        }
        2 => touch(&tpm.load(
            KEY,
            NAME,
            &Buffer(vec![1; 16]),
            &Buffer(vec![2; 16]),
            &mut pw(),
        )),
        3 => touch(&tpm.unseal(KEY, NAME, &mut pw())),
        4 => {
            let r = tpm.read_public(KEY);
            touch(&r);
            if let Ok(r) = r {
                touch(&r.public_area());
            }
        }
        5 => {
            let t = Template::derived(&Public::hmac_key(Alg::SHA256), b"l", b"c").unwrap();
            let r = tpm.create_loaded(KEY, NAME, &sens, &t, &mut pw());
            touch(&r);
            if let Ok(r) = r {
                touch(&r.public_area());
            }
        }
        6 => touch(&tpm.object_change_auth(KEY, NAME, KEY2, NAME, b"new", &mut pw2())),
        7 => touch(&tpm.load_external(&Public::ecc_signing(Alg::SHA256), Handle(rh::NULL))),
        8 => touch(&tpm.nv_buffer_max()),
        9 => {
            let idx = nv_index(NvType::Ordinary);
            touch(&tpm.nv_define_space(Handle(rh::OWNER), b"a", idx.public(), &mut pw()));
        }
        10 => {
            touch(&tpm.nv_undefine_space(Handle(rh::OWNER), &nv_index(NvType::Ordinary), &mut pw()))
        }
        11 => touch(&tpm.nv_undefine_space_special(&nv_index(NvType::Ordinary), &mut pw2())),
        12 => touch(&tpm.nv_change_auth(&nv_index(NvType::Ordinary), b"new", &mut pw())),
        13 => touch(&tpm.nv_read_public(Handle(0x0150_0001))),
        14 => {
            // Chunked by nv_buffer_max: several commands.
            let mut idx = nv_index(NvType::Ordinary);
            touch(&tpm.nv_write(NvAuthHandle::Owner, &mut idx, &[7; 64], 0, &mut pw()));
        }
        15 => touch(&tpm.nv_read(
            NvAuthHandle::Index,
            &nv_index(NvType::Ordinary),
            64,
            0,
            &mut pw(),
        )),
        16 => touch(&tpm.nv_read_u64(NvAuthHandle::Owner, &nv_index(NvType::Counter), &mut pw())),
        17 => touch(&tpm.nv_increment(
            NvAuthHandle::Owner,
            &mut nv_index(NvType::Counter),
            &mut pw(),
        )),
        18 => touch(&tpm.nv_extend(
            NvAuthHandle::Owner,
            &mut nv_index(NvType::Extend),
            b"e",
            &mut pw(),
        )),
        19 => touch(&tpm.nv_set_bits(
            NvAuthHandle::Owner,
            &mut nv_index(NvType::Bits),
            5,
            &mut pw(),
        )),
        20 => touch(&tpm.nv_write_lock(
            NvAuthHandle::Owner,
            &mut nv_index(NvType::Ordinary),
            &mut pw(),
        )),
        21 => touch(&tpm.nv_read_lock(
            NvAuthHandle::Platform,
            &mut nv_index(NvType::Ordinary),
            &mut pw(),
        )),
        22 => touch(&tpm.nv_global_write_lock(Handle(rh::OWNER), &mut pw())),
        23 => touch(&tpm.make_credential(KEY, NAME, &[9; 16], NAME, &mut pw())),
        24 => {
            let c = MakeCredentialResult::new(Buffer(vec![1; 20]), Buffer(vec![2; 20]));
            touch(&tpm.activate_credential(KEY, NAME, KEY2, NAME, &c, &mut pw2()));
        }
        25 => {
            let blob = ImportBlob {
                public: Public::ecc_signing(Alg::SHA256),
                duplicate: Buffer(vec![1; 8]),
                in_sym_seed: Buffer(vec![2; 8]),
                encryption_key: Buffer::empty(),
                symmetric_alg: SymDefObject::null(),
            };
            touch(&tpm.import(KEY, NAME, &blob, &mut pw()));
        }
        26 => {
            let r = tpm.duplicate(
                KEY,
                NAME,
                KEY2,
                NAME,
                &[],
                &SymDefObject::aes128_cfb(),
                &mut pw(),
            );
            touch(&r);
            if let Ok(d) = r {
                let _ =
                    d.to_import_blob(Public::ecc_signing(Alg::SHA256), None, SymDefObject::null());
            }
        }
        27 => touch(&tpm.rewrap(
            KEY,
            NAME,
            KEY2,
            NAME,
            &Buffer(vec![1; 8]),
            NAME,
            &Buffer(vec![2; 8]),
            &mut pw(),
        )),
        28 => touch(&tpm.sign(
            KEY,
            NAME,
            &[0; 32],
            &SigScheme::Ecdsa { hash: Alg::SHA256 },
            &Ticket::null_hashcheck(),
            &mut pw(),
        )),
        29 => {
            let sig = Signature::Ecdsa {
                hash: Alg::SHA256,
                r: Buffer(vec![1; 32]),
                s: Buffer(vec![2; 32]),
            };
            touch(&tpm.verify_signature(KEY, &[0; 32], &sig));
        }
        30 => touch(&tpm.hash_with_ticket(b"data", Alg::SHA256, Handle(rh::OWNER))),
        31 => touch(&tpm.hash_sequence_start(b"", Alg::SHA256)),
        32 => touch(&tpm.hmac_start(KEY, NAME, b"", Alg::SHA256, &mut pw())),
        33 => touch(&tpm.sequence_update(KEY, b"more", &mut pw())),
        34 => touch(&tpm.sequence_complete(KEY, b"last", Handle(rh::OWNER), &mut pw())),
        35 => touch(&tpm.event_sequence_complete(Handle(16), KEY, b"ev", &mut pw2())),
        36 => touch(&tpm.hmac(KEY, NAME, b"data", Alg::SHA256, &mut pw())),
        37 => attest_result(tpm.quote(KEY, NAME, b"nonce", &SigScheme::Null, &pcrs(), &mut pw())),
        38 => attest_result(tpm.certify_creation(
            KEY,
            NAME,
            KEY2,
            NAME,
            b"q",
            &[0; 32],
            &SigScheme::Null,
            &Ticket {
                tag: st::CREATION,
                hierarchy: Handle(rh::OWNER),
                digest: Buffer(vec![3; 32]),
            },
            &mut pw(),
        )),
        39 => attest_result(tpm.certify(KEY, NAME, KEY2, NAME, b"q", &SigScheme::Null, &mut pw2())),
        40 => {
            attest_result(tpm.certify_with_passwords(KEY, KEY2, b"q", &SigScheme::Null, b"", b""))
        }
        41 => attest_result(tpm.get_time(
            Handle(rh::ENDORSEMENT),
            KEY,
            NAME,
            b"q",
            &SigScheme::Null,
            &mut pw2(),
        )),
        42 => attest_result(tpm.get_time_with_passwords(KEY, b"q", &SigScheme::Null, b"", b"")),
        43 => attest_result(tpm.get_command_audit_digest(
            Handle(rh::ENDORSEMENT),
            KEY,
            NAME,
            b"q",
            &SigScheme::Null,
            &mut pw2(),
        )),
        44 => attest_result(tpm.get_session_audit_digest(
            Handle(rh::ENDORSEMENT),
            KEY,
            NAME,
            Handle(0x0200_0000),
            b"q",
            &SigScheme::Null,
            &mut pw2(),
        )),
        45 => attest_result(tpm.nv_certify(
            KEY,
            NAME,
            NvAuthHandle::Owner,
            &nv_index(NvType::Ordinary),
            b"q",
            &SigScheme::Null,
            8,
            0,
            &mut pw2(),
        )),
        46 => {
            let r = tpm.certify_x509(
                KEY,
                NAME,
                KEY2,
                NAME,
                &SigScheme::Ecdsa { hash: Alg::SHA256 },
                PARTIAL_CERT,
                &mut pw2(),
            );
            touch(&r);
            if let Ok(c) = r {
                // Both the real partial certificate and one from the input.
                touch(&c.tbs_certificate(PARTIAL_CERT));
                touch(&c.tbs_certificate(extra));
                touch(&c.certificate(PARTIAL_CERT));
                touch(&c.certificate(extra));
            }
        }
        47 => touch(&tpm.ecdh_keygen(KEY)),
        48 => touch(&tpm.ecdh_zgen(KEY, NAME, &point(), &mut pw())),
        49 => touch(&tpm.commit(KEY, NAME, Some(&point()), b"s2", &[3; 32], &mut pw())),
        50 => touch(&tpm.commit(KEY, NAME, None, &[], &[], &mut pw())),
        51 => touch(&tpm.ec_ephemeral(ecc_curve::NIST_P256)),
        52 => touch(&tpm.zgen_2phase(
            KEY,
            NAME,
            &point(),
            &point(),
            KeyExchangeScheme::Ecdh,
            1,
            &mut pw(),
        )),
        53 => touch(&tpm.rsa_encrypt(
            KEY,
            b"msg",
            &RsaDecryptScheme::Oaep { hash: Alg::SHA256 },
            b"label",
        )),
        54 => touch(&tpm.rsa_decrypt(
            KEY,
            NAME,
            &[1; 256],
            &RsaDecryptScheme::Rsaes,
            b"",
            &mut pw(),
        )),
        55 => {
            touch(&tpm.encrypt_decrypt2(KEY, NAME, &[0; 32], false, Alg::CFB, &[0; 16], &mut pw()))
        }
        56 => touch(&tpm.encrypt_decrypt(KEY, NAME, &[0; 32], true, Alg::CFB, &[0; 16], &mut pw())),
        57 => {
            let r = tpm.create_primary(
                Handle(rh::ENDORSEMENT),
                &sens,
                &Public::ek_rsa2048(),
                &mut pw(),
            );
            touch(&r);
            if let Ok(r) = r {
                touch(&r.public_area());
            }
        }
        58 => {
            let p = NvPublic::new(
                Handle(0x0150_0002),
                Alg::SHA1,
                NvAttributes::new(NvType::Counter),
                8,
            );
            touch(&tpm.nv_define_space(Handle(rh::PLATFORM), b"", &p, &mut pw()));
        }
        59 => touch(&tpm.nv_read(
            NvAuthHandle::Owner,
            &nv_index(NvType::Ordinary),
            2000,
            0,
            &mut pw(),
        )),
        60 => {
            let mut idx = nv_index(NvType::Ordinary);
            touch(&tpm.nv_write(NvAuthHandle::Index, &mut idx, &[1; 1500], 3, &mut pw()));
        }
        61 => touch(&tpm.zgen_2phase(
            KEY,
            NAME,
            &EccPoint::default(),
            &point(),
            KeyExchangeScheme::Ecmqv,
            0,
            &mut pw(),
        )),
        62 => touch(&tpm.sign(
            KEY,
            NAME,
            &[0; 20],
            &SigScheme::Ecdaa {
                hash: Alg::SHA1,
                count: 1,
            },
            &Ticket::null_hashcheck(),
            &mut pw(),
        )),
        63 => touch(&tpm.sign(
            KEY,
            NAME,
            &[0; 32],
            &SigScheme::Hmac { hash: Alg::SHA256 },
            &Ticket::null_hashcheck(),
            &mut pw(),
        )),
        64 => {
            let sig = Signature::Hmac {
                hash: Alg::SHA256,
                digest: Buffer(vec![1; 32]),
            };
            touch(&tpm.verify_signature(KEY, &[0; 32], &sig));
        }
        65 => touch(&tpm.rsa_encrypt(KEY, &[], &RsaDecryptScheme::Null, &[])),
        66 => touch(&tpm.hmac(KEY, NAME, &[0; 1500], Alg::SHA384, &mut pw())),
        67 => touch(&tpm.event_sequence_complete(Handle(rh::NULL), KEY, &[], &mut pw2())),
        68 => touch(&tpm.read_public(Handle(0x8100_0001))),
        _ => {
            let r = tpm.create(
                KEY,
                NAME,
                &sens,
                &Public::sealed_data(Alg::SHA256),
                &mut pw(),
            );
            touch(&r);
        }
    }
}

/// Number of [`policy`] methods.
pub const POLICY: u8 = 28;

/// The policy commands, on a policy session (`trial` picks a trial one).
pub fn policy<T: Transport>(tpm: &mut Tpm<T>, which: u8, trial: bool, extra: &[u8]) {
    let kind = if trial {
        SessionType::Trial
    } else {
        SessionType::Policy
    };
    let mut s: Session = session(
        kind,
        SessionAttributes::continue_session(),
        SessionCipher::Null,
    );
    let args = PolicyAuthArgs::new()
        .with_nonce_tpm()
        .cp_hash_a(&[1; 32])
        .policy_ref(b"ref")
        .expiration(-10);
    let idx = nv_index(NvType::Ordinary);
    match which % POLICY {
        0 => touch(&tpm.policy_pcr(&mut s, &pcrs(), &[])),
        1 => {
            let r = tpm.policy_secret(&mut s, Handle(rh::OWNER), NAME, &args, &mut pw());
            touch(&r);
            if let Ok(t) = r {
                let _ = t.is_null();
                touch(&tpm.policy_ticket(&mut s, &t, &[], b"ref", NAME));
            }
        }
        2 => {
            let sig = Signature::RsaSsa {
                hash: Alg::SHA256,
                sig: Buffer(vec![1; 256]),
            };
            touch(&tpm.policy_signed(&mut s, KEY, NAME, &PolicyAuthArgs::new(), &sig));
        }
        3 => touch(&tpm.policy_auth_value(&mut s)),
        4 => touch(&tpm.policy_password(&mut s)),
        5 => touch(&tpm.policy_command_code(&mut s, cc::UNSEAL)),
        6 => touch(&tpm.policy_or(&mut s, &[&[1; 32], &[2; 32]])),
        7 => touch(&tpm.policy_locality(&mut s, 1)),
        8 => touch(&tpm.policy_cp_hash(&mut s, &[3; 32])),
        9 => touch(&tpm.policy_name_hash(&mut s, &[4; 32])),
        10 => touch(&tpm.policy_nv_written(&mut s, true)),
        11 => touch(&tpm.policy_nv(
            &mut s,
            NvAuthHandle::Owner,
            &idx,
            b"\x01",
            0,
            NvOp::Eq,
            &mut pw(),
        )),
        12 => touch(&tpm.policy_duplication_select(&mut s, NAME, NAME, true)),
        13 => touch(&tpm.policy_authorize(&mut s, &[5; 32], b"", NAME, None)),
        14 => {
            let t = Ticket {
                tag: st::VERIFIED,
                hierarchy: Handle(rh::OWNER),
                digest: Buffer(vec![6; 32]),
            };
            touch(&tpm.policy_authorize(&mut s, &[5; 32], b"r", NAME, Some(&t)));
        }
        15 => {
            let t = AuthTicket::new(
                Buffer(vec![0; 8]),
                Ticket {
                    tag: st::AUTH_SECRET,
                    hierarchy: Handle(rh::OWNER),
                    digest: Buffer(vec![7; 32]),
                },
            )
            .unwrap();
            touch(&tpm.policy_ticket(&mut s, &t, &[], b"", NAME));
        }
        16 => touch(&tpm.policy_counter_timer(&mut s, &[0, 0, 0, 1], 0, NvOp::UnsignedLt)),
        17 => touch(&tpm.policy_template(&mut s, &[8; 32])),
        18 => touch(&tpm.policy_physical_presence(&mut s)),
        19 => touch(&tpm.policy_authorize_nv(&mut s, NvAuthHandle::Index, &idx, &mut pw())),
        20 => touch(&tpm.policy_get_digest(&mut s)),
        21 => touch(&tpm.policy_restart(&mut s)),
        22 => {
            // A policy whose session then authorizes a command.
            touch(&tpm.policy_password(&mut s));
            touch(&tpm.unseal(
                KEY,
                NAME,
                &mut Auth::Session {
                    session: &mut s,
                    auth_value: b"pw",
                },
            ));
        }
        23 => {
            touch(&tpm.policy_auth_value(&mut s));
            touch(&tpm.unseal(
                KEY,
                NAME,
                &mut Auth::Session {
                    session: &mut s,
                    auth_value: b"pw",
                },
            ));
        }
        24 => {
            let r = tpm.policy_secret(
                &mut s,
                Handle(rh::ENDORSEMENT),
                NAME,
                &PolicyAuthArgs::new(),
                &mut pw(),
            );
            touch(&r);
            touch(&tpm.policy_get_digest(&mut s));
        }
        25 => {
            let sig = Signature::Ecdsa {
                hash: Alg::SHA256,
                r: Buffer(vec![1; 32]),
                s: Buffer(vec![2; 32]),
            };
            touch(&tpm.policy_signed(&mut s, KEY, NAME, &args, &sig));
        }
        26 => touch(&tpm.policy_or(&mut s, &[extra, &[2; 32]])),
        _ => touch(&tpm.policy_nv(
            &mut s,
            NvAuthHandle::Index,
            &idx,
            &[0; 8],
            0,
            NvOp::BitSet,
            &mut pw(),
        )),
    }
}
