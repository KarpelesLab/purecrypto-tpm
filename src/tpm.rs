//! The command dispatcher: builds request frames, runs them over a
//! [`Transport`], checks the response code and parses the reply.
//!
//! [`Tpm`] owns a transport and exposes typed command methods (in
//! [`crate::commands`], implemented as `impl Tpm` blocks). The low-level
//! [`Tpm::run`] here is what those methods build on: it lays out the
//! tag/size/code header, the handle area, an optional authorization area, and
//! the parameter area, then unframes the response — verifying every session
//! HMAC and applying session parameter encryption in both directions. It
//! also keeps the host-side audit digests: the session audit digest of a
//! session with [`SessionAttributes::AUDIT`] (see [`Session::audit_digest`])
//! and, if a [`CommandAuditTracker`] is installed, the command-audit digest.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use purecrypto::rng::{CryptoRng, CryptoRngCore, RngCore};
use purecrypto::zeroize::Zeroizing;

use crate::command::{Command, cp_hash};
use crate::commands::audit::{CommandAuditTracker, audit_names};
use crate::error::{Error, Result, TpmRc};
use crate::marshal::{Marshal, Reader, Unmarshal};
use crate::session::{AuthCommand, AuthResponse, Session};
use crate::transport::Transport;
use crate::types::attributes::SessionAttributes;
use crate::types::constants::{cc, rh, st};
use crate::types::handles::Handle;
use crate::{crypto, types::constants::Alg};

/// The most authorization-area entries one command may carry (Part 1,
/// §18.2: one per authorized handle plus audit/encryption sessions, three in
/// total).
const MAX_SESSIONS: usize = 3;

/// How a command is authorized: the contents of its authorization area.
///
/// The common cases — no authorization, one password, one HMAC session — have
/// their own variants. Anything else (several authorized handles, or an extra
/// session used only for parameter encryption or audit) is
/// [`Auth::Multi`]; [`Auth::with_extra`] builds the frequent "authorize with
/// X, encrypt with session S" form.
///
/// Authorizing entries map positionally to the command's handles: the first
/// one authorizes the first handle, and so on (Part 1, §18.2). HMAC entries are
/// keyed by that handle's auth value and Name.
#[non_exhaustive]
pub enum Auth<'a> {
    /// No authorization area (`TPM_ST_NO_SESSIONS`).
    None,
    /// A password authorization (`TPM_RS_PW`) carrying the auth value in the
    /// clear. Suitable over a trusted local bus.
    Password(&'a [u8]),
    /// An HMAC session authorization. `auth_value` is the auth of the object
    /// being authorized (the first command handle); the session proves
    /// knowledge of it without transmitting it. If the session's attributes
    /// include [`SessionAttributes::DECRYPT`] / [`SessionAttributes::ENCRYPT`]
    /// it also encrypts the first command / response parameter.
    Session {
        /// The established session (mutated as the nonce chain advances).
        session: &'a mut Session,
        /// The auth value of the authorized object.
        auth_value: &'a [u8],
    },
    /// Up to three entries, in authorization-area order. All
    /// handle-authorizing entries ([`AuthEntry::Password`],
    /// [`AuthEntry::Session`]) must come before any [`AuthEntry::Extra`].
    Multi(Vec<AuthEntry<'a>>),
}

/// One entry of an [`Auth::Multi`] authorization area.
#[non_exhaustive]
pub enum AuthEntry<'a> {
    /// A password authorization of the next command handle.
    Password(&'a [u8]),
    /// An HMAC-session authorization of the next command handle, whose auth
    /// value is `auth_value`.
    Session {
        /// The established session.
        session: &'a mut Session,
        /// The auth value of the authorized handle.
        auth_value: &'a [u8],
    },
    /// A session that authorizes no handle, present for parameter encryption
    /// (`decrypt` / `encrypt` attributes) or audit. Its HMAC and encryption
    /// keys use the `sessionKey` alone, so it should be salted or bound to be
    /// useful for encryption.
    Extra(&'a mut Session),
}

impl<'a> Auth<'a> {
    /// Appends an [`AuthEntry::Extra`] session (e.g. one used only for
    /// parameter encryption) to this authorization, turning it into
    /// [`Auth::Multi`].
    pub fn with_extra(self, session: &'a mut Session) -> Auth<'a> {
        let mut v = match self {
            Auth::None => Vec::new(),
            Auth::Password(pw) => vec![AuthEntry::Password(pw)],
            Auth::Session {
                session,
                auth_value,
            } => vec![AuthEntry::Session {
                session,
                auth_value,
            }],
            Auth::Multi(v) => v,
        };
        v.push(AuthEntry::Extra(session));
        Auth::Multi(v)
    }

    /// Reborrows the entries as a uniform list.
    fn slots(&mut self) -> Vec<Slot<'_>> {
        fn entry<'s>(e: &'s mut AuthEntry<'_>) -> Slot<'s> {
            match e {
                AuthEntry::Password(pw) => Slot::Password(pw),
                AuthEntry::Session {
                    session,
                    auth_value,
                } => Slot::Hmac {
                    session,
                    auth_value: Some(auth_value),
                },
                AuthEntry::Extra(session) => Slot::Hmac {
                    session,
                    auth_value: None,
                },
            }
        }
        match self {
            Auth::None => Vec::new(),
            Auth::Password(pw) => vec![Slot::Password(pw)],
            Auth::Session {
                session,
                auth_value,
            } => vec![Slot::Hmac {
                session,
                auth_value: Some(auth_value),
            }],
            Auth::Multi(v) => v.iter_mut().map(entry).collect(),
        }
    }
}

/// An authorization-area entry, normalised for [`Tpm::run`].
enum Slot<'s> {
    Password(&'s [u8]),
    /// `auth_value == None` for a session that authorizes no handle.
    Hmac {
        session: &'s mut Session,
        auth_value: Option<&'s [u8]>,
    },
}

impl Slot<'_> {
    fn authorizes_handle(&self) -> bool {
        !matches!(
            self,
            Slot::Hmac {
                auth_value: None,
                ..
            }
        )
    }

    fn attributes(&self) -> SessionAttributes {
        match self {
            Slot::Password(_) => SessionAttributes::continue_session(),
            Slot::Hmac { session, .. } => session.attributes,
        }
    }
}

/// Per-command session bookkeeping shared by request building and response
/// checking.
struct SessionPlan {
    /// Command HMAC key per slot; `None` for passwords.
    hmac_keys: Vec<Option<Zeroizing<Vec<u8>>>>,
    /// Response HMAC key per slot; `None` for passwords. It differs from the
    /// command key when the command changes the authorized entity's auth
    /// value (see [`response_auth_override`]).
    resp_hmac_keys: Vec<Option<Zeroizing<Vec<u8>>>>,
    /// Parameter-encryption `sessionValue` per slot; `None` for passwords.
    enc_keys: Vec<Option<Zeroizing<Vec<u8>>>>,
    /// The attributes each slot sends with this command.
    attrs: Vec<SessionAttributes>,
    /// Index of the session with `decrypt` set, if any.
    decrypt: Option<usize>,
    /// Index of the session with `encrypt` set, if any.
    encrypt: Option<usize>,
    /// Index of the session with `audit` set, if any.
    audit: Option<usize>,
}

/// The `cpHash`es the audit digests need, computed when the command is built.
struct AuditPlan {
    /// The audit session's `cpHash` (in its hash algorithm), if one audits.
    session: Option<Vec<u8>>,
    /// For a command on the installed tracker's audit list: its `cpHash` in
    /// the audit algorithm, or `None` if a handle's Name is unknown.
    command: Option<Option<Vec<u8>>>,
}

/// A parsed, success-checked response: the response handles and the raw
/// parameter bytes (to be unmarshalled by the calling command), already
/// decrypted if an `encrypt` session was used.
pub(crate) struct RawResponse {
    pub handles: Vec<Handle>,
    pub params: Vec<u8>,
}

/// The random source a [`Tpm`] draws session nonces from, if one was set.
pub(crate) type BoxedRng = Box<dyn CryptoRngCore + Send + Sync>;

/// A TPM, reached through some [`Transport`].
pub struct Tpm<T: Transport> {
    transport: T,
    /// Caller-supplied CSPRNG for `nonceCaller`s (and the session-start
    /// helpers that take no RNG); `None` means the OS CSPRNG under `std`.
    rng: Option<BoxedRng>,
    /// Host-side mirror of the TPM's command-audit digest, if installed
    /// (see [`Tpm::track_command_audit`]).
    pub(crate) command_audit: Option<CommandAuditTracker>,
}

impl<T: Transport> Tpm<T> {
    /// Wraps a transport.
    pub fn new(transport: T) -> Self {
        Tpm {
            transport,
            rng: None,
            command_audit: None,
        }
    }

    /// Sets the CSPRNG this `Tpm` draws session randomness from: the fresh
    /// `nonceCaller` of every session in each command's authorization area,
    /// and the nonce and salt of sessions started without an explicit RNG
    /// ([`Tpm::start_policy_session`], [`Tpm::start_typed_session`], and
    /// `Tpm::start_session` / `Tpm::start_hmac_session` under `std`).
    ///
    /// Without `std` there is no OS CSPRNG, so HMAC and policy sessions need
    /// this (or the commands fail with [`Error::Usage`]). With `std` the OS
    /// CSPRNG is the default.
    pub fn set_rng<R: RngCore + CryptoRng + Send + Sync + 'static>(&mut self, rng: R) {
        self.rng = Some(Box::new(rng));
    }

    /// [`set_rng`](Self::set_rng) in builder form.
    pub fn with_rng<R: RngCore + CryptoRng + Send + Sync + 'static>(mut self, rng: R) -> Self {
        self.set_rng(rng);
        self
    }

    /// Temporarily takes the configured RNG out (to pass it by `&mut` while
    /// `self` is borrowed), for use with [`Self::put_rng`].
    pub(crate) fn take_rng(&mut self) -> Option<BoxedRng> {
        self.rng.take()
    }

    /// Puts back an RNG taken with [`Self::take_rng`].
    pub(crate) fn put_rng(&mut self, rng: Option<BoxedRng>) {
        if self.rng.is_none() {
            self.rng = rng;
        }
    }

    /// Borrows the underlying transport (e.g. to power on a simulator).
    pub fn transport_mut(&mut self) -> &mut T {
        &mut self.transport
    }

    /// Consumes the `Tpm`, returning the transport.
    pub fn into_transport(self) -> T {
        self.transport
    }

    /// Runs one command and returns its parsed response.
    ///
    /// * `code` — the `TPM_CC`.
    /// * `handles` — the handle-area handles, in spec order.
    /// * `names` — the Name of each handle in `handles` (for `cpHash`); use
    ///   [`crate::session::permanent_name`] for permanent/PCR handles and the
    ///   load-time Name for objects. Required (one per handle) whenever an
    ///   HMAC session is used.
    /// * `params` — the marshalled parameter area, in the clear. If a session
    ///   has `decrypt` set, its first field must be a `TPM2B`; it is encrypted
    ///   here before `cpHash` is computed (Part 1, §21.1).
    /// * `auth` — how the command is authorized.
    /// * `resp_handles` — how many handles the response carries.
    ///
    /// With an `encrypt` session, the first response parameter is decrypted
    /// after every response HMAC has been verified, so `params` in the result
    /// is always plaintext.
    ///
    /// After a successful command the audit session (if any) and the
    /// installed [`CommandAuditTracker`] (if the command is on its list) are
    /// extended with the command's `cpHash` / `rpHash`, as the TPM extends
    /// its own digests.
    pub(crate) fn run(
        &mut self,
        code: u32,
        handles: &[Handle],
        names: &[&[u8]],
        params: &[u8],
        auth: &mut Auth<'_>,
        resp_handles: usize,
    ) -> Result<RawResponse> {
        let mut slots = auth.slots();
        let plan = plan_sessions(&mut slots, code, handles, names, params, &mut self.rng)?;

        let mut body = Vec::new();
        for h in handles {
            h.marshal(&mut body);
        }

        // Parameter encryption happens first: cpHash covers the ciphertext.
        let mut params = Zeroizing::new(params.to_vec());
        if let Some(d) = plan.decrypt {
            let (start, end) = first_tpm2b(&params).ok_or(Error::Usage(
                "decrypt session needs a TPM2B first parameter",
            ))?;
            if let Slot::Hmac { session, .. } = &slots[d] {
                let key = plan.enc_keys[d].as_ref().expect("HMAC slot has a value");
                session.crypt_param(key, &mut params[start..end], true)?;
            }
        }

        // The audit digests cover the parameters as transmitted.
        let audit = AuditPlan {
            session: match plan.audit.map(|a| &slots[a]) {
                Some(Slot::Hmac { session, .. }) => {
                    Some(cp_hash(session.hash_alg, code, names, &params)?)
                }
                _ => None,
            },
            command: match &self.command_audit {
                Some(t) if t.is_audited(code) => Some(match audit_names(handles, names) {
                    Some(n) => {
                        let n: Vec<&[u8]> = n.iter().map(Vec::as_slice).collect();
                        Some(cp_hash(t.alg(), code, &n, &params)?)
                    }
                    None => None,
                }),
                _ => None,
            },
        };

        if !slots.is_empty() {
            // nonceTPM of a decrypt/encrypt session other than the first goes
            // into the first session's HMAC (Part 1, §19.6.5).
            let nonce_of = |i: usize| match &slots[i] {
                Slot::Hmac { session, .. } => session.nonce_tpm().to_vec(),
                Slot::Password(_) => Vec::new(),
            };
            // Only when that first session authorizes a handle
            // (ms-tpm-20-ref `ComputeCommandHMAC`).
            let mut extra: Vec<Vec<u8>> = Vec::new();
            if slots[0].authorizes_handle() {
                if let Some(d) = plan.decrypt.filter(|&d| d != 0) {
                    extra.push(nonce_of(d));
                }
                if let Some(e) = plan.encrypt.filter(|&e| e != 0 && Some(e) != plan.decrypt) {
                    extra.push(nonce_of(e));
                }
            }

            let mut area = Vec::new();
            for (i, slot) in slots.iter().enumerate() {
                let entry = match slot {
                    Slot::Password(pw) => AuthCommand {
                        session_handle: Handle(rh::PW),
                        nonce_caller: Vec::new(),
                        attributes: SessionAttributes::continue_session(),
                        hmac: pw.to_vec(),
                    },
                    Slot::Hmac {
                        session,
                        auth_value: Some(auth_value),
                    } if session.policy_password_needed() => {
                        // After TPM2_PolicyPassword the authValue goes in the
                        // clear (Part 1, §19.7.12).
                        session.password_entry(auth_value, plan.attrs[i])
                    }
                    Slot::Hmac { session, .. } => {
                        let cp = cp_hash(session.hash_alg, code, names, &params)?;
                        let key = plan.hmac_keys[i].as_ref().expect("HMAC slot has a value");
                        let ex: Vec<&[u8]> = if i == 0 {
                            extra.iter().map(Vec::as_slice).collect()
                        } else {
                            Vec::new()
                        };
                        session.command_hmac(key, &cp, &ex, plan.attrs[i])?
                    }
                };
                entry
                    .marshal_into(&mut area)
                    .map_err(|_| Error::Usage("auth value too long"))?;
            }
            (area.len() as u32).marshal(&mut body);
            body.extend_from_slice(&area);
        }

        body.extend_from_slice(&params);

        let tag = if slots.is_empty() {
            st::NO_SESSIONS
        } else {
            st::SESSIONS
        };
        let total = 10u32 + body.len() as u32;
        let mut frame = Vec::with_capacity(total as usize);
        tag.marshal(&mut frame);
        total.marshal(&mut frame);
        code.marshal(&mut frame);
        frame.extend_from_slice(&body);

        // The frame is fixed now (including the session nonce/HMAC). On a
        // transient warning the TPM did not process the command — its session
        // state is unchanged — so resubmitting the identical bytes is correct.
        let mut attempt = 0u32;
        loop {
            let resp = self.transport.transmit(&frame)?;
            let parsed = parse_response(
                code,
                &resp,
                &mut slots,
                &plan,
                &audit,
                self.command_audit.as_mut(),
                handles,
                resp_handles,
            );
            match parsed {
                Err(Error::Tpm(rc)) if is_transient(rc) && attempt < MAX_TRANSIENT_RETRIES => {
                    attempt += 1;
                    backoff(attempt);
                }
                other => return other,
            }
        }
    }

    /// [`run`](Self::run) for a [`Command`] value: the same handle area,
    /// Names and parameter bytes whose [`Command::cp_hash`] a policy can
    /// bind to ahead of time.
    pub(crate) fn run_command(
        &mut self,
        cmd: &Command,
        auth: &mut Auth<'_>,
        resp_handles: usize,
    ) -> Result<RawResponse> {
        let names = cmd.name_slices();
        self.run(
            cmd.code(),
            cmd.handles(),
            &names,
            cmd.params(),
            auth,
            resp_handles,
        )
    }
}

/// Validates the authorization area, draws fresh `nonceCaller`s and computes
/// each session's `sessionValue` and the attributes it sends.
///
/// A command with an empty parameter area has nothing to encrypt, so a
/// session's `decrypt` request is dropped for it (and the attributes actually
/// sent, which the HMACs cover, reflect that). This lets one session with
/// `decrypt | encrypt` drive e.g. both `TPM2_Create` and `TPM2_Unseal`.
fn plan_sessions(
    slots: &mut [Slot<'_>],
    code: u32,
    handles: &[Handle],
    names: &[&[u8]],
    params: &[u8],
    rng: &mut Option<BoxedRng>,
) -> Result<SessionPlan> {
    if slots.len() > MAX_SESSIONS {
        return Err(Error::Usage(
            "at most three authorization sessions per command",
        ));
    }
    let n_auth = slots.iter().take_while(|s| s.authorizes_handle()).count();
    if slots[n_auth..].iter().any(Slot::authorizes_handle) {
        return Err(Error::Usage(
            "handle authorizations must precede audit/encryption-only sessions",
        ));
    }
    if n_auth > handles.len() {
        return Err(Error::Usage("more authorizations than command handles"));
    }
    let any_hmac = slots.iter().any(|s| matches!(s, Slot::Hmac { .. }));
    if any_hmac && names.len() != handles.len() {
        return Err(Error::Usage(
            "HMAC sessions need one Name per command handle",
        ));
    }

    let mut decrypt = None;
    let mut encrypt = None;
    let mut audit = None;
    let mut attrs = Vec::with_capacity(slots.len());
    for (i, slot) in slots.iter().enumerate() {
        if let Slot::Hmac { session, .. } = slot
            && !session.is_active()
        {
            return Err(Error::Usage("session is no longer loaded in the TPM"));
        }
        let mut a = slot.attributes();
        if params.is_empty() {
            a = SessionAttributes(a.0 & !SessionAttributes::DECRYPT);
        }
        attrs.push(a);
        if a.contains(SessionAttributes::DECRYPT) && decrypt.replace(i).is_some() {
            return Err(Error::Usage("only one session may set `decrypt`"));
        }
        if a.contains(SessionAttributes::ENCRYPT) && encrypt.replace(i).is_some() {
            return Err(Error::Usage("only one session may set `encrypt`"));
        }
        // Part 2, §8.4 (TPMA_SESSION): `auditExclusive` and `auditReset`
        // are only meaningful with `audit`; one session per command audits.
        if a.0 & (SessionAttributes::AUDIT_EXCLUSIVE | SessionAttributes::AUDIT_RESET) != 0
            && !a.contains(SessionAttributes::AUDIT)
        {
            return Err(Error::Usage(
                "`auditExclusive` / `auditReset` need the `audit` attribute",
            ));
        }
        if a.contains(SessionAttributes::AUDIT) && audit.replace(i).is_some() {
            return Err(Error::Usage("only one session may set `audit`"));
        }
    }

    let override_auth = response_auth_override(code, handles, params);
    let mut hmac_keys = Vec::with_capacity(slots.len());
    let mut resp_hmac_keys = Vec::with_capacity(slots.len());
    let mut enc_keys = Vec::with_capacity(slots.len());
    for (i, slot) in slots.iter_mut().enumerate() {
        match slot {
            Slot::Password(_) => {
                hmac_keys.push(None);
                resp_hmac_keys.push(None);
                enc_keys.push(None);
            }
            Slot::Hmac {
                session,
                auth_value,
            } => {
                let n = crypto::digest_size(session.hash_alg)?;
                let mut nonce = vec![0u8; n];
                fill_random(rng, &mut nonce)?;
                session.set_nonce_caller(nonce);
                let auth = auth_value.map(|a| (a, names[i]));
                // `includeAuth` is decided when the command is checked; the
                // value it pulls in for the response is the entity's auth
                // *after* the command ran.
                let include = session.include_auth(auth);
                let cmd_auth = auth_value.unwrap_or(&[]);
                let resp_auth = match &override_auth {
                    Some(new) if i == 0 && auth_value.is_some() => new.as_slice(),
                    _ => cmd_auth,
                };
                hmac_keys.push(Some(session.hmac_key_with(include, cmd_auth)));
                resp_hmac_keys.push(Some(session.hmac_key_with(include, resp_auth)));
                enc_keys.push(Some(session.encryption_key(*auth_value)));
            }
        }
    }
    Ok(SessionPlan {
        hmac_keys,
        resp_hmac_keys,
        enc_keys,
        attrs,
        decrypt,
        encrypt,
        audit,
    })
}

/// For commands that replace the auth value of the entity their first
/// handle authorizes, the auth value the TPM uses for that session's
/// *response* HMAC. The TPM re-reads the entity's authValue when it builds
/// the response (ms-tpm-20-ref `ComputeResponseHMAC` calls
/// `EntityGetAuthValue` on the associated handle), and by then
///
/// * `TPM2_HierarchyChangeAuth` (Part 3, §24.8), `TPM2_NV_ChangeAuth`
///   (Part 3, §31.15) and `TPM2_PCR_SetAuthValue` (Part 3, §22.7) have
///   stored `newAuth` / `auth`, the first (plaintext) parameter;
/// * `TPM2_NV_UndefineSpaceSpecial` (Part 3, §31.5) has deleted the index
///   and re-associated the session with `TPM_RH_NULL`, whose auth is empty
///   (`SessionRemoveAssociationToHandle`);
/// * `TPM2_Clear` (Part 3, §24.6) authorized by `TPM_RH_LOCKOUT` has reset
///   `lockoutAuth` to empty (`platformAuth` is untouched).
///
/// `TPM2_ObjectChangeAuth` is not listed: it returns a re-wrapped private
/// area and leaves the loaded object, and so its auth value, unchanged.
/// Neither are the other administration commands: `TPM2_ChangeEPS` resets
/// `endorsementAuth` but is authorized by the platform, and
/// `TPM2_HierarchyControl`, `TPM2_SetPrimaryPolicy`, `TPM2_ChangePPS` and
/// `TPM2_ClearControl` change no auth value (a policy session's response
/// HMAC does not cover the policy).
fn response_auth_override(
    code: u32,
    handles: &[Handle],
    params: &[u8],
) -> Option<Zeroizing<Vec<u8>>> {
    match code {
        cc::HIERARCHY_CHANGE_AUTH | cc::NV_CHANGE_AUTH | cc::PCR_SET_AUTH_VALUE => {
            let (start, end) = first_tpm2b(params)?;
            Some(Zeroizing::new(params[start..end].to_vec()))
        }
        cc::NV_UNDEFINE_SPACE_SPECIAL => Some(Zeroizing::new(Vec::new())),
        cc::CLEAR if handles.first() == Some(&Handle(rh::LOCKOUT)) => {
            Some(Zeroizing::new(Vec::new()))
        }
        _ => None,
    }
}

/// The `[start, end)` byte range of the data of the `TPM2B` at the head of
/// `params`, or `None` if `params` does not start with a complete one.
fn first_tpm2b(params: &[u8]) -> Option<(usize, usize)> {
    let len = u16::from_be_bytes([*params.first()?, *params.get(1)?]) as usize;
    (params.len() >= 2 + len).then_some((2, 2 + len))
}

#[allow(clippy::too_many_arguments)] // internal; one call site
fn parse_response(
    code: u32,
    resp: &[u8],
    slots: &mut [Slot<'_>],
    plan: &SessionPlan,
    audit: &AuditPlan,
    command_audit: Option<&mut CommandAuditTracker>,
    handles: &[Handle],
    resp_handles: usize,
) -> Result<RawResponse> {
    let mut r = Reader::new(resp);
    let tag = r.u16()?;
    let size = r.u32()? as usize;
    let rc = r.u32()?;
    if rc != 0 {
        return Err(Error::rc(rc));
    }
    if size != resp.len() {
        return Err(Error::Protocol(String::from(
            "response size header disagrees with received length",
        )));
    }

    let mut rhandles = Vec::with_capacity(resp_handles);
    for _ in 0..resp_handles {
        rhandles.push(Handle::unmarshal(&mut r)?);
    }

    let has_sessions = tag == st::SESSIONS;
    if has_sessions != !slots.is_empty() {
        return Err(Error::Protocol(String::from(
            "response session tag does not match the command's authorization area",
        )));
    }
    if !has_sessions {
        let params = r.take(r.remaining())?.to_vec();
        observe_command_audit(command_audit, code, handles, audit, &params)?;
        return Ok(RawResponse {
            handles: rhandles,
            params,
        });
    }

    let param_size = r.u32()? as usize;
    let mut pbytes = r.take(param_size)?.to_vec();
    // The response authorization area follows the parameters: one entry per
    // command session, in the same order.
    let mut entries = Vec::with_capacity(slots.len());
    for _ in 0..slots.len() {
        entries.push(parse_auth_response(&mut r)?);
    }
    if !r.is_empty() {
        return Err(Error::Protocol(String::from(
            "trailing bytes after the response authorization area",
        )));
    }

    // Verify every HMAC (over the still-encrypted parameters) before
    // absorbing any nonce or decrypting anything.
    for (i, slot) in slots.iter().enumerate() {
        if let Slot::Hmac { session, .. } = slot {
            let rp = rp_hash(session.hash_alg, rc, code, &pbytes)?;
            let key = plan.resp_hmac_keys[i]
                .as_ref()
                .expect("HMAC slot has a value");
            session.check_response(key, &rp, &entries[i])?;
        }
    }
    for (slot, entry) in slots.iter_mut().zip(entries.iter()) {
        if let Slot::Hmac { session, .. } = slot {
            session.absorb_response(entry);
        }
    }

    // Audit, over the parameters as received (still encrypted), like the
    // HMACs: the TPM encrypts the response before it audits
    // (ms-tpm-20-ref `BuildResponseSession`).
    if let (Some(a), Some(cp)) = (plan.audit, &audit.session)
        && let Slot::Hmac { session, .. } = &mut slots[a]
    {
        let rp = rp_hash(session.hash_alg, rc, code, &pbytes)?;
        session.record_audit(
            plan.attrs[a].contains(SessionAttributes::AUDIT_RESET),
            cp,
            &rp,
            entries[a]
                .attributes
                .contains(SessionAttributes::AUDIT_EXCLUSIVE),
        )?;
    }
    observe_command_audit(command_audit, code, handles, audit, &pbytes)?;

    if let Some(e) = plan.encrypt {
        let (start, end) = first_tpm2b(&pbytes).ok_or_else(|| {
            Error::Protocol(String::from(
                "encrypt session used but the response has no TPM2B first parameter",
            ))
        })?;
        if let Slot::Hmac { session, .. } = &slots[e] {
            let key = plan.enc_keys[e].as_ref().expect("HMAC slot has a value");
            session.crypt_param(key, &mut pbytes[start..end], false)?;
        }
    }

    Ok(RawResponse {
        handles: rhandles,
        params: pbytes,
    })
}

/// Feeds one successful command to the command-audit tracker, if installed.
fn observe_command_audit(
    tracker: Option<&mut CommandAuditTracker>,
    code: u32,
    handles: &[Handle],
    audit: &AuditPlan,
    resp_params: &[u8],
) -> Result<()> {
    let Some(t) = tracker else {
        return Ok(());
    };
    let cp = audit.command.as_ref().and_then(|c| c.as_deref());
    t.observe(code, handles, cp, |alg| rp_hash(alg, 0, code, resp_params))
}

/// How many times to resubmit a command the TPM answered with a transient
/// "try again" warning before giving up.
const MAX_TRANSIENT_RETRIES: u32 = 12;

/// Whether `rc` is a transient warning the spec says to resubmit on:
/// `TPM_RC_YIELDED` (0x908), `TPM_RC_TESTING` (0x90A, an algorithm is still
/// self-testing) or `TPM_RC_RETRY` (0x922, the TPM could not start the
/// command). All are format-zero, so `base()` is a no-op but keeps intent.
fn is_transient(rc: TpmRc) -> bool {
    matches!(rc.base().raw(), 0x908 | 0x90A | 0x922)
}

/// Brief capped backoff between resubmissions (no-op without `std`).
#[cfg(feature = "std")]
fn backoff(attempt: u32) {
    std::thread::sleep(std::time::Duration::from_millis((attempt as u64) * 5));
}

#[cfg(not(feature = "std"))]
fn backoff(_attempt: u32) {}

/// `rpHash = H(responseCode || commandCode || parameters)`.
fn rp_hash(alg: Alg, rc: u32, code: u32, params: &[u8]) -> Result<Vec<u8>> {
    let rc_be = rc.to_be_bytes();
    let code_be = code.to_be_bytes();
    crypto::hash_parts(alg, &[&rc_be, &code_be, params])
}

fn parse_auth_response(r: &mut Reader<'_>) -> Result<AuthResponse> {
    let nonce_tpm = r.tpm2b()?.to_vec();
    let attributes = SessionAttributes(r.u8()?);
    let hmac = r.tpm2b()?.to_vec();
    Ok(AuthResponse {
        nonce_tpm,
        attributes,
        hmac,
    })
}

/// Fills `buf` from `rng` if set, else from the OS CSPRNG (`std` only).
fn fill_random(rng: &mut Option<BoxedRng>, buf: &mut [u8]) -> Result<()> {
    if let Some(r) = rng {
        r.fill_bytes(buf);
        return Ok(());
    }
    os_random(buf)
}

#[cfg(feature = "std")]
fn os_random(buf: &mut [u8]) -> Result<()> {
    purecrypto::rng::OsRng.fill_bytes(buf);
    Ok(())
}

#[cfg(not(feature = "std"))]
fn os_random(_buf: &mut [u8]) -> Result<()> {
    Err(Error::Usage(
        "sessions need a random source without `std`: call `Tpm::set_rng`",
    ))
}
