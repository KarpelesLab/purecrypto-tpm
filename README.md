# purecrypto-tpm

[![CI](https://github.com/KarpelesLab/purecrypto-tpm/actions/workflows/ci.yml/badge.svg)](https://github.com/KarpelesLab/purecrypto-tpm/actions/workflows/ci.yml)
[![crates.io](https://img.shields.io/crates/v/purecrypto-tpm.svg)](https://crates.io/crates/purecrypto-tpm)
[![docs.rs](https://img.shields.io/docsrs/purecrypto-tpm)](https://docs.rs/purecrypto-tpm)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

A **pure-Rust TPM 2.0 stack**. It speaks the TPM 2.0 command/response wire
protocol (TCG *TPM 2.0 Library Specification*, Parts 1–4) **directly**: no
`tpm2-tss`, no C, no foreign code, no `unsafe`. The cryptography it needs
(SHA-2, HMAC, KDFa/KDFe, AES-CFB, ECDH, RSA-OAEP, ECDSA/RSA verification)
comes from the sibling [`purecrypto`](https://crates.io/crates/purecrypto)
crate, so the whole stack is Rust. The core is `#![no_std]` + `alloc`.

## Status

The crate covers most of what an application needs from a TPM: sessions of
every kind with parameter encryption, objects and sealing, policies, NV
storage, signing and other key operations, attestation with host-side
verification, and credential activation / import. Everything below is
tested against [swtpm](https://github.com/stefanberger/swtpm) in CI. The API
is not frozen yet: expect breaking changes between minor versions while the
crate is 0.x.

- **Wire protocol**: big-endian marshalling with bounds-checked,
  allocation-bounded parsing of every response; full `TPMT_PUBLIC`
  (RSA, ECC, KEYEDHASH, SYMCIPHER) with object Names; automatic resubmission
  on `TPM_RC_RETRY` / `YIELDED` / `TESTING`.
- **Sessions**: passwords; HMAC, policy and trial sessions, unbound or
  bound, unsalted or salted to an ECC or RSA key; up to three sessions per
  command (multiple authorizations, encrypt/audit-only sessions); AES-CFB and
  XOR parameter encryption in both directions; response HMACs always
  verified.
- **Policy**: `PolicyPCR`, `PolicySecret`, `PolicySigned`, `PolicyAuthValue`,
  `PolicyPassword`, `PolicyCommandCode`, `PolicyOR`, `PolicyNV`,
  `PolicyLocality`, `PolicyCpHash`, `PolicyNameHash`, `PolicyNvWritten`,
  `PolicyDuplicationSelect`, `PolicyAuthorize` (with real `VerifySignature`
  tickets), `PolicyAuthorizeNV`, `PolicyTicket`, `PolicyCounterTimer`,
  `PolicyTemplate`, `PolicyPhysicalPresence`, `PolicyGetDigest`,
  `PolicyRestart`; plus a host-side `PolicyBuilder` that computes the same
  digests without a TPM, and `command::Command`, which computes a command's
  `cpHash` / `nameHash` ahead of time (for `PolicyCpHash`, `PolicyNameHash`
  and a signed `cpHashA`) from the same marshalling the command methods
  send.
- **Objects**: `CreatePrimary`, `Create`, `Load`, `CreateLoaded` (including
  derived objects), `Unseal`, `ReadPublic`, `ObjectChangeAuth`,
  `LoadExternal`, `ContextSave`/`ContextLoad`, `EvictControl`,
  `FlushContext`; `HierarchyChangeAuth`, `Clear`,
  `DictionaryAttackLockReset`/`Parameters`; TCG EK and SRK templates.
- **Hierarchy and platform administration**: `HierarchyControl`,
  `SetPrimaryPolicy`, `ChangeEPS`/`ChangePPS`, `ClearControl`,
  `PCR_Allocate`, `PCR_SetAuthPolicy`/`SetAuthValue`, `PP_Commands`,
  `SetAlgorithmSet`, `ClockRateAdjust`.
- **NV storage**: define/undefine (including `UndefineSpaceSpecial`),
  read/write (chunked), counters, bit fields, extend indices, read/write/global
  locks, `NV_ChangeAuth`, with index Names kept in step automatically.
- **PCRs and misc**: `PCR_Read`/`Extend`/`Event`/`Reset`, `GetRandom`,
  `StirRandom`, `SelfTest`, `ReadClock`, `ClockSet`, `TestParms`, `Hash`, and
  typed, paged `GetCapability` (properties, algorithms, commands, curves,
  handles, PCR banks).
- **Key operations**: `Sign`, `VerifySignature`, hash and HMAC sequences,
  `EventSequenceComplete`, `HMAC`, `ECDH_KeyGen`/`ZGen`, two-phase key
  exchange (`EC_Ephemeral`, `ZGen_2Phase` with ECDH, ECMQV or SM2),
  ECDAA anonymous signing (`Commit` + `Sign`), EC-Schnorr,
  `RSA_Encrypt`/`Decrypt`, `EncryptDecrypt`, `EncryptDecrypt2`.
- **Attestation**: `Quote`, `Certify`, `CertifyCreation`, `NV_Certify`
  (contents and digest forms), `CertifyX509` (with a typed DER builder
  for the partial certificate — names, validity, keyUsage,
  basicConstraints, key identifiers, raw extensions — and assembly of the
  complete DER X.509 certificate), `GetTime`, `GetCommandAuditDigest`, `GetSessionAuditDigest`,
  `SetCommandCodeAuditStatus`, with host-side tracking of session and command
  audit digests; host-side
  verification of signatures (RSASSA, RSA-PSS, ECDSA and EC-Schnorr on
  P-256/384/521, ECDAA against its commitment),
  quotes (nonce, PCR selection, PCR digest), certifications and time
  attestations.
- **Credentials and duplication**: `MakeCredential` (on the TPM or
  host-side), `ActivateCredential`, `Duplicate`, `Rewrap`, `Import`, and
  host-side import blobs for externally generated ECC/RSA/HMAC/symmetric keys
  and sealed data.

### Not implemented yet

- Ahead-of-time `cpHash` constructors exist only for the commands policies
  usually bind (`Unseal`, the NV data commands, `Duplicate`, `Sign`); hash
  any other command with `Command::new(..).with_handle(..).with_params(..)`.
  See the `session` module docs for the exact policy status.
- Field upgrade (`FieldUpgradeStart`/`FieldUpgradeData`, `FirmwareRead`).
- The attached-component and ACT commands, and full DAA verification
  against an issuer credential (pairings on BN curves).
- `Create` sends `outsideInfo` and `creationPCR` empty.
- Transports: Linux character devices and the TCP simulator protocol only;
  no Windows TBS, no `tpm2-abrmd` D-Bus, no async API.

## Design

Built bottom-up, each layer a module:

| Layer | Module | What it is |
| ----- | ------ | ---------- |
| Marshalling | `marshal` | Big-endian `Marshal`/`Unmarshal` traits and a bounds-checked `Reader`; `TPM2B` length prefixes; bounded list counts. |
| Types | `types` | Constants (`cc`, `st`, `rh`, `Alg`, …), `Handle`, `TPMA_*` attributes, and the structures: `structures` (`Public`, `Template`, PCR selections, contexts), `nv` (`NvPublic`, `NvAttributes`, `NvIndex`), `signature` (`Signature`, `SigScheme`, tickets), `attest` (`Attest`), `capability` (`Capabilities`), `sensitive` (`Sensitive`). |
| Transport | `transport` | A `Transport` trait with two `std` backends: the Linux character device and the MS/swtpm simulator socket. |
| Crypto | (internal) | SHA-2/HMAC by algorithm id over `purecrypto`, KDFa/KDFe, AES-CFB and XOR parameter encryption. |
| Sessions | `session` | HMAC/policy/trial sessions: session keys, salting (`SaltKey`), binding, command HMACs and response verification, parameter encryption. |
| Commands | `commands` | Typed methods on `Tpm` (one submodule per area: `object`, `nv`, `policy`, `sign`, `attest`, `credential`, `duplication`, …), and `Auth` for each command's authorization area. |
| Policy | `policy` | `PolicyBuilder`: host-side policy digests (for `authPolicy` values) without a TPM. |
| Verification | `verify` | Host-side checks of signatures, quotes, certifications and time attestations. |
| Credentials | `credential` | Host-side `MakeCredential` and import-blob construction (`TPM2_Import` inputs). |

### `no_std`

The marshalling, session and command core is `#![no_std]` + `alloc`
(`default-features = false`) and builds for bare-metal targets such as
`thumbv7em-none-eabi`. The OS transports need the default `std` feature.
Without `std`, implement `Transport` for your link to the TPM, and give the
`Tpm` a random source for session nonces with `Tpm::set_rng`:

```rust
use purecrypto_tpm::transport::Transport;

/// A TPM behind some board-specific bus.
struct SpiTpm {/* ... */}

impl Transport for SpiTpm {
    fn transmit(&mut self, command: &[u8]) -> purecrypto_tpm::Result<Vec<u8>> {
        // Send one complete command, return one complete response.
        unimplemented!("{} bytes", command.len())
    }
}
```

## Stability

The crate follows semver for 0.x: a breaking change bumps the minor version
(0.2 to 0.3), a patch release only adds. Without a breaking change, a release
may add:

- fields to the `#[non_exhaustive]` structs (`Public`, `SensitiveCreate`, the
  command results, …): read and assign their public fields, but build them
  with `new(..)`, `Default` or a template, not a struct literal;
- variants to the `#[non_exhaustive]` enums (`Error`, `Auth`, the scheme and
  capability enums, …): match them with a `_` arm;
- methods, including on the `Transport` trait (always with a default
  implementation) and on the sealed `Marshal`/`Unmarshal` traits, which only
  this crate implements;
- modules, functions, types and constants.

Commitments: the code-point newtypes expose their spec-sized integer (`Alg`,
`Handle`, `TpmRc`, `ObjectAttributes`, `SessionAttributes`, `NvAttributes`, the
capability attribute/manufacturer words, `x509::KeyUsage`); `Buffer` is a
`Vec<u8>` and `PcrSelectionList` / `TpmPropertyList` are `Vec`s; every public
type is `Send + Sync` (`Tpm<T>` when `T` is), and the existing `Copy`, `Eq`,
`Hash` and `Default` impls stay (`tests/api.rs` checks them).

The one public dependency is `purecrypto`, re-exported as
`purecrypto_tpm::purecrypto`: its `rng::RngCore` and `rng::CryptoRng` traits
bound the RNG arguments (`Tpm::with_rng`, `Tpm::set_rng`,
`start_session_with_rng`, `credential::*_with_rng`), and `zeroize::Zeroizing`
wraps the secret `Tpm::activate_credential` returns.

## Transports

```rust
use purecrypto_tpm::Tpm;
use purecrypto_tpm::transport::{DeviceTransport, SimulatorTransport};

fn open() -> purecrypto_tpm::Result<()> {
    // Real hardware via the in-kernel resource manager (/dev/tpmrm0).
    let _tpm = Tpm::new(DeviceTransport::open_default()?);

    // Or a simulator over TCP, for testing without hardware. swtpm's data
    // socket (2321) speaks the mssim framing; start it with
    // `--flags startup-clear` so it powers on and runs TPM2_Startup itself.
    let _tpm = Tpm::new(SimulatorTransport::connect_default()?);

    // The ms-tpm-20-ref / IBM simulator drives power over a second
    // "platform" socket (2322) instead:
    let mut sim = SimulatorTransport::connect_mssim_default()?;
    sim.power_on()?; // POWER_ON + NV_ON over the platform socket
    let mut tpm = Tpm::new(sim);
    tpm.startup(purecrypto_tpm::types::su::CLEAR)?;
    Ok(())
}
```

`/dev/tpm0` and `/dev/tpmrm0` are typically root-only. Use a group/udev rule,
run elevated, or point at a simulator for unprivileged development:

```text
swtpm socket --tpm2 --server type=tcp,port=2321 --ctrl type=tcp,port=2322 \
  --tpmstate dir=$(mktemp -d) --flags not-need-init,startup-clear
```

## Examples

Every block below is compiled as a doctest. Each one is a function taking an
open `Tpm`; [`examples/`](examples) has runnable versions.

### Sealing

Seal a secret under a storage parent and unseal it again, the last step over
an HMAC session (the auth value never crosses the bus):

```rust
use purecrypto_tpm::transport::Transport;
use purecrypto_tpm::types::{Alg, Buffer, Handle, Public, SensitiveCreate, rh};
use purecrypto_tpm::{Auth, Result, Tpm};

fn seal_unseal<T: Transport>(tpm: &mut Tpm<T>) -> Result<()> {
    // Restricted ECC storage parent under the owner hierarchy (empty owner auth).
    let parent = tpm.create_primary(
        Handle(rh::OWNER),
        &SensitiveCreate::default(),
        &Public::ecc_storage_parent(Alg::SHA256),
        &mut Auth::Password(b""),
    )?;

    // Seal a secret under that parent, protected by its own auth value.
    let sealed = SensitiveCreate::new(
        Buffer::from(&b"seal-pw"[..]),   // its auth value
        Buffer::from(&b"my secret"[..]), // the data to seal
    );
    let blob = tpm.create(
        parent.handle,
        parent.name.as_slice(),
        &sealed,
        &Public::sealed_data(Alg::SHA256),
        &mut Auth::Password(b""),
    )?;

    // Load and unseal it, this time over an HMAC session.
    let obj = tpm.load(
        parent.handle,
        parent.name.as_slice(),
        &blob.private,
        &blob.public,
        &mut Auth::Password(b""),
    )?;
    let mut sess = tpm.start_hmac_session(Alg::SHA256)?;
    let secret = tpm.unseal(
        obj.handle,
        obj.name.as_slice(),
        &mut Auth::Session { session: &mut sess, auth_value: b"seal-pw" },
    )?;
    assert_eq!(secret, b"my secret");

    tpm.flush_session(sess)?;
    tpm.flush_context(obj.handle)?;
    tpm.flush_context(parent.handle)?;
    Ok(())
}
```

### Salted, encrypted session

Salt a session to the storage key so its keys depend on a secret only this
TPM can decrypt, and turn on parameter encryption both ways. The sealed data
then travels encrypted in `TPM2_Create`'s command and `TPM2_Unseal`'s
response. ([`examples/salted_session.rs`](examples/salted_session.rs))

```rust
use purecrypto_tpm::session::{SaltKey, SessionCipher, SessionOptions};
use purecrypto_tpm::transport::Transport;
use purecrypto_tpm::types::{
    Alg, Buffer, Handle, Public, SensitiveCreate, SessionAttributes, rh,
};
use purecrypto_tpm::{Auth, Result, Tpm};

fn salted_seal<T: Transport>(tpm: &mut Tpm<T>, secret: &[u8]) -> Result<Vec<u8>> {
    let srk = tpm.create_primary(
        Handle(rh::OWNER),
        &SensitiveCreate::default(),
        &Public::srk_ecc_p256(),
        &mut Auth::Password(b""),
    )?;

    // For a persistent SRK, `read_public` it and check the Name against a
    // pinned value with `SaltKey::from_public_checked`.
    let key = SaltKey::try_from(&srk.public_area()?)?;
    let mut sess = tpm.start_session(
        &SessionOptions::new(Alg::SHA256)
            .salted(srk.handle, srk.name.as_slice(), &key)
            .cipher(SessionCipher::aes128_cfb())
            .attributes(
                SessionAttributes::continue_session()
                    .with(SessionAttributes::DECRYPT | SessionAttributes::ENCRYPT),
            ),
    )?;

    let blob = tpm.create(
        srk.handle,
        srk.name.as_slice(),
        &SensitiveCreate::new(Buffer::empty(), Buffer::from(secret)),
        &Public::sealed_data(Alg::SHA256),
        &mut Auth::Session { session: &mut sess, auth_value: b"" },
    )?;
    let obj = tpm.load(
        srk.handle,
        srk.name.as_slice(),
        &blob.private,
        &blob.public,
        &mut Auth::Session { session: &mut sess, auth_value: b"" },
    )?;
    let out = tpm.unseal(
        obj.handle,
        obj.name.as_slice(),
        &mut Auth::Session { session: &mut sess, auth_value: b"" },
    )?;

    tpm.flush_session(sess)?;
    tpm.flush_context(obj.handle)?;
    tpm.flush_context(srk.handle)?;
    Ok(out)
}
```

### Sealing to a PCR policy

Compute the `authPolicy` on the host with `PolicyBuilder`, seal with
`userWithAuth` clear (so only a policy session can unseal), and unseal with a
policy session that asserts `TPM2_PolicyPCR`. Once the PCR changes, the
unseal fails. ([`examples/pcr_policy_seal.rs`](examples/pcr_policy_seal.rs))

```rust
use purecrypto_tpm::commands::CreatePrimaryResult;
use purecrypto_tpm::policy::PolicyBuilder;
use purecrypto_tpm::session::SessionOptions;
use purecrypto_tpm::transport::Transport;
use purecrypto_tpm::types::{
    Alg, Buffer, ObjectAttributes, PcrSelection, PcrSelectionList, Public, SensitiveCreate,
};
use purecrypto_tpm::{Auth, Error, Result, Tpm};

fn seal_to_pcr16<T: Transport>(
    tpm: &mut Tpm<T>,
    parent: &CreatePrimaryResult,
    secret: &[u8],
) -> Result<Vec<u8>> {
    let sel = PcrSelectionList(vec![PcrSelection::single(Alg::SHA256, 16)]);
    let value = tpm
        .pcr_read_one(Alg::SHA256, 16)?
        .ok_or(Error::Usage("no SHA-256 bank"))?;

    // authPolicy = PolicyPCR(sha256:16 = its current value).
    let policy = PolicyBuilder::new(Alg::SHA256)?
        .pcr(&sel, &[value.as_slice()])
        .into_digest();
    let mut template = Public::sealed_data(Alg::SHA256);
    template.auth_policy = Buffer::from(policy.as_slice());
    template.attributes.0 &= !ObjectAttributes::USER_WITH_AUTH;

    let blob = tpm.create(
        parent.handle,
        parent.name.as_slice(),
        &SensitiveCreate::new(Buffer::empty(), Buffer::from(secret)),
        &template,
        &mut Auth::Password(b""),
    )?;
    let obj = tpm.load(
        parent.handle,
        parent.name.as_slice(),
        &blob.private,
        &blob.public,
        &mut Auth::Password(b""),
    )?;

    // Unseal: a policy session that asserts PolicyPCR (empty pcrDigest =
    // "the PCRs' current values").
    let mut sess = tpm.start_policy_session(&SessionOptions::new(Alg::SHA256))?;
    tpm.policy_pcr(&mut sess, &sel, &[])?;
    let out = tpm.unseal(
        obj.handle,
        obj.name.as_slice(),
        &mut Auth::Session { session: &mut sess, auth_value: b"" },
    )?;

    tpm.flush_session(sess)?;
    tpm.flush_context(obj.handle)?;
    Ok(out)
}
```

### Quote and host-side verification

Quote PCRs with an attestation key, then verify the quote without the TPM:
signature, nonce, PCR selection and PCR digest.
([`examples/quote.rs`](examples/quote.rs))

```rust
use purecrypto_tpm::transport::Transport;
use purecrypto_tpm::types::{
    Alg, Handle, PcrSelection, PcrSelectionList, Public, SensitiveCreate, SigScheme, rh,
};
use purecrypto_tpm::verify::verify_quote;
use purecrypto_tpm::{Auth, Tpm};

fn quote<T: Transport>(
    tpm: &mut Tpm<T>,
    nonce: &[u8],
) -> Result<(), Box<dyn std::error::Error>> {
    // A restricted ECDSA P-256 signing key (an AK) under the endorsement hierarchy.
    let ak = tpm.create_primary(
        Handle(rh::ENDORSEMENT),
        &SensitiveCreate::default(),
        &Public::ecc_restricted_signing(Alg::SHA256),
        &mut Auth::Password(b""),
    )?;
    // PCRs 0..=7 of the SHA-256 bank.
    let sel = PcrSelectionList(vec![PcrSelection::new(Alg::SHA256, vec![0xFF, 0, 0])]);

    let q = tpm.quote(
        ak.handle,
        ak.name.as_slice(),
        nonce,
        &SigScheme::Null,
        &sel,
        &mut Auth::Password(b""),
    )?;
    let pcrs = tpm.pcr_read(&sel)?; // a verifier would replay an event log instead
    tpm.flush_context(ak.handle)?;

    // On the verifier: the AK's public area, the quote and the expected PCR values.
    let attest = verify_quote(
        &ak.public_area()?,
        q.attest_bytes.as_slice(),
        &q.signature,
        nonce,
        &sel,
        &pcrs.values,
    )?;
    println!("quote verified, TPM clock {} ms", attest.clock_info.clock);
    Ok(())
}
```

`verify_quote` only proves that the AK signed the quote. Whether the AK
belongs to a genuine TPM is a separate question, answered for example with
an EK certificate and `ActivateCredential` (see the `credential` module).

### NV storage

Define a counter index protected by its own auth value, increment it and
read it back. ([`examples/nv_counter.rs`](examples/nv_counter.rs))

```rust
use purecrypto_tpm::commands::nv::NvAuthHandle;
use purecrypto_tpm::transport::Transport;
use purecrypto_tpm::types::{Alg, Handle, NvAttributes, NvPublic, NvType, rh};
use purecrypto_tpm::{Auth, Result, Tpm};

fn counter<T: Transport>(tpm: &mut Tpm<T>) -> Result<u64> {
    let owner = Handle(rh::OWNER);
    let attrs = NvAttributes::new(NvType::Counter) | NvAttributes::AUTHWRITE | NvAttributes::AUTHREAD;
    let public = NvPublic::new(Handle(0x0150_0100), Alg::SHA256, attrs, 8);
    let mut index = tpm.nv_define_space(owner, b"pin", &public, &mut Auth::Password(b""))?;

    // `index` tracks the attributes and Name as the TPM changes them
    // (WRITTEN here), so later HMAC sessions still bind the right Name.
    tpm.nv_increment(NvAuthHandle::Index, &mut index, &mut Auth::Password(b"pin"))?;
    let value = tpm.nv_read_u64(NvAuthHandle::Index, &index, &mut Auth::Password(b"pin"))?;

    tpm.nv_undefine_space(owner, &index, &mut Auth::Password(b""))?;
    Ok(value)
}
```

### Runnable examples

[`examples/`](examples) holds complete programs. Choose the TPM with an
argument (`sim:HOST:PORT` or `dev:PATH`) or the `PURECRYPTO_TPM_SIM` /
`PURECRYPTO_TPM_DEVICE` environment variables; without either they use
`/dev/tpmrm0`. They assume empty hierarchy auth values (a fresh simulator)
and clean up what they create.

```sh
# Random bytes plus a capability dump: manufacturer, firmware, PCR banks,
# algorithms, commands, curves, handles, clock.
PURECRYPTO_TPM_SIM=127.0.0.1:2321 cargo run --example tpm_info
cargo run --example tpm_info -- dev:/dev/tpmrm0

cargo run --example seal_unseal -- sim:127.0.0.1:2321     # create/load/unseal over an HMAC session
cargo run --example salted_session -- sim:127.0.0.1:2321  # salted session, AES-CFB both ways
cargo run --example pcr_policy_seal -- sim:127.0.0.1:2321 # seal to PCR 16; extend; unseal fails
cargo run --example quote -- sim:127.0.0.1:2321           # AK quote + host-side verify_quote
cargo run --example nv_counter -- sim:127.0.0.1:2321      # NV counter, password and HMAC auth
```

## Development

The crate depends on the published `purecrypto` from crates.io. To co-develop
against a local checkout, add a patch to `Cargo.toml` (don't commit it; CI and
`cargo publish` should use the release):

```toml
[patch.crates-io]
purecrypto = { path = "../purecrypto" }
```

Run the full test suite (unit tests, doctests, and the simulator integration
tests in `tests/*.rs`) against a local swtpm:

```sh
swtpm socket --tpm2 --server type=tcp,port=2321 --ctrl type=tcp,port=2322 \
  --tpmstate dir=$(mktemp -d) --flags not-need-init,startup-clear &
PURECRYPTO_TPM_SIM=127.0.0.1:2321 cargo test -- --test-threads=1
```

The integration tests skip themselves without `PURECRYPTO_TPM_SIM`, so a bare
`cargo test` runs only the unit tests and doctests. They drive one shared
simulator, so they serialize on a lock within each test binary; pass
`--test-threads=1` as well to keep the output readable.

CI (`.github/workflows/ci.yml`) runs `cargo fmt --check`, clippy with
warnings denied, `cargo test --all-features`, `cargo test
--no-default-features`, every `tests/*.rs` against swtpm, `no_std` builds
(including `thumbv7em-none-eabi`), the MSRV (1.95) check and a docs build
with warnings denied. [release-plz](https://release-plz.dev) opens release
PRs and publishes to crates.io.

### Fuzzing

Everything that parses TPM output has
[cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz) targets in
[`fuzz/`](fuzz). It is a separate package with its own `[workspace]`, so normal
builds, CI and `cargo publish` ignore it. The targets:

| Target | Covers |
|---|---|
| `unmarshal` | the `marshal::Reader` and every `Unmarshal` impl (public and sensitive areas, NV public, contexts, attestations, signatures, tickets, ECC points, scheme unions) plus the `unmarshal_2b` readers, checking that each parse re-marshals to the bytes it consumed |
| `capability` | `TPM2_GetCapability` page and union decoding |
| `structures` | the `from_bytes` parsers and the host logic on parsed values: Names, templates, NV indices, salt keys, the audit-attestation checks; and the X.509 `partialCertificate` builder |
| `keys` | host-side crypto over keys a TPM returned: `verify::*` (signatures, quotes, certify, NV certify, time, ECDAA), salt encryption, credential and import-blob wrapping |
| `response` | `Tpm::run`'s response unframing and the reply parsing of the misc, PCR, capability, clock, hierarchy, dictionary-attack, admin, audit, context and session-start commands, through a transport that replays response frames from the input |
| `response_objects` | the same for the object, NV, credential, duplication, sign/hash/HMAC, attestation (including `CertifyX509` certificate assembly) and crypto commands |
| `response_policy` | the same for the policy commands, auth tickets included |
| `response_sessions` | the response authorization area with HMAC and policy sessions: HMAC verification, the nonce chain, parameter decryption (AES-CFB and XOR) and the audit digests, against a fake TPM that computes valid response HMACs so the paths behind the check are reached |

It needs a nightly toolchain:

```sh
cargo install cargo-fuzz
cd fuzz
cargo +nightly fuzz list
cargo +nightly fuzz run response_sessions -- -max_total_time=300 -malloc_limit_mb=64
```

The harness reaches a few internals (a session with chosen nonces, raw salt
encryption) through a hidden `__fuzz` module that only exists under
`--cfg fuzzing`, which `cargo fuzz` sets; it is not part of the API.

Real TPM responses make good seeds for the `response*` targets: each input is
`which, flags, n, extra[n]` followed by response frames (cut by their own size
field), so a recorded response prefixed with the command's selector byte and
two zero bytes is a valid seed.

## License

MIT, see [LICENSE](LICENSE). © 2026 Karpelès Lab Inc.
