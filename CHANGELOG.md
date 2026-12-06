# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.0](https://github.com/KarpelesLab/purecrypto-tpm/compare/v0.1.0...v0.2.0) - 2026-12-06

### Other

- cargo-semver-checks job against the last crates.io release
- Stability section; re-export purecrypto
- audit derives and auto traits; guard them in tests/api.rs
- seal Marshal/Unmarshal; document Transport as open; Box<T> transport
- #[non_exhaustive] on Auth, AuthEntry, SaltKey and SessionCipher
- #[non_exhaustive] on every public struct with public fields
- make session plumbing crate-private; Session fields behind accessors
- flag runaway command loops; README lists the fuzz targets
- cover every parser and every command's reply
- README lists the CertifyX509 certificate builder; drop it from future work
- build CertifyX509 partial certificates with the builder; full ECC and RSA certificates
- require keyUsage in partial certificates; list the module in the crate docs
- partialCertificate DER builder and complete certificate from CertifyX509
- build TPM2_Sign through Command::sign (one marshalling path)
- README and commands module list for two-phase ECC, ECDAA, CertifyX509, EncryptDecrypt
- simulator coverage for two-phase ECC, ECDAA, EC-Schnorr, CertifyX509, EncryptDecrypt v1, NV digest certify
- CertifyX509 with TBSCertificate reassembly
- ECC two-phase exchange, Commit/ECDAA, EC-Schnorr and NV digest verification
- return policy sessions in the session ranges and page within the range
- README lists the hierarchy and platform administration commands
- simulator coverage for hierarchy and platform administration
- Hierarchy and platform administration commands
- README and session status for ahead-of-time cpHash
- simulator coverage for cpHash- and nameHash-bound policies
- nameHash helpers and cpHash/nameHash docs
- Command value shared by run's cpHash and the NV/Unseal/Duplicate methods
- README/lib status for policy, audit and DA commands; fix audit-digest section refs
- session Status lists the newer policy commands; commands module list
- use dictionary_attack_lock_reset in connect(); noDA for wrong-auth objects
- only an auditAlg change clears the command-audit digest
- simulator coverage for session and command audit
- host-tracked session and command audit digests; SetCommandCodeAuditStatus
- connect() clears DA lockout and flushes leftover objects/sessions
- no-default-features doc build is link-clean; CI builds it
- unit tests for TPMT_TK_AUTH parsing; PolicyRestart is Part 3 section 11.2
- EK credential activation via PolicySecret, Duplicate end to end, signing with imported keys
- real PolicyAuthorize/AuthorizeNV/Ticket/Template/CounterTimer, DA reset, typed PCR_Reset
- Typed PolicySigned/PolicyAuthorize, PolicyTicket/CounterTimer/Template/AuthorizeNV/PhysicalPresence, DA commands
- rewrite the README and crate docs for the current feature set
- re-export the NV, signature, attestation, capability and sensitive types
- simulator coverage for derived objects (CreateLoaded under a derivation parent)
- salted_session, quote, nv_counter and pcr_policy_seal
- gate the policy/credential sim tests on `simulator`; no_std-safe SaltKey doctest; CI runs no-default-features tests
- simulator coverage for multi-auth attestation commands
- host-side checks for Certify, NV_Certify and GetTime
- EventSequenceComplete; bind a sequence's empty Name in cpHash
- Certify/GetTime over Auth, plus NV_Certify and audit digests
- gate simulator integration tests on the simulator feature
- simulator coverage for policy sessions and auth-changing commands
- Policy sessions, policy commands, NV_ChangeAuth and NV_UndefineSpaceSpecial
- Add host-side policy digest calculator and policy command codes
- fold the credential/duplication command codes into cc
- simulator coverage for credential activation, import and rewrap
- Credential activation and import: host MakeCredential, import blobs, commands
- Add TPMT_SENSITIVE (marshal/unmarshal, zeroized, redacted Debug)
- simulator coverage for key operations and attestation
- host-side signature and quote verification
- sign/verify, hashing, HMAC, sequences, ECDH, RSA, EncryptDecrypt2, attestation
- TPMT_SIGNATURE, TPMT_SIG_SCHEME, tickets, ECC point and TPMS_ATTEST
- cancel superseded CI runs on the same branch/PR
- use the typed AsymScheme/KdfScheme in sim_misc after the Public rework
- Add tpm_info and seal_unseal examples; README roadmap and fuzz docs
- correct crate-level claims
- import ToString in tests for no_std builds
- Add cargo-fuzz harness for the untrusted-input path
- simulator coverage for capabilities and misc/PCR commands
- Add PCR_Reset and PCR_Event
- Typed GetCapability decoding, paging helpers and misc commands
- sub-readers, bounded TPML counts, expect_end; edge-case tests
- simulator coverage for encrypted, salted, bound and multi-session auth
- multiple auths, parameter encryption, salted and bound sessions
- simulator coverage for the object model and lifecycle commands
- Add ReadPublic, CreateLoaded, ObjectChangeAuth, LoadExternal, context and hierarchy commands
- Model TPMT_PUBLIC fully: unmarshal, Names, key accessors, templates
- NV storage against the simulator
- NV storage (define/undefine, read/write, counters, locks)
- model TPMA_NV, TPM_NT, TPMS_NV_PUBLIC and NV index Names
- share the simulator connect helper; run every test binary vs swtpm in CI
- Bump purecrypto to 0.10; raise MSRV to 1.95
- Resubmit commands on transient TPM warnings (RETRY/YIELDED/TESTING)
- drive the simulated TPM serially in integration tests
