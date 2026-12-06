//! Compile-time guards for the auto traits and derives the public API
//! promises (see "Stability" in the crate docs). Removing any of them is a
//! breaking change, so losing one must fail this build rather than slip into
//! a release. Nothing here runs: the checks are `const` evaluations of
//! functions whose bounds are the promises.
//!
//! Builds with any feature set: the OS transports are checked only when their
//! features are on.

#![allow(dead_code)]

use core::hash::Hash;
use core::panic::{RefUnwindSafe, UnwindSafe};

use purecrypto_tpm::transport::Transport;
use purecrypto_tpm::{
    Auth, AuthEntry, Tpm, command, commands, credential, error, marshal, policy, session, types,
    verify, x509,
};

const fn send_sync<T: Send + Sync>() {}
const fn unpin<T: Unpin>() {}
const fn unwind_safe<T: UnwindSafe + RefUnwindSafe>() {}
const fn copy<T: Copy>() {}
const fn eq<T: Eq>() {}
const fn hash<T: Hash>() {}
const fn default<T: Default>() {}

/// `Tpm<T>` is `Send`/`Sync`/`Unpin` whenever its transport is: the RNG it
/// stores is a `Box<dyn CryptoRngCore + Send + Sync>`.
const fn tpm<T: Transport + Send + Sync + Unpin>() {
    send_sync::<Tpm<T>>();
    unpin::<Tpm<T>>();
}

const _: () = {
    tpm::<Box<dyn Transport + Send + Sync>>();
    tpm::<&'static mut (dyn Transport + Send + Sync)>();
};

const _: () = {
    // Every public type is `Send + Sync` (`Tpm<T>` when `T` is).
    send_sync::<Auth<'static>>();
    send_sync::<AuthEntry<'static>>();
    send_sync::<command::Command>();
    send_sync::<commands::CreateLoadedResult>();
    send_sync::<commands::CreatePrimaryResult>();
    send_sync::<commands::CreateResult>();
    send_sync::<commands::DuplicateResult>();
    send_sync::<commands::LoadResult>();
    send_sync::<commands::MakeCredentialResult>();
    send_sync::<commands::PcrReadResult>();
    send_sync::<commands::ReadPublicResult>();
    send_sync::<commands::RewrapResult>();
    send_sync::<commands::attest::AttestResult>();
    send_sync::<commands::attest::CertifyX509Result>();
    send_sync::<commands::audit::CommandAuditTracker>();
    send_sync::<commands::crypto_ops::CommitResult>();
    send_sync::<commands::crypto_ops::EcEphemeralResult>();
    send_sync::<commands::crypto_ops::EcdhKeyGenResult>();
    send_sync::<commands::crypto_ops::EncryptDecryptResult>();
    send_sync::<commands::crypto_ops::ZGen2PhaseResult>();
    send_sync::<commands::dictionary_attack::DaParameters>();
    send_sync::<commands::hierarchy::HierarchyEnable>();
    send_sync::<commands::misc::CapabilityData>();
    send_sync::<commands::misc::ClockAdjust>();
    send_sync::<commands::misc::ClockInfo>();
    send_sync::<commands::misc::HashResult>();
    send_sync::<commands::misc::HashcheckTicket>();
    send_sync::<commands::misc::TestResult>();
    send_sync::<commands::misc::TimeInfo>();
    send_sync::<commands::nv::NvAuthHandle>();
    send_sync::<commands::pcr::PcrAllocateResult>();
    send_sync::<commands::pcr::TaggedDigest>();
    send_sync::<commands::policy::AuthTicket>();
    send_sync::<commands::policy::PolicyAuthArgs<'static>>();
    send_sync::<commands::sign::TicketedDigest>();
    send_sync::<credential::ImportBlob>();
    send_sync::<error::ArgKind>();
    send_sync::<error::Error>();
    send_sync::<error::TpmRc>();
    send_sync::<marshal::Reader<'static>>();
    send_sync::<policy::NvOp>();
    send_sync::<policy::PolicyBuilder>();
    send_sync::<session::SaltKey>();
    send_sync::<session::Session>();
    send_sync::<session::SessionCipher>();
    send_sync::<session::SessionOptions<'static>>();
    send_sync::<session::SessionType>();
    send_sync::<types::attest::Attest>();
    send_sync::<types::attest::Attested>();
    send_sync::<types::attest::CertifyInfo>();
    send_sync::<types::attest::ClockInfo>();
    send_sync::<types::attest::CommandAuditInfo>();
    send_sync::<types::attest::CreationInfo>();
    send_sync::<types::attest::NvCertifyInfo>();
    send_sync::<types::attest::NvDigestCertifyInfo>();
    send_sync::<types::attest::QuoteInfo>();
    send_sync::<types::attest::SessionAuditInfo>();
    send_sync::<types::attest::TimeAttestInfo>();
    send_sync::<types::attributes::ObjectAttributes>();
    send_sync::<types::attributes::SessionAttributes>();
    send_sync::<types::capability::AlgProperty>();
    send_sync::<types::capability::AlgorithmAttributes>();
    send_sync::<types::capability::Capabilities>();
    send_sync::<types::capability::CapabilityPage>();
    send_sync::<types::capability::CommandAttributes>();
    send_sync::<types::capability::FirmwareVersion>();
    send_sync::<types::capability::Manufacturer>();
    send_sync::<types::capability::TaggedPcrSelect>();
    send_sync::<types::capability::TaggedProperty>();
    send_sync::<types::capability::TpmPropertyList>();
    send_sync::<types::constants::Alg>();
    send_sync::<types::handles::Handle>();
    send_sync::<types::nv::NvAttributes>();
    send_sync::<types::nv::NvIndex>();
    send_sync::<types::nv::NvPublic>();
    send_sync::<types::nv::NvType>();
    send_sync::<types::sensitive::Sensitive>();
    send_sync::<types::sensitive::SensitiveComposite>();
    send_sync::<types::signature::EccPoint>();
    send_sync::<types::signature::KeyExchangeScheme>();
    send_sync::<types::signature::RsaDecryptScheme>();
    send_sync::<types::signature::SigScheme>();
    send_sync::<types::signature::Signature>();
    send_sync::<types::signature::Ticket>();
    send_sync::<types::structures::AsymScheme>();
    send_sync::<types::structures::Buffer>();
    send_sync::<types::structures::Context>();
    send_sync::<types::structures::EccPublicKey<'static>>();
    send_sync::<types::structures::KdfScheme>();
    send_sync::<types::structures::KeyedHashScheme>();
    send_sync::<types::structures::PcrSelection>();
    send_sync::<types::structures::PcrSelectionList>();
    send_sync::<types::structures::Public>();
    send_sync::<types::structures::PublicId>();
    send_sync::<types::structures::PublicParms>();
    send_sync::<types::structures::RsaPublicKey<'static>>();
    send_sync::<types::structures::SensitiveCreate>();
    send_sync::<types::structures::SymDefObject>();
    send_sync::<types::structures::Template>();
    send_sync::<verify::ExpectedName<'static>>();
    send_sync::<verify::VerifyError>();
    send_sync::<x509::KeyUsage>();
    send_sync::<x509::Name>();
    send_sync::<x509::PartialCertificate>();
    send_sync::<x509::PartialCertificateBuilder>();
    send_sync::<x509::X509Time>();
};

const _: () = {
    // Every public type is `Unpin`.
    unpin::<Auth<'static>>();
    unpin::<AuthEntry<'static>>();
    unpin::<command::Command>();
    unpin::<commands::CreateLoadedResult>();
    unpin::<commands::CreatePrimaryResult>();
    unpin::<commands::CreateResult>();
    unpin::<commands::DuplicateResult>();
    unpin::<commands::LoadResult>();
    unpin::<commands::MakeCredentialResult>();
    unpin::<commands::PcrReadResult>();
    unpin::<commands::ReadPublicResult>();
    unpin::<commands::RewrapResult>();
    unpin::<commands::attest::AttestResult>();
    unpin::<commands::attest::CertifyX509Result>();
    unpin::<commands::audit::CommandAuditTracker>();
    unpin::<commands::crypto_ops::CommitResult>();
    unpin::<commands::crypto_ops::EcEphemeralResult>();
    unpin::<commands::crypto_ops::EcdhKeyGenResult>();
    unpin::<commands::crypto_ops::EncryptDecryptResult>();
    unpin::<commands::crypto_ops::ZGen2PhaseResult>();
    unpin::<commands::dictionary_attack::DaParameters>();
    unpin::<commands::hierarchy::HierarchyEnable>();
    unpin::<commands::misc::CapabilityData>();
    unpin::<commands::misc::ClockAdjust>();
    unpin::<commands::misc::ClockInfo>();
    unpin::<commands::misc::HashResult>();
    unpin::<commands::misc::HashcheckTicket>();
    unpin::<commands::misc::TestResult>();
    unpin::<commands::misc::TimeInfo>();
    unpin::<commands::nv::NvAuthHandle>();
    unpin::<commands::pcr::PcrAllocateResult>();
    unpin::<commands::pcr::TaggedDigest>();
    unpin::<commands::policy::AuthTicket>();
    unpin::<commands::policy::PolicyAuthArgs<'static>>();
    unpin::<commands::sign::TicketedDigest>();
    unpin::<credential::ImportBlob>();
    unpin::<error::ArgKind>();
    unpin::<error::Error>();
    unpin::<error::TpmRc>();
    unpin::<marshal::Reader<'static>>();
    unpin::<policy::NvOp>();
    unpin::<policy::PolicyBuilder>();
    unpin::<session::SaltKey>();
    unpin::<session::Session>();
    unpin::<session::SessionCipher>();
    unpin::<session::SessionOptions<'static>>();
    unpin::<session::SessionType>();
    unpin::<types::attest::Attest>();
    unpin::<types::attest::Attested>();
    unpin::<types::attest::CertifyInfo>();
    unpin::<types::attest::ClockInfo>();
    unpin::<types::attest::CommandAuditInfo>();
    unpin::<types::attest::CreationInfo>();
    unpin::<types::attest::NvCertifyInfo>();
    unpin::<types::attest::NvDigestCertifyInfo>();
    unpin::<types::attest::QuoteInfo>();
    unpin::<types::attest::SessionAuditInfo>();
    unpin::<types::attest::TimeAttestInfo>();
    unpin::<types::attributes::ObjectAttributes>();
    unpin::<types::attributes::SessionAttributes>();
    unpin::<types::capability::AlgProperty>();
    unpin::<types::capability::AlgorithmAttributes>();
    unpin::<types::capability::Capabilities>();
    unpin::<types::capability::CapabilityPage>();
    unpin::<types::capability::CommandAttributes>();
    unpin::<types::capability::FirmwareVersion>();
    unpin::<types::capability::Manufacturer>();
    unpin::<types::capability::TaggedPcrSelect>();
    unpin::<types::capability::TaggedProperty>();
    unpin::<types::capability::TpmPropertyList>();
    unpin::<types::constants::Alg>();
    unpin::<types::handles::Handle>();
    unpin::<types::nv::NvAttributes>();
    unpin::<types::nv::NvIndex>();
    unpin::<types::nv::NvPublic>();
    unpin::<types::nv::NvType>();
    unpin::<types::sensitive::Sensitive>();
    unpin::<types::sensitive::SensitiveComposite>();
    unpin::<types::signature::EccPoint>();
    unpin::<types::signature::KeyExchangeScheme>();
    unpin::<types::signature::RsaDecryptScheme>();
    unpin::<types::signature::SigScheme>();
    unpin::<types::signature::Signature>();
    unpin::<types::signature::Ticket>();
    unpin::<types::structures::AsymScheme>();
    unpin::<types::structures::Buffer>();
    unpin::<types::structures::Context>();
    unpin::<types::structures::EccPublicKey<'static>>();
    unpin::<types::structures::KdfScheme>();
    unpin::<types::structures::KeyedHashScheme>();
    unpin::<types::structures::PcrSelection>();
    unpin::<types::structures::PcrSelectionList>();
    unpin::<types::structures::Public>();
    unpin::<types::structures::PublicId>();
    unpin::<types::structures::PublicParms>();
    unpin::<types::structures::RsaPublicKey<'static>>();
    unpin::<types::structures::SensitiveCreate>();
    unpin::<types::structures::SymDefObject>();
    unpin::<types::structures::Template>();
    unpin::<verify::ExpectedName<'static>>();
    unpin::<verify::VerifyError>();
    unpin::<x509::KeyUsage>();
    unpin::<x509::Name>();
    unpin::<x509::PartialCertificate>();
    unpin::<x509::PartialCertificateBuilder>();
    unpin::<x509::X509Time>();
};

const _: () = {
    // Every public type except `Tpm` (its boxed RNG) and `Auth`/`AuthEntry`
    // (they hold `&mut Session`) is `UnwindSafe + RefUnwindSafe`.
    unwind_safe::<command::Command>();
    unwind_safe::<commands::CreateLoadedResult>();
    unwind_safe::<commands::CreatePrimaryResult>();
    unwind_safe::<commands::CreateResult>();
    unwind_safe::<commands::DuplicateResult>();
    unwind_safe::<commands::LoadResult>();
    unwind_safe::<commands::MakeCredentialResult>();
    unwind_safe::<commands::PcrReadResult>();
    unwind_safe::<commands::ReadPublicResult>();
    unwind_safe::<commands::RewrapResult>();
    unwind_safe::<commands::attest::AttestResult>();
    unwind_safe::<commands::attest::CertifyX509Result>();
    unwind_safe::<commands::audit::CommandAuditTracker>();
    unwind_safe::<commands::crypto_ops::CommitResult>();
    unwind_safe::<commands::crypto_ops::EcEphemeralResult>();
    unwind_safe::<commands::crypto_ops::EcdhKeyGenResult>();
    unwind_safe::<commands::crypto_ops::EncryptDecryptResult>();
    unwind_safe::<commands::crypto_ops::ZGen2PhaseResult>();
    unwind_safe::<commands::dictionary_attack::DaParameters>();
    unwind_safe::<commands::hierarchy::HierarchyEnable>();
    unwind_safe::<commands::misc::CapabilityData>();
    unwind_safe::<commands::misc::ClockAdjust>();
    unwind_safe::<commands::misc::ClockInfo>();
    unwind_safe::<commands::misc::HashResult>();
    unwind_safe::<commands::misc::HashcheckTicket>();
    unwind_safe::<commands::misc::TestResult>();
    unwind_safe::<commands::misc::TimeInfo>();
    unwind_safe::<commands::nv::NvAuthHandle>();
    unwind_safe::<commands::pcr::PcrAllocateResult>();
    unwind_safe::<commands::pcr::TaggedDigest>();
    unwind_safe::<commands::policy::AuthTicket>();
    unwind_safe::<commands::policy::PolicyAuthArgs<'static>>();
    unwind_safe::<commands::sign::TicketedDigest>();
    unwind_safe::<credential::ImportBlob>();
    unwind_safe::<error::ArgKind>();
    unwind_safe::<error::Error>();
    unwind_safe::<error::TpmRc>();
    unwind_safe::<marshal::Reader<'static>>();
    unwind_safe::<policy::NvOp>();
    unwind_safe::<policy::PolicyBuilder>();
    unwind_safe::<session::SaltKey>();
    unwind_safe::<session::Session>();
    unwind_safe::<session::SessionCipher>();
    unwind_safe::<session::SessionOptions<'static>>();
    unwind_safe::<session::SessionType>();
    unwind_safe::<types::attest::Attest>();
    unwind_safe::<types::attest::Attested>();
    unwind_safe::<types::attest::CertifyInfo>();
    unwind_safe::<types::attest::ClockInfo>();
    unwind_safe::<types::attest::CommandAuditInfo>();
    unwind_safe::<types::attest::CreationInfo>();
    unwind_safe::<types::attest::NvCertifyInfo>();
    unwind_safe::<types::attest::NvDigestCertifyInfo>();
    unwind_safe::<types::attest::QuoteInfo>();
    unwind_safe::<types::attest::SessionAuditInfo>();
    unwind_safe::<types::attest::TimeAttestInfo>();
    unwind_safe::<types::attributes::ObjectAttributes>();
    unwind_safe::<types::attributes::SessionAttributes>();
    unwind_safe::<types::capability::AlgProperty>();
    unwind_safe::<types::capability::AlgorithmAttributes>();
    unwind_safe::<types::capability::Capabilities>();
    unwind_safe::<types::capability::CapabilityPage>();
    unwind_safe::<types::capability::CommandAttributes>();
    unwind_safe::<types::capability::FirmwareVersion>();
    unwind_safe::<types::capability::Manufacturer>();
    unwind_safe::<types::capability::TaggedPcrSelect>();
    unwind_safe::<types::capability::TaggedProperty>();
    unwind_safe::<types::capability::TpmPropertyList>();
    unwind_safe::<types::constants::Alg>();
    unwind_safe::<types::handles::Handle>();
    unwind_safe::<types::nv::NvAttributes>();
    unwind_safe::<types::nv::NvIndex>();
    unwind_safe::<types::nv::NvPublic>();
    unwind_safe::<types::nv::NvType>();
    unwind_safe::<types::sensitive::Sensitive>();
    unwind_safe::<types::sensitive::SensitiveComposite>();
    unwind_safe::<types::signature::EccPoint>();
    unwind_safe::<types::signature::KeyExchangeScheme>();
    unwind_safe::<types::signature::RsaDecryptScheme>();
    unwind_safe::<types::signature::SigScheme>();
    unwind_safe::<types::signature::Signature>();
    unwind_safe::<types::signature::Ticket>();
    unwind_safe::<types::structures::AsymScheme>();
    unwind_safe::<types::structures::Buffer>();
    unwind_safe::<types::structures::Context>();
    unwind_safe::<types::structures::EccPublicKey<'static>>();
    unwind_safe::<types::structures::KdfScheme>();
    unwind_safe::<types::structures::KeyedHashScheme>();
    unwind_safe::<types::structures::PcrSelection>();
    unwind_safe::<types::structures::PcrSelectionList>();
    unwind_safe::<types::structures::Public>();
    unwind_safe::<types::structures::PublicId>();
    unwind_safe::<types::structures::PublicParms>();
    unwind_safe::<types::structures::RsaPublicKey<'static>>();
    unwind_safe::<types::structures::SensitiveCreate>();
    unwind_safe::<types::structures::SymDefObject>();
    unwind_safe::<types::structures::Template>();
    unwind_safe::<verify::ExpectedName<'static>>();
    unwind_safe::<verify::VerifyError>();
    unwind_safe::<x509::KeyUsage>();
    unwind_safe::<x509::Name>();
    unwind_safe::<x509::PartialCertificate>();
    unwind_safe::<x509::PartialCertificateBuilder>();
    unwind_safe::<x509::X509Time>();
};

const _: () = {
    // `Copy`: the code-point newtypes, the fixed-size spec values and enums,
    // and the borrowed views/argument bundles.
    copy::<commands::dictionary_attack::DaParameters>();
    copy::<commands::hierarchy::HierarchyEnable>();
    copy::<commands::misc::ClockAdjust>();
    copy::<commands::misc::ClockInfo>();
    copy::<commands::misc::TimeInfo>();
    copy::<commands::nv::NvAuthHandle>();
    copy::<commands::pcr::PcrAllocateResult>();
    copy::<commands::policy::PolicyAuthArgs<'static>>();
    copy::<error::ArgKind>();
    copy::<error::TpmRc>();
    copy::<policy::NvOp>();
    copy::<session::SessionCipher>();
    copy::<session::SessionType>();
    copy::<types::attest::ClockInfo>();
    copy::<types::attest::TimeAttestInfo>();
    copy::<types::attributes::ObjectAttributes>();
    copy::<types::attributes::SessionAttributes>();
    copy::<types::capability::AlgProperty>();
    copy::<types::capability::AlgorithmAttributes>();
    copy::<types::capability::CommandAttributes>();
    copy::<types::capability::FirmwareVersion>();
    copy::<types::capability::Manufacturer>();
    copy::<types::capability::TaggedProperty>();
    copy::<types::constants::Alg>();
    copy::<types::handles::Handle>();
    copy::<types::nv::NvAttributes>();
    copy::<types::nv::NvType>();
    copy::<types::signature::KeyExchangeScheme>();
    copy::<types::signature::RsaDecryptScheme>();
    copy::<types::signature::SigScheme>();
    copy::<types::structures::AsymScheme>();
    copy::<types::structures::EccPublicKey<'static>>();
    copy::<types::structures::KdfScheme>();
    copy::<types::structures::KeyedHashScheme>();
    copy::<types::structures::RsaPublicKey<'static>>();
    copy::<types::structures::SymDefObject>();
    copy::<verify::ExpectedName<'static>>();
    copy::<x509::KeyUsage>();
    copy::<x509::X509Time>();
};

const _: () = {
    // `Eq` (and so `PartialEq`).
    eq::<command::Command>();
    eq::<commands::MakeCredentialResult>();
    eq::<commands::RewrapResult>();
    eq::<commands::dictionary_attack::DaParameters>();
    eq::<commands::hierarchy::HierarchyEnable>();
    eq::<commands::misc::ClockAdjust>();
    eq::<commands::misc::ClockInfo>();
    eq::<commands::misc::HashResult>();
    eq::<commands::misc::HashcheckTicket>();
    eq::<commands::misc::TestResult>();
    eq::<commands::misc::TimeInfo>();
    eq::<commands::nv::NvAuthHandle>();
    eq::<commands::pcr::PcrAllocateResult>();
    eq::<commands::pcr::TaggedDigest>();
    eq::<commands::policy::AuthTicket>();
    eq::<commands::policy::PolicyAuthArgs<'static>>();
    eq::<error::ArgKind>();
    eq::<error::TpmRc>();
    eq::<policy::NvOp>();
    eq::<policy::PolicyBuilder>();
    eq::<session::SaltKey>();
    eq::<session::SessionCipher>();
    eq::<session::SessionType>();
    eq::<types::attest::Attest>();
    eq::<types::attest::Attested>();
    eq::<types::attest::CertifyInfo>();
    eq::<types::attest::ClockInfo>();
    eq::<types::attest::CommandAuditInfo>();
    eq::<types::attest::CreationInfo>();
    eq::<types::attest::NvCertifyInfo>();
    eq::<types::attest::NvDigestCertifyInfo>();
    eq::<types::attest::QuoteInfo>();
    eq::<types::attest::SessionAuditInfo>();
    eq::<types::attest::TimeAttestInfo>();
    eq::<types::attributes::ObjectAttributes>();
    eq::<types::attributes::SessionAttributes>();
    eq::<types::capability::AlgProperty>();
    eq::<types::capability::AlgorithmAttributes>();
    eq::<types::capability::Capabilities>();
    eq::<types::capability::CapabilityPage>();
    eq::<types::capability::CommandAttributes>();
    eq::<types::capability::FirmwareVersion>();
    eq::<types::capability::Manufacturer>();
    eq::<types::capability::TaggedPcrSelect>();
    eq::<types::capability::TaggedProperty>();
    eq::<types::capability::TpmPropertyList>();
    eq::<types::constants::Alg>();
    eq::<types::handles::Handle>();
    eq::<types::nv::NvAttributes>();
    eq::<types::nv::NvIndex>();
    eq::<types::nv::NvPublic>();
    eq::<types::nv::NvType>();
    eq::<types::sensitive::Sensitive>();
    eq::<types::sensitive::SensitiveComposite>();
    eq::<types::signature::EccPoint>();
    eq::<types::signature::KeyExchangeScheme>();
    eq::<types::signature::RsaDecryptScheme>();
    eq::<types::signature::SigScheme>();
    eq::<types::signature::Signature>();
    eq::<types::signature::Ticket>();
    eq::<types::structures::AsymScheme>();
    eq::<types::structures::Buffer>();
    eq::<types::structures::Context>();
    eq::<types::structures::EccPublicKey<'static>>();
    eq::<types::structures::KdfScheme>();
    eq::<types::structures::KeyedHashScheme>();
    eq::<types::structures::PcrSelection>();
    eq::<types::structures::PcrSelectionList>();
    eq::<types::structures::Public>();
    eq::<types::structures::PublicId>();
    eq::<types::structures::PublicParms>();
    eq::<types::structures::RsaPublicKey<'static>>();
    eq::<types::structures::SensitiveCreate>();
    eq::<types::structures::SymDefObject>();
    eq::<types::structures::Template>();
    eq::<x509::KeyUsage>();
    eq::<x509::Name>();
    eq::<x509::PartialCertificate>();
    eq::<x509::X509Time>();
};

const _: () = {
    // `Hash`.
    hash::<commands::dictionary_attack::DaParameters>();
    hash::<commands::hierarchy::HierarchyEnable>();
    hash::<commands::misc::ClockAdjust>();
    hash::<commands::misc::ClockInfo>();
    hash::<commands::misc::TimeInfo>();
    hash::<commands::nv::NvAuthHandle>();
    hash::<commands::pcr::PcrAllocateResult>();
    hash::<error::TpmRc>();
    hash::<policy::NvOp>();
    hash::<session::SessionType>();
    hash::<types::capability::AlgProperty>();
    hash::<types::capability::AlgorithmAttributes>();
    hash::<types::capability::CommandAttributes>();
    hash::<types::capability::FirmwareVersion>();
    hash::<types::capability::Manufacturer>();
    hash::<types::capability::TaggedPcrSelect>();
    hash::<types::capability::TaggedProperty>();
    hash::<types::constants::Alg>();
    hash::<types::handles::Handle>();
    hash::<types::nv::NvAttributes>();
    hash::<types::nv::NvType>();
    hash::<x509::KeyUsage>();
    hash::<x509::X509Time>();
};

const _: () = {
    // `Default`.
    default::<commands::policy::PolicyAuthArgs<'static>>();
    default::<types::attest::CertifyInfo>();
    default::<types::attest::ClockInfo>();
    default::<types::attest::CreationInfo>();
    default::<types::attest::NvCertifyInfo>();
    default::<types::attest::NvDigestCertifyInfo>();
    default::<types::attest::QuoteInfo>();
    default::<types::attest::SessionAuditInfo>();
    default::<types::attest::TimeAttestInfo>();
    default::<types::attributes::ObjectAttributes>();
    default::<types::attributes::SessionAttributes>();
    default::<types::capability::AlgorithmAttributes>();
    default::<types::capability::TpmPropertyList>();
    default::<types::nv::NvAttributes>();
    default::<types::signature::EccPoint>();
    default::<types::structures::Buffer>();
    default::<types::structures::PcrSelectionList>();
    default::<types::structures::SensitiveCreate>();
    default::<x509::KeyUsage>();
    default::<x509::Name>();
    default::<x509::PartialCertificateBuilder>();
};

#[cfg(feature = "device")]
const _: () = {
    tpm::<purecrypto_tpm::transport::DeviceTransport>();
    send_sync::<purecrypto_tpm::transport::DeviceTransport>();
    unpin::<purecrypto_tpm::transport::DeviceTransport>();
    unwind_safe::<purecrypto_tpm::transport::DeviceTransport>();
};

#[cfg(feature = "simulator")]
const _: () = {
    tpm::<purecrypto_tpm::transport::SimulatorTransport>();
    send_sync::<purecrypto_tpm::transport::SimulatorTransport>();
    unpin::<purecrypto_tpm::transport::SimulatorTransport>();
    unwind_safe::<purecrypto_tpm::transport::SimulatorTransport>();
};
