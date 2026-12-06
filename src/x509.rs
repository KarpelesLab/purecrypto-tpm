//! X.509 helpers for `TPM2_CertifyX509` (Part 3, §18.8): a DER builder for
//! the `partialCertificate` the command takes, and (through
//! [`CertifyX509Result::certificate`]) the complete `Certificate` made from
//! the TPM's answer.
//!
//! The TPM fills in `version`, `serialNumber` and the certified key's
//! `subjectPublicKeyInfo` itself (and the `signature` algorithm if the
//! partial certificate has none). The caller supplies the rest, which
//! [`PartialCertificate::builder`] encodes:
//!
//! ```
//! use purecrypto_tpm::x509::{KeyUsage, Name, PartialCertificate, X509Time};
//!
//! let partial = PartialCertificate::builder()
//!     .issuer(&Name::new().country("US").organization("Example").common_name("Example AK"))
//!     .validity(
//!         X509Time::new(2026, 1, 1, 0, 0, 0)?,
//!         X509Time::NO_WELL_DEFINED_EXPIRATION,
//!     )
//!     .subject(&Name::new().common_name("device key"))
//!     .key_usage(KeyUsage::DIGITAL_SIGNATURE)
//!     .build()?;
//! // Pass `partial.as_der()` to `Tpm::certify_x509`, then the same bytes to
//! // `CertifyX509Result::certificate` for the finished certificate.
//! # assert_eq!(partial.as_der()[0], 0x30);
//! # Ok::<(), purecrypto_tpm::Error>(())
//! ```
//!
//! Errors in the inputs (an invalid country code, a malformed raw
//! extension, a missing field, …) are reported by
//! [`build`](PartialCertificateBuilder::build) as [`Error::Usage`].
//!
//! The DER primitives come from [`purecrypto::der`].
//!
//! [`CertifyX509Result::certificate`]: crate::commands::attest::CertifyX509Result::certificate

use alloc::vec::Vec;
use core::ops::BitOr;

use purecrypto::der::{self, Reader, tag};

use crate::error::{Error, Result};
use crate::types::signature::Signature;

/// Attribute-type OIDs (RFC 5280, Appendix A.1; X.520).
mod oid {
    pub(super) const COMMON_NAME: &[u64] = &[2, 5, 4, 3];
    pub(super) const SERIAL_NUMBER: &[u64] = &[2, 5, 4, 5];
    pub(super) const COUNTRY: &[u64] = &[2, 5, 4, 6];
    pub(super) const LOCALITY: &[u64] = &[2, 5, 4, 7];
    pub(super) const STATE_OR_PROVINCE: &[u64] = &[2, 5, 4, 8];
    pub(super) const ORGANIZATION: &[u64] = &[2, 5, 4, 10];
    pub(super) const ORGANIZATIONAL_UNIT: &[u64] = &[2, 5, 4, 11];
    pub(super) const SUBJECT_KEY_IDENTIFIER: &[u64] = &[2, 5, 29, 14];
    pub(super) const KEY_USAGE: &[u64] = &[2, 5, 29, 15];
    pub(super) const BASIC_CONSTRAINTS: &[u64] = &[2, 5, 29, 19];
    pub(super) const AUTHORITY_KEY_IDENTIFIER: &[u64] = &[2, 5, 29, 35];
}

/// Encoded OID bodies of the signature algorithms
/// [`CertifyX509Result::certificate`](crate::commands::attest::CertifyX509Result::certificate)
/// checks against the signature it wraps.
mod sig_oid {
    /// `1.2.840.10045.4` (`ecdsa-with-*`).
    pub(super) const ECDSA_PREFIX: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04];
    /// `1.2.840.113549.1.1` (PKCS #1).
    pub(super) const PKCS1_PREFIX: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01];
    /// `1.2.840.113549.1.1.10` (`id-RSASSA-PSS`).
    pub(super) const RSASSA_PSS: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0A];
}

/// The DER body of the OID `arcs`, or an error where
/// [`der::encode_oid_arcs`] would panic.
fn oid_body(arcs: &[u64]) -> Result<Vec<u8>> {
    let ok = match arcs {
        [0 | 1, a1, ..] => *a1 < 40,
        [2, a1, ..] => a1.checked_add(80).is_some(),
        _ => false,
    };
    if !ok {
        return Err(Error::Usage("invalid OID"));
    }
    Ok(der::encode_oid_arcs(arcs))
}

/// Concatenates encoded elements.
fn cat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

/// `true` if `der` is exactly one DER element.
fn is_one_element(der: &[u8]) -> bool {
    let mut r = Reader::new(der);
    r.read_element().is_ok() && r.finish().is_ok()
}

/// `PrintableString` characters (X.680, §41.4).
fn is_printable(s: &str) -> bool {
    s.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b" '()+,-./:=?".contains(&b))
}

// ---------------------------------------------------------------------------
// Name
// ---------------------------------------------------------------------------

/// An X.501 `Name` (RFC 5280, §4.1.2.4): a sequence of single-attribute
/// relative distinguished names, in the order they are added.
///
/// The named methods use the string type RFC 5280 recommends: `UTF8String`
/// for directory strings, `PrintableString` for the country code and the
/// `serialNumber` attribute. [`utf8`](Self::utf8) and
/// [`printable`](Self::printable) add any other attribute type. Invalid
/// values (an empty string, a non-printable character in a
/// `PrintableString`, a country code that is not two letters) are reported
/// when the name is used, by [`PartialCertificateBuilder::build`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Name {
    /// The encoded `RelativeDistinguishedName` SETs.
    rdns: Vec<u8>,
    /// The first invalid input, if any.
    error: Option<&'static str>,
}

impl Name {
    /// An empty name (valid as a subject when the certificate carries a
    /// `subjectAltName`).
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a `commonName` (CN), as a `UTF8String`.
    pub fn common_name(self, value: &str) -> Self {
        self.utf8(oid::COMMON_NAME, value)
    }

    /// Adds an `organizationName` (O), as a `UTF8String`.
    pub fn organization(self, value: &str) -> Self {
        self.utf8(oid::ORGANIZATION, value)
    }

    /// Adds an `organizationalUnitName` (OU), as a `UTF8String`.
    pub fn organizational_unit(self, value: &str) -> Self {
        self.utf8(oid::ORGANIZATIONAL_UNIT, value)
    }

    /// Adds a `localityName` (L), as a `UTF8String`.
    pub fn locality(self, value: &str) -> Self {
        self.utf8(oid::LOCALITY, value)
    }

    /// Adds a `stateOrProvinceName` (ST), as a `UTF8String`.
    pub fn state_or_province(self, value: &str) -> Self {
        self.utf8(oid::STATE_OR_PROVINCE, value)
    }

    /// Adds a `countryName` (C): a two-letter ISO 3166 code, as a
    /// `PrintableString`.
    pub fn country(self, code: &str) -> Self {
        if code.len() != 2 || !code.bytes().all(|b| b.is_ascii_alphabetic()) {
            return self.fail("country code must be two letters");
        }
        self.printable(oid::COUNTRY, code)
    }

    /// Adds a `serialNumber` attribute (not the certificate serial number),
    /// as a `PrintableString`.
    pub fn serial_number(self, value: &str) -> Self {
        self.printable(oid::SERIAL_NUMBER, value)
    }

    /// Adds the attribute `oid` (given as arcs, e.g. `&[2, 5, 4, 3]`) with a
    /// `UTF8String` value.
    pub fn utf8(self, oid: &[u64], value: &str) -> Self {
        self.push(oid, tag::UTF8_STRING, value)
    }

    /// Adds the attribute `oid` (given as arcs) with a `PrintableString`
    /// value.
    pub fn printable(self, oid: &[u64], value: &str) -> Self {
        if !is_printable(value) {
            return self.fail("value is not a PrintableString");
        }
        self.push(oid, tag::PRINTABLE_STRING, value)
    }

    fn push(mut self, oid: &[u64], string_tag: u8, value: &str) -> Self {
        if value.is_empty() {
            return self.fail("empty Name attribute value");
        }
        let oid = match oid_body(oid) {
            Ok(o) => o,
            Err(_) => return self.fail("invalid Name attribute OID"),
        };
        // RelativeDistinguishedName ::= SET { AttributeTypeAndValue }.
        let atv = der::encode_sequence(&cat(&[
            &der::encode_oid(&oid),
            &der::encode_string(string_tag, value),
        ]));
        self.rdns.extend(der::encode_tlv(tag::SET, &atv));
        self
    }

    fn fail(mut self, what: &'static str) -> Self {
        self.error.get_or_insert(what);
        self
    }

    /// The DER `Name` (`SEQUENCE OF RelativeDistinguishedName`).
    pub fn to_der(&self) -> Result<Vec<u8>> {
        match self.error {
            Some(e) => Err(Error::Usage(e)),
            None => Ok(der::encode_sequence(&self.rdns)),
        }
    }
}

// ---------------------------------------------------------------------------
// Time
// ---------------------------------------------------------------------------

/// A UTC date and time with one-second resolution, as used in a
/// certificate's `validity` (RFC 5280, §4.1.2.5).
///
/// It is encoded as `UTCTime` for years 1950 through 2049 and as
/// `GeneralizedTime` otherwise, always in the `Z` (UTC) form with seconds,
/// as RFC 5280 requires.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct X509Time {
    // Field order matters: the derived `Ord` is chronological.
    year: u16,
    month: u8,
    day: u8,
    hour: u8,
    minute: u8,
    second: u8,
}

impl X509Time {
    /// `99991231235959Z`: the `notAfter` of a certificate with no
    /// well-defined expiration date (RFC 5280, §4.1.2.5), such as a device
    /// identity certificate.
    pub const NO_WELL_DEFINED_EXPIRATION: X509Time = X509Time {
        year: 9999,
        month: 12,
        day: 31,
        hour: 23,
        minute: 59,
        second: 59,
    };

    /// The given UTC date and time; years 0 to 9999, no leap seconds.
    pub fn new(year: u16, month: u8, day: u8, hour: u8, minute: u8, second: u8) -> Result<Self> {
        if year > 9999
            || !(1..=12).contains(&month)
            || day == 0
            || day > days_in_month(year, month)
            || hour > 23
            || minute > 59
            || second > 59
        {
            return Err(Error::Usage("invalid date or time"));
        }
        Ok(X509Time {
            year,
            month,
            day,
            hour,
            minute,
            second,
        })
    }

    /// The time `secs` seconds after the Unix epoch (1970-01-01T00:00:00Z);
    /// fails past the year 9999.
    pub fn from_unix(secs: u64) -> Result<Self> {
        let days = secs / 86_400;
        let rem = secs % 86_400;
        // Days to civil date (H. Hinnant's algorithm, for days >= 0).
        let z = days + 719_468;
        let era = z / 146_097;
        let doe = z % 146_097;
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let day = doy - (153 * mp + 2) / 5 + 1;
        let month = if mp < 10 { mp + 3 } else { mp - 9 };
        let year = yoe + era * 400 + u64::from(month <= 2);
        let year = u16::try_from(year).map_err(|_| Error::Usage("time out of range"))?;
        Self::new(
            year,
            month as u8,
            day as u8,
            (rem / 3600) as u8,
            (rem / 60 % 60) as u8,
            (rem % 60) as u8,
        )
    }

    /// The DER `Time` (`UTCTime` or `GeneralizedTime`).
    fn to_der(self) -> Vec<u8> {
        let mut s = Vec::with_capacity(15);
        let mut two = |v: u8| s.extend_from_slice(&[b'0' + v / 10, b'0' + v % 10]);
        let utc = (1950..2050).contains(&self.year);
        if !utc {
            two((self.year / 100) as u8);
        }
        two((self.year % 100) as u8);
        for v in [self.month, self.day, self.hour, self.minute, self.second] {
            two(v);
        }
        s.push(b'Z');
        let t = if utc {
            tag::UTC_TIME
        } else {
            tag::GENERALIZED_TIME
        };
        der::encode_tlv(t, &s)
    }
}

fn days_in_month(year: u16, month: u8) -> u8 {
    match month {
        4 | 6 | 9 | 11 => 30,
        2 if year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400)) => {
            29
        }
        2 => 28,
        _ => 31,
    }
}

// ---------------------------------------------------------------------------
// Extensions
// ---------------------------------------------------------------------------

/// The `keyUsage` bits (RFC 5280, §4.2.1.3); combine them with `|`.
///
/// The TPM checks the bits against the certified object's attributes: e.g.
/// [`DIGITAL_SIGNATURE`](Self::DIGITAL_SIGNATURE) needs a signing key,
/// [`KEY_ENCIPHERMENT`](Self::KEY_ENCIPHERMENT) a decryption key.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct KeyUsage(pub u16);

impl KeyUsage {
    /// `digitalSignature` (bit 0).
    pub const DIGITAL_SIGNATURE: KeyUsage = KeyUsage(1 << 0);
    /// `nonRepudiation` / `contentCommitment` (bit 1).
    pub const NON_REPUDIATION: KeyUsage = KeyUsage(1 << 1);
    /// `keyEncipherment` (bit 2).
    pub const KEY_ENCIPHERMENT: KeyUsage = KeyUsage(1 << 2);
    /// `dataEncipherment` (bit 3).
    pub const DATA_ENCIPHERMENT: KeyUsage = KeyUsage(1 << 3);
    /// `keyAgreement` (bit 4).
    pub const KEY_AGREEMENT: KeyUsage = KeyUsage(1 << 4);
    /// `keyCertSign` (bit 5).
    pub const KEY_CERT_SIGN: KeyUsage = KeyUsage(1 << 5);
    /// `cRLSign` (bit 6).
    pub const CRL_SIGN: KeyUsage = KeyUsage(1 << 6);
    /// `encipherOnly` (bit 7).
    pub const ENCIPHER_ONLY: KeyUsage = KeyUsage(1 << 7);
    /// `decipherOnly` (bit 8).
    pub const DECIPHER_ONLY: KeyUsage = KeyUsage(1 << 8);

    /// The DER `KeyUsage` named-bit `BIT STRING`, trailing zero bits
    /// removed (X.690, §11.2.2).
    fn to_der(self) -> Result<Vec<u8>> {
        if self.0 == 0 || self.0 >> 9 != 0 {
            return Err(Error::Usage("keyUsage needs one to nine defined bits"));
        }
        let last = 15 - self.0.leading_zeros() as u8; // highest bit number set
        let mut content = Vec::with_capacity(3);
        content.push(7 - last % 8); // unused bits
        let mut bytes = [0u8; 2];
        for bit in 0..=last {
            if self.0 & (1 << bit) != 0 {
                bytes[usize::from(bit / 8)] |= 0x80 >> (bit % 8);
            }
        }
        content.extend_from_slice(&bytes[..usize::from(last / 8) + 1]);
        Ok(der::encode_tlv(tag::BIT_STRING, &content))
    }
}

impl BitOr for KeyUsage {
    type Output = KeyUsage;
    fn bitor(self, rhs: KeyUsage) -> KeyUsage {
        KeyUsage(self.0 | rhs.0)
    }
}

// ---------------------------------------------------------------------------
// Partial certificate
// ---------------------------------------------------------------------------

/// A DER `partialCertificate` for `TPM2_CertifyX509`: a `SEQUENCE` of the
/// optional `signature` `AlgorithmIdentifier`, `issuer`, `validity`,
/// `subject` and the `[3]` `extensions`. Built with
/// [`PartialCertificate::builder`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PartialCertificate {
    der: Vec<u8>,
}

impl PartialCertificate {
    /// A builder; `issuer`, `validity`, `subject` and a `keyUsage`
    /// extension are required (the TPM rejects a partial certificate
    /// without `keyUsage`).
    pub fn builder() -> PartialCertificateBuilder {
        PartialCertificateBuilder::default()
    }

    /// The DER encoding, for [`Tpm::certify_x509`](crate::Tpm::certify_x509)
    /// and [`CertifyX509Result::certificate`](crate::commands::attest::CertifyX509Result::certificate).
    pub fn as_der(&self) -> &[u8] {
        &self.der
    }

    /// The DER encoding, by value.
    pub fn into_der(self) -> Vec<u8> {
        self.der
    }
}

impl AsRef<[u8]> for PartialCertificate {
    fn as_ref(&self) -> &[u8] {
        &self.der
    }
}

/// Builds a [`PartialCertificate`]; see [`PartialCertificate::builder`].
///
/// The fields are emitted in the order the TPM requires whatever order the
/// methods are called in. Setting a field again replaces it; adding a
/// second extension with the same OID is an error. Problems are reported by
/// [`build`](Self::build).
#[derive(Clone, Debug, Default)]
pub struct PartialCertificateBuilder {
    signature_algorithm: Option<Vec<u8>>,
    issuer: Option<Name>,
    validity: Option<(X509Time, X509Time)>,
    subject: Option<Name>,
    /// `(OID body, encoded Extension)`, in insertion order.
    extensions: Vec<(Vec<u8>, Vec<u8>)>,
    error: Option<&'static str>,
}

impl PartialCertificateBuilder {
    /// Sets the `signature` `AlgorithmIdentifier` (the DER `SEQUENCE`, e.g.
    /// `30 0A 06 08 2A 86 48 CE 3D 04 03 02` for `ecdsa-with-SHA256`). It is
    /// optional: without it the TPM adds the one matching its signing
    /// scheme, which is usually what you want.
    pub fn signature_algorithm(mut self, algorithm_identifier: &[u8]) -> Self {
        let parse = || -> core::result::Result<(), der::Error> {
            let mut r = Reader::new(algorithm_identifier);
            let mut s = r.read_sequence()?;
            s.read_oid()?;
            if !s.is_empty() {
                s.read_element()?; // parameters
            }
            s.finish()?;
            r.finish()
        };
        let ok = parse().is_ok();
        if ok {
            self.signature_algorithm = Some(algorithm_identifier.to_vec());
            self
        } else {
            self.fail("signature algorithm is not a DER AlgorithmIdentifier")
        }
    }

    /// Sets the `issuer` name.
    pub fn issuer(mut self, name: &Name) -> Self {
        self.issuer = Some(name.clone());
        self
    }

    /// Sets the `validity` period; `not_before` must not be after
    /// `not_after`.
    pub fn validity(mut self, not_before: X509Time, not_after: X509Time) -> Self {
        self.validity = Some((not_before, not_after));
        self
    }

    /// Sets the `subject` name.
    pub fn subject(mut self, name: &Name) -> Self {
        self.subject = Some(name.clone());
        self
    }

    /// Adds a critical `keyUsage` extension (RFC 5280, §4.2.1.3).
    pub fn key_usage(self, usage: KeyUsage) -> Self {
        match usage.to_der() {
            Ok(v) => self.push_extension(oid::KEY_USAGE, true, v),
            Err(_) => self.fail("keyUsage needs one to nine defined bits"),
        }
    }

    /// Adds a critical `basicConstraints` extension (RFC 5280, §4.2.1.9).
    /// `path_len` (`pathLenConstraint`) is only allowed when `ca` is set.
    pub fn basic_constraints(self, ca: bool, path_len: Option<u32>) -> Self {
        if path_len.is_some() && !ca {
            return self.fail("basicConstraints pathLen without cA");
        }
        let mut body = Vec::new();
        if ca {
            body.extend(der::encode_boolean(true));
        }
        if let Some(n) = path_len {
            body.extend(der::encode_integer(&n.to_be_bytes()));
        }
        self.push_extension(oid::BASIC_CONSTRAINTS, true, der::encode_sequence(&body))
    }

    /// Adds a (non-critical) `subjectKeyIdentifier` extension (RFC 5280,
    /// §4.2.1.2) holding `key_id`, e.g. a SHA-1 of the subject public key.
    pub fn subject_key_identifier(self, key_id: &[u8]) -> Self {
        if key_id.is_empty() {
            return self.fail("empty key identifier");
        }
        let v = der::encode_octet_string(key_id);
        self.push_extension(oid::SUBJECT_KEY_IDENTIFIER, false, v)
    }

    /// Adds a (non-critical) `authorityKeyIdentifier` extension (RFC 5280,
    /// §4.2.1.1) with the `keyIdentifier` form: the issuer's
    /// `subjectKeyIdentifier`.
    pub fn authority_key_identifier(self, key_id: &[u8]) -> Self {
        if key_id.is_empty() {
            return self.fail("empty key identifier");
        }
        // AuthorityKeyIdentifier ::= SEQUENCE { keyIdentifier [0] IMPLICIT OCTET STRING }.
        let v = der::encode_sequence(&der::encode_tlv(0x80, key_id));
        self.push_extension(oid::AUTHORITY_KEY_IDENTIFIER, false, v)
    }

    /// Adds any other extension: `oid` as arcs, and `value`, the DER
    /// encoding of the extension's value (the contents of `extnValue`,
    /// which this wraps in the `OCTET STRING`). `value` must be a single
    /// DER element.
    pub fn extension(self, oid: &[u64], critical: bool, value: &[u8]) -> Self {
        if !is_one_element(value) {
            return self.fail("extension value is not one DER element");
        }
        self.push_extension(oid, critical, value.to_vec())
    }

    fn push_extension(mut self, oid: &[u64], critical: bool, value: Vec<u8>) -> Self {
        let Ok(body) = oid_body(oid) else {
            return self.fail("invalid extension OID");
        };
        if self.extensions.iter().any(|(o, _)| *o == body) {
            return self.fail("duplicate extension");
        }
        // Extension ::= SEQUENCE { extnID, critical DEFAULT FALSE, extnValue }.
        let mut ext = der::encode_oid(&body);
        if critical {
            ext.extend(der::encode_boolean(true));
        }
        ext.extend(der::encode_octet_string(&value));
        self.extensions.push((body, der::encode_sequence(&ext)));
        self
    }

    fn fail(mut self, what: &'static str) -> Self {
        self.error.get_or_insert(what);
        self
    }

    /// Encodes the partial certificate, or reports the first problem with
    /// the inputs as [`Error::Usage`].
    pub fn build(self) -> Result<PartialCertificate> {
        if let Some(e) = self.error {
            return Err(Error::Usage(e));
        }
        let issuer = self.issuer.ok_or(Error::Usage("issuer not set"))?;
        let subject = self.subject.ok_or(Error::Usage("subject not set"))?;
        let (not_before, not_after) = self.validity.ok_or(Error::Usage("validity not set"))?;
        if not_before > not_after {
            return Err(Error::Usage("notBefore is after notAfter"));
        }
        let key_usage = der::encode_oid_arcs(oid::KEY_USAGE);
        if !self.extensions.iter().any(|(o, _)| *o == key_usage) {
            return Err(Error::Usage("CertifyX509 needs a keyUsage extension"));
        }
        let validity = der::encode_sequence(&cat(&[&not_before.to_der(), &not_after.to_der()]));
        let exts: Vec<u8> = self
            .extensions
            .iter()
            .flat_map(|(_, e)| e.iter().copied())
            .collect();
        let mut body = self.signature_algorithm.unwrap_or_default();
        body.extend(issuer.to_der()?);
        body.extend(validity);
        body.extend(subject.to_der()?);
        body.extend(der::encode_context(3, &der::encode_sequence(&exts)));
        Ok(PartialCertificate {
            der: der::encode_sequence(&body),
        })
    }
}

// ---------------------------------------------------------------------------
// Certificate
// ---------------------------------------------------------------------------

/// `Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm,
/// signatureValue BIT STRING }` (RFC 5280, §4.1), with `signatureAlgorithm`
/// copied from the TBS `signature` field (they must be equal) and the TPM
/// signature encoded as X.509 expects: `Ecdsa-Sig-Value` for ECDSA (RFC
/// 3279, §2.2.3) and SM2, the raw signature for RSA.
pub(crate) fn certificate(tbs: &[u8], signature: &Signature) -> Result<Vec<u8>> {
    const BAD: Error = Error::Malformed("TBSCertificate");
    let mut r = Reader::new(tbs);
    let mut t = r.read_sequence().map_err(|_| BAD)?;
    r.finish().map_err(|_| BAD)?;
    t.read_element().map_err(|_| BAD)?; // version
    t.read_element().map_err(|_| BAD)?; // serialNumber
    let sig_alg = t.read_element().map_err(|_| BAD)?;
    let alg_oid = Reader::new(sig_alg)
        .read_sequence()
        .and_then(|mut a| a.read_oid())
        .map_err(|_| BAD)?;

    let mismatch = Error::Usage("signature does not match the certificate's signature algorithm");
    let value = match signature {
        Signature::Ecdsa { r, s, .. } | Signature::Sm2 { r, s, .. } => {
            if matches!(signature, Signature::Ecdsa { .. })
                && !alg_oid.starts_with(sig_oid::ECDSA_PREFIX)
            {
                return Err(mismatch);
            }
            if r.is_empty() || s.is_empty() {
                return Err(Error::Malformed("empty ECC signature"));
            }
            der::encode_sequence(&cat(&[
                &der::encode_integer(r.as_slice()),
                &der::encode_integer(s.as_slice()),
            ]))
        }
        Signature::RsaSsa { sig, .. } => {
            if !alg_oid.starts_with(sig_oid::PKCS1_PREFIX) || alg_oid == sig_oid::RSASSA_PSS {
                return Err(mismatch);
            }
            sig.0.clone()
        }
        Signature::RsaPss { sig, .. } => {
            if alg_oid != sig_oid::RSASSA_PSS {
                return Err(mismatch);
            }
            sig.0.clone()
        }
        _ => {
            return Err(Error::Usage(
                "signature scheme has no X.509 certificate encoding",
            ));
        }
    };
    Ok(der::encode_sequence(&cat(&[
        tbs,
        sig_alg,
        &der::encode_bit_string(&value),
    ])))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::constants::Alg;
    use crate::types::structures::Buffer;
    use alloc::vec;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn names() {
        let n = Name::new().country("US").common_name("A").to_der().unwrap();
        assert_eq!(
            n,
            hex("3019310b3009060355040613025553310a300806035504030c0141")
        );
        assert_eq!(Name::new().to_der().unwrap(), [0x30, 0x00]);
        assert!(Name::new().country("USA").to_der().is_err());
        assert!(Name::new().country("U1").to_der().is_err());
        assert!(Name::new().serial_number("a*b").to_der().is_err());
        assert!(Name::new().common_name("").to_der().is_err());
        assert!(Name::new().utf8(&[3, 1], "x").to_der().is_err());
        assert!(Name::new().utf8(&[1, 40], "x").to_der().is_err());
        assert!(Name::new().utf8(&[2], "x").to_der().is_err());
        // The first error sticks.
        assert!(Name::new().country("X").common_name("ok").to_der().is_err());
        let p = Name::new().printable(&[2, 5, 4, 3], "Az09 '()+,-./:=?");
        assert!(p.to_der().is_ok());
    }

    #[test]
    fn times() {
        let t = |y, mo, d, h, mi, s| X509Time::new(y, mo, d, h, mi, s).unwrap().to_der();
        assert_eq!(t(2026, 1, 2, 3, 4, 5), b"\x17\x0d260102030405Z");
        assert_eq!(t(1950, 1, 1, 0, 0, 0), b"\x17\x0d500101000000Z");
        assert_eq!(t(2049, 12, 31, 23, 59, 59), b"\x17\x0d491231235959Z");
        assert_eq!(t(2050, 1, 1, 0, 0, 0), b"\x18\x0f20500101000000Z");
        assert_eq!(t(1949, 12, 31, 23, 59, 59), b"\x18\x0f19491231235959Z");
        assert_eq!(
            X509Time::NO_WELL_DEFINED_EXPIRATION.to_der(),
            b"\x18\x0f99991231235959Z"
        );
        assert!(X509Time::new(2024, 2, 29, 0, 0, 0).is_ok());
        assert!(X509Time::new(2000, 2, 29, 0, 0, 0).is_ok());
        assert!(X509Time::new(2100, 2, 29, 0, 0, 0).is_err());
        assert!(X509Time::new(2023, 2, 29, 0, 0, 0).is_err());
        assert!(X509Time::new(2023, 4, 31, 0, 0, 0).is_err());
        assert!(X509Time::new(2023, 13, 1, 0, 0, 0).is_err());
        assert!(X509Time::new(2023, 1, 0, 0, 0, 0).is_err());
        assert!(X509Time::new(2023, 1, 1, 24, 0, 0).is_err());
        assert!(X509Time::new(2023, 1, 1, 0, 60, 0).is_err());
        assert!(X509Time::new(2023, 1, 1, 0, 0, 60).is_err());
        assert!(X509Time::new(10000, 1, 1, 0, 0, 0).is_err());

        assert_eq!(
            X509Time::from_unix(0).unwrap(),
            X509Time::new(1970, 1, 1, 0, 0, 0).unwrap()
        );
        assert_eq!(
            X509Time::from_unix(951_825_600).unwrap(), // 2000-02-29T12:00:00Z
            X509Time::new(2000, 2, 29, 12, 0, 0).unwrap()
        );
        assert_eq!(
            X509Time::from_unix(1_798_761_599).unwrap(), // 2026-12-31T23:59:59Z
            X509Time::new(2026, 12, 31, 23, 59, 59).unwrap()
        );
        assert_eq!(
            X509Time::from_unix(253_402_300_799).unwrap(),
            X509Time::NO_WELL_DEFINED_EXPIRATION
        );
        assert!(X509Time::from_unix(253_402_300_800).is_err());
        assert!(X509Time::from_unix(u64::MAX).is_err());
        assert!(
            X509Time::new(2026, 1, 1, 0, 0, 0).unwrap()
                < X509Time::new(2026, 1, 1, 0, 0, 1).unwrap()
        );
    }

    #[test]
    fn key_usage_bits() {
        let ku = |k: KeyUsage| k.to_der().unwrap();
        assert_eq!(ku(KeyUsage::DIGITAL_SIGNATURE), [0x03, 0x02, 0x07, 0x80]);
        assert_eq!(
            ku(KeyUsage::DIGITAL_SIGNATURE | KeyUsage::KEY_ENCIPHERMENT),
            [0x03, 0x02, 0x05, 0xA0]
        );
        assert_eq!(
            ku(KeyUsage::KEY_CERT_SIGN | KeyUsage::CRL_SIGN),
            [0x03, 0x02, 0x01, 0x06]
        );
        assert_eq!(ku(KeyUsage::ENCIPHER_ONLY), [0x03, 0x02, 0x00, 0x01]);
        assert_eq!(
            ku(KeyUsage::DIGITAL_SIGNATURE | KeyUsage::DECIPHER_ONLY),
            [0x03, 0x03, 0x07, 0x80, 0x80]
        );
        assert!(KeyUsage(0).to_der().is_err());
        assert!(KeyUsage(1 << 9).to_der().is_err());
    }

    fn base() -> PartialCertificateBuilder {
        PartialCertificate::builder()
            .issuer(&Name::new().common_name("I"))
            .validity(
                X509Time::new(2026, 1, 1, 0, 0, 0).unwrap(),
                X509Time::NO_WELL_DEFINED_EXPIRATION,
            )
            .subject(&Name::new().common_name("S"))
    }

    #[test]
    fn partial_certificate_layout() {
        let p = base()
            .key_usage(KeyUsage::DIGITAL_SIGNATURE)
            .basic_constraints(false, None)
            .subject_key_identifier(&[1, 2])
            .authority_key_identifier(&[3])
            .extension(&[1, 2, 3], false, &[0x05, 0x00])
            .build()
            .unwrap();
        let name = |cn: &str| Name::new().common_name(cn).to_der().unwrap();
        let validity = hex("3020170d3236303130313030303030305a180f39393939313233313233353935395a");
        let exts = hex(concat!(
            "a3453043",
            "300e0603551d0f0101ff0404030207 80",
            "300c0603551d130101ff04023000",
            "300b0603551d0e0404040201 02",
            "300c0603551d230405300380 0103",
            "300806022a0304020500",
        )
        .replace(' ', "")
        .as_str());
        let body = cat(&[&name("I"), &validity, &name("S"), &exts]);
        assert_eq!(p.as_der(), der::encode_sequence(&body));

        // The order of the calls does not matter; the signature algorithm
        // comes first.
        let alg = hex("300a06082a8648ce3d040302");
        let q = PartialCertificate::builder()
            .key_usage(KeyUsage::DIGITAL_SIGNATURE)
            .subject(&Name::new().common_name("S"))
            .signature_algorithm(&alg)
            .validity(
                X509Time::new(2026, 1, 1, 0, 0, 0).unwrap(),
                X509Time::NO_WELL_DEFINED_EXPIRATION,
            )
            .issuer(&Name::new().common_name("I"))
            .build()
            .unwrap();
        let ku = hex("a3123010300e0603551d0f0101ff0404030207 80"
            .replace(' ', "")
            .as_str());
        assert_eq!(
            q.into_der(),
            der::encode_sequence(&cat(&[&alg, &name("I"), &validity, &name("S"), &ku]))
        );

        // CA with a path length.
        let ca = base()
            .key_usage(KeyUsage::KEY_CERT_SIGN)
            .basic_constraints(true, Some(0))
            .build()
            .unwrap();
        let bc = hex("30120603551d130101ff04083006 0101ff020100"
            .replace(' ', "")
            .as_str());
        assert!(ca.as_der().windows(bc.len()).any(|w| w == bc));
    }

    #[test]
    fn partial_certificate_errors() {
        let ku = KeyUsage::DIGITAL_SIGNATURE;
        assert!(base().build().is_err(), "no extensions");
        assert!(
            base().basic_constraints(false, None).build().is_err(),
            "no keyUsage"
        );
        // keyUsage through the raw escape hatch counts.
        assert!(
            base()
                .extension(&[2, 5, 29, 15], true, &[0x03, 0x02, 0x07, 0x80])
                .build()
                .is_ok()
        );
        assert!(
            PartialCertificate::builder()
                .validity(
                    X509Time::NO_WELL_DEFINED_EXPIRATION,
                    X509Time::NO_WELL_DEFINED_EXPIRATION
                )
                .subject(&Name::new())
                .key_usage(ku)
                .build()
                .is_err(),
            "no issuer"
        );
        assert!(
            base()
                .validity(
                    X509Time::NO_WELL_DEFINED_EXPIRATION,
                    X509Time::new(2026, 1, 1, 0, 0, 0).unwrap()
                )
                .key_usage(ku)
                .build()
                .is_err(),
            "reversed validity"
        );
        assert!(base().key_usage(ku).key_usage(ku).build().is_err());
        assert!(base().key_usage(KeyUsage(0)).build().is_err());
        assert!(base().basic_constraints(false, Some(1)).build().is_err());
        assert!(
            base()
                .subject_key_identifier(&[])
                .key_usage(ku)
                .build()
                .is_err()
        );
        assert!(base().extension(&[1, 2], false, &[0x05]).build().is_err());
        assert!(
            base()
                .extension(&[1, 2], false, &[5, 0, 5, 0])
                .build()
                .is_err()
        );
        assert!(base().extension(&[7, 2], false, &[5, 0]).build().is_err());
        assert!(
            base()
                .issuer(&Name::new().country("bad"))
                .key_usage(ku)
                .build()
                .is_err()
        );
        for bad in [
            &[0x30, 0x00][..],
            &[0x06, 0x01, 0x2A],
            &hex("300a06082a8648ce3d04030200"),
        ] {
            assert!(
                base()
                    .signature_algorithm(bad)
                    .key_usage(ku)
                    .build()
                    .is_err()
            );
        }
        // Parameters after the OID are fine (e.g. NULL for RSA).
        let rsa = hex("300d06092a864886f70d01010b0500");
        assert!(
            base()
                .signature_algorithm(&rsa)
                .key_usage(ku)
                .build()
                .is_ok()
        );
    }

    #[test]
    fn certificate_wrapping() {
        let ecdsa_alg = hex("300a06082a8648ce3d040302");
        let rsa_alg = hex("300d06092a864886f70d01010b0500");
        let pss_alg = hex("300b06092a864886f70d01010a");
        let tbs = |alg: &[u8]| {
            der::encode_sequence(&cat(&[
                &hex("a003020102"),
                &hex("020101"),
                alg,
                &hex("3000"),
            ]))
        };
        let ecdsa = Signature::Ecdsa {
            hash: Alg::SHA256,
            r: Buffer::from(&[0x00, 0x80, 0x01][..]),
            s: Buffer::from(&[0x7F][..]),
        };
        let t = tbs(&ecdsa_alg);
        let cert = certificate(&t, &ecdsa).unwrap();
        // r loses its leading zero but keeps a sign byte; s stays as is.
        let sig = hex("030b00300802030080010201 7f".replace(' ', "").as_str());
        assert_eq!(cert, der::encode_sequence(&cat(&[&t, &ecdsa_alg, &sig])));

        let rsa = Signature::RsaSsa {
            hash: Alg::SHA256,
            sig: Buffer::from(&[0xAB; 4][..]),
        };
        let t = tbs(&rsa_alg);
        let cert = certificate(&t, &rsa).unwrap();
        assert_eq!(
            cert,
            der::encode_sequence(&cat(&[&t, &rsa_alg, &hex("030500abababab")]))
        );

        // Mismatched algorithms and schemes without an X.509 form fail.
        assert!(certificate(&tbs(&rsa_alg), &ecdsa).is_err());
        assert!(certificate(&tbs(&ecdsa_alg), &rsa).is_err());
        assert!(certificate(&tbs(&pss_alg), &rsa).is_err());
        let pss = Signature::RsaPss {
            hash: Alg::SHA256,
            sig: Buffer::from(&[1][..]),
        };
        assert!(certificate(&tbs(&pss_alg), &pss).is_ok());
        assert!(certificate(&tbs(&rsa_alg), &pss).is_err());
        assert!(certificate(&tbs(&ecdsa_alg), &Signature::Null).is_err());
        let schnorr = Signature::EcSchnorr {
            hash: Alg::SHA256,
            r: Buffer::from(&[1][..]),
            s: Buffer::from(&[1][..]),
        };
        assert!(certificate(&tbs(&ecdsa_alg), &schnorr).is_err());
        // Malformed TBS.
        let t = tbs(&ecdsa_alg);
        for n in 0..t.len() {
            assert!(certificate(&t[..n], &ecdsa).is_err());
        }
        assert!(certificate(&[t.clone(), vec![0]].concat(), &ecdsa).is_err());
    }
}
