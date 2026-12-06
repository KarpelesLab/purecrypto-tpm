//! TPM 2.0 constants, handles, attributes and structures.
//!
//! The wire-level vocabulary the rest of the crate speaks:
//!
//! * [`constants`]: code points (`TPM_CC`, `TPM_RC`, `TPM_ST`, …) and the
//!   [`Alg`] algorithm-id newtype;
//! * [`handles`]: the 32-bit [`Handle`];
//! * [`attributes`]: the `TPMA_OBJECT` / `TPMA_SESSION` bit-fields;
//! * [`structures`]: `TPM2B_*` buffers, the full `TPMT_PUBLIC` ([`Public`])
//!   with its parameter and unique unions and the stock key templates, PCR
//!   selections, `TPM2B_TEMPLATE` ([`Template`]) and saved contexts;
//! * [`nv`]: NV index public areas and attributes ([`NvPublic`],
//!   [`NvAttributes`], [`NvIndex`]);
//! * [`signature`]: signatures, signature schemes and tickets ([`Signature`],
//!   [`SigScheme`], [`Ticket`]);
//! * [`attest`]: `TPMS_ATTEST` ([`Attest`]), what quotes and certifications
//!   sign;
//! * [`capability`]: decoded `TPM2_GetCapability` results
//!   ([`Capabilities`]);
//! * [`sensitive`]: `TPMT_SENSITIVE` ([`Sensitive`]), the private half of an
//!   object, for building import blobs.
//!
//! The most-used items are re-exported here so callers can write
//! `types::Alg` / `types::Handle` / `types::Public` / `types::NvPublic`
//! directly. The modules hold the rest.

pub mod attest;
pub mod attributes;
pub mod capability;
pub mod constants;
pub mod handles;
pub mod nv;
pub mod sensitive;
pub mod signature;
pub mod structures;

pub use attest::{Attest, Attested};
pub use attributes::{ObjectAttributes, SessionAttributes};
pub use capability::{Capabilities, CapabilityPage};
pub use constants::{Alg, cap, cc, pt, rh, se, st, su};
pub use handles::Handle;
pub use nv::{NvAttributes, NvIndex, NvPublic, NvType};
pub use sensitive::Sensitive;
pub use signature::{SigScheme, Signature, Ticket};
pub use structures::{
    Buffer, PcrSelection, PcrSelectionList, Public, PublicId, PublicParms, SensitiveCreate,
    SymDefObject, Template, ecc_curve,
};
