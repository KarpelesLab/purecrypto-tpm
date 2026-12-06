//! Startup, testing, randomness, capability, clock and hashing commands.
//!
//! Most of these are unauthenticated (`TPM_ST_NO_SESSIONS`);
//! [`Tpm::clock_set`] and [`Tpm::clock_rate_adjust`] take a single
//! authorization for the owner or platform hierarchy.
//!
//! Besides the one-shot [`Tpm::get_capability`] (raw bytes) and
//! [`Tpm::get_capability_decoded`] (a [`CapabilityPage`]), this module offers
//! helpers that follow `moreData` to completion and return whole lists —
//! [`Tpm::get_all_properties`], [`Tpm::list_handles`],
//! [`Tpm::supported_algorithms`], [`Tpm::supported_commands`],
//! [`Tpm::ecc_curves`], [`Tpm::pcr_properties`] — plus [`Tpm::pcr_banks`] and
//! decoded fixed properties ([`Tpm::manufacturer`],
//! [`Tpm::firmware_version`], [`Tpm::vendor_string`]).

use alloc::string::String;
use alloc::vec::Vec;

use crate::error::{Error, Result, TpmRc};
use crate::marshal::{Marshal, Reader, Unmarshal, marshal_tpm2b};
use crate::session::permanent_name;
use crate::tpm::{Auth, Tpm};
use crate::transport::Transport;
use crate::types::capability::{
    AlgProperty, Capabilities, CapabilityPage, CommandAttributes, FirmwareVersion, Manufacturer,
    TaggedPcrSelect, TaggedProperty, TpmPropertyList, read_yes_no, vendor_string_from_words,
};
use crate::types::constants::{Alg, cap, cc, pt};
use crate::types::handles::Handle;
use crate::types::structures::{Buffer, PcrSelectionList, PublicParms};

/// Raw `TPM2_GetCapability` reply: whether more data is available and the
/// undecoded `capabilityData` bytes (a `TPMU_CAPABILITIES`, which callers parse
/// per the capability requested, e.g. with [`CapabilityData::decode`]).
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct CapabilityData {
    /// `true` if the TPM has more entries than it returned.
    pub more: bool,
    /// The capability code echoed at the head of `capabilityData`.
    pub capability: u32,
    /// The remaining `capabilityData` bytes after the capability code.
    pub data: Vec<u8>,
}

impl CapabilityData {
    /// Decodes [`data`](Self::data) as the `TPMU_CAPABILITIES` member selected
    /// by [`capability`](Self::capability).
    pub fn decode(&self) -> Result<Capabilities> {
        Capabilities::decode(self.capability, &self.data)
    }
}

/// `TPMS_CLOCK_INFO` — the TPM's clock and reset/restart counters
/// (Part 2, §10.11.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct ClockInfo {
    /// `clock` — milliseconds the TPM has been powered since it was last
    /// cleared (advanced by `TPM2_ClockSet`).
    pub clock: u64,
    /// `resetCount` — `TPM_Init` events since the last `TPM2_Clear`.
    pub reset_count: u32,
    /// `restartCount` — `TPM2_Shutdown(STATE)`/`Startup(CLEAR)` restarts since
    /// the last reset.
    pub restart_count: u32,
    /// `safe` — `false` if `clock` may have been reported before and then lost
    /// (e.g. on an unorderly shutdown).
    pub safe: bool,
}

impl crate::marshal::Sealed for ClockInfo {}

impl Unmarshal for ClockInfo {
    fn unmarshal(r: &mut Reader<'_>) -> Result<Self> {
        Ok(ClockInfo {
            clock: r.u64()?,
            reset_count: r.u32()?,
            restart_count: r.u32()?,
            safe: read_yes_no(r)?,
        })
    }
}

/// `TPMS_TIME_INFO` — as returned by `TPM2_ReadClock` (Part 2, §10.11.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct TimeInfo {
    /// `time` — milliseconds since the last `TPM_Init`.
    pub time: u64,
    /// The persistent clock and counters.
    pub clock_info: ClockInfo,
}

impl crate::marshal::Sealed for TimeInfo {}

impl Unmarshal for TimeInfo {
    fn unmarshal(r: &mut Reader<'_>) -> Result<Self> {
        Ok(TimeInfo {
            time: r.u64()?,
            clock_info: ClockInfo::unmarshal(r)?,
        })
    }
}

/// The outcome of `TPM2_GetTestResult` (Part 3, §10.4).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct TestResult {
    /// `outData` — vendor-specific test diagnostics.
    pub out_data: Buffer,
    /// `testResult` — `TPM_RC_SUCCESS`, `TPM_RC_TESTING` while tests are still
    /// running, or `TPM_RC_FAILURE`/`TPM_RC_NEEDS_TEST`.
    pub test_result: TpmRc,
}

impl crate::marshal::Sealed for TestResult {}

impl Unmarshal for TestResult {
    fn unmarshal(r: &mut Reader<'_>) -> Result<Self> {
        Ok(TestResult {
            out_data: Buffer::unmarshal(r)?,
            test_result: TpmRc(r.u32()?),
        })
    }
}

/// `TPMT_TK_HASHCHECK` — a ticket proving the TPM computed a digest over data
/// that did not start with `TPM_GENERATED_VALUE` (Part 2, §10.7.6).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct HashcheckTicket {
    /// `tag` — `TPM_ST_HASHCHECK`.
    pub tag: u16,
    /// `hierarchy` — the hierarchy named in the command; `TPM_RH_NULL` (with an
    /// empty digest) when no ticket was produced.
    pub hierarchy: Handle,
    /// `digest` — the ticket HMAC.
    pub digest: Buffer,
}

impl crate::marshal::Sealed for HashcheckTicket {}

impl Unmarshal for HashcheckTicket {
    fn unmarshal(r: &mut Reader<'_>) -> Result<Self> {
        Ok(HashcheckTicket {
            tag: r.u16()?,
            hierarchy: Handle::unmarshal(r)?,
            digest: Buffer::unmarshal(r)?,
        })
    }
}

/// The outcome of `TPM2_Hash` (Part 3, §15.4).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct HashResult {
    /// `outHash` — the digest.
    pub digest: Buffer,
    /// `validation` — the hash-check ticket (a NULL ticket for
    /// `TPM_RH_NULL`).
    pub validation: HashcheckTicket,
}

impl crate::marshal::Sealed for HashResult {}

impl Unmarshal for HashResult {
    fn unmarshal(r: &mut Reader<'_>) -> Result<Self> {
        Ok(HashResult {
            digest: Buffer::unmarshal(r)?,
            validation: HashcheckTicket::unmarshal(r)?,
        })
    }
}

/// `TPM_CLOCK_ADJUST` (Part 2, §6.8): the step [`Tpm::clock_rate_adjust`]
/// applies to the clock rate. The step sizes are implementation-defined.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ClockAdjust {
    /// `TPM_CLOCK_COARSE_SLOWER` (-3).
    CoarseSlower,
    /// `TPM_CLOCK_MEDIUM_SLOWER` (-2).
    MediumSlower,
    /// `TPM_CLOCK_FINE_SLOWER` (-1).
    FineSlower,
    /// `TPM_CLOCK_NO_CHANGE` (0).
    NoChange,
    /// `TPM_CLOCK_FINE_FASTER` (1).
    FineFaster,
    /// `TPM_CLOCK_MEDIUM_FASTER` (2).
    MediumFaster,
    /// `TPM_CLOCK_COARSE_FASTER` (3).
    CoarseFaster,
}

impl ClockAdjust {
    /// The `TPM_CLOCK_ADJUST` value sent on the wire.
    pub const fn raw(self) -> i8 {
        match self {
            ClockAdjust::CoarseSlower => -3,
            ClockAdjust::MediumSlower => -2,
            ClockAdjust::FineSlower => -1,
            ClockAdjust::NoChange => 0,
            ClockAdjust::FineFaster => 1,
            ClockAdjust::MediumFaster => 2,
            ClockAdjust::CoarseFaster => 3,
        }
    }
}

/// How many entries to request per `TPM2_GetCapability` page. The TPM caps
/// this at whatever fits its response buffer (`MAX_CAP_*`), so asking for
/// more than it can return is harmless.
const CAP_PAGE: u32 = 256;

/// Upper bound on pages followed by one paging helper, so a TPM that keeps
/// setting `moreData` cannot keep us looping forever.
const MAX_PAGES: usize = 1024;

/// Parses a response's parameter area with `T::unmarshal`, requiring that it
/// is consumed exactly.
fn parse_exact<T: Unmarshal>(params: &[u8]) -> Result<T> {
    let mut r = Reader::new(params);
    let v = T::unmarshal(&mut r)?;
    r.expect_end()?;
    Ok(v)
}

fn unexpected_capability() -> Error {
    Error::Protocol(String::from(
        "TPM2_GetCapability answered with a different capability group",
    ))
}

impl<T: Transport> Tpm<T> {
    /// `TPM2_Startup` — initialise the TPM. `startup_type` is
    /// [`su::CLEAR`](crate::types::constants::su::CLEAR) or
    /// [`su::STATE`](crate::types::constants::su::STATE).
    pub fn startup(&mut self, startup_type: u16) -> Result<()> {
        let mut p = Vec::new();
        startup_type.marshal(&mut p);
        self.run(cc::STARTUP, &[], &[], &p, &mut Auth::None, 0)?;
        Ok(())
    }

    /// `TPM2_Shutdown` — prepare for power loss, saving state per
    /// `shutdown_type`.
    pub fn shutdown(&mut self, shutdown_type: u16) -> Result<()> {
        let mut p = Vec::new();
        shutdown_type.marshal(&mut p);
        self.run(cc::SHUTDOWN, &[], &[], &p, &mut Auth::None, 0)?;
        Ok(())
    }

    /// `TPM2_SelfTest` — run self-tests. `full` requests a complete retest
    /// rather than only the not-yet-tested algorithms.
    pub fn self_test(&mut self, full: bool) -> Result<()> {
        let p = [full as u8];
        self.run(cc::SELF_TEST, &[], &[], &p, &mut Auth::None, 0)?;
        Ok(())
    }

    /// `TPM2_GetTestResult` — report the self-test outcome (Part 3, §10.4).
    pub fn get_test_result(&mut self) -> Result<TestResult> {
        let resp = self.run(cc::GET_TEST_RESULT, &[], &[], &[], &mut Auth::None, 0)?;
        parse_exact(&resp.params)
    }

    /// `TPM2_GetRandom` — request up to `bytes` random bytes. The TPM may
    /// return fewer; this returns exactly what it gave.
    pub fn get_random(&mut self, bytes: u16) -> Result<Vec<u8>> {
        let mut p = Vec::new();
        bytes.marshal(&mut p);
        let resp = self.run(cc::GET_RANDOM, &[], &[], &p, &mut Auth::None, 0)?;
        let mut r = Reader::new(&resp.params);
        Ok(r.tpm2b()?.to_vec())
    }

    /// `TPM2_StirRandom` — mix `data` into the TPM's entropy pool.
    pub fn stir_random(&mut self, data: &[u8]) -> Result<()> {
        if data.len() > 128 {
            return Err(Error::Usage("StirRandom accepts at most 128 bytes"));
        }
        let mut p = Vec::new();
        marshal_tpm2b(data, &mut p)?;
        self.run(cc::STIR_RANDOM, &[], &[], &p, &mut Auth::None, 0)?;
        Ok(())
    }

    /// `TPM2_ReadClock` — read the TPM's time and clock (Part 3, §29.1).
    pub fn read_clock(&mut self) -> Result<TimeInfo> {
        let resp = self.run(cc::READ_CLOCK, &[], &[], &[], &mut Auth::None, 0)?;
        parse_exact(&resp.params)
    }

    /// `TPM2_ClockSet` — advance the TPM clock to `new_time` milliseconds
    /// (Part 3, §29.2).
    ///
    /// `auth_handle` is `TPM_RH_OWNER` or `TPM_RH_PLATFORM`, authorized by
    /// `auth`. The clock can only move forward: a `new_time` below the current
    /// `clock` fails with `TPM_RC_VALUE`.
    pub fn clock_set(
        &mut self,
        auth_handle: Handle,
        new_time: u64,
        auth: &mut Auth<'_>,
    ) -> Result<()> {
        let mut p = Vec::new();
        new_time.marshal(&mut p);
        let name = permanent_name(auth_handle);
        self.run(cc::CLOCK_SET, &[auth_handle], &[&name], &p, auth, 0)?;
        Ok(())
    }

    /// `TPM2_ClockRateAdjust` (Part 3, §29.3): nudge the rate at which the
    /// TPM's `clock` advances, to correct drift against an external time
    /// source.
    ///
    /// `auth_handle` is `TPM_RH_OWNER` or `TPM_RH_PLATFORM`, authorized by
    /// `auth`. Each call moves the rate one step of the given size; the TPM
    /// caps the total adjustment, and steps beyond the cap are ignored. A
    /// TPM Reset or Restart puts the rate back to nominal.
    pub fn clock_rate_adjust(
        &mut self,
        auth_handle: Handle,
        rate_adjust: ClockAdjust,
        auth: &mut Auth<'_>,
    ) -> Result<()> {
        let p = [rate_adjust.raw() as u8]; // TPM_CLOCK_ADJUST, an INT8
        let name = permanent_name(auth_handle);
        self.run(cc::CLOCK_RATE_ADJUST, &[auth_handle], &[&name], &p, auth, 0)?;
        Ok(())
    }

    /// `TPM2_TestParms` — ask whether the TPM supports an algorithm parameter
    /// set (`TPMT_PUBLIC_PARMS`: `type_` plus `parms`) without creating an
    /// object (Part 3, §10.5).
    ///
    /// Returns `Ok(())` if supported; an unsupported set is reported by the
    /// TPM as an error (e.g. `TPM_RC_CURVE`, `TPM_RC_KEY_SIZE`).
    pub fn test_parms(&mut self, type_: Alg, parms: &PublicParms) -> Result<()> {
        let mut p = Vec::new();
        type_.marshal(&mut p);
        parms.marshal(&mut p);
        self.run(cc::TEST_PARMS, &[], &[], &p, &mut Auth::None, 0)?;
        Ok(())
    }

    /// `TPM2_Hash` — hash `data` with `alg` on the TPM (Part 3, §15.4).
    ///
    /// `hierarchy` selects the hierarchy whose proof keys the
    /// [`HashcheckTicket`]; pass `Handle(rh::NULL)` when no ticket is needed.
    /// `data` is a `TPM2B_MAX_BUFFER`, at most `TPM_PT_INPUT_BUFFER` bytes
    /// (typically 1024).
    pub fn hash(&mut self, data: &[u8], alg: Alg, hierarchy: Handle) -> Result<HashResult> {
        let mut p = Vec::new();
        marshal_tpm2b(data, &mut p).map_err(|_| Error::Usage("Hash data too long"))?;
        alg.marshal(&mut p);
        hierarchy.marshal(&mut p);
        let resp = self.run(cc::HASH, &[], &[], &p, &mut Auth::None, 0)?;
        parse_exact(&resp.params)
    }

    /// `TPM2_GetCapability` — query a capability group, returning the raw
    /// `capabilityData` for the caller to interpret. See
    /// [`get_capability_decoded`](Self::get_capability_decoded) for the typed
    /// form.
    ///
    /// `capability` is a [`cap`](crate::types::constants::cap) code, `property`
    /// the first item to return, `count` the maximum number of items.
    pub fn get_capability(
        &mut self,
        capability: u32,
        property: u32,
        count: u32,
    ) -> Result<CapabilityData> {
        let params = self.get_capability_params(capability, property, count)?;
        let mut r = Reader::new(&params);
        let more = r.u8()? != 0;
        let cap = r.u32()?;
        let data = r.take(r.remaining())?.to_vec();
        Ok(CapabilityData {
            more,
            capability: cap,
            data,
        })
    }

    /// `TPM2_GetCapability`, decoded into a [`CapabilityPage`] (Part 3,
    /// §30.2; Part 2, §10.10).
    ///
    /// Returns one page; if `more_data` is set, ask again with `property`
    /// just past the last entry returned — or use one of the paging helpers
    /// on this type. Fails with [`Error::Protocol`] if the TPM answers for a
    /// different capability group than asked.
    pub fn get_capability_decoded(
        &mut self,
        capability: u32,
        property: u32,
        count: u32,
    ) -> Result<CapabilityPage> {
        let params = self.get_capability_params(capability, property, count)?;
        let page = CapabilityPage::from_response(&params)?;
        if page.capabilities.capability() != capability {
            return Err(unexpected_capability());
        }
        Ok(page)
    }

    fn get_capability_params(
        &mut self,
        capability: u32,
        property: u32,
        count: u32,
    ) -> Result<Vec<u8>> {
        let mut p = Vec::new();
        capability.marshal(&mut p);
        property.marshal(&mut p);
        count.marshal(&mut p);
        let resp = self.run(cc::GET_CAPABILITY, &[], &[], &p, &mut Auth::None, 0)?;
        Ok(resp.params)
    }

    /// Follows `moreData` for one capability group starting at `first`.
    ///
    /// `extract` pulls the list out of a page (rejecting the wrong variant),
    /// `key` gives an entry's property value (the next page starts at the last
    /// key + 1), and `keep` filters entries — the first rejected entry ends
    /// the walk (used to stay within one handle range).
    fn collect_paged<E>(
        &mut self,
        capability: u32,
        first: u32,
        extract: impl Fn(Capabilities) -> Option<Vec<E>>,
        key: impl Fn(&E) -> u32,
        keep: impl Fn(&E) -> bool,
    ) -> Result<Vec<E>> {
        let mut out = Vec::new();
        let mut property = first;
        for _ in 0..MAX_PAGES {
            let page = self.get_capability_decoded(capability, property, CAP_PAGE)?;
            let items = extract(page.capabilities).ok_or_else(unexpected_capability)?;
            let Some(last) = items.last().map(&key) else {
                return Ok(out);
            };
            for item in items {
                if !keep(&item) {
                    return Ok(out);
                }
                out.push(item);
            }
            if !page.more_data {
                return Ok(out);
            }
            match last.checked_add(1) {
                // The walk must make progress, or a confused TPM could pin us
                // on the same page.
                Some(next) if next > property => property = next,
                Some(_) => {
                    return Err(Error::Protocol(String::from(
                        "TPM2_GetCapability paging did not advance",
                    )));
                }
                None => return Ok(out),
            }
        }
        Err(Error::Protocol(String::from(
            "TPM2_GetCapability kept reporting moreData",
        )))
    }

    /// Every `TPM_PT` property the TPM reports — fixed (`PT_FIXED`) and
    /// variable (`PT_VAR`) groups — following `moreData`.
    ///
    /// TPMs report properties one group at a time (`moreData` is clear at the
    /// end of a group), so each group is walked separately.
    pub fn get_all_properties(&mut self) -> Result<TpmPropertyList> {
        let mut all = Vec::new();
        for group in [pt::FIXED, pt::VAR] {
            let v = self.collect_paged(
                cap::TPM_PROPERTIES,
                group,
                |c| match c {
                    Capabilities::TpmProperties(v) => Some(v),
                    _ => None,
                },
                |p: &TaggedProperty| p.property,
                // Stay inside this group even if a TPM runs on into the next.
                |p| p.property & !0xFF == group,
            )?;
            all.extend(v);
        }
        Ok(TpmPropertyList(all))
    }

    /// The value of one `TPM_PT` property (a [`pt`] constant), or `None` if
    /// the TPM does not report it.
    pub fn get_tpm_property(&mut self, property: u32) -> Result<Option<u32>> {
        let page = self.get_capability_decoded(cap::TPM_PROPERTIES, property, 1)?;
        let Capabilities::TpmProperties(v) = page.capabilities else {
            return Err(unexpected_capability());
        };
        Ok(v.iter().find(|p| p.property == property).map(|p| p.value))
    }

    fn required_property(&mut self, property: u32, what: &str) -> Result<u32> {
        self.get_tpm_property(property)?.ok_or_else(|| {
            let mut s = String::from("TPM did not report ");
            s.push_str(what);
            Error::Protocol(s)
        })
    }

    /// `TPM_PT_MANUFACTURER` — the vendor id (e.g. `"IBM"`, `"INTC"`).
    pub fn manufacturer(&mut self) -> Result<Manufacturer> {
        self.required_property(pt::MANUFACTURER, "TPM_PT_MANUFACTURER")
            .map(Manufacturer)
    }

    /// `TPM_PT_FIRMWARE_VERSION_1`/`_2`.
    pub fn firmware_version(&mut self) -> Result<FirmwareVersion> {
        let page = self.get_capability_decoded(cap::TPM_PROPERTIES, pt::FIRMWARE_VERSION_1, 2)?;
        let Capabilities::TpmProperties(v) = page.capabilities else {
            return Err(unexpected_capability());
        };
        TpmPropertyList(v).firmware_version().ok_or_else(|| {
            Error::Protocol(String::from("TPM did not report TPM_PT_FIRMWARE_VERSION_*"))
        })
    }

    /// `TPM_PT_VENDOR_STRING_1..4`, decoded as text (e.g. `"SW   TPM"`).
    pub fn vendor_string(&mut self) -> Result<String> {
        let page = self.get_capability_decoded(cap::TPM_PROPERTIES, pt::VENDOR_STRING_1, 4)?;
        let Capabilities::TpmProperties(v) = page.capabilities else {
            return Err(unexpected_capability());
        };
        let list = TpmPropertyList(v);
        let words = [
            pt::VENDOR_STRING_1,
            pt::VENDOR_STRING_2,
            pt::VENDOR_STRING_3,
            pt::VENDOR_STRING_4,
        ]
        .map(|p| list.get(p).unwrap_or(0));
        Ok(vendor_string_from_words(&words))
    }

    /// The handles currently in the range starting at `range_start` — one of
    /// the [`ht`](crate::types::constants::ht) constants, e.g.
    /// `ht::PERSISTENT` for persistent objects or `ht::TRANSIENT` for loaded
    /// ones — following `moreData`. Only handles of that `TPM_HT` type are
    /// returned.
    ///
    /// The two session ranges are special (Part 2, §7.2; Part 3, §30.2):
    /// `ht::LOADED_SESSION` lists every *loaded* session and
    /// `ht::SAVED_SESSION` every *context-saved* one, each reported with its
    /// session type — `0x02` for HMAC sessions, `0x03` for policy sessions —
    /// so both types are returned for either range.
    pub fn list_handles(&mut self, range_start: u32) -> Result<Vec<Handle>> {
        let ty = Handle(range_start).handle_type();
        let session_range = matches!(ty, 0x02 | 0x03);
        let range_base = range_start & 0xFF00_0000;
        self.collect_paged(
            cap::HANDLES,
            range_start,
            |c| match c {
                Capabilities::Handles(v) => Some(v),
                _ => None,
            },
            // Continue within the requested range: a policy session's
            // `0x03` type bits would otherwise move a loaded-session listing
            // into the saved-session range.
            move |h: &Handle| {
                if session_range {
                    range_base | (h.raw() & 0x00FF_FFFF)
                } else {
                    h.raw()
                }
            },
            move |h| {
                if session_range {
                    matches!(h.handle_type(), 0x02 | 0x03)
                } else {
                    h.handle_type() == ty
                }
            },
        )
    }

    /// Every algorithm the TPM implements, with its attributes
    /// (`TPM_CAP_ALGS`), following `moreData`.
    pub fn supported_algorithms(&mut self) -> Result<Vec<AlgProperty>> {
        self.collect_paged(
            cap::ALGS,
            0,
            |c| match c {
                Capabilities::Algorithms(v) => Some(v),
                _ => None,
            },
            |a: &AlgProperty| a.alg.raw() as u32,
            |_| true,
        )
    }

    /// Every command the TPM implements (`TPM_CAP_COMMANDS`), following
    /// `moreData`.
    pub fn supported_commands(&mut self) -> Result<Vec<CommandAttributes>> {
        self.collect_paged(
            cap::COMMANDS,
            0,
            |c| match c {
                Capabilities::Commands(v) => Some(v),
                _ => None,
            },
            |a: &CommandAttributes| a.command_code(),
            |_| true,
        )
    }

    /// Every ECC curve the TPM implements (`TPM_ECC_CURVE` ids, see
    /// [`ecc_curve`](crate::types::structures::ecc_curve)), following
    /// `moreData`.
    pub fn ecc_curves(&mut self) -> Result<Vec<u16>> {
        self.collect_paged(
            cap::ECC_CURVES,
            0,
            |c| match c {
                Capabilities::EccCurves(v) => Some(v),
                _ => None,
            },
            |c: &u16| *c as u32,
            |_| true,
        )
    }

    /// Every PCR property (`TPM_CAP_PCR_PROPERTIES`) — which PCRs are
    /// resettable/extendable from which locality, and so on — following
    /// `moreData`.
    pub fn pcr_properties(&mut self) -> Result<Vec<TaggedPcrSelect>> {
        self.collect_paged(
            cap::PCR_PROPERTIES,
            0,
            |c| match c {
                Capabilities::PcrProperties(v) => Some(v),
                _ => None,
            },
            |p: &TaggedPcrSelect| p.tag,
            |_| true,
        )
    }

    /// The current PCR allocation (`TPM_CAP_PCRS`): every bank the TPM
    /// implements and which of its PCRs are allocated.
    pub fn pcr_allocation(&mut self) -> Result<PcrSelectionList> {
        match self.get_capability_decoded(cap::PCRS, 0, 1)?.capabilities {
            Capabilities::Pcrs(sel) => Ok(sel),
            _ => Err(unexpected_capability()),
        }
    }

    /// The hash algorithms of the PCR banks that have at least one PCR
    /// allocated.
    pub fn pcr_banks(&mut self) -> Result<Vec<Alg>> {
        Ok(self
            .pcr_allocation()?
            .0
            .into_iter()
            .filter(|s| s.select.iter().any(|&b| b != 0))
            .map(|s| s.hash)
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_time_info() {
        let mut b = Vec::new();
        7u64.marshal(&mut b);
        9u64.marshal(&mut b);
        2u32.marshal(&mut b);
        3u32.marshal(&mut b);
        b.push(1);
        let t: TimeInfo = parse_exact(&b).unwrap();
        assert_eq!(t.time, 7);
        assert_eq!(t.clock_info.clock, 9);
        assert_eq!(t.clock_info.reset_count, 2);
        assert_eq!(t.clock_info.restart_count, 3);
        assert!(t.clock_info.safe);

        // Bad TPMI_YES_NO, truncation and trailing bytes are all rejected.
        let mut bad = b.clone();
        *bad.last_mut().unwrap() = 2;
        assert!(parse_exact::<TimeInfo>(&bad).is_err());
        assert!(parse_exact::<TimeInfo>(&b[..b.len() - 1]).is_err());
        b.push(0);
        assert!(parse_exact::<TimeInfo>(&b).is_err());
    }

    #[test]
    fn parse_hash_result() {
        let mut b = Vec::new();
        marshal_tpm2b(&[0xAB; 32], &mut b).unwrap();
        0x8024u16.marshal(&mut b);
        0x4000_0007u32.marshal(&mut b);
        marshal_tpm2b(&[], &mut b).unwrap();
        let h: HashResult = parse_exact(&b).unwrap();
        assert_eq!(h.digest.len(), 32);
        assert_eq!(h.validation.hierarchy, Handle(0x4000_0007));
        assert!(h.validation.digest.is_empty());
    }

    #[test]
    fn parse_test_result() {
        let b = [0, 2, 0xDE, 0xAD, 0, 0, 0, 0];
        let t: TestResult = parse_exact(&b).unwrap();
        assert_eq!(t.out_data.as_slice(), &[0xDE, 0xAD]);
        assert!(t.test_result.is_success());
        assert!(parse_exact::<TestResult>(&b[..7]).is_err());
    }
}
