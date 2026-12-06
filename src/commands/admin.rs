//! Platform management (Part 3, §26): which commands need physical presence
//! ([`Tpm::pp_commands`]) and the TPM's algorithm set
//! ([`Tpm::set_algorithm_set`]).
//!
//! Both are platform-only commands. The other administration commands live
//! next to what they administer: hierarchies in [`hierarchy`](super::hierarchy),
//! PCR allocation and group policies in [`pcr`](super::pcr), and the clock
//! rate in [`misc`](super::misc).

use alloc::vec::Vec;

use crate::error::{Error, Result};
use crate::marshal::Marshal;
use crate::session::permanent_name;
use crate::tpm::{Auth, Tpm};
use crate::transport::Transport;
use crate::types::constants::{cc, rh};
use crate::types::handles::Handle;

/// The most command codes one `TPML_CC` can carry (`MAX_CAP_CC`, Part 2,
/// §10.9.1, for the reference 1 KiB `MAX_CAP_DATA`).
const MAX_CAP_CC: usize = 254;

impl<T: Transport> Tpm<T> {
    /// `TPM2_PP_Commands` (Part 3, §26.2): add `set_list` to, and remove
    /// `clear_list` from, the commands that need physical presence (PP)
    /// asserted when authorized by the platform. `auth` authorizes
    /// `TPM_RH_PLATFORM`.
    ///
    /// This command itself always needs PP: without the platform asserting
    /// it (a physical switch, or the simulator's PP signal) the TPM refuses
    /// with `TPM_RC_PP`. A code that cannot require PP is ignored in
    /// `set_list`, as is `TPM2_PP_Commands` in `clear_list`. Read the current
    /// list with `TPM2_GetCapability(TPM_CAP_PP_COMMANDS)`.
    pub fn pp_commands(
        &mut self,
        set_list: &[u32],
        clear_list: &[u32],
        auth: &mut Auth<'_>,
    ) -> Result<()> {
        if set_list.len() > MAX_CAP_CC || clear_list.len() > MAX_CAP_CC {
            return Err(Error::Usage("PP_Commands list too long"));
        }
        let mut p = Vec::with_capacity(8 + 4 * (set_list.len() + clear_list.len()));
        for list in [set_list, clear_list] {
            // TPML_CC
            (list.len() as u32).marshal(&mut p);
            for c in list {
                c.marshal(&mut p);
            }
        }
        let platform = Handle(rh::PLATFORM);
        let name = permanent_name(platform);
        self.run(cc::PP_COMMANDS, &[platform], &[&name], &p, auth, 0)?;
        Ok(())
    }

    /// `TPM2_SetAlgorithmSet` (Part 3, §26.3): select the vendor-defined
    /// algorithm set `algorithm_set` (reported as
    /// [`pt::ALGORITHM_SET`](crate::types::constants::pt::ALGORITHM_SET)).
    /// `auth` authorizes `TPM_RH_PLATFORM`.
    ///
    /// The meaning of each value is up to the TPM vendor; on the reference
    /// implementation the value is only stored. A TPM may need a
    /// `TPM2_Clear` before the new set takes effect.
    pub fn set_algorithm_set(&mut self, algorithm_set: u32, auth: &mut Auth<'_>) -> Result<()> {
        let mut p = Vec::with_capacity(4);
        algorithm_set.marshal(&mut p);
        let platform = Handle(rh::PLATFORM);
        let name = permanent_name(platform);
        self.run(cc::SET_ALGORITHM_SET, &[platform], &[&name], &p, auth, 0)?;
        Ok(())
    }
}
