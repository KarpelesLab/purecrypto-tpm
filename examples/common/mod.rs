//! Shared transport selection for the examples.
//!
//! Pick the TPM with the first command-line argument or an environment
//! variable:
//!
//! * `sim:HOST:PORT` / `PURECRYPTO_TPM_SIM=HOST:PORT` — an swtpm /
//!   ms-tpm-20-ref simulator data socket (e.g. `127.0.0.1:2321`), assumed to
//!   be powered on (swtpm `--flags startup-clear`);
//! * `dev:PATH` / `PURECRYPTO_TPM_DEVICE=PATH` — a TPM character device;
//! * otherwise `/dev/tpmrm0`, the kernel resource manager.

use purecrypto_tpm::transport::{DeviceTransport, SimulatorTransport, Transport};
use purecrypto_tpm::types::constants::su;
use purecrypto_tpm::{Result, Tpm};

/// Opens the transport chosen by the command line or environment.
pub fn open_transport() -> Result<Box<dyn Transport>> {
    let arg = std::env::args().nth(1);
    let env = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty());

    let sim = arg
        .as_deref()
        .and_then(|a| a.strip_prefix("sim:"))
        .map(str::to_owned)
        .or_else(|| arg.is_none().then(|| env("PURECRYPTO_TPM_SIM")).flatten());
    if let Some(addr) = sim {
        eprintln!("using simulator at {addr}");
        return Ok(Box::new(SimulatorTransport::connect(addr.as_str())?));
    }

    let dev = arg
        .as_deref()
        .and_then(|a| a.strip_prefix("dev:"))
        .map(str::to_owned)
        .or_else(|| env("PURECRYPTO_TPM_DEVICE"))
        .unwrap_or_else(|| "/dev/tpmrm0".to_owned());
    eprintln!("using device {dev}");
    Ok(Box::new(DeviceTransport::open(&dev)?))
}

/// Whichever transport [`open_transport`] picked.
pub struct AnyTransport(Box<dyn Transport>);

impl Transport for AnyTransport {
    fn transmit(&mut self, command: &[u8]) -> Result<Vec<u8>> {
        self.0.transmit(command)
    }
}

/// Runs `f` against the selected TPM. A `TPM2_Startup(CLEAR)` is sent first;
/// its "already initialized" error (the normal case for a booted machine or a
/// `startup-clear` simulator) is ignored.
pub fn with_tpm<R>(f: impl FnOnce(&mut Tpm<AnyTransport>) -> Result<R>) -> Result<R> {
    let mut tpm = Tpm::new(AnyTransport(open_transport()?));
    let _ = tpm.startup(su::CLEAR);
    f(&mut tpm)
}
