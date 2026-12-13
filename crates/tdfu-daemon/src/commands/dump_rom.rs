//! `CMD_DUMP_ROM 0x0C`: the bootrom's 32 KiB mask ROM.
//!
//! Request: `[idx u8]`, and an empty payload means index 0. The OK payload is the raw ROM
//! bytes and nothing else. The ERROR payload is the bare error string, as for `DIAG`.
//! Read-only: [`ops::dump_rom`] uploads and executes nothing, and the command claims no
//! activity state, like `DIAG`.

use tdfu_core::clock::Sleeper;
use tdfu_core::{Error, ops};
use tdfu_usb::LocalUsbBackend;

use super::state::DaemonState;
use super::{Reply, device};
use crate::errors::{DaemonError, wire_message};

/// Read the mask ROM of the device at `index`.
///
/// # Errors
/// [`DaemonError`] only if the connection failed.
pub async fn handle<B, C>(state: &mut DaemonState<B, C>, index: u8) -> Result<Reply, DaemonError>
where
    B: LocalUsbBackend,
    C: Sleeper,
{
    let row = match state.row(index) {
        Ok(row) => row.clone(),
        Err(error) => return Ok(Reply::Error(wire_message(&error))),
    };
    let selected = match device::select(&state.backend, index, &row).await {
        Ok(selected) => selected,
        Err(error) => return Ok(Reply::Error(wire_message(&error))),
    };
    if !selected.is_bootrom() {
        return Ok(Reply::Error(wire_message(&Error::Invalid(format!(
            "device {index} is {}, and the ROM can only be read from a device in the bootrom",
            selected.describe()
        )))));
    }

    let device = match state.backend.open(&selected.id).await {
        Ok(device) => device,
        Err(error) => return Ok(Reply::Error(wire_message(&Error::from(error)))),
    };
    match ops::dump_rom(&device, &state.clock).await {
        Ok(rom) => Ok(Reply::Ok(rom)),
        Err(error) => Ok(Reply::Error(wire_message(&error))),
    }
}

#[cfg(test)]
mod tests {
    use crate::commands::fake::{FakeBackend, LoopbackConn, TestResult};
    use crate::commands::fake::{dispatch, seen};
    use crate::commands::state::{Activity, DaemonState};
    use tdfu_core::clock::RecordingClock;
    use tdfu_proto::{Command, Status};
    use tdfu_usb::mock::block_on;

    fn daemon(backend: FakeBackend) -> DaemonState<FakeBackend, RecordingClock> {
        DaemonState::new(backend, RecordingClock::new(), "firmware")
    }

    /// Synthetic bytes: the repository carries no ROM content.
    fn rom() -> Vec<u8> {
        (0..tdfu_core::addr::BOOTROM_LEN)
            .map(|index| u8::try_from(index % 251).unwrap_or_default())
            .collect()
    }

    /// The OK payload is the ROM itself, for an explicit index and for the empty payload.
    #[test]
    fn rpc_dump_rom_payload_is_the_raw_rom() -> TestResult {
        for payload in [Vec::new(), vec![0x00]] {
            let mut state = daemon(FakeBackend::new(vec![FakeBackend::rom_bootrom(rom())]));
            block_on(seen(&mut state))?;
            let mut conn = LoopbackConn::raw();
            block_on(dispatch(&mut conn, &mut state, Command::DumpRom, &payload))?;
            let (status, bytes) = conn.response().ok_or("one response frame")?;
            assert_eq!(status, Status::Ok, "{payload:02X?}");
            assert_eq!(bytes, rom());
            assert!(conn.log_lines().is_empty());
            assert_eq!(state.activity(), Activity::Idle);
        }
        Ok(())
    }

    #[test]
    fn rpc_dump_rom_refuses_a_gadget_without_opening_it() -> TestResult {
        let mut state = daemon(FakeBackend::new(vec![FakeBackend::gadget()]));
        block_on(seen(&mut state))?;
        let mut conn = LoopbackConn::raw();
        block_on(dispatch(&mut conn, &mut state, Command::DumpRom, &[0x00]))?;
        let message = conn.error_text().ok_or("a gadget has no ROM to read")?;
        assert!(message.starts_with("Invalid parameter: "), "{message}");
        assert!(message.contains("a U-Boot DFU gadget"), "{message}");
        assert!(state.backend.opened().is_empty());
        Ok(())
    }

    #[test]
    fn rpc_dump_rom_errors_are_bare() -> TestResult {
        let mut state = daemon(FakeBackend::empty());
        block_on(seen(&mut state))?;
        let mut conn = LoopbackConn::raw();
        block_on(dispatch(&mut conn, &mut state, Command::DumpRom, &[0x00]))?;
        let message = conn.error_text().ok_or("an empty bus has no device 0")?;
        assert!(message.starts_with("Invalid parameter: "), "{message}");
        Ok(())
    }
}
