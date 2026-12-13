//! Read the bootrom's mask ROM.

use core::fmt::Write as _;

use md5::Md5;
use sha2::{Digest, Sha256};
use tdfu_usb::LocalUsbTransport;

use super::diag::not_a_bootrom;
use crate::addr::{self, Kseg1};
use crate::bootrom;
use crate::clock::Sleeper;
use crate::error::{Error, Result};

/// Bytes per `SET_DATA_ADDR`/`SET_DATA_LEN`/bulk IN round.
///
/// The ROM is read a piece at a time so that no single bulk IN is larger than the 2 s
/// read timeout can cover on a slow hub; reads are idempotent, so the split costs
/// nothing but a few vendor requests.
pub const ROM_CHUNK: usize = 8 * 1024;

/// Read the 32 KiB mask ROM at kseg1 `0xBFC00000` from a device in the bootrom.
///
/// **Reads only: nothing is uploaded, nothing executed**, so, like
/// [`ops::diag`](crate::ops::diag), it leaves the bootrom pristine and a `-b` on the same
/// unit afterwards still brings up the DFU gadget. The interface is claimed here and
/// released on every path.
///
/// # Errors
/// [`Error::Invalid`] before any traffic if the device is not in the bootrom.
/// [`Error::UsbWhile`] naming the address if a read fails. [`Error::Protocol`] if a read
/// comes back the wrong length. Anything [`bootrom::claim`] or [`bootrom::release`]
/// raises.
pub async fn dump_rom<T: LocalUsbTransport, C: Sleeper>(dev: &T, clock: &C) -> Result<Vec<u8>> {
    not_a_bootrom(dev, "dumping the ROM reads it through the bootrom", "the dump")?;

    bootrom::claim(dev).await?;
    let outcome = read_all(dev, clock).await;
    let released = bootrom::release(dev).await;

    let rom = outcome?;
    released?;
    Ok(rom)
}

async fn read_all<T: LocalUsbTransport, C: Sleeper>(dev: &T, clock: &C) -> Result<Vec<u8>> {
    let mut rom = Vec::with_capacity(addr::BOOTROM_LEN);
    while rom.len() < addr::BOOTROM_LEN {
        let offset = rom.len();
        let len = ROM_CHUNK.min(addr::BOOTROM_LEN - offset);
        let at = u32::try_from(offset)
            .ok()
            .and_then(|offset| addr::BOOTROM.get().checked_add(offset))
            .and_then(Kseg1::new)
            .ok_or_else(|| Error::Invalid(format!("the ROM offset {offset:#X} left kseg1")))?;
        let piece = match bootrom::read_memory(dev, clock, at, len).await {
            Ok(piece) => piece,
            Err(Error::Usb(source)) => {
                return Err(Error::UsbWhile {
                    doing: format!("reading the ROM at {at}"),
                    source,
                });
            }
            Err(other) => return Err(Error::Invalid(format!("reading the ROM at {at}: {other}"))),
        };
        if piece.len() != len {
            return Err(Error::Protocol(format!(
                "reading the ROM at {at} returned {} bytes, not {len}",
                piece.len()
            )));
        }
        rom.extend_from_slice(&piece);
    }
    Ok(rom)
}

/// The two digests printed beside a dump, as lowercase hex.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RomDigests {
    /// MD5, 32 hex digits.
    pub md5: String,
    /// SHA-256, 64 hex digits.
    pub sha256: String,
}

/// MD5 and SHA-256 of `bytes`.
#[must_use]
pub fn rom_digests(bytes: &[u8]) -> RomDigests {
    RomDigests {
        md5: hex(&Md5::digest(bytes)),
        sha256: hex(&Sha256::digest(bytes)),
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut out, byte| {
            let _ = write!(out, "{byte:02x}");
            out
        })
}

#[cfg(test)]
mod tests {
    use tdfu_usb::mock::{Call, MockTransport, Reply, block_on};
    use tdfu_usb::{
        ControlOut, ControlType, DeviceDescriptors, InterfaceSpec, Pipe, Recipient, UsbError, UsbErrorKind, endpoint,
        pid, vid,
    };

    use super::{ROM_CHUNK, dump_rom, rom_digests};
    use crate::addr;
    use crate::bootrom::request;
    use crate::clock::RecordingClock;
    use crate::error::Error;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    /// Synthetic bytes: the repository carries no ROM content.
    fn pattern() -> Vec<u8> {
        (0..addr::BOOTROM_LEN)
            .map(|index| u8::try_from((index * 7 + index / 251) % 256).unwrap_or_default())
            .collect()
    }

    fn bootrom_descriptors() -> DeviceDescriptors {
        DeviceDescriptors::new(vid::INGENIC, pid::BOOTROM).with_product_string("\u{c3}\t USB Boot Device")
    }

    fn interface() -> InterfaceSpec {
        InterfaceSpec::with_bulk(0, endpoint::BOOTROM_IN, endpoint::BOOTROM_OUT)
    }

    fn vendor_out(request: u8, value: u32) -> Call {
        Call::control_out(ControlOut {
            control_type: ControlType::Vendor,
            recipient: Recipient::Device,
            request,
            value: u16::try_from(value >> 16).unwrap_or_default(),
            index: u16::try_from(value & 0xFFFF).unwrap_or_default(),
            data: &[],
        })
    }

    fn scripted(rom: &[u8]) -> MockTransport {
        let mut mock = MockTransport::new(bootrom_descriptors())
            .configured(1)
            .expecting(Call::ClaimInterface(interface()), Reply::Done);
        for (index, piece) in rom.chunks(ROM_CHUNK).enumerate() {
            let at = addr::BOOTROM.get() + u32::try_from(index * ROM_CHUNK).unwrap_or_default();
            mock = mock
                .expecting(vendor_out(request::SET_DATA_ADDR, at), Reply::Done)
                .expecting(
                    vendor_out(request::SET_DATA_LEN, u32::try_from(piece.len()).unwrap_or_default()),
                    Reply::Done,
                )
                .expecting(Call::BulkIn { len: piece.len() }, Reply::Data(piece.to_vec()));
        }
        mock.expecting(Call::ReleaseInterface(0), Reply::Done)
    }

    #[test]
    fn op_dump_rom_reads_the_whole_rom_from_the_kseg1_alias() -> TestResult {
        let rom = pattern();
        let mock = scripted(&rom);
        let clock = RecordingClock::new();
        assert_eq!(block_on(dump_rom(&mock, &clock))?, rom);
        mock.verify()?;
        Ok(())
    }

    /// Nothing is uploaded or run, and no address outside the ROM is set.
    #[test]
    fn op_dump_rom_no_execution() -> TestResult {
        let mock = scripted(&pattern());
        let clock = RecordingClock::new();
        block_on(dump_rom(&mock, &clock))?;
        for recorded in mock.calls() {
            if let Call::ControlOut {
                request, value, index, ..
            } = recorded.call
            {
                assert_ne!(request, request::PROG_STAGE1);
                assert_ne!(request, request::PROG_STAGE2);
                assert_ne!(request, request::FLUSH_CACHE);
                if request == request::SET_DATA_ADDR {
                    let at = (u32::from(value) << 16) | u32::from(index);
                    assert!(addr::is_kseg1(at), "{at:#X} is not kseg1");
                    assert!((addr::BOOTROM.get()..addr::BOOTROM.get() + 0x8000).contains(&at));
                }
            }
            assert!(!matches!(recorded.call, Call::BulkOut { .. }));
        }
        Ok(())
    }

    #[test]
    fn op_dump_rom_releases_after_a_failed_read() -> TestResult {
        let failure = UsbError::new(UsbErrorKind::Timeout, Pipe::Bulk(endpoint::BOOTROM_IN));
        let mock = MockTransport::new(bootrom_descriptors())
            .configured(1)
            .expecting(Call::ClaimInterface(interface()), Reply::Done)
            .expecting(vendor_out(request::SET_DATA_ADDR, addr::BOOTROM.get()), Reply::Done)
            .expecting(vendor_out(request::SET_DATA_LEN, 0x2000), Reply::Done)
            .expecting(Call::BulkIn { len: ROM_CHUNK }, Reply::Fail(failure))
            .expecting(Call::ReleaseInterface(0), Reply::Done);
        let clock = RecordingClock::new();
        let error = block_on(dump_rom(&mock, &clock))
            .err()
            .ok_or("a dead device produced a ROM")?;
        assert!(error.to_string().contains("0xBFC00000"), "{error}");
        mock.verify()?;
        Ok(())
    }

    #[test]
    fn op_dump_rom_refuses_a_device_that_is_not_in_the_bootrom() -> TestResult {
        let gadget = DeviceDescriptors::new(vid::INGENIC, pid::BOOTROM)
            .with_product_string("USB download gadget")
            .with_config_descriptor(Vec::new());
        let mock = MockTransport::new(gadget);
        let clock = RecordingClock::new();
        let Err(Error::Invalid(message)) = block_on(dump_rom(&mock, &clock)) else {
            return Err("the dump must refuse a DFU gadget".into());
        };
        assert!(message.contains("gadget") && message.contains("bootrom"), "{message}");
        mock.verify()?;
        Ok(())
    }

    #[test]
    fn digests_of_known_inputs() {
        let empty = rom_digests(b"");
        assert_eq!(empty.md5, "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(
            empty.sha256,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }
}
