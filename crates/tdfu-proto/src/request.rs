//! The eight commands' payloads.

use crate::error::ProtoError;
use crate::frame::Command;
use crate::variant::WireVariant;

/// A custom loader pair streamed with a `BOOTSTRAP`, instead of naming a variant.
///
/// A named struct rather than a bare `(Vec<u8>, Vec<u8>)`: which half is which
/// matters, and sending U-Boot where the SPL belongs bricks nothing but wastes a bench
/// slot working out why. The wire layout is unchanged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Blobs {
    /// The stage-1 image.
    pub spl: Vec<u8>,
    /// The U-Boot image.
    pub uboot: Vec<u8>,
}

/// One request's payload, decoded.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Request {
    /// No payload.
    Discover,
    /// Ask for the daemon's protocol narration on this connection. Header-only.
    Debug,
    /// Ask what the daemon is. Header-only.
    Info,
    /// [`Request::Discover`] with the USB port path of every device. No payload.
    DiscoverPorts,
    /// Bring the device at `index` up as a gadget.
    Bootstrap {
        /// Device index from the last `DISCOVER`.
        index: u8,
        /// The variant name, or empty to auto-detect.
        variant: Vec<u8>,
        /// Custom loaders, which skip detection *and* the firmware-dir lookup
        /// entirely.
        blobs: Option<Blobs>,
    },
    /// Write `image` to `alt`.
    Write {
        /// Device index.
        index: u8,
        /// The variant name, or empty to auto-detect.
        variant: Vec<u8>,
        /// The alt name.
        alt: Vec<u8>,
        /// The image.
        image: Vec<u8>,
        /// CRC-32 over `image` only.
        crc32: u32,
        /// Verify after writing. `None` is *absent*, which the C collapses with
        /// *present and zero*. Keeping them apart is strictly better, so it is kept.
        verify: Option<bool>,
        /// Erase the whole flash first, once the daemon holds the whole image, has
        /// checked it and has the device and the alt in hand. The point of one command
        /// for both: a daemon that sees the erase alone cannot know the write behind it
        /// will be refused.
        erase_first: bool,
    },
    /// Read from `alt`. The response may exceed the payload cap and is streamed
    /// instead.
    Read {
        /// Device index.
        index: u8,
        /// The variant name, or empty to auto-detect.
        variant: Vec<u8>,
        /// The alt name, or `None` for the default.
        alt: Option<Vec<u8>>,
    },
    /// Read `length` bytes of `alt` from `offset`; a `length` of 0 means to the end.
    ReadRange {
        /// Device index.
        index: u8,
        /// The variant name, or empty to auto-detect.
        variant: Vec<u8>,
        /// The alt name.
        alt: Vec<u8>,
        /// First byte wanted.
        offset: u64,
        /// How many bytes, or 0 for everything from `offset`.
        length: u64,
    },
    /// No payload.
    Status,
    /// No payload.
    Cancel,
    /// Read the eFuse window of the device at `index`.
    Diag {
        /// Device index. An empty payload means 0.
        index: u8,
    },
    /// Read the mask ROM of the bootrom device at `index`.
    DumpRom {
        /// Device index. An empty payload means 0.
        index: u8,
    },
    /// Reboot the device at `index`.
    Reboot {
        /// Device index. An empty payload means 0.
        index: u8,
    },
}

impl Request {
    /// Which command this is.
    #[must_use]
    pub const fn command(&self) -> Command {
        match self {
            Self::Discover => Command::Discover,
            Self::Debug => Command::Debug,
            Self::Info => Command::Info,
            Self::DiscoverPorts => Command::DiscoverPorts,
            Self::Bootstrap { .. } => Command::Bootstrap,
            Self::Write { .. } => Command::Write,
            Self::Read { .. } => Command::Read,
            Self::ReadRange { .. } => Command::ReadRange,
            Self::Status => Command::Status,
            Self::Cancel => Command::Cancel,
            Self::Diag { .. } => Command::Diag,
            Self::DumpRom { .. } => Command::DumpRom,
            Self::Reboot { .. } => Command::Reboot,
        }
    }

    /// The payload only — the header is [`RequestHeader`](crate::RequestHeader)'s job.
    ///
    /// **Fallible, and that is the point.** An earlier `encode` returned a `Vec<u8>`
    /// and could not fail, so a field longer than its length prefix was silently
    /// truncated: a 300-byte `--alt` went out as a *different, valid* 255-byte alt and
    /// the write that followed was reported as success: a flash to the wrong
    /// partition. Every prefix here is checked before it is written,
    /// and the caller is told which field and by how much
    /// ([`ProtoError::FieldTooLong`]). Nothing is ever shortened to fit.
    ///
    /// # Errors
    /// [`ProtoError::FieldTooLong`] if `variant`, `alt`, `image`, `spl` or `uboot` is
    /// longer than the prefix that must describe it (255 bytes for the `u8`-prefixed
    /// fields, `u32::MAX` for the rest); [`ProtoError::EmptyBlob`] if a `BOOTSTRAP`
    /// override carries an empty half, which is an error.
    pub fn encode(&self) -> Result<Vec<u8>, ProtoError> {
        let mut out = Vec::new();
        match self {
            Self::Discover | Self::DiscoverPorts | Self::Status | Self::Cancel | Self::Debug | Self::Info => {}
            Self::Bootstrap { index, variant, blobs } => {
                out.push(*index);
                push_u8_prefixed(&mut out, "variant", variant)?;
                if let Some(Blobs { spl, uboot }) = blobs {
                    push_blob(&mut out, "spl", spl)?;
                    push_blob(&mut out, "uboot", uboot)?;
                }
            }
            Self::Write {
                index,
                variant,
                alt,
                image,
                crc32,
                verify,
                erase_first,
            } => {
                out.push(*index);
                push_u8_prefixed(&mut out, "variant", variant)?;
                push_u8_prefixed(&mut out, "alt", alt)?;
                push_u32_prefixed(&mut out, "image", image)?;
                out.extend_from_slice(&crc32.to_be_bytes());
                if verify.is_some() || *erase_first {
                    out.push(write_flags(*verify, *erase_first));
                }
            }
            Self::Read { index, variant, alt } => {
                out.push(*index);
                push_u8_prefixed(&mut out, "variant", variant)?;
                if let Some(alt) = alt {
                    push_u8_prefixed(&mut out, "alt", alt)?;
                }
            }
            Self::ReadRange {
                index,
                variant,
                alt,
                offset,
                length,
            } => {
                out.push(*index);
                push_u8_prefixed(&mut out, "variant", variant)?;
                push_u8_prefixed(&mut out, "alt", alt)?;
                out.extend_from_slice(&offset.to_be_bytes());
                out.extend_from_slice(&length.to_be_bytes());
            }
            Self::Diag { index } | Self::DumpRom { index } | Self::Reboot { index } => out.push(*index),
        }
        Ok(out)
    }

    /// Decode a payload for `command`.
    ///
    /// Accepts every shape the wire allows: an optional alt on `READ` (the web client
    /// omits it, `web/src/remote.js:219`), an optional verify byte on `WRITE`
    /// (`dfu-remote/main.c:492`), an empty `DIAG`/`REBOOT` payload meaning index 0
    /// (`:744`, `:765`).
    ///
    /// It is stricter than the C in one way: bytes left over after a command's layout
    /// are an error, where the C stops reading and ignores them. Nothing sends them
    /// today, and a frame nobody meant to send is worth hearing about — a payload that
    /// parses *and* has a tail is the shape a length mistake takes.
    ///
    /// # Errors
    /// [`ProtoError::Malformed`], carrying the same wording the C daemon answers with
    /// for that mistake (`dfu-remote/main.c:359` … `:627`).
    pub fn decode(command: Command, payload: &[u8]) -> Result<Self, ProtoError> {
        let mut reader = Reader::new(payload);
        let request = match command {
            Command::Discover => Self::Discover,
            Command::Debug => Self::Debug,
            Command::Info => Self::Info,
            Command::DiscoverPorts => Self::DiscoverPorts,
            Command::Status => Self::Status,
            Command::Cancel => Self::Cancel,
            Command::Bootstrap => {
                let (index, variant) = reader.index_and_variant()?;
                let blobs = if reader.is_empty() {
                    None
                } else {
                    Some(Blobs {
                        spl: reader.blob("bad SPL override length", "bad SPL override")?,
                        uboot: reader.blob("bad U-Boot override length", "bad U-Boot override")?,
                    })
                };
                Self::Bootstrap { index, variant, blobs }
            }
            Command::Write => {
                let (index, variant) = reader.index_and_variant()?;
                if reader.is_empty() {
                    return Err(ProtoError::Malformed("missing alt field"));
                }
                let alt = reader.length_prefixed("bad alt length")?;
                let image_len = reader.be32("missing firmware length")?;
                let image = reader.take_u32(image_len, "firmware data truncated")?;
                // The C tests the image and the CRC together (`dfu-remote/main.c:485`), so a
                // payload that stops between them is "firmware data truncated" too.
                let crc32 = reader.be32("firmware data truncated")?;
                let (verify, erase_first) = if reader.is_empty() {
                    (None, false)
                } else {
                    split_write_flags(reader.byte()?)?
                };
                Self::Write {
                    index,
                    variant,
                    alt,
                    image,
                    crc32,
                    verify,
                    erase_first,
                }
            }
            Command::Read => {
                let (index, variant) = reader.index_and_variant()?;
                let alt = if reader.is_empty() {
                    None
                } else {
                    Some(reader.length_prefixed("bad alt length")?)
                };
                Self::Read { index, variant, alt }
            }
            Command::ReadRange => {
                let (index, variant) = reader.index_and_variant()?;
                let alt = reader.length_prefixed("bad alt length")?;
                let offset = reader.be64("missing read offset")?;
                let length = reader.be64("missing read length")?;
                Self::ReadRange {
                    index,
                    variant,
                    alt,
                    offset,
                    length,
                }
            }
            Command::Diag => Self::Diag {
                index: reader.optional_index(),
            },
            Command::DumpRom => Self::DumpRom {
                index: reader.optional_index(),
            },
            Command::Reboot => Self::Reboot {
                index: reader.optional_index(),
            },
        };
        reader.finish()?;
        Ok(request)
    }

    /// Is this `WRITE` the whole-chip erase?
    ///
    /// The remote protocol has no erase command: the wipe token written to the loader's
    /// `erase` alt *is* the erase, and the daemon routes it to the grace-and-blank-check
    /// path instead of a generic download (`dfu-remote/main.c:505`).
    ///
    /// **Both halves are compared whole.** The C copies the alt into a 32-byte buffer
    /// and `strcmp`s it, so `alt = "erase\0junk"` wipes the chip too; reproducing that
    /// *widens* the set of payloads that erase a flash, so it is not reproduced.
    /// Here `"erase\0junk"`, `"erase "` and `"eras"` are all
    /// ordinary writes — pinned by `rpc_write_erase_token`.
    #[must_use]
    pub fn is_erase(&self) -> bool {
        matches!(self, Self::Write { alt, image, .. }
            if alt.as_slice() == ERASE_ALT && image.as_slice() == ERASE_TOKEN)
    }
}

/// `WRITE` flags bit 0: verify after writing.
pub const WRITE_VERIFY: u8 = 1;
/// `WRITE` flags bit 1: erase the whole flash first.
pub const WRITE_ERASE_FIRST: u8 = 2;

/// The trailing flags byte of a `WRITE`.
#[must_use]
pub const fn write_flags(verify: Option<bool>, erase_first: bool) -> u8 {
    let mut flags = 0;
    if matches!(verify, Some(true)) {
        flags |= WRITE_VERIFY;
    }
    if erase_first {
        flags |= WRITE_ERASE_FIRST;
    }
    flags
}

/// Read a `WRITE` flags byte: `(verify, erase_first)`. The byte is always present when
/// this is called, so verify is `Some`. A bit this version does not define is refused:
/// a flag that is silently ignored is how an erase gets skipped.
///
/// # Errors
/// [`ProtoError::Malformed`] for an undefined bit.
pub const fn split_write_flags(flags: u8) -> Result<(Option<bool>, bool), ProtoError> {
    if flags & !(WRITE_VERIFY | WRITE_ERASE_FIRST) != 0 {
        return Err(ProtoError::Malformed("unknown write flags"));
    }
    Ok((Some(flags & WRITE_VERIFY != 0), flags & WRITE_ERASE_FIRST != 0))
}

/// The alt name the whole-chip erase is addressed to (`dfu.h:73`).
pub const ERASE_ALT: &[u8] = b"erase";

/// The 17-byte payload that means "wipe it" (`dfu.h:74`).
pub const ERASE_TOKEN: &[u8] = b"XBURST-FLASH-WIPE";

/// The most a one-byte length prefix can describe.
const U8_PREFIX_MAX: usize = u8::MAX as usize;

/// The most a four-byte length prefix can describe.
const U32_PREFIX_MAX: usize = u32::MAX as usize;

fn push_u8_prefixed(out: &mut Vec<u8>, field: &'static str, data: &[u8]) -> Result<(), ProtoError> {
    let len = u8::try_from(data.len()).map_err(|_| ProtoError::FieldTooLong {
        field,
        len: data.len(),
        max: U8_PREFIX_MAX,
    })?;
    out.push(len);
    out.extend_from_slice(data);
    Ok(())
}

fn push_u32_prefixed(out: &mut Vec<u8>, field: &'static str, data: &[u8]) -> Result<(), ProtoError> {
    let len = u32::try_from(data.len()).map_err(|_| ProtoError::FieldTooLong {
        field,
        len: data.len(),
        max: U32_PREFIX_MAX,
    })?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(data);
    Ok(())
}

/// A `BOOTSTRAP` override half: `u32`-prefixed, and never empty.
fn push_blob(out: &mut Vec<u8>, field: &'static str, data: &[u8]) -> Result<(), ProtoError> {
    if data.is_empty() {
        return Err(ProtoError::EmptyBlob { field });
    }
    push_u32_prefixed(out, field, data)
}

/// A payload cursor that cannot run off the end.
struct Reader<'a> {
    bytes: &'a [u8],
}

impl<'a> Reader<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes }
    }

    const fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    fn byte(&mut self) -> Result<u8, ProtoError> {
        let (&first, rest) = self.bytes.split_first().ok_or(ProtoError::Truncated)?;
        self.bytes = rest;
        Ok(first)
    }

    fn take(&mut self, len: usize, message: &'static str) -> Result<Vec<u8>, ProtoError> {
        if self.bytes.len() < len {
            return Err(ProtoError::Malformed(message));
        }
        let (head, rest) = self.bytes.split_at(len);
        self.bytes = rest;
        Ok(head.to_vec())
    }

    /// `take`, for a length that came off the wire as a `u32`. The conversion can only
    /// fail on a 16-bit target, which this workspace does not build for; saying so with
    /// `try_from` is cheaper than a comment claiming it.
    fn take_u32(&mut self, len: u32, message: &'static str) -> Result<Vec<u8>, ProtoError> {
        let len = usize::try_from(len).map_err(|_| ProtoError::Malformed(message))?;
        self.take(len, message)
    }

    fn be32(&mut self, message: &'static str) -> Result<u32, ProtoError> {
        if self.bytes.len() < 4 {
            return Err(ProtoError::Malformed(message));
        }
        let (head, rest) = self.bytes.split_at(4);
        self.bytes = rest;
        let mut word = [0_u8; 4];
        word.copy_from_slice(head);
        Ok(u32::from_be_bytes(word))
    }

    fn be64(&mut self, message: &'static str) -> Result<u64, ProtoError> {
        if self.bytes.len() < 8 {
            return Err(ProtoError::Malformed(message));
        }
        let (head, rest) = self.bytes.split_at(8);
        self.bytes = rest;
        let mut word = [0_u8; 8];
        word.copy_from_slice(head);
        Ok(u64::from_be_bytes(word))
    }

    /// `[len u8][bytes]`, the shape every string field on this wire has.
    fn length_prefixed(&mut self, message: &'static str) -> Result<Vec<u8>, ProtoError> {
        let len = self.byte().map_err(|_| ProtoError::Malformed(message))?;
        self.take(usize::from(len), message)
    }

    /// `[idx][vlen][variant]`, the first two fields of BOOTSTRAP, WRITE and READ. All
    /// three refuse a payload shorter than two bytes with the same wording
    /// (`dfu-remote/main.c:359`, `:453`, `:606`).
    fn index_and_variant(&mut self) -> Result<(u8, Vec<u8>), ProtoError> {
        if self.bytes.len() < 2 {
            return Err(ProtoError::Malformed("payload too short"));
        }
        let index = self.byte()?;
        let variant = self.length_prefixed("bad variant length")?;
        Ok((index, variant))
    }

    /// `[len u32][bytes]` with a length of zero refused: both halves or neither.
    fn blob(&mut self, length_message: &'static str, data_message: &'static str) -> Result<Vec<u8>, ProtoError> {
        let len = self.be32(length_message)?;
        if len == 0 {
            return Err(ProtoError::Malformed(data_message));
        }
        self.take_u32(len, data_message)
    }

    /// `DIAG`/`REBOOT`: one index byte, or nothing, which means device 0
    /// (`dfu-remote/main.c:744`, `:765`).
    fn optional_index(&mut self) -> u8 {
        self.byte().unwrap_or(0)
    }

    /// Nothing may be left over.
    fn finish(self) -> Result<(), ProtoError> {
        if self.bytes.is_empty() {
            Ok(())
        } else {
            Err(ProtoError::Malformed("trailing bytes"))
        }
    }
}

/// One entry of a `DISCOVER` reply: 8 bytes — bus, addr, vendor BE, product BE, stage,
/// variant ordinal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceEntry {
    /// Bus number.
    pub bus: u8,
    /// Device address.
    pub address: u8,
    /// `idVendor`.
    pub vendor: u16,
    /// `idProduct`.
    pub product: u16,
    /// 0 bootrom, 1 firmware, 2 gadget.
    pub stage: u8,
    /// The variant ordinal, or [`WireVariant::UNKNOWN`] when it is not known.
    ///
    /// **Not ordinal 6.** The C pre-seeds an unknown gadget's variant with `t31x`, so
    /// every client renders a guess as a fact and the CLI will send that name back as a
    /// `--cpu` value. `0xFF` is outside the frozen table, so every client renders
    /// `unknown` instead.
    pub variant: WireVariant,
}

impl DeviceEntry {
    /// Bytes per entry, fixed (`protocol.h:69-76`).
    pub const LEN: usize = 8;

    /// The eight bytes, big-endian where the field is wider than one.
    #[must_use]
    pub fn encode(&self) -> [u8; Self::LEN] {
        let mut out = [0_u8; Self::LEN];
        out[0] = self.bus;
        out[1] = self.address;
        out[2..4].copy_from_slice(&self.vendor.to_be_bytes());
        out[4..6].copy_from_slice(&self.product.to_be_bytes());
        out[6] = self.stage;
        out[7] = self.variant.0;
        out
    }

    /// One entry, from exactly [`LEN`](DeviceEntry::LEN) bytes.
    ///
    /// # Errors
    /// [`ProtoError::Truncated`] for anything shorter, [`ProtoError::Malformed`] for
    /// anything longer — a caller holding a whole `DISCOVER` payload wants
    /// [`decode_list`](DeviceEntry::decode_list).
    pub fn decode(bytes: &[u8]) -> Result<Self, ProtoError> {
        if bytes.len() < Self::LEN {
            return Err(ProtoError::Truncated);
        }
        if bytes.len() > Self::LEN {
            return Err(ProtoError::Malformed("trailing bytes"));
        }
        let mut vendor = [0_u8; 2];
        vendor.copy_from_slice(&bytes[2..4]);
        let mut product = [0_u8; 2];
        product.copy_from_slice(&bytes[4..6]);
        Ok(Self {
            bus: bytes[0],
            address: bytes[1],
            vendor: u16::from_be_bytes(vendor),
            product: u16::from_be_bytes(product),
            stage: bytes[6],
            variant: WireVariant(bytes[7]),
        })
    }

    /// A whole `DISCOVER` OK payload: N entries, and **nothing else**.
    ///
    /// The obvious `chunks_exact(8)` drops a short tail without a word, which is the
    /// same silent-truncation shape that made an earlier `encode` dangerous. A
    /// payload whose length is not a multiple of the entry size is a length mistake, and
    /// a client that has just been told which devices exist should hear about it. (The
    /// shipped web client loops `off + 8 <= length` and ignores the remainder,
    /// `web/src/remote.js:166`.)
    ///
    /// # Errors
    /// [`ProtoError::Malformed`] if the payload does not divide into whole entries.
    pub fn decode_list(payload: &[u8]) -> Result<Vec<Self>, ProtoError> {
        if !payload.len().is_multiple_of(Self::LEN) {
            return Err(ProtoError::Malformed("partial device entry"));
        }
        payload.chunks(Self::LEN).map(Self::decode).collect()
    }
}

/// One entry of a `DISCOVER_PORTS` reply: a [`DeviceEntry`] and where the device is
/// plugged in.
///
/// Wire form: the 8 entry bytes, then `[n u8][port u8 x n]`. The port path is the
/// chain of hub port numbers from the root hub, which is what Linux spells
/// `bus-p1.p2.p3` (the bus number is the entry's own). It is the one identifier that
/// survives a bootrom to gadget re-enumeration, so a client that names a device by it
/// keeps naming the same board. An empty path means the platform could not read it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortEntry {
    /// The device, as `DISCOVER` reports it.
    pub entry: DeviceEntry,
    /// Hub port numbers from the root hub down.
    pub port: Vec<u8>,
}

impl PortEntry {
    /// The entry's wire bytes.
    ///
    /// # Errors
    /// [`ProtoError::FieldTooLong`] for a path longer than 255 ports (a USB tree is at
    /// most seven tiers deep, so this is a malformed device and not a real one).
    pub fn encode(&self) -> Result<Vec<u8>, ProtoError> {
        let mut out = self.entry.encode().to_vec();
        push_u8_prefixed(&mut out, "port", &self.port)?;
        Ok(out)
    }

    /// A whole `DISCOVER_PORTS` OK payload: N entries and nothing else.
    ///
    /// # Errors
    /// [`ProtoError::Malformed`] when an entry is cut short or bytes trail the last one.
    pub fn decode_list(payload: &[u8]) -> Result<Vec<Self>, ProtoError> {
        let mut reader = Reader::new(payload);
        let mut entries = Vec::new();
        while !reader.is_empty() {
            let head = reader.take(DeviceEntry::LEN, "partial device entry")?;
            let entry = DeviceEntry::decode(&head)?;
            let port = reader.length_prefixed("partial port path")?;
            entries.push(Self { entry, port });
        }
        Ok(entries)
    }
}

#[cfg(test)]
mod port_entry_tests {
    use super::{DeviceEntry, PortEntry};
    use crate::{Command, ProtoError, Request, WireVariant};

    fn entry(address: u8) -> DeviceEntry {
        DeviceEntry {
            bus: 2,
            address,
            vendor: 0xA108,
            product: 0xC309,
            stage: 0,
            variant: WireVariant::UNKNOWN,
        }
    }

    #[test]
    fn a_list_round_trips_with_its_ports() -> Result<(), ProtoError> {
        let rows = vec![
            PortEntry {
                entry: entry(7),
                port: vec![1, 2, 1, 4],
            },
            PortEntry {
                entry: entry(9),
                port: Vec::new(),
            },
        ];
        let mut payload = Vec::new();
        for row in &rows {
            payload.extend(row.encode()?);
        }
        assert_eq!(payload.len(), 8 + 1 + 4 + 8 + 1);
        assert_eq!(&payload[8..13], &[4, 1, 2, 1, 4]);
        assert_eq!(PortEntry::decode_list(&payload)?, rows);
        assert_eq!(PortEntry::decode_list(&[])?, Vec::new());
        Ok(())
    }

    #[test]
    fn a_cut_short_list_is_refused() -> Result<(), ProtoError> {
        let whole = PortEntry {
            entry: entry(7),
            port: vec![1, 2],
        }
        .encode()?;
        for len in 1..whole.len() {
            assert!(
                PortEntry::decode_list(&whole[..len]).is_err(),
                "{len} bytes must not parse"
            );
        }
        Ok(())
    }

    #[test]
    fn the_command_is_header_only_and_byte_11() -> Result<(), ProtoError> {
        assert_eq!(Command::DiscoverPorts.wire_byte(), 11);
        assert_eq!(Request::DiscoverPorts.encode()?, Vec::<u8>::new());
        assert_eq!(Request::decode(Command::DiscoverPorts, &[])?, Request::DiscoverPorts);
        assert!(Request::decode(Command::DiscoverPorts, &[0]).is_err());
        Ok(())
    }

    #[test]
    fn dump_rom_is_byte_12_with_an_optional_index() -> Result<(), ProtoError> {
        assert_eq!(Command::DumpRom.wire_byte(), 12);
        assert_eq!(Command::from_wire_byte(12)?, Command::DumpRom);
        assert_eq!(Command::from_wire_byte(14), Err(ProtoError::UnknownCommand));
        assert_eq!(Request::DumpRom { index: 3 }.encode()?, vec![3]);
        assert_eq!(Request::decode(Command::DumpRom, &[])?, Request::DumpRom { index: 0 });
        assert_eq!(Request::decode(Command::DumpRom, &[3])?, Request::DumpRom { index: 3 });
        assert!(Request::decode(Command::DumpRom, &[3, 4]).is_err());
        Ok(())
    }

    #[test]
    fn read_range_round_trips_and_is_command_13() -> Result<(), ProtoError> {
        let request = Request::ReadRange {
            index: 2,
            variant: Vec::new(),
            alt: b"flash".to_vec(),
            offset: 0x0123_4567_89AB,
            length: 4096,
        };
        let payload = request.encode()?;
        assert_eq!(Command::ReadRange.wire_byte(), 13);
        assert_eq!(Command::from_wire_byte(13)?, Command::ReadRange);
        assert_eq!(Request::decode(Command::ReadRange, &payload)?, request);
        assert_eq!(payload.len(), 1 + 1 + 1 + 5 + 8 + 8);
        let mut short = payload.clone();
        short.pop();
        assert!(Request::decode(Command::ReadRange, &short).is_err());
        let mut long = payload;
        long.push(0);
        assert!(Request::decode(Command::ReadRange, &long).is_err());
        Ok(())
    }
}
