//! The argument surface, as a `clap` derive type.
//!
//! Parsing is a **pure function**: [`Cli`] comes out of `argv`, [`Cli::into_plan`]
//! turns it into a [`Plan`], and neither touches a bus, a file or a process. Every test
//! in this module runs with no USB and no `main`.
//!
//! # Spellings are the C's
//!
//! Functional parity means every flag a user could type at the
//! shipped tool still works here, with the same spelling. The whole surface is below,
//! read off `cli/main.c:87-186` — the `strcmp` chain *is* the C's parser, so it is the
//! authority on what exists:
//!
//! | C | here |
//! |---|---|
//! | `-h`/`--help`, `-d`/`--debug`, `-l`/`--list` | same |
//! | `-i`/`--index <num>` | same, bounded (see [`parse_index`]) |
//! | `-b`/`--bootstrap` | same |
//! | `-r`/`--read <file>`, `-w`/`--write <file>` | same |
//! | (none) | `--dump-rom <file>`: save the bootrom's mask ROM |
//! | `--diag`, `--verify`, `--erase`, `--reboot`, `--wait` | same |
//! | `--cpu <variant>` | same, resolved at parse time (see [`parse_cpu`]) |
//! | `--spl <file>`, `--uboot <file>`, `--firmware-dir <dir>` | same |
//! | `--alt <name\|num>` | same, bounded (see [`parse_alt`]) |
//! | `--host <addr>`, `--port <port>`, `--token <secret>` | same; `--port` also takes a USB path |
//! | (none) | `--usb-port <path>`: select by USB port, not list position |
//!
//! Two entries in that table are easy to get wrong, and both were checked against the C
//! rather than assumed:
//!
//! * **The long spelling of `-i` is `--index`, not `--device`** (`cli/main.c:168`).
//!   `--device` is accepted by nothing in the C tree.
//! * **`--firmware-dir` exists** (`cli/main.c:123`) and is the only way to point the
//!   loader lookup at a firmware tree that is not beside the binary.
//!
//! One flag here is **not** the C's: [`Cli::size`]. See the comment beside it.
//!
//! # Repetition is legal, and that is deliberate
//!
//! `thingino-dfu -l -l` must work. Wrapper scripts build argument lists by appending,
//! and an earlier implementation broke them by refusing a repeated flag. The C is
//! last-wins by construction, its parser being a `for` loop of
//! `strcmp`s that assigns on every match (`cli/main.c:87-186`), and `overrides_with`
//! (for the switches) plus [`ArgAction::Set`] (for the value flags) is how `clap` spells
//! the same thing. Pinned by
//! [`fe_cli_repeated_flags_are_last_wins`](tests::fe_cli_repeated_flags_are_last_wins).

use std::path::PathBuf;

use clap::{ArgAction, Parser};
use tdfu_core::model::{AltSel, MAX_ALTS, Variant};

use crate::plan::{Action, BootstrapTrigger, Images, Plan, PlanError, Remote, Target};
use crate::usbport::UsbPort;

/// The default remote port, from the one place that defines it.
///
/// `tdfu_proto::DEFAULT_PORT` is 5050, which is the C's `TDFU_DEFAULT_PORT`
/// (`protocol.h`) and what `cli/main.c:337` falls back to. Importing it rather than
/// writing `5050` here is what stops the client and the wire disagreeing.
const DEFAULT_PORT: u16 = tdfu_proto::DEFAULT_PORT;

/// `thingino-dfu` — flash Ingenic XBurst devices over USB using DFU.
#[derive(Debug, Clone, Parser)]
#[command(
    name = "thingino-dfu",
    version,
    // `-V`/`--version` on stdout, alongside the banner's version on stderr: a script
    // that wants the version should not have to parse stderr, and the C offers no
    // spelling of its own to conflict with (`cli/main.c:87-186`).
    disable_version_flag = false,
    about = "Flash Ingenic XBurst devices over USB using DFU",
    long_about = "Flash Ingenic XBurst devices over USB using DFU.\n\n\
                  Operations run in a fixed order whatever order they are typed in: \
                  bootstrap, erase, write, verify, read, reboot."
)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "the bools ARE the surface: -l -b --verify --erase --reboot --diag --wait -d are eight \
              independent switches the C accepts (`cli/main.c:87-186`), and functional parity \
              fixes both their number and their independence. Folding them into \
              state enums would invent combinations the C has no spelling for. The state machine the \
              lint asks for exists — it is `Plan` — and this type is only its argument surface"
)]
pub struct Cli {
    /// List every Ingenic device on the bus.
    #[arg(short = 'l', long = "list", action = ArgAction::SetTrue, overrides_with = "list")]
    pub list: bool,

    /// Bootstrap a bootrom device into U-Boot DFU mode.
    #[arg(short = 'b', long = "bootstrap", action = ArgAction::SetTrue, overrides_with = "bootstrap")]
    pub bootstrap: bool,

    /// Write this image to the device (bootstrapping first if needed).
    #[arg(short = 'w', long = "write", value_name = "FILE", action = ArgAction::Set, overrides_with = "write")]
    pub write: Option<PathBuf>,

    /// Read the device's flash into this file.
    #[arg(short = 'r', long = "read", value_name = "FILE", action = ArgAction::Set, overrides_with = "read")]
    pub read: Option<PathBuf>,

    /// After `-w`, read the flash back and compare.
    #[arg(long = "verify", action = ArgAction::SetTrue, overrides_with = "verify")]
    pub verify: bool,

    /// Erase the whole flash (on its own, or before `-w`).
    #[arg(long = "erase", action = ArgAction::SetTrue, overrides_with = "erase")]
    pub erase: bool,

    /// Reboot the SoC when everything else is done.
    #[arg(long = "reboot", action = ArgAction::SetTrue, overrides_with = "reboot")]
    pub reboot: bool,

    /// Dump eFuse / serial / secure-boot state from a bootrom device (read-only).
    #[arg(long = "diag", action = ArgAction::SetTrue, overrides_with = "diag")]
    pub diag: bool,

    /// Save the bootrom's 32 KiB mask ROM from a bootrom device to FILE (read-only).
    // Hidden on purpose: kept out of --help and the README.
    #[arg(long = "dump-rom", value_name = "FILE", action = ArgAction::Set, overrides_with = "dump_rom", hide = true)]
    pub dump_rom: Option<PathBuf>,

    /// Which device to operate on, as numbered by `-l`.
    #[arg(
        short = 'i',
        long = "index",
        value_name = "NUM",
        value_parser = parse_index,
        // `-i -1` must reach `parse_index` and be told what the range is, rather than
        // being refused by `clap` as an unexpected argument. The C refuses a negative
        // index by name too (`cli/main.c:173-176`).
        allow_negative_numbers = true,
        action = ArgAction::Set,
        overrides_with = "index"
    )]
    pub index: Option<u8>,

    /// Select the device by the USB port it is plugged into, as the Port column of `-l`
    /// shows it (`2-1.2.1.4`), instead of by list position. The position changes as boards
    /// come and go; the port does not, and it is followed through the bootrom to
    /// U-Boot re-enumeration.
    #[arg(
        long = "usb-port",
        value_name = "PATH",
        value_parser = parse_usb_port,
        conflicts_with = "index",
        action = ArgAction::Set,
        overrides_with = "usb_port"
    )]
    pub usb_port: Option<UsbPort>,

    /// DFU alt-setting to target, by name or decimal number.
    #[arg(long = "alt", value_name = "NAME|NUM", value_parser = parse_alt, action = ArgAction::Set, overrides_with = "alt")]
    pub alt: Option<AltSel>,

    /// Force the SoC variant instead of detecting it.
    #[arg(long = "cpu", value_name = "VARIANT", value_parser = parse_cpu, action = ArgAction::Set, overrides_with = "cpu")]
    pub cpu: Option<Variant>,

    /// Custom stage-1 image, in place of the one in the firmware tree.
    #[arg(long = "spl", value_name = "FILE", action = ArgAction::Set, overrides_with = "spl")]
    pub spl: Option<PathBuf>,

    /// Custom U-Boot image, in place of the one in the firmware tree.
    #[arg(long = "uboot", value_name = "FILE", action = ArgAction::Set, overrides_with = "uboot")]
    pub uboot: Option<PathBuf>,

    /// Firmware root holding `dfu/<variant>/` (default: `firmware/` beside the binary).
    #[arg(long = "firmware-dir", value_name = "DIR", action = ArgAction::Set, overrides_with = "firmware_dir")]
    pub firmware_dir: Option<PathBuf>,

    /// Stop a `-r` after this many bytes, instead of reading the whole alt.
    //
    // A `//` comment and not a doc comment: clap prints doc comments as `--help` text,
    // and the rest of this is not the operator's business.
    //
    // The flag is an addition rather than a shared spelling: the older C CLI has no
    // `--size` and always asks the upload for the whole alt. The capability underneath is
    // not new, since the size argument is on the upload itself and `ops::read` carries it
    // as `limit: Option<u64>`, so this adds a way to reach it rather than changing what
    // any existing flag does, and it is what makes a 256 MiB NAND alt samplable without
    // reading the whole chip.
    #[arg(long = "size", value_name = "BYTES", value_parser = parse_size, allow_negative_numbers = true, action = ArgAction::Set, overrides_with = "size")]
    pub size: Option<u64>,

    /// Operate through a `dfu-remote` daemon at this address: a name or an IP, with or
    /// without `:PORT`. An IPv6 address takes a port only in brackets, `[2001:db8::1]:5050`.
    #[arg(
        long = "host",
        value_name = "ADDR",
        value_parser = parse_host,
        action = ArgAction::Set,
        overrides_with = "host"
    )]
    pub host: Option<HostArg>,

    /// Port of the remote daemon (default 5050). A value shaped like a USB port path
    /// (`2-1.2.1.4`) is `--usb-port`'s instead, so `--port 2-1.2.1.4` selects a device.
    //
    // `Option<u16>` rather than a defaulted `u16`, so that "not given" survives to
    // `Cli::remote`: with a default baked in, `self.port != DEFAULT_PORT` was the only
    // test available and it cannot tell `--port 5050` from no `--port` at all, so
    // `thingino-dfu -l --port 5051` was refused while `--port 5050` was accepted and
    // ignored, which is the Type-2 shape that rule exists to prevent. `--token` beside it
    // uses `is_some()` and never had the hole. A `//` comment and not a doc comment:
    // clap prints doc comments as `--help` text, and this is not the operator's business.
    #[arg(
        long = "port",
        value_name = "PORT",
        value_parser = parse_port_or_usb,
        allow_negative_numbers = true,
        action = ArgAction::Set,
        overrides_with = "port"
    )]
    pub port: Option<PortArg>,

    /// Auth token for the remote daemon.
    #[arg(long = "token", value_name = "SECRET", action = ArgAction::Set, overrides_with = "token")]
    pub token: Option<String>,

    /// Wait for an Ingenic device to appear before starting.
    #[arg(long = "wait", action = ArgAction::SetTrue, overrides_with = "wait")]
    pub wait: bool,

    /// Verbose diagnostics on stderr.
    #[arg(short = 'd', long = "debug", action = ArgAction::SetTrue, overrides_with = "debug")]
    pub debug: bool,
}

/// `-i`: a device index that can never wrap.
///
/// The C parses it with `atoi` and refuses negatives (`cli/main.c:168-176`), then its
/// remote path casts the result to `uint8_t`, so `-i 256` silently targets **device
/// 0** and flashes the wrong camera. The wire's `device_idx` is
/// one byte, so 0–255 is the honest range and anything above it is refused by name
/// rather than folded into it.
fn parse_index(raw: &str) -> Result<u8, String> {
    raw.parse::<u8>().map_err(|_| {
        format!(
            "device index must be 0-{}, got `{raw}` (the number `-l` shows)",
            u8::MAX
        )
    })
}

/// `--alt`: a name or a decimal number, both bounded.
///
/// A string of decimal digits is an alt **number**; anything else is a **name**. The C
/// resolves the other way round — `tdfu_dfu_find_alt` matches the name first and only
/// then falls back to `strtol` (`dfu.c:510-525`) — which matters only for a loader that
/// named an alt in digits, and none does (`flash`, `erase`, `reboot`, `sdcard` are the
/// shipped names). The order is stated here rather than left to be discovered.
///
/// Both forms are bounded, which the C's are not:
///
/// * a number must fit the 32 alts the parser accepts, so `--alt 200` is refused instead
///   of being carried to a device that has no such alt;
/// * a name must fit the wire's one-byte length field. `remote_read_firmware` builds its
///   payload in a fixed stack buffer and `memcpy`s the name into it with no bound
///   (`uint8_t payload[3 + 64]` at `cli/remote.c:737`, the unbounded `memcpy` at `:742`),
///   which is a stack smash the bound here avoids. [citation corrected 2026-09-03]
fn parse_alt(raw: &str) -> Result<AltSel, String> {
    if !raw.is_empty() && raw.bytes().all(|byte| byte.is_ascii_digit()) {
        let index: u8 = raw
            .parse()
            .map_err(|_| format!("alt number must be 0-{}, got `{raw}`", MAX_ALTS - 1))?;
        if usize::from(index) >= MAX_ALTS {
            return Err(format!(
                "alt number must be 0-{}, got `{raw}` (parses at most {MAX_ALTS} alts)",
                MAX_ALTS - 1
            ));
        }
        return Ok(AltSel::Index(index));
    }
    if raw.is_empty() {
        return Err("alt name is empty; pass a name or a number, or use -l to list them".to_owned());
    }
    if raw.len() > usize::from(u8::MAX) {
        return Err(format!(
            "alt name is {} bytes; the wire's length field is one byte, so {} is the maximum",
            raw.len(),
            u8::MAX
        ));
    }
    Ok(AltSel::Name(raw.to_owned()))
}

/// `--cpu`: resolved to a [`Variant`] at parse time, so a typo costs nothing.
///
/// Resolution is [`Variant::from_cpu_arg`], which accepts all 35 loader directory names
/// and the C's family aliases (`utils.c`, `dfu.c:1084-1123`). Doing it here rather than
/// at bootstrap time is the point: the C resolves it inside `tdfu_dfu_bootstrap`, after
/// it has opened and **claimed** the device (`dfu.c:1186, 1197`), so an unrecognised
/// spelling costs a claim before it is reported.
fn parse_cpu(raw: &str) -> Result<Variant, String> {
    Variant::from_cpu_arg(raw).ok_or_else(|| {
        let mut known: Vec<&str> = Variant::ALL.iter().map(|variant| variant.loader_dir()).collect();
        known.sort_unstable();
        format!(
            "unknown SoC variant `{raw}`; accepted: {} (bare family names such as t31 and t40 work too)",
            known.join(", ")
        )
    })
}

/// `--size`: a byte cap on `-r`, never zero.
///
/// Zero would mean "read nothing", which is never what was meant; in the C's upload it
/// means the opposite — "no limit" (`dfu.c:797`) — so accepting it here would be the one
/// value guaranteed to be misread. Absent is how "no limit" is spelled.
fn parse_size(raw: &str) -> Result<u64, String> {
    let size: u64 = raw
        .parse()
        .map_err(|_| format!("--size takes a number of bytes, got `{raw}`"))?;
    if size == 0 {
        return Err("--size 0 would read nothing; leave it out to read the whole alt".to_owned());
    }
    Ok(size)
}

/// What `--port` was given: the daemon's TCP port, or a USB port path naming a device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PortArg {
    /// `--port 5051`.
    Tcp(u16),
    /// `--port 2-1.2.1.4`.
    Usb(UsbPort),
}

/// `--port`: a number is the daemon's TCP port; anything shaped like `bus-port.port` is a
/// USB port path.
fn parse_port_or_usb(raw: &str) -> Result<PortArg, String> {
    if UsbPort::looks_like(raw) {
        raw.parse().map(PortArg::Usb)
    } else {
        parse_port(raw).map(PortArg::Tcp)
    }
}

/// `--usb-port`: a path in the shape `-l` prints.
fn parse_usb_port(raw: &str) -> Result<UsbPort, String> {
    raw.parse()
}

/// `--port`: a real port, never zero.
///
/// The C uses `atoi`, so its daemon turned `-p abc` into port 0 and bound an ephemeral
/// port while printing `listening on port 0`, and `-p 70000` silently became 4464.
/// Both are refused here by parsing rather than coercing.
fn parse_port(raw: &str) -> Result<u16, String> {
    let port: u16 = raw
        .parse()
        .map_err(|_| format!("--port takes a number in 1-{}, got `{raw}`", u16::MAX))?;
    if port == 0 {
        return Err("--port 0 asks the OS to choose; name the daemon's port".to_owned());
    }
    Ok(port)
}

/// `--host` split into the host to resolve and the port it named, if it named one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostArg {
    /// A name, an IPv4 address, or an IPv6 address without its brackets.
    pub host: String,
    /// The port after the host, when there was one.
    pub port: Option<u16>,
}

/// `--host`: `NAME`, `NAME:PORT`, `IPV4`, `IPV4:PORT`, a bare IPv6 address, or one in
/// brackets with or without `:PORT`.
///
/// A bare IPv6 address never carries a port, because its last group would be read as
/// one: more than one colon outside brackets is the whole address. Brackets are taken
/// off, since a resolver given `[2001:db8::1]` looks for a host by that name.
fn parse_host(raw: &str) -> Result<HostArg, String> {
    let (host, port) = if let Some(rest) = raw.strip_prefix('[') {
        let (inside, after) = rest
            .split_once(']')
            .ok_or_else(|| format!("--host `{raw}` opens a bracket it never closes"))?;
        let port = if after.is_empty() {
            None
        } else {
            let port = after
                .strip_prefix(':')
                .ok_or_else(|| format!("--host `{raw}` has `{after}` after the address; a port is written `]:PORT`"))?;
            Some(host_port(port, raw)?)
        };
        (inside, port)
    } else {
        match raw.split_once(':') {
            Some((host, port)) if !port.contains(':') => (host, Some(host_port(port, raw)?)),
            _ => (raw, None),
        }
    };
    if host.is_empty() {
        return Err(format!("--host `{raw}` names no host"));
    }
    Ok(HostArg {
        host: host.to_owned(),
        port,
    })
}

/// The port after a `--host`, with the whole argument in the message.
fn host_port(port: &str, raw: &str) -> Result<u16, String> {
    match port.parse::<u16>() {
        Ok(0) => Err(format!(
            "--host `{raw}` names port 0, which asks the OS to choose; name the daemon's port"
        )),
        Ok(port) => Ok(port),
        Err(_) => Err(format!(
            "--host `{raw}` ends in `:{port}`, which is not a port in 1-{}",
            u16::MAX
        )),
    }
}

impl Cli {
    /// Turn the flags into the ordered [`Plan`] the run will follow.
    ///
    /// This is where every combination rule lives, and every one of them either does
    /// something or says why not. **Nothing is accepted and then ignored**, the shape
    /// that let `-l -w fw.bin` print a device list and exit 0 without writing.
    ///
    /// # Errors
    /// [`PlanError`], one variant per rule. See each variant's message.
    pub fn into_plan(self) -> Result<Plan, PlanError> {
        let remote = self.remote()?;
        let actions = self.actions()?;
        let images = self.images()?;

        let usb_port = self.usb_port()?;
        let target = Target {
            index: self.index.unwrap_or(0),
            usb_port,
            alt: self.alt.unwrap_or(AltSel::Default),
            cpu: self.cpu,
            size: self.size,
        };
        Plan::new(actions, target, images, remote, self.wait, self.debug)
    }

    /// The device chosen by USB port, from `--usb-port` or a `--port` that holds a path.
    fn usb_port(&self) -> Result<Option<UsbPort>, PlanError> {
        let from_port = match &self.port {
            Some(PortArg::Usb(path)) => Some(path.clone()),
            _ => None,
        };
        let chosen = match (self.usb_port.clone(), from_port) {
            (Some(one), Some(other)) if one != other => {
                return Err(PlanError::TwoUsbPorts {
                    first: one.to_string(),
                    second: other.to_string(),
                });
            }
            (one, other) => one.or(other),
        };
        if chosen.is_some() && self.index.is_some() {
            return Err(PlanError::PortAndIndex);
        }
        Ok(chosen)
    }

    /// The daemon's TCP port, when `--port` named one.
    const fn tcp_port(&self) -> Option<u16> {
        match self.port {
            Some(PortArg::Tcp(port)) => Some(port),
            _ => None,
        }
    }

    /// `--host`/`--port`/`--token`, and the rule that they go together.
    fn remote(&self) -> Result<Option<Remote>, PlanError> {
        let Some(HostArg { host, port: in_host }) = self.host.clone() else {
            // Silently ignoring a `--port` that cannot do anything is the worst shape a
            // defect can take: an omission leaves nothing to grep for, and the
            // user believes they configured something. The C ignores both
            // (`cli/main.c:341` gates everything on `remote_host`).
            //
            // `is_some()`, not a comparison against the default: `--port 5050` is a
            // `--port` that was given, and refusing it is the whole rule.
            if self.tcp_port().is_some() {
                return Err(PlanError::RemoteOptionWithoutHost { option: "--port" });
            }
            if self.token.is_some() {
                return Err(PlanError::RemoteOptionWithoutHost { option: "--token" });
            }
            return Ok(None);
        };
        // `--firmware-dir` with `--host` is the tree a daemon with no loaders of its own is
        // sent the pair from. The C took it and discarded it (`cli/remote.c:533`), so a
        // daemon's own loaders were uploaded while the operator believed they had chosen
        // others; a daemon that has a tree refuses it at the bootstrap instead, which is
        // the first moment this client can know which kind it is talking to.
        let port = match (in_host, self.tcp_port()) {
            (Some(host), Some(flag)) if host != flag => return Err(PlanError::TwoPorts { host, flag }),
            (Some(port), _) | (None, Some(port)) => port,
            // The default is resolved here rather than by clap, so that "given" is still
            // knowable above.
            (None, None) => DEFAULT_PORT,
        };
        Ok(Some(Remote {
            host,
            port,
            token: self.token.clone(),
        }))
    }

    /// The operations, unordered: [`Plan::new`] puts them in the fixed order.
    fn actions(&self) -> Result<Vec<Action>, PlanError> {
        let mut actions = Vec::new();
        if self.list {
            actions.push(Action::List);
        }
        if self.diag {
            actions.push(Action::Diag);
        }
        if self.dump_rom.is_some() {
            actions.push(Action::DumpRom);
        }
        if self.erase {
            actions.push(Action::Erase);
        }
        if self.write.is_some() {
            actions.push(Action::Write);
            if self.verify {
                actions.push(Action::Verify);
            }
        } else if self.verify {
            return Err(PlanError::VerifyWithoutWrite);
        }
        if self.read.is_some() {
            actions.push(Action::Read);
        } else if self.size.is_some() {
            return Err(PlanError::SizeWithoutRead);
        }
        if self.reboot {
            actions.push(Action::Reboot);
        }

        self.push_bootstrap(&mut actions);
        self.check_alt(&actions)?;
        self.check_bootstrap_options(&actions)?;
        self.check_diag(&actions)?;
        self.check_dump_rom(&actions)?;
        Ok(actions)
    }

    /// Everything that only configures a bootstrap needs there to be one.
    ///
    /// `thingino-dfu -l --cpu t31x` is accepted by the C and does nothing with the
    /// `--cpu`: the flag is read into `options.force_cpu` and the `-l` branch returns
    /// before anything consults it (`cli/main.c:475-495`). Same for `--spl` + `--uboot`,
    /// which the C's implied-bootstrap rule explicitly skips when `-l` is present
    /// (`cli/main.c:330-334`), and for `--firmware-dir`. Each is a setting the user
    /// believes they applied.
    fn check_bootstrap_options(&self, actions: &[Action]) -> Result<(), PlanError> {
        if actions.iter().any(|action| matches!(action, Action::Bootstrap(_))) {
            return Ok(());
        }
        let given = [
            ("--cpu", self.cpu.is_some()),
            ("--spl", self.spl.is_some()),
            ("--uboot", self.uboot.is_some()),
            ("--firmware-dir", self.firmware_dir.is_some()),
        ];
        match given.into_iter().find(|&(_, present)| present) {
            Some((option, _)) => Err(PlanError::BootstrapOptionWithoutBootstrap { option }),
            None => Ok(()),
        }
    }

    /// `-b`, and the two implicit forms of it.
    fn push_bootstrap(&self, actions: &mut Vec<Action>) {
        if self.bootstrap {
            actions.push(Action::Bootstrap(BootstrapTrigger::Requested));
            return;
        }
        // A custom `--spl` + `--uboot` pair with no action means "USB-boot these", which
        // is the only thing a pair of boot blobs on its own can mean — the
        // `t31-usbboot.py` ergonomics the C kept (`cli/main.c:330-334`).
        if actions.is_empty() && self.spl.is_some() && self.uboot.is_some() {
            actions.push(Action::Bootstrap(BootstrapTrigger::Requested));
            return;
        }
        // Every transfer auto-bootstraps a bootrom target, so
        // `thingino-dfu -w img` works in one shot (`cli/main.c:491-511`).
        if actions.iter().any(Action::needs_the_gadget) {
            actions.push(Action::Bootstrap(BootstrapTrigger::Auto));
        }
    }

    /// `--alt` selects the alt a transfer targets, and nothing else has an alt.
    fn check_alt(&self, actions: &[Action]) -> Result<(), PlanError> {
        if self.alt.is_some() && !actions.iter().any(Action::takes_an_alt) {
            return Err(PlanError::AltWithoutTransfer);
        }
        Ok(())
    }

    /// `--diag` is standalone.
    ///
    /// The C makes it standalone by *returning* — `if (options.diag) { …; return 0; }`
    /// at `cli/main.c:446-457`, before bootstrap and before every transfer — so
    /// `thingino-dfu --diag -w fw.bin` printed an eFuse dump, exited **0**, and wrote
    /// nothing. That is bug 13 with a different flag, and the answer is the same one:
    /// say so instead of picking silently.
    ///
    /// `-l` is the exception, because it is the other read-only report and the two
    /// compose: both want a bootrom, neither changes anything.
    fn check_diag(&self, actions: &[Action]) -> Result<(), PlanError> {
        if !self.diag {
            return Ok(());
        }
        if let Some(other) = actions
            .iter()
            .find(|action| !matches!(action, Action::Diag | Action::DumpRom | Action::List))
        {
            return Err(PlanError::DiagIsStandalone {
                with: other.to_string(),
            });
        }
        Ok(())
    }

    /// `--dump-rom` is standalone, like `--diag`, and composes with `-l` the same way.
    fn check_dump_rom(&self, actions: &[Action]) -> Result<(), PlanError> {
        if self.dump_rom.is_none() {
            return Ok(());
        }
        if let Some(other) = actions
            .iter()
            .find(|action| !matches!(action, Action::DumpRom | Action::List | Action::Diag))
        {
            return Err(PlanError::DumpRomIsStandalone {
                with: other.to_string(),
            });
        }
        Ok(())
    }

    /// `--spl`, `--uboot`, `--firmware-dir` and the images a transfer needs.
    fn images(&self) -> Result<Images, PlanError> {
        // The C treats the override as present only when **both** are non-empty
        // (`dfu.c:1173`); given one, it silently ignores it and looks the pair up in the
        // firmware tree anyway. A user who passed `--spl` and got the tree's SPL has
        // been told nothing at all.
        match (&self.spl, &self.uboot) {
            (Some(_), None) => {
                return Err(PlanError::LoaderPairIncomplete {
                    given: "--spl",
                    missing: "--uboot",
                });
            }
            (None, Some(_)) => {
                return Err(PlanError::LoaderPairIncomplete {
                    given: "--uboot",
                    missing: "--spl",
                });
            }
            _ => {}
        }
        Ok(Images {
            write: self.write.clone(),
            read: self.read.clone(),
            rom: self.dump_rom.clone(),
            spl: self.spl.clone(),
            uboot: self.uboot.clone(),
            firmware_dir: self.firmware_dir.clone(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{Cli, DEFAULT_PORT, Parser as _, PortArg};
    use crate::plan::{Action, BootstrapTrigger, PlanError};
    use clap::CommandFactory as _;
    use tdfu_core::model::{AltSel, MAX_ALTS, Variant};

    /// Parse an argument list the way the binary will, minus the process.
    fn parse(args: &[&str]) -> Result<Cli, clap::Error> {
        Cli::try_parse_from(core::iter::once("thingino-dfu").chain(args.iter().copied()))
    }

    /// The message `clap` would print for a refused argument list.
    fn refusal(args: &[&str]) -> String {
        parse(args).err().map(|error| error.to_string()).unwrap_or_default()
    }

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn list_alone_is_a_plan() -> TestResult {
        let plan = parse(&["-l"])?.into_plan()?;
        assert_eq!(plan.actions, vec![Action::List]);
        assert!(!plan.wait);
        assert!(!plan.debug);
        Ok(())
    }

    #[test]
    fn the_long_spelling_is_the_same_plan() -> TestResult {
        assert_eq!(parse(&["-l"])?.into_plan()?, parse(&["--list"])?.into_plan()?);
        Ok(())
    }

    #[test]
    fn wait_and_debug_ride_along() -> TestResult {
        let plan = parse(&["-l", "--wait", "--debug"])?.into_plan()?;
        assert!(plan.wait);
        assert!(plan.debug);

        // The C's short spelling for debug, `cli/main.c:93`.
        assert!(parse(&["-l", "-d"])?.into_plan()?.debug);
        Ok(())
    }

    /// **Every spelling the C accepts, accepted here.**
    ///
    /// The list is transcribed from the C's `strcmp` chain (`cli/main.c:87-186`), which
    /// is its parser, and each entry is parsed on its own so a missing declaration
    /// fails by name rather than being masked by a neighbour. This is the functional
    /// parity check for the flag surface: a flag a user could type at
    /// the shipped tool and cannot type here is a bug.
    #[test]
    fn fe_cli_every_c_spelling_parses() {
        // Switches, and the value flags with a value that parses.
        let surface: &[&[&str]] = &[
            &["-d"],
            &["--debug"],
            &["-l"],
            &["--list"],
            &["-b"],
            &["--bootstrap"],
            &["-i", "3"],
            &["--index", "3"],
            &["-r", "out.bin"],
            &["--read", "out.bin"],
            &["-w", "in.bin"],
            &["--write", "in.bin"],
            &["--diag"],
            &["--cpu", "t31x"],
            &["--spl", "spl.bin"],
            &["--uboot", "uboot.bin"],
            &["--firmware-dir", "/tmp/fw"],
            &["--host", "camera.invalid"],
            &["--port", "5051"],
            &["--token", "s3cret"],
            &["--alt", "flash"],
            &["--verify"],
            &["--erase"],
            &["--reboot"],
            &["--wait"],
        ];
        for args in surface {
            assert!(parse(args).is_ok(), "the C accepts {args:?}: {}", refusal(args));
        }

        // `-h`/`--help` are `clap`'s early exit, not a parse into `Cli`.
        for help in ["-h", "--help"] {
            assert_eq!(
                parse(&[help]).err().map(|error| error.kind()),
                Some(clap::error::ErrorKind::DisplayHelp)
            );
        }
    }

    /// A value flag with no value is refused, as the C refuses it.
    ///
    /// `cli/main.c:99-102` and its fourteen siblings all check `i + 1 >= argc` and
    /// return `TDFU_ERROR_INVALID_PARAMETER`. The failure mode this rules out is a flag
    /// that swallows the *next flag* as its value.
    #[test]
    fn a_value_flag_without_a_value_is_refused() {
        for flag in [
            "-w",
            "-r",
            "--spl",
            "--uboot",
            "--firmware-dir",
            "--alt",
            "--host",
            "--port",
            "--token",
            "--cpu",
            "-i",
            "--size",
        ] {
            let rendered = refusal(&[flag]);
            assert!(
                rendered.contains(flag),
                "{flag} must be refused by name; got {rendered:?}"
            );
        }
    }

    /// A wrapper that appends `-l` twice must not be told off for it.
    ///
    /// This is the pin for the attempt-one regression: repetition was refused, which
    /// broke callers that build argument lists by concatenation. The C assigns on every
    /// match (`cli/main.c:96-98`), so repeating a flag is a no-op there — and a
    /// *repeated value* takes the last one, which is what `ArgAction::Set` does.
    #[test]
    fn fe_cli_repeated_flags_are_last_wins() -> TestResult {
        let once = parse(&["-l", "--wait", "--debug"])?.into_plan()?;
        let thrice = parse(&["-l", "-l", "-l", "--wait", "--wait", "--debug", "--debug"])?.into_plan()?;
        assert_eq!(once, thrice);

        // Interleaved, and with the long and short spellings mixed - still one plan.
        let mixed = parse(&["--list", "-d", "-l", "--debug", "--wait", "--wait"])?.into_plan()?;
        assert_eq!(mixed, once);

        // A repeated value flag keeps the LAST value, exactly as the C's assignment
        // loop does.
        let cli = parse(&["-w", "first.bin", "-w", "second.bin", "-i", "1", "-i", "2"])?;
        assert_eq!(cli.write, Some(std::path::PathBuf::from("second.bin")));
        assert_eq!(cli.index, Some(2));
        assert_eq!(parse(&["--cpu", "t20", "--cpu", "t31x"])?.cpu, Some(Variant::T31x));
        Ok(())
    }

    #[test]
    fn no_action_is_refused_with_something_to_do_about_it() -> TestResult {
        assert_eq!(parse(&[])?.into_plan(), Err(PlanError::NoAction));
        // `--wait` on its own is not an action either: waiting for a device and then
        // doing nothing to it is never what was meant.
        assert_eq!(parse(&["--wait"])?.into_plan(), Err(PlanError::NoAction));
        assert_eq!(parse(&["--debug"])?.into_plan(), Err(PlanError::NoAction));
        // Nor is naming a device without saying what to do to it.
        assert_eq!(parse(&["-i", "2"])?.into_plan(), Err(PlanError::NoAction));
        Ok(())
    }

    /// A flag this build does not know is refused **by name**, not ignored.
    ///
    /// The C's own daemon ignored unknown arguments in silence, which an audit recorded
    /// as a bug. The C CLI does refuse them
    /// (`cli/main.c:181-185`), and so does this.
    #[test]
    fn an_unknown_flag_is_refused_by_name() {
        for arg in ["--devise", "--flash", "--no-verify", "-z"] {
            let rendered = refusal(&[arg]);
            assert!(
                rendered.contains(arg),
                "{arg} must be refused by name; got {rendered:?}"
            );
        }
    }

    /// `-i 256` is refused, never wrapped to device 0.
    ///
    /// The C's remote path casts to `uint8_t`, so `-i 256` flashes device **0**.
    /// A tool that silently retargets a flash is the one thing this must never do.
    #[test]
    fn fe_cli_an_index_that_would_wrap_is_refused() -> TestResult {
        assert_eq!(parse(&["-l", "-i", "255"])?.index, Some(255));
        for wrapping in ["256", "512", "-1", "4294967296", "abc"] {
            let rendered = refusal(&["-l", "-i", wrapping]);
            assert!(
                rendered.contains("device index must be 0-255"),
                "-i {wrapping} must be refused: {rendered:?}"
            );
        }
        Ok(())
    }

    /// `--alt` is bounded in both of its forms.
    #[test]
    fn fe_cli_alt_is_bounded_by_name_and_by_number() -> TestResult {
        assert_eq!(
            parse(&["-w", "f.bin", "--alt", "flash"])?.alt,
            Some(AltSel::Name("flash".into()))
        );
        assert_eq!(parse(&["-w", "f.bin", "--alt", "0"])?.alt, Some(AltSel::Index(0)));
        assert_eq!(parse(&["-w", "f.bin", "--alt", "31"])?.alt, Some(AltSel::Index(31)));

        // One past the parser's table.
        let too_high = refusal(&["-w", "f.bin", "--alt", &MAX_ALTS.to_string()]);
        assert!(too_high.contains("alt number must be 0-31"), "{too_high:?}");
        // Past a byte, so `atoi`-style truncation would have wrapped it.
        let wrapping = refusal(&["-w", "f.bin", "--alt", "256"]);
        assert!(wrapping.contains("alt number must be 0-31"), "{wrapping:?}");

        // A name the C's fixed stack buffer would have overrun: `payload[3 + 64]` at
        // `cli/remote.c:737`, `memcpy`d into at `:742`. [citation corrected 2026-09-03]
        let long = "x".repeat(usize::from(u8::MAX) + 1);
        let smash = refusal(&["-w", "f.bin", "--alt", &long]);
        assert!(smash.contains("one byte"), "{smash:?}");
        // And the longest name that does fit is accepted.
        let longest = "x".repeat(usize::from(u8::MAX));
        assert!(parse(&["-w", "f.bin", "--alt", &longest]).is_ok());
        Ok(())
    }

    /// `--cpu` resolves at parse time, and an unknown spelling names the alternatives.
    #[test]
    fn fe_cli_cpu_resolves_before_anything_is_opened() -> TestResult {
        assert_eq!(parse(&["-b", "--cpu", "t31x"])?.cpu, Some(Variant::T31x));
        // Case-insensitive and alias-aware, both from `Variant::from_cpu_arg`.
        assert_eq!(parse(&["-b", "--cpu", "T31X"])?.cpu, Some(Variant::T31x));
        assert_eq!(parse(&["-b", "--cpu", "t31"])?.cpu, Some(Variant::T31n));

        let rendered = refusal(&["-b", "--cpu", "t99"]);
        assert!(rendered.contains("unknown SoC variant `t99`"), "{rendered:?}");
        assert!(
            rendered.contains("t31x"),
            "the refusal must list what is accepted: {rendered:?}"
        );
        Ok(())
    }

    /// `--port` and `--size` refuse the values the C's `atoi` would have coerced.
    #[test]
    fn a_number_that_cannot_mean_what_was_typed_is_refused() -> TestResult {
        assert_eq!(parse(&["-l"])?.port, None, "no --port is no --port, not 5050");
        assert_eq!(
            parse(&["--host", "h", "--port", "5051"])?.port,
            Some(PortArg::Tcp(5051))
        );
        for bad in ["abc", "0", "70000"] {
            let rendered = refusal(&["--host", "h", "--port", bad]);
            assert!(rendered.contains("--port"), "--port {bad}: {rendered:?}");
        }
        for bad in ["abc", "0"] {
            let rendered = refusal(&["-r", "out.bin", "--size", bad]);
            assert!(rendered.contains("--size"), "--size {bad}: {rendered:?}");
        }
        assert_eq!(parse(&["-r", "out.bin", "--size", "1048576"])?.size, Some(1_048_576));
        Ok(())
    }

    /// `clap`'s own wiring, asserted once so a derive typo cannot ship.
    #[test]
    fn the_command_is_well_formed() {
        Cli::command().debug_assert();
    }

    /// **`--help` is the operator's, not the implementation's.**
    ///
    /// clap renders a field's doc comment as its long help, so a note written for the
    /// next person to read the source is printed on a terminal instead: markdown
    /// emphasis, and paths into a tree the operator does not have. `-h` shows only the
    /// first line, so nothing catches it there. Every flag's rationale belongs in a `//`
    /// comment beside it, which is the choice `--port` and `--size` both make.
    #[test]
    fn fe_cli_help_carries_no_source_rationale() {
        let help = Cli::command().render_long_help().to_string();
        assert!(
            help.contains("Stop a `-r` after this many bytes"),
            "--size must still say what it does: {help}"
        );
        for internal in ["cli/main.c", "dfu.c:", "ops::read", "**"] {
            assert!(!help.contains(internal), "{internal:?} reached --help:\n{help}");
        }
    }

    /// `-h` and `--version` are `clap`'s own early exits, and both are successes.
    #[test]
    fn help_and_version_are_clean_exits() {
        for (arg, kind) in [
            ("--help", clap::error::ErrorKind::DisplayHelp),
            ("-h", clap::error::ErrorKind::DisplayHelp),
            ("--version", clap::error::ErrorKind::DisplayVersion),
        ] {
            assert_eq!(parse(&[arg]).err().map(|error| error.kind()), Some(kind), "for {arg}");
        }
    }

    /// Flags that cannot do anything on their own say so.
    #[test]
    fn a_modifier_without_its_operation_is_refused() -> TestResult {
        assert_eq!(parse(&["--verify"])?.into_plan(), Err(PlanError::VerifyWithoutWrite));
        assert_eq!(
            parse(&["-r", "out.bin", "--verify"])?.into_plan(),
            Err(PlanError::VerifyWithoutWrite)
        );
        assert_eq!(parse(&["--size", "16"])?.into_plan(), Err(PlanError::SizeWithoutRead));
        assert_eq!(
            parse(&["-l", "--alt", "flash"])?.into_plan(),
            Err(PlanError::AltWithoutTransfer)
        );
        assert_eq!(
            parse(&["--erase", "--alt", "flash"])?.into_plan(),
            Err(PlanError::AltWithoutTransfer),
            "erase targets the loader's own virt alt, not a named one"
        );
        Ok(())
    }

    /// A loader option with nothing to bootstrap is refused, not quietly dropped.
    #[test]
    fn a_bootstrap_option_without_a_bootstrap_is_refused() -> TestResult {
        for (args, option) in [
            (vec!["-l", "--cpu", "t31x"], "--cpu"),
            (vec!["-l", "--spl", "s.bin", "--uboot", "u.bin"], "--spl"),
            (vec!["-l", "--firmware-dir", "/tmp/fw"], "--firmware-dir"),
            (vec!["--diag", "--cpu", "t31x"], "--cpu"),
        ] {
            assert_eq!(
                parse(&args)?.into_plan(),
                Err(PlanError::BootstrapOptionWithoutBootstrap { option }),
                "for {args:?}"
            );
        }

        // With something that bootstraps, each is accepted.
        assert!(parse(&["-b", "--cpu", "t31x"])?.into_plan().is_ok());
        assert!(parse(&["-w", "f.bin", "--cpu", "t31x"])?.into_plan().is_ok());
        assert!(
            parse(&["--erase", "--firmware-dir", "/tmp/fw"])?.into_plan().is_ok(),
            "an auto-bootstrap is a bootstrap"
        );
        Ok(())
    }

    /// `--port`/`--token` with no `--host` are refused rather than quietly dropped.
    #[test]
    fn a_remote_option_without_a_host_is_refused() -> TestResult {
        assert_eq!(
            parse(&["-l", "--port", "5051"])?.into_plan(),
            Err(PlanError::RemoteOptionWithoutHost { option: "--port" })
        );
        assert_eq!(
            parse(&["-l", "--token", "s"])?.into_plan(),
            Err(PlanError::RemoteOptionWithoutHost { option: "--token" })
        );
        // `--port 5050` is a `--port` that was given, and the rule is about
        // being given, not about the value: accepting it because it happens to equal the
        // default was the one hole in a check whose whole purpose is that nothing is
        // accepted and then ignored.
        assert_eq!(
            parse(&["-l", "--port", &DEFAULT_PORT.to_string()])?.into_plan(),
            Err(PlanError::RemoteOptionWithoutHost { option: "--port" })
        );
        // With no `--port` at all there is nothing to refuse.
        assert!(parse(&["-l"])?.into_plan().is_ok());
        // And with a host, an absent `--port` still means the default.
        assert_eq!(
            parse(&["-l", "--host", "cam"])?.into_plan()?.remote.map(|r| r.port),
            Some(DEFAULT_PORT)
        );
        Ok(())
    }

    /// `--host` takes a name or an address, with or without a port, and an IPv6 address
    /// bare or in brackets: the brackets are what let an IPv6 address carry a port.
    #[test]
    fn a_host_is_a_name_or_an_address_with_or_without_a_port() -> TestResult {
        let at = |args: &[&str]| -> Result<(String, u16), Box<dyn std::error::Error>> {
            let remote = parse(args)?.into_plan()?.remote.ok_or("no remote")?;
            Ok((remote.host, remote.port))
        };
        for (given, host, port) in [
            ("cam", "cam", DEFAULT_PORT),
            ("cam:5051", "cam", 5051),
            ("192.0.2.10", "192.0.2.10", DEFAULT_PORT),
            ("192.0.2.10:5051", "192.0.2.10", 5051),
            ("2001:db8::1", "2001:db8::1", DEFAULT_PORT),
            ("[2001:db8::1]", "2001:db8::1", DEFAULT_PORT),
            ("[2001:db8::1]:5051", "2001:db8::1", 5051),
            ("[fe80::1%eth0]:5051", "fe80::1%eth0", 5051),
            // A bare IPv6 address never carries a port: its last group is part of it.
            ("2001:db8::1:5051", "2001:db8::1:5051", DEFAULT_PORT),
        ] {
            assert_eq!(at(&["-l", "--host", given])?, (host.to_owned(), port), "--host {given}");
        }
        Ok(())
    }

    /// What `--host` cannot mean is refused while parsing, with the argument quoted.
    #[test]
    fn a_host_that_cannot_be_read_is_refused() {
        for (given, says) in [
            ("[2001:db8::1", "opens a bracket it never closes"),
            ("[2001:db8::1]5051", "a port is written `]:PORT`"),
            ("[]", "names no host"),
            (":5051", "names no host"),
            ("cam:", "which is not a port"),
            ("cam:http", "which is not a port"),
            ("cam:70000", "which is not a port"),
            ("[2001:db8::1]:0", "names port 0"),
        ] {
            let message = refusal(&["-l", "--host", given]);
            assert!(message.contains(says), "--host {given}: {message}");
        }
    }

    /// A port after the host and a `--port` that disagrees with it are refused; the same
    /// port given twice is only said twice.
    #[test]
    fn two_different_ports_are_refused() -> TestResult {
        assert_eq!(
            parse(&["-l", "--host", "cam:5051", "--port", "5052"])?.into_plan(),
            Err(PlanError::TwoPorts { host: 5051, flag: 5052 })
        );
        let port = |args: &[&str]| -> Result<Option<u16>, Box<dyn std::error::Error>> {
            Ok(parse(args)?.into_plan()?.remote.map(|remote| remote.port))
        };
        assert_eq!(
            port(&["-l", "--host", "[2001:db8::1]:5051", "--port", "5051"])?,
            Some(5051)
        );
        assert_eq!(port(&["-l", "--host", "[2001:db8::1]", "--port", "5052"])?, Some(5052));
        Ok(())
    }

    /// `--firmware-dir` with `--host` is the tree a daemon with no loaders of its own is
    /// sent the pair from, so the plan takes it; a daemon that has a tree refuses it at
    /// the bootstrap, the first moment the client knows which kind it is talking to
    /// (`remote::tests::a_daemon_with_a_tree_refuses_a_local_firmware_dir`).
    #[test]
    fn a_firmware_dir_is_taken_with_a_host() -> TestResult {
        assert!(
            parse(&["-b", "--host", "cam", "--firmware-dir", "/opt/fw"])?
                .into_plan()
                .is_ok()
        );
        assert!(parse(&["-b", "--firmware-dir", "/opt/fw"])?.into_plan().is_ok());
        Ok(())
    }

    /// Half a loader pair is refused; the C silently ignores it and uses the tree's.
    #[test]
    fn half_a_loader_pair_is_refused() -> TestResult {
        assert_eq!(
            parse(&["-b", "--spl", "spl.bin"])?.into_plan(),
            Err(PlanError::LoaderPairIncomplete {
                given: "--spl",
                missing: "--uboot"
            })
        );
        assert_eq!(
            parse(&["-b", "--uboot", "u.bin"])?.into_plan(),
            Err(PlanError::LoaderPairIncomplete {
                given: "--uboot",
                missing: "--spl"
            })
        );
        Ok(())
    }

    /// **The auto-bootstrap pin.** Every operation that needs the gadget gets a bootstrap
    /// in front of it, so `thingino-dfu -w img` works against a bootrom in one shot.
    ///
    /// The C's list is `-w`, `-r`, `--erase`, `--reboot` (`cli/main.c:491`); `--verify`
    /// rides on the write's session. `-b` given explicitly is a *requested* bootstrap and
    /// is not duplicated, and an operation that does not need the gadget gets none.
    #[test]
    fn fe_cli_autobootstrap() -> TestResult {
        for args in [
            vec!["-w", "fw.bin"],
            vec!["-r", "out.bin"],
            vec!["--erase"],
            vec!["--reboot"],
            vec!["-w", "fw.bin", "--verify"],
        ] {
            let plan = parse(&args)?.into_plan()?;
            assert!(
                plan.does(&Action::Bootstrap(BootstrapTrigger::Auto)),
                "{args:?} must auto-bootstrap"
            );
            assert_eq!(
                plan.actions.first(),
                Some(&Action::Bootstrap(BootstrapTrigger::Auto)),
                "and it must run first: {args:?}"
            );
        }

        // `-b -w` is one bootstrap, and it is the requested one.
        let explicit = parse(&["-b", "-w", "fw.bin"])?.into_plan()?;
        assert_eq!(
            explicit.actions,
            vec![Action::Bootstrap(BootstrapTrigger::Requested), Action::Write]
        );

        // A report needs no gadget, so it gets no bootstrap.
        assert_eq!(parse(&["-l"])?.into_plan()?.actions, vec![Action::List]);
        assert_eq!(parse(&["--diag"])?.into_plan()?.actions, vec![Action::Diag]);
        Ok(())
    }

    /// A `--spl` + `--uboot` pair with no action means "USB-boot these".
    ///
    /// The C's `t31-usbboot.py` ergonomics, kept (`cli/main.c:330-334`).
    #[test]
    fn fe_cli_a_loader_pair_alone_implies_bootstrap() -> TestResult {
        let plan = parse(&["--spl", "spl.bin", "--uboot", "u.bin"])?.into_plan()?;
        assert_eq!(plan.actions, vec![Action::Bootstrap(BootstrapTrigger::Requested)]);
        Ok(())
    }

    /// `--dump-rom` works but is not advertised.
    #[test]
    fn fe_cli_dump_rom_is_not_in_help() {
        let mut command = Cli::command();
        for help in [
            command.render_help().to_string(),
            command.render_long_help().to_string(),
        ] {
            assert!(!help.contains("dump-rom"), "--dump-rom reached --help:\n{help}");
        }
    }

    /// `--dump-rom` takes a file, composes with `-l`, and is refused beside a transfer.
    #[test]
    fn fe_cli_dump_rom_is_standalone() -> TestResult {
        assert_eq!(
            parse(&["--dump-rom", "rom.bin"])?.into_plan()?.actions,
            vec![Action::DumpRom]
        );
        assert!(parse(&["--dump-rom"]).is_err(), "the file is required");
        assert_eq!(
            parse(&["-l", "--dump-rom", "rom.bin"])?.into_plan()?.actions,
            vec![Action::List, Action::DumpRom]
        );
        for (args, with) in [
            (vec!["--dump-rom", "r.bin", "-w", "f.bin"], "-w"),
            (vec!["--dump-rom", "r.bin", "-b"], "-b"),
            (vec!["--dump-rom", "r.bin", "--reboot"], "--reboot"),
        ] {
            assert_eq!(
                parse(&args)?.into_plan().map(|plan| plan.actions),
                Err(PlanError::DumpRomIsStandalone { with: with.to_owned() }),
                "{args:?}"
            );
        }
        Ok(())
    }

    /// `--diag` beside an operation is refused, never silently preferred.
    #[test]
    fn fe_cli_diag_is_standalone() -> TestResult {
        assert_eq!(parse(&["--diag"])?.into_plan()?.actions, vec![Action::Diag]);
        for (args, with) in [
            (vec!["--diag", "-w", "f.bin"], "-w"),
            (vec!["--diag", "-b"], "-b"),
            (vec!["--diag", "--erase"], "--erase"),
            (vec!["--diag", "--reboot"], "--reboot"),
            (vec!["--diag", "-r", "o.bin"], "-r"),
        ] {
            assert_eq!(
                parse(&args)?.into_plan(),
                Err(PlanError::DiagIsStandalone { with: with.to_owned() }),
                "for {args:?}"
            );
        }
        // `-l` is the one thing it composes with: two read-only reports.
        let both = parse(&["-l", "--diag"])?.into_plan()?;
        assert_eq!(both.actions, vec![Action::List, Action::Diag]);
        Ok(())
    }

    /// `--usb-port`, and `--port` with a path in it, name the device by where it is
    /// plugged in; `--port <number>` stays the daemon's TCP port.
    #[test]
    fn a_usb_port_selects_by_port_and_a_number_stays_the_tcp_port() -> TestResult {
        let plan = parse(&["-b", "--usb-port", "2-1.2.1.4"])?.into_plan()?;
        assert_eq!(
            plan.target.usb_port.map(|port| port.to_string()).as_deref(),
            Some("2-1.2.1.4")
        );

        let by_port = parse(&["--host", "h", "--port", "2-1.2.1.4", "-b"])?.into_plan()?;
        assert_eq!(
            by_port.target.usb_port.map(|port| port.to_string()).as_deref(),
            Some("2-1.2.1.4")
        );
        assert_eq!(
            by_port.remote.map(|remote| remote.port),
            Some(DEFAULT_PORT),
            "not a TCP port"
        );

        let both = parse(&["--host", "h", "--port", "5051", "--usb-port", "2-1.4", "-b"])?.into_plan()?;
        assert_eq!(both.remote.map(|remote| remote.port), Some(5051));
        assert_eq!(
            both.target.usb_port.map(|port| port.to_string()).as_deref(),
            Some("2-1.4")
        );

        assert_eq!(parse(&["-b"])?.into_plan()?.target.usb_port, None);
        Ok(())
    }

    /// Two ways of choosing a device, or two different ports, are refused.
    #[test]
    fn a_usb_port_and_an_index_are_not_both_accepted() -> TestResult {
        assert!(refusal(&["-b", "--usb-port", "2-1.4", "-i", "1"]).contains("cannot be used with"));
        assert_eq!(
            parse(&["-b", "--host", "h", "--port", "2-1.4", "-i", "1"])?.into_plan(),
            Err(PlanError::PortAndIndex)
        );
        assert!(matches!(
            parse(&["-b", "--host", "h", "--port", "2-1.4", "--usb-port", "2-1.5"])?.into_plan(),
            Err(PlanError::TwoUsbPorts { .. })
        ));
        // A port path on its own, with no `--host`, is a local selection and not an
        // orphaned remote option.
        assert!(parse(&["-b", "--port", "2-1.4"])?.into_plan().is_ok());
        assert!(parse(&["-b", "--port", "5051"])?.into_plan().is_err());
        for bad in ["2-", "x-1", "2-1..3", "0-1"] {
            assert!(refusal(&["-b", "--usb-port", bad]).contains("USB port path"), "{bad}");
        }
        Ok(())
    }
}
