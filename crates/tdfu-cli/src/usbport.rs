//! A USB port path as Linux and `-l` spell it: `bus-port.port.port`, e.g. `2-1.2.1.4`.
//!
//! It names where a device is plugged in rather than which device it is, so it stays the
//! same when the board re-enumerates (new device address) and does not depend on the order
//! of the listing, which changes as boards come and go.

use std::fmt;
use std::str::FromStr;

/// A bus number and the hub ports from the root hub down.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsbPort {
    /// The bus the root hub is on.
    pub bus: u8,
    /// Port numbers under the root hub; never empty.
    pub path: Vec<u8>,
}

impl UsbPort {
    /// Is a device with this bus and path the one named?
    #[must_use]
    pub fn is(&self, bus: u8, path: &[u8]) -> bool {
        self.bus == bus && self.path == path
    }

    /// Does `raw` have the shape of a USB port path (as opposed to a TCP port number)?
    #[must_use]
    pub fn looks_like(raw: &str) -> bool {
        raw.contains('-') || raw.contains('.')
    }
}

impl fmt::Display for UsbPort {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.bus)?;
        for (position, port) in self.path.iter().enumerate() {
            write!(f, "{}{port}", if position == 0 { '-' } else { '.' })?;
        }
        Ok(())
    }
}

/// What a port path is rendered as when the platform gave none, so a message never prints
/// an empty name.
#[must_use]
pub fn describe(bus: u8, path: &[u8]) -> String {
    if path.is_empty() {
        "-".to_owned()
    } else {
        UsbPort {
            bus,
            path: path.to_vec(),
        }
        .to_string()
    }
}

impl FromStr for UsbPort {
    type Err = String;

    fn from_str(raw: &str) -> Result<Self, String> {
        let bad = || {
            format!(
                "`{raw}` is not a USB port path: write it as the Port column of -l does, bus-port[.port...], e.g. 2-1.2.1.4"
            )
        };
        let (bus, rest) = raw.split_once('-').ok_or_else(bad)?;
        let bus: u8 = bus.parse().map_err(|_| bad())?;
        let path = rest
            .split('.')
            .map(|part| part.parse::<u8>().map_err(|_| bad()))
            .collect::<Result<Vec<u8>, String>>()?;
        if bus == 0 || path.contains(&0) {
            return Err(bad());
        }
        Ok(Self { bus, path })
    }
}

#[cfg(test)]
mod tests {
    use super::UsbPort;

    #[test]
    fn a_path_round_trips() -> Result<(), String> {
        for raw in ["2-1", "2-1.2.1.4", "1-10.3"] {
            assert_eq!(raw.parse::<UsbPort>()?.to_string(), raw);
        }
        let port: UsbPort = "2-1.2.1.4".parse()?;
        assert!(port.is(2, &[1, 2, 1, 4]));
        assert!(!port.is(1, &[1, 2, 1, 4]));
        assert!(!port.is(2, &[1, 2, 1]));
        Ok(())
    }

    #[test]
    fn what_is_not_a_path_is_refused() {
        for raw in [
            "", "2", "2-", "-1", "a-1", "2-1..2", "2-1.x", "0-1", "2-0", "2-1.300", "300-1", "2-1.2.",
        ] {
            assert!(raw.parse::<UsbPort>().is_err(), "{raw:?} must be refused");
        }
    }

    #[test]
    fn a_tcp_port_is_not_a_usb_path() {
        assert!(!UsbPort::looks_like("5050"));
        assert!(UsbPort::looks_like("2-1.4"));
    }
}
