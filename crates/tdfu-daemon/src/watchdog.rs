//! A stuck operation cannot hold the device for ever.
//!
//! Every USB transfer is bounded by its own timeout, so a command that is merely slow
//! keeps calling [`beat`] (the pump does, between steps, and so does the wait for the
//! device). A command whose thread has gone quiet for longer than the limit is parked
//! somewhere nothing bounds, such as a kernel call on a device that has stopped
//! answering, and a thread parked there cannot be cancelled from outside.
//!
//! The only way left to free the device is the process, so [`spawn`] ends it with a
//! non-zero status and the service manager starts it again. That is what the operator
//! used to do by hand.

use core::time::Duration;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Instant;

use crate::commands::state::Gate;

/// The exit status of a daemon that ended itself because an operation stalled.
pub const STALLED_EXIT: i32 = 75;

/// How long an operation may go without a [`beat`] before the daemon ends itself.
///
/// Above the longest single bounded wait the commands make (a whole-chip erase is one
/// control transfer of up to a minute), below the point at which a person would have
/// restarted the service anyway.
pub const STALL_LIMIT: Duration = Duration::from_secs(300);

/// The limit for the commands that are only a few transfers long.
const QUICK_LIMIT: Duration = Duration::from_secs(60);

/// How often the watchdog looks.
const POLL: Duration = Duration::from_secs(5);

static START: OnceLock<Instant> = OnceLock::new();
// 32 bits of milliseconds, compared by wrapping subtraction: Xtensa (the ESP32 backpack)
// has no 64-bit atomics, and a gap of 49 days is far past any limit.
static LAST: AtomicU32 = AtomicU32::new(0);

#[allow(clippy::cast_possible_truncation)]
fn now_ms() -> u32 {
    START.get_or_init(Instant::now).elapsed().as_millis() as u32
}

/// Note that the operation in flight is alive.
pub fn beat() {
    LAST.store(now_ms(), Ordering::Relaxed);
}

/// How long since the last [`beat`].
#[must_use]
pub fn quiet_for() -> Duration {
    Duration::from_millis(u64::from(now_ms().wrapping_sub(LAST.load(Ordering::Relaxed))))
}

/// Watch `gate` from a thread of its own: when a command has held the device for `limit`
/// with no [`beat`] in that time, log it and end the process.
///
/// # Errors
/// The OS refusing to start the thread.
pub fn spawn(gate: std::sync::Arc<Gate>, limit: Duration) -> std::io::Result<()> {
    let quick = limit.min(QUICK_LIMIT);
    beat();
    std::thread::Builder::new()
        .name("watchdog".to_owned())
        .spawn(move || {
            loop {
                std::thread::sleep(POLL);
                let Some(holder) = gate.holder() else { continue };
                // A listing or a reboot is a handful of control transfers: a minute of
                // silence in one is a device that has stopped answering, not slow work.
                let limit = if matches!(
                    holder.command,
                    tdfu_proto::Command::Discover
                        | tdfu_proto::Command::DiscoverPorts
                        | tdfu_proto::Command::Diag
                        | tdfu_proto::Command::DumpRom
                        | tdfu_proto::Command::Reboot
                ) {
                    quick
                } else {
                    limit
                };
                if holder.age > limit && quiet_for() > limit {
                    tracing::error!(%holder, ?limit, "the operation has stalled; ending the daemon so the service restarts it");
                    eprintln!("dfu-remote: {holder} made no progress for {limit:?}; exiting");
                    std::process::exit(STALLED_EXIT);
                }
            }
        })
        .map(drop)
}
