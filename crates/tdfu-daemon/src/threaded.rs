//! The accept loop that serves every client at once.
//!
//! [`serve`](crate::serve::serve) takes one client at a time on one thread. That is
//! wrong for a USB flasher shared by several agents, for a reason the transport states:
//! a USB transfer parks the thread that makes it, so while any client's read or write
//! runs, nothing else on that thread is answered, not even `DISCOVER`, and a client
//! that closes its end meanwhile sits in CLOSE-WAIT with a full accept queue behind it.
//!
//! Here each connection gets a thread and a current-thread runtime of its own. The
//! device is still used by one command at a time ([`Gate`](crate::commands::state::Gate)),
//! but a command that does not need it (`STATUS`, `INFO`, a listing) is answered at once
//! by its own thread, and a command that does is told who has the device after
//! [`queue_wait`](crate::commands::state::DaemonState::queue_wait) instead of waiting
//! unseen.
//!
//! A signal stops the accept loop and is passed on to every connection; they finish the
//! command in flight as [`serve`](crate::serve) describes, and a second signal drops it.

use core::time::Duration;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

use tdfu_core::clock::Sleeper;
use tdfu_usb::LocalUsbBackend;
use tokio::net::{TcpListener, TcpStream};

use crate::auth::Auth;
use crate::commands::state::Seed;
use crate::serve::{Signals, say, serve_connection};
use crate::transport::{Origins, Timeouts};

/// How many connections are served at once. More are closed on arrival: a thread each is
/// cheap, a thousand of them is a client that is misbehaving.
pub const MAX_CONNECTIONS: usize = 64;

/// How long a stopping daemon waits for the commands in flight before giving up on them.
const DRAIN: Duration = Duration::from_secs(120);

/// How often a connection looks for a signal.
const SIGNAL_POLL: Duration = Duration::from_millis(20);

/// The signals the accept loop received, as seen from a connection's thread.
#[derive(Debug)]
struct Broadcast {
    seen: u32,
    sent: Arc<AtomicU32>,
}

impl Signals for Broadcast {
    async fn next(&mut self) {
        loop {
            if self.sent.load(Ordering::SeqCst) > self.seen {
                self.seen += 1;
                return;
            }
            tokio::time::sleep(SIGNAL_POLL).await;
        }
    }
}

/// Counts a connection while its thread lives.
struct Slot(Arc<AtomicUsize>);

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Serve clients, each on its own thread, until a signal ends it. Answers how many
/// connections were still running when it gave up on them (zero after a clean drain).
///
/// `make` builds the backend and the clock one connection's thread uses; it is called
/// on that thread. `active` counts the connections being served, for whoever wants to
/// look.
#[allow(
    clippy::too_many_arguments,
    reason = "the accept loop's whole world, passed once by main"
)]
pub async fn serve_threaded<B, C, S, F>(
    listener: TcpListener,
    auth: Arc<Auth>,
    timeouts: Timeouts,
    origins: Arc<Origins>,
    seed: Arc<Seed>,
    make: Arc<F>,
    active: Arc<AtomicUsize>,
    mut signals: S,
) -> usize
where
    B: LocalUsbBackend + 'static,
    C: Sleeper + 'static,
    S: Signals,
    F: Fn() -> (B, C) + Send + Sync + 'static,
{
    let sent = Arc::new(AtomicU32::new(0));
    loop {
        let (stream, peer) = tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok(pair) => pair,
                Err(error) => {
                    tracing::warn!("accept failed: {error}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            },
            () = signals.next() => break,
        };
        if active.load(Ordering::SeqCst) >= MAX_CONNECTIONS {
            tracing::warn!(%peer, "too many connections; closing this one");
            continue;
        }
        say(&format!("Connection from {peer}"));
        let std_stream = match stream.into_std() {
            Ok(stream) => stream,
            Err(error) => {
                tracing::warn!(%peer, "cannot hand the connection to its thread: {error}");
                continue;
            }
        };
        active.fetch_add(1, Ordering::SeqCst);
        let slot = Slot(Arc::clone(&active));
        let mut mine = Broadcast {
            seen: sent.load(Ordering::SeqCst),
            sent: Arc::clone(&sent),
        };
        let (auth, origins, seed, make) = (
            Arc::clone(&auth),
            Arc::clone(&origins),
            Arc::clone(&seed),
            Arc::clone(&make),
        );
        let spawned = std::thread::Builder::new().name(format!("conn-{peer}")).spawn(move || {
            let _slot = slot;
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_io()
                .enable_time()
                .build()
            {
                Ok(runtime) => runtime,
                Err(error) => {
                    tracing::warn!(%peer, "cannot start a runtime for the connection: {error}");
                    return;
                }
            };
            runtime.block_on(async {
                let stream = match TcpStream::from_std(std_stream) {
                    Ok(stream) => stream,
                    Err(error) => {
                        tracing::warn!(%peer, "cannot adopt the connection: {error}");
                        return;
                    }
                };
                let (backend, clock) = make();
                let mut state = seed.state(backend, clock);
                serve_connection(stream, &auth, timeouts, &origins, &mut state, &mut mine).await;
            });
        });
        if let Err(error) = spawned {
            tracing::warn!(%peer, "cannot start a thread for the connection: {error}");
        }
    }

    sent.fetch_add(1, Ordering::SeqCst);
    let started = std::time::Instant::now();
    while active.load(Ordering::SeqCst) > 0 && started.elapsed() < DRAIN {
        tokio::select! {
            () = tokio::time::sleep(Duration::from_millis(100)) => {}
            () = signals.next() => {
                sent.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(200)).await;
                break;
            }
        }
    }
    active.load(Ordering::SeqCst)
}

#[cfg(test)]
mod tests {
    use core::time::Duration;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::Instant;

    use tdfu_proto::{Command, HEADER_LEN, Request, RequestHeader, ResponseHeader, Status};
    use tdfu_usb::{Discovered, LocalUsbBackend, UsbError};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::{TcpListener, TcpStream};

    use super::serve_threaded;
    use crate::auth::Auth;
    use crate::clock::TokioClock;
    use crate::commands::fake::{FakeBackend, TestResult};
    use crate::commands::state::DaemonState;
    use crate::serve::Signals;
    use crate::transport::{Origins, Timeouts};

    /// A signal raised by a flag.
    struct Flag(Arc<AtomicBool>);

    impl Signals for Flag {
        async fn next(&mut self) {
            while !self.0.swap(false, Ordering::SeqCst) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
    }

    fn frame(request: &Request) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let payload = request.encode()?;
        let mut frame = RequestHeader {
            command: request.command(),
            payload_len: u32::try_from(payload.len())?,
        }
        .encode()
        .to_vec();
        frame.extend_from_slice(&payload);
        Ok(frame)
    }

    async fn answer(stream: &mut TcpStream) -> Result<(Status, Vec<u8>), Box<dyn std::error::Error>> {
        let mut bytes = [0_u8; HEADER_LEN];
        tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut bytes)).await??;
        let header = ResponseHeader::decode(&bytes)?;
        let mut payload = vec![0_u8; usize::try_from(header.payload_len)?];
        tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut payload)).await??;
        Ok((header.status, payload))
    }

    async fn ask(
        stream: &mut TcpStream,
        request: &Request,
    ) -> Result<(Status, Vec<u8>, Duration), Box<dyn std::error::Error>> {
        let started = Instant::now();
        stream.write_all(&frame(request)?).await?;
        let (status, payload) = answer(stream).await?;
        Ok((status, payload, started.elapsed()))
    }

    /// A bus whose every open parks the thread for a while, as a USB transfer does.
    struct Parking(FakeBackend);

    impl LocalUsbBackend for Parking {
        type Transport = <FakeBackend as LocalUsbBackend>::Transport;
        type DeviceId = <FakeBackend as LocalUsbBackend>::DeviceId;

        async fn list(&self) -> Result<Vec<Discovered<Self::DeviceId>>, UsbError> {
            self.0.list().await
        }

        async fn open(&self, id: &Self::DeviceId) -> Result<Self::Transport, UsbError> {
            std::thread::sleep(PARKED);
            self.0.open(id).await
        }
    }

    const PARKED: Duration = Duration::from_millis(1500);

    /// The first of the bench failures, with the cause in it: a client's command that
    /// parks its thread for 1.5 s (as every USB transfer does) does not stop another
    /// client's `STATUS` or `DISCOVER` being answered, which is what a daemon with one
    /// thread for everyone could not do.
    #[tokio::test(flavor = "current_thread")]
    async fn a_parked_transfer_does_not_stop_a_listing() -> TestResult {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let seed = Arc::new(DaemonState::new((), TokioClock, "firmware").seed());
        let stop = Arc::new(AtomicBool::new(false));
        let server = serve_threaded(
            listener,
            Arc::new(Auth::open()),
            Timeouts::DEFAULT,
            Arc::new(Origins::SHIPPED),
            seed,
            Arc::new(|| (Parking(FakeBackend::new(vec![FakeBackend::gadget()])), TokioClock)),
            Arc::new(AtomicUsize::new(0)),
            Flag(Arc::clone(&stop)),
        );
        let client = async {
            let mut busy = TcpStream::connect(address).await?;
            let (status, ..) = ask(&mut busy, &Request::Discover).await?;
            assert_eq!(status, Status::Ok);
            busy.write_all(&frame(&Request::Reboot { index: 0 })?).await?;
            tokio::time::sleep(Duration::from_millis(200)).await;

            let mut other = TcpStream::connect(address).await?;
            for _ in 0..3 {
                let (status, _, took) = ask(&mut other, &Request::Discover).await?;
                assert_eq!(status, Status::Ok);
                assert!(
                    took < Duration::from_millis(500),
                    "DISCOVER took {took:?} behind a parked transfer"
                );
                let (status, payload, took) = ask(&mut other, &Request::Status).await?;
                assert_eq!((status, payload.as_slice()), (Status::Ok, &b"idle"[..]));
                assert!(took < Duration::from_millis(500), "STATUS took {took:?}");
            }
            let (status, ..) = answer(&mut busy).await.map(|(status, payload)| (status, payload))?;
            assert_eq!(status, Status::Ok, "the parked reboot itself finishes");
            stop.store(true, Ordering::SeqCst);
            Ok::<_, Box<dyn std::error::Error>>(())
        };
        let (left, outcome) = tokio::join!(server, client);
        outcome?;
        assert_eq!(left, 0);
        Ok(())
    }

    /// The failures this daemon had: while one client's command has the device, another
    /// client's `STATUS` and `DISCOVER` are answered at once, its device command is told
    /// who has the device instead of hanging, a client that leaves while it waits does
    /// not keep its place, and the daemon is usable the moment the device is free.
    #[tokio::test(flavor = "current_thread")]
    async fn a_busy_device_does_not_stop_the_others_being_answered() -> TestResult {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let template =
            DaemonState::new(FakeBackend::empty(), TokioClock, "firmware").with_queue_wait(Duration::from_millis(600));
        let seed = Arc::new(template.seed());
        let active = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));

        // Another client's command, as far as the daemon can tell: it holds the device.
        let permit = template
            .try_gate(Command::Read, "10.0.0.9:1")
            .map_err(|holder| format!("the gate was taken: {holder}"))?;

        let server = serve_threaded(
            listener,
            Arc::new(Auth::open()),
            Timeouts::DEFAULT,
            Arc::new(Origins::SHIPPED),
            Arc::clone(&seed),
            Arc::new(|| (FakeBackend::new(vec![FakeBackend::gadget()]), TokioClock)),
            Arc::clone(&active),
            Flag(Arc::clone(&stop)),
        );
        let client = async {
            let mut second = TcpStream::connect(address).await?;
            for _ in 0..5 {
                let (status, _, took) = ask(&mut second, &Request::Status).await?;
                assert_eq!(status, Status::Ok);
                assert!(took < Duration::from_millis(500), "STATUS took {took:?}");
                let (status, payload, took) = ask(&mut second, &Request::Discover).await?;
                assert_eq!(status, Status::Ok, "a listing is answered while the device is busy");
                assert_eq!(payload.len(), 8);
                assert!(took < Duration::from_millis(500), "DISCOVER took {took:?}");
            }

            // A device command is refused with the holder named, after the queue wait.
            let (status, payload, took) = ask(&mut second, &Request::Reboot { index: 0 }).await?;
            assert_eq!(status, Status::Error);
            let text = String::from_utf8(payload)?;
            assert!(text.starts_with("busy: Read from 10.0.0.9:1"), "{text}");
            assert!(
                took >= Duration::from_millis(500) && took < Duration::from_secs(5),
                "{took:?}"
            );

            // A client that gives up while it waits does not keep its place or its thread.
            let before = active.load(Ordering::SeqCst);
            let mut impatient = TcpStream::connect(address).await?;
            impatient.write_all(&frame(&Request::Reboot { index: 0 })?).await?;
            tokio::time::sleep(Duration::from_millis(150)).await;
            drop(impatient);
            let gone = Instant::now();
            while active.load(Ordering::SeqCst) > before {
                assert!(
                    gone.elapsed() < Duration::from_millis(550),
                    "the abandoned connection is still being served"
                );
                tokio::time::sleep(Duration::from_millis(20)).await;
            }

            // And the moment the device is free, the next command reaches it.
            drop(permit);
            let (status, payload, _) = ask(&mut second, &Request::Reboot { index: 0 }).await?;
            let text = String::from_utf8_lossy(&payload);
            assert!(!text.starts_with("busy"), "{text}");
            assert_eq!(status, Status::Ok, "the reboot of the listed gadget: {text}");
            stop.store(true, Ordering::SeqCst);
            Ok::<_, Box<dyn std::error::Error>>(())
        };
        let (left, outcome) = tokio::join!(server, client);
        outcome?;
        assert_eq!(left, 0);
        Ok(())
    }
}
