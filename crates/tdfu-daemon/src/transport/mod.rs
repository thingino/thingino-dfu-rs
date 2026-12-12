//! One TCP port, three transports, sniffed by the first byte.
//!
//! `'G'` is a WebSocket upgrade, `'P'` an HTTP POST, `'O'` a CORS/Local Network Access
//! preflight, and anything else a raw TDFU stream — the magic starts with `'T'`. The C
//! peeks with `MSG_PEEK` at `dfu-remote/main.c:1136-1154` and this does the same, because
//! the sniffed byte belongs to the transport that follows and must not be consumed.
//!
//! # The four things this layer owes the rest of the daemon
//!
//! * **No connection can wedge the listener.** Every read and write is under a deadline
//!   ([`Timeouts`]), which the C has nowhere at all.
//! * **No state outlives a connection.** The only per-connection state is which command
//!   is in flight, it lives inside the [`Conn`], and dropping the connection drops it.
//!   An earlier implementation kept it in a process global and left it at `writing` for
//!   the life of the process after a client hung up; the C keeps `g_log_client_fd` in one
//!   too and clears it by hand at seven sites.
//! * **Every auth failure is logged**, by [`crate::auth::Auth`] itself so no path can
//!   forget.
//! * **Nothing is refused in silence.** A refusal reaches the peer as a `RESP_ERROR`
//!   frame or an HTTP status *with the CORS headers*, and reaches the daemon as a
//!   [`DaemonError`] that kept its numbers.

mod digest;
mod error;
mod http;
pub mod options;
pub mod origin;
mod raw;
mod wire;
mod ws;

use tdfu_proto::ProgressBody;
use tdfu_proto::{Command, HEADER_LEN, ProtoError, RequestHeader, ResponseHeader, Status, exceeds_payload_cap};
use tokio::net::TcpStream;

use crate::auth::{Auth, AuthOutcome};

pub use error::{DaemonError, Transport};
pub use http::HttpConn;
pub use options::{BindAddr, Options, OptionsError, Parsed};
pub use origin::{Decision, OriginError, Origins};
pub use raw::RawConn;
pub use wire::Timeouts;
pub use ws::WsConn;

use wire::{Deadlines, Filled, Wire};

/// How much is read at a time when skipping a payload we are not going to look at.
const SKIP_CHUNK: usize = 16 * 1024;

/// A request payload read, or a reply written, a piece at a time.
///
/// Both belong to the request in flight, like `current`, and so to the connection: a
/// connection that drops mid-stream takes them with it.
#[derive(Debug, Clone, Copy)]
struct Streams {
    /// The streamed request payload's announced length.
    payload_len: u64,
    /// How much of it is still on the socket.
    payload_left: u64,
    /// Bytes of an open reply still to write; `None` while no reply is open.
    reply_left: Option<u64>,
}

impl Streams {
    /// Nothing streaming.
    const IDLE: Self = Self {
        payload_len: 0,
        payload_left: 0,
        reply_left: None,
    };
}

/// A request as [`Conn::next_incoming`] hands it over.
#[derive(Debug, PartialEq, Eq)]
pub enum Incoming {
    /// The payload, read whole.
    Whole(Command, Vec<u8>),
    /// A payload of this many bytes, still on the socket, for [`Conn::payload`] to read
    /// as the command gets to it. Whatever the command leaves unread is read and dropped
    /// before its final frame.
    Streamed(Command, u64),
}

/// An accepted client, whatever it speaks.
///
/// An enum rather than a `dyn` trait so the async methods stay inherent and `?Send`
/// (decision D1).
///
/// Deliberately **not** `#[non_exhaustive]`: that rule is about public *error*
/// enums, and the shape here is the frozen seam the commands compile
/// against.
#[derive(Debug)]
pub enum Conn {
    /// Raw TDFU frames.
    Raw(RawConn),
    /// RFC 6455.
    Ws(WsConn),
    /// One command per POST.
    Http(HttpConn),
}

impl Conn {
    /// Sniff the first byte, do any upgrade or preflight, run the token handshake.
    ///
    /// `Ok(None)` means the connection was dealt with and there is nothing to dispatch:
    /// a preflight was answered, or the peer closed before saying anything.
    ///
    /// Uses [`Timeouts::DEFAULT`] and the shipped [`Origins`]. [`Conn::accept_with`]
    /// takes the deadlines and the allow list the daemon was actually started with.
    ///
    /// # Errors
    /// Anything in [`DaemonError`]. A refusal has already reached the peer.
    pub async fn accept(stream: TcpStream, auth: &Auth) -> Result<Option<Self>, DaemonError> {
        Self::accept_with(stream, auth, Timeouts::DEFAULT, &Origins::SHIPPED).await
    }

    /// [`Conn::accept`] with explicit deadlines and origin allow list.
    ///
    /// # Errors
    /// Anything in [`DaemonError`].
    pub async fn accept_with(
        stream: TcpStream,
        auth: &Auth,
        timeouts: Timeouts,
        origins: &Origins,
    ) -> Result<Option<Self>, DaemonError> {
        let Some(first) = peek_first_byte(&stream, timeouts.handshake).await? else {
            // The peer connected and closed without a word. Not an error, and — unlike
            // the C, which falls through to `handle_client` and blocks on a read that
            // will never return (`dfu-remote/main.c:1152-1153`) — not a wedge either.
            return Ok(None);
        };
        let mut wire = Wire::new(stream, timeouts);

        let mut conn = match first {
            b'G' => Self::Ws(WsConn::upgrade(wire, origins).await?),
            b'P' => return Ok(Some(Self::Http(HttpConn::accept(wire, auth, origins).await?))),
            b'O' => {
                HttpConn::preflight(&mut wire, origins).await?;
                return Ok(None);
            }
            _ => Self::Raw(RawConn::new(wire)),
        };

        // The handshake exists only if the daemon was started with
        // `--token`. Without one a client must not send it — it would be parsed as a
        // command header. HTTP does not come through here; its token is a header, and
        // `HttpConn::accept` has already checked it.
        if auth.is_required() {
            conn.token_handshake(auth).await?;
        }
        Ok(Some(conn))
    }

    /// The next request on this connection; `Ok(None)` = the client closed cleanly.
    ///
    /// An unknown command is refused and the connection **continues**: the
    /// announced payload is skipped — bounded by the 64 MiB cap, which
    /// `RequestHeader::decode` applies *before* the command byte — and the next header is
    /// read. A bad magic, a version mismatch or an oversize payload is refused and the
    /// connection **ends**.
    ///
    /// # Errors
    /// [`DaemonError::Refused`] once the peer has been told; [`DaemonError::Truncated`]
    /// if it stopped part-way through a frame it had announced;
    /// [`DaemonError::TimedOut`]; or an I/O failure.
    pub async fn next_request(&mut self) -> Result<Option<(Command, Vec<u8>)>, DaemonError> {
        let Some(request) = self.next_header().await? else {
            return Ok(None);
        };
        let payload = self.whole_payload(request).await?;
        Ok(Some((request.command, payload)))
    }

    /// [`next_request`](Self::next_request), except that a payload over `stream_above`
    /// bytes is left on the socket and handed over as [`Incoming::Streamed`]: a daemon
    /// with a few hundred kilobytes of RAM cannot hold a 16 MiB image, and has no need
    /// to. `None` reads every payload whole.
    ///
    /// # Errors
    /// As [`next_request`](Self::next_request).
    pub async fn next_incoming(&mut self, stream_above: Option<u32>) -> Result<Option<Incoming>, DaemonError> {
        let Some(request) = self.next_header().await? else {
            return Ok(None);
        };
        if stream_above.is_some_and(|limit| request.payload_len > limit) {
            let len = u64::from(request.payload_len);
            *self.streams_mut() = Streams {
                payload_len: len,
                payload_left: len,
                reply_left: None,
            };
            return Ok(Some(Incoming::Streamed(request.command, len)));
        }
        let payload = self.whole_payload(request).await?;
        Ok(Some(Incoming::Whole(request.command, payload)))
    }

    /// The next request's header, with the command put in flight. Unknown commands are
    /// answered and skipped here, and a previous request's unread payload is skipped
    /// first, so the header really is the next one.
    async fn next_header(&mut self) -> Result<Option<RequestHeader>, DaemonError> {
        self.set_current(None);
        self.drain_payload().await?;
        *self.streams_mut() = Streams::IDLE;
        loop {
            if let Self::Http(http) = self {
                // Exactly one command per POST.
                if http.spent() {
                    return Ok(None);
                }
            }

            let mut header = [0_u8; HEADER_LEN];
            // Patient for the first byte of the next command, brisk for the rest of it.
            let deadlines = Deadlines::split(self.timeouts().idle, self.timeouts().read);
            match self.read_exact(&mut header, deadlines, "request header").await? {
                Filled::Whole => {}
                Filled::Eof(0) => return Ok(None),
                Filled::Eof(got) => {
                    return Err(DaemonError::Truncated {
                        doing: "request header",
                        got,
                        want: HEADER_LEN,
                    });
                }
            }

            match RequestHeader::decode(&header) {
                Ok(request) => {
                    self.set_current(Some(request.command));
                    return Ok(Some(request));
                }
                Err(ProtoError::UnknownCommand) => {
                    // Refuse and keep reading. The skip is what makes that
                    // possible, and it is bounded because the cap was applied first.
                    let skip = RequestHeader::announced_payload_len(&header)?;
                    self.discard(u64::from(skip)).await?;
                    self.respond(Status::Error, b"unknown command").await?;
                }
                Err(refusal) => {
                    let message = refusal.wire_message().unwrap_or("bad frame");
                    self.respond(Status::Error, message.as_bytes()).await?;
                    return Err(DaemonError::Refused { message });
                }
            }
        }
    }

    /// The whole of `request`'s payload.
    async fn whole_payload(&mut self, request: RequestHeader) -> Result<Vec<u8>, DaemonError> {
        let mut payload = vec![0_u8; request.payload_len as usize];
        let want = payload.len();
        let deadlines = Deadlines::uniform(self.timeouts().read);
        match self.read_exact(&mut payload, deadlines, "payload").await? {
            Filled::Whole => Ok(payload),
            Filled::Eof(got) => Err(DaemonError::Truncated {
                doing: "payload",
                got,
                want,
            }),
        }
    }

    /// The next `buf.len()` bytes of a streamed request's payload
    /// ([`Incoming::Streamed`]).
    ///
    /// # Errors
    /// [`DaemonError::Stream`] for more than is left of it, which is this side's
    /// mistake; [`DaemonError::Truncated`] if the peer stopped sending; a timeout or an
    /// I/O failure.
    pub async fn payload(&mut self, buf: &mut [u8]) -> Result<(), DaemonError> {
        let streams = *self.streams();
        let want = u64::try_from(buf.len()).unwrap_or(u64::MAX);
        if want > streams.payload_left {
            return Err(DaemonError::Stream("read past the end of the request payload"));
        }
        let deadlines = Deadlines::uniform(self.timeouts().read);
        if let Filled::Eof(got) = self.read_exact(buf, deadlines, "payload").await? {
            let before = streams.payload_len - streams.payload_left;
            return Err(DaemonError::Truncated {
                doing: "payload",
                got: usize::try_from(before).unwrap_or(usize::MAX).saturating_add(got),
                want: usize::try_from(streams.payload_len).unwrap_or(usize::MAX),
            });
        }
        self.streams_mut().payload_left = streams.payload_left - want;
        Ok(())
    }

    /// Bytes of a streamed request's payload not yet read.
    #[must_use]
    pub const fn payload_left(&self) -> u64 {
        self.streams().payload_left
    }

    /// Read and drop whatever is left of a streamed request's payload.
    ///
    /// Every final frame does this first ([`respond`](Self::respond),
    /// [`begin_reply`](Self::begin_reply)): a peer may read nothing until it has sent
    /// the whole request, and on raw TCP and WebSocket the next request starts after it.
    ///
    /// # Errors
    /// As [`payload`](Self::payload).
    pub async fn drain_payload(&mut self) -> Result<(), DaemonError> {
        let left = self.streams().payload_left;
        if left > 0 {
            self.discard(left).await?;
            self.streams_mut().payload_left = 0;
        }
        Ok(())
    }

    /// Open the final OK/ERROR frame for the request in flight with a payload of `len`
    /// bytes, which follow through [`reply_body`](Self::reply_body) as they are
    /// produced; [`end_reply`](Self::end_reply) closes it. No other frame may go out
    /// while it is open.
    ///
    /// This is how a `READ` answers without holding the image: a NAND alt 0 is
    /// 256 MiB, and a daemon on a microcontroller holds none of it.
    ///
    /// # Errors
    /// [`DaemonError::OversizeResponse`] as for [`respond`](Self::respond);
    /// [`DaemonError::Stream`] if a reply is already open; or an I/O failure.
    pub async fn begin_reply(&mut self, status: Status, len: u64) -> Result<(), DaemonError> {
        let oversize = DaemonError::OversizeResponse {
            len: usize::try_from(len).unwrap_or(usize::MAX),
            command: self.current(),
        };
        let Ok(wire_len) = u32::try_from(len) else {
            return Err(oversize);
        };
        if exceeds_payload_cap(wire_len) && self.current() != Some(Command::Read) {
            return Err(oversize);
        }
        if self.streams().reply_left.is_some() {
            return Err(DaemonError::Stream("a reply is already open"));
        }
        self.drain_payload().await?;
        let header = ResponseHeader {
            status,
            payload_len: wire_len,
        }
        .encode();
        let total = u64::from(wire_len).saturating_add(header.len() as u64);
        match self {
            Self::Raw(raw) => raw.begin_message(total, &header).await?,
            Self::Ws(ws) => ws.begin_message(total, &header).await?,
            Self::Http(http) => http.begin_message(total, &header).await?,
        }
        self.streams_mut().reply_left = Some(len);
        Ok(())
    }

    /// More of the reply [`begin_reply`](Self::begin_reply) opened.
    ///
    /// # Errors
    /// [`DaemonError::Stream`] with no reply open, or past its announced length; or an
    /// I/O failure.
    pub async fn reply_body(&mut self, bytes: &[u8]) -> Result<(), DaemonError> {
        let Some(left) = self.streams().reply_left else {
            return Err(DaemonError::Stream("reply bytes with no reply open"));
        };
        let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        if len > left {
            return Err(DaemonError::Stream("reply bytes past the announced length"));
        }
        match self {
            Self::Raw(raw) => raw.write_body(bytes).await?,
            Self::Ws(ws) => ws.write_body(bytes).await?,
            Self::Http(http) => http.write_body(bytes).await?,
        }
        self.streams_mut().reply_left = Some(left - len);
        Ok(())
    }

    /// Close the reply [`begin_reply`](Self::begin_reply) opened. As with
    /// [`respond`](Self::respond), the request is then answered, and on HTTP the body
    /// ends.
    ///
    /// # Errors
    /// [`DaemonError::Stream`] with no reply open, or one short of its announced length;
    /// or an I/O failure.
    pub async fn end_reply(&mut self) -> Result<(), DaemonError> {
        match self.streams().reply_left {
            Some(0) => {}
            Some(_) => return Err(DaemonError::Stream("the reply ended short of its announced length")),
            None => return Err(DaemonError::Stream("no reply is open")),
        }
        self.streams_mut().reply_left = None;
        self.set_current(None);
        if let Self::Http(http) = self {
            http.end_message().await?;
            http.finish().await?;
        }
        Ok(())
    }

    /// The final OK/ERROR frame for the request just handled.
    ///
    /// On the HTTP transport this also writes the terminating chunk, because a POST
    /// gets exactly one final frame; a second call is
    /// [`DaemonError::AlreadyFinished`] rather than a chunk after the terminator.
    ///
    /// # Errors
    /// [`DaemonError::OversizeResponse`] if the payload is past the 64 MiB cap and the
    /// command in flight is not `CMD_READ`, the one command the cap exempts, because
    /// a NAND alt 0 is 256 MiB. Otherwise an I/O failure.
    pub async fn respond(&mut self, status: Status, payload: &[u8]) -> Result<(), DaemonError> {
        let len = u32::try_from(payload.len()).map_err(|_| DaemonError::OversizeResponse {
            len: payload.len(),
            command: self.current(),
        })?;
        if exceeds_payload_cap(len) && self.current() != Some(Command::Read) {
            return Err(DaemonError::OversizeResponse {
                len: payload.len(),
                command: self.current(),
            });
        }
        self.drain_payload().await?;
        let header = ResponseHeader {
            status,
            payload_len: len,
        }
        .encode();
        self.send_message(&[&header, payload]).await?;
        self.set_current(None);
        if let Self::Http(http) = self {
            http.finish().await?;
        }
        Ok(())
    }

    /// A `RESP_LOG` frame; a no-op when logs are not attached for the
    /// command in flight.
    ///
    /// **The frame carries a whole line, newline included.** Every C log
    /// string ends in one (`libtdfu/src/dfu/dfu.c:618`, `:742`, `:781`, `:861`, `:961`)
    /// and `daemon_log_hook` forwards `msg, len` verbatim (`dfu-remote/main.c:181-188`),
    /// so the shipped C CLI prints the body with nothing added
    /// (`cli/remote.c:194-196`, `fprintf(stderr, "%s", data)`). Our core notes carry no
    /// terminator, so a remote `-w --verify` printed
    /// `Write completeVerify OK: …` on one line. Terminating it **here** rather
    /// than at each note is the one place that frames a log line at all, so no producer
    /// can forget; a line that already ends in one is not doubled.
    ///
    /// # Errors
    /// An I/O failure.
    pub async fn log(&mut self, line: &str) -> Result<(), DaemonError> {
        if !self.logs_attached() {
            return Ok(());
        }
        let terminator: &[u8] = if line.ends_with('\n') { b"" } else { b"\n" };
        let payload_len = line.len().saturating_add(terminator.len());
        let len = u32::try_from(payload_len).map_err(|_| DaemonError::OversizeResponse {
            len: payload_len,
            command: self.current(),
        })?;
        let header = ResponseHeader {
            status: Status::Log,
            payload_len: len,
        }
        .encode();
        self.send_message(&[&header, line.as_bytes(), terminator]).await
    }

    /// One `RESP_DEBUG` frame: a line of core's protocol narration, for a connection
    /// that asked for it. Gated twice: the connection must have asked (`CMD_DEBUG`, or
    /// `X-Debug: 1` on an HTTP request), and a command must be in flight for the frame
    /// to ride on. **Not** by the attach rule `log` and `progress` follow: that rule is
    /// for clients that asked for nothing beyond the final frame, and a client that
    /// asked for the narration reads it on every command, as a local `-d` shows it.
    ///
    /// # Errors
    /// [`DaemonError::OversizeResponse`] if the line does not fit a frame, or an I/O
    /// failure.
    pub async fn debug(&mut self, line: &str) -> Result<(), DaemonError> {
        if !(self.narrates() && self.current().is_some()) {
            return Ok(());
        }
        let terminator: &[u8] = if line.ends_with('\n') { b"" } else { b"\n" };
        let payload_len = line.len().saturating_add(terminator.len());
        let len = u32::try_from(payload_len).map_err(|_| DaemonError::OversizeResponse {
            len: payload_len,
            command: self.current(),
        })?;
        let header = ResponseHeader {
            status: Status::Debug,
            payload_len: len,
        }
        .encode();
        self.send_message(&[&header, line.as_bytes(), terminator]).await
    }

    /// Has this connection asked for the protocol narration?
    #[must_use]
    pub const fn narrates(&self) -> bool {
        match self {
            Self::Raw(raw) => raw.narrate,
            Self::Ws(ws) => ws.narrate,
            Self::Http(http) => http.narrate,
        }
    }

    /// Record the ask (`CMD_DEBUG`): narration frames from now on, on this connection.
    pub fn set_narration(&mut self, on: bool) {
        match self {
            Self::Raw(raw) => raw.narrate = on,
            Self::Ws(ws) => ws.narrate = on,
            Self::Http(http) => http.narrate = on,
        }
    }

    /// A `RESP_PROGRESS` frame. **Sent**, unlike every C daemon.
    ///
    /// No C daemon ever sent one although both C clients parse them, so remote flashing
    /// showed progress only as log prose.
    /// An earlier implementation inherited the omission at the codec level, shipping a
    /// decoder and no encoder, which is why `ProgressBody::encode` now exists and why
    /// this method does.
    ///
    /// Follows the same attach rule log frames do.
    ///
    /// # Errors
    /// [`DaemonError::Encode`] if the message does not fit its `u16` length prefix, or an
    /// I/O failure.
    pub async fn progress(&mut self, body: &ProgressBody) -> Result<(), DaemonError> {
        if !self.logs_attached() {
            return Ok(());
        }
        let payload = body.encode()?;
        let len = u32::try_from(payload.len()).map_err(|_| DaemonError::OversizeResponse {
            len: payload.len(),
            command: self.current(),
        })?;
        let header = ResponseHeader {
            status: Status::Progress,
            payload_len: len,
        }
        .encode();
        self.send_message(&[&header, &payload]).await
    }

    /// Does this transport emit log frames for this command?
    ///
    /// During `BOOTSTRAP`, `WRITE` (which covers erase and verify) and `READ` on every
    /// transport, and for *every* command on HTTP. Never during
    /// `DISCOVER`/`STATUS`/`CANCEL`/`DIAG`/`REBOOT` on raw TCP or WebSocket.
    ///
    /// Verified against the C's `g_log_client_fd` sets, which are the whole rule:
    /// `dfu-remote/main.c:422` (bootstrap), `:515` and `:526` (the erase branch of
    /// write), `:570` and `:582` (write, spanning verify at `:577-580`), `:658` (read)
    /// and `:977` (HTTP, around the single `process_one_command`). There is no set in
    /// `handle_discover`, `handle_status`, `handle_cancel`, `handle_diag` or
    /// `handle_reboot`.
    ///
    /// **A pure function of the variant and the command**, and the `const fn` is the
    /// proof rather than a test: a `const fn` may not read interior mutability or call
    /// anything that could, so no connection can reach a state where this answers
    /// differently for the same pair. A test that declared a `const fn` wrapper and
    /// asserted nothing was restating that signature, not checking it. What
    /// the rule *is* is pinned on the wire, by `rpc_log_frames_when` and
    /// `the_seam_accessors_answer_for_a_real_connection` in `tests/transport.rs`, which
    /// build real connections of all three kinds and ask all ten commands.
    #[must_use]
    pub const fn logs_enabled_for(&self, cmd: Command) -> bool {
        match self {
            Self::Http(_) => true,
            Self::Raw(_) | Self::Ws(_) => {
                matches!(cmd, Command::Bootstrap | Command::Write | Command::Read)
            }
        }
    }

    /// HTTP carries exactly one command per POST.
    #[must_use]
    pub const fn one_shot(&self) -> bool {
        matches!(self, Self::Http(_))
    }

    /// Which transport this is.
    #[must_use]
    pub const fn transport(&self) -> Transport {
        match self {
            Self::Raw(_) => Transport::Raw,
            Self::Ws(_) => Transport::WebSocket,
            Self::Http(_) => Transport::Http,
        }
    }

    /// Who is on the other end, when the socket can say.
    #[must_use]
    pub fn peer(&self) -> Option<core::net::SocketAddr> {
        match self {
            Self::Raw(raw) => raw.peer(),
            Self::Ws(ws) => ws.peer(),
            Self::Http(http) => http.peer(),
        }
    }

    /// Has the peer closed or reset the connection? Never waits.
    #[must_use]
    pub fn peer_closed(&self) -> bool {
        match self {
            Self::Raw(raw) => raw.peer_closed(),
            Self::Ws(ws) => ws.peer_closed(),
            Self::Http(http) => http.peer_closed(),
        }
    }

    /// The deadlines in force.
    #[must_use]
    pub const fn timeouts(&self) -> Timeouts {
        match self {
            Self::Raw(raw) => raw.timeouts(),
            Self::Ws(ws) => ws.timeouts(),
            Self::Http(http) => http.timeouts(),
        }
    }

    /// Which command is in flight, or `None` between requests.
    #[must_use]
    pub const fn current(&self) -> Option<Command> {
        match self {
            Self::Raw(raw) => raw.current,
            Self::Ws(ws) => ws.current,
            Self::Http(http) => http.current,
        }
    }

    /// Are log and progress frames attached right now?
    fn logs_attached(&self) -> bool {
        self.current().is_some_and(|cmd| self.logs_enabled_for(cmd))
    }

    fn set_current(&mut self, cmd: Option<Command>) {
        match self {
            Self::Raw(raw) => raw.current = cmd,
            Self::Ws(ws) => ws.current = cmd,
            Self::Http(http) => http.current = cmd,
        }
    }

    const fn streams(&self) -> &Streams {
        match self {
            Self::Raw(raw) => &raw.streams,
            Self::Ws(ws) => &ws.streams,
            Self::Http(http) => &http.streams,
        }
    }

    const fn streams_mut(&mut self) -> &mut Streams {
        match self {
            Self::Raw(raw) => &mut raw.streams,
            Self::Ws(ws) => &mut ws.streams,
            Self::Http(http) => &mut http.streams,
        }
    }

    /// The token handshake: `[4:magic][1:version][1:token_len][token]`.
    async fn token_handshake(&mut self, auth: &Auth) -> Result<(), DaemonError> {
        let transport = self.transport();
        let peer = self.peer();
        let handshake = self.timeouts().handshake;

        let mut prefix = [0_u8; 6];
        // Uniform: a handshake is six bytes and 255 more, and a peer that has not
        // authenticated has not earned the patience a transfer gets.
        let deadlines = Deadlines::uniform(handshake);
        match self.read_exact(&mut prefix, deadlines, "auth handshake").await? {
            Filled::Whole => {}
            Filled::Eof(got) => {
                // **Not a rejection.** A peer that sent `TDFU` and closed
                // presented nothing to refuse, and calling it one both inflated
                // `Auth::rejections`, the number the auth log exists to make trustworthy,
                // and logged `the handshake magic or version was not ours` when the magic
                // was ours. The `Truncated` error below is the whole true account, and it
                // reaches `serve_connection`; the C prints `Auth: failed to read
                // handshake` here (`dfu-remote/main.c:854`) and counts nothing.
                auth.abandoned(transport, peer);
                return Err(DaemonError::Truncated {
                    doing: "auth handshake",
                    got,
                    want: prefix.len(),
                });
            }
        }
        let token_len = match Auth::parse_handshake_prefix(&prefix) {
            Ok(len) => len,
            Err(reason) => {
                auth.reject(reason, transport, peer);
                auth.pause_after_rejection(peer).await;
                self.respond(Status::Error, reason.wire_message().as_bytes()).await?;
                return Err(DaemonError::AuthRejected { transport, reason });
            }
        };

        let mut token = vec![0_u8; usize::from(token_len)];
        if token_len > 0 {
            let want = token.len();
            match self.read_exact(&mut token, deadlines, "auth token").await? {
                Filled::Whole => {}
                Filled::Eof(got) => {
                    // The same, one field later: a peer that announced twelve token bytes
                    // and sent three was logged `no token was presented` when a token was
                    // announced.
                    auth.abandoned(transport, peer);
                    return Err(DaemonError::Truncated {
                        doing: "auth token",
                        got,
                        want,
                    });
                }
            }
        }

        match auth.check(Some(&token), transport, peer) {
            AuthOutcome::Accepted | AuthOutcome::NotRequired => {
                self.respond(Status::Ok, b"OK").await?;
                Ok(())
            }
            AuthOutcome::Rejected(reason) => {
                // Before the answer, so the guess and its refusal are not a round trip a
                // caller can repeat at connection speed.
                auth.pause_after_rejection(peer).await;
                self.respond(Status::Error, reason.wire_message().as_bytes()).await?;
                Err(DaemonError::AuthRejected { transport, reason })
            }
        }
    }

    /// Read and throw away `count` bytes, whatever the transport.
    async fn discard(&mut self, count: u64) -> Result<(), DaemonError> {
        let want = usize::try_from(count).unwrap_or(usize::MAX);
        // On the heap: a 16 KiB array here would be copied into every enclosing async
        // frame (`clippy::large_futures`).
        let mut scratch = vec![0_u8; want.min(SKIP_CHUNK)];
        let mut count = count;
        while count > 0 {
            let take = usize::try_from(count).unwrap_or(SKIP_CHUNK).min(SKIP_CHUNK);
            if take == 0 {
                // Only reachable with `SKIP_CHUNK` at zero, and then `count -= 0` spins
                // for ever: `read_exact(&mut [])` is `Filled::Whole` and nothing moves.
                // Breaking makes that a **failing** test rather than a hanging one: the
                // skip stops short, the next header is parsed out of the middle of the
                // payload, and `rpc_unknown_command_is_refused_and_the_connection_continues`
                // says so. A hang that looks like machine load is exactly how a real
                // survivor gets waved through.
                break;
            }
            let Some(slot) = scratch.get_mut(..take) else { break };
            match self
                .read_exact(slot, Deadlines::uniform(self.timeouts().read), "skipped payload")
                .await?
            {
                Filled::Whole => count -= take as u64,
                Filled::Eof(got) => {
                    // Everything already skipped, plus the part-chunk that arrived,
                    // not just the last chunk: the number is in hand, so report the
                    // real one.
                    let skipped = want.saturating_sub(usize::try_from(count).unwrap_or(0));
                    return Err(DaemonError::Truncated {
                        doing: "skipped payload",
                        got: skipped.saturating_add(got),
                        want,
                    });
                }
            }
        }
        Ok(())
    }

    async fn read_exact(
        &mut self,
        buf: &mut [u8],
        deadlines: Deadlines,
        doing: &'static str,
    ) -> Result<Filled, DaemonError> {
        match self {
            Self::Raw(raw) => raw.read_exact(buf, deadlines, doing).await,
            Self::Ws(ws) => ws.read_exact(buf, deadlines, doing).await,
            Self::Http(http) => http.read_exact(buf, deadlines).await,
        }
    }

    async fn send_message(&mut self, parts: &[&[u8]]) -> Result<(), DaemonError> {
        if self.streams().reply_left.is_some() {
            return Err(DaemonError::Stream("a frame inside an open reply"));
        }
        match self {
            Self::Raw(raw) => raw.send_message(parts).await,
            Self::Ws(ws) => ws.send_message(parts).await,
            Self::Http(http) => http.send_message(parts).await,
        }
    }
}

/// Peek the first byte without consuming it (`dfu-remote/main.c:1137`, `MSG_PEEK`).
///
/// `Ok(None)` means the peer closed before sending anything. **Under a deadline**, which
/// is what stops a peer that connects and says nothing from holding the accept loop for
/// ever. With `listen(fd, 1)` and one client at a time, that is the whole of the
/// wedged-listener failure.
async fn peek_first_byte(stream: &TcpStream, within: Option<core::time::Duration>) -> Result<Option<u8>, DaemonError> {
    let mut byte = [0_u8; 1];
    let peek = stream.peek(&mut byte);
    let got = match within {
        Some(limit) => match tokio::time::timeout(limit, peek).await {
            Ok(result) => result?,
            Err(_) => {
                return Err(DaemonError::TimedOut {
                    doing: "first byte",
                    after: limit,
                });
            }
        },
        None => peek.await?,
    };
    Ok((got >= 1).then_some(byte[0]))
}
