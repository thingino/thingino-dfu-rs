//! The two ends an image can stream through, so that no frontend has to hold one.
//!
//! [`ops::read_to`](crate::ops::read_to) and [`ops::verify_with`](crate::ops::verify_with)
//! hand an upload to an [`AsyncSink`]; [`ops::write_from`](crate::ops::write_from) and
//! [`ops::bootstrap_from`](crate::ops::bootstrap_from) take a download from an
//! [`AsyncSource`]. They are async so a frontend can put a socket behind them: the daemon
//! on an ESP32 has a few hundred kilobytes of RAM, and a 256 MiB NAND alt passes through
//! it a block at a time. The slice- and `Write`-based operations are these with
//! [`SliceSource`] and [`SyncSink`] plugged in, so there is one sequence of each.

use std::io;

/// Where an upload's bytes go.
#[allow(
    async_fn_in_trait,
    reason = "AGENTS.md D1: ?Send is the point, and no async_trait crate"
)]
pub trait AsyncSink {
    /// Take all of `data`, or fail.
    ///
    /// # Errors
    /// Whatever the destination reports; the operation stops there.
    async fn write_all(&mut self, data: &[u8]) -> io::Result<()>;
}

/// Where a download's bytes come from.
#[allow(
    async_fn_in_trait,
    reason = "AGENTS.md D1: ?Send is the point, and no async_trait crate"
)]
pub trait AsyncSource {
    /// Fill `buf` completely, or fail. Running out first is
    /// [`io::ErrorKind::UnexpectedEof`].
    ///
    /// # Errors
    /// Whatever the origin reports, or the early end.
    async fn read_exact(&mut self, buf: &mut [u8]) -> io::Result<()>;

    /// The most a reader should hold of this source at once, when that must be less than
    /// its own unit of work. A frontend streams an image because it cannot hold one, and
    /// a 64 KiB bootrom chunk held on its behalf fails on a microcontroller with no
    /// external RAM. `None`, the default, leaves the reader its own chunking.
    fn hold_at_most(&self) -> Option<usize> {
        None
    }
}

/// A synchronous writer as a sink: what [`ops::read`](crate::ops::read) has always taken.
pub struct SyncSink<'a>(pub &'a mut dyn io::Write);

impl core::fmt::Debug for SyncSink<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SyncSink")
    }
}

impl AsyncSink for SyncSink<'_> {
    async fn write_all(&mut self, data: &[u8]) -> io::Result<()> {
        self.0.write_all(data)
    }
}

/// A slice as a source: what [`ops::write`](crate::ops::write) and
/// [`ops::bootstrap`](crate::ops::bootstrap) have always taken.
#[derive(Debug, Clone)]
pub struct SliceSource<'a> {
    rest: &'a [u8],
    hold: Option<usize>,
}

impl<'a> SliceSource<'a> {
    /// A source that yields `data` and then ends.
    #[must_use]
    pub const fn new(data: &'a [u8]) -> Self {
        Self { rest: data, hold: None }
    }

    /// The same source, read at most `bytes` at a time: whoever streams from it then
    /// holds a piece of that size rather than a copy of the whole slice.
    #[must_use]
    pub const fn held_to(self, bytes: usize) -> Self {
        Self {
            rest: self.rest,
            hold: Some(bytes),
        }
    }

    /// How many bytes are left.
    #[must_use]
    pub const fn remaining(&self) -> usize {
        self.rest.len()
    }
}

impl AsyncSource for SliceSource<'_> {
    async fn read_exact(&mut self, buf: &mut [u8]) -> io::Result<()> {
        let Some((head, tail)) = self.rest.split_at_checked(buf.len()) else {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!("{} bytes wanted, {} left", buf.len(), self.rest.len()),
            ));
        };
        buf.copy_from_slice(head);
        self.rest = tail;
        Ok(())
    }

    fn hold_at_most(&self) -> Option<usize> {
        self.hold
    }
}

/// Bytes held as separate pieces, yielded in order as one stream: an image received a
/// piece at a time and never joined, because a device without external RAM may have no
/// single block as large as the whole of it.
#[derive(Debug, Clone)]
pub struct PieceSource<'a> {
    pieces: &'a [Vec<u8>],
    /// The piece size they were cut to, which is what a reader may hold of them.
    hold: usize,
    /// The piece being read and how far into it.
    piece: usize,
    offset: usize,
}

impl<'a> PieceSource<'a> {
    /// A source that yields every byte of `pieces`, in order, and then ends; `hold` is
    /// the size they were cut to (the last may be shorter).
    #[must_use]
    pub const fn new(pieces: &'a [Vec<u8>], hold: usize) -> Self {
        Self {
            pieces,
            hold,
            piece: 0,
            offset: 0,
        }
    }
}

impl AsyncSource for PieceSource<'_> {
    async fn read_exact(&mut self, mut buf: &mut [u8]) -> io::Result<()> {
        while !buf.is_empty() {
            let Some(rest) = self.pieces.get(self.piece).and_then(|piece| piece.get(self.offset..)) else {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "the pieces ran out"));
            };
            if rest.is_empty() {
                self.piece += 1;
                self.offset = 0;
                continue;
            }
            let n = rest.len().min(buf.len());
            let (head, tail) = buf.split_at_mut(n);
            head.copy_from_slice(&rest[..n]);
            self.offset += n;
            buf = tail;
        }
        Ok(())
    }

    /// One piece: whoever reads it holds no more than the pieces already are.
    fn hold_at_most(&self) -> Option<usize> {
        Some(self.hold)
    }
}

/// A source that yields `inner`'s first `len` bytes and then zeros up to `padded`: the
/// bootrom takes images padded to [`STAGE1_ALIGN`](crate::bootrom::STAGE1_ALIGN), and a
/// streamed image is padded on the way through rather than copied to be padded.
#[derive(Debug)]
pub struct Padded<'s, S> {
    inner: &'s mut S,
    real_left: usize,
}

impl<'s, S: AsyncSource> Padded<'s, S> {
    /// `inner` has `len` real bytes; the rest of what is read is zero.
    #[must_use]
    pub const fn new(inner: &'s mut S, len: usize) -> Self {
        Self { inner, real_left: len }
    }
}

impl<S: AsyncSource> AsyncSource for Padded<'_, S> {
    async fn read_exact(&mut self, buf: &mut [u8]) -> io::Result<()> {
        let real = self.real_left.min(buf.len());
        let (head, tail) = buf.split_at_mut(real);
        self.inner.read_exact(head).await?;
        self.real_left -= real;
        tail.fill(0);
        Ok(())
    }

    fn hold_at_most(&self) -> Option<usize> {
        self.inner.hold_at_most()
    }
}

#[cfg(test)]
mod tests {
    use std::io;

    use tdfu_usb::mock::block_on;

    use super::{AsyncSink, AsyncSource, Padded, SliceSource, SyncSink};

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn a_slice_source_yields_its_bytes_in_order_and_then_ends() -> TestResult {
        let mut source = SliceSource::new(b"abcdef");
        let mut first = [0_u8; 4];
        block_on(source.read_exact(&mut first))?;
        assert_eq!(&first, b"abcd");
        assert_eq!(source.remaining(), 2);

        let mut too_much = [0_u8; 3];
        let ended = block_on(source.read_exact(&mut too_much));
        assert_eq!(ended.map_err(|err| err.kind()), Err(io::ErrorKind::UnexpectedEof));
        assert_eq!(source.remaining(), 2, "a failed read takes nothing");
        Ok(())
    }

    #[test]
    fn a_sync_sink_passes_everything_to_its_writer() -> TestResult {
        let mut out = Vec::new();
        let mut sink = SyncSink(&mut out);
        block_on(sink.write_all(b"one "))?;
        block_on(sink.write_all(b"two"))?;
        assert_eq!(out, b"one two");
        Ok(())
    }

    /// Padding a source keeps what it asked about being held, or a padded U-Boot would be
    /// chunked as though the frontend had room for a whole chunk.
    #[test]
    fn padding_keeps_the_hold_hint() {
        struct Tight;
        impl AsyncSource for Tight {
            async fn read_exact(&mut self, _buf: &mut [u8]) -> io::Result<()> {
                Ok(())
            }
            fn hold_at_most(&self) -> Option<usize> {
                Some(4096)
            }
        }
        let mut tight = Tight;
        assert_eq!(Padded::new(&mut tight, 10).hold_at_most(), Some(4096));
        let mut slice = SliceSource::new(b"abc");
        assert_eq!(Padded::new(&mut slice, 3).hold_at_most(), None);
    }

    #[test]
    fn padding_is_zeros_after_the_real_bytes_across_any_split() -> TestResult {
        let mut inner = SliceSource::new(b"abcde");
        let mut padded = Padded::new(&mut inner, 5);
        let mut first = [0xAA_u8; 3];
        block_on(padded.read_exact(&mut first))?;
        let mut second = [0xAA_u8; 5];
        block_on(padded.read_exact(&mut second))?;
        assert_eq!(&first, b"abc");
        assert_eq!(&second, b"de\0\0\0");
        assert_eq!(inner.remaining(), 0);
        Ok(())
    }
}
