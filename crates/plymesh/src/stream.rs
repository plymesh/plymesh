//! Streams of a connection.

use std::fmt;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::endpoint::Handle;
use crate::transport::{ConnectionError, ReadError, WriteError};

/// Why reading or writing failed. [`io::Error`]s of streams contain this.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum StreamError {
    /// The peer gave up sending, for this reason.
    Reset(u64),
    /// The peer does not want more data, for this reason.
    Stopped(u64),
    /// This side has already finished, reset or stopped the stream.
    Finished,
    Connection(ConnectionError),
}

impl fmt::Display for StreamError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Reset(code) => write!(f, "the peer gave up the stream with code {code}"),
            Self::Stopped(code) => write!(f, "the peer stopped reading with code {code}"),
            Self::Finished => f.write_str("the stream was already finished"),
            Self::Connection(e) => write!(f, "connection lost: {e}"),
        }
    }
}

impl std::error::Error for StreamError {}

impl From<StreamError> for io::Error {
    fn from(e: StreamError) -> Self {
        let kind = match e {
            StreamError::Reset(_) => io::ErrorKind::ConnectionReset,
            StreamError::Stopped(_) => io::ErrorKind::BrokenPipe,
            StreamError::Finished => io::ErrorKind::NotConnected,
            StreamError::Connection(ConnectionError::TimedOut) => io::ErrorKind::TimedOut,
            StreamError::Connection(_) => io::ErrorKind::ConnectionAborted,
        };
        io::Error::new(kind, e)
    }
}

fn poll_write_result<T>(r: Result<T, WriteError>) -> Poll<Result<T, StreamError>> {
    Poll::Ready(match r {
        Ok(v) => Ok(v),
        Err(WriteError::Blocked) => return Poll::Pending,
        Err(WriteError::Stopped(code)) => Err(StreamError::Stopped(code)),
        Err(WriteError::Finished) => Err(StreamError::Finished),
        Err(WriteError::Connection(e)) => Err(StreamError::Connection(e)),
    })
}

/// The sending half of a stream. Write with [`AsyncWriteExt`](tokio::io::AsyncWriteExt).
///
/// Dropping it before [`finish`](Self::finish) gives up the stream, and the peer may lose
/// data that it has not read yet.
pub struct SendStream {
    connection: Arc<Handle>,
    id: u64,
    finished: bool,
}

impl SendStream {
    pub(crate) fn new(connection: Arc<Handle>, id: u64) -> Self {
        Self { connection, id, finished: false }
    }

    /// Which class of the [`Policy`](crate::Policy) the stream belongs to. Without this it is
    /// `interactive` or `bulk`, depending on how much is sent. The policy may contain any
    /// other name. If it does not, nothing changes.
    ///
    /// This is for what this side sends. The peer decides for the other direction.
    pub fn set_class(&self, class: &str) {
        let id = self.id;
        self.connection.with(|c| c.set_class(Some(id), class));
    }

    /// Ends the stream. Everything written before still arrives, even if this and the
    /// [`Connection`](crate::Connection) are dropped, unless the network or the peer
    /// fails. Use [`delivered`](Self::delivered) to be sure.
    pub fn finish(&mut self) -> Result<(), StreamError> {
        let id = self.id;
        match poll_write_result(self.connection.with(|c| c.finish(id))) {
            Poll::Ready(r) => {
                self.finished |= r.is_ok();
                r
            }
            Poll::Pending => unreachable!("finishing never waits"),
        }
    }

    /// Waits after [`finish`](Self::finish) until the peer's endpoint has received
    /// everything. Its application may not have read it yet.
    pub async fn delivered(&mut self) -> Result<(), StreamError> {
        if !self.finished {
            return Err(StreamError::Finished);
        }
        let (connection, id) = (&self.connection, self.id);
        std::future::poll_fn(|cx| {
            poll_write_result(connection.with(|c| c.wait_finished(id, cx.waker())))
        })
        .await
    }

    /// Gives up the stream and tells the peer the reason.
    pub fn reset(&mut self, code: u64) {
        self.finished = true;
        let id = self.id;
        self.connection.with(|c| c.reset(id, code));
    }
}

impl Drop for SendStream {
    fn drop(&mut self) {
        if !self.finished {
            self.reset(0);
        }
        let id = self.id;
        self.connection.with(|c| c.release(id));
    }
}

impl AsyncWrite for SendStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let id = self.id;
        poll_write_result(self.connection.with(|c| c.write(id, buf, cx.waker())))
            .map_err(Into::into)
    }

    /// Nothing is held back, so this does nothing.
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    /// The same as [`finish`](Self::finish).
    fn poll_shutdown(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.finished {
            return Poll::Ready(Ok(()));
        }
        Poll::Ready(self.finish().map_err(Into::into))
    }
}

/// The receiving half of a stream. Read with [`AsyncReadExt`](tokio::io::AsyncReadExt).
///
/// Dropping it before the end tells the peer to stop sending.
pub struct RecvStream {
    connection: Arc<Handle>,
    id: u64,
    ended: bool,
}

impl RecvStream {
    pub(crate) fn new(connection: Arc<Handle>, id: u64) -> Self {
        Self { connection, id, ended: false }
    }

    /// Stops reading and tells the peer the reason.
    pub fn stop(&mut self, code: u64) {
        let id = self.id;
        self.connection.with(|c| c.stop(id, code));
    }
}

impl Drop for RecvStream {
    fn drop(&mut self) {
        if !self.ended {
            self.stop(0);
        }
    }
}

impl AsyncRead for RecvStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.ended || buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let (id, out) = (self.id, buf.initialize_unfilled());
        let e = match self.connection.with(|c| c.read(id, out, cx.waker())) {
            Ok(n) => {
                self.ended = n == 0;
                buf.advance(n);
                return Poll::Ready(Ok(()));
            }
            Err(ReadError::Blocked) => return Poll::Pending,
            Err(ReadError::Reset(code)) => StreamError::Reset(code),
            Err(ReadError::Finished) => StreamError::Finished,
            Err(ReadError::Connection(e)) => StreamError::Connection(e),
        };
        Poll::Ready(Err(e.into()))
    }
}

impl fmt::Debug for SendStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SendStream").field("id", &self.id).finish_non_exhaustive()
    }
}

impl fmt::Debug for RecvStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecvStream").field("id", &self.id).finish_non_exhaustive()
    }
}
