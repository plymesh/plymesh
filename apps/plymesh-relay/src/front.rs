//! Connections that another program on this computer has accepted for the relay, for example one
//! that brings packets here in a way of its own, or a load balancer.
//!
//! Each connection starts with a header of the PROXY protocol, version 1 or 2, that tells where it
//! comes from. Then follows the same as in a TCP connection that nodes start themselves.

use std::fmt;
use std::io::{self, ErrorKind};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
#[cfg(unix)]
use std::path::Path;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::net::TcpListener;
#[cfg(unix)]
use tokio::net::UnixListener;
use tokio::sync::Semaphore;
use tokio::time::{sleep, timeout};
use tracing::{debug, warn};

/// Any connection that carries bytes in both directions.
pub trait Pipe: AsyncRead + AsyncWrite + Send + Unpin {}

impl<T: AsyncRead + AsyncWrite + Send + Unpin> Pipe for T {}

/// Where the other program connects to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Address {
    /// Only of this computer. Any program on it can claim to pass on a connection.
    Tcp(SocketAddr),
    /// The permissions of the directory decide who can connect.
    Unix(PathBuf),
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tcp(addr) => addr.fmt(f),
            Self::Unix(path) => write!(f, "unix:{}", path.display()),
        }
    }
}

impl std::str::FromStr for Address {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        if let Some(path) = s.strip_prefix("unix:") {
            return match cfg!(unix) && !path.is_empty() {
                true => Ok(Self::Unix(path.into())),
                false => Err("there are no such sockets on this system".into()),
            };
        }
        match s.parse::<SocketAddr>() {
            Ok(addr) if addr.ip().is_loopback() => Ok(Self::Tcp(addr)),
            Ok(_) => Err("it must be an address of this computer, for example 127.0.0.1".into()),
            Err(_) => Err(format!("{s:?} is neither an address with a port nor unix:<path>")),
        }
    }
}

pub enum Listener {
    Tcp(TcpListener),
    #[cfg(unix)]
    Unix(UnixListener, PathBuf),
}

impl Drop for Listener {
    fn drop(&mut self) {
        #[cfg(unix)]
        if let Self::Unix(_, path) = self {
            let _ = std::fs::remove_file(path);
        }
    }
}

/// For the header. The other program knows it before it connects.
const PATIENCE: Duration = Duration::from_secs(3);
/// Connections that have not sent their header yet.
const MAX_WAITING: usize = 256;

impl Listener {
    pub fn new(address: &Address) -> io::Result<Self> {
        match address {
            Address::Tcp(addr) => {
                let listener = std::net::TcpListener::bind(addr)?;
                listener.set_nonblocking(true)?;
                TcpListener::from_std(listener).map(Self::Tcp)
            }
            #[cfg(unix)]
            Address::Unix(path) => Self::unix(path),
            #[cfg(not(unix))]
            Address::Unix(_) => Err(ErrorKind::Unsupported.into()),
        }
    }

    #[cfg(unix)]
    fn unix(path: &Path) -> io::Result<Self> {
        use std::os::unix::fs::{FileTypeExt, PermissionsExt};
        // One that nobody listens on any more is in the way.
        let is_socket = std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_socket());
        if is_socket {
            match std::os::unix::net::UnixStream::connect(path) {
                Err(e) if e.kind() == ErrorKind::ConnectionRefused => std::fs::remove_file(path)?,
                _ => return Err(ErrorKind::AddrInUse.into()),
            }
        }
        let listener = UnixListener::bind(path)?;
        // The other program may have another user, but should share a group.
        std::fs::set_permissions(path, PermissionsExt::from_mode(0o660))?;
        Ok(Self::Unix(listener, path.into()))
    }

    /// Where it listens, if this is over TCP.
    pub fn local_addr(&self) -> Option<SocketAddr> {
        match self {
            Self::Tcp(l) => l.local_addr().ok(),
            #[cfg(unix)]
            Self::Unix(..) => None,
        }
    }

    async fn accept_one(&self) -> io::Result<Box<dyn Pipe>> {
        match self {
            Self::Tcp(l) => {
                let (stream, _) = l.accept().await?;
                let _ = stream.set_nodelay(true);
                Ok(Box::new(stream))
            }
            #[cfg(unix)]
            Self::Unix(l, _) => Ok(Box::new(l.accept().await?.0)),
        }
    }

    /// Calls `on_connection` with every connection after its header.
    pub async fn accept<F>(self, on_connection: impl Fn(Box<dyn Pipe>, SocketAddr) -> F)
    where
        F: Future<Output = ()> + Send + 'static,
    {
        let waiting = Arc::new(Semaphore::new(MAX_WAITING));
        let on_connection = Arc::new(on_connection);
        let mut tasks = tokio::task::JoinSet::new();
        let (sender, mut ready) = tokio::sync::mpsc::channel(1);
        loop {
            let permit = waiting.clone().acquire_owned();
            tokio::select! {
                Some(_) = tasks.join_next() => {}
                Some((stream, from)) = ready.recv() => on_connection(stream, from).await,
                accepted = async { (permit.await, self.accept_one().await) } => {
                    let mut stream = match accepted.1 {
                        Ok(stream) => stream,
                        Err(error) => {
                            warn!(%error, "accepting a connection failed");
                            sleep(Duration::from_millis(100)).await;
                            continue;
                        }
                    };
                    let sender = sender.clone();
                    tasks.spawn(async move {
                        let _permit = accepted.0;
                        match timeout(PATIENCE, read_header(&mut stream)).await {
                            Ok(Ok(Some(from))) => drop(sender.send((stream, from)).await),
                            // The other program only checks whether the relay is there.
                            Ok(Ok(None)) => {}
                            Ok(Err(error)) => warn!(%error, "not a header of the PROXY protocol"),
                            Err(_) => debug!("no header of the PROXY protocol"),
                        }
                    });
                }
            }
        }
    }
}

const SIGNATURE: &[u8; 12] = b"\r\n\r\n\0\r\nQUIT\n";
/// Longest header of version 1, with its end.
const MAX_LINE: usize = 107;
/// Longest header of version 2 without its beginning. There may be additions, for example a
/// certificate.
const MAX_ADDITIONS: usize = 4096;

fn invalid(text: &'static str) -> io::Error {
    io::Error::new(ErrorKind::InvalidData, text)
}

/// Where a connection comes from, or nothing if it is from the other program itself.
async fn read_header(stream: &mut (impl AsyncRead + Unpin)) -> io::Result<Option<SocketAddr>> {
    let mut start = [0; SIGNATURE.len()];
    stream.read_exact(&mut start).await?;
    if start == *SIGNATURE {
        return read_binary(stream).await;
    }
    if !start.starts_with(b"PROXY ") {
        return Err(invalid("unknown beginning"));
    }
    // Nothing after the line belongs to it. The shortest one is longer than the beginning.
    let mut line = start.to_vec();
    while !line.ends_with(b"\r\n") {
        if line.len() == MAX_LINE {
            return Err(invalid("the line is too long"));
        }
        line.push(stream.read_u8().await?);
    }
    let line = str::from_utf8(&line).map_err(|_| invalid("not a text"))?;
    let mut words = line.trim_end_matches("\r\n").split(' ').skip(1);
    let (family, source) = (words.next().unwrap_or_default(), words.next());
    let _destination = words.next();
    let port = words.next().and_then(|p| p.parse::<u16>().ok());
    let ip = match (family, source) {
        ("TCP4", Some(ip)) => ip.parse::<Ipv4Addr>().ok().map(IpAddr::from),
        ("TCP6", Some(ip)) => ip.parse::<Ipv6Addr>().ok().map(IpAddr::from),
        _ => return Err(invalid("the source is not known")),
    };
    match (ip, port) {
        (Some(ip), Some(_)) => Ok(Some(source_of(ip))),
        _ => Err(invalid("the source is damaged")),
    }
}

/// Version 2, after its signature.
async fn read_binary(stream: &mut (impl AsyncRead + Unpin)) -> io::Result<Option<SocketAddr>> {
    const LOCAL: u8 = 0x20;
    const PROXY: u8 = 0x21;
    let (command, family) = (stream.read_u8().await?, stream.read_u8().await?);
    let len = usize::from(stream.read_u16().await?);
    if len > MAX_ADDITIONS {
        return Err(invalid("too long"));
    }
    let mut rest = vec![0; len];
    stream.read_exact(&mut rest).await?;
    match command {
        LOCAL => return Ok(None),
        PROXY => {}
        _ => return Err(invalid("unknown version or command")),
    }
    // How the connection came to the other program does not matter. The addresses are those of the
    // source and the destination, and then their ports.
    let ip = match family >> 4 {
        1 if len >= 12 => rest.first_chunk().map(|ip: &[u8; 4]| IpAddr::from(*ip)),
        2 if len >= 36 => rest.first_chunk().map(|ip: &[u8; 16]| IpAddr::from(*ip)),
        _ => return Err(invalid("the source is not known")),
    };
    ip.map(|ip| Some(source_of(ip))).ok_or(invalid("the source is damaged"))
}

/// Without a port, because nobody can reach the node there: this is only for limits and logs.
fn source_of(ip: IpAddr) -> SocketAddr {
    SocketAddr::new(ip.to_canonical(), 0)
}

/// Gives back what was read already.
pub struct Again<S> {
    first: Option<u8>,
    inner: S,
}

impl<S> Again<S> {
    pub fn new(first: u8, inner: S) -> Self {
        Self { first: Some(first), inner }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Again<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() > 0
            && let Some(first) = self.first.take()
        {
            buf.put_slice(&[first]);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Again<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn read(header: &[u8]) -> io::Result<Option<SocketAddr>> {
        // What follows must stay there.
        let all = [header, b"rest"].concat();
        let mut left = &all[..];
        let from = read_header(&mut left).await?;
        assert_eq!(left, b"rest");
        Ok(from)
    }

    fn binary(command: u8, family: u8, rest: &[u8]) -> Vec<u8> {
        let len = u16::try_from(rest.len()).unwrap().to_be_bytes();
        [&SIGNATURE[..], &[command, family], &len, rest].concat()
    }

    #[tokio::test]
    async fn both_versions_tell_the_source() {
        let v4 = Some("192.0.2.7:0".parse().unwrap());
        let v6 = Some("[2001:db8::7]:0".parse().unwrap());
        assert_eq!(read(b"PROXY TCP4 192.0.2.7 10.0.0.1 40000 443\r\n").await.unwrap(), v4);
        assert_eq!(read(b"PROXY TCP6 2001:db8::7 ::1 40000 443\r\n").await.unwrap(), v6);
        assert_eq!(read(b"PROXY TCP6 ::ffff:192.0.2.7 ::1 40000 443\r\n").await.unwrap(), v4);
        let addresses = [&[192, 0, 2, 7, 10, 0, 0, 1, 0x9c, 0x40, 1, 0xbb][..], b"more"].concat();
        assert_eq!(read(&binary(0x21, 0x11, &addresses)).await.unwrap(), v4);
        let ip: Ipv6Addr = "2001:db8::7".parse().unwrap();
        let addresses = [&ip.octets()[..], &[0; 20]].concat();
        assert_eq!(read(&binary(0x21, 0x21, &addresses)).await.unwrap(), v6);
        assert_eq!(read(&binary(0x20, 0, &[])).await.unwrap(), None);
    }

    #[tokio::test]
    async fn other_beginnings_are_refused() {
        let long = [b"PROXY TCP4 ", &[b'1'; 200][..], b"\r\n"].concat();
        for bad in [
            &b"PROXY UNKNOWN\r\n"[..],
            b"PROXY TCP4 2001:db8::7 ::1 1 2\r\n",
            b"PROXY TCP4 192.0.2.7 10.0.0.1 70000 443\r\n",
            b"PROXY TCP4 192.0.2.7\r\n",
            b"GET / HTTP/1.1\r\n\r\n",
            &long,
            &binary(0x21, 0x31, &[0; 216]),
            &binary(0x21, 0x11, &[0; 11]),
            &binary(0x31, 0x11, &[0; 12]),
            &binary(0x21, 0x11, &[0; MAX_ADDITIONS + 1]),
            &SIGNATURE[..5],
        ] {
            assert!(read(bad).await.is_err(), "{:?}", String::from_utf8_lossy(bad));
        }
    }

    #[test]
    fn only_this_computer_can_connect() {
        for good in ["127.0.0.1:4430", "[::1]:0"] {
            assert_eq!(good.parse::<Address>().unwrap().to_string(), good);
        }
        for bad in ["0.0.0.0:4430", "192.0.2.1:1", "localhost:1", "127.0.0.1", "", "unix:"] {
            assert!(bad.parse::<Address>().is_err(), "{bad}");
        }
        assert_eq!("unix:/run/x".parse::<Address>().is_ok(), cfg!(unix));
    }
}
