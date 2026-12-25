//! TCP connections, which carry packets either as they are or inside a WebSocket
//! connection over TLS. The first byte tells which: packets start with their length, which
//! is at most 1232, and TLS starts with 22.

use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;

use plymesh_proto::carrier::{Framing, Remote};
use plymesh_proto::listener::{Limits, Rates};
use plymesh_proto::websocket::{Request, Side, client_config, head_len, respond, server_name};
use rustls::ServerConfig;
use rustls::crypto::aws_lc_rs::default_provider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, split};
use tokio::net::TcpStream;
use tokio_rustls::{TlsAcceptor, TlsConnector};

use crate::config::Tls;
use crate::core::Target;
use crate::front::{Again, Pipe};

const TLS_HANDSHAKE: u8 = 22;

/// A connection that is ready for packets.
pub struct Opened {
    pub reader: Box<dyn AsyncRead + Send + Unpin>,
    pub writer: Box<dyn AsyncWrite + Send + Unpin>,
    pub framing: Framing,
    /// What was read already.
    pub received: Vec<u8>,
}

pub enum Accepted {
    Tcp(TcpStream),
    /// By another program.
    Front(Box<dyn Pipe>),
}

/// Finds out what a connection carries.
#[derive(Clone)]
pub struct Opener {
    tls: TlsAcceptor,
    /// TLS costs processor time before the node has shown who it is.
    rates: Arc<Mutex<Rates>>,
    start: Instant,
}

impl Opener {
    pub fn new(tls: Option<&Tls>) -> io::Result<Self> {
        Ok(Self {
            tls: TlsAcceptor::from(Arc::new(server_config(tls)?)),
            rates: Arc::new(Mutex::new(Rates::new(&Limits::default()))),
            start: Instant::now(),
        })
    }

    fn allows_tls(&self, addr: SocketAddr) -> bool {
        let mut rates = self.rates.lock().unwrap_or_else(PoisonError::into_inner);
        rates.take(&Remote::Stream { addr, connection: 0 }, self.start.elapsed())
    }

    pub async fn open(&self, stream: Accepted, addr: SocketAddr) -> io::Result<Opened> {
        match stream {
            Accepted::Tcp(stream) => {
                let mut first = [0];
                if stream.peek(&mut first).await? == 0 {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
                if first[0] == TLS_HANDSHAKE {
                    return self.open_tls(stream, addr).await;
                }
                let (reader, writer) = stream.into_split();
                let (reader, writer) = (Box::new(reader), Box::new(writer));
                Ok(Opened { reader, writer, framing: Framing::Tcp, received: Vec::new() })
            }
            Accepted::Front(mut stream) => {
                let first = stream.read_u8().await?;
                if first == TLS_HANDSHAKE {
                    return self.open_tls(Again::new(first, stream), addr).await;
                }
                let (reader, writer) = split(stream);
                let (reader, writer) = (Box::new(reader), Box::new(writer));
                Ok(Opened { reader, writer, framing: Framing::Tcp, received: vec![first] })
            }
        }
    }

    async fn open_tls(&self, stream: impl Pipe + 'static, addr: SocketAddr) -> io::Result<Opened> {
        if !self.allows_tls(addr) {
            return Err(io::Error::other("too many TLS connections"));
        }
        let mut stream = self.tls.accept(stream).await?;
        let mut received = Vec::new();
        let len = loop {
            if let Some(len) = head_len(&received).map_err(io::Error::other)? {
                break len;
            }
            if stream.read_buf(&mut received).await? == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
        };
        let answer = respond(&received[..len]);
        let (Ok(bytes) | Err(bytes)) = &answer;
        stream.write_all(bytes).await?;
        stream.flush().await?;
        if answer.is_err() {
            stream.shutdown().await?;
            return Err(io::Error::other("not a request for this relay"));
        }
        received.drain(..len);
        let (reader, writer) = split(stream);
        let framing = Framing::WebSocket(Side::Server);
        Ok(Opened { reader: Box::new(reader), writer: Box::new(writer), framing, received })
    }
}

/// Connects to another relay.
pub async fn connect(target: Target, websocket: bool) -> io::Result<Opened> {
    let stream = TcpStream::connect(target.addr).await?;
    stream.set_nodelay(true)?;
    let mut received = Vec::new();
    if !websocket {
        let (reader, writer) = stream.into_split();
        let (reader, writer) = (Box::new(reader), Box::new(writer));
        return Ok(Opened { reader, writer, framing: Framing::Tcp, received });
    }
    let config = client_config().map_err(io::Error::other)?;
    let name = server_name(&target.host, target.addr);
    let mut tls = TlsConnector::from(Arc::new(config)).connect(name, stream).await?;
    let (request, bytes) = Request::new(&target.host).map_err(io::Error::other)?;
    tls.write_all(&bytes).await?;
    tls.flush().await?;
    let len = loop {
        if let Some(len) = head_len(&received).map_err(io::Error::other)? {
            break len;
        }
        if tls.read_buf(&mut received).await? == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
    };
    request.check(&received[..len]).map_err(io::Error::other)?;
    received.drain(..len);
    let (reader, writer) = split(tls);
    let framing = Framing::WebSocket(Side::Client);
    Ok(Opened { reader: Box::new(reader), writer: Box::new(writer), framing, received })
}

/// Nodes do not look at the certificate, because the packets inside are protected by
/// themselves. It only matters to programs on the way that inspect connections.
fn server_config(tls: Option<&Tls>) -> io::Result<ServerConfig> {
    let (certificates, key) = match tls {
        Some(tls) => read_files(tls)?,
        None => {
            let generated = rcgen::generate_simple_self_signed(vec!["localhost".into()]);
            let generated = generated.map_err(io::Error::other)?;
            let key = generated.signing_key.serialize_der();
            (vec![generated.cert.into()], PrivateKeyDer::Pkcs8(key.into()))
        }
    };
    let config = ServerConfig::builder_with_provider(Arc::new(default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .and_then(|c| c.with_no_client_auth().with_single_cert(certificates, key));
    let mut config =
        config.map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("[tls]: {e}")))?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    // Nodes do not resume sessions.
    config.send_tls13_tickets = 0;
    Ok(config)
}

fn read_files(tls: &Tls) -> io::Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
    let named = |path: &std::path::Path, e: &dyn std::fmt::Display| {
        io::Error::new(io::ErrorKind::InvalidInput, format!("{}: {e}", path.display()))
    };
    let certificates = CertificateDer::pem_file_iter(&tls.certificate)
        .and_then(Iterator::collect::<Result<Vec<_>, _>>)
        .map_err(|e| named(&tls.certificate, &e))?;
    let key = PrivateKeyDer::from_pem_file(&tls.key).map_err(|e| named(&tls.key, &e))?;
    Ok((certificates, key))
}
