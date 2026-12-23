//! TCP connections, which carry packets either as they are or inside a WebSocket
//! connection over TLS. The first byte tells which: packets start with their length, which
//! is at most 1217, and TLS starts with 22.

use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;

use plymesh_proto::carrier::{Framing, Remote};
use plymesh_proto::listener::{Limits, Rates};
use plymesh_proto::websocket::{Side, head_len, respond};
use rustls::ServerConfig;
use rustls::crypto::aws_lc_rs::default_provider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, split};
use tokio::net::TcpStream;
use tokio_rustls::TlsAcceptor;

use crate::config::Tls;

const TLS_HANDSHAKE: u8 = 22;

/// A connection that is ready for packets.
pub struct Opened {
    pub reader: Box<dyn AsyncRead + Send + Unpin>,
    pub writer: Box<dyn AsyncWrite + Send + Unpin>,
    pub framing: Framing,
    /// What was read already.
    pub received: Vec<u8>,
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

    pub async fn open(&self, stream: TcpStream, addr: SocketAddr) -> io::Result<Opened> {
        let mut first = [0];
        if stream.peek(&mut first).await? == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        if first[0] != TLS_HANDSHAKE {
            let (reader, writer) = stream.into_split();
            return Ok(Opened {
                reader: Box::new(reader),
                writer: Box::new(writer),
                framing: Framing::Tcp,
                received: Vec::new(),
            });
        }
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
