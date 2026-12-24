//! Connects to a relay in a way that looks like HTTPS, for networks that let nothing else
//! through.

use std::io;
use std::sync::Arc;

use plymesh_proto::websocket::{Request, client_config, head_len, server_name};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

pub type Stream = TlsStream<TcpStream>;

/// Opens a WebSocket connection. The host is the one the user has given, with the port.
/// Also returns what came after the answer of the relay.
pub async fn open(stream: TcpStream, host: &str) -> io::Result<(Stream, Vec<u8>)> {
    let connector = TlsConnector::from(Arc::new(client_config().map_err(io::Error::other)?));
    let mut stream = connector.connect(server_name(host, stream.peer_addr()?), stream).await?;
    let (request, bytes) = Request::new(host).map_err(io::Error::other)?;
    stream.write_all(&bytes).await?;
    stream.flush().await?;
    let mut received = Vec::new();
    loop {
        if let Some(len) = head_len(&received).map_err(io::Error::other)? {
            request.check(&received[..len]).map_err(io::Error::other)?;
            received.drain(..len);
            return Ok((stream, received));
        }
        if stream.read_buf(&mut received).await? == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
    }
}
