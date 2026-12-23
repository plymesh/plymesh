//! Connects to a relay in a way that looks like HTTPS, for networks that let nothing else
//! through.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use plymesh_proto::websocket::{Request, head_len};
use rustls::client::Resumption;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::crypto::aws_lc_rs::{default_provider, kx_group};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

pub type Stream = TlsStream<TcpStream>;

/// Opens a WebSocket connection. The host is the one the user has given, with the port.
/// Also returns what came after the answer of the relay.
pub async fn open(stream: TcpStream, host: &str) -> io::Result<(Stream, Vec<u8>)> {
    let connector = TlsConnector::from(Arc::new(config()?));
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

/// Some networks only allow names, which are visible from outside. There is none if the
/// user has given an IP address.
fn server_name(host: &str, addr: SocketAddr) -> ServerName<'static> {
    let name = host.rsplit_once(':').map_or(host, |(name, _)| name);
    ServerName::try_from(name.to_owned()).unwrap_or(ServerName::IpAddress(addr.ip().into()))
}

/// Protects nothing, and must not be used where that matters.
///
/// The packets inside are encrypted, and they prove that this is the right relay. Whoever
/// is between can see no more than with TCP. So any certificate will do, which lets the
/// relay work without one from a known authority, and also in networks that decrypt and
/// inspect all connections.
fn config() -> io::Result<ClientConfig> {
    let provider = CryptoProvider {
        // Some networks lose the long first message of a post-quantum key exchange. The
        // one inside is divided into small packets.
        kx_groups: vec![kx_group::X25519, kx_group::SECP256R1, kx_group::SECP384R1],
        ..default_provider()
    };
    let verifier = AnyCertificate(provider.signature_verification_algorithms.supported_schemes());
    let mut config = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(io::Error::other)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    config.resumption = Resumption::disabled();
    Ok(config)
}

#[derive(Debug)]
struct AnyCertificate(Vec<SignatureScheme>);

impl ServerCertVerifier for AnyCertificate {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_come_from_the_host() {
        let addr: SocketAddr = "192.0.2.1:443".parse().unwrap();
        let name = |host| server_name(host, addr).to_str().into_owned();
        assert_eq!(name("relay.example.com:443"), "relay.example.com");
        for host in ["192.0.2.1:443", "[2001:db8::1]:443", "not a name:443"] {
            assert!(matches!(server_name(host, addr), ServerName::IpAddress(_)), "{host}");
        }
        assert_eq!(name("192.0.2.7:443"), "192.0.2.7");
    }
}
