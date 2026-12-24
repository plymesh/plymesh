//! The TLS connection around a WebSocket connection, for the side that connects.

use std::net::SocketAddr;
use std::sync::Arc;

use rustls::client::Resumption;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::crypto::aws_lc_rs::{default_provider, kx_group};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};

/// Some networks only allow names, which are visible from outside. There is none if the
/// user has given an IP address.
pub fn server_name(host: &str, addr: SocketAddr) -> ServerName<'static> {
    let name = host.rsplit_once(':').map_or(host, |(name, _)| name);
    ServerName::try_from(name.to_owned()).unwrap_or(ServerName::IpAddress(addr.ip().into()))
}

/// Protects nothing, and must not be used where that matters.
///
/// The packets inside are encrypted, and they prove that this is the right relay. Whoever
/// is between can see no more than with TCP. So any certificate will do, which lets the
/// relay work without one from a known authority, and also in networks that decrypt and
/// inspect all connections.
pub fn client_config() -> Result<ClientConfig, rustls::Error> {
    let provider = CryptoProvider {
        // Some networks lose the long first message of a post-quantum key exchange. The
        // one inside is divided into small packets.
        kx_groups: vec![kx_group::X25519, kx_group::SECP256R1, kx_group::SECP384R1],
        ..default_provider()
    };
    let verifier = AnyCertificate(provider.signature_verification_algorithms.supported_schemes());
    let mut config = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])?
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
