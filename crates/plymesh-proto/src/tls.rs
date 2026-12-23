//! TLS 1.3 restricted to X25519MLKEM768 and full handshakes, used only as a key
//! exchange.
//!
//! This configuration does not authenticate the peer; the messages in `auth` do.
//! It must never be used for an outer TLS carrier, so it stays private.

use std::sync::Arc;

use aws_lc_rs::encoding::AsDer;
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use rustls::client::Resumption;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::aws_lc_rs::{cipher_suite, default_provider, kx_group};
use rustls::crypto::{CryptoProvider, verify_tls13_signature_with_raw_key};
use rustls::pki_types::{
    CertificateDer, PrivatePkcs8KeyDer, ServerName, SubjectPublicKeyInfoDer, UnixTime,
};
use rustls::server::{AlwaysResolvesServerRawPublicKeys, NoServerSessionStorage};
use rustls::sign::CertifiedKey;
use rustls::{
    ClientConfig, ClientConnection, Connection, DigitallySignedStruct, HandshakeKind, NamedGroup,
    ProtocolVersion, ServerConfig, ServerConnection, SignatureScheme,
};

use crate::Error;
use crate::auth::{Channel, Purpose};

pub(crate) const TLS_ALPN: &[u8] = b"plymesh/0";
const BINDING_LABEL: &[u8] = b"EXPORTER-plymesh-channel-binding";
const MASTER_LABEL: &[u8] = b"EXPORTER-plymesh-session-master";

pub(crate) fn provider() -> CryptoProvider {
    CryptoProvider {
        kx_groups: vec![kx_group::X25519MLKEM768],
        cipher_suites: vec![
            cipher_suite::TLS13_AES_256_GCM_SHA384,
            cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
        ],
        ..default_provider()
    }
}

#[derive(Clone)]
pub(crate) struct TlsConfig {
    pub(crate) client: Arc<ClientConfig>,
    pub(crate) server: Arc<ServerConfig>,
}

impl TlsConfig {
    pub fn new() -> Result<Self, Error> {
        Ok(Self {
            client: Arc::new(client_config(provider())?),
            server: Arc::new(server_config(provider())?),
        })
    }

    pub(crate) fn initiator(&self) -> Result<Connection, Error> {
        let name = ServerName::try_from("handshake.invalid").expect("valid name");
        Ok(ClientConnection::new(self.client.clone(), name)?.into())
    }

    pub(crate) fn responder(&self) -> Result<Connection, Error> {
        Ok(ServerConnection::new(self.server.clone())?.into())
    }
}

pub(crate) fn client_config(provider: CryptoProvider) -> Result<ClientConfig, Error> {
    let provider = Arc::new(provider);
    let mut cfg = ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Unauthenticated(provider)))
        .with_no_client_auth();
    cfg.alpn_protocols = vec![TLS_ALPN.to_vec()];
    cfg.resumption = Resumption::disabled();
    cfg.enable_sni = false;
    Ok(cfg)
}

pub(crate) fn ephemeral_key(provider: &CryptoProvider) -> Result<Arc<CertifiedKey>, Error> {
    let key = Ed25519KeyPair::generate()?;
    let spki = key.public_key().as_der()?;
    let pkcs8 = PrivatePkcs8KeyDer::from(key.to_pkcs8v1()?.as_ref().to_vec());
    Ok(Arc::new(CertifiedKey::new(
        vec![CertificateDer::from(spki.as_ref().to_vec())],
        provider.key_provider.load_private_key(pkcs8.into())?,
    )))
}

pub(crate) fn server_config(provider: CryptoProvider) -> Result<ServerConfig, Error> {
    let key = ephemeral_key(&provider)?;
    let mut cfg = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(AlwaysResolvesServerRawPublicKeys::new(key)));
    cfg.alpn_protocols = vec![TLS_ALPN.to_vec()];
    cfg.session_storage = Arc::new(NoServerSessionStorage {});
    cfg.send_tls13_tickets = 0;
    cfg.max_early_data_size = 0;
    Ok(cfg)
}

/// Checks what was actually negotiated, independently of the configuration.
pub(crate) fn check(conn: &Connection, purpose: Purpose) -> Result<Channel, Error> {
    if conn.protocol_version() != Some(ProtocolVersion::TLSv1_3) {
        return Err(Error::Negotiation("not TLS 1.3"));
    }
    if conn.handshake_kind() != Some(HandshakeKind::Full) {
        return Err(Error::Negotiation("not a full handshake"));
    }
    if conn.alpn_protocol() != Some(TLS_ALPN) {
        return Err(Error::Negotiation("wrong TLS ALPN"));
    }
    let group = conn
        .negotiated_key_exchange_group()
        .ok_or(Error::Negotiation("no key exchange group"))?
        .name();
    if group != NamedGroup::X25519MLKEM768 {
        return Err(Error::Negotiation("not post-quantum"));
    }
    let suite =
        conn.negotiated_cipher_suite().ok_or(Error::Negotiation("no cipher suite"))?.suite();
    Ok(Channel {
        purpose,
        binding: conn.export_keying_material([0; 32], BINDING_LABEL, None)?,
        kx_group: group.into(),
        cipher_suite: suite.into(),
    })
}

pub(crate) fn master(conn: &Connection) -> Result<zeroize::Zeroizing<[u8; 32]>, Error> {
    let mut out = zeroize::Zeroizing::new([0; 32]);
    conn.export_keying_material(&mut out[..], MASTER_LABEL, None)?;
    Ok(out)
}

/// Accepts any ephemeral key.
#[derive(Debug)]
pub(crate) struct Unauthenticated(pub(crate) Arc<CryptoProvider>);

impl ServerCertVerifier for Unauthenticated {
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
        Err(rustls::Error::General("TLS 1.2 is not allowed".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature_with_raw_key(
            message,
            &SubjectPublicKeyInfoDer::from(cert.as_ref()),
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }

    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}
