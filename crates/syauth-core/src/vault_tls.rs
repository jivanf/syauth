//! Mandatory hybrid TLS policy for S-022; not a biometric authorization verdict.
//!
//! Build connections with this module's configurations and call
//! [`require_authenticated_channel`] before application I/O. Peer roots must be
//! obtained from explicitly authenticated enrollment, never Web PKI or TOFU.
use rustls::crypto::{CryptoProvider, aws_lc_rs};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{ClientConfig, Error, RootCertStore};
/// Application protocol identifier; no other protocol may share this channel.
pub const ALPN: &[u8] = b"syauth-vault/1";

/// Check the negotiated channel before processing application data; not consent.
pub fn require_authenticated_channel(state: &rustls::CommonState) -> Result<(), Error> {
    if state.is_handshaking() {
        return Err(Error::General("vault handshake incomplete".into()));
    }
    if state.alpn_protocol() != Some(ALPN) {
        return Err(Error::General("vault protocol not negotiated".into()));
    }
    if state.peer_certificates().is_none_or(|certs| certs.is_empty()) {
        return Err(Error::General("vault peer is not authenticated".into()));
    }
    if state.negotiated_key_exchange_group().map(|group| group.name()) != Some(rustls::NamedGroup::X25519MLKEM768) {
        return Err(Error::General("vault hybrid exchange not negotiated".into()));
    }
    if state.protocol_version() != Some(rustls::ProtocolVersion::TLSv1_3)
        || state.negotiated_cipher_suite().map(|suite| suite.suite()) != Some(rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256)
    {
        return Err(Error::General("vault cipher not negotiated".into()));
    }
    Ok(())
}

/// Build a server requiring an enrolled client certificate on every connection.
pub fn server_config(
    roots: RootCertStore,
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<rustls::ServerConfig, Error> {
    // Keep early builder failures covered; AWS-LC wipes the clone it consumes.
    let key = zeroize::Zeroizing::new(key);
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(roots.into(), provider().into())
        .build()
        .map_err(|_| Error::General("invalid enrolled client roots".into()))?;
    let mut config = rustls::ServerConfig::builder_with_provider(provider().into())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(verifier)
        .with_single_cert(certs, key.clone_key())?;
    config.send_tls13_tickets = 0;
    config.alpn_protocols = vec![ALPN.to_vec()];
    Ok(config)
}

/// Build a hybrid-only client using explicitly enrolled peer roots and identity.
pub fn client_config(
    roots: RootCertStore,
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<ClientConfig, Error> {
    let key = zeroize::Zeroizing::new(key);
    let mut config = ClientConfig::builder_with_provider(provider().into())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_client_auth_cert(certs, key.clone_key())?;
    config.resumption = rustls::client::Resumption::disabled();
    config.alpn_protocols = vec![ALPN.to_vec()];
    Ok(config)
}

/// Offer only the hybrid group; an unsupported peer must fail, never downgrade.
pub fn provider() -> CryptoProvider {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![aws_lc_rs::kx_group::X25519MLKEM768];
    provider.cipher_suites = vec![aws_lc_rs::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256];
    provider
}
