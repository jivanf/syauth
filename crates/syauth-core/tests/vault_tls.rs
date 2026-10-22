// Journey: specs/journeys/JOURNEY-S-022-persistent-vault.md
use rustls::NamedGroup;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::sync::Arc;
use syauth_core::vault_tls::{client_config, server_config};

fn configurations() -> (rustls::ClientConfig, rustls::ServerConfig) {
    let (host_cert, host_key) = identity("host.invalid");
    let (phone_cert, phone_key) = identity("phone.invalid");
    let client = client_config(roots(&host_cert[0]), phone_cert.clone(), phone_key).unwrap();
    let server = server_config(roots(&phone_cert[0]), host_cert, host_key).unwrap();
    (client, server)
}

fn connections(client: rustls::ClientConfig, server: rustls::ServerConfig) -> (rustls::Connection, rustls::Connection) {
    (
        rustls::ClientConnection::new(Arc::new(client), "host.invalid".try_into().unwrap())
            .unwrap()
            .into(),
        rustls::ServerConnection::new(Arc::new(server)).unwrap().into(),
    )
}

fn transfer(from: &mut rustls::Connection, to: &mut rustls::Connection) -> Result<(), rustls::Error> {
    let mut wire = Vec::new();
    from.write_tls(&mut wire).unwrap();
    // Fragment actual TLS bytes to exercise buffering, without mocking crypto.
    for chunk in wire.chunks(19) {
        to.read_tls(&mut &chunk[..]).unwrap();
        to.process_new_packets()?;
    }
    Ok(())
}

fn handshake(client: &mut rustls::Connection, server: &mut rustls::Connection) -> Result<(), rustls::Error> {
    for _ in 0..10 {
        transfer(client, server)?;
        transfer(server, client)?;
        if !client.is_handshaking() && !server.is_handshaking() {
            return Ok(());
        }
    }
    panic!("bounded in-memory handshake did not complete");
}

fn identity(name: &str) -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let cert = rcgen::CertificateParams::new(vec![name.to_owned()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    (vec![cert.der().clone()], PrivatePkcs8KeyDer::from(key.serialize_der()).into())
}

fn roots(cert: &CertificateDer<'static>) -> rustls::RootCertStore {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.clone()).unwrap();
    roots
}

#[test]
fn only_hybrid_key_exchange_is_offered() {
    let provider = syauth_core::vault_tls::provider();
    assert_eq!(provider.kx_groups.len(), 1);
    assert_eq!(provider.kx_groups[0].name(), NamedGroup::X25519MLKEM768);
}

#[test]
fn only_chacha20_poly1305_is_offered() {
    let provider = syauth_core::vault_tls::provider();
    assert_eq!(provider.cipher_suites.len(), 1);
    assert_eq!(
        provider.cipher_suites[0].suite(),
        rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256
    );
}

#[test]
fn client_disables_early_data() {
    let (cert, key) = identity("phone.invalid");
    let client = syauth_core::vault_tls::client_config(roots(&cert[0]), cert, key).unwrap();
    assert!(!client.enable_early_data);
}

#[test]
fn client_requires_vault_protocol() {
    let (cert, key) = identity("phone.invalid");
    let client = syauth_core::vault_tls::client_config(roots(&cert[0]), cert, key).unwrap();
    assert_eq!(client.alpn_protocols, vec![b"syauth-vault/1".to_vec()]);
}

#[test]
fn server_disables_tickets_and_early_data() {
    let (cert, key) = identity("host.invalid");
    let server = syauth_core::vault_tls::server_config(roots(&cert[0]), cert, key).unwrap();
    assert_eq!(server.send_tls13_tickets, 0);
    assert_eq!(server.max_early_data_size, 0);
}

#[test]
fn mutual_handshake_negotiates_vault_protocol() {
    let (client, server) = configurations();
    let (mut client, mut server) = connections(client, server);
    handshake(&mut client, &mut server).unwrap();
    assert_eq!(client.alpn_protocol(), Some(b"syauth-vault/1".as_slice()));
    assert_eq!(client.protocol_version(), Some(rustls::ProtocolVersion::TLSv1_3));
    assert_eq!(client.negotiated_key_exchange_group().unwrap().name(), NamedGroup::X25519MLKEM768);
}

#[test]
fn client_refuses_resumption_even_if_peer_offers_tickets() {
    let (client_config, mut server_config) = configurations();
    server_config.send_tls13_tickets = 2;
    let (mut client, mut server) = connections(client_config.clone(), server_config.clone());
    handshake(&mut client, &mut server).unwrap();
    let (mut client, mut server) = connections(client_config, server_config);
    handshake(&mut client, &mut server).unwrap();
    assert_eq!(client.handshake_kind(), Some(rustls::HandshakeKind::Full));
}

#[test]
fn classical_only_server_is_rejected() {
    let (client, server) = configurations();
    let mut provider = syauth_core::vault_tls::provider();
    provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519];
    let server = rustls::ServerConfig::builder_with_provider(provider.into())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(server.cert_resolver);
    let (mut client, mut server) = connections(client, server);
    assert!(matches!(
        handshake(&mut client, &mut server),
        Err(rustls::Error::PeerIncompatible(_))
    ));
}

#[test]
fn substituted_host_certificate_is_rejected() {
    let (client, mut server) = configurations();
    server.cert_resolver = configurations().1.cert_resolver;
    let (mut client, mut server) = connections(client, server);
    assert!(matches!(
        handshake(&mut client, &mut server),
        Err(rustls::Error::InvalidCertificate(_))
    ));
}

#[test]
fn substituted_phone_certificate_is_rejected() {
    let (mut client, server) = configurations();
    client.client_auth_cert_resolver = configurations().0.client_auth_cert_resolver;
    let (mut client, mut server) = connections(client, server);
    assert!(matches!(
        handshake(&mut client, &mut server),
        Err(rustls::Error::InvalidCertificate(_))
    ));
}

#[test]
fn incomplete_handshake_cannot_authorize_application_data() {
    let (client, server) = configurations();
    let (client, _) = connections(client, server);
    assert!(syauth_core::vault_tls::require_authenticated_channel(&client).is_err());
}

#[test]
fn absent_alpn_is_rejected_after_handshake() {
    let (client, mut server) = configurations();
    server.alpn_protocols.clear();
    let (mut client, mut server) = connections(client, server);
    handshake(&mut client, &mut server).unwrap();
    assert!(syauth_core::vault_tls::require_authenticated_channel(&client).is_err());
}

#[test]
fn application_data_survives_fragmentation() {
    use std::io::{Read, Write};
    let (client, server) = configurations();
    let (mut client, mut server) = connections(client, server);
    handshake(&mut client, &mut server).unwrap();
    syauth_core::vault_tls::require_authenticated_channel(&client).unwrap();
    syauth_core::vault_tls::require_authenticated_channel(&server).unwrap();
    client.writer().write_all(b"synthetic vault material").unwrap();
    transfer(&mut client, &mut server).unwrap();
    let mut plaintext = [0; 24];
    let len = server.reader().read(&mut plaintext).unwrap();
    assert_eq!(&plaintext[..len], b"synthetic vault material");
}

#[test]
fn tampered_ciphertext_is_rejected() {
    use std::io::Write;
    let (client, server) = configurations();
    let (mut client, mut server) = connections(client, server);
    handshake(&mut client, &mut server).unwrap();
    client.writer().write_all(b"synthetic secret").unwrap();
    let mut wire = Vec::new();
    client.write_tls(&mut wire).unwrap();
    *wire.last_mut().unwrap() ^= 1;
    server.read_tls(&mut wire.as_slice()).unwrap();
    assert!(matches!(server.process_new_packets(), Err(rustls::Error::DecryptError)));
}

#[test]
fn replayed_record_is_rejected() {
    use std::io::Write;
    let (client, server) = configurations();
    let (mut client, mut server) = connections(client, server);
    handshake(&mut client, &mut server).unwrap();
    client.writer().write_all(b"synthetic secret").unwrap();
    let mut wire = Vec::new();
    client.write_tls(&mut wire).unwrap();
    server.read_tls(&mut wire.as_slice()).unwrap();
    server.process_new_packets().unwrap();
    server.read_tls(&mut wire.as_slice()).unwrap();
    assert!(matches!(server.process_new_packets(), Err(rustls::Error::DecryptError)));
}

#[test]
fn anonymous_peer_cannot_pass_application_gate() {
    let (client, server) = configurations();
    let mut server = rustls::ServerConfig::builder_with_provider(syauth_core::vault_tls::provider().into())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(server.cert_resolver);
    server.alpn_protocols = vec![syauth_core::vault_tls::ALPN.to_vec()];
    let (mut client, mut server) = connections(client, server);
    handshake(&mut client, &mut server).unwrap();
    assert!(syauth_core::vault_tls::require_authenticated_channel(&server).is_err());
}
