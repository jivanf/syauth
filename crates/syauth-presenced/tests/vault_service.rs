// Journey: specs/journeys/JOURNEY-S-022-persistent-vault.md
// Real Unix sockets and hybrid TLS; only radio and synthetic approval are simulated.
use std::sync::Arc;

use syauth_core::{vault_ble::*, vault_channel::VaultChannel, vault_protocol::*, vault_tls};
use syauth_presenced::{
    vault_authorization::{TrustedEnrollment, VaultOperation},
    vault_ipc::*,
    vault_service::VaultService,
};
use syauth_transport::vault_gatt::testkit::TestVaultRadio;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
};
use zeroize::Zeroizing;

fn identity(
    name: &str,
) -> (
    rustls::pki_types::CertificateDer<'static>,
    rustls::pki_types::PrivateKeyDer<'static>,
) {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let cert = rcgen::CertificateParams::new(vec![name.into()]).unwrap().self_signed(&key).unwrap();
    (
        cert.der().clone(),
        rustls::pki_types::PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
    )
}
fn roots(cert: &rustls::pki_types::CertificateDer<'static>) -> rustls::RootCertStore {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.clone()).unwrap();
    roots
}
fn configurations() -> (Arc<rustls::ClientConfig>, Arc<rustls::ServerConfig>) {
    let (host, host_key) = identity("host.invalid");
    let (phone, phone_key) = identity("phone.invalid");
    (
        vault_tls::client_config(roots(&host), vec![phone.clone()], phone_key)
            .unwrap()
            .into(),
        vault_tls::server_config(roots(&phone), vec![host], host_key).unwrap().into(),
    )
}
fn local_request() -> LocalRequest {
    LocalRequest {
        account: [2; 32],
        operation: VaultOperation::Wrap,
        payload: Zeroizing::new(vec![5; 32]),
    }
}
async fn synthetic_phone(mut radio: TestVaultRadio, config: Arc<rustls::ClientConfig>, uid: u32, done: tokio::sync::oneshot::Receiver<()>) {
    let opening = radio.receive().await.unwrap();
    let mut stream = BleStream::new(parse_open(&opening).unwrap(), 61).unwrap();
    let client = rustls::ClientConnection::new(config, "host.invalid".try_into().unwrap()).unwrap();
    let mut channel = VaultChannel::new(client.into());
    loop {
        for packet in stream.fragment(&channel.take_outgoing().unwrap()).unwrap() {
            radio.send(packet).await.unwrap();
        }
        let packet = radio.receive().await.unwrap();
        if let Some(request) = channel.receive(stream.accept(&packet).unwrap().unwrap()).unwrap() {
            let message = decode_message(&request).unwrap();
            assert_eq!(message.binding, binding_bytes(uid, &[2; 32], &[3; 32], &[4; 32]));
            assert_eq!(message.payload, &[5; 32]);
            let response = encode_message(3, message.request, message.binding, &[6; 60]).unwrap();
            channel.send(&response).unwrap();
            for packet in stream.fragment(&channel.take_outgoing().unwrap()).unwrap() {
                radio.send(packet).await.unwrap();
            }
            done.await.unwrap();
            radio.disconnect().await;
            return;
        }
    }
}
#[tokio::test]
async fn unix_request_crosses_authorization_and_real_hybrid_tls() {
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let (server, mut client) = UnixStream::pair().unwrap();
        let uid = server.peer_cred().unwrap().uid();
        let (client_config, server_config) = configurations();
        let (endpoint, radio) = TestVaultRadio::new().await;
        let service = VaultService::new(
            TrustedEnrollment::new(uid, [2; 32], [3; 32], [4; 32]).unwrap(),
            endpoint,
            server_config,
        );
        let (done, finished) = tokio::sync::oneshot::channel();
        let phone = tokio::spawn(synthetic_phone(radio, client_config, uid, finished));
        let serving = tokio::spawn(async move {
            service.serve_connection(server).await.unwrap();
        });
        write_request(&mut client, &local_request()).await.unwrap();
        match read_response(&mut client, VaultOperation::Wrap).await.unwrap() {
            LocalResponse::Success(payload) => assert_eq!(payload.as_slice(), &[6; 60]),
            _ => panic!("expected synthetic success"),
        }
        done.send(()).unwrap();
        phone.await.unwrap();
        serving.await.unwrap();
    })
    .await
    .unwrap();
}
#[tokio::test]
async fn extra_local_byte_cancels_phone_exchange_without_response_payload() {
    assert_local_cancellation(false).await;
}
#[tokio::test]
async fn local_write_half_closure_cancels_phone_exchange_without_response_payload() {
    assert_local_cancellation(true).await;
}
async fn assert_local_cancellation(close: bool) {
    let (server, mut client) = UnixStream::pair().unwrap();
    let uid = server.peer_cred().unwrap().uid();
    let (_, config) = configurations();
    let (endpoint, mut radio) = TestVaultRadio::new().await;
    let service = VaultService::new(TrustedEnrollment::new(uid, [2; 32], [3; 32], [4; 32]).unwrap(), endpoint, config);
    let caller = async {
        write_request(&mut client, &local_request()).await.unwrap();
        let token = parse_open(&radio.receive().await.unwrap()).unwrap();
        if close {
            client.shutdown().await.unwrap();
        } else {
            client.write_all(&[0]).await.unwrap();
        }
        let packet = radio.receive().await.unwrap();
        assert_eq!(BleStream::new(token, 61).unwrap().accept(&packet).unwrap(), None);
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        assert!(response.is_empty());
    };
    let (result, ()) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        tokio::join!(service.serve_connection(server), caller)
    })
    .await
    .unwrap();
    result.unwrap();
}
