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
async fn service_fixture() -> (Arc<VaultService>, TestVaultRadio) {
    let (endpoint, radio) = TestVaultRadio::new().await;
    let enrollment = TrustedEnrollment::new(nix::unistd::geteuid().as_raw(), [2; 32], [3; 32], [4; 32]).unwrap();
    (Arc::new(VaultService::new(enrollment, endpoint, configurations().1)), radio)
}
#[tokio::test]
async fn missing_vault_registration_returns_unavailable() {
    let (server, mut client) = UnixStream::pair().unwrap();
    let enrollment = TrustedEnrollment::new(server.peer_cred().unwrap().uid(), [2; 32], [3; 32], [4; 32]).unwrap();
    let (_sender, receiver) = tokio::sync::watch::channel(None);
    let service = VaultService::new_following(enrollment, receiver, configurations().1);
    write_request(&mut client, &local_request()).await.unwrap();
    service.serve_connection(server).await.unwrap();
    assert!(matches!(
        read_response(&mut client, VaultOperation::Wrap).await.unwrap(),
        LocalResponse::Unavailable
    ));
}
#[tokio::test]
async fn revoked_service_closes_idle_connection_without_waiting_for_request() {
    assert_idle_revocation(true).await;
}
#[tokio::test]
async fn listener_handles_request_despite_idle_client_and_stops_on_revocation() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.sock");
    let listener = tokio::net::UnixListener::bind(&path).unwrap();
    let (service, _radio) = service_fixture().await;
    let serving = tokio::spawn(service.clone().serve_listener(listener));
    let _idle = UnixStream::connect(&path).await.unwrap();
    let mut client = UnixStream::connect(&path).await.unwrap();
    write_request(
        &mut client,
        &LocalRequest {
            account: [9; 32],
            ..local_request()
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        tokio::time::timeout(
            std::time::Duration::from_millis(100),
            read_response(&mut client, VaultOperation::Wrap)
        )
        .await
        .unwrap()
        .unwrap(),
        LocalResponse::Denied
    ));
    service.revoke();
    tokio::time::timeout(std::time::Duration::from_secs(1), serving)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(UnixStream::connect(&path).await.is_err());
}
#[tokio::test]
async fn listener_rejects_connections_above_fixed_limit() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.sock");
    let listener = tokio::net::UnixListener::bind(&path).unwrap();
    let (service, _radio) = service_fixture().await;
    let serving = tokio::spawn(service.clone().serve_listener(listener));
    let mut clients = Vec::new();
    for _ in 0..syauth_presenced::vault_service::MAX_CONNECTIONS {
        clients.push(UnixStream::connect(&path).await.unwrap());
    }
    let mut excess = UnixStream::connect(&path).await.unwrap();
    let mut byte = [0];
    assert_eq!(
        tokio::time::timeout(std::time::Duration::from_millis(100), excess.read(&mut byte))
            .await
            .unwrap()
            .unwrap(),
        0
    );
    service.revoke();
    serving.await.unwrap().unwrap();
}
#[tokio::test]
async fn aborting_listener_permanently_revokes_service() {
    let dir = tempfile::tempdir().unwrap();
    let listener = tokio::net::UnixListener::bind(dir.path().join("vault.sock")).unwrap();
    let (service, _radio) = service_fixture().await;
    let serving = tokio::spawn(service.clone().serve_listener(listener));
    tokio::task::yield_now().await;
    serving.abort();
    assert!(serving.await.unwrap_err().is_cancelled());
    let (server, _client) = UnixStream::pair().unwrap();
    tokio::time::timeout(std::time::Duration::from_millis(100), service.serve_connection(server))
        .await
        .unwrap()
        .unwrap();
}
#[tokio::test]
async fn revocation_cancels_an_incomplete_local_request() {
    assert_idle_revocation(false).await;
}
async fn assert_idle_revocation(before: bool) {
    let (server, mut client) = UnixStream::pair().unwrap();
    let (endpoint, _radio) = TestVaultRadio::new().await;
    let service = VaultService::new(
        TrustedEnrollment::new(server.peer_cred().unwrap().uid(), [2; 32], [3; 32], [4; 32]).unwrap(),
        endpoint,
        configurations().1,
    );
    if before {
        service.revoke();
    }
    let revoke = async {
        tokio::task::yield_now().await;
        service.revoke();
    };
    let (result, ()) = tokio::time::timeout(std::time::Duration::from_millis(100), async {
        tokio::join!(service.serve_connection(server), revoke)
    })
    .await
    .unwrap();
    result.unwrap();
    let mut response = Vec::new();
    client.read_to_end(&mut response).await.unwrap();
    assert!(response.is_empty());
}
async fn synthetic_phone(
    mut radio: TestVaultRadio,
    config: Arc<rustls::ClientConfig>,
    uid: u32,
    done: tokio::sync::oneshot::Receiver<()>,
    revoke: Option<Arc<VaultService>>,
) {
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
            if let Some(service) = revoke {
                service.revoke();
            }
            done.await.unwrap();
            radio.disconnect().await;
            return;
        }
    }
}
#[tokio::test]
async fn unix_request_crosses_authorization_and_real_hybrid_tls() {
    assert_authenticated_outcome(false, false).await;
}
#[tokio::test]
async fn revocation_wins_over_authenticated_response() {
    assert_authenticated_outcome(true, false).await;
}
#[tokio::test]
async fn unix_request_follows_replaced_vault_registration() {
    assert_authenticated_outcome(false, true).await;
}
async fn assert_authenticated_outcome(revoke: bool, following: bool) {
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let (server, mut client) = UnixStream::pair().unwrap();
        let uid = server.peer_cred().unwrap().uid();
        let (client_config, server_config) = configurations();
        let (endpoint, radio) = TestVaultRadio::new().await;
        let enrollment = TrustedEnrollment::new(uid, [2; 32], [3; 32], [4; 32]).unwrap();
        let service = Arc::new(if following {
            let (old, _old_radio) = TestVaultRadio::new().await;
            let (sender, receiver) = tokio::sync::watch::channel(Some(old.clone()));
            let service = VaultService::new_following(enrollment, receiver, server_config);
            old.retire();
            sender.send_replace(Some(endpoint));
            service
        } else {
            VaultService::new(enrollment, endpoint, server_config)
        });
        let (done, finished) = tokio::sync::oneshot::channel();
        let phone = tokio::spawn(synthetic_phone(
            radio,
            client_config,
            uid,
            finished,
            revoke.then(|| service.clone()),
        ));
        let serving = tokio::spawn(async move {
            service.serve_connection(server).await.unwrap();
        });
        write_request(&mut client, &local_request()).await.unwrap();
        if revoke {
            let mut output = Vec::new();
            client.read_to_end(&mut output).await.unwrap();
            assert!(output.is_empty());
        } else {
            match read_response(&mut client, VaultOperation::Wrap).await.unwrap() {
                LocalResponse::Success(payload) => assert_eq!(payload.as_slice(), &[6; 60]),
                _ => panic!("expected synthetic success"),
            }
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
    assert_local_cancellation(Some(false)).await;
}
#[tokio::test]
async fn local_write_half_closure_cancels_phone_exchange_without_response_payload() {
    assert_local_cancellation(Some(true)).await;
}
#[tokio::test]
async fn revocation_cancels_pending_radio_exchange() {
    assert_local_cancellation(None).await;
}
async fn assert_local_cancellation(close: Option<bool>) {
    let (server, mut client) = UnixStream::pair().unwrap();
    let uid = server.peer_cred().unwrap().uid();
    let (_, config) = configurations();
    let (endpoint, mut radio) = TestVaultRadio::new().await;
    let service = VaultService::new(TrustedEnrollment::new(uid, [2; 32], [3; 32], [4; 32]).unwrap(), endpoint, config);
    let caller = async {
        write_request(&mut client, &local_request()).await.unwrap();
        let token = parse_open(&radio.receive().await.unwrap()).unwrap();
        if close.is_none() {
            service.revoke();
        } else if close == Some(true) {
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
