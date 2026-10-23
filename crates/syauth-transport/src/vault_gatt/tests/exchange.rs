// Journey: specs/journeys/JOURNEY-S-022-persistent-vault.md
// Only the Bluetooth boundary is simulated; TLS and framing are real.
use syauth_core::{vault_ble::*, vault_channel::VaultChannel, vault_protocol::*, vault_tls};
use zeroize::Zeroizing;

use super::*;
#[tokio::test(start_paused = true)]
async fn cancellation_cleanup_is_bounded_by_grace_and_original_deadline() {
    for (budget_ms, expected_ms) in [(100, 100), (60_000, 260)] {
        let (_, server) = configs();
        let (endpoint, _chars, packets) = ready_endpoint().await;
        let captured = packets.lock().await;
        let mut transaction = endpoint.begin().await.unwrap();
        let start = tokio::time::Instant::now();
        transaction.lease.deadline = start + std::time::Duration::from_millis(budget_ms);
        let request = encode_message(1, &[1; 32], &binding_bytes(1, &[2; 32], &[3; 32], &[4; 32]), &[5; 32]).unwrap();
        let cancel = tokio::time::sleep(std::time::Duration::from_millis(10));
        assert!(matches!(
            transaction.exchange_cancellable(server, request, cancel).await,
            Err(VaultGattError::Cancelled)
        ));
        assert_eq!(start.elapsed(), std::time::Duration::from_millis(expected_ms));
        assert!(captured.is_empty());
    }
}
#[tokio::test]
async fn cancellation_during_receive_sends_terminal_cancel_packet() {
    let (_, server) = configs();
    let (endpoint, _chars) = VaultGatt::build(Arc::new(AllowLink));
    let (tx, mut rx) = mpsc::channel(PACKET_QUEUE_DEPTH);
    *endpoint.state.writer.lock().await = Some(Box::new(RadioSink(tx)));
    endpoint.state.active.store(true, Ordering::SeqCst);
    let cancel = tokio::sync::Notify::new();
    let request = encode_message(1, &[1; 32], &binding_bytes(1, &[2; 32], &[3; 32], &[4; 32]), &[5; 32]).unwrap();
    let peer = async {
        let token = parse_open(&rx.recv().await.unwrap()).unwrap();
        cancel.notify_one();
        let packet = tokio::time::timeout(std::time::Duration::from_millis(500), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(BleStream::new(token, 61).unwrap().accept(&packet).unwrap(), None);
    };
    let transaction = endpoint.begin().await.unwrap();
    let (result, ()) = tokio::join!(transaction.exchange_cancellable(server, request, cancel.notified()), peer);
    assert!(matches!(result, Err(VaultGattError::Cancelled)));
}
#[tokio::test]
async fn cancellation_before_open_sends_no_radio_packets() {
    let (_, server) = configs();
    let (endpoint, _chars, packets) = ready_endpoint().await;
    let request = encode_message(1, &[1; 32], &binding_bytes(1, &[2; 32], &[3; 32], &[4; 32]), &[5; 32]).unwrap();
    let result = endpoint
        .begin()
        .await
        .unwrap()
        .exchange_cancellable(server, request, async {})
        .await;
    assert!(matches!(result, Err(VaultGattError::Cancelled)));
    assert!(packets.lock().await.is_empty());
    assert!(endpoint.begin().await.is_ok());
}
#[tokio::test]
async fn response_kind_cannot_start_desktop_exchange() {
    let (_, server) = configs();
    let (endpoint, _chars, packets) = ready_endpoint().await;
    let response = encode_message(3, &[1; 32], &binding_bytes(1, &[2; 32], &[3; 32], &[4; 32]), &[6; 60]).unwrap();
    assert!(matches!(
        endpoint.begin().await.unwrap().exchange(server, response).await,
        Err(VaultGattError::Protocol)
    ));
    assert!(packets.lock().await.is_empty());
    assert!(endpoint.begin().await.is_ok());
}
#[derive(Clone, Copy)]
enum Reply {
    Valid,
    WrongBinding,
    WrongRequest,
    Rejected,
    ReplayedPacket,
}

fn identity(
    name: &str,
) -> (
    Vec<rustls::pki_types::CertificateDer<'static>>,
    rustls::pki_types::PrivateKeyDer<'static>,
) {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let cert = rcgen::CertificateParams::new(vec![name.into()]).unwrap().self_signed(&key).unwrap();
    (
        vec![cert.der().clone()],
        rustls::pki_types::PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
    )
}
fn roots(cert: &rustls::pki_types::CertificateDer<'static>) -> rustls::RootCertStore {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.clone()).unwrap();
    roots
}
fn configs() -> (Arc<rustls::ClientConfig>, Arc<rustls::ServerConfig>) {
    let (host, host_key) = identity("host.invalid");
    let (phone, phone_key) = identity("phone.invalid");
    let client = vault_tls::client_config(roots(&host[0]), phone.clone(), phone_key).unwrap();
    let server = vault_tls::server_config(roots(&phone[0]), host, host_key).unwrap();
    (Arc::new(client), Arc::new(server))
}
struct RadioSink(mpsc::Sender<Vec<u8>>);
#[async_trait]
impl NotifySink for RadioSink {
    fn address(&self) -> Address {
        Address::default()
    }
    fn limit(&self) -> usize {
        61
    }
    fn closed(&self) -> bool {
        self.0.is_closed()
    }
    async fn send(&self, packet: &[u8]) -> std::io::Result<()> {
        self.0
            .send(packet.to_vec())
            .await
            .map_err(|_| std::io::ErrorKind::BrokenPipe.into())
    }
}
async fn phone(
    endpoint: Arc<VaultGatt>,
    mut packets: mpsc::Receiver<Vec<u8>>,
    config: Arc<rustls::ClientConfig>,
    reply: Reply,
    cancel_after_response: Option<Arc<tokio::sync::Notify>>,
) {
    let opening = packets.recv().await.unwrap();
    let mut stream = BleStream::new(parse_open(&opening).unwrap(), 61).unwrap();
    let client = rustls::ClientConnection::new(config, "host.invalid".try_into().unwrap()).unwrap();
    let mut channel = VaultChannel::new(client.into());
    loop {
        for packet in stream.fragment(&channel.take_outgoing().unwrap()).unwrap() {
            endpoint.state.ingress(Address::default(), packet).await.unwrap();
        }
        let packet = packets.recv().await.unwrap();
        if let Some(request) = channel.receive(stream.accept(&packet).unwrap().unwrap()).unwrap() {
            let message = decode_message(&request).unwrap();
            assert!(matches!(message.kind, 1 | 2));
            assert_eq!(message.payload, vec![5; if message.kind == 1 { 32 } else { 60 }]);
            let mut binding = message.binding.to_vec();
            if matches!(reply, Reply::WrongBinding) {
                binding[12] ^= 1;
            }
            let request_id = if matches!(reply, Reply::WrongRequest) {
                &[8; 32]
            } else {
                message.request
            };
            let (kind, payload): (u8, &[u8]) = if matches!(reply, Reply::Rejected) {
                (5, &[])
            } else if message.kind == 1 {
                (3, &[6; 60])
            } else {
                (4, &[6; 32])
            };
            let response = encode_message(kind, request_id, &binding, payload).unwrap();
            channel.send(&response).unwrap();
            for packet in stream.fragment(&channel.take_outgoing().unwrap()).unwrap() {
                if matches!(reply, Reply::ReplayedPacket) {
                    endpoint.state.ingress(Address::default(), packet.clone()).await.unwrap();
                }
                endpoint.state.ingress(Address::default(), packet).await.unwrap();
            }
            // Keep the notification subscription alive until the desktop finishes.
            if let Some(cancel) = &cancel_after_response {
                cancel.notify_one();
                let packet = packets.recv().await.unwrap();
                assert_eq!(stream.accept(&packet).unwrap(), None);
            }
            while packets.recv().await.is_some() {}
            return;
        }
    }
}
async fn run_exchange(reply: Reply) -> Result<Zeroizing<Vec<u8>>, VaultGattError> {
    run_operation(1, reply).await
}
async fn run_operation(kind: u8, reply: Reply) -> Result<Zeroizing<Vec<u8>>, VaultGattError> {
    run_cancellable_operation(kind, reply, false).await
}
async fn run_cancellable_operation(kind: u8, reply: Reply, cancel_after_response: bool) -> Result<Zeroizing<Vec<u8>>, VaultGattError> {
    let (client, server) = configs();
    let (endpoint, _chars) = VaultGatt::build(Arc::new(AllowLink));
    let (tx, rx) = mpsc::channel(PACKET_QUEUE_DEPTH);
    *endpoint.state.writer.lock().await = Some(Box::new(RadioSink(tx)));
    endpoint.state.active.store(true, Ordering::SeqCst);
    let cancel = Arc::new(tokio::sync::Notify::new());
    let peer = tokio::spawn(phone(
        endpoint.clone(),
        rx,
        client,
        reply,
        cancel_after_response.then(|| cancel.clone()),
    ));
    let request: Zeroizing<Vec<u8>> = encode_message(
        kind,
        &[1; 32],
        &binding_bytes(1000, &[2; 32], &[3; 32], &[4; 32]),
        &vec![5; if kind == 1 { 32 } else { 60 }],
    )
    .unwrap();
    let transaction = endpoint.begin().await.unwrap();
    let payload = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        transaction.exchange_cancellable(server, request, cancel.notified()),
    )
    .await
    .unwrap();
    endpoint.state.invalidate().await;
    peer.await.unwrap();
    payload
}
#[tokio::test]
async fn real_hybrid_exchange_returns_only_bound_response_payload() {
    assert_eq!(run_exchange(Reply::Valid).await.unwrap().as_slice(), &[6; 60]);
}
#[tokio::test]
async fn real_hybrid_exchange_rejects_other_account_binding() {
    assert!(matches!(run_exchange(Reply::WrongBinding).await, Err(VaultGattError::Protocol)));
}
#[tokio::test]
async fn real_hybrid_exchange_rejects_other_request() {
    assert!(matches!(run_exchange(Reply::WrongRequest).await, Err(VaultGattError::Protocol)));
}
#[tokio::test]
async fn real_hybrid_exchange_rejects_phone_denial() {
    assert!(matches!(run_exchange(Reply::Rejected).await, Err(VaultGattError::Protocol)));
}
#[tokio::test]
async fn real_hybrid_exchange_rejects_replayed_response_fragment() {
    assert!(matches!(run_exchange(Reply::ReplayedPacket).await, Err(VaultGattError::Protocol)));
}
#[tokio::test]
async fn real_hybrid_unwrap_returns_bound_synthetic_key() {
    assert_eq!(run_operation(2, Reply::Valid).await.unwrap().as_slice(), &[6; 32]);
}
#[tokio::test]
async fn cancellation_wins_over_a_ready_authenticated_response() {
    assert!(matches!(
        run_cancellable_operation(2, Reply::Valid, true).await,
        Err(VaultGattError::Cancelled)
    ));
}
#[tokio::test]
async fn malformed_handshake_releases_no_application_request() {
    let (_, server) = configs();
    let (endpoint, _chars) = VaultGatt::build(Arc::new(AllowLink));
    let (tx, mut rx) = mpsc::channel(PACKET_QUEUE_DEPTH);
    *endpoint.state.writer.lock().await = Some(Box::new(RadioSink(tx)));
    endpoint.state.active.store(true, Ordering::SeqCst);
    let request = encode_message(1, &[1; 32], &binding_bytes(1, &[2; 32], &[3; 32], &[4; 32]), &[5; 32]).unwrap();
    let transaction = endpoint.begin().await.unwrap();
    let malicious_peer = async {
        let token = parse_open(&rx.recv().await.unwrap()).unwrap();
        let mut stream = BleStream::new(token, 61).unwrap();
        for packet in stream.fragment(&[0; 5]).unwrap() {
            endpoint.state.ingress(Address::default(), packet).await.unwrap();
        }
        assert_eq!(stream.accept(&rx.recv().await.unwrap()).unwrap(), None);
    };
    let (result, ()) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        tokio::join!(transaction.exchange(server, request), malicious_peer)
    })
    .await
    .unwrap();
    assert!(matches!(result, Err(VaultGattError::Protocol)));
}
