// Journey: specs/journeys/JOURNEY-S-022-persistent-vault.md
use syauth_core::{vault_channel::VaultChannel, vault_protocol::*};
use syauth_mobile::VaultSession;

#[test]
fn malformed_enrollment_cannot_create_vault_session() {
    assert!(VaultSession::new(vec![], vec![], vec![]).is_err());
}

fn identity(name: &str) -> (Vec<u8>, Vec<u8>) {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let cert = rcgen::CertificateParams::new(vec![name.into()]).unwrap().self_signed(&key).unwrap();
    (cert.der().to_vec(), key.serialize_der())
}

#[test]
fn enrolled_client_starts_unready_and_can_be_cancelled() {
    let (host, _) = identity(syauth_mobile::vault::VAULT_SERVER_NAME);
    let (phone, key) = identity("phone.invalid");
    let session = VaultSession::new(host, phone, key).unwrap();
    assert!(!session.is_ready());
    assert!(!session.take_outgoing().unwrap().is_empty());
    session.cancel().unwrap();
    assert!(session.take_outgoing().is_err());
}

#[test]
fn response_without_an_authenticated_request_is_rejected() {
    let (host, _) = identity(syauth_mobile::vault::VAULT_SERVER_NAME);
    let (phone, key) = identity("phone.invalid");
    let session = VaultSession::new(host, phone, key).unwrap();
    assert!(session.respond(vec![1; 60]).is_err());
    assert!(session.take_outgoing().is_err());
}

fn configured_pair() -> (Vec<u8>, Vec<u8>, Vec<u8>, VaultChannel) {
    let (host, host_key) = identity(syauth_mobile::vault::VAULT_SERVER_NAME);
    let (phone, phone_key) = identity("phone.invalid");
    let mut roots = rustls::RootCertStore::empty();
    roots.add(phone.clone().into()).unwrap();
    let config = syauth_core::vault_tls::server_config(
        roots,
        vec![host.clone().into()],
        rustls::pki_types::PrivatePkcs8KeyDer::from(host_key).into(),
    )
    .unwrap();
    let server = VaultChannel::new(rustls::ServerConnection::new(config.into()).unwrap().into());
    (host, phone, phone_key, server)
}

fn authenticated_pair() -> (VaultSession, VaultChannel) {
    let (host, phone, phone_key, mut server) = configured_pair();
    let session = VaultSession::new(host, phone, phone_key).unwrap();
    for _ in 0..10 {
        for chunk in session.take_outgoing().unwrap().chunks(19) {
            assert!(server.receive(chunk).unwrap().is_none());
        }
        for chunk in server.take_outgoing().unwrap().chunks(19) {
            assert!(session.receive(chunk.to_vec()).unwrap().is_none());
        }
        if session.is_ready() && server.is_ready() {
            break;
        }
    }
    assert!(session.is_ready() && server.is_ready());
    (session, server)
}

#[test]
fn android_response_is_bound_to_the_single_received_request() {
    let (session, mut server) = authenticated_pair();
    let binding = binding_bytes(1000, &[2; 32], &[3; 32], &[4; 32]);
    let request = encode_message(1, &[1; 32], &binding, &[5; 32]).unwrap();
    server.send(&request).unwrap();
    let received = session.receive(server.take_outgoing().unwrap()).unwrap().unwrap();
    assert_eq!(received.kind, 1);
    assert_eq!(received.binding, binding);
    assert_eq!(received.payload, [5; 32]);
    session.respond(vec![6; 60]).unwrap();
    let response = server.receive(&session.take_outgoing().unwrap()).unwrap().unwrap();
    assert_eq!(response_payload(&request, &response).unwrap(), &[6; 60]);
    assert!(session.respond(vec![6; 60]).is_err());
}

#[test]
fn cancellation_after_request_prevents_late_approval() {
    let (session, mut server) = authenticated_pair();
    let binding = binding_bytes(1000, &[2; 32], &[3; 32], &[4; 32]);
    server.send(&encode_message(2, &[1; 32], &binding, &[5; 60]).unwrap()).unwrap();
    assert!(session.receive(server.take_outgoing().unwrap()).unwrap().is_some());
    session.cancel().unwrap();
    assert!(session.respond(vec![6; 32]).is_err());
    assert!(session.take_outgoing().is_err());
}

#[test]
fn phone_rejects_a_response_instead_of_a_request() {
    let (session, mut server) = authenticated_pair();
    let binding = binding_bytes(1000, &[2; 32], &[3; 32], &[4; 32]);
    server.send(&encode_message(4, &[1; 32], &binding, &[5; 32]).unwrap()).unwrap();
    assert!(session.receive(server.take_outgoing().unwrap()).is_err());
    assert!(session.take_outgoing().is_err());
}

#[test]
fn ble_session_starts_with_bounded_ordered_native_packets() {
    use syauth_core::vault_ble::{BleStream, open_packet};
    let (host, _) = identity(syauth_mobile::vault::VAULT_SERVER_NAME);
    let (phone, key) = identity("phone.invalid");
    let session = syauth_mobile::VaultBleSession::new(host, phone, key, open_packet(&[7; 16]).unwrap(), 61).unwrap();
    let mut receiver = BleStream::new([7; 16], 61).unwrap();
    let packets = session.take_outgoing().unwrap();
    assert!(packets.len() > 1);
    for packet in packets {
        assert!(receiver.accept(&packet).unwrap().is_some());
    }
    session.cancel().unwrap();
    assert!(session.take_outgoing().is_err());
}

#[test]
fn ble_packets_carry_the_authenticated_request_and_bound_response() {
    use syauth_core::vault_ble::{BleStream, open_packet};
    let (host, phone, key, mut server) = configured_pair();
    let session = syauth_mobile::VaultBleSession::new(host, phone, key, open_packet(&[7; 16]).unwrap(), 61).unwrap();
    let mut stream = BleStream::new([7; 16], 61).unwrap();
    let request = encode_message(1, &[1; 32], &binding_bytes(1000, &[2; 32], &[3; 32], &[4; 32]), &[5; 32]).unwrap();
    let mut requested = false;
    for _ in 0..10 {
        for packet in session.take_outgoing().unwrap() {
            if let Some(response) = server.receive(stream.accept(&packet).unwrap().unwrap()).unwrap() {
                assert_eq!(response_payload(&request, &response).unwrap(), &[6; 60]);
                return;
            }
        }
        if server.is_ready() && !requested {
            server.send(&request).unwrap();
            requested = true;
        }
        for packet in stream.fragment(&server.take_outgoing().unwrap()).unwrap() {
            if let Some(received) = session.receive(packet).unwrap() {
                assert_eq!(received.payload, [5; 32]);
                session.respond(vec![6; 60]).unwrap();
            }
        }
    }
    panic!("bounded BLE/TLS roundtrip did not complete");
}
