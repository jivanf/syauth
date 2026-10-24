//! S-022 synthetic-only Android ABI peer, reached through an explicit ADB reverse.
//! Fresh disposable test identities are sent in clear over loopback. NEVER use
//! this fixture for enrollment or real vault material.
use std::io::{Read, Write};
use std::net::TcpListener;
use std::time::Duration;
use syauth_core::vault_ble::{BleStream, open_packet};
use syauth_core::{vault_channel::VaultChannel, vault_protocol::*};

fn identity(name: &str) -> (Vec<u8>, Vec<u8>) {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).expect("test key");
    let cert = rcgen::CertificateParams::new(vec![name.into()])
        .expect("test name")
        .self_signed(&key)
        .expect("test certificate");
    (cert.der().to_vec(), key.serialize_der())
}

fn send(socket: &mut impl Write, bytes: &[u8]) -> std::io::Result<()> {
    socket.write_all(&(bytes.len() as u32).to_be_bytes())?;
    socket.write_all(bytes)
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let port = std::env::args().nth(1).map_or(Ok(37263), |value| value.parse::<u16>())?;
    let listener = TcpListener::bind(("127.0.0.1", port))?;
    println!(
        "Synthetic vault ABI peer listening on loopback port {}",
        listener.local_addr()?.port()
    );
    let (mut socket, _) = listener.accept()?;
    socket.set_read_timeout(Some(Duration::from_secs(30)))?;
    socket.set_write_timeout(Some(Duration::from_secs(30)))?;
    let (host, host_key) = identity(syauth_mobile::vault::VAULT_SERVER_NAME);
    let (phone, phone_key) = identity("phone.invalid");
    send(&mut socket, &host)?;
    send(&mut socket, &phone)?;
    send(&mut socket, &phone_key)?;
    send(&mut socket, &open_packet(&[7; 16])?)?;
    let mut stream = BleStream::new([7; 16], 61)?;
    let mut roots = rustls::RootCertStore::empty();
    roots.add(phone.into())?;
    let config = syauth_core::vault_tls::server_config(
        roots,
        vec![host.into()],
        rustls::pki_types::PrivatePkcs8KeyDer::from(host_key).into(),
    )?;
    let mut channel = VaultChannel::new(rustls::ServerConnection::new(config.into())?.into());
    let binding = binding_bytes(1000, &[2; 32], &[3; 32], &[4; 32]);
    let request = encode_message(1, &[1; 32], &binding, &[5; 32])?;
    let mut requested = false;
    for _ in 0..16 {
        let mut count = [0; 4];
        socket.read_exact(&mut count)?;
        let count = u32::from_be_bytes(count);
        if count == 0 || count > 4096 {
            return Err("invalid packet count".into());
        }
        for _ in 0..count {
            let mut size = [0; 4];
            socket.read_exact(&mut size)?;
            let size = u32::from_be_bytes(size) as usize;
            if size == 0 || size > 61 {
                return Err("invalid synthetic test transport size".into());
            }
            let mut wire = vec![0; size];
            socket.read_exact(&mut wire)?;
            if let Some(response) = channel.receive(stream.accept(&wire)?.ok_or("cancelled")?)? {
                if response_payload(&request, &response)? != [6; 60] {
                    return Err("synthetic response mismatch".into());
                }
                socket.write_all(&[1])?;
                println!("PASS: Android UniFFI BLE-framed hybrid handshake and bound response");
                return Ok(());
            }
        }
        if channel.is_ready() && !requested {
            channel.send(&request)?;
            requested = true;
        }
        let packets = stream.fragment(&channel.take_outgoing()?)?;
        socket.write_all(&(packets.len() as u32).to_be_bytes())?;
        for packet in packets {
            send(&mut socket, &packet)?;
        }
    }
    Err("synthetic transaction did not complete".into())
}
