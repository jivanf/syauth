//! Wi-Fi / LAN TCP transport for `syauth-presenced`.
//!
//! Provides a persistent, mutually-authenticated TCP transport (plus an
//! authenticated UDP LAN discovery responder) that implements [`Peripheral`]
//! for PAM unlock challenges and optionally bridges a [`VaultGatt`] endpoint
//! for Bitwarden vault unlock over the same connection.
//!
//! Security properties:
//! - Unbonded LAN hosts receive zero response to UDP discovery probes and are
//!   disconnected immediately during the TCP handshake.
//! - Every TCP session performs a fresh mutual challenge–response handshake
//!   authenticated with `HMAC-SHA256(bond_key, ...)` over 32-byte nonces from
//!   both sides.
//! - PAM challenges remain protected by per-challenge random nonces, BLAKE3
//!   MACs, and Android Keystore biometric Ed25519 signatures.
//! - Vault unlock remains protected by a fresh single-use mutual TLS 1.3
//!   session (`rustls`) with pinned certificates and biometric consent.

use std::{
    collections::{HashMap, HashSet},
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use async_trait::async_trait;
use bluer::Uuid;
use sha2::{Digest, Sha256};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::{Mutex, RwLock, mpsc},
    task::JoinHandle,
};

use crate::{
    peripheral::{BondKey, Peripheral, PeripheralError},
    vault_gatt::{ExternalVaultHandle, VaultGatt},
};

/// Default TCP & UDP port for `syauth-presenced` Wi-Fi transport.
pub const DEFAULT_WIFI_PORT: u16 = 47291;

/// Default bind address for `syauth-presenced` Wi-Fi transport.
pub const DEFAULT_WIFI_LISTEN: &str = "0.0.0.0:47291";

/// 4-byte magic prefix for UDP discovery packets.
pub const WIFI_DISCOVER_MAGIC: [u8; 4] = *b"SYW1";

/// UDP discovery request type byte.
pub const DISCOVER_REQ_TYPE: u8 = 0x01;
/// UDP discovery response type byte.
pub const DISCOVER_RESP_TYPE: u8 = 0x02;

const DISCOVER_NONCE_LEN: usize = 16;
const HMAC_TAG_LEN: usize = 32;
const DISCOVER_REQ_LEN: usize = 4 + 1 + DISCOVER_NONCE_LEN + HMAC_TAG_LEN;
const DISCOVER_RESP_LEN: usize = 4 + 1 + DISCOVER_NONCE_LEN + 2 + HMAC_TAG_LEN;

const DISCOVER_REQ_DOMAIN: &[u8] = b"syauth-wifi-discover-req-v1";
const DISCOVER_RESP_DOMAIN: &[u8] = b"syauth-wifi-discover-resp-v1";
const CLIENT_AUTH_DOMAIN: &[u8] = b"syauth-wifi-client-auth-v1";
const SERVER_AUTH_DOMAIN: &[u8] = b"syauth-wifi-server-auth-v1";

/// TCP frame type: desktop -> phone initial nonce.
pub const MSG_SERVER_HELLO: u8 = 0x01;
/// TCP frame type: phone -> desktop peer_id + nonce + HMAC.
pub const MSG_CLIENT_AUTH: u8 = 0x02;
/// TCP frame type: desktop -> phone HMAC + vault flag.
pub const MSG_SERVER_AUTH: u8 = 0x03;
/// TCP frame type: desktop -> phone PAM challenge frame.
pub const MSG_PAM_CHALLENGE: u8 = 0x10;
/// TCP frame type: phone -> desktop PAM response frame.
pub const MSG_PAM_RESPONSE: u8 = 0x11;
/// TCP frame type: bidirectional vault `BleStream` packet (22..=512 bytes).
pub const MSG_VAULT_PACKET: u8 = 0x20;
/// TCP frame type: keepalive ping.
pub const MSG_PING: u8 = 0x30;
/// TCP frame type: keepalive pong.
pub const MSG_PONG: u8 = 0x31;

const HANDSHAKE_NONCE_LEN: usize = 32;
const MAX_PEER_ID_LEN: usize = 64;
const MAX_WIFI_PAYLOAD: usize = 4096;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const IDLE_READ_TIMEOUT: Duration = Duration::from_secs(45);
const OUTBOUND_QUEUE_DEPTH: usize = 128;
const RESPONSE_QUEUE_DEPTH: usize = 8;
const WIFI_VAULT_VALUE_LIMIT: usize = 512;

/// Compute RFC 2104 HMAC-SHA256 over `parts` using `key`.
pub fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    const BLOCK_SIZE: usize = 64;
    let mut key_block = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let digest = Sha256::digest(key);
        key_block[..32].copy_from_slice(&digest);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; BLOCK_SIZE];
    let mut opad = [0x5cu8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    for part in parts {
        inner.update(part);
    }
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    outer.finalize().into()
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

struct ActiveConn {
    conn_id: u64,
    tx: mpsc::Sender<(u8, Vec<u8>)>,
}

struct WifiPeerState {
    bond_key: BondKey,
    active: Mutex<Option<ActiveConn>>,
    response_tx: mpsc::Sender<Vec<u8>>,
    response_rx: Mutex<mpsc::Receiver<Vec<u8>>>,
}

struct VaultAttachment {
    peer_id: String,
    endpoint: Arc<VaultGatt>,
    handle: ExternalVaultHandle,
}

struct WifiShared {
    peers: RwLock<HashMap<String, Arc<WifiPeerState>>>,
    vault: Option<VaultAttachment>,
    next_conn_id: AtomicU64,
}

/// Long-lived Wi-Fi TCP peripheral + UDP LAN discovery responder.
pub struct WifiPeripheral {
    shared: Arc<WifiShared>,
    local_addr: SocketAddr,
    tcp_task: JoinHandle<()>,
    udp_task: Option<JoinHandle<()>>,
}

impl Drop for WifiPeripheral {
    fn drop(&mut self) {
        self.tcp_task.abort();
        if let Some(task) = &self.udp_task {
            task.abort();
        }
        if let Some(vault) = &self.shared.vault {
            vault.endpoint.retire();
        }
    }
}

impl WifiPeripheral {
    /// Bind TCP + UDP discovery listeners on `bind_addr`.
    ///
    /// If `vault_peer_id` is `Some`, a Wi-Fi [`VaultGatt`] endpoint is created
    /// and exposed via [`Self::vault_endpoint`].
    pub async fn bind(bind_addr: SocketAddr, vault_peer_id: Option<String>) -> Result<Arc<Self>, PeripheralError> {
        let listener = TcpListener::bind(bind_addr).await.map_err(|err| PeripheralError::Backend {
            reason: format!("wifi tcp bind on {bind_addr} failed: {err}"),
        })?;
        let local_addr = listener.local_addr().map_err(|err| PeripheralError::Backend {
            reason: format!("wifi tcp local_addr failed: {err}"),
        })?;

        let vault = vault_peer_id.map(|peer_id| {
            let (endpoint, handle) = VaultGatt::new_external();
            VaultAttachment {
                peer_id,
                endpoint,
                handle,
            }
        });

        let shared = Arc::new(WifiShared {
            peers: RwLock::new(HashMap::new()),
            vault,
            next_conn_id: AtomicU64::new(1),
        });

        let tcp_shared = Arc::clone(&shared);
        let tcp_task = tokio::spawn(async move {
            accept_loop(listener, tcp_shared).await;
        });

        let udp_bind = SocketAddr::new(local_addr.ip(), local_addr.port());
        let udp_task = match UdpSocket::bind(udp_bind).await {
            Ok(sock) => {
                let _ = sock.set_broadcast(true);
                let udp_shared = Arc::clone(&shared);
                let tcp_port = local_addr.port();
                Some(tokio::spawn(async move {
                    discovery_loop(sock, tcp_port, udp_shared).await;
                }))
            }
            Err(err) => {
                tracing::warn!(
                    bind = %udp_bind,
                    error = %err,
                    "wifi UDP discovery bind failed; direct TCP connections still work"
                );
                None
            }
        };

        tracing::info!(addr = %local_addr, "wifi transport listening");
        Ok(Arc::new(Self {
            shared,
            local_addr,
            tcp_task,
            udp_task,
        }))
    }

    /// Return the actual bound TCP socket address (useful when binding port 0 in tests).
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Return the Wi-Fi [`VaultGatt`] endpoint if vault support was configured.
    pub fn vault_endpoint(&self) -> Option<Arc<VaultGatt>> {
        self.shared.vault.as_ref().map(|v| Arc::clone(&v.endpoint))
    }

    /// Return `true` if `peer_id` currently has an active authenticated TCP session.
    pub async fn is_peer_connected(&self, peer_id: &str) -> bool {
        let peer = {
            let guard = self.shared.peers.read().await;
            guard.get(peer_id).cloned()
        };
        let Some(peer) = peer else {
            return false;
        };
        let guard = peer.active.lock().await;
        guard.as_ref().is_some_and(|conn| !conn.tx.is_closed())
    }

    async fn send_challenge_inner(&self, peer_id: &str, frame: &[u8], drain_stale: bool) -> Result<(), PeripheralError> {
        let peer = {
            let guard = self.shared.peers.read().await;
            guard.get(peer_id).cloned()
        }
        .ok_or_else(|| PeripheralError::UnknownPeer {
            peer_id: peer_id.to_owned(),
        })?;

        if drain_stale {
            let mut rx = peer.response_rx.lock().await;
            while rx.try_recv().is_ok() {}
        }

        let tx = {
            let guard = peer.active.lock().await;
            guard.as_ref().map(|conn| conn.tx.clone())
        };
        let Some(tx) = tx else {
            return Err(PeripheralError::Backend {
                reason: format!("wifi peer {peer_id} is not connected"),
            });
        };
        tx.send((MSG_PAM_CHALLENGE, frame.to_vec()))
            .await
            .map_err(|_| PeripheralError::Backend {
                reason: format!("wifi peer {peer_id} connection closed"),
            })
    }
}

#[async_trait]
impl Peripheral for WifiPeripheral {
    async fn add_peer(&self, peer_id: &str, bond_key: &BondKey) -> Result<(), PeripheralError> {
        let mut guard = self.shared.peers.write().await;
        if guard.contains_key(peer_id) {
            return Err(PeripheralError::PeerAlreadyAdded {
                peer_id: peer_id.to_owned(),
            });
        }
        let (response_tx, response_rx) = mpsc::channel(RESPONSE_QUEUE_DEPTH);
        guard.insert(
            peer_id.to_owned(),
            Arc::new(WifiPeerState {
                bond_key: *bond_key,
                active: Mutex::new(None),
                response_tx,
                response_rx: Mutex::new(response_rx),
            }),
        );
        Ok(())
    }

    async fn remove_peer(&self, peer_id: &str) -> Result<(), PeripheralError> {
        let removed = {
            let mut guard = self.shared.peers.write().await;
            guard.remove(peer_id)
        };
        let Some(peer) = removed else {
            return Err(PeripheralError::UnknownPeer {
                peer_id: peer_id.to_owned(),
            });
        };
        *peer.active.lock().await = None;
        Ok(())
    }

    async fn set_session_uuids(&self, _uuids: HashSet<Uuid>) -> Result<(), PeripheralError> {
        // BLE-only concept; Wi-Fi authenticates peers via bond_key HMAC.
        Ok(())
    }

    async fn notify_challenge(&self, peer_id: &str, frame: &[u8]) -> Result<(), PeripheralError> {
        self.send_challenge_inner(peer_id, frame, true).await
    }

    async fn retry_challenge(&self, peer_id: &str, frame: &[u8]) -> Result<(), PeripheralError> {
        self.send_challenge_inner(peer_id, frame, false).await
    }

    async fn wait_for_response(&self, peer_id: &str, deadline: Duration) -> Result<Vec<u8>, PeripheralError> {
        let peer = {
            let guard = self.shared.peers.read().await;
            guard.get(peer_id).cloned()
        }
        .ok_or_else(|| PeripheralError::UnknownPeer {
            peer_id: peer_id.to_owned(),
        })?;

        let mut rx = peer.response_rx.lock().await;
        match tokio::time::timeout(deadline, rx.recv()).await {
            Ok(Some(bytes)) => Ok(bytes),
            Ok(None) => Err(PeripheralError::Backend {
                reason: format!("wifi response channel closed for peer {peer_id}"),
            }),
            Err(_) => Err(PeripheralError::ResponseTimeout {
                peer_id: peer_id.to_owned(),
                deadline_ms: u64::try_from(deadline.as_millis()).unwrap_or(u64::MAX),
            }),
        }
    }
}

async fn discovery_loop(sock: UdpSocket, tcp_port: u16, shared: Arc<WifiShared>) {
    let mut buf = [0u8; 256];
    loop {
        let (len, from) = match sock.recv_from(&mut buf).await {
            Ok(pair) => pair,
            Err(err) => {
                tracing::debug!(error = %err, "wifi UDP discovery recv error");
                continue;
            }
        };
        if len != DISCOVER_REQ_LEN || buf[0..4] != WIFI_DISCOVER_MAGIC || buf[4] != DISCOVER_REQ_TYPE {
            continue;
        }
        let nonce = &buf[5..5 + DISCOVER_NONCE_LEN];
        let tag = &buf[5 + DISCOVER_NONCE_LEN..DISCOVER_REQ_LEN];

        let matched_key = {
            let guard = shared.peers.read().await;
            guard
                .values()
                .find(|peer| {
                    let expected = hmac_sha256(&peer.bond_key, &[DISCOVER_REQ_DOMAIN, nonce]);
                    ct_eq(&expected, tag)
                })
                .map(|peer| peer.bond_key)
        };

        let Some(bond_key) = matched_key else {
            continue;
        };

        let port_be = tcp_port.to_be_bytes();
        let resp_tag = hmac_sha256(&bond_key, &[DISCOVER_RESP_DOMAIN, nonce, &port_be]);
        let mut resp = [0u8; DISCOVER_RESP_LEN];
        resp[0..4].copy_from_slice(&WIFI_DISCOVER_MAGIC);
        resp[4] = DISCOVER_RESP_TYPE;
        resp[5..5 + DISCOVER_NONCE_LEN].copy_from_slice(nonce);
        resp[5 + DISCOVER_NONCE_LEN..5 + DISCOVER_NONCE_LEN + 2].copy_from_slice(&port_be);
        resp[5 + DISCOVER_NONCE_LEN + 2..].copy_from_slice(&resp_tag);

        let _ = sock.send_to(&resp, from).await;
    }
}

async fn accept_loop(listener: TcpListener, shared: Arc<WifiShared>) {
    loop {
        let (stream, remote) = match listener.accept().await {
            Ok(pair) => pair,
            Err(err) => {
                tracing::warn!(error = %err, "wifi TCP accept failed");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let _ = stream.set_nodelay(true);
        let conn_shared = Arc::clone(&shared);
        tokio::spawn(async move {
            handle_connection(stream, remote, conn_shared).await;
        });
    }
}

async fn write_frame<W: AsyncWriteExt + Unpin>(writer: &mut W, msg_type: u8, payload: &[u8]) -> std::io::Result<()> {
    let len = u16::try_from(payload.len())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "wifi payload too large"))?;
    let mut header = [0u8; 3];
    header[0] = msg_type;
    header[1..3].copy_from_slice(&len.to_be_bytes());
    writer.write_all(&header).await?;
    if !payload.is_empty() {
        writer.write_all(payload).await?;
    }
    writer.flush().await
}

async fn read_frame<R: AsyncReadExt + Unpin>(reader: &mut R) -> std::io::Result<(u8, Vec<u8>)> {
    let mut header = [0u8; 3];
    reader.read_exact(&mut header).await?;
    let msg_type = header[0];
    let len = usize::from(u16::from_be_bytes([header[1], header[2]]));
    if len > MAX_WIFI_PAYLOAD {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "wifi frame exceeds max payload",
        ));
    }
    let mut payload = vec![0u8; len];
    if len > 0 {
        reader.read_exact(&mut payload).await?;
    }
    Ok((msg_type, payload))
}

async fn handle_connection(mut stream: TcpStream, remote: SocketAddr, shared: Arc<WifiShared>) {
    let mut server_nonce = [0u8; HANDSHAKE_NONCE_LEN];
    if getrandom::fill(&mut server_nonce).is_err() {
        return;
    }

    let handshake = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        write_frame(&mut stream, MSG_SERVER_HELLO, &server_nonce)
            .await
            .ok()?;
        let (msg_type, payload) = read_frame(&mut stream).await.ok()?;
        if msg_type != MSG_CLIENT_AUTH || payload.len() < HANDSHAKE_NONCE_LEN + 1 + HMAC_TAG_LEN {
            return None;
        }
        let client_nonce = &payload[..HANDSHAKE_NONCE_LEN];
        let peer_id_len = usize::from(payload[HANDSHAKE_NONCE_LEN]);
        if peer_id_len == 0
            || peer_id_len > MAX_PEER_ID_LEN
            || payload.len() != HANDSHAKE_NONCE_LEN + 1 + peer_id_len + HMAC_TAG_LEN
        {
            return None;
        }
        let peer_id_bytes = &payload[HANDSHAKE_NONCE_LEN + 1..HANDSHAKE_NONCE_LEN + 1 + peer_id_len];
        let client_peer_id = std::str::from_utf8(peer_id_bytes).ok()?.to_owned();
        let client_tag = &payload[HANDSHAKE_NONCE_LEN + 1 + peer_id_len..];

        // Match by `bond_key` HMAC rather than requiring `client_peer_id` to equal
        // the desktop's `bonds.toml` key: on Android, `BondRecord.peerId` stores
        // the desktop's BLE MAC address while desktop `bonds.toml` keys by the
        // phone's BLAKE3 pubkey hash. Both sides share the exact same `bond_key`.
        let matched = {
            let guard = shared.peers.read().await;
            guard
                .iter()
                .find(|(_, p)| {
                    let expected = hmac_sha256(
                        &p.bond_key,
                        &[CLIENT_AUTH_DOMAIN, &server_nonce, client_nonce, client_peer_id.as_bytes()],
                    );
                    ct_eq(&expected, client_tag)
                })
                .map(|(desktop_peer_id, p)| (desktop_peer_id.clone(), Arc::clone(p)))
        };
        let (peer_id, peer) = matched?;

        let vault_enabled = shared.vault.as_ref().is_some_and(|v| v.peer_id == peer_id);
        let server_tag = hmac_sha256(
            &peer.bond_key,
            &[SERVER_AUTH_DOMAIN, &server_nonce, client_nonce, client_peer_id.as_bytes()],
        );
        let mut auth_resp = [0u8; HMAC_TAG_LEN + 1];
        auth_resp[..HMAC_TAG_LEN].copy_from_slice(&server_tag);
        auth_resp[HMAC_TAG_LEN] = u8::from(vault_enabled);
        write_frame(&mut stream, MSG_SERVER_AUTH, &auth_resp).await.ok()?;
        Some((peer_id, peer, vault_enabled))
    })
    .await;

    let Ok(Some((peer_id, peer, vault_enabled))) = handshake else {
        tracing::debug!(%remote, "wifi handshake rejected or timed out");
        return;
    };

    let conn_id = shared.next_conn_id.fetch_add(1, Ordering::SeqCst);
    let (out_tx, mut out_rx) = mpsc::channel::<(u8, Vec<u8>)>(OUTBOUND_QUEUE_DEPTH);
    {
        let mut active = peer.active.lock().await;
        *active = Some(ActiveConn {
            conn_id,
            tx: out_tx.clone(),
        });
    }

    let vault_bridge = if vault_enabled {
        if let Some(vault) = &shared.vault {
            let (vault_out_tx, mut vault_out_rx) = mpsc::channel::<Vec<u8>>(OUTBOUND_QUEUE_DEPTH);
            let epoch = vault.handle.attach(vault_out_tx, WIFI_VAULT_VALUE_LIMIT).await;
            let tcp_tx = out_tx.clone();
            let forward_task = tokio::spawn(async move {
                while let Some(packet) = vault_out_rx.recv().await {
                    if tcp_tx.send((MSG_VAULT_PACKET, packet)).await.is_err() {
                        break;
                    }
                }
            });
            Some((vault.handle.clone(), epoch, forward_task))
        } else {
            None
        }
    } else {
        None
    };

    tracing::info!(peer_id = %peer_id, %remote, vault_enabled, "wifi peer connected");

    let (mut reader, mut writer) = stream.into_split();
    let writer_task = tokio::spawn(async move {
        while let Some((msg_type, payload)) = out_rx.recv().await {
            if write_frame(&mut writer, msg_type, &payload).await.is_err() {
                break;
            }
        }
    });

    loop {
        let frame = tokio::time::timeout(IDLE_READ_TIMEOUT, read_frame(&mut reader)).await;
        let Ok(Ok((msg_type, payload))) = frame else {
            break;
        };
        match msg_type {
            MSG_PAM_RESPONSE => {
                let _ = peer.response_tx.try_send(payload);
            }
            MSG_VAULT_PACKET => {
                if let Some((ref handle, _, _)) = vault_bridge {
                    let _ = handle.ingress(payload).await;
                }
            }
            MSG_PING => {
                if out_tx.send((MSG_PONG, payload)).await.is_err() {
                    break;
                }
            }
            MSG_PONG => {}
            _ => {
                tracing::debug!(peer_id = %peer_id, msg_type, "ignoring unknown wifi frame type");
            }
        }
    }

    writer_task.abort();
    if let Some((handle, epoch, forward_task)) = vault_bridge {
        forward_task.abort();
        handle.detach_epoch(epoch).await;
    }
    {
        let mut active = peer.active.lock().await;
        if active.as_ref().is_some_and(|c| c.conn_id == conn_id) {
            *active = None;
        }
    }
    tracing::info!(peer_id = %peer_id, %remote, "wifi peer disconnected");
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn connect_test_client(addr: SocketAddr, peer_id: &str, bond_key: &BondKey) -> (TcpStream, bool) {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let (msg_type, server_nonce) = read_frame(&mut stream).await.unwrap();
        assert_eq!(msg_type, MSG_SERVER_HELLO);
        assert_eq!(server_nonce.len(), HANDSHAKE_NONCE_LEN);

        let client_nonce = [0x42u8; HANDSHAKE_NONCE_LEN];
        let tag = hmac_sha256(
            bond_key,
            &[CLIENT_AUTH_DOMAIN, &server_nonce, &client_nonce, peer_id.as_bytes()],
        );
        let mut payload = Vec::new();
        payload.extend_from_slice(&client_nonce);
        payload.push(u8::try_from(peer_id.len()).unwrap());
        payload.extend_from_slice(peer_id.as_bytes());
        payload.extend_from_slice(&tag);
        write_frame(&mut stream, MSG_CLIENT_AUTH, &payload).await.unwrap();

        let (resp_type, resp) = read_frame(&mut stream).await.unwrap();
        assert_eq!(resp_type, MSG_SERVER_AUTH);
        assert_eq!(resp.len(), HMAC_TAG_LEN + 1);
        let expected_server = hmac_sha256(
            bond_key,
            &[SERVER_AUTH_DOMAIN, &server_nonce, &client_nonce, peer_id.as_bytes()],
        );
        assert!(ct_eq(&expected_server, &resp[..HMAC_TAG_LEN]));
        (stream, resp[HMAC_TAG_LEN] == 1)
    }

    #[tokio::test]
    async fn pam_challenge_and_response_round_trip() {
        let bond_key = [0x11u8; 32];
        let peer_id = "abcdef0123456789";
        let wifi = WifiPeripheral::bind("127.0.0.1:0".parse().unwrap(), None).await.unwrap();
        wifi.add_peer(peer_id, &bond_key).await.unwrap();

        let (mut client, vault_enabled) = connect_test_client(wifi.local_addr(), peer_id, &bond_key).await;
        assert!(!vault_enabled);

        // Wait briefly for server to register active connection.
        for _ in 0..20 {
            if wifi.is_peer_connected(peer_id).await {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(wifi.is_peer_connected(peer_id).await);

        let challenge = b"test-challenge-frame";
        wifi.notify_challenge(peer_id, challenge).await.unwrap();

        let (msg_type, received) = read_frame(&mut client).await.unwrap();
        assert_eq!(msg_type, MSG_PAM_CHALLENGE);
        assert_eq!(received, challenge);

        let response = b"signed-response-64-bytes";
        write_frame(&mut client, MSG_PAM_RESPONSE, response).await.unwrap();

        let got = wifi.wait_for_response(peer_id, Duration::from_secs(2)).await.unwrap();
        assert_eq!(got, response);
    }

    #[tokio::test]
    async fn bad_handshake_tag_is_rejected() {
        let bond_key = [0x22u8; 32];
        let wrong_key = [0x99u8; 32];
        let peer_id = "peer-reject-test";
        let wifi = WifiPeripheral::bind("127.0.0.1:0".parse().unwrap(), None).await.unwrap();
        wifi.add_peer(peer_id, &bond_key).await.unwrap();

        let mut stream = TcpStream::connect(wifi.local_addr()).await.unwrap();
        let (_, server_nonce) = read_frame(&mut stream).await.unwrap();
        let client_nonce = [0x33u8; HANDSHAKE_NONCE_LEN];
        let bad_tag = hmac_sha256(
            &wrong_key,
            &[CLIENT_AUTH_DOMAIN, &server_nonce, &client_nonce, peer_id.as_bytes()],
        );
        let mut payload = Vec::new();
        payload.extend_from_slice(&client_nonce);
        payload.push(u8::try_from(peer_id.len()).unwrap());
        payload.extend_from_slice(peer_id.as_bytes());
        payload.extend_from_slice(&bad_tag);
        write_frame(&mut stream, MSG_CLIENT_AUTH, &payload).await.unwrap();

        assert!(read_frame(&mut stream).await.is_err());
        assert!(!wifi.is_peer_connected(peer_id).await);
    }

    #[tokio::test]
    async fn udp_discovery_answers_bonded_peer_and_ignores_unbonded() {
        let bond_key = [0x55u8; 32];
        let wrong_key = [0x66u8; 32];
        let peer_id = "discover-peer";
        let wifi = WifiPeripheral::bind("127.0.0.1:0".parse().unwrap(), None).await.unwrap();
        wifi.add_peer(peer_id, &bond_key).await.unwrap();

        let client_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let nonce = [0x77u8; DISCOVER_NONCE_LEN];

        // Wrong key should get no reply.
        let mut bad_req = [0u8; DISCOVER_REQ_LEN];
        bad_req[0..4].copy_from_slice(&WIFI_DISCOVER_MAGIC);
        bad_req[4] = DISCOVER_REQ_TYPE;
        bad_req[5..5 + DISCOVER_NONCE_LEN].copy_from_slice(&nonce);
        let bad_tag = hmac_sha256(&wrong_key, &[DISCOVER_REQ_DOMAIN, &nonce]);
        bad_req[5 + DISCOVER_NONCE_LEN..].copy_from_slice(&bad_tag);
        client_udp.send_to(&bad_req, wifi.local_addr()).await.unwrap();
        let mut buf = [0u8; 128];
        assert!(tokio::time::timeout(Duration::from_millis(100), client_udp.recv_from(&mut buf)).await.is_err());

        // Valid key gets authenticated response with the TCP port.
        let mut req = [0u8; DISCOVER_REQ_LEN];
        req[0..4].copy_from_slice(&WIFI_DISCOVER_MAGIC);
        req[4] = DISCOVER_REQ_TYPE;
        req[5..5 + DISCOVER_NONCE_LEN].copy_from_slice(&nonce);
        let tag = hmac_sha256(&bond_key, &[DISCOVER_REQ_DOMAIN, &nonce]);
        req[5 + DISCOVER_NONCE_LEN..].copy_from_slice(&tag);
        client_udp.send_to(&req, wifi.local_addr()).await.unwrap();

        let (len, _) = tokio::time::timeout(Duration::from_secs(2), client_udp.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(len, DISCOVER_RESP_LEN);
        assert_eq!(&buf[0..4], &WIFI_DISCOVER_MAGIC);
        assert_eq!(buf[4], DISCOVER_RESP_TYPE);
        assert_eq!(&buf[5..5 + DISCOVER_NONCE_LEN], &nonce);
        let port = u16::from_be_bytes([buf[5 + DISCOVER_NONCE_LEN], buf[5 + DISCOVER_NONCE_LEN + 1]]);
        assert_eq!(port, wifi.local_addr().port());
        let expected_resp_tag = hmac_sha256(&bond_key, &[DISCOVER_RESP_DOMAIN, &nonce, &port.to_be_bytes()]);
        assert!(ct_eq(&expected_resp_tag, &buf[5 + DISCOVER_NONCE_LEN + 2..DISCOVER_RESP_LEN]));
    }

    #[tokio::test]
    async fn vault_packet_round_trip_over_wifi() {
        let bond_key = [0x88u8; 32];
        let peer_id = "vault-wifi-peer";
        let wifi = WifiPeripheral::bind("127.0.0.1:0".parse().unwrap(), Some(peer_id.to_owned()))
            .await
            .unwrap();
        wifi.add_peer(peer_id, &bond_key).await.unwrap();

        let (mut client, vault_enabled) = connect_test_client(wifi.local_addr(), peer_id, &bond_key).await;
        assert!(vault_enabled);

        let endpoint = wifi.vault_endpoint().unwrap();
        let mut tx = loop {
            match endpoint.begin().await {
                Ok(t) => break t,
                Err(_) => tokio::time::sleep(Duration::from_millis(10)).await,
            }
        };

        let outbound = vec![0xAAu8; 40];
        tx.send(&outbound).await.unwrap();
        let (msg_type, got_out) = read_frame(&mut client).await.unwrap();
        assert_eq!(msg_type, MSG_VAULT_PACKET);
        assert_eq!(got_out, outbound);

        let inbound = vec![0xBBu8; 48];
        write_frame(&mut client, MSG_VAULT_PACKET, &inbound).await.unwrap();
        let got_in = tx.receive().await.unwrap();
        assert_eq!(got_in, inbound);
    }
}
