//! S-022 Android transport adapter. Hardware AES keys never enter this module.
use crate::MobileError;
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use std::sync::{Arc, Mutex};
use syauth_core::vault_protocol::{decode_message, encode_message};
use syauth_core::{vault_channel::VaultChannel, vault_tls};
use zeroize::Zeroizing;

const MAX_IDENTITY_BYTES: usize = 4096;
/// Fixed service name within explicitly pinned host certificates, never DNS.
pub const VAULT_SERVER_NAME: &str = syauth_core::vault_identity::SERVER_NAME;

pub(crate) fn failure() -> MobileError {
    MobileError::VerifyFailed {
        reason: "vault session rejected".into(),
    }
}

/// Owned connection, serialized across UniFFI calls; no process-global sessions.
pub struct VaultSession {
    state: Mutex<SessionState>,
}

/// Validated request copied to Android; caller must wipe payload after use.
pub struct VaultRequest {
    /// Wrap (1) or unwrap (2), never a peer-provided response.
    pub kind: u8,
    /// Canonical hardware associated data; verify enrollment before prompting.
    pub binding: Vec<u8>,
    /// Transient key or encrypted blob; never log or persist a plaintext key.
    pub payload: Vec<u8>,
}

struct SessionState {
    channel: VaultChannel,
    pending: Option<Zeroizing<Vec<u8>>>,
}

impl SessionState {
    fn close(&mut self) {
        self.channel.close();
        self.pending = None;
    }
}

impl VaultSession {
    /// Consume encrypted bytes and return only a complete authenticated request.
    pub fn receive(&self, bytes: Vec<u8>) -> Result<Option<VaultRequest>, MobileError> {
        self.apply(|state| {
            let Some(record) = state.channel.receive(&bytes).map_err(|_| failure())? else {
                return Ok(None);
            };
            let request = decode_message(&record).map_err(|_| failure())?;
            if !matches!(request.kind, 1 | 2) {
                return Err(failure());
            }
            let result = VaultRequest {
                kind: request.kind,
                binding: request.binding.to_vec(),
                payload: request.payload.to_vec(),
            };
            state.pending = Some(record);
            Ok(Some(result))
        })
    }
    /// Check authenticated transport readiness, not biometric consent.
    pub fn is_ready(&self) -> bool {
        self.state.lock().is_ok_and(|state| state.channel.is_ready())
    }
    /// Drain public handshake bytes or encrypted response bytes for BLE.
    pub fn take_outgoing(&self) -> Result<Vec<u8>, MobileError> {
        self.apply(|state| state.channel.take_outgoing().map_err(|_| failure()))
    }
    /// Cancel on timeout, disconnect, denial or activity destruction.
    pub fn cancel(&self) -> Result<(), MobileError> {
        self.state.lock().map_err(|_| failure())?.close();
        Ok(())
    }
    fn apply<T>(&self, operation: impl FnOnce(&mut SessionState) -> Result<T, MobileError>) -> Result<T, MobileError> {
        let mut state = self.state.lock().map_err(|_| failure())?;
        let result = operation(&mut state);
        if result.is_err() {
            state.close();
        }
        result
    }
    /// Bind one hardware operation result to the received request. Empty means rejection.
    pub fn respond(&self, payload: Vec<u8>) -> Result<(), MobileError> {
        let payload = Zeroizing::new(payload);
        self.apply(|state| {
            let pending = state.pending.take().ok_or_else(failure)?;
            let request = decode_message(&pending).map_err(|_| failure())?;
            let kind = if payload.is_empty() { 5 } else { request.kind + 2 };
            let response = encode_message(kind, request.request, request.binding, &payload).map_err(|_| failure())?;
            state.channel.send(&response).map_err(|_| failure())
        })
    }
    /// Create a fresh client from explicitly enrolled DER identities.
    /// `phone_key` is a transport-only PKCS#8 key, never a hardware vault key.
    pub fn new(host_certificate: Vec<u8>, phone_certificate: Vec<u8>, phone_key: Vec<u8>) -> Result<Self, MobileError> {
        let mut key = Zeroizing::new(phone_key);
        if [host_certificate.len(), phone_certificate.len(), key.len()]
            .iter()
            .any(|len| *len == 0 || *len > MAX_IDENTITY_BYTES)
        {
            return Err(failure());
        }
        let mut roots = rustls::RootCertStore::empty();
        roots.add(CertificateDer::from(host_certificate)).map_err(|_| failure())?;
        // AWS-LC's load_private_key wraps the transferred DER in Zeroizing.
        let key = PrivatePkcs8KeyDer::from(std::mem::take(&mut *key));
        let config = vault_tls::client_config(roots, vec![CertificateDer::from(phone_certificate)], key.into()).map_err(|_| failure())?;
        let connection =
            rustls::ClientConnection::new(Arc::new(config), VAULT_SERVER_NAME.try_into().map_err(|_| failure())?).map_err(|_| failure())?;
        Ok(Self {
            state: Mutex::new(SessionState {
                channel: VaultChannel::new(connection.into()),
                pending: None,
            }),
        })
    }
}
