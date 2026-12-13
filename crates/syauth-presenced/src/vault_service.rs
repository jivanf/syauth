//! S-022 single-connection request handling, separate from logged PAM RPC types.
use std::sync::Arc;

use syauth_transport::vault_gatt::{VaultGatt, VaultGattError};
use tokio::{io::AsyncReadExt, net::UnixStream};

use crate::{
    vault_authorization::{AuthorizationError, TrustedEnrollment},
    vault_ipc::{LocalResponse, VaultIpcError, write_response},
};

const RESPONSE_WRITE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3);
/// Hard cap on accepted per-enrollment request handlers, including idle callers.
pub const MAX_CONNECTIONS: usize = 8;

/// One immutable enrollment's authorized local-to-phone path.
/// Constructor inputs must come from the same confirmed root-owned enrollment.
pub struct VaultService {
    enrollment: TrustedEnrollment,
    endpoint: tokio::sync::watch::Receiver<Option<Arc<VaultGatt>>>,
    wifi_endpoint: Option<Arc<VaultGatt>>,
    tls: Arc<rustls::ServerConfig>,
    revoked: tokio::sync::watch::Sender<bool>,
}
struct RevokeOnDrop<'a>(&'a VaultService);
impl Drop for RevokeOnDrop<'_> {
    fn drop(&mut self) {
        self.0.revoke();
    }
}
impl VaultService {
    /// Serve a pre-bound socket whose protected path and permissions the caller
    /// has verified. Revocation closes the listener; it never removes its path.
    pub async fn serve_listener(self: Arc<Self>, listener: tokio::net::UnixListener) -> Result<(), VaultIpcError> {
        let _revoke_on_exit = RevokeOnDrop(&self);
        let mut revoked = self.revoked.subscribe();
        let mut requests = tokio::task::JoinSet::new();
        loop {
            let (stream, _) = tokio::select! { biased;
                _ = revoked.wait_for(|value| *value) => break,
                _ = requests.join_next(), if !requests.is_empty() => continue,
                result = listener.accept() => result.map_err(|_| VaultIpcError::Io)?,
            };
            if requests.len() < MAX_CONNECTIONS {
                let service = self.clone();
                requests.spawn(async move { service.serve_connection(stream).await });
            }
        }
        drop(listener);
        while requests.join_next().await.is_some() {}
        Ok(())
    }
    /// Bind trusted metadata, its radio endpoint and pinned TLS configuration.
    pub fn new(enrollment: TrustedEnrollment, endpoint: Arc<VaultGatt>, tls: Arc<rustls::ServerConfig>) -> Self {
        Self::new_following(enrollment, tokio::sync::watch::channel(Some(endpoint)).1, tls)
    }
    /// Follow replacement registrations for this same immutable enrollment.
    pub fn new_following(
        enrollment: TrustedEnrollment,
        endpoint: tokio::sync::watch::Receiver<Option<Arc<VaultGatt>>>,
        tls: Arc<rustls::ServerConfig>,
    ) -> Self {
        Self::new_following_with_wifi(enrollment, endpoint, None, tls)
    }
    /// Follow BLE replacement registrations while preferring a Wi-Fi vault endpoint when connected.
    pub fn new_following_with_wifi(
        enrollment: TrustedEnrollment,
        endpoint: tokio::sync::watch::Receiver<Option<Arc<VaultGatt>>>,
        wifi_endpoint: Option<Arc<VaultGatt>>,
        tls: Arc<rustls::ServerConfig>,
    ) -> Self {
        Self {
            enrollment,
            endpoint,
            wifi_endpoint,
            tls,
            revoked: tokio::sync::watch::channel(false).0,
        }
    }
    /// Permanently disable this enrollment instance and signal pending requests.
    pub fn revoke(&self) {
        self.revoked.send_replace(true);
    }
    /// Handle exactly one owned socket. Ok means handled, not authenticated.
    /// The caller must bound listener concurrency and verify listener ownership.
    pub async fn serve_connection(&self, mut stream: UnixStream) -> Result<(), VaultIpcError> {
        if *self.revoked.borrow() {
            return Ok(());
        }
        if let Some(response) = self.process(&mut stream).await {
            let mut revoked = self.revoked.subscribe();
            tokio::select! { biased;
                _ = revoked.wait_for(|value| *value) => {},
                result = tokio::time::timeout(RESPONSE_WRITE_TIMEOUT, write_response(&mut stream, &response)) => { result.map_err(|_| VaultIpcError::Io)??; }
            }
        }
        Ok(())
    }
    async fn process(&self, stream: &mut UnixStream) -> Option<LocalResponse> {
        let mut revoked = self.revoked.subscribe();
        let authorized = tokio::select! { biased;
            _ = revoked.wait_for(|value| *value) => return None,
            result = self.enrollment.read_authorized(stream) => result,
        };
        let request = match authorized {
            Ok(request) => request,
            Err(AuthorizationError::Unavailable) => return Some(LocalResponse::Unavailable),
            Err(_) => return Some(LocalResponse::Denied),
        };
        let reservation = tokio::select! { biased;
            _ = revoked.wait_for(|value| *value) => return None,
            result = async {
                if let Some(wifi) = &self.wifi_endpoint {
                    match wifi.begin().await {
                        Ok(tx) => {
                            tracing::info!("vault channel reserved over wifi");
                            return Ok(tx);
                        }
                        Err(VaultGattError::Unavailable) => {}
                        Err(err) => return Err(err),
                    }
                }
                let endpoint = self.endpoint.borrow().clone().ok_or(VaultGattError::Unavailable)?;
                endpoint.begin().await
            } => result,
        };
        let transaction = match reservation {
            Ok(transaction) => transaction,
            Err(error) => {
                tracing::warn!(?error, "vault channel reservation failed");
                return Some(LocalResponse::Unavailable);
            }
        };
        let cancelled = async {
            let mut byte = [0];
            tokio::select! { biased;
                _ = revoked.wait_for(|value| *value) => {},
                _ = stream.read(&mut byte) => {},
            }
        };
        match transaction.exchange_cancellable(self.tls.clone(), request, cancelled).await {
            Ok(payload) => Some(LocalResponse::Success(payload)),
            Err(VaultGattError::Cancelled) => None,
            Err(VaultGattError::Protocol | VaultGattError::InvalidPacket) => Some(LocalResponse::Denied),
            Err(error) => {
                tracing::warn!(?error, "vault channel exchange failed");
                Some(LocalResponse::Unavailable)
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use syauth_transport::vault_gatt::testkit::TestVaultRadio;
    use tokio::{io::AsyncReadExt, net::UnixStream};

    use super::*;
    use crate::vault_authorization::TrustedEnrollment;

    // Journey: specs/journeys/JOURNEY-S-022-persistent-vault.md
    #[tokio::test]
    async fn unauthorized_socket_is_denied_without_radio_traffic() {
        let (server, mut client) = UnixStream::pair().unwrap();
        let uid = server.peer_cred().unwrap().uid().wrapping_add(1);
        let enrollment = TrustedEnrollment::new(uid, [2; 32], [3; 32], [4; 32]).unwrap();
        let (endpoint, mut radio) = TestVaultRadio::new().await;
        let service = VaultService::new(enrollment, endpoint, test_config());
        service.serve_connection(server).await.unwrap();
        let mut wire = Vec::new();
        client.read_to_end(&mut wire).await.unwrap();
        assert_eq!(wire, [b"SYVRES01".as_slice(), &[1, 0, 0]].concat());
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(10), radio.receive())
                .await
                .is_err()
        );
    }

    pub(crate) fn test_config() -> std::sync::Arc<rustls::ServerConfig> {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let cert = rcgen::CertificateParams::new(vec!["host.invalid".into()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.der().clone()).unwrap();
        syauth_core::vault_tls::server_config(
            roots,
            vec![cert.der().clone()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
        )
        .unwrap()
        .into()
    }
}
