//! S-022 single-connection request handling, separate from logged PAM RPC types.
use std::sync::Arc;

use syauth_transport::vault_gatt::{VaultGatt, VaultGattError};
use tokio::{io::AsyncReadExt, net::UnixStream};

use crate::{
    vault_authorization::{AuthorizationError, TrustedEnrollment},
    vault_ipc::{LocalResponse, VaultIpcError, write_response},
};

const RESPONSE_WRITE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3);

/// One immutable enrollment's authorized local-to-phone path.
/// Constructor inputs must come from the same confirmed root-owned enrollment.
pub struct VaultService {
    enrollment: TrustedEnrollment,
    endpoint: Arc<VaultGatt>,
    tls: Arc<rustls::ServerConfig>,
}
impl VaultService {
    /// Bind trusted metadata, its radio endpoint and pinned TLS configuration.
    pub fn new(enrollment: TrustedEnrollment, endpoint: Arc<VaultGatt>, tls: Arc<rustls::ServerConfig>) -> Self {
        Self { enrollment, endpoint, tls }
    }
    /// Handle exactly one owned socket. Ok means handled, not authenticated.
    /// The caller must bound listener concurrency and verify listener ownership.
    pub async fn serve_connection(&self, mut stream: UnixStream) -> Result<(), VaultIpcError> {
        if let Some(response) = self.process(&mut stream).await {
            tokio::time::timeout(RESPONSE_WRITE_TIMEOUT, write_response(&mut stream, &response))
                .await
                .map_err(|_| VaultIpcError::Io)??;
        }
        Ok(())
    }
    async fn process(&self, stream: &mut UnixStream) -> Option<LocalResponse> {
        let request = match self.enrollment.read_authorized(stream).await {
            Ok(request) => request,
            Err(AuthorizationError::Unavailable) => return Some(LocalResponse::Unavailable),
            Err(_) => return Some(LocalResponse::Denied),
        };
        let transaction = match self.endpoint.begin().await {
            Ok(transaction) => transaction,
            Err(_) => return Some(LocalResponse::Unavailable),
        };
        let cancelled = async {
            let mut byte = [0];
            let _ = stream.read(&mut byte).await;
        };
        match transaction.exchange_cancellable(self.tls.clone(), request, cancelled).await {
            Ok(payload) => Some(LocalResponse::Success(payload)),
            Err(VaultGattError::Cancelled) => None,
            Err(VaultGattError::Protocol | VaultGattError::InvalidPacket) => Some(LocalResponse::Denied),
            Err(_) => Some(LocalResponse::Unavailable),
        }
    }
}

#[cfg(test)]
mod tests {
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

    fn test_config() -> std::sync::Arc<rustls::ServerConfig> {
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
