//! Root startup and shutdown wiring for an explicitly provisioned vault enrollment.
use crate::{
    vault_authorization::TrustedEnrollment,
    vault_enrollment::{EnrollmentError, EnrollmentMetadata},
    vault_service::VaultService,
    vault_socket::VaultSocket,
};
use std::{path::PathBuf, sync::Arc};
use syauth_transport::vault_gatt::VaultGatt;

/// Explicit paths; the credential must be supplied by systemd, not a plaintext key file.
#[derive(Debug, Clone)]
pub struct VaultConfig {
    /// Validated public enrollment metadata.
    pub enrollment: PathBuf,
    /// Decrypted runtime path created by LoadCredentialEncrypted.
    pub credential: PathBuf,
}
fn confirmed_peer(identity: &[u8; 32], bond: Option<&syauth_core::Bond>) -> Result<String, EnrollmentError> {
    let bond = bond
        .filter(|bond| bond.pubkey == *identity && bond.status == syauth_core::BondStatus::Bonded)
        .ok_or(EnrollmentError)?;
    Ok(bond.peer_id.clone())
}
pub(crate) struct PreparedVault {
    metadata: EnrollmentMetadata,
    tls: Arc<rustls::ServerConfig>,
    pub peer_id: String,
}
pub(crate) struct RunningVault {
    service: Arc<VaultService>,
    task: tokio::task::JoinHandle<()>,
}
impl Drop for RunningVault {
    fn drop(&mut self) {
        self.service.revoke();
        self.task.abort();
    }
}
impl RunningVault {
    pub async fn stop(mut self) {
        self.service.revoke();
        let _ = (&mut self.task).await;
    }
}
impl PreparedVault {
    pub fn start(
        self,
        endpoint: tokio::sync::watch::Receiver<Option<Arc<VaultGatt>>>,
        wifi_endpoint: Option<Arc<VaultGatt>>,
    ) -> Result<RunningVault, EnrollmentError> {
        let enrollment = TrustedEnrollment::new(
            self.metadata.uid,
            self.metadata.account,
            self.metadata.host,
            self.metadata.enrollment,
        )
        .map_err(|_| EnrollmentError)?;
        VaultSocket::prepare_directory(std::path::Path::new("/run/syauth-vault")).map_err(|_| EnrollmentError)?;
        let socket = VaultSocket::bind(
            &PathBuf::from(format!("/run/syauth-vault/{}.sock", self.metadata.uid)),
            self.metadata.uid,
        )
        .map_err(|_| EnrollmentError)?;
        let service = Arc::new(VaultService::new_following_with_wifi(
            enrollment,
            endpoint,
            wifi_endpoint,
            self.tls,
        ));
        let serving = service.clone();
        let task = tokio::spawn(async move {
            if socket.serve(serving).await.is_err() {
                tracing::error!("vault listener failed");
            }
        });
        Ok(RunningVault { service, task })
    }
    pub fn address(&self) -> [u8; 6] {
        self.metadata.phone_address
    }
    pub fn load(config: &VaultConfig, bond: Option<&syauth_core::Bond>) -> Result<Self, EnrollmentError> {
        let metadata = EnrollmentMetadata::load(&config.enrollment)?;
        let peer_id = confirmed_peer(&metadata.phone_identity, bond)?;
        // SPEC-DEVIATION: §3.2 D6 — DEV-006 approved boot identity — see docs/known-gaps.md
        let tls = Arc::new(metadata.restore_tls_credential(&config.credential)?);
        Ok(Self { metadata, tls, peer_id })
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn normal_shutdown_closes_listener() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.sock");
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        let (endpoint, _radio) = syauth_transport::vault_gatt::testkit::TestVaultRadio::new().await;
        let enrollment = TrustedEnrollment::new(nix::unistd::geteuid().as_raw(), [2; 32], [3; 32], [4; 32]).unwrap();
        let service = Arc::new(VaultService::new(enrollment, endpoint, crate::vault_service::tests::test_config()));
        let serving = service.clone();
        let task = tokio::spawn(async move {
            serving.serve_listener(listener).await.unwrap();
        });
        tokio::time::timeout(std::time::Duration::from_secs(1), RunningVault { service, task }.stop())
            .await
            .unwrap();
        assert!(tokio::net::UnixStream::connect(path).await.is_err());
    }
    #[tokio::test]
    async fn dropping_runtime_revokes_service_and_aborts_task() {
        let (endpoint, _radio) = syauth_transport::vault_gatt::testkit::TestVaultRadio::new().await;
        let service = Arc::new(VaultService::new(
            TrustedEnrollment::new(nix::unistd::geteuid().as_raw(), [2; 32], [3; 32], [4; 32]).unwrap(),
            endpoint,
            crate::vault_service::tests::test_config(),
        ));
        let task = tokio::spawn(std::future::pending());
        let abort = task.abort_handle();
        drop(RunningVault {
            service: service.clone(),
            task,
        });
        tokio::task::yield_now().await;
        assert!(abort.is_finished());
        let (server, _client) = tokio::net::UnixStream::pair().unwrap();
        tokio::time::timeout(std::time::Duration::from_millis(100), service.serve_connection(server))
            .await
            .unwrap()
            .unwrap();
    }
    #[test]
    fn startup_rejects_untrusted_paths() {
        let config = VaultConfig {
            enrollment: "/tmp/syauth-untrusted-enrollment".into(),
            credential: "/tmp/syauth-untrusted-credential".into(),
        };
        assert!(PreparedVault::load(&config, None).is_err());
    }
    #[test]
    fn requires_matching_active_bond() {
        let mut bond = syauth_core::Bond {
            peer_id: syauth_core::peer_id_from_pubkey(&[1; 32]),
            pubkey: [1; 32],
            name: "test".into(),
            created_at: time::OffsetDateTime::UNIX_EPOCH,
            status: syauth_core::BondStatus::Bonded,
        };
        assert!(confirmed_peer(&[1; 32], Some(&bond)).is_ok());
        assert!(confirmed_peer(&[2; 32], Some(&bond)).is_err());
        assert!(confirmed_peer(&[1; 32], None).is_err());
        bond.status = syauth_core::BondStatus::Revoked { reason: "test".into() };
        assert!(confirmed_peer(&[1; 32], Some(&bond)).is_err());
        let directory = tempfile::tempdir().unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let path = directory.path().join("bonds.toml");
        let mut store = syauth_core::BondStore::empty();
        store.add(bond).unwrap();
        store.save(&path).unwrap();
        let restored = syauth_core::BondStore::load(&path).unwrap();
        assert_eq!(restored.list().len(), 1);
        assert!(confirmed_peer(&[1; 32], restored.list().first()).is_err());
    }
}
