//! S-022 owned socket registration, separate from the root-only PAM socket.
use std::{
    os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};
use tokio::net::UnixListener;
/// Owns one vault listener; binding never replaces an existing filesystem entry.
pub struct VaultSocket {
    listener: UnixListener,
    registration: SocketRegistration,
}
struct SocketRegistration {
    path: PathBuf,
    device: u64,
    inode: u64,
}
impl Drop for SocketRegistration {
    fn drop(&mut self) {
        if std::fs::symlink_metadata(&self.path).is_ok_and(|m| m.file_type().is_socket() && m.dev() == self.device && m.ino() == self.inode)
        {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}
impl VaultSocket {
    /// Make only the dedicated root-owned vault directory traversable; never use for PAM.
    /// Systemd creates it privately and removes it on service stop to clear stale sockets.
    pub fn prepare_directory(path: &Path) -> std::io::Result<()> {
        if !nix::unistd::geteuid().is_root() {
            return Err(std::io::ErrorKind::PermissionDenied.into());
        }
        crate::vault_enrollment::check_ancestors(&path.join("socket")).map_err(|_| std::io::ErrorKind::PermissionDenied)?;
        let directory = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(path)?;
        directory.set_permissions(std::fs::Permissions::from_mode(0o755))
    }
    fn assign_owner(&self, uid: u32) -> std::io::Result<()> {
        if uid == u32::MAX {
            return Err(std::io::ErrorKind::InvalidInput.into());
        }
        nix::unistd::chown(&self.registration.path, Some(nix::unistd::Uid::from_raw(uid)), None)?;
        Ok(())
    }
    /// Run the bounded service and remove only this socket registration on exit.
    pub async fn serve(self, service: std::sync::Arc<crate::vault_service::VaultService>) -> Result<(), crate::vault_ipc::VaultIpcError> {
        let Self {
            listener,
            registration: _registration,
        } = self;
        service.serve_listener(listener).await
    }
    /// Bind only beneath root-owned, non-writable ancestors. Never create parents.
    pub fn bind(path: &Path, uid: u32) -> std::io::Result<Self> {
        crate::vault_enrollment::check_ancestors(path).map_err(|_| std::io::ErrorKind::PermissionDenied)?;
        if !nix::unistd::geteuid().is_root() {
            return Err(std::io::ErrorKind::PermissionDenied.into());
        }
        let socket = Self::bind_checked(path)?;
        socket.assign_owner(uid)?;
        Ok(socket)
    }
    fn bind_checked(path: &Path) -> std::io::Result<Self> {
        let listener = UnixListener::bind(path)?;
        let metadata = std::fs::symlink_metadata(path)?;
        let registration = SocketRegistration {
            path: path.to_owned(),
            device: metadata.dev(),
            inode: metadata.ino(),
        };
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        Ok(Self { listener, registration })
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;
    // Journey: specs/journeys/JOURNEY-S-022-persistent-vault.md
    #[tokio::test]
    async fn existing_files_are_never_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.sock");
        std::fs::write(&path, b"keep").unwrap();
        assert!(VaultSocket::bind_checked(&path).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"keep");
    }
    #[tokio::test]
    async fn public_bind_rejects_user_writable_ancestors() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.sock");
        assert!(VaultSocket::bind(&path, nix::unistd::geteuid().as_raw()).is_err());
        assert!(VaultSocket::prepare_directory(dir.path()).is_err());
        assert!(!path.exists());
    }
    #[tokio::test]
    async fn bound_socket_is_private_and_connectable() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.sock");
        let socket = VaultSocket::bind_checked(&path).unwrap();
        assert_eq!(std::fs::symlink_metadata(&path).unwrap().mode() & 0o777, 0o600);
        let _client = tokio::net::UnixStream::connect(&path).await.unwrap();
        assert!(socket.listener.accept().await.is_ok());
        drop(socket);
        assert!(!path.exists());
    }
    #[tokio::test]
    async fn cleanup_preserves_a_replacement_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.sock");
        let socket = VaultSocket::bind_checked(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        std::fs::write(&path, b"replacement").unwrap();
        drop(socket);
        assert_eq!(std::fs::read(&path).unwrap(), b"replacement");
    }
    #[tokio::test]
    async fn socket_owner_is_explicit_and_sentinel_uid_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.sock");
        let socket = VaultSocket::bind_checked(&path).unwrap();
        socket.assign_owner(nix::unistd::geteuid().as_raw()).unwrap();
        assert_eq!(std::fs::symlink_metadata(&path).unwrap().uid(), nix::unistd::geteuid().as_raw());
        assert!(socket.assign_owner(u32::MAX).is_err());
    }
    #[tokio::test]
    async fn serving_revoked_enrollment_removes_socket() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.sock");
        let socket = VaultSocket::bind_checked(&path).unwrap();
        let (endpoint, _radio) = syauth_transport::vault_gatt::testkit::TestVaultRadio::new().await;
        let enrollment =
            crate::vault_authorization::TrustedEnrollment::new(nix::unistd::geteuid().as_raw(), [2; 32], [3; 32], [4; 32]).unwrap();
        let service = std::sync::Arc::new(crate::vault_service::VaultService::new(
            enrollment,
            endpoint,
            crate::vault_service::tests::test_config(),
        ));
        service.revoke();
        socket.serve(service).await.unwrap();
        assert!(!path.exists());
    }
}
