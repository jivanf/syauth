//! S-022 public enrollment metadata. This module never stores private keys.
use std::{
    fs::OpenOptions,
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};
const MAX_METADATA_BYTES: usize = 64 * 1024;
const MAX_CERTIFICATE_BYTES: usize = 4096;
const ROOT_UID: u32 = 0;
const BINDING_UID: std::ops::Range<usize> = 8..12;
const BINDING_ACCOUNT: std::ops::Range<usize> = 12..44;
const BINDING_HOST: std::ops::Range<usize> = 44..76;
const BINDING_ENROLLMENT: std::ops::Range<usize> = 76..108;

/// Opaque enrollment rejection; no file contents are included in errors.
#[derive(Debug, thiserror::Error)]
#[error("invalid or inaccessible vault enrollment")]
pub struct EnrollmentError;

/// Public metadata from an explicitly confirmed enrollment. No private-key field.
/// The loader validates storage/schema; TLS verifies certificates and key matching.
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrollmentMetadata {
    /// Schema version, currently one.
    pub version: u32,
    /// Exact local UID allowed to request this enrollment.
    pub uid: u32,
    /// Bitwarden account SHA-256.
    pub account: [u8; 32],
    /// Confirmed host identity binding.
    pub host: [u8; 32],
    /// Fresh enrollment identifier bound into the hardware ciphertext.
    pub enrollment: [u8; 32],
    /// Confirmed phone identity, distinct from its public TLS certificate.
    pub phone_identity: [u8; 32],
    /// Enrolled Bluetooth address; no arbitrary peer selection by IPC.
    pub phone_address: [u8; 6],
    /// DER-encoded public host certificate.
    pub host_certificate: Vec<u8>,
    /// DER-encoded public phone certificate pinned for TLS authentication.
    pub phone_certificate: Vec<u8>,
}

fn decode_metadata(bytes: &[u8]) -> Result<EnrollmentMetadata, EnrollmentError> {
    if bytes.len() > MAX_METADATA_BYTES {
        return Err(EnrollmentError);
    }
    let value: EnrollmentMetadata = serde_json::from_slice(bytes).map_err(|_| EnrollmentError)?;
    validate_metadata(&value)?;
    Ok(value)
}

fn validate_metadata(value: &EnrollmentMetadata) -> Result<(), EnrollmentError> {
    if value.version != 1
        || value.uid == u32::MAX
        || [value.account, value.host, value.enrollment, value.phone_identity].contains(&[0; 32])
        || value.phone_address == [0; 6]
    {
        return Err(EnrollmentError);
    }
    if [&value.host_certificate, &value.phone_certificate]
        .iter()
        .any(|cert| !(1..=MAX_CERTIFICATE_BYTES).contains(&cert.len()))
    {
        return Err(EnrollmentError);
    }
    Ok(())
}

impl EnrollmentMetadata {
    /// Map a public phone record; this neither authenticates it nor authorizes installation.
    /// The caller must verify the pending host binding, both pins and explicit consent.
    /// Supply the phone address from the existing desktop bond, not the record's desktop address.
    pub fn from_phone_record(bytes: &[u8], phone_address: [u8; 6]) -> Result<Self, EnrollmentError> {
        let record = syauth_core::vault_enrollment::PublicEnrollment::decode(bytes).map_err(|_| EnrollmentError)?;
        let value = Self {
            version: 1,
            uid: u32::from_be_bytes(record.binding[BINDING_UID].try_into().map_err(|_| EnrollmentError)?),
            account: record.binding[BINDING_ACCOUNT].try_into().map_err(|_| EnrollmentError)?,
            host: record.binding[BINDING_HOST].try_into().map_err(|_| EnrollmentError)?,
            enrollment: record.binding[BINDING_ENROLLMENT].try_into().map_err(|_| EnrollmentError)?,
            phone_identity: record.phone_identity.try_into().map_err(|_| EnrollmentError)?,
            phone_address,
            host_certificate: record.host_certificate.to_vec(),
            phone_certificate: record.phone_certificate.to_vec(),
        };
        validate_metadata(&value)?;
        Ok(value)
    }

    /// Restore a systemd runtime credential into root's kernel session keyring.
    /// The caller must provision it with LoadCredentialEncrypted, never plaintext storage.
    // SPEC-DEVIATION: §3.2 D6 — DEV-006 encrypted boot identity — see docs/known-gaps.md
    pub fn restore_tls_credential(&self, path: &Path) -> Result<rustls::ServerConfig, EnrollmentError> {
        if !nix::unistd::geteuid().is_root() {
            return Err(EnrollmentError);
        }
        check_ancestors(path)?;
        let key = read_private_file(path, ROOT_UID)?;
        let secrets = syauth_core::secrets::KernelKeyring::open().map_err(|_| EnrollmentError)?;
        self.restore_key(&secrets, key)
    }
    // SPEC-DEVIATION: §3.2 D6 — DEV-006 boot identity restoration — see docs/known-gaps.md
    fn restore_key(
        &self,
        secrets: &dyn syauth_core::KeyStore,
        key: zeroize::Zeroizing<Vec<u8>>,
    ) -> Result<rustls::ServerConfig, EnrollmentError> {
        self.tls_with_key(key.clone())?;
        if secrets.get(&self.host_key_id()).map_err(|_| EnrollmentError)?.is_some() {
            return self.prepare_tls(secrets);
        }
        secrets.put(&self.host_key_id(), &key).map_err(|_| EnrollmentError)?;
        self.prepare_tls(secrets)
    }
    /// Fixed namespace for the host identity's secret-backend entry; never a path.
    pub fn host_key_id(&self) -> String {
        format!("vault-tls-host:{}", hex::encode(self.host))
    }

    /// Build the mandatory TLS policy using an existing secret-backend identity.
    /// Missing keys fail closed; this never generates or saves a replacement.
    pub fn prepare_tls(&self, secrets: &dyn syauth_core::KeyStore) -> Result<rustls::ServerConfig, EnrollmentError> {
        let secret = secrets
            .get(&self.host_key_id())
            .map_err(|_| EnrollmentError)?
            .ok_or(EnrollmentError)?;
        self.tls_with_key(secret)
    }
    pub(crate) fn tls_with_key(&self, mut secret: zeroize::Zeroizing<Vec<u8>>) -> Result<rustls::ServerConfig, EnrollmentError> {
        validate_metadata(self)?;
        let mut roots = rustls::RootCertStore::empty();
        roots.add(self.phone_certificate.clone().into()).map_err(|_| EnrollmentError)?;
        let key = rustls::pki_types::PrivatePkcs8KeyDer::from(std::mem::take(&mut *secret));
        syauth_core::vault_tls::server_config(roots, vec![self.host_certificate.clone().into()], key.into()).map_err(|_| EnrollmentError)
    }
    /// Load only through non-writable root-owned ancestors and a private root file.
    /// This does not establish enrollment consent or provision any secret key.
    pub fn load(path: &Path) -> Result<Self, EnrollmentError> {
        check_ancestors(path)?;
        decode_metadata(&read_private_file(path, ROOT_UID)?)
    }
}

pub(crate) fn check_ancestors(path: &Path) -> Result<(), EnrollmentError> {
    use std::path::Component;
    if !path.is_absolute()
        || path.file_name().is_none()
        || path.components().any(|c| !matches!(c, Component::RootDir | Component::Normal(_)))
    {
        return Err(EnrollmentError);
    }
    let parent = path.parent().ok_or(EnrollmentError)?;
    for directory in parent.ancestors().collect::<Vec<_>>().into_iter().rev() {
        let metadata = std::fs::symlink_metadata(directory).map_err(|_| EnrollmentError)?;
        if !metadata.is_dir() || metadata.uid() != ROOT_UID || metadata.mode() & 0o022 != 0 {
            return Err(EnrollmentError);
        }
    }
    Ok(())
}

pub(crate) fn read_private_file(path: &Path, owner: u32) -> Result<zeroize::Zeroizing<Vec<u8>>, EnrollmentError> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| EnrollmentError)?;
    let metadata = file.metadata().map_err(|_| EnrollmentError)?;
    if !metadata.is_file()
        || metadata.uid() != owner
        || metadata.mode() & 0o077 != 0
        || metadata.nlink() != 1
        || metadata.len() > MAX_METADATA_BYTES as u64
    {
        return Err(EnrollmentError);
    }
    // Reserve the entire bounded read so growth cannot leave old secret allocations behind.
    let mut bytes = zeroize::Zeroizing::new(Vec::with_capacity(MAX_METADATA_BYTES + 1));
    file.take(MAX_METADATA_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| EnrollmentError)?;
    if bytes.len() > MAX_METADATA_BYTES {
        return Err(EnrollmentError);
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    struct RejectingStore(bool);
    impl syauth_core::KeyStore for RejectingStore {
        fn put(&self, _: &str, _: &[u8]) -> Result<(), syauth_core::SecretError> {
            Err(syauth_core::SecretError::NotImplemented)
        }
        fn get(&self, _: &str) -> Result<Option<zeroize::Zeroizing<Vec<u8>>>, syauth_core::SecretError> {
            if self.0 {
                Err(syauth_core::SecretError::NotImplemented)
            } else {
                Ok(None)
            }
        }
        fn remove(&self, _: &str) -> Result<(), syauth_core::SecretError> {
            Err(syauth_core::SecretError::NotImplemented)
        }
    }

    // Journey: specs/journeys/JOURNEY-S-022-persistent-vault.md
    #[test]
    fn preparing_tls_requires_matching_key_from_secret_backend() {
        use syauth_core::KeyStore;
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let cert = rcgen::CertificateParams::new(vec!["host.invalid".into()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let metadata = EnrollmentMetadata {
            host_certificate: cert.der().to_vec(),
            phone_certificate: cert.der().to_vec(),
            ..fixture()
        };
        let secrets = syauth_core::InMemoryKeyStore::new();
        for reject_read in [true, false] {
            assert!(
                metadata
                    .restore_key(&RejectingStore(reject_read), zeroize::Zeroizing::new(key.serialize_der()))
                    .is_err()
            );
        }
        assert!(metadata.prepare_tls(&secrets).is_err());
        assert!(metadata.restore_key(&secrets, zeroize::Zeroizing::new(key.serialize_der())).is_ok());
        assert!(metadata.restore_key(&secrets, zeroize::Zeroizing::new(key.serialize_der())).is_ok());
        assert!(metadata.prepare_tls(&secrets).is_ok());
        assert!(metadata.restore_key(&secrets, zeroize::Zeroizing::new(vec![1; 32])).is_err());
        assert!(metadata.prepare_tls(&secrets).is_ok());
        secrets.remove(&metadata.host_key_id()).unwrap();
        secrets.put(&metadata.host_key_id(), &key.serialize_der()).unwrap();
        assert!(metadata.prepare_tls(&secrets).is_ok());
        let other_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        assert!(
            metadata
                .restore_key(&secrets, zeroize::Zeroizing::new(other_key.serialize_der()))
                .is_err()
        );
        assert!(metadata.prepare_tls(&secrets).is_ok());
        secrets.put(&metadata.host_key_id(), &other_key.serialize_der()).unwrap();
        assert!(metadata.prepare_tls(&secrets).is_err());
        assert!(
            metadata
                .restore_key(&secrets, zeroize::Zeroizing::new(key.serialize_der()))
                .is_err()
        );
        assert!(metadata.prepare_tls(&secrets).is_err());
        secrets.put(&metadata.host_key_id(), &[1; 32]).unwrap();
        assert!(metadata.prepare_tls(&secrets).is_err());
    }
    #[test]
    fn fifo_is_rejected_without_blocking_the_loader() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fifo");
        nix::unistd::mkfifo(&path, nix::sys::stat::Mode::S_IRUSR | nix::sys::stat::Mode::S_IWUSR).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let thread = std::thread::spawn(move || tx.send(read_private_file(&path, nix::unistd::geteuid().as_raw()).is_err()).unwrap());
        assert!(rx.recv_timeout(std::time::Duration::from_secs(1)).unwrap());
        thread.join().unwrap();
    }
    #[test]
    fn malformed_trailing_and_duplicate_fields_are_rejected() {
        let encoded = serde_json::to_vec(&fixture()).unwrap();
        let mut trailing = encoded.clone();
        trailing.extend(b"{}");
        assert!(decode_metadata(&trailing).is_err());
        let mut duplicate = encoded;
        duplicate.pop();
        duplicate.extend(b",\"version\":1}");
        assert!(decode_metadata(&duplicate).is_err());
        assert!(decode_metadata(b"{}").is_err());
        assert!(EnrollmentMetadata::load(Path::new("/tmp/record")).is_err());
    }
    fn fixture() -> EnrollmentMetadata {
        EnrollmentMetadata {
            version: 1,
            uid: 1000,
            account: [2; 32],
            host: [3; 32],
            enrollment: [4; 32],
            phone_identity: [5; 32],
            phone_address: [6; 6],
            host_certificate: vec![7],
            phone_certificate: vec![8],
        }
    }
    #[test]
    fn phone_record_maps_to_metadata_without_confusing_bluetooth_roles() {
        let mut bytes = hex::decode(include_str!("../../syauth-core/testdata/vault-enrollment.hex").trim()).unwrap();
        bytes[26..58].fill(2);
        bytes[58..90].fill(3);
        bytes[90..122].fill(4);
        let metadata = EnrollmentMetadata::from_phone_record(&bytes, [9; 6]).unwrap();
        assert_eq!(metadata.uid, 1000);
        assert_eq!((metadata.account, metadata.host, metadata.enrollment), ([2; 32], [3; 32], [4; 32]));
        assert_eq!(metadata.phone_identity, [1; 32]);
        assert_eq!(metadata.phone_address, [9; 6]);
        assert_eq!((metadata.host_certificate, metadata.phone_certificate), (vec![1], vec![2]));
        assert!(EnrollmentMetadata::from_phone_record(&bytes, [0; 6]).is_err());
        assert!(EnrollmentMetadata::from_phone_record(b"invalid", [9; 6]).is_err());
    }
    #[test]
    fn mapped_record_uses_existing_host_key_and_real_certificate_pins() {
        use syauth_core::KeyStore;
        let (host, key) = syauth_core::vault_identity::generate().unwrap();
        let (phone, _) = syauth_core::vault_identity::generate().unwrap();
        let mut bytes = hex::decode(include_str!("../../syauth-core/testdata/vault-enrollment.hex").trim()).unwrap();
        let certificates: Vec<u8> = [host.as_ref(), phone.as_ref()]
            .into_iter()
            .flat_map(|cert| [(cert.len() as u32).to_be_bytes().as_slice(), cert].concat())
            .collect();
        bytes.splice(158..168, certificates);
        let metadata = EnrollmentMetadata::from_phone_record(&bytes, [9; 6]).unwrap();
        let keys = syauth_core::InMemoryKeyStore::new();
        assert!(metadata.prepare_tls(&keys).is_err());
        keys.put(&metadata.host_key_id(), &key).unwrap();
        assert!(metadata.prepare_tls(&keys).is_ok());
    }
    #[test]
    fn metadata_schema_rejects_unknown_private_key_fields() {
        let mut value = serde_json::to_value(fixture()).unwrap();
        assert!(decode_metadata(&serde_json::to_vec(&value).unwrap()).is_ok());
        value["private_key"] = serde_json::json!("synthetic forbidden field");
        assert!(decode_metadata(&serde_json::to_vec(&value).unwrap()).is_err());
    }
    #[test]
    fn metadata_rejects_wrong_version_missing_identities_and_unbounded_certificates() {
        for metadata in [
            EnrollmentMetadata {
                uid: u32::MAX,
                ..fixture()
            },
            EnrollmentMetadata { version: 2, ..fixture() },
            EnrollmentMetadata {
                account: [0; 32],
                ..fixture()
            },
            EnrollmentMetadata {
                host: [0; 32],
                ..fixture()
            },
            EnrollmentMetadata {
                enrollment: [0; 32],
                ..fixture()
            },
            EnrollmentMetadata {
                phone_identity: [0; 32],
                ..fixture()
            },
            EnrollmentMetadata {
                phone_address: [0; 6],
                ..fixture()
            },
            EnrollmentMetadata {
                host_certificate: vec![],
                ..fixture()
            },
            EnrollmentMetadata {
                phone_certificate: vec![8; 4097],
                ..fixture()
            },
        ] {
            assert!(decode_metadata(&serde_json::to_vec(&metadata).unwrap()).is_err());
        }
    }
    #[test]
    fn symlink_hardlink_other_owner_and_public_permissions_are_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("record");
        std::fs::write(&path, b"{}").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let uid = nix::unistd::geteuid().as_raw();
        assert!(read_private_file(&path, uid.wrapping_add(1)).is_err());
        let alias = dir.path().join("alias");
        std::os::unix::fs::symlink(&path, &alias).unwrap();
        assert!(read_private_file(&alias, uid).is_err());
        std::fs::remove_file(&alias).unwrap();
        std::fs::hard_link(&path, &alias).unwrap();
        assert!(read_private_file(&path, uid).is_err());
        std::fs::remove_file(&alias).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read_private_file(&path, uid).is_err());
    }
    #[test]
    fn enrollment_paths_require_safe_absolute_root_owned_ancestors() {
        for path in ["relative/key", "/tmp/key", "/etc/../key", "/etc/syauth-missing-credential"] {
            assert!(fixture().restore_tls_credential(Path::new(path)).is_err());
        }
        assert!(check_ancestors(Path::new("relative/record")).is_err());
        assert!(check_ancestors(Path::new("/tmp/record")).is_err());
        assert!(check_ancestors(Path::new("/etc/../record")).is_err());
        assert!(check_ancestors(Path::new("/etc/record")).is_ok());
    }
    #[test]
    fn private_regular_file_is_read_with_a_fixed_size_limit() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("enrollment.json");
        std::fs::write(&path, b"{}").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let uid = nix::unistd::geteuid().as_raw();
        let bytes: zeroize::Zeroizing<Vec<u8>> = read_private_file(&path, uid).unwrap();
        assert_eq!(bytes.as_slice(), b"{}");
        std::fs::write(&path, vec![0; MAX_METADATA_BYTES + 1]).unwrap();
        assert!(read_private_file(&path, uid).is_err());
    }
}
