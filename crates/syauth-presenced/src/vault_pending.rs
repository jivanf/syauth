//! Root-only, inactive pending enrollment storage. No runtime activation or consent.
use crate::vault_enrollment::{EnrollmentError, check_ancestors, read_private_file};
use std::{
    fs::{self, File, OpenOptions},
    io::Write,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::Path,
};

const READY: &[u8] = b"SYAPND01";
const MAX_BUNDLE_BYTES: usize = 64 * 1024;
const MAX_CREDENTIAL_BYTES: usize = 8192;

/// Select a confirmed bond from a bounded, private root-owned store.
/// Errors never include the store contents or parser diagnostics.
pub fn load_confirmed_bond(path: &Path, peer_id: &str) -> Result<syauth_core::Bond, EnrollmentError> {
    if !nix::unistd::geteuid().is_root() {
        return Err(EnrollmentError);
    }
    check_ancestors(path)?;
    let bytes = read_private_file(path, 0)?;
    let raw = std::str::from_utf8(&bytes).map_err(|_| EnrollmentError)?;
    let store = syauth_core::BondStore::from_toml(raw).map_err(|_| EnrollmentError)?;
    let matches: Vec<_> = store.list().iter().filter(|bond| bond.peer_id == peer_id).collect();
    if matches.len() != 1 || matches[0].status != syauth_core::BondStatus::Bonded {
        return Err(EnrollmentError);
    }
    Ok(matches[0].clone())
}

/// Inputs selected by the privileged caller from the current account and confirmed bond.
/// The caller must resolve the phone address against its trusted BlueZ selection.
pub struct HostRequest<'a> {
    /// Local vault user, not the preparing root process's UID.
    pub uid: u32,
    /// SHA-256 of the exact Bitwarden account identifier.
    pub account: [u8; 32],
    /// Existing confirmed bond; preparation does not establish a new bond.
    pub bond: &'a syauth_core::Bond,
    /// Phone Bluetooth address, distinct from the desktop address.
    pub phone_address: [u8; 6],
    /// Canonical desktop Bluetooth address as seen by the phone.
    pub desktop_address: &'a str,
    /// Public display label only.
    pub host_name: &'a str,
    /// Public display label only.
    pub account_name: &'a str,
}

/// Protected original offer and encrypted transport identity; never a confirmed enrollment.
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PendingEnrollment {
    version: u32,
    offer: Vec<u8>,
    phone_address: [u8; 6],
    encrypted_identity: Vec<u8>,
}

impl PendingEnrollment {
    /// Publish only after the caller obtains explicit human confirmation of this full digest.
    /// The digest binds that decision to exact bytes; it is not itself proof of consent.
    /// Existing or incomplete destinations are never replaced. This does not enable a service.
    // SPEC-DEVIATION: §3.2 D6 — DEV-006 confirmed encrypted identity storage — see docs/known-gaps.md
    pub fn publish_confirmed(
        &self,
        bytes: &[u8],
        bond: &syauth_core::Bond,
        directory: &Path,
        compared: &[u8; 32],
    ) -> Result<(), EnrollmentError> {
        if self.review_response(bytes, bond)?.confirmation_fingerprint() != *compared {
            return Err(EnrollmentError);
        }
        let metadata = self.validate_response_identity(bytes, bond)?;
        check_ancestors(directory)?;
        let encoded = serde_json::to_vec(&metadata).map_err(|_| EnrollmentError)?;
        fs::DirBuilder::new().mode(0o700).create(directory).map_err(|_| EnrollmentError)?;
        write_new(&directory.join("syauth-vault-host.cred"), &self.encrypted_identity)?;
        sync_directory(directory)?;
        write_new(&directory.join("enrollment.json"), &encoded)?;
        sync_directory(directory)?;
        sync_directory(directory.parent().ok_or(EnrollmentError)?)
    }
    /// Validate the response and restored host key without publishing state or granting consent.
    // SPEC-DEVIATION: §3.2 D6 — DEV-006 encrypted identity validation — see docs/known-gaps.md
    pub fn validate_response_identity(
        &self,
        bytes: &[u8],
        bond: &syauth_core::Bond,
    ) -> Result<crate::vault_enrollment::EnrollmentMetadata, EnrollmentError> {
        self.review_response(bytes, bond)?;
        let metadata = crate::vault_enrollment::EnrollmentMetadata::from_phone_record(bytes, self.phone_address)?;
        let key = crate::vault_credential::decrypt_host_identity(&self.encrypted_identity).map_err(|_| EnrollmentError)?;
        metadata.tls_with_key(key)?;
        Ok(metadata)
    }
    /// Review against protected original bytes and the current bond; never grants consent.
    pub fn review_response<'a>(
        &self,
        bytes: &'a [u8],
        bond: &syauth_core::Bond,
    ) -> Result<syauth_core::vault_enrollment::PublicEnrollment<'a>, EnrollmentError> {
        self.validate()?;
        let record = syauth_core::vault_enrollment::PublicEnrollment::decode(bytes).map_err(|_| EnrollmentError)?;
        if !record.matches_host_offer(&self.offer)
            || record.phone_identity != bond.pubkey
            || bond.status != syauth_core::BondStatus::Bonded
            || bond.peer_id != syauth_core::peer_id_from_pubkey(&bond.pubkey)
        {
            return Err(EnrollmentError);
        }
        Ok(record)
    }
    /// Prepare a fresh exclusive directory, returning only the public transfer offer.
    /// Partial failures retain inactive state; callers must not silently replace it.
    // SPEC-DEVIATION: §3.2 D6 — DEV-006 encrypted pending host identity — see docs/known-gaps.md
    pub fn create(directory: &Path, request: HostRequest<'_>) -> Result<Vec<u8>, EnrollmentError> {
        if !nix::unistd::geteuid().is_root()
            || request.phone_address == [0; 6]
            || request.bond.status != syauth_core::BondStatus::Bonded
            || request.bond.peer_id != syauth_core::peer_id_from_pubkey(&request.bond.pubkey)
        {
            return Err(EnrollmentError);
        }
        check_ancestors(directory)?;
        if directory.try_exists().map_err(|_| EnrollmentError)? {
            return Err(EnrollmentError);
        }
        let mut host = [0; 32];
        let mut enrollment = [0; 32];
        getrandom::fill(&mut host).map_err(|_| EnrollmentError)?;
        getrandom::fill(&mut enrollment).map_err(|_| EnrollmentError)?;
        let binding = syauth_core::vault_protocol::binding_bytes(request.uid, &request.account, &host, &enrollment);
        let (certificate, key) = syauth_core::vault_identity::generate().map_err(|_| EnrollmentError)?;
        let offer = syauth_core::vault_enrollment::encode_host_offer(
            &binding,
            &request.bond.pubkey,
            certificate.as_ref(),
            request.desktop_address,
            &format!("syauth.vault.{}", hex::encode(enrollment)),
            request.host_name,
            request.account_name,
        )
        .map_err(|_| EnrollmentError)?;
        let pending = Self {
            version: 1,
            offer,
            phone_address: request.phone_address,
            encrypted_identity: crate::vault_credential::encrypt_host_identity(key).map_err(|_| EnrollmentError)?,
        };
        pending.validate()?;
        let bytes = serde_json::to_vec(&pending).map_err(|_| EnrollmentError)?;
        if bytes.len() > MAX_BUNDLE_BYTES {
            return Err(EnrollmentError);
        }
        fs::DirBuilder::new().mode(0o700).create(directory).map_err(|_| EnrollmentError)?;
        write_new(&directory.join("bundle.json"), &bytes)?;
        File::open(directory)
            .and_then(|file| file.sync_all())
            .map_err(|_| EnrollmentError)?;
        write_new(&directory.join("ready"), READY)?;
        File::open(directory)
            .and_then(|file| file.sync_all())
            .map_err(|_| EnrollmentError)?;
        File::open(directory.parent().ok_or(EnrollmentError)?)
            .and_then(|file| file.sync_all())
            .map_err(|_| EnrollmentError)?;
        Ok(pending.offer)
    }

    /// Reopen only complete root-owned state. This never authorizes activation.
    pub fn load(directory: &Path) -> Result<Self, EnrollmentError> {
        if !nix::unistd::geteuid().is_root() {
            return Err(EnrollmentError);
        }
        check_ancestors(&directory.join("ready"))?;
        let metadata = fs::symlink_metadata(directory).map_err(|_| EnrollmentError)?;
        if metadata.mode() & 0o077 != 0 {
            return Err(EnrollmentError);
        }
        if read_private_file(&directory.join("ready"), 0)?.as_slice() != READY {
            return Err(EnrollmentError);
        }
        let pending: Self = serde_json::from_slice(&read_private_file(&directory.join("bundle.json"), 0)?).map_err(|_| EnrollmentError)?;
        pending.validate()?;
        Ok(pending)
    }

    /// Public offer for transfer and later comparison with the returned phone record.
    pub fn offer(&self) -> &[u8] {
        &self.offer
    }
    /// Phone address retained from the preparing caller's trusted selection.
    pub fn phone_address(&self) -> [u8; 6] {
        self.phone_address
    }

    fn validate(&self) -> Result<(), EnrollmentError> {
        syauth_core::vault_enrollment::validate_host_offer(&self.offer).map_err(|_| EnrollmentError)?;
        if self.version != 1 || self.phone_address == [0; 6] || !(1..=MAX_CREDENTIAL_BYTES).contains(&self.encrypted_identity.len()) {
            return Err(EnrollmentError);
        }
        Ok(())
    }
}

fn write_new(path: &Path, bytes: &[u8]) -> Result<(), EnrollmentError> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|_| EnrollmentError)?;
    file.write_all(bytes).and_then(|()| file.sync_all()).map_err(|_| EnrollmentError)
}

fn sync_directory(path: &Path) -> Result<(), EnrollmentError> {
    File::open(path).and_then(|file| file.sync_all()).map_err(|_| EnrollmentError)
}
