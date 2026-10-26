//! DEV-006 host-encrypted boot identity preparation; no credential files are written.
use std::{
    io::{Read, Write},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

/// Name embedded in the encrypted systemd credential and required by the loader unit.
pub const HOST_CREDENTIAL_NAME: &str = "syauth-vault-host";
const MAX_KEY_BYTES: usize = 4096;
const MAX_CREDENTIAL_BYTES: usize = 64 * 1024;
const CREDENTIAL_TIMEOUT: Duration = Duration::from_secs(5);

/// Opaque failure; never includes private input, child diagnostics or output.
#[derive(Debug, thiserror::Error)]
#[error("host TLS credential operation failed")]
pub struct CredentialError;

/// Consume a PKCS#8 Ed25519 identity and return only its encrypted systemd credential.
/// Root-only; private bytes travel through stdin, never argv or a plaintext file.
// SPEC-DEVIATION: §3.2 D6 — DEV-006 host-encrypted boot identity — see docs/known-gaps.md
pub fn encrypt_host_identity(mut secret: Zeroizing<Vec<u8>>) -> Result<Vec<u8>, CredentialError> {
    if !nix::unistd::geteuid().is_root() || !(1..=MAX_KEY_BYTES).contains(&secret.len()) {
        return Err(CredentialError);
    }
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(std::mem::take(&mut *secret).into());
    let signer = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key).map_err(|_| CredentialError)?;
    if signer.algorithm() != rustls::SignatureAlgorithm::ED25519 {
        return Err(CredentialError);
    }
    drop(signer);
    Ok(run_credential(&["encrypt", "--with-key=host"], key.secret_der(), MAX_CREDENTIAL_BYTES)?.to_vec())
}

/// Restore a bounded encrypted transport identity in wiping memory only.
/// This neither validates enrollment consent nor installs a key or configuration.
// SPEC-DEVIATION: §3.2 D6 — DEV-006 host-encrypted identity restoration — see docs/known-gaps.md
pub fn decrypt_host_identity(ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>, CredentialError> {
    run_credential(&["decrypt"], ciphertext, MAX_KEY_BYTES)
}

fn run_credential(operation: &[&str], input: &[u8], output_limit: usize) -> Result<Zeroizing<Vec<u8>>, CredentialError> {
    if !nix::unistd::geteuid().is_root() || !(1..=MAX_KEY_BYTES).contains(&input.len()) {
        return Err(CredentialError);
    }
    let mut child = ChildGuard(
        Command::new("/usr/bin/systemd-creds")
            .env_clear()
            .args(operation)
            .args(["--name", HOST_CREDENTIAL_NAME, "-", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| CredentialError)?,
    );
    child
        .0
        .stdin
        .take()
        .ok_or(CredentialError)?
        .write_all(input)
        .map_err(|_| CredentialError)?;
    let deadline = Instant::now() + CREDENTIAL_TIMEOUT;
    loop {
        if let Some(status) = child.0.try_wait().map_err(|_| CredentialError)? {
            if !status.success() {
                return Err(CredentialError);
            }
            break;
        }
        if Instant::now() >= deadline {
            return Err(CredentialError);
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let mut output = Zeroizing::new(Vec::with_capacity(output_limit + 1));
    child
        .0
        .stdout
        .take()
        .ok_or(CredentialError)?
        .take(output_limit as u64 + 1)
        .read_to_end(&mut output)
        .map_err(|_| CredentialError)?;
    if output.is_empty() || output.len() > output_limit {
        return Err(CredentialError);
    }
    Ok(output)
}

struct ChildGuard(Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
