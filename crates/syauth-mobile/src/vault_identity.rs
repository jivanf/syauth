//! One-use local TLS identity handoff to approved encrypted Android storage.
use crate::{MobileError, vault::failure};
use std::sync::Mutex;
use zeroize::Zeroizing;

/// A transport identity, never an enrollment verdict or hardware vault key.
pub struct VaultIdentity {
    certificate: Vec<u8>,
    key: Mutex<Option<Zeroizing<Vec<u8>>>>,
}

impl VaultIdentity {
    /// Generate locally; dropping an unused handle wipes its owned key buffer.
    pub fn new() -> Result<Self, MobileError> {
        let (certificate, key) = syauth_core::vault_identity::generate().map_err(|_| failure())?;
        Ok(Self {
            certificate: certificate.to_vec(),
            key: Mutex::new(Some(key)),
        })
    }
    /// Public DER certificate; enrollment must authenticate this pin separately.
    pub fn certificate(&self) -> Vec<u8> {
        self.certificate.clone()
    }
    /// Transfer once. The recipient must encrypt immediately and wipe its array.
    pub fn take_private_key(&self) -> Result<Vec<u8>, MobileError> {
        let mut key = self.key.lock().map_err(|_| failure())?.take().ok_or_else(failure)?;
        Ok(std::mem::take(&mut *key))
    }
}
