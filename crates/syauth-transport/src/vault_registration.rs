//! Ownership of one enrolled peer's replaceable vault registration.
use crate::vault_gatt::VaultGatt;
use std::sync::Arc;
use tokio::sync::watch;
pub(crate) struct VaultRegistration {
    pub peer_id: String,
    pub address: bluer::Address,
    current: watch::Sender<Option<Arc<VaultGatt>>>,
}
impl Drop for VaultRegistration {
    fn drop(&mut self) {
        self.clear();
    }
}
impl VaultRegistration {
    pub fn publish(&self, endpoint: Arc<VaultGatt>) {
        self.clear();
        self.current.send_replace(Some(endpoint));
    }
    pub fn clear(&self) {
        self.current.send_modify(|current| {
            if let Some(old) = current.take() {
                old.retire();
            }
        });
    }
    pub fn new(peer_id: String, address: bluer::Address) -> Self {
        Self {
            peer_id,
            address,
            current: watch::channel(None).0,
        }
    }
    pub fn subscribe(&self) -> watch::Receiver<Option<Arc<VaultGatt>>> {
        self.current.subscribe()
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn publishes_registered_endpoint() {
        let registration = VaultRegistration::new("peer".into(), bluer::Address::default());
        let (endpoint, _radio) = crate::vault_gatt::testkit::TestVaultRadio::new().await;
        registration.publish(endpoint.clone());
        assert!(Arc::ptr_eq(registration.subscribe().borrow().as_ref().unwrap(), &endpoint));
    }
    #[test]
    fn registration_identity_is_fixed() {
        let registration = VaultRegistration::new("peer".into(), bluer::Address::default());
        assert_eq!(registration.peer_id, "peer");
        assert_eq!(registration.address, bluer::Address::default());
    }
    #[tokio::test]
    async fn replacement_retires_old_endpoint() {
        let registration = VaultRegistration::new("peer".into(), bluer::Address::default());
        let (old, _radio) = crate::vault_gatt::testkit::TestVaultRadio::new().await;
        registration.publish(old.clone());
        let (new, _radio2) = crate::vault_gatt::testkit::TestVaultRadio::new().await;
        registration.publish(new);
        assert!(matches!(old.begin().await, Err(crate::vault_gatt::VaultGattError::Unavailable)));
    }
    #[test]
    fn registration_starts_unavailable() {
        let registration = VaultRegistration::new("peer".into(), bluer::Address::default());
        assert!(registration.subscribe().borrow().is_none());
    }
    #[tokio::test]
    async fn dropping_registration_retires_retained_endpoint() {
        let registration = VaultRegistration::new("peer".into(), bluer::Address::default());
        let (endpoint, _radio) = crate::vault_gatt::testkit::TestVaultRadio::new().await;
        let receiver = registration.subscribe();
        registration.publish(endpoint.clone());
        drop(registration);
        assert!(receiver.borrow().is_none());
        assert!(matches!(
            endpoint.begin().await,
            Err(crate::vault_gatt::VaultGattError::Unavailable)
        ));
    }
}
