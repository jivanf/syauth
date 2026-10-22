//! DEV-005: opt-in integration test against the user's Secret Service provider.
//! Uses only its unique synthetic item; never reads enrolled bond identifiers.

#![cfg(target_os = "linux")]

use std::time::{SystemTime, UNIX_EPOCH};

use syauth_core::secrets::{KeyStore, SecretService};

struct TestItem {
    store: SecretService,
    id: String,
}

impl Drop for TestItem {
    fn drop(&mut self) {
        let _ = self.store.remove(&self.id);
    }
}

#[test]
#[ignore = "creates and removes a synthetic item in the desktop Secret Service"]
fn encrypted_session_roundtrip_replace_remove() {
    let store = SecretService::new();
    let id = format!(
        "dev005-synthetic-test-{}-{}",
        std::process::id(),
        SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()
    );
    assert!(store.get(&id).unwrap().is_none(), "test ID must be unused");
    let item = TestItem { store, id };
    item.store.put(&item.id, b"synthetic-first-value").unwrap();
    assert_eq!(&**item.store.get(&item.id).unwrap().as_ref().unwrap(), b"synthetic-first-value");
    item.store.put(&item.id, b"synthetic-replacement").unwrap();
    assert_eq!(&**item.store.get(&item.id).unwrap().as_ref().unwrap(), b"synthetic-replacement");
    item.store.remove(&item.id).unwrap();
    assert!(item.store.get(&item.id).unwrap().is_none());
}
