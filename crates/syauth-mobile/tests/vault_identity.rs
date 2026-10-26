// Journey: specs/journeys/JOURNEY-S-022-persistent-vault.md
use syauth_mobile::VaultIdentity;

#[test]
fn private_identity_is_released_only_once() {
    let identity = VaultIdentity::new().unwrap();
    assert!(!identity.certificate().is_empty());
    assert!(!identity.take_private_key().unwrap().is_empty());
    assert!(identity.take_private_key().is_err());
}

#[test]
fn concurrent_callers_cannot_extract_the_identity_twice() {
    let identity = std::sync::Arc::new(VaultIdentity::new().unwrap());
    let workers: Vec<_> = (0..8)
        .map(|_| {
            let identity = identity.clone();
            std::thread::spawn(move || identity.take_private_key().map(zeroize::Zeroizing::new).is_ok())
        })
        .collect();
    assert_eq!(
        workers.into_iter().map(|worker| worker.join().unwrap()).filter(|won| *won).count(),
        1
    );
}
