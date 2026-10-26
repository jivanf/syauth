// Journey: specs/journeys/JOURNEY-S-022-persistent-vault.md
use syauth_core::vault_identity::generate;

#[test]
fn generated_identities_are_fresh_and_bounded() {
    let (certificate, key) = generate().unwrap();
    let (other_certificate, other_key) = generate().unwrap();
    assert!(!certificate.is_empty() && certificate.len() <= 4096);
    assert!(!key.is_empty() && key.len() <= 4096);
    assert_ne!(certificate, other_certificate);
    assert_ne!(*key, *other_key);
}
