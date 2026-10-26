// Journey: specs/journeys/S-022-enrollment-provisioning-contract.md
use syauth_presenced::vault_pending::{HostRequest, PendingEnrollment};

fn bond() -> syauth_core::Bond {
    syauth_core::Bond {
        peer_id: syauth_core::peer_id_from_pubkey(&[7; 32]),
        pubkey: [7; 32],
        name: "test phone".into(),
        created_at: time::OffsetDateTime::UNIX_EPOCH,
        status: syauth_core::BondStatus::Bonded,
    }
}

fn request(bond: &syauth_core::Bond) -> HostRequest<'_> {
    HostRequest {
        uid: 1000,
        account: [3; 32],
        bond,
        phone_address: [1; 6],
        desktop_address: "AA:BB:CC:DD:EE:FF",
        host_name: "test host",
        account_name: "test account",
    }
}

fn phone_response(offer: &[u8], certificate: &[u8]) -> Vec<u8> {
    let mut end = 10;
    for _ in 0..3 {
        let length = u32::from_be_bytes(offer[end..end + 4].try_into().unwrap()) as usize;
        end += 4 + length;
    }
    [
        b"\0\x08SYVENR01".as_slice(),
        &offer[10..end],
        &(certificate.len() as u32).to_be_bytes(),
        certificate,
        &offer[end..],
    ]
    .concat()
}

#[test]
#[ignore = "requires authorized root systemd encryption; disposable response validation"]
fn response_review_binds_original_offer_and_current_confirmed_phone() {
    assert!(nix::unistd::geteuid().is_root());
    let parent = tempfile::tempdir_in("/run").unwrap();
    let path = parent.path().join("pending");
    let offer = PendingEnrollment::create(&path, request(&bond())).unwrap();
    let pending = PendingEnrollment::load(&path).unwrap();
    let (certificate, _) = syauth_core::vault_identity::generate().unwrap();
    let response = phone_response(&offer, certificate.as_ref());
    assert!(pending.review_response(&response, &bond()).is_ok());
    assert!(pending.validate_response_identity(&response, &bond()).is_ok());
    assert!(pending.validate_response_identity(&phone_response(&offer, &[1]), &bond()).is_err());
    let mut changed = response.clone();
    changed[26] ^= 1;
    assert!(pending.review_response(&changed, &bond()).is_err());
    let mut revoked = bond();
    revoked.status = syauth_core::BondStatus::Revoked { reason: "test".into() };
    assert!(pending.review_response(&response, &revoked).is_err());
    assert_eq!(PendingEnrollment::load(&path).unwrap().offer(), offer);
    let bundle = path.join("bundle.json");
    let mut value: serde_json::Value = serde_json::from_slice(&std::fs::read(&bundle).unwrap()).unwrap();
    let (_, other_key) = syauth_core::vault_identity::generate().unwrap();
    value["encrypted_identity"] = serde_json::json!(syauth_presenced::vault_credential::encrypt_host_identity(other_key).unwrap());
    std::fs::write(&bundle, serde_json::to_vec(&value).unwrap()).unwrap();
    let mismatched = PendingEnrollment::load(&path).unwrap();
    assert!(mismatched.review_response(&response, &bond()).is_ok());
    assert!(mismatched.validate_response_identity(&response, &bond()).is_err());
}

#[test]
fn ordinary_user_cannot_create_pending_state() {
    if nix::unistd::geteuid().is_root() {
        return;
    }
    let parent = tempfile::tempdir().unwrap();
    let path = parent.path().join("pending");
    assert!(PendingEnrollment::create(&path, request(&bond())).is_err());
    assert!(!path.exists());
}

#[test]
#[ignore = "requires authorized root systemd encryption; disposable confirmed publication"]
fn publication_requires_compared_record_and_refuses_existing_destination() {
    let parent = tempfile::tempdir_in("/run").unwrap();
    let offer = PendingEnrollment::create(&parent.path().join("pending"), request(&bond())).unwrap();
    let pending = PendingEnrollment::load(&parent.path().join("pending")).unwrap();
    let (certificate, _) = syauth_core::vault_identity::generate().unwrap();
    let response = phone_response(&offer, certificate.as_ref());
    let destination = parent.path().join("confirmed");
    assert!(pending.publish_confirmed(&response, &bond(), &destination, &[0; 32]).is_err());
    assert!(!destination.exists());
    let fingerprint = pending.review_response(&response, &bond()).unwrap().confirmation_fingerprint();
    let mut revoked = bond();
    revoked.status = syauth_core::BondStatus::Revoked { reason: "test".into() };
    assert!(pending.publish_confirmed(&response, &revoked, &destination, &fingerprint).is_err());
    assert!(!destination.exists());
    std::os::unix::fs::symlink(parent.path().join("absent"), &destination).unwrap();
    assert!(pending.publish_confirmed(&response, &bond(), &destination, &fingerprint).is_err());
    std::fs::remove_file(&destination).unwrap();
    pending.publish_confirmed(&response, &bond(), &destination, &fingerprint).unwrap();
    let metadata_path = destination.join("enrollment.json");
    let metadata = syauth_presenced::vault_enrollment::EnrollmentMetadata::load(&metadata_path).unwrap();
    assert_eq!(metadata.account, [3; 32]);
    let original = std::fs::read(&metadata_path).unwrap();
    assert!(pending.publish_confirmed(&response, &bond(), &destination, &fingerprint).is_err());
    assert_eq!(std::fs::read(&metadata_path).unwrap(), original);
    use std::os::unix::fs::MetadataExt;
    assert_eq!(std::fs::metadata(&destination).unwrap().mode() & 0o777, 0o700);
    for name in ["enrollment.json", "syauth-vault-host.cred"] {
        assert_eq!(std::fs::metadata(destination.join(name)).unwrap().mode() & 0o777, 0o600);
    }
}

#[test]
#[ignore = "requires authorized root systemd host encryption; disposable /run directory only"]
fn root_preparation_survives_reopen_and_refuses_overwrite() {
    use std::os::unix::fs::MetadataExt;
    assert!(nix::unistd::geteuid().is_root());
    let parent = tempfile::tempdir_in("/run").unwrap();
    let path = parent.path().join("pending");
    let offer = PendingEnrollment::create(&path, request(&bond())).unwrap();
    let reopened = PendingEnrollment::load(&path).unwrap();
    assert_eq!(reopened.offer(), offer);
    assert_eq!(reopened.phone_address(), [1; 6]);
    assert_eq!(std::fs::metadata(&path).unwrap().mode() & 0o777, 0o700);
    assert!(PendingEnrollment::create(&path, request(&bond())).is_err());
    assert_eq!(PendingEnrollment::load(&path).unwrap().offer(), offer);
    let bundle = path.join("bundle.json");
    let bytes = std::fs::read(&bundle).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&bundle, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(PendingEnrollment::load(&path).is_err());
    std::fs::set_permissions(&bundle, std::fs::Permissions::from_mode(0o600)).unwrap();
    for malformed in [b"{}".to_vec(), vec![0; 65537]] {
        std::fs::write(&bundle, malformed).unwrap();
        assert!(PendingEnrollment::load(&path).is_err());
    }
    std::fs::write(&bundle, &bytes).unwrap();
    assert_eq!(PendingEnrollment::load(&path).unwrap().offer(), offer);
    std::fs::remove_file(path.join("ready")).unwrap();
    assert!(PendingEnrollment::load(&path).is_err());
}

#[test]
#[ignore = "requires root; validates rejection without creating credentials"]
fn root_preparation_rejects_unconfirmed_bond_and_unsafe_parent() {
    assert!(nix::unistd::geteuid().is_root());
    let parent = tempfile::tempdir_in("/run").unwrap();
    let path = parent.path().join("pending");
    let mut revoked = bond();
    revoked.status = syauth_core::BondStatus::Revoked { reason: "test".into() };
    assert!(PendingEnrollment::create(&path, request(&revoked)).is_err());
    assert!(!path.exists());
    let unsafe_parent = tempfile::tempdir().unwrap();
    let unsafe_path = unsafe_parent.path().join("pending");
    assert!(PendingEnrollment::create(&unsafe_path, request(&bond())).is_err());
    assert!(!unsafe_path.exists());
}

#[test]
#[ignore = "requires root; disposable protected bond store"]
fn protected_bond_selection_rejects_unknown_revoked_and_public_files() {
    use std::os::unix::fs::PermissionsExt;
    use syauth_presenced::vault_pending::load_confirmed_bond;
    assert!(nix::unistd::geteuid().is_root());
    let parent = tempfile::tempdir_in("/run").unwrap();
    let path = parent.path().join("bonds.toml");
    std::fs::set_permissions(parent.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let mut store = syauth_core::BondStore::empty();
    let expected = bond();
    store.add(expected.clone()).unwrap();
    store.save(&path).unwrap();
    assert_eq!(load_confirmed_bond(&path, &expected.peer_id).unwrap(), expected);
    assert!(load_confirmed_bond(&path, "unknown").is_err());
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(load_confirmed_bond(&path, &expected.peer_id).is_err());
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    store.mark_revoked(&expected.peer_id, "test").unwrap();
    store.save(&path).unwrap();
    assert!(load_confirmed_bond(&path, &expected.peer_id).is_err());
}

#[test]
#[ignore = "requires authorized root systemd host encryption; disposable concurrent preparation"]
fn concurrent_preparation_has_one_winner_and_preserves_its_offer() {
    assert!(nix::unistd::geteuid().is_root());
    let parent = tempfile::tempdir_in("/run").unwrap();
    let path = parent.path().join("pending");
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
    let workers: Vec<_> = (0..2)
        .map(|_| {
            let path = path.clone();
            let barrier = barrier.clone();
            std::thread::spawn(move || {
                barrier.wait();
                PendingEnrollment::create(&path, request(&bond()))
            })
        })
        .collect();
    let winners: Vec<_> = workers.into_iter().filter_map(|worker| worker.join().unwrap().ok()).collect();
    assert_eq!(winners.len(), 1);
    assert_eq!(PendingEnrollment::load(&path).unwrap().offer(), winners[0]);
}
