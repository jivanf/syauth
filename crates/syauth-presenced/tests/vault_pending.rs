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
    let mut replacement = bond();
    replacement.pubkey = [8; 32];
    replacement.peer_id = syauth_core::peer_id_from_pubkey(&replacement.pubkey);
    let next_path = parent.path().join("next-pending");
    let next_offer = PendingEnrollment::create(&next_path, request(&replacement)).unwrap();
    let next = PendingEnrollment::load(&next_path).unwrap();
    let (next_certificate, _) = syauth_core::vault_identity::generate().unwrap();
    let next_response = phone_response(&next_offer, next_certificate.as_ref());
    assert!(next.review_response(&response, &replacement).is_err());
    let compared = next
        .review_response(&next_response, &replacement)
        .unwrap()
        .confirmation_fingerprint();
    assert!(
        next.publish_confirmed(&next_response, &replacement, &destination, &compared)
            .is_err()
    );
    std::fs::rename(&destination, parent.path().join("retired")).unwrap();
    std::fs::File::open(parent.path()).unwrap().sync_all().unwrap();
    next.publish_confirmed(&next_response, &replacement, &destination, &compared)
        .unwrap();
    let restored = syauth_presenced::vault_enrollment::EnrollmentMetadata::load(&metadata_path).unwrap();
    assert_eq!(restored.phone_identity, replacement.pubkey);
    assert_eq!(restored.account, metadata.account);
    assert_ne!(restored.enrollment, metadata.enrollment);
    assert_ne!(restored.host, metadata.host);
    assert_eq!(std::fs::read(parent.path().join("retired/enrollment.json")).unwrap(), original);
    assert!(next.publish_confirmed(&response, &bond(), &destination, &fingerprint).is_err());
}

#[test]
#[ignore = "requires authorized root systemd services; disposable identity and private keyrings"]
fn systemd_restores_identity_in_fresh_private_keyrings() {
    use std::{os::unix::fs::PermissionsExt, path::PathBuf, process::Command};
    use syauth_core::KeyStore;
    use syauth_presenced::vault_enrollment::EnrollmentMetadata;
    assert!(nix::unistd::geteuid().is_root());
    if let Some(path) = std::env::var_os("SYAUTH_TEST_ENROLLMENT") {
        let metadata = EnrollmentMetadata::load(&PathBuf::from(path)).unwrap();
        let keys = syauth_core::secrets::KernelKeyring::open().unwrap();
        assert!(keys.get(&metadata.host_key_id()).unwrap().is_none());
        let credentials = PathBuf::from(std::env::var_os("CREDENTIALS_DIRECTORY").unwrap());
        assert!(metadata.restore_tls_credential(&credentials.join("syauth-vault-host")).is_ok());
        assert!(metadata.prepare_tls(&keys).is_ok());
        use std::os::unix::fs::MetadataExt;
        let pam = PathBuf::from(std::env::var_os("SYAUTH_TEST_PAM").unwrap());
        let vault = PathBuf::from(std::env::var_os("SYAUTH_TEST_VAULT").unwrap());
        assert_eq!(std::fs::metadata(&pam).unwrap().mode() & 0o777, 0o700);
        assert_eq!(std::fs::metadata(&vault).unwrap().mode() & 0o777, 0o700);
        syauth_presenced::vault_socket::VaultSocket::prepare_directory(&vault).unwrap();
        assert_eq!(std::fs::metadata(&vault).unwrap().mode() & 0o777, 0o755);
        assert_eq!(std::fs::metadata(&pam).unwrap().mode() & 0o777, 0o700);
        let runtime = tokio::runtime::Runtime::new().unwrap();
        runtime.block_on(async {
            let path = vault.join("1000.sock");
            let _socket = syauth_presenced::vault_socket::VaultSocket::bind(&path, 1000).unwrap();
            assert_eq!(std::fs::metadata(&path).unwrap().uid(), 1000);
            assert_eq!(std::fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
            for (uid, allowed) in [("1000", true), ("65534", false)] {
                let status = Command::new("/usr/bin/setpriv")
                    .args(["--reuid", uid, "--regid", uid, "--clear-groups", "/usr/bin/test", "-w"])
                    .arg(&path)
                    .status()
                    .unwrap();
                assert_eq!(status.success(), allowed);
            }
        });
        return;
    }
    let parent = tempfile::tempdir_in("/run").unwrap();
    std::fs::set_permissions(parent.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let pending_path = parent.path().join("pending");
    let offer = PendingEnrollment::create(&pending_path, request(&bond())).unwrap();
    let pending = PendingEnrollment::load(&pending_path).unwrap();
    let (certificate, _) = syauth_core::vault_identity::generate().unwrap();
    let response = phone_response(&offer, certificate.as_ref());
    let fingerprint = pending.review_response(&response, &bond()).unwrap().confirmation_fingerprint();
    let confirmed = parent.path().join("confirmed");
    pending.publish_confirmed(&response, &bond(), &confirmed, &fingerprint).unwrap();
    let runner = parent.path().join("test-runner");
    let unit_file = parent.path().join("syauth-vault-template.service");
    std::fs::write(
        &unit_file,
        format!(
            "{}\n{}",
            include_str!("../dist/syauth-presenced.service"),
            include_str!("../dist/syauth-vault.conf")
        ),
    )
    .unwrap();
    let verified = Command::new("/usr/bin/systemd-analyze")
        .args(["verify", "--man=no", "--generators=no"])
        .arg(&unit_file)
        .output()
        .unwrap();
    assert!(
        verified.status.success(),
        "unit validation failed: {}",
        String::from_utf8_lossy(&verified.stderr)
    );
    std::fs::copy(std::env::current_exe().unwrap(), &runner).unwrap();
    std::fs::set_permissions(&runner, std::fs::Permissions::from_mode(0o700)).unwrap();
    for _ in 0..2 {
        let unit = format!("syauth-vault-test-{}", uuid::Uuid::new_v4());
        let pam = format!("{unit}-pam");
        let vault = format!("{unit}-vault");
        let result = Command::new("/usr/bin/systemd-run")
            .args(["--quiet", "--wait", "--pipe", "--collect"])
            .arg(format!("--unit={unit}"))
            .arg(format!("--property=RuntimeDirectory={pam} {vault}"))
            .args(["-p", "RuntimeDirectoryMode=0700"])
            .arg(format!("--setenv=SYAUTH_TEST_PAM=/run/{pam}"))
            .arg(format!("--setenv=SYAUTH_TEST_VAULT=/run/{vault}"))
            .args([
                "-p",
                "KeyringMode=private",
                "-p",
                "NoNewPrivileges=yes",
                "-p",
                "ProtectSystem=strict",
                "-p",
                "ProtectHome=yes",
                "-p",
                "PrivateTmp=yes",
                "-p",
                "RuntimeMaxSec=15",
            ])
            .arg(format!(
                "--property=LoadCredentialEncrypted=syauth-vault-host:{}",
                confirmed.join("syauth-vault-host.cred").display()
            ))
            .arg(format!(
                "--setenv=SYAUTH_TEST_ENROLLMENT={}",
                confirmed.join("enrollment.json").display()
            ))
            .arg(&runner)
            .args(["--ignored", "--exact", "systemd_restores_identity_in_fresh_private_keyrings"])
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "sandboxed identity restoration failed: {} {}",
            String::from_utf8_lossy(&result.stderr),
            String::from_utf8_lossy(&result.stdout)
        );
    }
}

#[test]
#[ignore = "requires authorized root strace fault injection; disposable enrollment storage only"]
fn storage_failures_and_process_death_preserve_existing_state() {
    use std::{path::PathBuf, process::Command};
    assert!(nix::unistd::geteuid().is_root());
    if let Some(mode) = std::env::var_os("SYAUTH_FAULT_MODE") {
        let target = PathBuf::from(std::env::var_os("SYAUTH_FAULT_TARGET").unwrap());
        if mode == "prepare" {
            assert!(PendingEnrollment::create(&target, request(&bond())).is_err());
        } else {
            assert_eq!(mode, "publish");
            let source = PathBuf::from(std::env::var_os("SYAUTH_FAULT_SOURCE").unwrap());
            let pending = PendingEnrollment::load(&source.join("pending")).unwrap();
            let bytes = std::fs::read(source.join("response.bin")).unwrap();
            let digest = pending.review_response(&bytes, &bond()).unwrap().confirmation_fingerprint();
            assert!(pending.publish_confirmed(&bytes, &bond(), &target, &digest).is_err());
        }
        return;
    }
    let parent = tempfile::tempdir_in("/run").unwrap();
    let pending_path = parent.path().join("pending");
    let offer = PendingEnrollment::create(&pending_path, request(&bond())).unwrap();
    let (certificate, _) = syauth_core::vault_identity::generate().unwrap();
    let response = phone_response(&offer, certificate.as_ref());
    std::fs::write(parent.path().join("response.bin"), &response).unwrap();
    let pending = PendingEnrollment::load(&pending_path).unwrap();
    let digest = pending.review_response(&response, &bond()).unwrap().confirmation_fingerprint();
    for mode in ["prepare", "publish"] {
        for fault in ["error=EIO", "signal=SIGKILL"] {
            for boundary in 1..=5 {
                let target = parent.path().join(format!("{mode}-{fault}-{boundary}"));
                let result = Command::new("/usr/bin/strace")
                    .args(["-f", "-qq", "-o", "/dev/null", "-e", "trace=fsync", "-e"])
                    .arg(format!("inject=fsync:{fault}:when={boundary}"))
                    .arg(std::env::current_exe().unwrap())
                    .args(["--ignored", "--exact", "storage_failures_and_process_death_preserve_existing_state"])
                    .env("SYAUTH_FAULT_MODE", mode)
                    .env("SYAUTH_FAULT_TARGET", &target)
                    .env("SYAUTH_FAULT_SOURCE", parent.path())
                    .output()
                    .unwrap();
                assert_eq!(
                    result.status.success(),
                    fault == "error=EIO",
                    "fault={fault} boundary={boundary} mode={mode}: {} {}",
                    String::from_utf8_lossy(&result.stdout),
                    String::from_utf8_lossy(&result.stderr)
                );
                if fault == "signal=SIGKILL" {
                    use std::os::unix::process::ExitStatusExt;
                    assert!(result.status.signal() == Some(9) || result.status.code() == Some(137));
                }
                assert!(target.is_dir());
                if mode == "prepare" {
                    assert!(PendingEnrollment::create(&target, request(&bond())).is_err());
                    if boundary <= 2 {
                        assert!(PendingEnrollment::load(&target).is_err());
                    }
                } else {
                    assert!(pending.publish_confirmed(&response, &bond(), &target, &digest).is_err());
                    if boundary <= 2 {
                        assert!(!target.join("enrollment.json").exists());
                    }
                }
                assert_eq!(PendingEnrollment::load(&pending_path).unwrap().offer(), offer);
            }
        }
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
