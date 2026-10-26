// Journey: specs/journeys/JOURNEY-S-022-persistent-vault.md
use assert_cmd::Command;

struct RevokeOnFlush(std::path::PathBuf, String);
impl std::io::Write for RevokeOnFlush {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        let mut store = syauth_core::BondStore::load(&self.0).unwrap();
        store.mark_revoked(&self.1, "revoked while comparison is displayed").unwrap();
        store.save(&self.0).unwrap();
        Ok(())
    }
}

#[test]
fn confirmation_rejects_piped_acceptance_before_reading_state() {
    Command::cargo_bin("syauth")
        .unwrap()
        .args([
            "confirm-vault-enrollment",
            "/missing/response",
            "--pending",
            "/missing/pending",
            "--peer",
            "test",
            "--destination",
            "/missing/confirmed",
        ])
        .write_stdin("CONFIRM\n")
        .assert()
        .failure()
        .stderr(predicates::str::contains("requires an interactive terminal"));
}

#[test]
#[ignore = "requires authorized root systemd encryption; disposable CLI response review"]
fn review_command_uses_protected_offer_before_printing_fingerprint() {
    use std::os::unix::fs::PermissionsExt;
    use syauth_presenced::vault_pending::{HostRequest, PendingEnrollment};
    assert!(nix::unistd::geteuid().is_root());
    let parent = tempfile::tempdir_in("/run").unwrap();
    std::fs::set_permissions(parent.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let bond = syauth_core::Bond {
        peer_id: syauth_core::peer_id_from_pubkey(&[7; 32]),
        pubkey: [7; 32],
        name: "test phone".into(),
        created_at: time::OffsetDateTime::UNIX_EPOCH,
        status: syauth_core::BondStatus::Bonded,
    };
    let mut store = syauth_core::BondStore::empty();
    store.add(bond.clone()).unwrap();
    let bonds = parent.path().join("bonds.toml");
    store.save(&bonds).unwrap();
    let pending = parent.path().join("pending");
    let offer = PendingEnrollment::create(
        &pending,
        HostRequest {
            uid: 1000,
            account: [3; 32],
            bond: &bond,
            phone_address: [1; 6],
            desktop_address: "AA:BB:CC:DD:EE:FF",
            host_name: "test host",
            account_name: "test account",
        },
    )
    .unwrap();
    let mut end = 10;
    for _ in 0..3 {
        end += 4 + u32::from_be_bytes(offer[end..end + 4].try_into().unwrap()) as usize;
    }
    let (certificate, _) = syauth_core::vault_identity::generate().unwrap();
    let mut response = [
        b"\0\x08SYVENR01".as_slice(),
        &offer[10..end],
        &(certificate.len() as u32).to_be_bytes(),
        certificate.as_ref(),
        &offer[end..],
    ]
    .concat();
    let file = parent.path().join("response.bin");
    for valid in [true, false] {
        if !valid {
            response[26] ^= 1;
        }
        std::fs::write(&file, &response).unwrap();
        let result = Command::cargo_bin("syauth")
            .unwrap()
            .arg("review-vault-enrollment")
            .arg(&file)
            .arg("--pending")
            .arg(&pending)
            .arg("--bonds-file")
            .arg(&bonds)
            .arg("--peer")
            .arg(&bond.peer_id)
            .output()
            .unwrap();
        assert_eq!(result.status.success(), valid);
        if valid {
            assert!(String::from_utf8_lossy(&result.stdout).contains("SHA-256:"));
            let opts = syauth_cli::vault_confirm::ConfirmOpts {
                path: file.clone(),
                pending: pending.clone(),
                bonds_file: bonds.clone(),
                peer: bond.peer_id.clone(),
                destination: parent.path().join("confirmed"),
            };
            for answer in ["", "yes\n", "CONFIRM wrong\n"] {
                assert!(syauth_cli::vault_confirm::confirm(&opts, &mut answer.as_bytes(), &mut Vec::new()).is_err());
                assert!(!opts.destination.exists());
            }
            let record = syauth_core::vault_enrollment::PublicEnrollment::decode(&response).unwrap();
            let digest: String = record.confirmation_fingerprint().iter().map(|byte| format!("{byte:02x}")).collect();
            let answer = format!("CONFIRM {digest}\n");
            let mut revoke = RevokeOnFlush(bonds.clone(), bond.peer_id.clone());
            assert!(syauth_cli::vault_confirm::confirm(&opts, &mut answer.as_bytes(), &mut revoke).is_err());
            assert!(!opts.destination.exists());
            store.save(&bonds).unwrap();
            syauth_cli::vault_confirm::confirm(&opts, &mut answer.as_bytes(), &mut Vec::new()).unwrap();
            assert!(syauth_presenced::vault_enrollment::EnrollmentMetadata::load(&opts.destination.join("enrollment.json")).is_ok());
            let destination = parent.path().join("terminal-confirmed");
            let arguments = [
                assert_cmd::cargo::cargo_bin("syauth"),
                "confirm-vault-enrollment".into(),
                file.clone(),
                "--pending".into(),
                pending.clone(),
                "--bonds-file".into(),
                bonds.clone(),
                "--peer".into(),
                bond.peer_id.clone().into(),
                "--destination".into(),
                destination.clone(),
            ];
            let command = arguments
                .iter()
                .map(|arg| format!("'{}'", arg.to_str().unwrap().replace('\'', "'\\''")))
                .collect::<Vec<_>>()
                .join(" ");
            Command::new("/usr/bin/script")
                .args(["-q", "-e", "-c", &command, "/dev/null"])
                .timeout(std::time::Duration::from_secs(10))
                .write_stdin(answer)
                .assert()
                .success()
                .stdout(predicates::str::contains("Confirmed desktop enrollment saved"));
            assert!(syauth_presenced::vault_enrollment::EnrollmentMetadata::load(&destination.join("enrollment.json")).is_ok());
        } else {
            assert!(result.stdout.is_empty());
        }
    }
    assert_eq!(PendingEnrollment::load(&pending).unwrap().offer(), offer);
}

#[test]
fn preparation_requires_root_and_never_writes_for_an_ordinary_user() {
    if nix::unistd::geteuid().is_root() {
        return;
    }
    let parent = tempfile::tempdir().unwrap();
    let pending = parent.path().join("pending");
    let active = parent.path().join("active");
    let result = Command::cargo_bin("syauth")
        .unwrap()
        .args(["prepare-vault-enrollment", "--pending"])
        .arg(&pending)
        .arg("--active-enrollment")
        .arg(&active)
        .args([
            "--peer",
            "test",
            "--phone-address",
            "AA:BB:CC:DD:EE:FF",
            "--uid",
            "1000",
            "--account-digest",
            &"03".repeat(32),
            "--host-name",
            "test host",
            "--account-name",
            "test account",
        ])
        .output()
        .unwrap();
    assert!(!result.status.success());
    assert!(result.stdout.is_empty());
    assert!(String::from_utf8_lossy(&result.stderr).contains("requires root"));
    assert!(!pending.exists());
    assert!(!active.exists());
}

#[test]
fn original_offer_mismatch_is_rejected_before_any_display() {
    let decode = |hex: &str| -> Vec<u8> {
        hex.trim()
            .as_bytes()
            .chunks_exact(2)
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    };
    let record = tempfile::NamedTempFile::new().unwrap();
    let offer = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(
        record.path(),
        decode(include_str!("../../syauth-core/testdata/vault-enrollment.hex")),
    )
    .unwrap();
    let mut bytes = decode(include_str!("../../../syauth-android/app/src/test/resources/vault-offer.hex"));
    for matches in [true, false] {
        if !matches {
            bytes[26] ^= 1;
        }
        std::fs::write(offer.path(), &bytes).unwrap();
        let result = Command::cargo_bin("syauth")
            .unwrap()
            .arg("inspect-vault-enrollment")
            .arg(record.path())
            .arg("--offer")
            .arg(offer.path())
            .output()
            .unwrap();
        assert_eq!(result.status.success(), matches);
        if !matches {
            assert!(result.stdout.is_empty());
        }
    }
}

#[test]
fn inspection_matches_android_vector_and_does_not_change_the_record() {
    let hex = include_str!("../../syauth-core/testdata/vault-enrollment.hex").trim();
    let bytes: Vec<u8> = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect();
    let file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(file.path(), &bytes).unwrap();
    let result = Command::cargo_bin("syauth")
        .unwrap()
        .arg("inspect-vault-enrollment")
        .arg(file.path())
        .output()
        .unwrap();
    assert!(result.status.success());
    let stdout = String::from_utf8(result.stdout).unwrap();
    assert!(stdout.contains("SHA-256: 27c0326a427ae0e18d6f40a541a82cbd0976fab821b02238194c03c492b7a2e2"));
    assert!(stdout.contains("Inspection only: no enrollment changes made."));
    assert_eq!(std::fs::read(file.path()).unwrap(), bytes);
}

#[test]
fn inspection_rejects_invalid_record_without_echoing_contents() {
    let file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(file.path(), b"invalid-private-content-marker").unwrap();
    let output = Command::cargo_bin("syauth")
        .unwrap()
        .arg("inspect-vault-enrollment")
        .arg(file.path())
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(!String::from_utf8_lossy(&output.stderr).contains("invalid-private-content-marker"));
    assert!(
        String::from_utf8(output.stderr)
            .unwrap()
            .contains("invalid or inaccessible public enrollment")
    );
}

#[test]
fn inspection_rejects_symlinks_fifos_directories_and_oversized_files() {
    let dir = tempfile::tempdir().unwrap();
    let oversized = dir.path().join("oversized");
    std::fs::write(&oversized, vec![0; 16385]).unwrap();
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&oversized, &link).unwrap();
    let fifo = dir.path().join("fifo");
    nix::unistd::mkfifo(&fifo, nix::sys::stat::Mode::S_IRUSR).unwrap();
    for path in [dir.path(), oversized.as_path(), link.as_path(), fifo.as_path()] {
        Command::cargo_bin("syauth")
            .unwrap()
            .timeout(std::time::Duration::from_secs(2))
            .arg("inspect-vault-enrollment")
            .arg(path)
            .assert()
            .failure()
            .stdout("");
    }
}
