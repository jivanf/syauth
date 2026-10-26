// Journey: specs/journeys/JOURNEY-S-022-persistent-vault.md
use assert_cmd::Command;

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
