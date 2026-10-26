// Journey: specs/journeys/JOURNEY-S-022-persistent-vault.md
use assert_cmd::Command;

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
