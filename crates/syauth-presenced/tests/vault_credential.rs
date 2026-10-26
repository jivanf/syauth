// Journey: specs/journeys/JOURNEY-S-022-persistent-vault.md
use syauth_presenced::vault_credential::encrypt_host_identity;
use zeroize::Zeroizing;

const CORRUPTION_OFFSET_FROM_ENCODED_TAIL: usize = 16;

#[test]
fn rejects_unbounded_identity_before_spawning_a_process() {
    for value in [vec![], vec![1; 4097]] {
        assert!(encrypt_host_identity(Zeroizing::new(value)).is_err());
    }
}

#[test]
fn rejects_unbounded_encrypted_identity() {
    for value in [vec![], vec![1; 4097]] {
        assert!(syauth_presenced::vault_credential::decrypt_host_identity(&value).is_err());
    }
}

#[test]
fn non_root_cannot_encrypt_even_a_valid_transport_identity() {
    if nix::unistd::geteuid().is_root() {
        return;
    }
    let (_, key) = syauth_core::vault_identity::generate().unwrap();
    assert!(encrypt_host_identity(key).is_err());
    assert!(syauth_presenced::vault_credential::decrypt_host_identity(&[1; 32]).is_err());
}

#[test]
#[ignore = "requires explicitly authorized root access to the existing systemd host key"]
fn real_systemd_roundtrip_preserves_identity_and_rejects_wrong_name() {
    use std::{
        io::{Read, Write},
        process::{Command, Stdio},
    };
    assert!(nix::unistd::geteuid().is_root());
    let (_, key) = syauth_core::vault_identity::generate().unwrap();
    let encrypted = encrypt_host_identity(key.clone()).unwrap();
    let mut corrupted = encrypted.clone();
    // Alter a non-padding base64 character in the authenticated tail, not whitespace.
    let position = corrupted
        .iter()
        .enumerate()
        .rev()
        .filter(|(_, byte)| byte.is_ascii_alphanumeric())
        .nth(CORRUPTION_OFFSET_FROM_ENCODED_TAIL)
        .unwrap()
        .0;
    corrupted[position] = if corrupted[position] == b'A' { b'B' } else { b'A' };
    let restored = syauth_presenced::vault_credential::decrypt_host_identity(&encrypted).unwrap();
    assert!(*restored == *key);
    assert!(syauth_presenced::vault_credential::decrypt_host_identity(&corrupted).is_err());
    assert!(syauth_presenced::vault_credential::decrypt_host_identity(b"invalid credential").is_err());
    let correct_name = syauth_presenced::vault_credential::HOST_CREDENTIAL_NAME;
    for (name, input, expected_success) in [
        (correct_name, &encrypted, true),
        ("wrong-syauth-name", &encrypted, false),
        (correct_name, &corrupted, false),
    ] {
        let mut child = Command::new("/usr/bin/systemd-creds")
            .env_clear()
            .args(["decrypt", "--name", name, "-", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(input).unwrap();
        let mut restored = Zeroizing::new(Vec::with_capacity(4097));
        child.stdout.take().unwrap().take(4097).read_to_end(&mut restored).unwrap();
        let success = child.wait().unwrap().success();
        assert_eq!(success, expected_success);
        if success {
            assert!(*restored == *key);
        } else {
            assert!(restored.is_empty());
        }
    }
    assert!(encrypt_host_identity(Zeroizing::new(vec![1; 48])).is_err());
    let other = Zeroizing::new(rcgen::KeyPair::generate().unwrap());
    assert!(encrypt_host_identity(Zeroizing::new(other.serialize_der())).is_err());
}
