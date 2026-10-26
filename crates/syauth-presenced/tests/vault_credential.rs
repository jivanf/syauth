// Journey: specs/journeys/JOURNEY-S-022-persistent-vault.md
use syauth_presenced::vault_credential::encrypt_host_identity;
use zeroize::Zeroizing;

#[test]
fn rejects_unbounded_identity_before_spawning_a_process() {
    for value in [vec![], vec![1; 4097]] {
        assert!(encrypt_host_identity(Zeroizing::new(value)).is_err());
    }
}

#[test]
fn non_root_cannot_encrypt_even_a_valid_transport_identity() {
    if nix::unistd::geteuid().is_root() {
        return;
    }
    let (_, key) = syauth_core::vault_identity::generate().unwrap();
    assert!(encrypt_host_identity(key).is_err());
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
    for name in [syauth_presenced::vault_credential::HOST_CREDENTIAL_NAME, "wrong-syauth-name"] {
        let mut child = Command::new("/usr/bin/systemd-creds")
            .env_clear()
            .args(["decrypt", "--name", name, "-", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(&encrypted).unwrap();
        let mut restored = Zeroizing::new(Vec::with_capacity(4097));
        child.stdout.take().unwrap().take(4097).read_to_end(&mut restored).unwrap();
        let success = child.wait().unwrap().success();
        assert_eq!(success, name == syauth_presenced::vault_credential::HOST_CREDENTIAL_NAME);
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
