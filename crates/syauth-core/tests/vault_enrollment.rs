// Journey: specs/journeys/JOURNEY-S-022-persistent-vault.md
use syauth_core::vault_enrollment::PublicEnrollment;

#[test]
fn saved_host_offer_requires_complete_canonical_input() {
    use syauth_core::vault_enrollment::validate_host_offer;
    let offer = hex::decode(include_str!("../../../syauth-android/app/src/test/resources/vault-offer.hex").trim()).unwrap();
    assert!(validate_host_offer(&offer).is_ok());
    for end in 0..offer.len() {
        assert!(validate_host_offer(&offer[..end]).is_err());
    }
    let mut trailing = offer;
    trailing.push(0);
    assert!(validate_host_offer(&trailing).is_err());
}

#[test]
fn host_offer_writer_matches_android_fixture() {
    let bytes = fixture();
    let record = PublicEnrollment::decode(&bytes).unwrap();
    let offer = syauth_core::vault_enrollment::encode_host_offer(
        record.binding,
        record.phone_identity,
        record.host_certificate,
        record.peer_id,
        record.key_alias,
        record.host_name,
        record.account_name,
    )
    .unwrap();
    assert_eq!(
        hex::encode(&offer),
        include_str!("../../../syauth-android/app/src/test/resources/vault-offer.hex").trim()
    );
    assert!(record.matches_host_offer(&offer));
}

#[test]
fn host_offer_writer_rejects_control_and_unicode_labels() {
    let bytes = fixture();
    let record = PublicEnrollment::decode(&bytes).unwrap();
    for label in ["host\nspoof", "host\u{202e}", "", "   "] {
        for (host, account) in [(label, "account"), ("host", label)] {
            assert!(
                syauth_core::vault_enrollment::encode_host_offer(
                    record.binding,
                    record.phone_identity,
                    record.host_certificate,
                    record.peer_id,
                    record.key_alias,
                    host,
                    account
                )
                .is_err()
            );
        }
    }
}

#[test]
fn host_offer_writer_rejects_missing_or_unbounded_fields() {
    let bytes = fixture();
    let r = PublicEnrollment::decode(&bytes).unwrap();
    let encode = |binding: &[u8], identity: &[u8], certificate: &[u8], label: &str| {
        syauth_core::vault_enrollment::encode_host_offer(binding, identity, certificate, r.peer_id, r.key_alias, label, r.account_name)
    };
    for certificate in [vec![], vec![1; 4097]] {
        assert!(encode(r.binding, r.phone_identity, &certificate, r.host_name).is_err());
    }
    for identity in [vec![], vec![0; 32], vec![1; 33]] {
        assert!(encode(r.binding, &identity, r.host_certificate, r.host_name).is_err());
    }
    for binding in [vec![], vec![0; 108], vec![1; 109]] {
        assert!(encode(&binding, r.phone_identity, r.host_certificate, r.host_name).is_err());
    }
    assert!(encode(r.binding, r.phone_identity, r.host_certificate, &"h".repeat(129)).is_err());
    assert!(encode(r.binding, r.phone_identity, &vec![1; 4096], &"h".repeat(128)).is_ok());
}

#[test]
fn incomplete_record_is_rejected() {
    assert!(PublicEnrollment::decode(b"\0\x08SYVENR01").is_err());
}

#[test]
fn returned_record_must_preserve_every_original_offer_byte() {
    let bytes = fixture();
    let record = PublicEnrollment::decode(&bytes).unwrap();
    let offer = hex::decode(include_str!("../../../syauth-android/app/src/test/resources/vault-offer.hex").trim()).unwrap();
    assert!(record.matches_host_offer(&offer));
    for index in 0..offer.len() {
        let mut changed = offer.clone();
        changed[index] ^= 1;
        assert!(!record.matches_host_offer(&changed), "changed byte {index}");
    }
    assert!(!record.matches_host_offer(&offer[..offer.len() - 1]));
    let mut added = offer.clone();
    added.push(0);
    assert!(!record.matches_host_offer(&added));
    let mut changed_phone = bytes.clone();
    changed_phone.splice(163..168, [0, 0, 0, 2, 9, 9]);
    let returned = PublicEnrollment::decode(&changed_phone).unwrap();
    assert!(returned.matches_host_offer(&offer));
    assert_ne!(returned.confirmation_fingerprint(), record.confirmation_fingerprint());
}

fn fixture() -> Vec<u8> {
    let mut bytes = b"\0\x08SYVENR01".to_vec();
    for field in [
        syauth_core::vault_protocol::binding_bytes(1000, &[1; 32], &[1; 32], &[1; 32]),
        vec![1; 32],
        vec![1],
        vec![2],
    ] {
        bytes.extend((field.len() as u32).to_be_bytes());
        bytes.extend(field);
    }
    for text in ["AA:BB:CC:DD:EE:FF", "syauth.vault.test", "host", "account"] {
        bytes.extend((text.len() as u16).to_be_bytes());
        bytes.extend(text.as_bytes());
    }
    bytes
}

#[test]
fn android_confirmation_vector_matches_without_reserialization() {
    let bytes = fixture();
    assert_eq!(bytes, hex::decode(include_str!("../testdata/vault-enrollment.hex").trim()).unwrap());
    let record = PublicEnrollment::decode(&bytes).unwrap();
    assert_eq!(
        hex::encode(record.confirmation_fingerprint()),
        "27c0326a427ae0e18d6f40a541a82cbd0976fab821b02238194c03c492b7a2e2"
    );
    assert_eq!(record.peer_id, "AA:BB:CC:DD:EE:FF");
    assert_eq!(record.key_alias, "syauth.vault.test");
    assert_eq!((record.host_name, record.account_name), ("host", "account"));
    assert_eq!((record.host_certificate, record.phone_certificate), (&[1][..], &[2][..]));
}

#[test]
fn rejects_unbounded_labels() {
    let mut bytes = fixture();
    bytes.truncate(bytes.len() - 9);
    bytes.extend(129u16.to_be_bytes());
    bytes.extend([b'a'; 129]);
    assert!(PublicEnrollment::decode(&bytes).is_err());
}

#[test]
fn rejects_truncation_trailing_data_and_length_overflows() {
    let bytes = fixture();
    for length in 0..bytes.len() {
        assert!(PublicEnrollment::decode(&bytes[..length]).is_err(), "length {length}");
    }
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(PublicEnrollment::decode(&trailing).is_err());
    assert!(PublicEnrollment::decode(&[0; 16385]).is_err());
    for length in [0u32, 4097, u32::MAX] {
        let mut altered = bytes.clone();
        altered[10..14].copy_from_slice(&length.to_be_bytes());
        assert!(PublicEnrollment::decode(&altered).is_err());
    }
}

#[test]
fn rejects_noncanonical_binding_and_phone_identities() {
    let bytes = fixture();
    for range in [26..58, 58..90, 90..122, 126..158] {
        let mut altered = bytes.clone();
        altered[range].fill(0);
        assert!(PublicEnrollment::decode(&altered).is_err());
    }
    let mut invalid_uid = bytes.clone();
    invalid_uid[22..26].fill(255);
    assert!(PublicEnrollment::decode(&invalid_uid).is_err());
    let mut invalid_magic = bytes;
    invalid_magic[14] = b'X';
    assert!(PublicEnrollment::decode(&invalid_magic).is_err());
}

#[test]
fn rejects_unsafe_text_and_address_alias_variants() {
    for (original, replacement) in [
        ("host", "    "),
        ("host", "h\nxx"),
        ("account", "       "),
        ("AA:BB:CC:DD:EE:FF", "aa:bb:cc:dd:ee:ff"),
        ("AA:BB:CC:DD:EE:FF", "00:00:00:00:00:00"),
        ("AA:BB:CC:DD:EE:FF", "AA-BB:CC:DD:EE:FF"),
        ("syauth.vault.test", "syauth.vault../xx"),
    ] {
        let mut bytes = fixture();
        let start = bytes.windows(original.len()).position(|s| s == original.as_bytes()).unwrap();
        bytes[start..start + original.len()].copy_from_slice(replacement.as_bytes());
        assert!(PublicEnrollment::decode(&bytes).is_err(), "{replacement:?}");
    }
}
