// Journey: specs/journeys/JOURNEY-S-022-persistent-vault.md
use syauth_core::vault_protocol::binding_bytes;
use syauth_core::vault_protocol::decode_message;

#[test]
fn record_size_is_bounded_before_body_allocation() {
    let mut bytes = encode_message(1, &[1; 32], &binding_bytes(1, &[2; 32], &[3; 32], &[4; 32]), &[5; 32]).unwrap();
    assert_eq!(syauth_core::vault_protocol::message_size(&bytes[..150]).unwrap(), None);
    assert_eq!(syauth_core::vault_protocol::message_size(&bytes[..151]).unwrap(), Some(bytes.len()));
    bytes[149] = 255;
    assert!(syauth_core::vault_protocol::message_size(&bytes).is_err());
}
use syauth_core::vault_protocol::encode_message;

#[test]
fn rejection_and_wrong_operation_never_return_key_material() {
    let binding = binding_bytes(1, &[2; 32], &[3; 32], &[4; 32]);
    let request = encode_message(2, &[1; 32], &binding, &[5; 60]).unwrap();
    for response in [
        encode_message(5, &[1; 32], &binding, &[]).unwrap(),
        encode_message(3, &[1; 32], &binding, &[6; 60]).unwrap(),
    ] {
        assert!(syauth_core::vault_protocol::response_payload(&request, &response).is_err());
    }
}

proptest::proptest! {
    #[test]
    fn arbitrary_input_is_rejected_or_exactly_canonical(bytes in proptest::collection::vec(proptest::num::u8::ANY, 0..512)) {
        if let Ok(record) = decode_message(&bytes) {
            let encoded = encode_message(record.kind, record.request, record.binding, record.payload).unwrap();
            proptest::prop_assert_eq!(&*encoded, &bytes);
        }
    }
}

#[test]
fn response_cannot_cross_uid_account_host_or_enrollment() {
    let binding = binding_bytes(1, &[2; 32], &[3; 32], &[4; 32]);
    let request = encode_message(2, &[1; 32], &binding, &[5; 60]).unwrap();
    for offset in [11, 12, 44, 76] {
        let mut other = binding.clone();
        other[offset] ^= 1;
        let response = encode_message(4, &[1; 32], &other, &[6; 32]).unwrap();
        assert!(syauth_core::vault_protocol::response_payload(&request, &response).is_err());
    }
}

#[test]
fn response_must_match_the_originating_request() {
    let binding = binding_bytes(1, &[2; 32], &[3; 32], &[4; 32]);
    let request = encode_message(2, &[1; 32], &binding, &[5; 60]).unwrap();
    let response = encode_message(4, &[1; 32], &binding, &[6; 32]).unwrap();
    assert_eq!(
        syauth_core::vault_protocol::response_payload(&request, &response).unwrap(),
        &[6; 32]
    );
    let wrong = encode_message(4, &[2; 32], &binding, &[6; 32]).unwrap();
    assert!(syauth_core::vault_protocol::response_payload(&request, &wrong).is_err());
}

#[test]
fn decoder_rejects_truncation_trailing_bytes_and_forged_lengths() {
    let bytes = encode_message(1, &[1; 32], &binding_bytes(1, &[2; 32], &[3; 32], &[4; 32]), &[5; 32]).unwrap();
    for end in 0..bytes.len() {
        assert!(decode_message(&bytes[..end]).is_err());
    }
    let mut changed = bytes.to_vec();
    changed.push(0);
    assert!(decode_message(&changed).is_err());
    changed = bytes.to_vec();
    changed[0] ^= 1;
    assert!(decode_message(&changed).is_err());
    changed = bytes.to_vec();
    changed[149] = 255;
    assert!(decode_message(&changed).is_err());
}

#[test]
fn valid_record_roundtrips_without_copying_secret_payload() {
    let binding = binding_bytes(1, &[2; 32], &[3; 32], &[4; 32]);
    let bytes = encode_message(1, &[1; 32], &binding, &[5; 32]).unwrap();
    let message = decode_message(&bytes).unwrap();
    assert_eq!(
        (message.kind, message.request, message.binding, message.payload),
        (1, &[1; 32][..], &binding[..], &[5; 32][..])
    );
    assert_eq!(message.payload.as_ptr(), bytes[bytes.len() - 32..].as_ptr());
}

#[test]
fn payload_lengths_are_strict_for_each_kind() {
    let binding = binding_bytes(1, &[2; 32], &[3; 32], &[4; 32]);
    for kind in 1..=5 {
        for len in [0, 1, 31, 32, 33, 60, 64, 92, 93, 65536] {
            let valid = match kind {
                1 | 4 => len == 32 || len == 64,
                2 | 3 => len == 60 || len == 92,
                _ => len == 0,
            };
            assert_eq!(encode_message(kind, &[1; 32], &binding, &vec![5; len]).is_ok(), valid);
        }
    }
}

#[test]
fn binding_must_be_canonical_and_enrollment_nonzero() {
    let valid = binding_bytes(1, &[2; 32], &[3; 32], &[4; 32]);
    let mut wrong_version = valid.clone();
    wrong_version[7] = b'2';
    for binding in [
        vec![],
        valid[..107].to_vec(),
        wrong_version,
        binding_bytes(1, &[2; 32], &[3; 32], &[0; 32]),
    ] {
        assert!(encode_message(1, &[1; 32], &binding, &[5; 32]).is_err());
    }
}

#[test]
fn request_id_must_be_nonzero_and_fixed_width() {
    for id in [vec![], vec![1; 31], vec![1; 33], vec![0; 32]] {
        assert!(encode_message(1, &id, &binding_bytes(1, &[2; 32], &[3; 32], &[4; 32]), &[5; 32]).is_err());
    }
}

#[test]
fn unknown_operation_is_rejected() {
    assert!(syauth_core::vault_protocol::encode_message(0, &[1; 32], &binding_bytes(1, &[2; 32], &[3; 32], &[4; 32]), &[5; 32]).is_err());
}

#[test]
fn binding_has_unambiguous_fixed_width_fields() {
    let binding = binding_bytes(1000, &[1; 32], &[2; 32], &[3; 32]);
    assert_eq!(binding.len(), 108);
    assert_eq!(&binding[..12], b"SYVBND01\0\0\x03\xe8");
    assert_eq!(&binding[12..44], &[1; 32]);
    assert_eq!(&binding[44..76], &[2; 32]);
    assert_eq!(&binding[76..], &[3; 32]);
}
