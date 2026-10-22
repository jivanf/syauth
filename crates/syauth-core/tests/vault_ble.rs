// Journey: specs/journeys/JOURNEY-S-022-persistent-vault.md
use syauth_core::vault_ble::*;

#[test]
fn open_packet_has_fixed_version_token_and_zero_sequence() {
    let packet = open_packet(&[7; 16]).unwrap();
    assert_eq!(packet.len(), 22);
    assert_eq!(&packet[..2], &[1, 0]);
    assert_eq!(&packet[2..18], &[7; 16]);
    assert_eq!(&packet[18..], &[0; 4]);
    assert_eq!(parse_open(&packet).unwrap(), [7; 16]);
    assert!(open_packet(&[0; 16]).is_err());
}

#[test]
fn tls_bytes_split_at_negotiated_attribute_limit() {
    let mut stream = BleStream::new([7; 16], 61).unwrap();
    let bytes = vec![8; 100];
    let packets = stream.fragment(&bytes).unwrap();
    assert_eq!(packets.iter().map(Vec::len).collect::<Vec<_>>(), [61, 61, 44]);
    for (index, packet) in packets.iter().enumerate() {
        assert_eq!(&packet[..2], &[1, 1]);
        assert_eq!(&packet[2..18], &[7; 16]);
        assert_eq!(&packet[18..22], &(index as u32).to_be_bytes());
    }
    assert_eq!(packets.iter().flat_map(|p| p[22..].iter().copied()).collect::<Vec<_>>(), bytes);
}

#[test]
fn outgoing_budget_exhaustion_is_terminal() {
    let mut stream = BleStream::new([7; 16], 512).unwrap();
    for _ in 0..4 {
        stream.fragment(&vec![8; 16384]).unwrap();
    }
    assert!(stream.fragment(&[9]).is_err());
    assert!(stream.fragment(&[]).is_err());
}

#[test]
fn tiny_packets_cannot_bypass_packet_count_budget() {
    let mut stream = BleStream::new([7; 16], 61).unwrap();
    for _ in 0..MAX_PACKETS {
        stream.fragment(&[8]).unwrap();
    }
    assert!(stream.fragment(&[8]).is_err());
}

#[test]
fn receiver_rejects_replay_and_cannot_recover_after_error() {
    let mut sender = BleStream::new([7; 16], 61).unwrap();
    let mut receiver = BleStream::new([7; 16], 61).unwrap();
    let packets = sender.fragment(&[8; 50]).unwrap();
    assert_eq!(receiver.accept(&packets[0]).unwrap(), Some(&[8; 39][..]));
    assert!(receiver.accept(&packets[0]).is_err());
    assert!(receiver.accept(&packets[1]).is_err());
}

#[test]
fn receiver_enforces_byte_budget_independently_of_sender() {
    let mut receiver = BleStream::new([7; 16], 512).unwrap();
    let mut packet = open_packet(&[7; 16]).unwrap();
    packet[1] = 1;
    packet.extend_from_slice(&[8; 256]);
    for sequence in 0u32..256 {
        packet[18..22].copy_from_slice(&sequence.to_be_bytes());
        receiver.accept(&packet).unwrap();
    }
    packet[18..22].copy_from_slice(&256u32.to_be_bytes());
    assert!(receiver.accept(&packet).is_err());
}

#[test]
fn receiver_enforces_packet_budget() {
    let mut receiver = BleStream::new([7; 16], 61).unwrap();
    let mut packet = open_packet(&[7; 16]).unwrap();
    packet[1] = 1;
    packet.push(8);
    for sequence in 0..MAX_PACKETS {
        packet[18..22].copy_from_slice(&sequence.to_be_bytes());
        receiver.accept(&packet).unwrap();
    }
    packet[18..22].copy_from_slice(&MAX_PACKETS.to_be_bytes());
    assert!(receiver.accept(&packet).is_err());
}

#[test]
fn cancellation_is_ordered_and_terminal_in_both_directions() {
    let mut sender = BleStream::new([7; 16], 61).unwrap();
    let mut receiver = BleStream::new([7; 16], 61).unwrap();
    receiver.accept(&sender.fragment(&[8]).unwrap()[0]).unwrap();
    assert!(receiver.accept(&sender.cancel().unwrap()).unwrap().is_none());
    assert!(receiver.fragment(&[8]).is_err());
    assert!(sender.fragment(&[8]).is_err());
}

#[test]
fn malformed_or_cross_transaction_packets_fail_closed() {
    let good = BleStream::new([7; 16], 61).unwrap().fragment(&[8]).unwrap().remove(0);
    let mut invalid = Vec::new();
    for size in 0..HEADER_BYTES {
        invalid.push(good[..size].to_vec());
    }
    for (offset, value) in [(0, 2), (1, 0), (1, 3), (2, 9), (21, 1)] {
        let mut packet = good.clone();
        packet[offset] = value;
        invalid.push(packet);
    }
    invalid.push(vec![0; 62]);
    invalid.push(good[..HEADER_BYTES].to_vec());
    for packet in invalid {
        let mut receiver = BleStream::new([7; 16], 61).unwrap();
        assert!(receiver.accept(&packet).is_err());
        assert!(receiver.accept(&good).is_err());
    }
}

#[test]
fn malformed_open_and_unsupported_mtu_are_rejected() {
    let valid = open_packet(&[7; 16]).unwrap();
    for length in 0..HEADER_BYTES {
        assert!(parse_open(&valid[..length]).is_err());
    }
    for offset in [0, 1, 18, 19, 20, 21] {
        let mut packet = valid.clone();
        packet[offset] ^= 2;
        assert!(parse_open(&packet).is_err());
    }
    let mut extra = valid.clone();
    extra.push(0);
    assert!(parse_open(&extra).is_err());
    let mut zero = valid;
    zero[2..18].fill(0);
    assert!(parse_open(&zero).is_err());
    for limit in [0, 22, 23, 60, 513, usize::MAX] {
        assert!(BleStream::new([7; 16], limit).is_err());
    }
}
