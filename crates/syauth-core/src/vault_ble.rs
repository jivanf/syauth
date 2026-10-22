//! S-022 ordered BLE fragments. Only TLS authenticates their contents.
use crate::vault_channel::MAX_TLS_TRANSACTION_BYTES;
use std::time::{Duration, Instant};
/// Attribute-value header: version, kind, token and sequence.
pub const HEADER_BYTES: usize = 22;
/// Maximum BLE attribute value, excluding ATT overhead.
pub const MAX_VALUE_BYTES: usize = 512;
/// Maximum DATA packets in each direction before creating a fresh transaction.
pub const MAX_PACKETS: u32 = 4096;
/// Non-renewable operation deadline, including the user's biometric interaction.
pub const TRANSACTION_TIMEOUT: Duration = Duration::from_secs(60);

/// Opaque terminal framing error; never include payloads in diagnostics.
#[derive(Debug, thiserror::Error)]
#[error("invalid vault BLE stream")]
pub struct BleStreamError;

/// One transaction's independent directional sequences; never reused on reconnect.
pub struct BleStream {
    token: [u8; 16],
    value_limit: usize,
    sent: u32,
    received: u32,
    output_remaining: usize,
    input_remaining: usize,
    closed: bool,
    started: Instant,
}

impl BleStream {
    /// Enforce cancellation and timeout before any operation, including approval.
    pub fn ensure_active(&mut self) -> Result<(), BleStreamError> {
        if self.closed || self.started.elapsed() >= TRANSACTION_TIMEOUT {
            self.closed = true;
            return Err(BleStreamError);
        }
        Ok(())
    }
    /// Emit one cancellation and make this stream permanently unusable.
    pub fn cancel(&mut self) -> Result<Vec<u8>, BleStreamError> {
        if self.closed {
            return Err(BleStreamError);
        }
        self.closed = true;
        Ok(header(&self.token, 2, self.sent))
    }
    /// `value_limit` is negotiated ATT MTU minus three, capped at 512.
    pub fn new(token: [u8; 16], value_limit: usize) -> Result<Self, BleStreamError> {
        open_packet(&token)?;
        if !(61..=MAX_VALUE_BYTES).contains(&value_limit) {
            return Err(BleStreamError);
        }
        Ok(Self {
            token,
            value_limit,
            sent: 0,
            received: 0,
            output_remaining: MAX_TLS_TRANSACTION_BYTES,
            input_remaining: MAX_TLS_TRANSACTION_BYTES,
            closed: false,
            started: Instant::now(),
        })
    }
    /// Validate one ordered value; `None` denotes peer cancellation.
    pub fn accept<'a>(&mut self, packet: &'a [u8]) -> Result<Option<&'a [u8]>, BleStreamError> {
        let result = self.accept_inner(packet);
        if result.is_err() {
            self.closed = true;
        }
        result
    }
    fn accept_inner<'a>(&mut self, packet: &'a [u8]) -> Result<Option<&'a [u8]>, BleStreamError> {
        self.ensure_active()?;
        if self.closed || packet.len() < HEADER_BYTES || packet.len() > self.value_limit {
            return Err(BleStreamError);
        }
        if packet[0] != 1 || packet[2..18] != self.token || packet[18..22] != self.received.to_be_bytes() {
            return Err(BleStreamError);
        }
        if packet[1] == 2 && packet.len() == HEADER_BYTES {
            self.closed = true;
            return Ok(None);
        }
        if packet[1] != 1 || packet.len() == HEADER_BYTES || self.received >= MAX_PACKETS {
            return Err(BleStreamError);
        }
        self.input_remaining = self
            .input_remaining
            .checked_sub(packet.len() - HEADER_BYTES)
            .ok_or(BleStreamError)?;
        self.received += 1;
        Ok(Some(&packet[HEADER_BYTES..]))
    }
    /// Split encrypted/handshake bytes into ordered GATT attribute values.
    pub fn fragment(&mut self, bytes: &[u8]) -> Result<Vec<Vec<u8>>, BleStreamError> {
        self.ensure_active()?;
        if self.closed || bytes.len() > self.output_remaining {
            self.closed = true;
            return Err(BleStreamError);
        }
        if bytes.len().div_ceil(self.value_limit - HEADER_BYTES) > (MAX_PACKETS - self.sent) as usize {
            self.closed = true;
            return Err(BleStreamError);
        }
        self.output_remaining -= bytes.len();
        let mut packets = Vec::new();
        for chunk in bytes.chunks(self.value_limit - HEADER_BYTES) {
            let mut packet = header(&self.token, 1, self.sent);
            packet.extend_from_slice(chunk);
            self.sent += 1;
            packets.push(packet);
        }
        Ok(packets)
    }
}

fn header(token: &[u8; 16], kind: u8, sequence: u32) -> Vec<u8> {
    let mut packet = vec![1, kind];
    packet.extend_from_slice(token);
    packet.extend_from_slice(&sequence.to_be_bytes());
    packet
}

/// Build an OPEN routing packet, not an authentication or consent verdict.
pub fn open_packet(token: &[u8; 16]) -> Result<Vec<u8>, BleStreamError> {
    if *token == [0; 16] {
        return Err(BleStreamError);
    }
    Ok(header(token, 0, 0))
}

/// Decode only a canonical OPEN; the caller must reject it while already active.
pub fn parse_open(packet: &[u8]) -> Result<[u8; 16], BleStreamError> {
    if packet.len() != HEADER_BYTES || packet[..2] != [1, 0] || packet[18..] != [0; 4] {
        return Err(BleStreamError);
    }
    let token = packet[2..18].try_into().map_err(|_| BleStreamError)?;
    open_packet(&token)?;
    Ok(token)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn elapsed_transaction_cannot_send_or_receive() {
        let mut stream = BleStream::new([7; 16], 61).unwrap();
        stream.started = std::time::Instant::now() - std::time::Duration::from_secs(61);
        assert!(stream.ensure_active().is_err());
        assert!(stream.fragment(&[8]).is_err());
        assert!(stream.accept(&[0; 23]).is_err());
    }
}
