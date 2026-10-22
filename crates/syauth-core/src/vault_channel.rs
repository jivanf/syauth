//! S-022 bounded, one-request TLS channel shared by desktop and Android.
use crate::vault_protocol::{MAX_PAYLOAD_BYTES, MESSAGE_HEADER_BYTES, message_size};
use crate::{vault_protocol::decode_message, vault_tls::require_authenticated_channel};
use std::io::{Read, Write};
use zeroize::Zeroizing;

/// Terminal protocol/transport failure, deliberately without plaintext diagnostics.
#[derive(Debug, thiserror::Error)]
#[error("vault channel failed")]
pub struct VaultChannelError;

/// A single authenticated vault transaction; never shared between unlock requests.
pub struct VaultChannel {
    connection: Option<rustls::Connection>,
    plaintext: Zeroizing<Vec<u8>>,
    sent: bool,
    received: bool,
}

impl VaultChannel {
    /// Cancel the transaction and wipe this wrapper's buffered plaintext.
    pub fn close(&mut self) {
        self.connection = None;
        self.plaintext = Zeroizing::new(Vec::new());
    }
    fn read_plaintext(&mut self, count: usize) -> Result<Option<Zeroizing<Vec<u8>>>, VaultChannelError> {
        let connection = self.connection.as_mut().ok_or(VaultChannelError)?;
        require_authenticated_channel(connection).map_err(|_| VaultChannelError)?;
        let start = self.plaintext.len();
        if count > MESSAGE_HEADER_BYTES + MAX_PAYLOAD_BYTES - start {
            return Err(VaultChannelError);
        }
        self.plaintext.resize(start + count, 0);
        connection
            .reader()
            .read_exact(&mut self.plaintext[start..])
            .map_err(|_| VaultChannelError)?;
        let Some(expected) = message_size(&self.plaintext).map_err(|_| VaultChannelError)? else {
            return Ok(None);
        };
        if self.plaintext.len() < expected {
            return Ok(None);
        }
        decode_message(&self.plaintext).map_err(|_| VaultChannelError)?;
        self.received = true;
        Ok(Some(std::mem::take(&mut self.plaintext)))
    }
    /// Consume TLS bytes and release only a complete, validated application record.
    pub fn receive(&mut self, bytes: &[u8]) -> Result<Option<Zeroizing<Vec<u8>>>, VaultChannelError> {
        let result = self.receive_inner(bytes);
        if result.is_err() {
            self.close();
        }
        result
    }
    fn receive_inner(&mut self, bytes: &[u8]) -> Result<Option<Zeroizing<Vec<u8>>>, VaultChannelError> {
        if self.received {
            return Err(VaultChannelError);
        }
        let connection = self.connection.as_mut().ok_or(VaultChannelError)?;
        let consumed = connection.read_tls(&mut &bytes[..]).map_err(|_| VaultChannelError)?;
        if consumed != bytes.len() {
            return Err(VaultChannelError);
        }
        let state = connection.process_new_packets().map_err(|_| VaultChannelError)?;
        let count = state.plaintext_bytes_to_read();
        if count == 0 {
            return Ok(None);
        }
        self.read_plaintext(count)
    }

    /// Drain TLS ciphertext/handshake bytes for the bounded BLE adapter.
    pub fn take_outgoing(&mut self) -> Result<Vec<u8>, VaultChannelError> {
        let connection = self.connection.as_mut().ok_or(VaultChannelError)?;
        let mut wire = Vec::new();
        while connection.wants_write() {
            connection.write_tls(&mut wire).map_err(|_| VaultChannelError)?;
        }
        Ok(wire)
    }

    /// Wrap a fresh connection built with the mandatory vault TLS policy.
    pub fn new(connection: rustls::Connection) -> Self {
        Self {
            connection: Some(connection),
            plaintext: Zeroizing::new(Vec::new()),
            sent: false,
            received: false,
        }
    }

    /// Queue one validated plaintext record only after mutual authentication.
    pub fn send(&mut self, bytes: &[u8]) -> Result<(), VaultChannelError> {
        let result = self.send_inner(bytes);
        if result.is_err() {
            self.close();
        }
        result
    }
    fn send_inner(&mut self, bytes: &[u8]) -> Result<(), VaultChannelError> {
        if self.sent {
            return Err(VaultChannelError);
        }
        let connection = self.connection.as_mut().ok_or(VaultChannelError)?;
        require_authenticated_channel(connection).map_err(|_| VaultChannelError)?;
        decode_message(bytes).map_err(|_| VaultChannelError)?;
        connection.writer().write_all(bytes).map_err(|_| VaultChannelError)?;
        self.sent = true;
        Ok(())
    }
}
