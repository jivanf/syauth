//! S-022 BLE adapter; no duplicate Kotlin packet parser or crypto implementation.
use crate::{MobileError, VaultRequest, VaultSession, vault::failure};
use std::sync::Mutex;
use syauth_core::vault_ble::{BleStream, parse_open};
use zeroize::Zeroizing;

/// Owns both the ordered BLE stream and its fresh mutually authenticated session.
pub struct VaultBleSession {
    stream: Mutex<Option<BleStream>>,
    session: VaultSession,
}

impl VaultBleSession {
    /// Validate the next packet and return only a complete authenticated request.
    pub fn receive(&self, packet: Vec<u8>) -> Result<Option<VaultRequest>, MobileError> {
        self.apply(|stream| {
            let bytes = stream.accept(&packet).map_err(|_| failure())?.ok_or_else(failure)?;
            self.session.receive(bytes.to_vec())
        })
    }
    /// Queue a hardware operation result only while this BLE transaction is live.
    pub fn respond(&self, payload: Vec<u8>) -> Result<(), MobileError> {
        let mut payload = Zeroizing::new(payload);
        self.apply(|_| self.session.respond(std::mem::take(&mut *payload)))
    }
    /// Accept a desktop OPEN after looking up the explicitly enrolled peer.
    pub fn new(
        host_certificate: Vec<u8>,
        phone_certificate: Vec<u8>,
        phone_key: Vec<u8>,
        opening: Vec<u8>,
        value_limit: u32,
    ) -> Result<Self, MobileError> {
        let mut key = Zeroizing::new(phone_key);
        let token = parse_open(&opening).map_err(|_| failure())?;
        let stream = BleStream::new(token, value_limit as usize).map_err(|_| failure())?;
        let session = VaultSession::new(host_certificate, phone_certificate, std::mem::take(&mut *key))?;
        Ok(Self {
            stream: Mutex::new(Some(stream)),
            session,
        })
    }
    fn apply<T>(&self, operation: impl FnOnce(&mut BleStream) -> Result<T, MobileError>) -> Result<T, MobileError> {
        let mut slot = self.stream.lock().map_err(|_| failure())?;
        let stream = slot.as_mut().ok_or_else(failure)?;
        let result = stream.ensure_active().map_err(|_| failure()).and_then(|()| operation(stream));
        if result.is_err() {
            *slot = None;
            let _ = self.session.cancel();
        }
        result
    }
    /// Drain packets for serialized GATT writes; an empty list means no output.
    pub fn take_outgoing(&self) -> Result<Vec<Vec<u8>>, MobileError> {
        self.apply(|stream| stream.fragment(&self.session.take_outgoing()?).map_err(|_| failure()))
    }
    /// Cancel locally and return the final routing packet for best-effort delivery.
    pub fn cancel(&self) -> Result<Vec<u8>, MobileError> {
        let mut slot = self.stream.lock().map_err(|_| failure())?;
        self.session.cancel()?;
        slot.take().ok_or_else(failure)?.cancel().map_err(|_| failure())
    }
}
