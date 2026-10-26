//! Bounded reader for the Android SYVENR01 public record; parsing is not consent.
use crate::vault_protocol::{BINDING_BYTES, InvalidVaultRecord};
use sha2::{Digest, Sha256};

/// Maximum encoded public record size, matching the Android bounded store.
pub const MAX_RECORD_BYTES: usize = 16 * 1024;
const MAX_FIELD_BYTES: usize = 4096;
const MAX_LABEL_BYTES: usize = 128;

/// Borrowed public enrollment fields. No private key or vault material belongs here.
pub struct PublicEnrollment<'a> {
    bytes: &'a [u8],
    /// Canonical UID/account/host/enrollment binding.
    pub binding: &'a [u8],
    /// Confirmed phone signing identity.
    pub phone_identity: &'a [u8],
    /// DER host TLS certificate, still requiring TLS validation.
    pub host_certificate: &'a [u8],
    /// DER phone TLS certificate, still requiring TLS validation.
    pub phone_certificate: &'a [u8],
    /// Desktop Bluetooth address as seen by the phone, not the phone address.
    pub peer_id: &'a str,
    /// Phone-local hardware vault-key alias.
    pub key_alias: &'a str,
    /// Printable display label, not an authenticated identity by itself.
    pub host_name: &'a str,
    /// Printable account label; the binding contains the actual account digest.
    pub account_name: &'a str,
}

impl<'a> PublicEnrollment<'a> {
    /// Parse without allocation; reject noncanonical, oversized and trailing input.
    pub fn decode(bytes: &'a [u8]) -> Result<Self, InvalidVaultRecord> {
        if bytes.len() > MAX_RECORD_BYTES {
            return Err(InvalidVaultRecord);
        }
        let mut reader = Reader(bytes);
        if reader.text()? != "SYVENR01" {
            return Err(InvalidVaultRecord);
        }
        let record = Self {
            bytes,
            binding: reader.field()?,
            phone_identity: reader.field()?,
            host_certificate: reader.field()?,
            phone_certificate: reader.field()?,
            peer_id: reader.text()?,
            key_alias: reader.text()?,
            host_name: reader.text()?,
            account_name: reader.text()?,
        };
        record.validate()?;
        if !reader.0.is_empty() {
            return Err(InvalidVaultRecord);
        }
        Ok(record)
    }
    /// Full SHA-256 of the original canonical record; matching is not user consent.
    pub fn confirmation_fingerprint(&self) -> [u8; 32] {
        Sha256::digest(self.bytes).into()
    }

    /// Compare the original validated record with the saved public host offer.
    /// Only the phone certificate may be added; equality is not user consent.
    pub fn matches_host_offer(&self, offer: &[u8]) -> bool {
        const HEADER: &[u8] = b"\0\x08SYVOFR01";
        let mut reader = Reader(self.bytes);
        let prefix = (|| -> Result<usize, InvalidVaultRecord> {
            reader.text()?;
            for _ in 0..3 {
                reader.field()?;
            }
            let prefix = self.bytes.len() - reader.0.len();
            reader.field()?;
            Ok(prefix)
        })();
        let Ok(prefix) = prefix else {
            return false;
        };
        offer.starts_with(HEADER)
            && offer.get(HEADER.len()..prefix) == self.bytes.get(HEADER.len()..prefix)
            && offer.get(prefix..) == Some(reader.0)
    }

    fn validate(&self) -> Result<(), InvalidVaultRecord> {
        if self.binding.len() != BINDING_BYTES
            || !self.binding.starts_with(b"SYVBND01")
            || self.binding[8..12] == [255; 4]
            || self.binding[12..].chunks_exact(32).any(|id| id == [0; 32])
            || self.phone_identity.len() != 32
            || self.phone_identity == [0; 32]
        {
            return Err(InvalidVaultRecord);
        }
        let address = self.peer_id.as_bytes();
        if address.len() != 17
            || address == b"00:00:00:00:00:00"
            || address.iter().enumerate().any(|(i, c)| {
                if i % 3 == 2 {
                    *c != b':'
                } else {
                    !c.is_ascii_digit() && !(b'A'..=b'F').contains(c)
                }
            })
        {
            return Err(InvalidVaultRecord);
        }
        let alias = self.key_alias.strip_prefix("syauth.vault.").ok_or(InvalidVaultRecord)?;
        if !(1..=MAX_LABEL_BYTES).contains(&alias.len())
            || !alias.bytes().all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
            || [self.host_name, self.account_name]
                .iter()
                .any(|s| s.len() > MAX_LABEL_BYTES || s.trim().is_empty())
        {
            return Err(InvalidVaultRecord);
        }
        Ok(())
    }
}

struct Reader<'a>(&'a [u8]);
impl<'a> Reader<'a> {
    fn take(&mut self, count: usize) -> Result<&'a [u8], InvalidVaultRecord> {
        let (value, remaining) = self.0.split_at_checked(count).ok_or(InvalidVaultRecord)?;
        self.0 = remaining;
        Ok(value)
    }
    fn field(&mut self) -> Result<&'a [u8], InvalidVaultRecord> {
        let size = u32::from_be_bytes(self.take(4)?.try_into().map_err(|_| InvalidVaultRecord)?) as usize;
        if !(1..=MAX_FIELD_BYTES).contains(&size) {
            return Err(InvalidVaultRecord);
        }
        self.take(size)
    }
    fn text(&mut self) -> Result<&'a str, InvalidVaultRecord> {
        let size = u16::from_be_bytes(self.take(2)?.try_into().map_err(|_| InvalidVaultRecord)?) as usize;
        let text = self.take(size)?;
        if text.is_empty() || !text.iter().all(|c| (b' '..=b'~').contains(c)) {
            return Err(InvalidVaultRecord);
        }
        std::str::from_utf8(text).map_err(|_| InvalidVaultRecord)
    }
}
