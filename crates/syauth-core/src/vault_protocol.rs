//! S-022 canonical vault records; carry only inside an authenticated vault TLS session.
use zeroize::Zeroizing;
/// Width of request, account, host and enrollment identifiers.
pub const ID_BYTES: usize = 32;
/// Exact byte length of the hardware blob's associated data.
pub const BINDING_BYTES: usize = 8 + 4 + ID_BYTES * 3;
const REQUEST_OFFSET: usize = 9;
const BINDING_OFFSET: usize = REQUEST_OFFSET + ID_BYTES;
const LENGTH_OFFSET: usize = BINDING_OFFSET + BINDING_BYTES;
/// Fixed record header, including its two-byte payload length.
pub const MESSAGE_HEADER_BYTES: usize = LENGTH_OFFSET + 2;
/// Largest supported wrapped AES blob, including nonce and authentication tag.
pub const MAX_PAYLOAD_BYTES: usize = 64 + 12 + 16;

/// Return the bounded full record size once its header is available.
pub fn message_size(bytes: &[u8]) -> Result<Option<usize>, InvalidVaultRecord> {
    if bytes.len() < MESSAGE_HEADER_BYTES {
        return Ok(None);
    }
    let size = u16::from_be_bytes([bytes[LENGTH_OFFSET], bytes[LENGTH_OFFSET + 1]]) as usize;
    if !bytes.starts_with(b"SYVMSG01") || size > MAX_PAYLOAD_BYTES {
        return Err(InvalidVaultRecord);
    }
    Ok(Some(MESSAGE_HEADER_BYTES + size))
}

/// Validate an entire plaintext record, rejecting truncation and trailing bytes.
pub fn decode_message(bytes: &[u8]) -> Result<VaultMessage<'_>, InvalidVaultRecord> {
    if bytes.len() < MESSAGE_HEADER_BYTES || !bytes.starts_with(b"SYVMSG01") {
        return Err(InvalidVaultRecord);
    }
    let message = VaultMessage {
        kind: bytes[8],
        request: &bytes[REQUEST_OFFSET..BINDING_OFFSET],
        binding: &bytes[BINDING_OFFSET..LENGTH_OFFSET],
        payload: &bytes[MESSAGE_HEADER_BYTES..],
    };
    if u16::from_be_bytes([bytes[LENGTH_OFFSET], bytes[LENGTH_OFFSET + 1]]) as usize != message.payload.len() {
        return Err(InvalidVaultRecord);
    }
    validate_fields(message.kind, message.request, message.binding, message.payload)?;
    Ok(message)
}

/// Malformed, mismatched or unsupported vault record; contains no secret data.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[error("invalid vault record")]
pub struct InvalidVaultRecord;

/// Borrow the response payload only when operation, request and enrollment match.
/// The caller must consume the pending request exactly once, on its original TLS session.
pub fn response_payload<'a>(request: &[u8], response: &'a [u8]) -> Result<&'a [u8], InvalidVaultRecord> {
    let request = decode_message(request)?;
    let response = decode_message(response)?;
    if request.request != response.request
        || request.binding != response.binding
        || !matches!((request.kind, response.kind), (1, 3) | (2, 4))
    {
        return Err(InvalidVaultRecord);
    }
    Ok(response.payload)
}

/// Borrowed validated record; the owner must wipe the original plaintext buffer.
pub struct VaultMessage<'a> {
    /// Operation/response kind from the documented wire contract.
    pub kind: u8,
    /// Fresh request identifier, not a persisted enrollment identifier.
    pub request: &'a [u8],
    /// Canonical hardware associated data.
    pub binding: &'a [u8],
    /// Key, encrypted blob, or empty rejection; deliberately not Debug.
    pub payload: &'a [u8],
}

/// Encode a canonical request/response; the returned plaintext is wiped on drop.
pub fn encode_message(kind: u8, request: &[u8], binding: &[u8], payload: &[u8]) -> Result<Zeroizing<Vec<u8>>, InvalidVaultRecord> {
    validate_fields(kind, request, binding, payload)?;
    Ok(Zeroizing::new(
        [
            b"SYVMSG01".as_slice(),
            &[kind],
            request,
            binding,
            &(payload.len() as u16).to_be_bytes(),
            payload,
        ]
        .concat(),
    ))
}

fn validate_fields(kind: u8, request: &[u8], binding: &[u8], payload: &[u8]) -> Result<(), InvalidVaultRecord> {
    if !(1..=5).contains(&kind) {
        return Err(InvalidVaultRecord);
    }
    if !matches!((kind, payload.len()), (1 | 4, 32 | 64) | (2 | 3, 60 | 92) | (5, 0)) {
        return Err(InvalidVaultRecord);
    }
    if request.len() != ID_BYTES || request.iter().all(|&byte| byte == 0) {
        return Err(InvalidVaultRecord);
    }
    if binding.len() != BINDING_BYTES
        || !binding.starts_with(b"SYVBND01")
        || binding[BINDING_BYTES - ID_BYTES..].iter().all(|&byte| byte == 0)
    {
        return Err(InvalidVaultRecord);
    }
    Ok(())
}

/// Canonical AES-GCM associated data binding the enrollment to UID/account/host.
pub fn binding_bytes(uid: u32, account: &[u8; 32], host: &[u8; 32], enrollment: &[u8; 32]) -> Vec<u8> {
    [b"SYVBND01".as_slice(), &uid.to_be_bytes(), account, host, enrollment].concat()
}
