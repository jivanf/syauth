//! Bounded S-022 Unix socket messages; intentionally no Debug on payload owners.
use crate::vault_authorization::VaultOperation;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroizing;

const REQUEST_MAGIC: &[u8; 8] = b"SYVLOC01";
const ACCOUNT_OFFSET: usize = 9;
const SIZE_OFFSET: usize = ACCOUNT_OFFSET + 32;
const REQUEST_HEADER: usize = SIZE_OFFSET + 2;
const RESPONSE_MAGIC: &[u8; 8] = b"SYVRES01";
const RESPONSE_HEADER: usize = 11;

/// Local result; failure variants cannot hold secret bytes or diagnostics.
pub enum LocalResponse {
    /// Operation-specific key or encrypted blob, wiped when dropped.
    Success(Zeroizing<Vec<u8>>),
    /// Caller or phone denied this request.
    Denied,
    /// No usable authenticated channel or backend was available.
    Unavailable,
}

/// Encode a response without constructing a second plaintext buffer.
pub async fn write_response(output: &mut (impl AsyncWrite + Unpin), response: &LocalResponse) -> Result<(), VaultIpcError> {
    let (status, payload): (u8, &[u8]) = match response {
        LocalResponse::Success(bytes) if matches!(bytes.len(), 32 | 64 | 60 | 92) => (0, bytes),
        LocalResponse::Success(_) => return Err(VaultIpcError::Invalid),
        LocalResponse::Denied => (1, &[]),
        LocalResponse::Unavailable => (2, &[]),
    };
    let mut header = [0; RESPONSE_HEADER];
    header[..8].copy_from_slice(RESPONSE_MAGIC);
    header[8] = status;
    header[9..].copy_from_slice(&(payload.len() as u16).to_be_bytes());
    output.write_all(&header).await.map_err(|_| VaultIpcError::Io)?;
    output.write_all(payload).await.map_err(|_| VaultIpcError::Io)
}

/// Read a response and reject success sizes incompatible with the requested operation.
/// Caller must bound the whole exchange with its own deadline.
pub async fn read_response(input: &mut (impl AsyncRead + Unpin), operation: VaultOperation) -> Result<LocalResponse, VaultIpcError> {
    let mut header = [0; RESPONSE_HEADER];
    input.read_exact(&mut header).await.map_err(|_| VaultIpcError::Io)?;
    if &header[..8] != RESPONSE_MAGIC {
        return Err(VaultIpcError::Invalid);
    }
    let size = u16::from_be_bytes([header[9], header[10]]) as usize;
    match (header[8], size) {
        (1, 0) => return Ok(LocalResponse::Denied),
        (2, 0) => return Ok(LocalResponse::Unavailable),
        (0, 60 | 92) if matches!(operation, VaultOperation::Wrap) => {}
        (0, 32 | 64) if matches!(operation, VaultOperation::Unwrap) => {}
        _ => return Err(VaultIpcError::Invalid),
    }
    let mut payload = Zeroizing::new(vec![0; size]);
    input.read_exact(&mut payload).await.map_err(|_| VaultIpcError::Io)?;
    Ok(LocalResponse::Success(payload))
}

/// Opaque local transport failure, never containing request bytes.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum VaultIpcError {
    /// Unsupported or malformed message.
    #[error("invalid vault IPC message")]
    Invalid,
    /// Connection could not transfer the complete message.
    #[error("vault IPC transfer failed")]
    Io,
}
/// Untrusted client input; authorization must precede any radio operation.
pub struct LocalRequest {
    /// Requested account hash, not authority to access that account.
    pub account: [u8; 32],
    /// Requested hardware operation.
    pub operation: VaultOperation,
    /// Wiping plaintext key or encrypted blob owner.
    pub payload: Zeroizing<Vec<u8>>,
}

/// Write one validated client request without copying its sensitive payload.
pub async fn write_request(output: &mut (impl AsyncWrite + Unpin), request: &LocalRequest) -> Result<(), VaultIpcError> {
    let kind = match (&request.operation, request.payload.len()) {
        (VaultOperation::Wrap, 32 | 64) => 1,
        (VaultOperation::Unwrap, 60 | 92) => 2,
        _ => return Err(VaultIpcError::Invalid),
    };
    let mut header = [0; REQUEST_HEADER];
    header[..8].copy_from_slice(REQUEST_MAGIC);
    header[8] = kind;
    header[ACCOUNT_OFFSET..SIZE_OFFSET].copy_from_slice(&request.account);
    header[SIZE_OFFSET..].copy_from_slice(&(request.payload.len() as u16).to_be_bytes());
    output.write_all(&header).await.map_err(|_| VaultIpcError::Io)?;
    output.write_all(&request.payload).await.map_err(|_| VaultIpcError::Io)
}

/// Read one bounded request. Caller must enforce credentials and an I/O deadline.
pub async fn read_request(input: &mut (impl AsyncRead + Unpin)) -> Result<LocalRequest, VaultIpcError> {
    let mut header = [0; REQUEST_HEADER];
    input.read_exact(&mut header).await.map_err(|_| VaultIpcError::Io)?;
    if &header[..8] != REQUEST_MAGIC {
        return Err(VaultIpcError::Invalid);
    }
    let size = u16::from_be_bytes([header[SIZE_OFFSET], header[SIZE_OFFSET + 1]]) as usize;
    let operation = match (header[8], size) {
        (1, 32 | 64) => VaultOperation::Wrap,
        (2, 60 | 92) => VaultOperation::Unwrap,
        _ => return Err(VaultIpcError::Invalid),
    };
    let mut payload = Zeroizing::new(vec![0; size]);
    input.read_exact(&mut payload).await.map_err(|_| VaultIpcError::Io)?;
    let mut account = [0; 32];
    account.copy_from_slice(&header[ACCOUNT_OFFSET..SIZE_OFFSET]);
    Ok(LocalRequest {
        account,
        operation,
        payload,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;
    use tokio::net::UnixStream;
    // Journey: specs/journeys/JOURNEY-S-022-persistent-vault.md
    #[tokio::test]
    async fn all_supported_key_and_blob_sizes_roundtrip() {
        for (operation, size, reply_size) in [
            (VaultOperation::Wrap, 32, 60),
            (VaultOperation::Wrap, 64, 92),
            (VaultOperation::Unwrap, 60, 32),
            (VaultOperation::Unwrap, 92, 64),
        ] {
            let (mut server, mut client) = UnixStream::pair().unwrap();
            let request = LocalRequest {
                account: [2; 32],
                operation,
                payload: Zeroizing::new(vec![5; size]),
            };
            write_request(&mut client, &request).await.unwrap();
            assert_eq!(
                read_request(&mut server).await.unwrap().payload.as_slice(),
                request.payload.as_slice()
            );
            write_response(&mut server, &LocalResponse::Success(Zeroizing::new(vec![6; reply_size])))
                .await
                .unwrap();
            match read_response(&mut client, operation).await.unwrap() {
                LocalResponse::Success(bytes) => assert_eq!(bytes.as_slice(), vec![6; reply_size]),
                _ => panic!("expected success"),
            }
        }
    }
    #[tokio::test]
    async fn failure_payload_and_wrong_success_size_are_rejected_from_header() {
        for (status, size) in [(0, 32u16), (0, 65535), (1, 60), (2, 32), (3, 0)] {
            let (mut server, mut client) = UnixStream::pair().unwrap();
            let mut header = b"SYVRES01".to_vec();
            header.push(status);
            header.extend(size.to_be_bytes());
            client.write_all(&header).await.unwrap();
            let result = tokio::time::timeout(
                std::time::Duration::from_millis(100),
                read_response(&mut server, VaultOperation::Wrap),
            )
            .await
            .unwrap();
            assert!(matches!(result, Err(VaultIpcError::Invalid)));
        }
    }
    #[tokio::test]
    async fn failure_responses_have_no_payload() {
        for response in [LocalResponse::Denied, LocalResponse::Unavailable] {
            let (mut server, mut client) = UnixStream::pair().unwrap();
            write_response(&mut server, &response).await.unwrap();
            let decoded = read_response(&mut client, VaultOperation::Unwrap).await.unwrap();
            assert!(matches!(
                (response, decoded),
                (LocalResponse::Denied, LocalResponse::Denied) | (LocalResponse::Unavailable, LocalResponse::Unavailable)
            ));
        }
    }
    #[tokio::test]
    async fn success_response_roundtrip_checks_requested_operation() {
        let (mut server, mut client) = UnixStream::pair().unwrap();
        write_response(&mut server, &LocalResponse::Success(Zeroizing::new(vec![6; 60])))
            .await
            .unwrap();
        match read_response(&mut client, VaultOperation::Wrap).await.unwrap() {
            LocalResponse::Success(payload) => assert_eq!(payload.as_slice(), &[6; 60]),
            _ => panic!("expected success"),
        }
    }
    #[tokio::test]
    async fn invalid_header_is_rejected_without_waiting_for_payload() {
        for (kind, size) in [(1, 65535u16), (1, 60), (2, 32), (3, 32), (2, 0)] {
            let (mut server, mut client) = UnixStream::pair().unwrap();
            let mut header = b"SYVLOC01".to_vec();
            header.push(kind);
            header.extend([2; 32]);
            header.extend(size.to_be_bytes());
            client.write_all(&header).await.unwrap();
            let result = tokio::time::timeout(std::time::Duration::from_millis(100), read_request(&mut server))
                .await
                .unwrap();
            assert!(matches!(result, Err(VaultIpcError::Invalid)));
        }
    }
    #[tokio::test]
    async fn truncated_payload_fails_closed() {
        let (mut server, mut client) = UnixStream::pair().unwrap();
        let mut wire = b"SYVLOC01".to_vec();
        wire.push(1);
        wire.extend([2; 32]);
        wire.extend(32u16.to_be_bytes());
        wire.extend([5; 31]);
        client.write_all(&wire).await.unwrap();
        client.shutdown().await.unwrap();
        assert!(matches!(read_request(&mut server).await, Err(VaultIpcError::Io)));
    }
    #[tokio::test]
    async fn read_wrap_request_from_real_socket() {
        let (mut server, mut client) = UnixStream::pair().unwrap();
        let mut wire = b"SYVLOC01".to_vec();
        wire.push(1);
        wire.extend([2; 32]);
        wire.extend(32u16.to_be_bytes());
        wire.extend([5; 32]);
        client.write_all(&wire).await.unwrap();
        let request = read_request(&mut server).await.unwrap();
        assert_eq!(request.account, [2; 32]);
        assert!(matches!(request.operation, crate::vault_authorization::VaultOperation::Wrap));
        assert_eq!(request.payload.as_slice(), &[5; 32]);
    }
}
