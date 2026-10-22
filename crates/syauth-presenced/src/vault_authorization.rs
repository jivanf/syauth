//! S-022 local caller authorization. Never route vault bytes through PAM RPC logs.
use syauth_core::vault_protocol::{binding_bytes, encode_message};
use tokio::net::UnixStream;
use zeroize::Zeroizing;
const REQUEST_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3);

/// Only these two operations may originate from a local vault client.
#[derive(Clone, Copy)]
pub enum VaultOperation {
    /// Encrypt a newly enrolled key through hardware biometric consent.
    Wrap,
    /// Decrypt an existing bound blob through fresh hardware consent.
    Unwrap,
}

/// Deliberately contains no identifiers, payloads or backend diagnostics.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum AuthorizationError {
    /// Kernel caller identity or requested account does not match enrollment.
    #[error("vault caller denied")]
    Denied,
    /// Enrollment or operation payload is malformed.
    #[error("invalid vault request")]
    Invalid,
    /// Kernel credentials or randomness could not be obtained.
    #[error("vault authorization unavailable")]
    Unavailable,
}

/// Binding loaded from root-owned enrollment, never deserialized from client IPC.
/// This object does not itself verify filesystem ownership or enrollment consent.
pub struct TrustedEnrollment {
    uid: u32,
    account: [u8; 32],
    host: [u8; 32],
    enrollment: [u8; 32],
}
impl TrustedEnrollment {
    fn caller_uid(&self, stream: &UnixStream) -> Result<u32, AuthorizationError> {
        let uid = stream.peer_cred().map_err(|_| AuthorizationError::Unavailable)?.uid();
        if uid != self.uid {
            return Err(AuthorizationError::Denied);
        }
        Ok(uid)
    }
    /// Check kernel UID before reading a bounded local request with a fixed deadline.
    pub async fn read_authorized(&self, stream: &mut UnixStream) -> Result<Zeroizing<Vec<u8>>, AuthorizationError> {
        self.caller_uid(stream)?;
        let request = tokio::time::timeout(REQUEST_READ_TIMEOUT, crate::vault_ipc::read_request(stream))
            .await
            .map_err(|_| AuthorizationError::Unavailable)?
            .map_err(|_| AuthorizationError::Invalid)?;
        self.authorize(stream, &request.account, request.operation, &request.payload)
    }
    /// Construct from validated administrator-controlled enrollment metadata.
    pub fn new(uid: u32, account: [u8; 32], host: [u8; 32], enrollment: [u8; 32]) -> Result<Self, AuthorizationError> {
        if enrollment == [0; 32] {
            return Err(AuthorizationError::Invalid);
        }
        Ok(Self {
            uid,
            account,
            host,
            enrollment,
        })
    }
    /// Match kernel credentials and account, then mint a fresh bound request.
    /// No UID, host identity, enrollment ID or request ID is accepted from IPC.
    pub fn authorize(
        &self,
        stream: &UnixStream,
        account: &[u8; 32],
        operation: VaultOperation,
        payload: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, AuthorizationError> {
        let uid = self.caller_uid(stream)?;
        if account != &self.account {
            return Err(AuthorizationError::Denied);
        }
        let mut request = [0; 32];
        getrandom::fill(&mut request).map_err(|_| AuthorizationError::Unavailable)?;
        let kind = match operation {
            VaultOperation::Wrap => 1,
            VaultOperation::Unwrap => 2,
        };
        encode_message(
            kind,
            &request,
            &binding_bytes(uid, &self.account, &self.host, &self.enrollment),
            payload,
        )
        .map_err(|_| AuthorizationError::Invalid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use syauth_core::vault_protocol::{binding_bytes, decode_message};
    use tokio::net::UnixStream;
    // Journey: specs/journeys/JOURNEY-S-022-persistent-vault.md
    #[test]
    fn zero_enrollment_is_invalid() {
        assert!(matches!(
            TrustedEnrollment::new(1, [2; 32], [3; 32], [0; 32]),
            Err(AuthorizationError::Invalid)
        ));
    }
    #[tokio::test]
    async fn wrong_operation_payload_is_invalid() {
        let (server, _client) = UnixStream::pair().unwrap();
        let enrollment = TrustedEnrollment::new(server.peer_cred().unwrap().uid(), [2; 32], [3; 32], [4; 32]).unwrap();
        assert!(matches!(
            enrollment.authorize(&server, &[2; 32], VaultOperation::Wrap, &[5; 60]),
            Err(AuthorizationError::Invalid)
        ));
        assert!(matches!(
            enrollment.authorize(&server, &[2; 32], VaultOperation::Unwrap, &[5; 32]),
            Err(AuthorizationError::Invalid)
        ));
    }
    #[tokio::test]
    async fn local_request_roundtrip_is_authorized_and_rebound() {
        let (mut server, mut client) = UnixStream::pair().unwrap();
        let uid = server.peer_cred().unwrap().uid();
        let enrollment = TrustedEnrollment::new(uid, [2; 32], [3; 32], [4; 32]).unwrap();
        let local = crate::vault_ipc::LocalRequest {
            account: [2; 32],
            operation: VaultOperation::Unwrap,
            payload: Zeroizing::new(vec![5; 60]),
        };
        crate::vault_ipc::write_request(&mut client, &local).await.unwrap();
        let record = enrollment.read_authorized(&mut server).await.unwrap();
        let message = decode_message(&record).unwrap();
        assert_eq!(message.binding, binding_bytes(uid, &[2; 32], &[3; 32], &[4; 32]));
        assert_eq!(message.kind, 2);
    }
    #[tokio::test(start_paused = true)]
    async fn stalled_authorized_caller_has_fixed_read_deadline() {
        let (mut server, _client) = UnixStream::pair().unwrap();
        let enrollment = TrustedEnrollment::new(server.peer_cred().unwrap().uid(), [2; 32], [3; 32], [4; 32]).unwrap();
        let start = tokio::time::Instant::now();
        assert!(matches!(
            enrollment.read_authorized(&mut server).await,
            Err(AuthorizationError::Unavailable)
        ));
        assert_eq!(start.elapsed(), REQUEST_READ_TIMEOUT);
    }
    #[tokio::test]
    async fn unauthorized_socket_is_rejected_before_reading_any_bytes() {
        let (mut server, _client) = UnixStream::pair().unwrap();
        let uid = server.peer_cred().unwrap().uid().wrapping_add(1);
        let enrollment = TrustedEnrollment::new(uid, [2; 32], [3; 32], [4; 32]).unwrap();
        let result = tokio::time::timeout(std::time::Duration::from_millis(100), enrollment.read_authorized(&mut server))
            .await
            .unwrap();
        assert!(matches!(result, Err(AuthorizationError::Denied)));
    }

    #[tokio::test]
    async fn another_uid_or_account_is_denied_before_payload_processing() {
        let (server, _client) = UnixStream::pair().unwrap();
        let uid = server.peer_cred().unwrap().uid();
        let other = TrustedEnrollment::new(uid.wrapping_add(1), [2; 32], [3; 32], [4; 32]).unwrap();
        assert!(matches!(
            other.authorize(&server, &[2; 32], VaultOperation::Wrap, &[]),
            Err(AuthorizationError::Denied)
        ));
        let own = TrustedEnrollment::new(uid, [2; 32], [3; 32], [4; 32]).unwrap();
        assert!(matches!(
            own.authorize(&server, &[9; 32], VaultOperation::Wrap, &[]),
            Err(AuthorizationError::Denied)
        ));
    }

    #[tokio::test]
    async fn successive_requests_have_fresh_identifiers_and_stable_binding() {
        let (server, _client) = UnixStream::pair().unwrap();
        let enrollment = TrustedEnrollment::new(server.peer_cred().unwrap().uid(), [2; 32], [3; 32], [4; 32]).unwrap();
        let first = enrollment.authorize(&server, &[2; 32], VaultOperation::Unwrap, &[5; 60]).unwrap();
        let second = enrollment.authorize(&server, &[2; 32], VaultOperation::Unwrap, &[5; 60]).unwrap();
        let (first, second) = (decode_message(&first).unwrap(), decode_message(&second).unwrap());
        assert_ne!(first.request, second.request);
        assert_eq!(first.binding, second.binding);
        assert_eq!(first.kind, 2);
    }

    #[tokio::test]
    async fn request_binding_comes_from_enrollment_and_kernel_uid() {
        let (server, _client) = UnixStream::pair().unwrap();
        let uid = server.peer_cred().unwrap().uid();
        let enrollment = TrustedEnrollment::new(uid, [2; 32], [3; 32], [4; 32]).unwrap();
        let request = enrollment.authorize(&server, &[2; 32], VaultOperation::Wrap, &[5; 32]).unwrap();
        let message = decode_message(&request).unwrap();
        assert_eq!(message.kind, 1);
        assert_eq!(message.binding, binding_bytes(uid, &[2; 32], &[3; 32], &[4; 32]));
        assert_eq!(message.payload, &[5; 32]);
    }
}
