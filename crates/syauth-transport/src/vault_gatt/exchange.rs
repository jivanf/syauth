//! Single-use desktop TLS exchange over the admitted BLE link.
use std::sync::Arc;

use syauth_core::{vault_ble::*, vault_channel::VaultChannel, vault_protocol::*};
use zeroize::Zeroizing;

use super::{VaultGattError, VaultTransaction};
const CANCEL_GRACE: std::time::Duration = std::time::Duration::from_millis(250);

impl VaultTransaction {
    /// Authenticate a fresh TLS session, submit one request and return its bound
    /// response payload. The configuration must pin the enrolled phone identity.
    /// Consumes the reservation even on error or cancellation; never reuses TLS.
    pub async fn exchange(
        self,
        config: Arc<rustls::ServerConfig>,
        request: Zeroizing<Vec<u8>>,
    ) -> Result<Zeroizing<Vec<u8>>, VaultGattError> {
        self.exchange_cancellable(config, request, std::future::pending()).await
    }

    /// Cancel when the supplied future completes. Cancellation wins a ready
    /// response race and the consumed transaction never returns a late payload.
    pub async fn exchange_cancellable(
        mut self,
        config: Arc<rustls::ServerConfig>,
        request: Zeroizing<Vec<u8>>,
        cancelled: impl std::future::Future<Output = ()>,
    ) -> Result<Zeroizing<Vec<u8>>, VaultGattError> {
        if !matches!(decode_message(&request).map_err(|_| VaultGattError::Protocol)?.kind, 1 | 2) {
            return Err(VaultGattError::Protocol);
        }
        let mut token = [0; 16];
        getrandom::fill(&mut token).map_err(|_| VaultGattError::Protocol)?;
        let mut stream = BleStream::new(token, self.value_limit()).map_err(|_| VaultGattError::Protocol)?;
        let server = rustls::ServerConnection::new(config).map_err(|_| VaultGattError::Protocol)?;
        let mut channel = VaultChannel::new(server.into());
        let mut opening_attempted = false;
        let result = tokio::select! {
            biased;
            () = cancelled => Err(VaultGattError::Cancelled),
            result = async {
                opening_attempted = true;
                self.send(&open_packet(&token).map_err(|_| VaultGattError::Protocol)?).await?;
                tracing::info!("vault opening sent");
                self.exchange_records(&mut channel, &mut stream, &request).await
            } => result,
        };
        channel.close();
        if result.is_err() && opening_attempted {
            if let Ok(cancel) = stream.cancel() {
                // A cancelled receive marks ordinary I/O terminal. Only this
                // cleanup frame may bypass that flag; it contains no TLS bytes.
                let deadline = self.lease.deadline.min(tokio::time::Instant::now() + CANCEL_GRACE);
                let _ = tokio::time::timeout_at(deadline, self.send_packet(&cancel)).await;
            }
        }
        result
    }

    async fn exchange_records(
        &mut self,
        channel: &mut VaultChannel,
        stream: &mut BleStream,
        request: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, VaultGattError> {
        let mut requested = false;
        loop {
            self.check()?;
            if channel.is_ready() && !requested {
                tracing::info!("vault TLS authenticated");
                channel.send(request).map_err(|_| VaultGattError::Protocol)?;
                requested = true;
            }
            let outgoing = channel.take_outgoing().map_err(|_| VaultGattError::Protocol)?;
            for packet in stream.fragment(&outgoing).map_err(|_| VaultGattError::Protocol)? {
                self.send(&packet).await?;
            }
            let packet = self.receive().await.inspect_err(|_| {
                tracing::warn!(awaiting_approval = requested, "vault receive failed");
            })?;
            let bytes = stream
                .accept(&packet)
                .map_err(|_| VaultGattError::Protocol)?
                .ok_or(VaultGattError::Protocol)?;
            if let Some(response) = channel.receive(bytes).map_err(|_| VaultGattError::Protocol)? {
                if !requested {
                    return Err(VaultGattError::Protocol);
                }
                let payload = response_payload(request, &response).map_err(|_| VaultGattError::Protocol)?;
                self.check()?;
                return Ok(Zeroizing::new(payload.to_vec()));
            }
        }
    }
}
