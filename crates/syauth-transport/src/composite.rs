//! Dual-transport [`Peripheral`] combining Wi-Fi and Bluetooth LE.
//!
//! Prefers Wi-Fi when the bonded peer has an active authenticated TCP session,
//! and falls back seamlessly to Bluetooth LE whenever Wi-Fi is unavailable.
//! Both transports can also run independently (Wi-Fi-only or BLE-only).

use std::{collections::HashSet, sync::Arc, time::Duration};

use async_trait::async_trait;
use bluer::Uuid;

use crate::{
    peripheral::{BondKey, Peripheral, PeripheralError},
    wifi::WifiPeripheral,
};

/// Composite peripheral that dispatches challenges over Wi-Fi (preferred when
/// connected) with automatic Bluetooth LE fallback, and accepts responses from
/// whichever transport delivers first.
pub struct CompositePeripheral {
    ble: Option<Arc<dyn Peripheral + Send + Sync>>,
    wifi: Option<Arc<WifiPeripheral>>,
}

impl CompositePeripheral {
    /// Construct a composite peripheral from optional BLE and Wi-Fi backends.
    pub fn new(ble: Option<Arc<dyn Peripheral + Send + Sync>>, wifi: Option<Arc<WifiPeripheral>>) -> Arc<Self> {
        Arc::new(Self { ble, wifi })
    }
}

#[async_trait]
impl Peripheral for CompositePeripheral {
    async fn add_peer(&self, peer_id: &str, bond_key: &BondKey) -> Result<(), PeripheralError> {
        if let Some(ble) = &self.ble {
            ble.add_peer(peer_id, bond_key).await?;
        }
        if let Some(wifi) = &self.wifi {
            if let Err(err) = wifi.add_peer(peer_id, bond_key).await {
                if let Some(ble) = &self.ble {
                    let _ = ble.remove_peer(peer_id).await;
                }
                return Err(err);
            }
        }
        Ok(())
    }

    async fn remove_peer(&self, peer_id: &str) -> Result<(), PeripheralError> {
        let mut last_err = None;
        if let Some(ble) = &self.ble {
            if let Err(err) = ble.remove_peer(peer_id).await {
                last_err = Some(err);
            }
        }
        if let Some(wifi) = &self.wifi {
            if let Err(err) = wifi.remove_peer(peer_id).await {
                last_err = Some(err);
            }
        }
        match last_err {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }

    async fn set_session_uuids(&self, uuids: HashSet<Uuid>) -> Result<(), PeripheralError> {
        if let Some(ble) = &self.ble {
            ble.set_session_uuids(uuids).await?;
        }
        Ok(())
    }

    async fn notify_challenge(&self, peer_id: &str, frame: &[u8]) -> Result<(), PeripheralError> {
        let mut wifi_err = None;
        if let Some(wifi) = &self.wifi {
            if wifi.is_peer_connected(peer_id).await {
                match wifi.notify_challenge(peer_id, frame).await {
                    Ok(()) => {
                        tracing::debug!(peer_id, "challenge dispatched over wifi");
                        return Ok(());
                    }
                    Err(err) => {
                        tracing::warn!(peer_id, error = %err, "wifi notify_challenge failed; falling back to BLE");
                        wifi_err = Some(err);
                    }
                }
            }
        }
        if let Some(ble) = &self.ble {
            return ble.notify_challenge(peer_id, frame).await;
        }
        Err(wifi_err.unwrap_or_else(|| PeripheralError::Backend {
            reason: format!("no connected transport for peer {peer_id}"),
        }))
    }

    async fn retry_challenge(&self, peer_id: &str, frame: &[u8]) -> Result<(), PeripheralError> {
        let mut wifi_err = None;
        if let Some(wifi) = &self.wifi {
            if wifi.is_peer_connected(peer_id).await {
                match wifi.retry_challenge(peer_id, frame).await {
                    Ok(()) => {
                        tracing::debug!(peer_id, "challenge retry dispatched over wifi");
                        return Ok(());
                    }
                    Err(err) => {
                        tracing::warn!(peer_id, error = %err, "wifi retry_challenge failed; falling back to BLE");
                        wifi_err = Some(err);
                    }
                }
            }
        }
        if let Some(ble) = &self.ble {
            return ble.retry_challenge(peer_id, frame).await;
        }
        Err(wifi_err.unwrap_or_else(|| PeripheralError::Backend {
            reason: format!("no connected transport for peer {peer_id}"),
        }))
    }

    async fn wait_for_response(&self, peer_id: &str, deadline: Duration) -> Result<Vec<u8>, PeripheralError> {
        match (&self.wifi, &self.ble) {
            (Some(wifi), Some(ble)) => {
                let wifi_fut = wifi.wait_for_response(peer_id, deadline);
                let ble_fut = ble.wait_for_response(peer_id, deadline);
                tokio::pin!(wifi_fut);
                tokio::pin!(ble_fut);
                tokio::select! {
                    res = &mut wifi_fut => match res {
                        Ok(bytes) => Ok(bytes),
                        Err(_) => ble_fut.await,
                    },
                    res = &mut ble_fut => match res {
                        Ok(bytes) => Ok(bytes),
                        Err(_) => wifi_fut.await,
                    },
                }
            }
            (Some(wifi), None) => wifi.wait_for_response(peer_id, deadline).await,
            (None, Some(ble)) => ble.wait_for_response(peer_id, deadline).await,
            (None, None) => Err(PeripheralError::Backend {
                reason: "no peripheral transport configured".to_owned(),
            }),
        }
    }
}
