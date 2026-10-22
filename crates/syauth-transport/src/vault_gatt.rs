//! S-022 desktop GATT endpoint. TLS and biometric consent are separate layers.
use async_trait::async_trait;
use bluer::{
    Adapter, Address, Uuid,
    gatt::{
        CharacteristicWriter, WriteOp,
        local::{
            Characteristic, CharacteristicControlEvent, CharacteristicNotify, CharacteristicNotifyMethod, CharacteristicWrite,
            CharacteristicWriteMethod, ReqError, characteristic_control,
        },
    },
};
use futures::{FutureExt, StreamExt};
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicU64, Ordering},
};
use tokio::{
    sync::{Mutex, mpsc},
    task::JoinHandle,
};

/// Desktop-to-phone vault notifications; independent of PAM characteristics.
pub const VAULT_NOTIFY_UUID: Uuid = Uuid::from_u128(0xd433ae602d714a89b060b5b5e355a201);
/// Phone-to-desktop vault write requests.
pub const VAULT_WRITE_UUID: Uuid = Uuid::from_u128(0xd433ae602d714a89b060b5b5e355a202);
const PACKET_QUEUE_DEPTH: usize = 512;
const PEER_CHECK_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

/// Admission failure; no vault operation has started.
#[derive(Debug, thiserror::Error)]
pub enum VaultGattError {
    /// Another request owns this endpoint.
    #[error("vault endpoint busy")]
    Busy,
    /// The enrolled notification link is not ready.
    #[error("vault endpoint unavailable")]
    Unavailable,
}

#[async_trait]
trait LinkPolicy: Send + Sync {
    async fn allows(&self, address: Address) -> bool;
}

struct EnrolledLink {
    adapter: Adapter,
    address: Address,
}
#[async_trait]
impl LinkPolicy for EnrolledLink {
    async fn allows(&self, address: Address) -> bool {
        if address != self.address {
            return false;
        }
        let Ok(device) = self.adapter.device(address) else {
            return false;
        };
        device.is_paired().await.unwrap_or(false) && device.is_connected().await.unwrap_or(false)
    }
}

struct LinkState {
    policy: Arc<dyn LinkPolicy>,
    writer: Mutex<Option<CharacteristicWriter>>,
    active: AtomicBool,
    epoch: AtomicU64,
    packets: mpsc::Sender<(u64, Vec<u8>)>,
}

impl LinkState {
    async fn allows(&self, address: Address) -> bool {
        tokio::time::timeout(PEER_CHECK_TIMEOUT, self.policy.allows(address))
            .await
            .unwrap_or(false)
    }
    async fn invalidate(&self) {
        self.active.store(false, Ordering::SeqCst);
        self.epoch.fetch_add(1, Ordering::SeqCst);
        *self.writer.lock().await = None;
    }
    async fn ingress(&self, address: Address, bytes: Vec<u8>) -> Result<(), ReqError> {
        let epoch = self.epoch.load(Ordering::SeqCst);
        if !self.active.load(Ordering::SeqCst) || !self.allows(address).await {
            return Err(ReqError::NotAuthorized);
        }
        if !self.active.load(Ordering::SeqCst) || self.epoch.load(Ordering::SeqCst) != epoch {
            return Err(ReqError::NotAuthorized);
        }
        if self.packets.try_send((epoch, bytes)).is_err() {
            self.invalidate().await;
            return Err(ReqError::Failed);
        }
        Ok(())
    }
}

/// Root-owned enrolled-peer endpoint. Register its returned characteristics in
/// the peer's existing GATT service and retain this owner for that registration.
pub struct VaultGatt {
    state: Arc<LinkState>,
    incoming: Mutex<mpsc::Receiver<(u64, Vec<u8>)>>,
    transaction: Arc<Mutex<()>>,
    task: JoinHandle<()>,
}

impl Drop for VaultGatt {
    fn drop(&mut self) {
        self.state.active.store(false, Ordering::SeqCst);
        self.state.epoch.fetch_add(1, Ordering::SeqCst);
        self.task.abort();
    }
}

impl VaultGatt {
    /// Exclusively reserve a ready endpoint, discarding packets predating admission.
    pub async fn begin(&self) -> Result<tokio::sync::OwnedMutexGuard<()>, VaultGattError> {
        let guard = self.transaction.clone().try_lock_owned().map_err(|_| VaultGattError::Busy)?;
        if !self.state.active.load(Ordering::SeqCst)
            || self
                .state
                .writer
                .lock()
                .await
                .as_ref()
                .is_none_or(|w| w.is_closed().unwrap_or(true))
        {
            return Err(VaultGattError::Unavailable);
        }
        while self.incoming.lock().await.try_recv().is_ok() {}
        Ok(guard)
    }
    /// Construct within a Tokio runtime, using an address from root-owned enrollment.
    pub fn new(adapter: Adapter, address: Address) -> (Arc<Self>, Vec<Characteristic>) {
        Self::build(Arc::new(EnrolledLink { adapter, address }))
    }
    fn build(policy: Arc<dyn LinkPolicy>) -> (Arc<Self>, Vec<Characteristic>) {
        let (packets, incoming) = mpsc::channel(PACKET_QUEUE_DEPTH);
        let state = Arc::new(LinkState {
            policy,
            writer: Mutex::new(None),
            active: AtomicBool::new(false),
            epoch: AtomicU64::new(0),
            packets,
        });
        let (mut control, handle) = characteristic_control();
        let notify_state = state.clone();
        let task = tokio::spawn(async move {
            while let Some(event) = control.next().await {
                if let CharacteristicControlEvent::Notify(writer) = event {
                    if writer.mtu() < 61 || !notify_state.allows(writer.device_address()).await {
                        continue;
                    }
                    let mut slot = notify_state.writer.lock().await;
                    notify_state.epoch.fetch_add(1, Ordering::SeqCst);
                    *slot = Some(writer);
                    notify_state.active.store(true, Ordering::SeqCst);
                }
            }
            notify_state.invalidate().await;
        });
        let write_state = state.clone();
        let chars = vec![
            Characteristic {
                uuid: VAULT_NOTIFY_UUID,
                control_handle: handle,
                notify: Some(CharacteristicNotify {
                    notify: true,
                    method: CharacteristicNotifyMethod::Io,
                    ..Default::default()
                }),
                ..Default::default()
            },
            Characteristic {
                uuid: VAULT_WRITE_UUID,
                write: Some(CharacteristicWrite {
                    write: true,
                    encrypt_authenticated_write: true,
                    method: CharacteristicWriteMethod::Fun(Box::new(move |bytes, req| {
                        let state = write_state.clone();
                        async move {
                            validate_write(
                                req.offset,
                                req.prepare_authorize,
                                req.op_type == WriteOp::Request,
                                req.mtu,
                                bytes.len(),
                            )?;
                            state.ingress(req.device_address, bytes).await
                        }
                        .boxed()
                    })),
                    ..Default::default()
                }),
                ..Default::default()
            },
        ];
        (
            Arc::new(Self {
                state,
                incoming: Mutex::new(incoming),
                transaction: Arc::new(Mutex::new(())),
                task,
            }),
            chars,
        )
    }
}

fn validate_write(offset: u16, prepare: bool, request: bool, mtu: u16, size: usize) -> Result<(), ReqError> {
    if offset != 0 {
        return Err(ReqError::InvalidOffset);
    }
    if prepare || !request {
        return Err(ReqError::NotSupported);
    }
    if mtu < 64 || !(22..=usize::from(mtu - 3).min(512)).contains(&size) {
        return Err(ReqError::InvalidValueLength);
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    // Journey: specs/journeys/JOURNEY-S-022-persistent-vault.md
    struct DelayedLink {
        entered: tokio::sync::Notify,
        release: tokio::sync::Notify,
    }
    #[async_trait]
    impl LinkPolicy for DelayedLink {
        async fn allows(&self, _: Address) -> bool {
            self.entered.notify_one();
            self.release.notified().await;
            true
        }
    }
    #[tokio::test]
    async fn disconnect_during_peer_check_rejects_packet() {
        let policy = Arc::new(DelayedLink {
            entered: tokio::sync::Notify::new(),
            release: tokio::sync::Notify::new(),
        });
        let (endpoint, _chars) = VaultGatt::build(policy.clone());
        endpoint.state.active.store(true, Ordering::SeqCst);
        let state = endpoint.state.clone();
        let ingress = tokio::spawn(async move { state.ingress(Address::default(), vec![1; 22]).await });
        policy.entered.notified().await;
        endpoint.state.invalidate().await;
        policy.release.notify_one();
        assert_eq!(ingress.await.unwrap(), Err(ReqError::NotAuthorized));
    }
    #[test]
    fn write_metadata_rejects_partial_unacknowledged_and_oversized_values() {
        assert!(validate_write(0, false, true, 64, 61).is_ok());
        for (offset, prepare, request, mtu, size) in [
            (1, false, true, 64, 23),
            (0, true, true, 64, 23),
            (0, false, false, 64, 23),
            (0, false, true, 23, 20),
            (0, false, true, 64, 62),
            (0, false, true, 517, 513),
            (0, false, true, 64, 21),
        ] {
            assert!(validate_write(offset, prepare, request, mtu, size).is_err());
        }
    }

    struct DenyLink;
    struct AllowLink;
    #[tokio::test]
    async fn dropping_owner_rejects_surviving_callback() {
        let (endpoint, _chars) = VaultGatt::build(Arc::new(AllowLink));
        let state = endpoint.state.clone();
        state.active.store(true, Ordering::SeqCst);
        drop(endpoint);
        assert_eq!(state.ingress(Address::default(), vec![1; 22]).await, Err(ReqError::NotAuthorized));
    }
    #[async_trait]
    impl LinkPolicy for AllowLink {
        async fn allows(&self, _: Address) -> bool {
            true
        }
    }
    #[tokio::test]
    async fn packet_queue_exhaustion_invalidates_link() {
        let (endpoint, _chars) = VaultGatt::build(Arc::new(AllowLink));
        endpoint.state.active.store(true, Ordering::SeqCst);
        for _ in 0..PACKET_QUEUE_DEPTH {
            assert!(endpoint.state.ingress(Address::default(), vec![1; 22]).await.is_ok());
        }
        assert_eq!(endpoint.state.ingress(Address::default(), vec![1; 22]).await, Err(ReqError::Failed));
        assert!(!endpoint.state.active.load(Ordering::SeqCst));
        assert_eq!(
            endpoint.state.ingress(Address::default(), vec![1; 22]).await,
            Err(ReqError::NotAuthorized)
        );
    }
    #[tokio::test]
    async fn stalled_peer_check_is_bounded() {
        let policy = Arc::new(DelayedLink {
            entered: tokio::sync::Notify::new(),
            release: tokio::sync::Notify::new(),
        });
        let (endpoint, _chars) = VaultGatt::build(policy);
        endpoint.state.active.store(true, Ordering::SeqCst);
        let outcome = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            endpoint.state.ingress(Address::default(), vec![1; 22]),
        )
        .await;
        assert_eq!(outcome.unwrap(), Err(ReqError::NotAuthorized));
    }
    #[async_trait::async_trait]
    impl LinkPolicy for DenyLink {
        async fn allows(&self, _: bluer::Address) -> bool {
            false
        }
    }

    #[tokio::test]
    async fn characteristics_require_acknowledged_encrypted_writes() {
        let (_endpoint, chars) = VaultGatt::build(std::sync::Arc::new(DenyLink));
        assert_eq!(chars.len(), 2);
        assert_eq!(chars[0].uuid, VAULT_NOTIFY_UUID);
        assert!(chars[0].notify.as_ref().unwrap().notify);
        assert_eq!(chars[1].uuid, VAULT_WRITE_UUID);
        let write = chars[1].write.as_ref().unwrap();
        assert!(write.write && write.encrypt_authenticated_write);
        assert!(!write.write_without_response && !write.reliable_write);
    }

    #[tokio::test]
    async fn unavailable_or_busy_endpoint_cannot_begin_transaction() {
        let (endpoint, _chars) = VaultGatt::build(Arc::new(DenyLink));
        assert!(matches!(endpoint.begin().await, Err(VaultGattError::Unavailable)));
        let _guard = endpoint.transaction.lock().await;
        assert!(matches!(endpoint.begin().await, Err(VaultGattError::Busy)));
    }
}
