//! S-022 desktop GATT endpoint. TLS and biometric consent are separate layers.
mod exchange;
#[cfg(feature = "test-fake")]
pub mod testkit;
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicU64, Ordering},
};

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
const TRANSACTION_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);
const LINK_POLL_INTERVAL: std::time::Duration = std::time::Duration::from_millis(100);

/// Admission or transaction failure; never an authorization result.
#[derive(Debug, thiserror::Error)]
pub enum VaultGattError {
    /// The originating local request was cancelled.
    #[error("vault exchange cancelled")]
    Cancelled,
    /// TLS, framing, randomness or application binding validation failed.
    #[error("vault exchange rejected")]
    Protocol,
    /// Packet does not fit the negotiated BLE value size.
    #[error("invalid vault packet size")]
    InvalidPacket,
    /// The nonrenewable transaction budget elapsed.
    #[error("vault transaction timed out")]
    Timeout,
    /// Another request owns this endpoint.
    #[error("vault endpoint busy")]
    Busy,
    /// The enrolled notification link is not ready.
    #[error("vault endpoint unavailable")]
    Unavailable,
}

struct Lease {
    epoch: u64,
    deadline: tokio::time::Instant,
}
impl Lease {
    fn check(&self, active: bool, epoch: u64, now: tokio::time::Instant) -> Result<(), VaultGattError> {
        if now >= self.deadline {
            return Err(VaultGattError::Timeout);
        }
        if !active || epoch != self.epoch {
            return Err(VaultGattError::Unavailable);
        }
        Ok(())
    }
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
    writer: Mutex<Option<Box<dyn NotifySink>>>,
    active: AtomicBool,
    retired: AtomicBool,
    epoch: AtomicU64,
    packets: mpsc::Sender<(u64, Vec<u8>)>,
}

#[async_trait]
trait NotifySink: Send + Sync {
    fn address(&self) -> Address;
    fn limit(&self) -> usize;
    fn closed(&self) -> bool;
    async fn send(&self, packet: &[u8]) -> std::io::Result<()>;
}
#[async_trait]
impl NotifySink for CharacteristicWriter {
    fn address(&self) -> Address {
        self.device_address()
    }
    fn limit(&self) -> usize {
        self.mtu().min(512)
    }
    fn closed(&self) -> bool {
        self.is_closed().unwrap_or(true)
    }
    async fn send(&self, packet: &[u8]) -> std::io::Result<()> {
        CharacteristicWriter::send(self, packet).await
    }
}

impl LinkState {
    async fn allows(&self, address: Address) -> bool {
        !self.retired.load(Ordering::SeqCst)
            && tokio::time::timeout(PEER_CHECK_TIMEOUT, self.policy.allows(address))
                .await
                .unwrap_or(false)
            && !self.retired.load(Ordering::SeqCst)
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
        if self.retired.load(Ordering::SeqCst) || !self.active.load(Ordering::SeqCst) || self.epoch.load(Ordering::SeqCst) != epoch {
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

/// Exclusive connection-bound reservation; TLS must authenticate every exchange.
pub struct VaultTransaction {
    value_limit: usize,
    failed: bool,
    endpoint: Arc<VaultGatt>,
    lease: Lease,
    _guard: tokio::sync::OwnedMutexGuard<()>,
}
impl VaultTransaction {
    /// Maximum BLE attribute size for this reserved connection.
    pub fn value_limit(&self) -> usize {
        self.value_limit
    }
    /// Receive one BLE value without joining packet boundaries.
    pub async fn receive(&mut self) -> Result<Vec<u8>, VaultGattError> {
        self.check()?;
        self.failed = true;
        let result = tokio::time::timeout_at(self.lease.deadline, self.receive_packet())
            .await
            .unwrap_or(Err(VaultGattError::Timeout));
        self.failed = result.is_err();
        result
    }
    async fn receive_packet(&self) -> Result<Vec<u8>, VaultGattError> {
        let mut incoming = self.endpoint.incoming.lock().await;
        let packet = loop {
            self.check_lease()?;
            if self.endpoint.state.writer.lock().await.as_ref().is_none_or(|w| w.closed()) {
                return Err(VaultGattError::Unavailable);
            }
            tokio::select! {
                packet = incoming.recv() => break packet.ok_or(VaultGattError::Unavailable)?,
                () = tokio::time::sleep(LINK_POLL_INTERVAL) => {}
            }
        };
        self.check_lease()?;
        if packet.0 != self.lease.epoch {
            return Err(VaultGattError::Unavailable);
        }
        Ok(packet.1)
    }
    /// Send one complete BLE value within this transaction's deadline.
    pub async fn send(&mut self, packet: &[u8]) -> Result<(), VaultGattError> {
        self.check()?;
        self.failed = true;
        let result = tokio::time::timeout_at(self.lease.deadline, self.send_packet(packet))
            .await
            .unwrap_or(Err(VaultGattError::Timeout));
        self.failed = result.is_err();
        result
    }
    async fn send_packet(&self, packet: &[u8]) -> Result<(), VaultGattError> {
        self.check_lease()?;
        let slot = self.endpoint.state.writer.lock().await;
        let writer = slot.as_ref().filter(|w| !w.closed()).ok_or(VaultGattError::Unavailable)?;
        if !(22..=writer.limit()).contains(&packet.len()) {
            return Err(VaultGattError::InvalidPacket);
        }
        if !self.endpoint.state.allows(writer.address()).await {
            return Err(VaultGattError::Unavailable);
        }
        self.check_lease()?;
        tokio::time::timeout_at(self.lease.deadline, writer.send(packet))
            .await
            .map_err(|_| VaultGattError::Timeout)?
            .map_err(|_| VaultGattError::Unavailable)?;
        self.check_lease()
    }
    /// Reject expiry and replacement/disconnection of the reserved link.
    pub fn check(&self) -> Result<(), VaultGattError> {
        if self.failed {
            return Err(VaultGattError::Unavailable);
        }
        self.check_lease()
    }
    fn check_lease(&self) -> Result<(), VaultGattError> {
        self.lease.check(
            self.endpoint.state.active.load(Ordering::SeqCst) && !self.endpoint.state.retired.load(Ordering::SeqCst),
            self.endpoint.state.epoch.load(Ordering::SeqCst),
            tokio::time::Instant::now(),
        )
    }
}

impl Drop for VaultGatt {
    fn drop(&mut self) {
        self.retire();
    }
}

impl VaultGatt {
    /// Retire this registration and invalidate outstanding transactions.
    pub fn retire(&self) {
        self.state.retired.store(true, Ordering::SeqCst);
        self.state.active.store(false, Ordering::SeqCst);
        self.task.abort();
    }
    /// Exclusively reserve a ready endpoint, discarding packets predating admission.
    pub async fn begin(self: &Arc<Self>) -> Result<VaultTransaction, VaultGattError> {
        let guard = self.transaction.clone().try_lock_owned().map_err(|_| VaultGattError::Busy)?;
        let lease = Lease {
            epoch: self.state.epoch.load(Ordering::SeqCst),
            deadline: tokio::time::Instant::now() + TRANSACTION_TIMEOUT,
        };
        let value_limit = self
            .state
            .writer
            .lock()
            .await
            .as_ref()
            .filter(|w| !w.closed())
            .map(|w| w.limit())
            .ok_or(VaultGattError::Unavailable)?;
        let mut incoming = self.incoming.lock().await;
        for _ in 0..PACKET_QUEUE_DEPTH {
            if incoming.try_recv().is_err() {
                break;
            }
        }
        drop(incoming);
        let transaction = VaultTransaction {
            value_limit,
            failed: false,
            endpoint: self.clone(),
            lease,
            _guard: guard,
        };
        transaction.check()?;
        Ok(transaction)
    }
    /// Construct within a Tokio runtime, using an address from root-owned enrollment.
    pub fn new(adapter: Adapter, address: Address) -> (Arc<Self>, Vec<Characteristic>) {
        Self::build(Arc::new(EnrolledLink { adapter, address }))
    }
    /// Construct an external-transport vault endpoint (e.g. Wi-Fi) that uses
    /// the same mutual-TLS transaction engine without a BlueZ GATT characteristic.
    ///
    /// The caller must authenticate the peer before calling
    /// [`ExternalVaultHandle::attach`] or [`ExternalVaultHandle::ingress`].
    pub fn new_external() -> (Arc<Self>, ExternalVaultHandle) {
        let (packets, incoming) = mpsc::channel(PACKET_QUEUE_DEPTH);
        let state = Arc::new(LinkState {
            policy: Arc::new(ExternalLinkPolicy),
            writer: Mutex::new(None),
            active: AtomicBool::new(false),
            retired: AtomicBool::new(false),
            epoch: AtomicU64::new(0),
            packets,
        });
        let task = tokio::spawn(std::future::pending());
        let endpoint = Arc::new(Self {
            state: state.clone(),
            incoming: Mutex::new(incoming),
            transaction: Arc::new(Mutex::new(())),
            task,
        });
        (endpoint, ExternalVaultHandle { state })
    }
    fn build(policy: Arc<dyn LinkPolicy>) -> (Arc<Self>, Vec<Characteristic>) {
        let (packets, incoming) = mpsc::channel(PACKET_QUEUE_DEPTH);
        let state = Arc::new(LinkState {
            policy,
            writer: Mutex::new(None),
            active: AtomicBool::new(false),
            retired: AtomicBool::new(false),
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
                    *slot = Some(Box::new(writer));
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
                                supported_write_type(req.op_type),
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

fn supported_write_type(op: WriteOp) -> bool {
    // BlueZ 5.87 append_options omits "type"; bluer maps absence to Command.
    // This metadata cannot prove the ATT opcode. Keep write-with-response flags,
    // bounded frames, bonded-peer checks and mutual TLS as independent gates.
    op != WriteOp::Reliable
}

fn validate_write(offset: u16, prepare: bool, request: bool, mtu: u16, size: usize) -> Result<(), ReqError> {
    if offset != 0 {
        return Err(ReqError::InvalidOffset);
    }
    if prepare || !request {
        tracing::warn!(prepare, request, "vault write operation rejected");
        return Err(ReqError::NotSupported);
    }
    if mtu < 64 || !(22..=usize::from(mtu - 3).min(512)).contains(&size) {
        return Err(ReqError::InvalidValueLength);
    }
    Ok(())
}
struct ExternalLinkPolicy;

#[async_trait]
impl LinkPolicy for ExternalLinkPolicy {
    async fn allows(&self, _address: Address) -> bool {
        true
    }
}

struct ExternalNotifySink {
    tx: mpsc::Sender<Vec<u8>>,
    limit: usize,
}

#[async_trait]
impl NotifySink for ExternalNotifySink {
    fn address(&self) -> Address {
        Address::default()
    }
    fn limit(&self) -> usize {
        self.limit
    }
    fn closed(&self) -> bool {
        self.tx.is_closed()
    }
    async fn send(&self, packet: &[u8]) -> std::io::Result<()> {
        self.tx
            .send(packet.to_vec())
            .await
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::BrokenPipe, "external vault sink closed"))
    }
}

/// Control handle for feeding an external authenticated transport (such as Wi-Fi)
/// into a [`VaultGatt`] endpoint.
#[derive(Clone)]
pub struct ExternalVaultHandle {
    state: Arc<LinkState>,
}

impl ExternalVaultHandle {
    /// Attach an active outbound packet channel for the authenticated peer.
    ///
    /// Returns the new connection epoch; pass it to [`Self::detach_epoch`] when
    /// that specific connection closes so a stale disconnect never tears down a
    /// newer connection.
    pub async fn attach(&self, tx: mpsc::Sender<Vec<u8>>, limit: usize) -> u64 {
        let clamped = limit.clamp(61, 512);
        let mut slot = self.state.writer.lock().await;
        let epoch = self.state.epoch.fetch_add(1, Ordering::SeqCst) + 1;
        *slot = Some(Box::new(ExternalNotifySink { tx, limit: clamped }));
        if !self.state.retired.load(Ordering::SeqCst) {
            self.state.active.store(true, Ordering::SeqCst);
        }
        epoch
    }

    /// Detach only if the current epoch still matches `epoch`.
    pub async fn detach_epoch(&self, epoch: u64) {
        let mut slot = self.state.writer.lock().await;
        if self.state.epoch.load(Ordering::SeqCst) == epoch {
            self.state.active.store(false, Ordering::SeqCst);
            self.state.epoch.fetch_add(1, Ordering::SeqCst);
            *slot = None;
        }
    }

    /// Deliver one inbound vault packet from the authenticated peer.
    pub async fn ingress(&self, bytes: Vec<u8>) -> bool {
        if !(22..=512).contains(&bytes.len()) {
            return false;
        }
        self.state.ingress(Address::default(), bytes).await.is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    mod exchange;
    struct TestSink {
        packets: Arc<Mutex<Vec<Vec<u8>>>>,
    }
    type CapturedPackets = Arc<Mutex<Vec<Vec<u8>>>>;
    async fn ready_endpoint() -> (Arc<VaultGatt>, Vec<Characteristic>, CapturedPackets) {
        let (endpoint, chars) = VaultGatt::build(Arc::new(AllowLink));
        let packets = Arc::new(Mutex::new(Vec::new()));
        *endpoint.state.writer.lock().await = Some(Box::new(TestSink { packets: packets.clone() }));
        endpoint.state.active.store(true, Ordering::SeqCst);
        (endpoint, chars, packets)
    }
    #[tokio::test]
    async fn retirement_invalidates_an_active_transaction() {
        let (endpoint, _chars, _) = ready_endpoint().await;
        let transaction = endpoint.begin().await.unwrap();
        endpoint.retire();
        assert!(matches!(transaction.check(), Err(VaultGattError::Unavailable)));
    }
    #[tokio::test]
    async fn retirement_cannot_be_reversed_by_delayed_activation() {
        let (endpoint, _chars, _) = ready_endpoint().await;
        endpoint.retire();
        endpoint.state.active.store(true, Ordering::SeqCst);
        assert!(matches!(endpoint.begin().await, Err(VaultGattError::Unavailable)));
    }
    #[tokio::test]
    async fn retirement_rejects_ingress_after_delayed_activation() {
        let (endpoint, _chars, _) = ready_endpoint().await;
        endpoint.retire();
        endpoint.state.active.store(true, Ordering::SeqCst);
        assert_eq!(
            endpoint.state.ingress(Address::default(), vec![1; 22]).await,
            Err(ReqError::NotAuthorized)
        );
    }
    #[tokio::test]
    async fn cancelling_receive_permanently_closes_transaction() {
        let (endpoint, _chars, _) = ready_endpoint().await;
        let mut transaction = endpoint.begin().await.unwrap();
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(10), transaction.receive())
                .await
                .is_err()
        );
        assert!(transaction.send(&[1; 22]).await.is_err());
    }
    #[tokio::test]
    async fn stalled_write_obeys_deadline_and_emits_nothing() {
        let (endpoint, _chars, packets) = ready_endpoint().await;
        let captured = packets.lock().await;
        let mut transaction = endpoint.begin().await.unwrap();
        transaction.lease.deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(10);
        assert!(matches!(transaction.send(&[1; 22]).await, Err(VaultGattError::Timeout)));
        assert!(captured.is_empty());
    }
    #[tokio::test]
    async fn cancelling_stalled_write_prevents_retry() {
        let (endpoint, _chars, packets) = ready_endpoint().await;
        let captured = packets.lock().await;
        let mut transaction = endpoint.begin().await.unwrap();
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(10), transaction.send(&[1; 22]))
                .await
                .is_err()
        );
        drop(captured);
        assert!(transaction.send(&[1; 22]).await.is_err());
        assert!(packets.lock().await.is_empty());
    }
    #[tokio::test]
    async fn receive_deadline_is_terminal_and_reservation_releases_on_drop() {
        let (endpoint, _chars, _) = ready_endpoint().await;
        endpoint.state.ingress(Address::default(), vec![1; 22]).await.unwrap();
        let mut transaction = endpoint.begin().await.unwrap();
        transaction.lease.deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(10);
        assert!(matches!(transaction.receive().await, Err(VaultGattError::Timeout)));
        assert!(matches!(endpoint.begin().await, Err(VaultGattError::Busy)));
        drop(transaction);
        assert!(endpoint.begin().await.is_ok());
    }
    #[tokio::test]
    async fn idle_receive_observes_disconnect_without_waiting_for_deadline() {
        let (endpoint, _chars, _) = ready_endpoint().await;
        let mut transaction = endpoint.begin().await.unwrap();
        let receive = async { tokio::time::timeout(std::time::Duration::from_millis(500), transaction.receive()).await };
        let disconnect = async {
            tokio::task::yield_now().await;
            endpoint.state.invalidate().await;
        };
        let (result, ()) = tokio::join!(receive, disconnect);
        assert!(matches!(result.unwrap(), Err(VaultGattError::Unavailable)));
    }
    #[tokio::test]
    async fn receive_keeps_packet_boundary_and_rejects_replaced_link() {
        let (endpoint, _chars, _) = ready_endpoint().await;
        let mut transaction = endpoint.begin().await.unwrap();
        endpoint.state.ingress(Address::default(), vec![1; 61]).await.unwrap();
        assert_eq!(transaction.receive().await.unwrap(), vec![1; 61]);
        endpoint.state.epoch.fetch_add(1, Ordering::SeqCst);
        endpoint.state.ingress(Address::default(), vec![2; 61]).await.unwrap();
        assert!(matches!(transaction.receive().await, Err(VaultGattError::Unavailable)));
    }
    #[async_trait]
    impl NotifySink for TestSink {
        fn address(&self) -> Address {
            Address::default()
        }
        fn limit(&self) -> usize {
            61
        }
        fn closed(&self) -> bool {
            false
        }
        async fn send(&self, packet: &[u8]) -> std::io::Result<()> {
            self.packets.lock().await.push(packet.to_vec());
            Ok(())
        }
    }
    #[tokio::test]
    async fn transaction_sends_one_bounded_notification() {
        let (endpoint, _chars, packets) = ready_endpoint().await;
        let mut transaction = endpoint.begin().await.unwrap();
        assert_eq!(transaction.value_limit(), 61);
        transaction.send(&[1; 61]).await.unwrap();
        assert_eq!(*packets.lock().await, vec![vec![1; 61]]);
        assert!(matches!(transaction.send(&[1; 62]).await, Err(VaultGattError::InvalidPacket)));
        assert!(transaction.send(&[1; 61]).await.is_err());
        assert_eq!(packets.lock().await.len(), 1);
    }
    #[test]
    fn lease_expires_without_extending_on_activity() {
        let start = tokio::time::Instant::now();
        let lease = Lease {
            epoch: 7,
            deadline: start + std::time::Duration::from_secs(60),
        };
        assert!(lease.check(true, 7, start).is_ok());
        assert!(matches!(lease.check(true, 7, lease.deadline), Err(VaultGattError::Timeout)));
        assert!(matches!(lease.check(true, 8, start), Err(VaultGattError::Unavailable)));
        assert!(matches!(lease.check(false, 7, start), Err(VaultGattError::Unavailable)));
    }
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
    fn bluez_missing_write_type_is_not_a_reliable_write() {
        assert!(validate_write(0, false, supported_write_type(WriteOp::default()), 64, 61).is_ok());
        assert!(supported_write_type(WriteOp::Request));
        assert!(!supported_write_type(WriteOp::Reliable));
    }
    #[test]
    fn write_metadata_rejects_partial_unsupported_and_oversized_values() {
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
