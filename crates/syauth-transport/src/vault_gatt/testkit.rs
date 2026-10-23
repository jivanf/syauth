//! Radio-boundary fixture for cross-crate S-022 integration tests, not a runtime backend.
use super::*;

struct TestPolicy;
#[async_trait]
impl LinkPolicy for TestPolicy {
    async fn allows(&self, address: Address) -> bool {
        address == Address::default()
    }
}
struct TestSink(mpsc::Sender<Vec<u8>>);
#[async_trait]
impl NotifySink for TestSink {
    fn address(&self) -> Address {
        Address::default()
    }
    fn limit(&self) -> usize {
        61
    }
    fn closed(&self) -> bool {
        self.0.is_closed()
    }
    async fn send(&self, packet: &[u8]) -> std::io::Result<()> {
        self.0
            .send(packet.to_vec())
            .await
            .map_err(|_| std::io::ErrorKind::BrokenPipe.into())
    }
}

/// Simulated enrolled radio. TLS and authorization remain the actual implementations.
pub struct TestVaultRadio {
    endpoint: Arc<VaultGatt>,
    incoming: mpsc::Receiver<Vec<u8>>,
    _characteristics: Vec<Characteristic>,
}
impl TestVaultRadio {
    /// Make a ready minimum-MTU radio in the current Tokio runtime.
    pub async fn new() -> (Arc<VaultGatt>, Self) {
        let (endpoint, characteristics) = VaultGatt::build(Arc::new(TestPolicy));
        let (sender, incoming) = mpsc::channel(PACKET_QUEUE_DEPTH);
        *endpoint.state.writer.lock().await = Some(Box::new(TestSink(sender)));
        endpoint.state.active.store(true, Ordering::SeqCst);
        (
            endpoint.clone(),
            Self {
                endpoint,
                incoming,
                _characteristics: characteristics,
            },
        )
    }
    /// Read one desktop notification, preserving its packet boundary.
    pub async fn receive(&mut self) -> Option<Vec<u8>> {
        self.incoming.recv().await
    }
    /// Write one phone packet through the enrolled ingress policy.
    pub async fn send(&self, packet: Vec<u8>) -> Result<(), VaultGattError> {
        validate_write(0, false, true, 64, packet.len()).map_err(|_| VaultGattError::InvalidPacket)?;
        self.endpoint
            .state
            .ingress(Address::default(), packet)
            .await
            .map_err(|_| VaultGattError::Unavailable)
    }
    /// End the radio connection and invalidate its transaction generation.
    pub async fn disconnect(&self) {
        self.endpoint.state.invalidate().await;
    }
}
