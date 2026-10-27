//! Adapter loss invalidates every GATT registration owned by the verifier.
use futures::{Stream, StreamExt};
/// Subscribe before registering GATT; resolve when the adapter disappears,
/// reappears, or its event stream closes. Drain work and rebuild registrations.
pub async fn monitor(name: String) -> Result<impl std::future::Future<Output = ()> + Send, bluer::Error> {
    let session = bluer::Session::new().await?;
    let events = session.events().await?;
    Ok(async move {
        let _session = session;
        wait_for_removal(events, &name).await;
    })
}
async fn wait_for_removal(events: impl Stream<Item = bluer::SessionEvent>, name: &str) {
    futures::pin_mut!(events);
    while let Some(event) = events.next().await {
        if matches!(event, bluer::SessionEvent::AdapterRemoved(adapter) | bluer::SessionEvent::AdapterAdded(adapter) if adapter == name) {
            return;
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn unrelated_events_do_not_finish() {
        let events = futures::stream::iter([
            bluer::SessionEvent::AdapterAdded("hci1".into()),
            bluer::SessionEvent::AdapterRemoved("hci1".into()),
        ])
        .chain(futures::stream::pending());
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(10), wait_for_removal(events, "hci0"))
                .await
                .is_err()
        );
    }
    #[tokio::test]
    async fn matching_adapter_removal_finishes() {
        let events = futures::stream::iter([bluer::SessionEvent::AdapterRemoved("hci0".into())]).chain(futures::stream::pending());
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(10), wait_for_removal(events, "hci0"))
                .await
                .is_ok()
        );
    }
    #[tokio::test]
    async fn closed_monitor_finishes_fail_closed() {
        wait_for_removal(futures::stream::empty(), "hci0").await;
    }
    #[tokio::test]
    async fn late_adapter_appearance_requires_fresh_registration() {
        let events = futures::stream::iter([bluer::SessionEvent::AdapterAdded("hci0".into())]).chain(futures::stream::pending());
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(10), wait_for_removal(events, "hci0"))
                .await
                .is_ok()
        );
    }
}
