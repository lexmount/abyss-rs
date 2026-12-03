//! Collects ordered live events until a size, count, time or stream boundary.

use std::time::Duration;

use abyss_sdk::plugin::{AgentEvent, BrokerPluginError};
use futures_util::{Stream, StreamExt as _};
use tokio::time::{Instant, sleep_until};

use super::{EventUploader, IngestEventsRequest, IngestUsageEvent};
use crate::{BatchConfig, DeliveryPluginError};

pub(super) struct PendingBatch {
    request: IngestEventsRequest,
    body_bytes: usize,
    deadline: Option<Instant>,
}

impl PendingBatch {
    // The HTTP client serializes this same envelope as compact JSON.
    pub(super) const fn empty() -> Self {
        Self {
            request: IngestEventsRequest {
                events: Vec::new(),
                diagnostic_captures: Vec::new(),
            },
            body_bytes: br#"{"events":[],"diagnostic_captures":[]}"#.len(),
            deadline: None,
        }
    }

    fn appended_bytes(&self, event_bytes: usize) -> usize {
        self.body_bytes
            .saturating_add(usize::from(!self.request.events.is_empty()))
            .saturating_add(event_bytes)
    }

    pub(super) async fn flush(
        &mut self,
        uploader: &EventUploader,
    ) -> Result<(), DeliveryPluginError> {
        if self.request.events.is_empty() {
            return Ok(());
        }
        // A control request can fail or be cancelled while this await is pending.
        // Keep ownership until the destination or spool has accepted the request.
        uploader.deliver_request(&self.request).await?;
        *self = Self::empty();
        Ok(())
    }

    /// The SDK stream is best effort. If neither destination nor spool accepts
    /// a live batch, report its loss and keep draining the next one. Holding a
    /// failed batch here could also prevent managed authentication from changing.
    async fn flush_live(&mut self, uploader: &EventUploader) {
        if self.flush(uploader).await.is_err() {
            eprintln!(
                "Default event delivery lost a batch of {} events: destination and local persistence unavailable",
                self.request.events.len()
            );
            *self = Self::empty();
        }
    }

    async fn append(
        &mut self,
        uploader: &EventUploader,
        limits: &BatchConfig,
        event: IngestUsageEvent,
        received: Instant,
    ) -> Result<(), DeliveryPluginError> {
        let event_bytes = serde_json::to_vec(&event)
            .map_err(|error| DeliveryPluginError::Translate(error.to_string()))?
            .len();
        if self.appended_bytes(event_bytes) > limits.max_bytes.get() {
            self.flush_live(uploader).await;
        }
        self.deadline.get_or_insert_with(|| {
            received
                .checked_add(Duration::from_millis(limits.max_wait_ms.get().into()))
                .expect("a u32 millisecond interval fits the monotonic clock")
        });
        self.body_bytes = self.appended_bytes(event_bytes);
        self.request.events.push(event);
        if self.request.events.len() >= limits.max_events.get()
            || self.body_bytes >= limits.max_bytes.get()
        {
            self.flush_live(uploader).await;
        }
        Ok(())
    }
}

impl EventUploader {
    /// Drains one broker connection, flushing its tail even on a stream error.
    ///
    /// # Errors
    ///
    /// Returns a stream error, a serialization error, or a failure to flush the
    /// final batch on shutdown. Live delivery failures are reported per batch.
    #[expect(
        clippy::integer_division_remainder_used,
        reason = "tokio::select! uses remainder in its generated polling code"
    )]
    pub async fn deliver_stream<S>(
        &self,
        events: &mut S,
        limits: &BatchConfig,
    ) -> Result<(), DeliveryPluginError>
    where
        S: Stream<Item = Result<AgentEvent, BrokerPluginError>> + Unpin,
    {
        let mut next_flush = None;
        let result = loop {
            let next = if let Some(deadline) = next_flush {
                tokio::select! {
                    biased;
                    () = sleep_until(deadline) => {
                        self.delivery_lock.lock().await.flush_live(self).await;
                        next_flush = None;
                        continue;
                    }
                    item = events.next() => item,
                }
            } else {
                events.next().await
            };
            let event = match next {
                Some(Ok(event)) => event,
                Some(Err(error)) => break Err(error.into()),
                None => break Ok(()),
            };
            if limits.max_events.get() == 1 {
                if self.deliver(event).await.is_err() {
                    eprintln!(
                        "Default event delivery lost an event: translation, destination or local persistence unavailable"
                    );
                }
                continue;
            }
            let received = Instant::now();
            let Ok(event) = IngestUsageEvent::try_from(event) else {
                eprintln!("Default event delivery skipped an unrepresentable event");
                continue;
            };
            let mut batch = self.delivery_lock.lock().await;
            batch.append(self, limits, event, received).await?;
            next_flush = batch.deadline;
        };
        // An empty stream can close immediately, even if startup replay is still running.
        if next_flush.is_some() {
            self.delivery_lock.lock().await.flush(self).await?;
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::{
        BatchConfig, EventUploader, IngestEventsRequest, IngestUsageEvent, Instant, PendingBatch,
    };
    use crate::{AuthenticationConfig, DeliveryAuthenticationManager, DeliveryPluginConfig};
    use abyss_sdk::plugin::AgentEvent;
    use std::{num::NonZeroUsize, sync::Arc};

    fn fixture() -> IngestUsageEvent {
        let wire =
            include_str!("../../../../specs/broker-plugin-protocol/v1/fixtures/agent-event.json");
        IngestUsageEvent::try_from(serde_json::from_str::<AgentEvent>(wire).unwrap()).unwrap()
    }

    #[test]
    fn byte_count_matches_compact_wire_body() {
        let mut batch = PendingBatch::empty();
        for _ in 0..3_u8 {
            let event = fixture();
            batch.body_bytes = batch.appended_bytes(serde_json::to_vec(&event).unwrap().len());
            batch.request.events.push(event);
            let request = IngestEventsRequest {
                events: batch.request.events.clone(),
                diagnostic_captures: vec![],
            };
            assert_eq!(
                batch.body_bytes,
                serde_json::to_vec(&request).unwrap().len()
            );
        }
    }

    #[tokio::test]
    async fn byte_limit_splits_before_overflow_and_sends_oversize_alone() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = DeliveryPluginConfig {
            authentication: AuthenticationConfig::ManagedBearer,
            ..DeliveryPluginConfig::default()
        };
        config.delivery.spool_path = Some(dir.path().join("spool.jsonl"));
        let auth = DeliveryAuthenticationManager::load(&config).await.unwrap();
        let uploader = EventUploader::new(&config, Arc::new(auth)).unwrap();
        let event = fixture();
        let size = serde_json::to_vec(&event).unwrap().len();
        let limit = PendingBatch::empty()
            .body_bytes
            .saturating_add(size.saturating_mul(2))
            .saturating_add(1);
        let limits = BatchConfig {
            max_bytes: NonZeroUsize::new(limit).unwrap(),
            max_events: NonZeroUsize::new(10).unwrap(),
            ..BatchConfig::default()
        };
        let mut pending = PendingBatch::empty();
        let now = Instant::now();
        pending
            .append(&uploader, &limits, event.clone(), now)
            .await
            .unwrap();
        assert!(
            pending.deadline.is_some(),
            "the first event starts the timer"
        );
        pending
            .append(&uploader, &limits, event.clone(), now)
            .await
            .unwrap();
        assert!(
            pending.deadline.is_none(),
            "exactly filling the byte limit flushes immediately"
        );
        pending
            .append(&uploader, &limits, event.clone(), now)
            .await
            .unwrap();
        let mut oversized = event;
        oversized.event_id = "x".repeat(limit);
        pending
            .append(&uploader, &limits, oversized, now)
            .await
            .unwrap();
        assert!(
            pending.request.events.is_empty(),
            "an oversized singleton is delivered immediately"
        );
        let spool = tokio::fs::read_to_string(config.spool_path())
            .await
            .unwrap();
        let counts = spool
            .lines()
            .map(|line| {
                serde_json::from_str::<super::super::SpoolRecord>(line)
                    .unwrap()
                    .request
                    .events
                    .len()
            })
            .collect::<Vec<_>>();
        assert_eq!(counts, [2, 1, 1]);
    }

    #[tokio::test]
    async fn failed_live_delivery_keeps_the_stream_available_for_the_next_batch() {
        let mut config = DeliveryPluginConfig {
            authentication: AuthenticationConfig::ManagedBearer,
            ..DeliveryPluginConfig::default()
        };
        config.delivery.spool_enabled = false;
        let auth = DeliveryAuthenticationManager::load(&config).await.unwrap();
        let uploader = EventUploader::new(&config, Arc::new(auth)).unwrap();
        let limits = BatchConfig {
            max_events: NonZeroUsize::new(2).unwrap(),
            ..BatchConfig::default()
        };
        let mut batch = PendingBatch::empty();
        for _ in 0..2_u8 {
            batch
                .append(&uploader, &limits, fixture(), Instant::now())
                .await
                .unwrap();
        }
        assert!(batch.request.events.is_empty());
        assert!(batch.deadline.is_none());
        batch
            .append(&uploader, &limits, fixture(), Instant::now())
            .await
            .unwrap();
        assert_eq!(batch.request.events.len(), 1);
    }

    #[tokio::test]
    async fn credential_change_can_retry_a_failed_tail_flush() {
        let directory = tempfile::tempdir().unwrap();
        let mut config = DeliveryPluginConfig {
            authentication: AuthenticationConfig::ManagedBearer,
            ..DeliveryPluginConfig::default()
        };
        let spool = directory.path().join("spool.jsonl");
        tokio::fs::create_dir(&spool).await.unwrap();
        config.delivery.spool_path = Some(spool.clone());
        let auth = DeliveryAuthenticationManager::load(&config).await.unwrap();
        let uploader = EventUploader::new(&config, Arc::new(auth)).unwrap();
        let limits = BatchConfig {
            max_events: NonZeroUsize::new(3).unwrap(),
            ..BatchConfig::default()
        };
        uploader
            .delivery_lock
            .lock()
            .await
            .append(&uploader, &limits, fixture(), Instant::now())
            .await
            .unwrap();
        assert!(
            uploader.clear_managed_bearer().await.is_err(),
            "unwritable spool must surface the delivery error"
        );
        tokio::fs::remove_dir(&spool).await.unwrap();
        uploader.clear_managed_bearer().await.unwrap();
        let record: super::super::SpoolRecord =
            serde_json::from_slice(&tokio::fs::read(&spool).await.unwrap()).unwrap();
        assert_eq!(record.request.events.len(), 1);
        assert_eq!(record.request.events[0].event_id, "evt-123");
    }

    #[test]
    fn zero_limits_are_rejected_and_old_configs_use_immediate_delivery() {
        for field in ["max_events", "max_bytes", "max_wait_ms"] {
            assert!(
                serde_json::from_value::<BatchConfig>(serde_json::json!({field: 0_u32})).is_err(),
                "{field} must be positive"
            );
        }
        assert_eq!(BatchConfig::default().max_events.get(), 1);
    }
}
