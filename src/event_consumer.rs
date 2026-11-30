// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Bank8:Branch
// SPDX-License-Identifier: Apache-2.0

//! Sentin8:Bus consumer for `sentin8:sys:service:updated` - env-init.
//!
//! Mirrors `bank8-ledger/src/handlers/event_consumer.rs`: subscribe to the
//! `sys` stream family over SSE, dispatch each message to
//! [`crate::seed::seed_for_service_event`], ACK on success. A stable
//! consumer group means a message is handled once per group across replicas.

use std::time::Duration;

use futures_util::StreamExt;
use sqlx::PgPool;

/// Consumer group - must match the `consumer_group` declared in
/// `service-registration.json` so the platform's view and the bus agree.
const CONSUMER_GROUP: &str = "bank8:branch:envinit";

const RECONNECT_DELAY: Duration = Duration::from_secs(2);

/// Spawn the consumer. Never blocks boot: the router must bind first.
pub fn spawn(pool: PgPool, bus_client: sentin8::bus::client::BusClient) {
    tokio::spawn(async move {
        run(pool, bus_client).await;
    });
}

async fn run(pool: PgPool, bus_client: sentin8::bus::client::BusClient) {
    tracing::info!("branch: env-init bus consumer started (group={CONSUMER_GROUP})");
    loop {
        match bus_client.sse_consume("sys", CONSUMER_GROUP).await {
            Ok(resp) => {
                tracing::info!("branch: env-init SSE connected to 'sys'");
                sse_loop(&pool, &bus_client, resp).await;
                tracing::info!("branch: env-init SSE disconnected - reconnecting");
            }
            Err(e) => {
                tracing::warn!(error = %e, "branch: env-init SSE consume failed");
            }
        }
        tokio::time::sleep(RECONNECT_DELAY).await;
    }
}

async fn sse_loop(
    pool: &PgPool,
    bus_client: &sentin8::bus::client::BusClient,
    resp: reqwest::Response,
) {
    let mut stream = resp.bytes_stream();
    let mut buffer = String::new();
    while let Some(chunk) = stream.next().await {
        let chunk = match chunk {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!(error = %e, "branch: env-init SSE stream error");
                return;
            }
        };
        buffer.push_str(&String::from_utf8_lossy(&chunk));
        while let Some(blank) = buffer.find("\n\n") {
            let event = buffer[..blank].to_string();
            buffer.drain(..blank + 2);
            let data = event
                .lines()
                .filter_map(|l| l.strip_prefix("data:").map(|s| s.trim_start()))
                .collect::<Vec<_>>()
                .join("");
            if data.is_empty() {
                continue;
            }
            let msg: sentin8::bus::contracts::Message = match serde_json::from_str(&data) {
                Ok(m) => m,
                Err(e) => {
                    tracing::warn!(error = %e, "branch: env-init unparseable message");
                    continue;
                }
            };
            crate::seed::seed_for_service_event(pool, &msg).await;
            if let Err(e) = bus_client.ack("sys", CONSUMER_GROUP, &msg.message_id).await {
                tracing::warn!(error = %e, message_id = %msg.message_id, "branch: env-init ack failed");
            }
        }
    }
}
