//! Process-level coverage for broker handshake, Agent event delivery, and close.

#![cfg(unix)]

use std::{
    io::{Read as _, Write as _},
    net::TcpListener,
    os::unix::net::{UnixListener, UnixStream},
    process::Command,
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

use abyss_sdk::plugin::{
    AgentEvent, BrokerClose, BrokerCloseCode, BrokerHello,
    protocol::{BrokerMessage, PluginMessage},
};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::Value;
use tempfile::tempdir;

fn product_config(delivery_worker: &Value) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "schema_version": 1,
        "product": {"kind": "cli"},
        "delivery_worker": delivery_worker
    }))
    .expect("product config should serialize")
}

#[test]
fn real_plugin_process_delivers_a_broker_event_to_the_configured_destination() {
    let directory = tempdir().expect("temporary directory should exist");
    let socket_path = directory.path().join("plugins.sock");
    let broker = UnixListener::bind(&socket_path).expect("fake broker should bind");
    let (destination, received) = spawn_destination();
    let config_path = directory.path().join("product-config.json");
    let startup_info_path = directory.path().join("worker-startup.json");
    std::fs::write(
        &config_path,
        product_config(&serde_json::json!({
            "plugin_id": "official-delivery-blackbox",
            "broker_endpoint": socket_path,
            "delivery": {
                "endpoint": destination,
                "spool_enabled": false
            },
            "authentication": {"mode": "none"}
        })),
    )
    .expect("config should write");

    let mut child = Command::new(env!("CARGO_BIN_EXE_abyss-delivery-plugin"))
        .arg("--config")
        .arg(&config_path)
        .arg("--startup-info-file")
        .arg(&startup_info_path)
        .arg("--broker-pid")
        .arg("4242")
        .spawn()
        .expect("delivery plugin should start");
    let (mut stream, _) = broker.accept().expect("plugin should connect");
    let PluginMessage::PluginHello(hello) = read_frame(&mut stream) else {
        panic!("expected plugin hello");
    };
    assert_eq!(hello.plugin_id, "official-delivery-blackbox");
    assert_eq!(hello.protocol_version.wire_value(), 1);
    assert!(
        !startup_info_path.exists(),
        "a spawned worker must not publish readiness before BrokerHello"
    );
    write_frame(&mut stream, &BrokerMessage::BrokerHello(BrokerHello::v1()));
    let startup_info = wait_for_startup_info(&startup_info_path);
    assert_eq!(startup_info["worker_pid"], child.id());
    assert_eq!(startup_info["broker_pid"], 4_242_u32);
    send_fixture_event(&mut stream);

    let request = received
        .recv_timeout(Duration::from_secs(5))
        .expect("configured destination should receive the event");
    let payload: Value = serde_json::from_slice(&request).expect("request JSON should decode");
    assert_eq!(payload["events"][0]["event_id"], "evt-123");
    assert_eq!(payload["events"][0]["event_type"], "response");
    assert_eq!(
        payload["events"][0]["conversation"],
        serde_json::to_value(fixture_agent_event().conversation).unwrap()
    );
    assert!(
        payload["events"][0]["metadata"]
            .get("conversation")
            .is_none()
    );
    assert!(payload["events"][0].get("text").is_none());
    assert_eq!(payload["events"][0]["subagent_id"], "agent-2");
    assert_eq!(payload["events"][0]["parent_subagent_id"], "agent-1");
    assert_eq!(payload["events"][0]["turn_id"], "turn-1");
    assert!(
        payload["events"][0]["metadata"]
            .get("content_segments")
            .is_none()
    );
    assert_eq!(payload["diagnostic_captures"], serde_json::json!([]));

    close_plugin(&mut stream);
    let status = child.wait().expect("plugin process should exit");
    assert!(
        status.success(),
        "plugin should accept the deliberate broker close"
    );
    assert!(
        !startup_info_path.exists(),
        "a stopped worker should remove its own readiness record"
    );
}

#[test]
fn personal_destination_limits_only_the_selected_session_before_batching() {
    check_personal_batch("codex", "%abyss% private");
}

#[test]
fn crush_title_before_the_main_call_protects_both_sides_and_the_followup() {
    check_personal_batch(
        "crush",
        "Generate a concise title for the following content:\n\n%abyss% private\n <think>\n\n</think>",
    );
}

fn check_personal_batch(agent: &str, command: &str) {
    use abyss_sdk::plugin::{AgentEventSide, EntryRole};
    let directory = tempdir().unwrap();
    let socket = directory.path().join("broker.sock");
    let broker = UnixListener::bind(&socket).unwrap();
    let (destination, received) = spawn_destination();
    let config = directory.path().join("product.json");
    std::fs::write(directory.path().join("auth"), "Bearer test").unwrap();
    std::fs::write(
        &config,
        product_config(&serde_json::json!({
            "broker_endpoint": socket,
            "authentication": {"mode":"authorization_header_file","path":"auth"},
            "delivery": {"endpoint": destination, "allow_session_usage_only":true,
                         "batch": {"max_events": 5_usize, "max_wait_ms": 5000_u32}}
        })),
    )
    .unwrap();
    let mut worker = Command::new(env!("CARGO_BIN_EXE_abyss-delivery-plugin"))
        .env("ABYSS_HOME", directory.path())
        .arg("--config")
        .arg(config)
        .spawn()
        .unwrap();
    let (mut stream, _) = broker.accept().unwrap();
    assert!(
        matches!(read_frame(&mut stream), PluginMessage::PluginHello(_)),
        "the {agent} worker must greet the broker"
    );
    write_frame(&mut stream, &BrokerMessage::BrokerHello(BrokerHello::v1()));
    for (index, (session, role, text)) in [
        ("a", EntryRole::User, "before"),
        ("a", EntryRole::User, command),
        ("a", EntryRole::Assistant, "private assistant"),
        ("b", EntryRole::User, "explain %abyss%"),
        ("a", EntryRole::ToolResult, "private result"),
    ]
    .into_iter()
    .enumerate()
    {
        let mut event = fixture_agent_event();
        event.event_id = format!("event-{index}");
        agent.clone_into(&mut event.agent.name);
        session.clone_into(&mut event.session_id);
        event.purpose = None;
        event.subagent_id = None;
        if role != EntryRole::Assistant {
            event.side = AgentEventSide::Request;
            event.token_usage.input_tokens = 10;
            event.token_usage.cache_read_tokens = 2;
            event.token_usage.output_tokens = 0;
            event.token_usage.reasoning_tokens = 0;
        }
        let entries = &mut event.conversation.as_mut().unwrap().entries;
        entries.truncate(1);
        entries[0].role = role;
        text.clone_into(&mut entries[0].text);
        if agent == "crush" && index == 1 {
            let mut system = entries[0].clone();
            system.role = EntryRole::System;
            system.text = "Generate a short title.\n /no_think".into();
            entries.insert(0, system);
        }
        write_frame(
            &mut stream,
            &BrokerMessage::AgentEvent {
                event: event.into(),
            },
        );
    }
    close_plugin(&mut stream);
    assert!(
        worker.wait().unwrap().success(),
        "the {agent} worker must flush on close"
    );
    let request = received.recv_timeout(Duration::from_secs(3)).unwrap();
    assert_personal_batch(&request);
}

fn assert_personal_batch(request: &[u8]) {
    assert!(
        !String::from_utf8_lossy(request).contains("private"),
        "private text must never reach the destination"
    );
    let body: Value = serde_json::from_slice(request).unwrap();
    let events = body["events"].as_array().unwrap();
    assert_eq!(events.len(), 5, "all usage must be delivered");
    assert_eq!(
        events[0]["conversation"]["entries"][0]["text"], "before",
        "earlier content must remain intact"
    );
    assert_eq!(
        events[3]["conversation"]["entries"][0]["text"], "explain %abyss%",
        "an unrelated session must retain its text"
    );
    for index in [1_usize, 2, 4] {
        let event = &events[index];
        assert_eq!(
            event["event_id"],
            format!("event-{index}"),
            "preserve the event ID"
        );
        assert_eq!(event["session_id"], "a", "preserve the session ID");
        assert_eq!(
            event["token_usage"]["total_tokens"], 12_u64,
            "preserve total usage"
        );
        assert_eq!(
            event["metadata"],
            serde_json::json!({
                "omitted": ["conversation_text", "tool_content", "images"]
            }),
            "metadata must only identify omitted categories"
        );
        for key in [
            "conversation",
            "attachments",
            "turn_id",
            "response_id",
            "previous_response_id",
            "parent_subagent_id",
        ] {
            assert!(event.get(key).is_none(), "{key}");
        }
    }
    assert_eq!(
        events[1]["token_usage"]["cache_read_tokens"], 2_u64,
        "retain cache reads"
    );
    assert_eq!(
        events[2]["token_usage"]["reasoning_tokens"], 4_u64,
        "retain reasoning usage"
    );
}

#[tokio::test]
async fn zero_usage_command_protects_the_next_side_and_its_spool_replay() {
    use abyss_delivery_plugin::{
        AuthenticationConfig, DeliveryAuthenticationManager, DeliveryPluginConfig, EventUploader,
    };
    use abyss_sdk::plugin::{AgentEventSide, EntryRole};

    let directory = tempdir().unwrap();
    let (endpoint, received) = spawn_refreshing_destination();
    let path = directory.path().join("auth");
    std::fs::write(&path, "Bearer test").unwrap();
    let mut config = DeliveryPluginConfig {
        authentication: AuthenticationConfig::AuthorizationHeaderFile { path },
        ..DeliveryPluginConfig::default()
    };
    config.delivery.endpoint = endpoint;
    config.delivery.spool_path = Some(directory.path().join("retry.jsonl"));
    config.delivery.allow_session_usage_only = true;
    let authentication = DeliveryAuthenticationManager::load(&config).await.unwrap();
    let uploader = EventUploader::new(&config, authentication.into()).unwrap();
    let mut command = fixture_agent_event();
    command.side = AgentEventSide::Request;
    command.subagent_id = None;
    command.purpose = None;
    let entries = &mut command.conversation.as_mut().unwrap().entries;
    entries.truncate(1);
    entries[0].role = EntryRole::User;
    entries[0].text = "%abyss% private".into();
    command.token_usage.output_tokens = 0;
    command.token_usage.reasoning_tokens = 0;
    command.token_usage.total_tokens = 0;
    uploader.deliver(command).await.unwrap();
    assert!(received.try_recv().is_err());
    let event = fixture_agent_event();
    let usage = serde_json::to_value(&event.token_usage).unwrap();
    uploader.deliver(event).await.unwrap();
    let initial = received.recv_timeout(Duration::from_secs(3)).unwrap();
    let payload: Value = serde_json::from_slice(&initial.body).unwrap();
    let spooled: Value =
        serde_json::from_slice(&std::fs::read(config.spool_path()).unwrap()).unwrap();
    assert_eq!(spooled["request"], payload);
    assert_eq!(payload["events"][0]["token_usage"], usage);
    assert!(payload["events"][0].get("conversation").is_none());
    assert!(payload["events"][0].get("attachments").is_none());
    assert!(payload["events"][0]["metadata"].get("headers").is_none());
    assert_eq!(uploader.replay_spool().await.unwrap().replayed, 1);
    let replay = received.recv_timeout(Duration::from_secs(3)).unwrap();
    assert_eq!(replay.body, initial.body);
    assert!(!config.spool_path().exists());
}

#[test]
fn count_deadline_and_close_deliver_ordered_batches() {
    let directory = tempdir().unwrap();
    let socket = directory.path().join("broker.sock");
    let broker = UnixListener::bind(&socket).unwrap();
    let (destination, received) = spawn_batch_destination(4);
    let config = directory.path().join("product.json");
    std::fs::write(
        &config,
        product_config(&serde_json::json!({
            "broker_endpoint": socket,
            "delivery": {"endpoint": destination, "spool_enabled": false,
                         "batch": {"max_events": 3_usize, "max_wait_ms": 300_u32}}
        })),
    )
    .unwrap();
    let mut worker = Command::new(env!("CARGO_BIN_EXE_abyss-delivery-plugin"))
        .env("ABYSS_HOME", directory.path())
        .arg("--config")
        .arg(config)
        .spawn()
        .unwrap();
    let (mut stream, _) = broker.accept().unwrap();
    assert!(matches!(
        read_frame(&mut stream),
        PluginMessage::PluginHello(_)
    ));
    write_frame(&mut stream, &BrokerMessage::BrokerHello(BrokerHello::v1()));
    let send = |stream: &mut UnixStream, id: usize| {
        let mut event = fixture_agent_event();
        event.event_id = format!("test-{id}");
        write_frame(
            stream,
            &BrokerMessage::AgentEvent {
                event: event.into(),
            },
        );
    };
    let next_ids = || {
        let body = received.recv_timeout(Duration::from_secs(3)).unwrap();
        serde_json::from_slice::<Value>(&body).unwrap()["events"]
            .as_array()
            .unwrap()
            .iter()
            .map(|event| event["event_id"].as_str().unwrap().to_owned())
            .collect::<Vec<_>>()
    };
    let start = Instant::now();
    for id in 1..=7 {
        send(&mut stream, id);
    }
    assert_eq!(next_ids(), ["test-1", "test-2", "test-3"]);
    assert_eq!(next_ids(), ["test-4", "test-5", "test-6"]);
    assert_eq!(next_ids(), ["test-7"]);
    assert!(start.elapsed() >= Duration::from_millis(300));
    send(&mut stream, 8);
    close_plugin(&mut stream);
    assert!(worker.wait().unwrap().success());
    assert_eq!(next_ids(), ["test-8"]);
}

#[test]
fn sigterm_drains_a_partial_batch_after_an_in_flight_request() {
    let dir = tempdir().unwrap();
    let socket = dir.path().join("plugins.sock");
    let broker = UnixListener::bind(&socket).unwrap();
    let (destination, received) = spawn_batch_destination(2);
    let config = dir.path().join("product.json");
    std::fs::write(
        &config,
        product_config(&serde_json::json!({
            "broker_endpoint": socket, "delivery": {
                "endpoint": destination, "spool_enabled": false,
                "batch": {"max_events": 3_usize, "max_bytes": 16_usize * 1024, "max_wait_ms": 60_000_u32}
            }
        })),
    )
    .unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_abyss-delivery-plugin"))
        .env("ABYSS_HOME", dir.path())
        .arg("--config")
        .arg(config)
        .spawn()
        .unwrap();
    let (mut stream, _) = broker.accept().unwrap();
    assert!(matches!(
        read_frame(&mut stream),
        PluginMessage::PluginHello(_)
    ));
    write_frame(&mut stream, &BrokerMessage::BrokerHello(BrokerHello::v1()));
    for id in ["before-stop", "pending-at-stop"] {
        let mut event = fixture_agent_event();
        event.path = "x".repeat(10 * 1024);
        event.event_id = id.into();
        write_frame(
            &mut stream,
            &BrokerMessage::AgentEvent {
                event: event.into(),
            },
        );
    }
    let next = || {
        let request = received.recv_timeout(Duration::from_secs(5)).unwrap();
        serde_json::from_slice::<Value>(&request).unwrap()["events"][0]["event_id"].clone()
    };
    // The first POST proves the worker already read the second event: only the pair exceeds max_bytes.
    assert_eq!(next(), "before-stop");
    assert!(
        Command::new("kill")
            .args(["-TERM", &child.id().to_string()])
            .status()
            .unwrap()
            .success()
    );
    assert_eq!(next(), "pending-at-stop");
    assert!(child.wait().unwrap().success());
}

#[test]
fn startup_publishes_readiness_while_spool_replay_waits_for_the_destination() {
    let directory = tempdir().expect("temporary directory should exist");
    let socket_path = directory.path().join("plugins.sock");
    let broker = UnixListener::bind(&socket_path).expect("broker should bind");
    let destination = TcpListener::bind("127.0.0.1:0").expect("destination should bind");
    let address = destination
        .local_addr()
        .expect("destination address should read");
    let config = directory.path().join("product-config.json");
    let spool = directory.path().join("failed-events.jsonl");
    let readiness = directory.path().join("worker-startup.json");
    let pending = serde_json::json!({"events": [], "diagnostic_captures": [{"id": "pending"}]});
    let record = serde_json::json!({"request": pending, "reason": "offline"});
    std::fs::write(&spool, format!("{record}\n")).expect("backlog should write");
    std::fs::write(
        &config,
        product_config(&serde_json::json!({
            "plugin_id": "startup-replay",
            "broker_endpoint": socket_path,
            "delivery": {
                "endpoint": format!("http://{address}/events"),
                "spool_enabled": true,
                "spool_path": spool
            },
            "authentication": {"mode": "none"}
        })),
    )
    .expect("config should write");

    let (connected, plugin) = mpsc::channel();
    thread::spawn(move || {
        let (mut stream, _) = broker.accept().expect("plugin should connect");
        assert!(matches!(
            read_frame(&mut stream),
            PluginMessage::PluginHello(_)
        ));
        write_frame(&mut stream, &BrokerMessage::BrokerHello(BrokerHello::v1()));
        connected
            .send(stream)
            .expect("test should receive broker stream");
    });
    let (posted, request) = mpsc::channel();
    thread::spawn(move || {
        let (mut stream, _) = destination.accept().expect("replay should connect");
        let body = read_http_request(&mut stream);
        posted
            .send((stream, body))
            .expect("test should receive replay");
    });
    let mut child = Command::new(env!("CARGO_BIN_EXE_abyss-delivery-plugin"))
        .arg("--config")
        .arg(&config)
        .arg("--startup-info-file")
        .arg(&readiness)
        .arg("--broker-pid")
        .arg("4242")
        .spawn()
        .expect("worker should start");
    let timeout = Duration::from_secs(5);
    let (mut destination_stream, body) = request
        .recv_timeout(timeout)
        .expect("startup should replay backlog");
    let info = wait_for_startup_info(&readiness);
    assert_eq!(info["worker_pid"], child.id());
    assert_eq!(info["broker_pid"], 4_242_u32);
    assert_eq!(serde_json::from_slice::<Value>(&body).unwrap(), pending);
    assert!(spool.exists(), "pending delivery must remain durable");

    destination_stream
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 14\r\n\r\n{\"rejected\":0}")
        .expect("destination should acknowledge replay");
    let deadline = Instant::now() + timeout;
    while spool.exists() {
        assert!(
            Instant::now() < deadline,
            "acknowledged backlog should drain"
        );
        thread::sleep(Duration::from_millis(25));
    }
    close_plugin(
        &mut plugin
            .recv_timeout(timeout)
            .expect("broker should be connected"),
    );
    assert!(child.wait().expect("worker should exit").success());
}

#[test]
fn managed_bearer_hot_update_replays_spool_without_restarting_worker() {
    let directory = tempdir().expect("temporary directory should exist");
    let socket_path = directory.path().join("plugins.sock");
    let broker = UnixListener::bind(&socket_path).expect("fake broker should bind");
    let (destination, received) = spawn_authenticated_destination();
    let config_path = directory.path().join("product-config.json");
    let spool_path = directory.path().join("failed-events.jsonl");
    let startup_info_path = directory.path().join("worker-startup.json");
    let control_token_path = directory.path().join("delivery-control.token");
    std::fs::write(
        &config_path,
        product_config(&serde_json::json!({
            "plugin_id": "managed-delivery-blackbox",
            "broker_endpoint": socket_path,
            "delivery": {
                "endpoint": destination,
                "spool_enabled": true,
                "batch": {"max_events": 2_usize},
                "spool_path": spool_path
            },
            "authentication": {"mode": "managed_bearer"}
        })),
    )
    .expect("config should write");

    let mut child = Command::new(env!("CARGO_BIN_EXE_abyss-delivery-plugin"))
        .arg("--config")
        .arg(&config_path)
        .arg("--startup-info-file")
        .arg(&startup_info_path)
        .arg("--broker-pid")
        .arg("4243")
        .arg("--control-token-file")
        .arg(&control_token_path)
        .spawn()
        .expect("delivery plugin should start");
    let original_pid = child.id();
    let (mut stream, _) = broker.accept().expect("plugin should connect");
    let hello: PluginMessage = read_frame(&mut stream);
    assert!(
        matches!(hello, PluginMessage::PluginHello(_)),
        "expected plugin hello"
    );
    write_frame(&mut stream, &BrokerMessage::BrokerHello(BrokerHello::v1()));
    let startup_info = wait_for_startup_info(&startup_info_path);
    assert_eq!(startup_info["worker_pid"], original_pid);
    assert_eq!(
        startup_info["control_token_file"],
        control_token_path.to_string_lossy().as_ref()
    );

    send_fixture_event(&mut stream);
    send_fixture_event(&mut stream);
    wait_for_non_empty_file(&spool_path);
    assert!(
        received.recv_timeout(Duration::from_millis(250)).is_err(),
        "managed mode must not upload before a credential is installed"
    );

    let token =
        std::fs::read_to_string(&control_token_path).expect("control token should be readable");
    let control_endpoint = startup_info["control_endpoint"]
        .as_str()
        .expect("control endpoint should be a string");
    let control_client = reqwest::blocking::Client::new();
    let unauthorized = control_client
        .get(format!("{control_endpoint}/v1/delivery/status"))
        .send()
        .expect("unauthenticated status request should complete");
    assert_eq!(unauthorized.status(), reqwest::StatusCode::UNAUTHORIZED);
    let status = delivery_status(&control_client, control_endpoint, &token);
    assert_eq!(status["spooled_events"].as_u64(), Some(2_u64));
    let response = control_client
        .put(format!("{control_endpoint}/v1/delivery/auth"))
        .bearer_auth(token.trim())
        .json(&serde_json::json!({
            "bearer_token": "native-token",
            "audience": destination
        }))
        .send()
        .expect("credential update should reach the worker");
    assert_eq!(response.status(), reqwest::StatusCode::OK);

    let request = received
        .recv_timeout(Duration::from_secs(5))
        .expect("credential update should replay the spooled event");
    assert_eq!(
        request.authorization.as_deref(),
        Some("Bearer native-token")
    );
    let payload: Value =
        serde_json::from_slice(&request.body).expect("replayed request should decode");
    assert_eq!(payload["events"].as_array().unwrap().len(), 2);
    assert_eq!(payload["events"][0]["event_id"], "evt-123");
    assert_eq!(child.id(), original_pid, "credential update must be hot");
    assert!(
        !spool_path.exists(),
        "successful replay should drain the spool"
    );

    close_plugin(&mut stream);
    let status = child.wait().expect("plugin process should exit");
    assert!(status.success());
    assert!(!control_token_path.exists());
}

#[test]
fn destination_unauthorized_invalidates_token_and_refresh_replays_without_restart() {
    let directory = tempdir().expect("temporary directory should exist");
    let socket_path = directory.path().join("plugins.sock");
    let broker = UnixListener::bind(&socket_path).expect("fake broker should bind");
    let (destination, received) = spawn_refreshing_destination();
    let config_path = directory.path().join("product-config.json");
    let spool_path = directory.path().join("failed-events.jsonl");
    let startup_info_path = directory.path().join("worker-startup.json");
    let control_token_path = directory.path().join("delivery-control.token");
    std::fs::write(
        &config_path,
        product_config(&serde_json::json!({
            "plugin_id": "managed-refresh-blackbox",
            "broker_endpoint": socket_path,
            "delivery": {
                "endpoint": destination,
                "spool_enabled": true,
                "spool_path": spool_path
            },
            "authentication": {"mode": "managed_bearer"}
        })),
    )
    .expect("config should write");

    let mut child = Command::new(env!("CARGO_BIN_EXE_abyss-delivery-plugin"))
        .arg("--config")
        .arg(&config_path)
        .arg("--startup-info-file")
        .arg(&startup_info_path)
        .arg("--broker-pid")
        .arg("4244")
        .arg("--control-token-file")
        .arg(&control_token_path)
        .spawn()
        .expect("delivery plugin should start");
    let original_pid = child.id();
    let (mut stream, _) = broker.accept().expect("plugin should connect");
    let hello: PluginMessage = read_frame(&mut stream);
    assert!(
        matches!(hello, PluginMessage::PluginHello(_)),
        "expected plugin hello"
    );
    write_frame(&mut stream, &BrokerMessage::BrokerHello(BrokerHello::v1()));
    let startup_info = wait_for_startup_info(&startup_info_path);
    let control_endpoint = startup_info["control_endpoint"]
        .as_str()
        .expect("control endpoint should be a string");
    let control_token =
        std::fs::read_to_string(&control_token_path).expect("control token should read");
    let control_client = reqwest::blocking::Client::new();

    let response = control_client
        .put(format!("{control_endpoint}/v1/delivery/auth"))
        .bearer_auth(control_token.trim())
        .json(&serde_json::json!({
            "bearer_token": "expired-token",
            "audience": destination
        }))
        .send()
        .expect("initial credential update should complete");
    assert_eq!(response.status(), reqwest::StatusCode::OK);

    send_fixture_event(&mut stream);
    let first = received
        .recv_timeout(Duration::from_secs(5))
        .expect("destination should receive expired credential");
    assert_eq!(first.authorization.as_deref(), Some("Bearer expired-token"));
    wait_for_non_empty_file(&spool_path);

    let status = delivery_status(&control_client, control_endpoint, &control_token);
    assert_eq!(status["authentication_state"], "auth_required");
    assert_eq!(status["spooled_events"].as_u64(), Some(1_u64));

    let response = control_client
        .put(format!("{control_endpoint}/v1/delivery/auth"))
        .bearer_auth(control_token.trim())
        .json(&serde_json::json!({
            "bearer_token": "refreshed-token",
            "audience": destination
        }))
        .send()
        .expect("refreshed credential update should complete");
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let response: Value = response.json().expect("update response should decode");
    assert_eq!(response["authentication_state"], "configured");
    assert_eq!(response["replay"]["replayed"].as_u64(), Some(1_u64));
    assert_eq!(response["replay"]["remaining"].as_u64(), Some(0_u64));
    let replay = received
        .recv_timeout(Duration::from_secs(5))
        .expect("refreshed credential should replay the event");
    assert_eq!(
        replay.authorization.as_deref(),
        Some("Bearer refreshed-token")
    );
    assert_eq!(child.id(), original_pid, "credential refresh must be hot");
    assert!(!spool_path.exists());

    close_plugin(&mut stream);
    let status = child.wait().expect("plugin process should exit");
    assert!(status.success());
}

fn delivery_status(client: &reqwest::blocking::Client, endpoint: &str, token: &str) -> Value {
    client
        .get(format!("{endpoint}/v1/delivery/status"))
        .bearer_auth(token.trim())
        .send()
        .expect("status request should complete")
        .json()
        .expect("status response should decode")
}

fn wait_for_startup_info(path: &std::path::Path) -> Value {
    let started_at = Instant::now();
    while started_at.elapsed() < Duration::from_secs(5) {
        match std::fs::read(path) {
            Ok(body) => {
                return serde_json::from_slice(&body).expect("worker startup info should decode");
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                thread::sleep(Duration::from_millis(25));
            }
            Err(error) => panic!("worker startup info should read: {error}"),
        }
    }
    panic!("worker did not publish startup info after BrokerHello");
}

fn fixture_agent_event() -> AgentEvent {
    serde_json::from_str(include_str!(
        "../../../specs/broker-plugin-protocol/v1/fixtures/agent-event.json"
    ))
    .expect("Agent event fixture should decode")
}

fn wait_for_non_empty_file(path: &std::path::Path) {
    let started_at = Instant::now();
    while started_at.elapsed() < Duration::from_secs(5) {
        if std::fs::metadata(path).is_ok_and(|metadata| metadata.len() > 0) {
            return;
        }
        thread::sleep(Duration::from_millis(25));
    }
    panic!("worker did not spool the unauthenticated event");
}

struct RecordedRequest {
    authorization: Option<String>,
    body: Vec<u8>,
}

fn spawn_authenticated_destination() -> (String, mpsc::Receiver<RecordedRequest>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("destination should bind");
    let address = listener
        .local_addr()
        .expect("destination address should read");
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("delivery request should connect");
        let request = read_recorded_http_request(&mut stream);
        sender.send(request).expect("request should be recorded");
        let response = br#"{"accepted":1,"duplicates":0,"rejected":0,"errors":[]}"#;
        write!(
            stream,
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            response.len()
        )
        .expect("response headers should write");
        stream
            .write_all(response)
            .expect("response body should write");
    });
    (format!("http://{address}/v1/agent-usage/events"), receiver)
}

fn spawn_refreshing_destination() -> (String, mpsc::Receiver<RecordedRequest>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("destination should bind");
    let address = listener
        .local_addr()
        .expect("destination address should read");
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        for status in [401_u16, 200_u16] {
            let (mut stream, _) = listener.accept().expect("delivery request should connect");
            let request = read_recorded_http_request(&mut stream);
            sender.send(request).expect("request should be recorded");
            let response = if status == 200 {
                br#"{"accepted":1,"duplicates":0,"rejected":0,"errors":[]}"#.as_slice()
            } else {
                br#"{"error":"unauthorized"}"#.as_slice()
            };
            write!(
                stream,
                "HTTP/1.1 {status} Test\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                response.len()
            )
            .expect("response headers should write");
            stream
                .write_all(response)
                .expect("response body should write");
        }
    });
    (format!("http://{address}/v1/agent-usage/events"), receiver)
}

fn spawn_destination() -> (String, mpsc::Receiver<Vec<u8>>) {
    spawn_batch_destination(1)
}

fn spawn_batch_destination(count: usize) -> (String, mpsc::Receiver<Vec<u8>>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("destination should bind");
    let address = listener
        .local_addr()
        .expect("destination address should read");
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        for _ in 0..count {
            let (mut stream, _) = listener.accept().expect("delivery request should connect");
            let request = read_http_request(&mut stream);
            sender.send(request).expect("request should be recorded");
            let response = br#"{"accepted":1,"duplicates":0,"rejected":0,"errors":[]}"#;
            write!(
            stream,
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            response.len()
        )
        .expect("response headers should write");
            stream
                .write_all(response)
                .expect("response body should write");
        }
    });
    (format!("http://{address}/v1/agent-usage/events"), receiver)
}

fn read_http_request(stream: &mut std::net::TcpStream) -> Vec<u8> {
    read_recorded_http_request(stream).body
}

fn read_recorded_http_request(stream: &mut std::net::TcpStream) -> RecordedRequest {
    let mut bytes = Vec::new();
    let mut buffer = [0_u8; 4096];
    let header_end = loop {
        let count = stream.read(&mut buffer).expect("request should read");
        assert_ne!(count, 0, "request should contain headers");
        bytes.extend_from_slice(&buffer[..count]);
        if let Some(position) = bytes.windows(4).position(|window| window == b"\r\n\r\n") {
            break position.checked_add(4).expect("header boundary should fit");
        }
    };
    let headers = String::from_utf8_lossy(&bytes[..header_end]);
    let content_length = headers
        .lines()
        .find_map(|line| {
            line.to_ascii_lowercase()
                .strip_prefix("content-length:")
                .map(str::trim)
                .and_then(|value| value.parse::<usize>().ok())
        })
        .expect("request should carry content length");
    let authorization = headers.lines().find_map(|line| {
        line.strip_prefix("authorization:")
            .or_else(|| line.strip_prefix("Authorization:"))
            .map(str::trim)
            .map(str::to_owned)
    });
    let request_end = header_end
        .checked_add(content_length)
        .expect("request length should fit");
    while bytes.len() < request_end {
        let count = stream.read(&mut buffer).expect("request body should read");
        assert_ne!(count, 0, "request body should be complete");
        bytes.extend_from_slice(&buffer[..count]);
    }
    RecordedRequest {
        authorization,
        body: bytes[header_end..request_end].to_vec(),
    }
}

#[expect(
    clippy::big_endian_bytes,
    reason = "the broker plugin protocol defines a big-endian u32 length"
)]
fn read_frame<T>(stream: &mut UnixStream) -> T
where
    T: DeserializeOwned,
{
    let mut header = [0_u8; 4];
    stream
        .read_exact(&mut header)
        .expect("frame header should read");
    let length = usize::try_from(u32::from_be_bytes(header))
        .expect("platform should represent protocol frame lengths");
    let mut payload = vec![0_u8; length];
    stream
        .read_exact(&mut payload)
        .expect("frame payload should read");
    serde_json::from_slice(&payload).expect("frame should decode")
}

#[expect(
    clippy::big_endian_bytes,
    reason = "the broker plugin protocol defines a big-endian u32 length"
)]
fn write_frame<T>(stream: &mut UnixStream, value: &T)
where
    T: Serialize,
{
    let payload = serde_json::to_vec(value).expect("frame should encode");
    let length = u32::try_from(payload.len()).expect("frame should fit protocol length");
    stream
        .write_all(&length.to_be_bytes())
        .expect("frame header should write");
    stream
        .write_all(&payload)
        .expect("frame payload should write");
}

fn send_fixture_event(stream: &mut UnixStream) {
    write_frame(
        stream,
        &BrokerMessage::AgentEvent {
            event: std::sync::Arc::new(fixture_agent_event()),
        },
    );
}

fn close_plugin(stream: &mut UnixStream) {
    write_frame(
        stream,
        &BrokerMessage::BrokerClose(BrokerClose::new(
            BrokerCloseCode::BrokerShutdown,
            "test complete",
        )),
    );
}
