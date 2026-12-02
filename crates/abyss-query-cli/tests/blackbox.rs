//! Real-process contract tests against an external HTTP listener.

mod support;
use serde_json::{Value, json};
use support::{Harness, ID, Response, Server, TOKEN, event, session, sessions};

fn created_share() -> Value {
    json!({"share":{"id":ID,"created_at":"2026-01-01T00:00:00Z",
        "snapshot_at":"2026-01-01T00:00:00Z","expires_at":"2026-01-08T00:00:00Z",
        "revoked_at":null,"status":"active","future_field":true},"token":"share+secret&value"})
}

#[test]
fn sharing_uses_one_authenticated_post_and_derives_browser_origin() {
    let mut response = Response::json(&created_share());
    response.status = 201;
    let server = Server::start(vec![response]);
    let cli = Harness::new();
    cli.profile(&server.endpoint, "bearer");
    let output = cli.success(&["sessions", "share", ID]);
    let origin = server
        .endpoint
        .strip_suffix("/prefix/")
        .expect("fixture origin");
    assert_eq!(output["command"], "sessions.share", "command identity");
    assert_eq!(
        output["data"]["url"],
        format!("{origin}/shared/sessions/{ID}#token=share%2Bsecret%26value"),
        "direct browser URL"
    );
    assert_eq!(
        output["data"]["share"],
        created_share()["share"],
        "server lifecycle and extensions retained"
    );
    assert!(
        output["data"].get("token").is_none(),
        "capability only in URL"
    );
    let requests = server.finish();
    assert_eq!(requests.len(), 1_usize, "one creation request");
    assert_eq!(requests[0].method, "POST", "explicit mutation");
    assert_eq!(
        requests[0].target,
        format!("/prefix/v1/agent-usage/sessions/{ID}/shares"),
        "preserve API prefix"
    );
    assert_eq!(
        requests[0].authorization.as_deref(),
        Some(format!("Bearer {TOKEN}").as_str()),
        "use selected credential"
    );
    let persisted =
        std::fs::read_to_string(cli.directory.path().join("profiles.json")).expect("profile");
    assert!(
        !persisted.contains("share+secret") && !persisted.contains("share%2Bsecret"),
        "do not persist capability"
    );
}

#[test]
fn sharing_existing_profile_formats_and_schema() {
    let server = Server::start(vec![
        Response::json(&created_share()),
        Response::json(&created_share()),
    ]);
    let cli = Harness::new();
    cli.profile(&server.endpoint, "none");
    let origin = server
        .endpoint
        .strip_suffix("/prefix/")
        .expect("fixture origin");
    let jsonl = cli.run(&["--format", "jsonl", "sessions", "share", ID]);
    assert!(jsonl.status.success(), "JSONL succeeds");
    assert!(jsonl.stderr.is_empty(), "no capability on stderr");
    let lines: Vec<Value> = String::from_utf8(jsonl.stdout)
        .expect("UTF8")
        .lines()
        .map(|line| serde_json::from_str(line).expect("JSONL"))
        .collect();
    assert_eq!(
        lines[0]["record"]["url"],
        format!("{origin}/shared/sessions/{ID}#token=share%2Bsecret%26value"),
        "existing API endpoint supplies the browser origin"
    );
    assert_eq!(lines.len(), 2_usize, "record and metadata");
    let table = cli.run(&["--format", "table", "sessions", "share", ID]);
    assert!(table.status.success(), "table succeeds");
    assert!(
        String::from_utf8(table.stdout)
            .expect("UTF8")
            .contains(&format!("{origin}/shared/sessions/{ID}")),
        "table includes the same-origin URL"
    );
    assert_eq!(server.finish().len(), 2_usize, "two requested shares");
    let schema = Harness::new().success(&["schema"]);
    assert!(
        schema["data"]["session_share"]["properties"]
            .get("url")
            .is_some(),
        "URL schema"
    );
    assert!(
        schema["data"]["session_share"]["properties"]
            .get("share")
            .is_some(),
        "share schema"
    );
}

#[test]
fn sharing_validates_session_before_any_request() {
    let cli = Harness::new();
    cli.profile("http://127.0.0.1:1/api", "none");
    let output = cli.run(&["sessions", "share", "native-session"]);
    assert_eq!(
        output.status.code(),
        Some(2_i32),
        "invalid session, not connection failure"
    );
    assert!(output.stdout.is_empty(), "no success output");
    let help = cli.run(&["sessions", "share", "--help"]);
    assert!(help.status.success(), "offline help");
    assert!(
        String::from_utf8_lossy(&help.stdout).contains("Each invocation creates a new share"),
        "describe side effect"
    );
}

#[test]
fn sharing_preserves_http_errors_without_retry_or_sensitive_diagnostics() {
    for (status, code) in [
        (401_u16, 3_i32),
        (403, 4_i32),
        (404, 5_i32),
        (409, 8_i32),
        (429, 6_i32),
        (503, 8_i32),
        (302, 8_i32),
    ] {
        let server = Server::start(vec![Response::status(status)]);
        let cli = Harness::new();
        cli.success(&[
            "profile",
            "add",
            "test",
            "--endpoint",
            &server.endpoint,
            "--auth",
            "bearer",
            "--token-env",
            "QUERY_TEST_TOKEN",
            "--retries",
            "3",
        ]);
        let output = cli.run(&["sessions", "share", ID]);
        assert_eq!(
            output.status.code(),
            Some(code),
            "HTTP {status} must not be retried into a transport failure"
        );
        let error: Value = serde_json::from_slice(&output.stderr).expect("error JSON");
        assert_eq!(error["error"]["http_status"], status, "preserve status");
        assert!(output.stdout.is_empty(), "no fabricated link");
        assert!(
            !String::from_utf8_lossy(&output.stderr).contains(TOKEN),
            "redact body and credential"
        );
        assert_eq!(
            server.finish().len(),
            1_usize,
            "non-idempotent creation is never replayed"
        );
    }
}

#[test]
fn sharing_rejects_invalid_creation_responses_without_leaking_capability() {
    let mut empty = created_share();
    empty["token"] = json!("");
    let mut malformed = created_share();
    malformed["share"]["id"] = json!(TOKEN);
    let mut missing = created_share();
    missing.as_object_mut().expect("object").remove("token");
    let server = Server::start(vec![
        Response::json(&empty),
        Response::json(&malformed),
        Response::json(&missing),
    ]);
    let cli = Harness::new();
    cli.profile(&server.endpoint, "none");
    for _ in 0..3_u32 {
        let output = cli.run(&["sessions", "share", ID]);
        assert_eq!(output.status.code(), Some(9_i32), "invalid response");
        assert!(output.stdout.is_empty(), "no unusable link");
        assert!(
            !String::from_utf8_lossy(&output.stderr).contains(TOKEN),
            "redacted decode error"
        );
    }
    assert_eq!(server.finish().len(), 3_usize, "one POST per command");
}

#[test]
fn profiles_are_persistent_and_do_not_contain_credentials() {
    let cli = Harness::new();
    cli.profile("https://example.test/api", "bearer");
    let show = cli.success(&["profile", "show"]);
    assert_eq!(
        show["data"]["endpoint"], "https://example.test/api/",
        "normalize prefix"
    );
    let config =
        std::fs::read_to_string(cli.directory.path().join("profiles.json")).expect("config");
    assert!(
        !config.contains(TOKEN),
        "profile must contain only a token reference"
    );
    cli.success(&[
        "profile",
        "add",
        "anonymous",
        "--endpoint",
        "http://localhost:9999",
        "--auth",
        "none",
    ]);
    cli.success(&["profile", "use", "anonymous"]);
    assert_eq!(
        cli.success(&["auth", "status"])["data"]["mode"],
        "none",
        "active profile persisted"
    );
    cli.success(&["profile", "remove", "test"]);
    assert_eq!(
        cli.success(&["profile", "list"])["data"]["profiles"]
            .as_object()
            .expect("profiles")
            .len(),
        1,
        "remove profile"
    );
}

#[test]
fn anonymous_mode_preserves_prefix_and_repeated_encoded_filters() {
    let server = Server::start(vec![Response::json(&sessions(1, 20, false))]);
    let cli = Harness::new();
    cli.profile(&server.endpoint, "none");
    let output = cli.success(&[
        "sessions",
        "list",
        "--agent",
        "a&b",
        "--agent",
        "\u{53e6}\u{4e00}\u{4e2a}",
        "--model",
        "model/one",
    ]);
    assert_eq!(
        output["data"][0]["future_field"]["retained"], true,
        "unknown metadata preserved"
    );
    let requests = server.finish();
    assert!(
        requests[0].body.is_null(),
        "GET must not send a request body"
    );
    assert!(
        requests[0].authorization.is_none(),
        "anonymous mode ignores available token env"
    );
    assert!(
        requests[0]
            .target
            .starts_with("/prefix/v1/agent-usage/sessions?"),
        "retain API prefix"
    );
    let url = reqwest::Url::parse(&format!("http://localhost{}", requests[0].target))
        .expect("request URL");
    assert_eq!(
        url.query_pairs()
            .filter(|(key, _)| key == "agent_name")
            .count(),
        2,
        "repeat exact filters"
    );
    assert!(
        url.query_pairs()
            .any(|(key, value)| key == "agent_name" && value == "a&b"),
        "escape query delimiters"
    );
}

#[test]
fn session_pagination_is_bounded_and_resumable() {
    let server = Server::start(vec![
        Response::json(&sessions(1, 1, true)),
        Response::json(&sessions(2, 1, true)),
    ]);
    let cli = Harness::new();
    cli.profile(&server.endpoint, "bearer");
    let output = cli.success(&[
        "sessions",
        "list",
        "--all",
        "--page-size",
        "1",
        "--max-items",
        "2",
    ]);
    assert_eq!(
        output["data"].as_array().expect("items").len(),
        2,
        "item budget"
    );
    assert_eq!(
        output["meta"]["next"],
        json!({"page":3_u32,"page_size":1_u32}),
        "resumable window"
    );
    assert_eq!(output["meta"]["truncated"], true, "report bound");
    let requests = server.finish();
    assert_eq!(
        requests[0].authorization.as_deref(),
        Some(format!("Bearer {TOKEN}").as_str()),
        "bearer header"
    );
    assert!(requests[1].target.contains("page=2"), "advance page");
}

#[test]
fn events_follow_decimal_offsets_and_reject_cycles() {
    let server = Server::start(vec![
        Response::json(&json!({"events":[event()],"next_page_token":"7"})),
        Response::json(&json!({"events":[event()],"next_page_token":null})),
    ]);
    let cli = Harness::new();
    cli.profile(&server.endpoint, "none");
    let output = cli.success(&["events", "list", "--all", "--full", "--session-pk", ID]);
    assert_eq!(output["meta"]["pages"], 2_u32, "follow event continuation");
    assert_eq!(
        output["data"][0]["metadata"]["partial"], true,
        "partial content metadata preserved"
    );
    assert!(
        server.finish()[1].target.contains("offset=7"),
        "backend token is a decimal offset"
    );
    let server = Server::start(vec![Response::json(
        &json!({"events":[event()],"next_page_token":"0"}),
    )]);
    let cli = Harness::new();
    cli.profile(&server.endpoint, "none");
    let output = cli.run(&["events", "list", "--all"]);
    assert_eq!(
        output.status.code(),
        Some(9_i32),
        "reject non-advancing token"
    );
    assert!(output.stdout.is_empty(), "no partial success output");
    server.finish();
}

#[test]
fn detail_search_and_summary_routes_preserve_backend_content() {
    let mut hit = session();
    hit["matches"] = json!([{"segments":[{"text":"hello","highlight":true}]}]);
    let search = json!({"query":"hello","total_sessions":1_u32,"page":1_u32,"page_size":20_u32,"has_more":false,"items":[hit]});
    let summary = json!({"group_by":["agent_name"],"rows":[{"agent_name":"codex","input_tokens":10_u32}],"next_page_token":null});
    let server = Server::start(vec![
        Response::json(&event()),
        Response::json(&search),
        Response::json(&summary),
    ]);
    let cli = Harness::new();
    cli.profile(&server.endpoint, "none");
    cli.success(&["events", "get", ID]);
    assert_eq!(
        cli.success(&["search", "hello"])["data"][0]["matches"][0]["segments"][0]["highlight"],
        true,
        "structured search highlights preserved"
    );
    cli.success(&["usage", "summary", "--group-by", "agent_name", "--global"]);
    let requests = server.finish();
    assert!(
        requests[2].target.contains("scope=global"),
        "explicit scope"
    );
}

#[test]
fn session_page_routes_preserve_backend_content() {
    let header =
        json!({"session_pk":ID,"session_id":"native-session","title":null,"turn_count":1_u32});
    let streams = json!({"session_pk":ID,"segments":[{"head":"resp-1","kind":"root","turn":null,"turn_id":null,"parent":null,"forked_from":null}]});
    let turns = json!({"session_pk":ID,"turns":[{"turn":null,"turn_id":null,"executors":[{"subagent_id":null,"main":["resp-1"],"side":[]}]}]});
    let segment = json!({"session_pk":ID,"segment":"resp/1","exchanges":[{"id":"resp-1"}]});
    let found = json!({"query":"hello","texts":[{"text":"hello"}],"hits":[{"event_pk":ID,"entry_index":0_u32}],"truncated":false});
    let preview = json!({"event_pk":ID,"completeness":"complete","entries_total":3_u32,"chunks":[{"from":2_u32,"entries":[]}],"omitted_entries":2_u32,"omitted_bytes":0_u32,"attachments":[]});
    let location = json!({"session_pk":ID,"event_pk":ID,"segment":"resp-1","turn":1_u32,"segment_kind":"root","exchange":"resp-1"});
    let server = Server::start(vec![
        Response::json(&header),
        Response::json(&streams),
        Response::json(&turns),
        Response::json(&segment),
        Response::json(&found),
        Response::json(&preview),
        Response::json(&location),
        Response::json(&json!({"events":[event()],"next_page_token":null})),
    ]);
    let cli = Harness::new();
    cli.profile(&server.endpoint, "none");
    assert_eq!(
        cli.success(&["sessions", "header", ID])["data"]["turn_count"],
        1_u32,
        "header fields preserved"
    );
    assert_eq!(
        cli.success(&["sessions", "streams", ID])["data"],
        streams,
        "null turns and absence of dropped placement fields preserved"
    );
    assert_eq!(
        cli.success(&["sessions", "turns", ID])["data"],
        turns,
        "turn structure forwarded without client derivation"
    );
    cli.success(&[
        "sessions",
        "segment",
        ID,
        "resp/1",
        "--entries=-1",
        "--text-preview",
        "80",
    ]);
    assert_eq!(
        cli.success(&["sessions", "search", ID, "hello"])["data"]["hits"][0]["entry_index"],
        0_u32,
        "in-session hits preserved"
    );
    assert_eq!(
        cli.success(&["events", "conversation", ID, "--entries", "2-4"])["data"]["chunks"][0]["from"],
        2_u32,
        "preview chunks preserved"
    );
    assert_eq!(
        cli.success(&["events", "location", ID])["data"]["turn"],
        1_u32,
        "flattened location preserved"
    );
    cli.success(&["events", "list", "--locate"]);
    let requests = server.finish();
    let base = "/prefix/v1/agent-usage";
    assert_eq!(requests[0].target, format!("{base}/sessions/{ID}/header"));
    assert_eq!(requests[1].target, format!("{base}/sessions/{ID}/streams"));
    assert_eq!(requests[2].target, format!("{base}/sessions/{ID}/turns"));
    assert_eq!(
        requests[3].target,
        format!("{base}/sessions/{ID}/segments/resp%2F1?entries=-1&text_preview=80"),
        "segment head is one path segment"
    );
    assert_eq!(
        requests[4].target,
        format!("{base}/sessions/{ID}/search?q=hello")
    );
    assert_eq!(
        requests[5].target,
        format!("{base}/events/{ID}/conversation?entries=2-4")
    );
    assert_eq!(requests[6].target, format!("{base}/events/{ID}/location"));
    assert!(requests[7].target.ends_with("&locate=true"), "locate flag");
}

#[test]
fn errors_are_stable_sanitized_and_never_downgrade_authentication() {
    for (status, code) in [
        (401, 3_i32),
        (403, 4_i32),
        (404, 5_i32),
        (429, 6_i32),
        (503, 8_i32),
    ] {
        let server = Server::start(vec![Response::status(status)]);
        let cli = Harness::new();
        cli.profile(&server.endpoint, "bearer");
        let output = cli.run(&["doctor"]);
        assert_eq!(
            output.status.code(),
            Some(code),
            "stable status mapping for {status}"
        );
        assert!(output.stdout.is_empty(), "errors only on stderr");
        let error: Value = serde_json::from_slice(&output.stderr).expect("structured error");
        assert_eq!(error["error"]["http_status"], status, "status retained");
        assert!(
            !String::from_utf8_lossy(&output.stderr).contains(TOKEN),
            "never reflect error body or credential"
        );
        assert_eq!(
            server.finish().len(),
            1,
            "never retry with anonymous credentials"
        );
    }
}

#[test]
fn redirects_are_not_followed_and_json_errors_are_sanitized() {
    let mut redirect = Response::status(302);
    redirect
        .headers
        .push(("Location".into(), format!("http://127.0.0.1:1/{TOKEN}")));
    let server = Server::start(vec![
        redirect,
        Response {
            status: 200_u16,
            body: TOKEN.into(),
            headers: Vec::new(),
        },
    ]);
    let cli = Harness::new();
    cli.profile(&server.endpoint, "bearer");
    assert_eq!(
        cli.run(&["doctor"]).status.code(),
        Some(8_i32),
        "do not follow redirect"
    );
    let invalid = cli.run(&["doctor"]);
    assert_eq!(
        invalid.status.code(),
        Some(9_i32),
        "invalid JSON is protocol error"
    );
    assert!(
        !String::from_utf8_lossy(&invalid.stderr).contains(TOKEN),
        "decode errors redact content"
    );
    server.finish();
}

#[test]
fn formats_and_schema_work_without_interactive_queries() {
    let server = Server::start(vec![
        Response::json(&sessions(1, 20, false)),
        Response::json(&sessions(1, 20, false)),
    ]);
    let cli = Harness::new();
    cli.profile(&server.endpoint, "none");
    let jsonl = cli.run(&["--format", "jsonl", "sessions", "list"]);
    assert!(jsonl.status.success(), "JSONL success");
    let lines: Vec<Value> = String::from_utf8(jsonl.stdout)
        .expect("utf8")
        .lines()
        .map(|line| serde_json::from_str(line).expect("JSONL record"))
        .collect();
    assert!(
        lines[0].get("record").is_some() && lines[1].get("meta").is_some(),
        "records and final metadata"
    );
    let table = cli.run(&["--format", "table", "sessions", "list"]);
    assert!(
        String::from_utf8_lossy(&table.stdout).starts_with("ID\tAGENT\t"),
        "table headers"
    );
    server.finish();
    let clean = Harness::new();
    assert!(
        clean.success(&["schema"])["data"]["event_page"]
            .get("$schema")
            .is_some(),
        "offline schema"
    );
    let invalid = clean.run(&["sessions", "header", TOKEN]);
    assert_eq!(invalid.status.code(), Some(2_i32), "invalid arguments");
    assert!(
        !String::from_utf8_lossy(&invalid.stderr).contains(TOKEN),
        "argument errors do not echo secrets"
    );
}

#[test]
fn token_files_and_header_files_support_local_deployments() {
    for header in [false, true] {
        let server = Server::start(vec![Response::json(&sessions(1, 1, false))]);
        let cli = Harness::new();
        let path = cli.directory.path().join("token");
        std::fs::write(
            &path,
            if header {
                format!("Authorization: Bearer {TOKEN}\n")
            } else {
                format!("{TOKEN}\n")
            },
        )
        .expect("credential fixture");
        cli.success(&[
            "profile",
            "add",
            "test",
            "--endpoint",
            &server.endpoint,
            "--auth",
            "bearer",
            if header {
                "--header-file"
            } else {
                "--token-file"
            },
            path.to_str().expect("path"),
        ]);
        cli.success(&["doctor"]);
        assert!(
            server.finish()[0].authorization.is_some(),
            "file credential sent"
        );
    }
}

#[cfg(unix)]
#[test]
fn terminal_login_pkce_persists_bound_private_credentials_and_revokes() {
    use std::os::unix::fs::PermissionsExt as _;
    let server = Server::start(vec![
        Response::json(
            &json!({"attempt_id":ID,"poll_token":"poll-secret","verification_url":"https://example.test/login?code=123","expires_at":"2099-01-01T00:00:00Z","poll_interval_seconds":1_u32}),
        ),
        Response::json(&json!({"status":"completed"})),
        Response::json(
            &json!({"token":TOKEN,"expires_at":"2099-01-01T00:00:00Z","user":{"id":ID,"email":"fixture@example.test","name":null,"roles":[]}}),
        ),
        Response::json(&sessions(1, 1, false)),
        Response::json(&json!({"ok":true})),
    ]);
    let cli = Harness::new();
    cli.success(&[
        "profile",
        "add",
        "test",
        "--endpoint",
        &server.endpoint,
        "--auth",
        "terminal",
        "--auth-endpoint",
        &server.endpoint,
        "--credential-store",
        "file",
    ]);
    let login = cli.run(&["auth", "login"]);
    assert!(
        login.status.success(),
        "login: {}",
        String::from_utf8_lossy(&login.stderr)
    );
    assert!(
        !String::from_utf8_lossy(&login.stdout).contains(TOKEN),
        "login redacts bearer"
    );
    let credential = std::fs::read_dir(cli.directory.path().join("credentials"))
        .expect("credentials")
        .next()
        .expect("entry")
        .expect("entry")
        .path();
    assert_eq!(
        std::fs::metadata(&credential)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o077,
        0,
        "private credential permissions"
    );
    cli.success(&["auth", "status"]);
    cli.success(&["doctor"]);
    cli.success(&["auth", "logout"]);
    assert!(!credential.exists(), "revoke then delete");
    let requests = server.finish();
    assert_eq!(
        requests[0].body["state"], requests[2].body["state"],
        "PKCE state roundtrip"
    );
    let verifier = requests[2].body["code_verifier"]
        .as_str()
        .expect("verifier");
    assert_eq!(
        abyss_terminal_auth::pkce::code_challenge_for_verifier(verifier),
        requests[0].body["code_challenge"],
        "PKCE challenge matches"
    );
    assert!(
        requests[3].authorization.is_some() && requests[4].authorization.is_some(),
        "read and revocation use stored bearer"
    );
}

#[test]
fn removed_commands_and_filter_are_rejected_without_a_profile() {
    let cli = Harness::new();
    for arguments in [
        vec!["sessions", "get", ID],
        vec!["sessions", "outline", ID],
        vec!["sessions", "trajectory", ID],
        vec!["events", "list", "--turn-index", "1"],
    ] {
        let result = cli.run(&arguments);
        assert_eq!(
            result.status.code(),
            Some(2_i32),
            "removed API is not dispatched"
        );
        assert!(result.stdout.is_empty(), "no partial result");
    }
    let schema = cli.success(&["schema"]);
    assert!(schema["data"].get("session_timeline").is_none());
    assert!(schema["data"].get("session_trajectory").is_none());
}

#[test]
fn trajectory_reports_first_response_call_with_profile_scoped_evidence() {
    let preview = |entries: &[Value]| {
        json!({"event_pk":ID, "completeness":"complete",
        "entries_total": entries.len(), "chunks":[{"from":0_usize,"entries":entries}]})
    };
    let segment = json!({"session_pk":ID, "segment":"tip", "exchanges":[{
        "id":"tip", "no_base_reason":"no_output", "request_pk":ID, "response_pk":ID,
        "request":preview(&[json!({"role":"user"})]),
        "response":preview(&[json!({"role":"assistant"}),json!({"role":"tool_call","name":"confirm"})])
    }]});
    let server = Server::start(vec![
        Response::json(&segment),
        Response::json(
            &json!({"id":ID,"event_id":"root-request","session_pk":ID,"previous_response_id":null}),
        ),
    ]);
    let cli = Harness::new();
    cli.profile(&server.endpoint, "bearer");
    let expected = cli.directory.path().join("expected.json");
    std::fs::write(&expected, r#"["find","confirm"]"#).expect("write input");
    let proc = cli.run(&[
        "sessions",
        "check-trajectory",
        ID,
        "--branch",
        "tip",
        "--expected",
        expected.to_str().expect("path"),
    ]);
    assert_eq!(proc.status.code(), Some(11_i32), "mismatch exit code");
    let output: Value = serde_json::from_slice(&proc.stdout).expect("structured result");
    let data = &output["data"];
    assert_eq!(data["actual"], "confirm", "first emitted tool name");
    assert_eq!(data["entry_index"], 1_usize, "zero-based evidence index");
    assert_eq!(data["step"], 1_usize, "one-based tool step");
    assert_eq!(
        data["evidence_url"],
        format!("{}v1/agent-usage/events/{ID}", server.endpoint),
        "profile prefix retained"
    );
    assert_eq!(
        server.finish().len(),
        2_usize,
        "segment and root identity reads"
    );
}
