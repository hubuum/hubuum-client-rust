use base64::{Engine, engine::general_purpose::STANDARD};
use hubuum_client::{
    ApiError, BackupRequest, BaseUrl, Client, CollectionId, LifecycleAvailability, MockTransport,
    RetryPolicy, TaskActivity, TaskId, TaskKind, TaskOutputDiscoveryState, TaskStatus, Token,
    TransportResponse, WorkloadReason, blocking,
};
use reqwest::StatusCode;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{collections::HashMap, sync::Arc, time::Duration};

fn workload() -> Value {
    serde_json::from_str(include_str!("../fixtures/workload.json")).unwrap()
}

fn artifact(bytes: Vec<u8>) -> TransportResponse {
    let mut response = TransportResponse::empty(StatusCode::OK);
    let digest = STANDARD.encode(Sha256::digest(&bytes));
    response
        .headers
        .insert("content-length", bytes.len().into());
    response.headers.insert(
        "content-digest",
        format!("sha-256=:{digest}:").parse().unwrap(),
    );
    response.body = bytes;
    response
}

macro_rules! scenario {
    ($client:ident, $transport:ident, $finish:ident, $case:expr) => {{
        let id = TaskId::new(42).unwrap();
        let wire = workload();
        match $case {
            "discovery" => {
                $transport.push_response(
                    TransportResponse::json(StatusCode::OK, &wire["capabilities"]).unwrap(),
                );
                let config =
                    $finish!($client.tasks().lifecycle_capabilities()).unwrap();
                assert_eq!(
                    config.archive_queries.predicate,
                    LifecycleAvailability::Unknown
                );
                assert!(config.history_management.is_none());
                assert_eq!(
                    $transport.requests()[0].url.path(),
                    "/api/v1/config/lifecycle"
                );
            }
            "partial_discovery" => {
                $transport.push_response(TransportResponse::json(
                    StatusCode::OK, &serde_json::json!({
                        "archive_queries": {"as_of": "available"},
                        "history_management": {"inspect": "available", "max_preview_rows": 8}
                    })
                ).unwrap());
                let config = $finish!($client.tasks().lifecycle_capabilities()).unwrap();
                assert_eq!(config.task_discovery, LifecycleAvailability::Unknown);
                assert_eq!(config.archive_queries.as_of, LifecycleAvailability::Available);
                assert_eq!(config.archive_queries.timeline, LifecycleAvailability::Unknown);
                let management = config.history_management.unwrap();
                assert_eq!(management.inspect, LifecycleAvailability::Available);
                assert_eq!(management.max_preview_rows, Some(8));
                assert_eq!(management.max_request_bytes, None);
                assert_eq!(management.apply_policy, LifecycleAvailability::Unknown);
            }
            "task_only" => {
                $transport.push_response(TransportResponse::json(
                    StatusCode::OK, &serde_json::json!({"task_discovery": "available"})
                ).unwrap());
                let config = $finish!($client.tasks().lifecycle_capabilities()).unwrap();
                assert_eq!(config.task_discovery, LifecycleAvailability::Available);
                assert_eq!(config.archive_queries.exact_version, LifecycleAvailability::Unknown);
            }
            "waiting" => {
                $transport
                    .push_response(TransportResponse::json(StatusCode::OK, &wire["waiting"]).unwrap());
                let wait = $client
                    .tasks()
                    .wait(id)
                    .timeout(Some(Duration::ZERO));
                assert_eq!(wait.task_id(), id);
                assert!(
                    matches!($finish!(wait.send()),Err(ApiError::TaskTimeout {task_id,..}) if task_id==id)
                );
                let identity = wire["waiting"]["task_identity"]
                    .as_str()
                    .unwrap()
                    .parse()
                    .unwrap();
                $transport.push_response(
                    TransportResponse::json(StatusCode::OK, &[&wire["waiting"]]).unwrap(),
                );
                let mut tasks = $finish!(
                    $client
                        .tasks()
                        .query()
                        .task_identity(identity)
                        .list()
                )
                .unwrap();
                let task = tasks.pop().unwrap();
                assert_eq!(task.task_identity, Some(identity));
                assert_eq!(task.status, TaskStatus::Waiting);
                assert_eq!(task.progress.known_total(), None);
                assert!(
                    matches!(&task.observation.as_ref().unwrap().activity,TaskActivity::Waiting{wait_reason,..} if wait_reason=="future_reason")
                );
                assert_eq!(
                    serde_json::to_value(task).unwrap()["progress"]["observation"]["wait_reason"],
                    "future_reason"
                );
                let requests = $transport.requests();
                assert_eq!(requests.len(), 2);
                assert!(
                    requests[1]
                        .url
                        .query_pairs()
                        .any(|(k, v)| k == "task_identity" && v == identity.to_string())
                );
            }
            case @ ("reused_id" | "missing_identity" | "wrong_id" | "submitted_identity") => {
                let mut other = wire["waiting"].clone();
                other["status"] = "succeeded".into();
                match case {
                    "missing_identity" => other["task_identity"] = Value::Null,
                    "wrong_id" => other["id"] = 43.into(),
                    _ => other["task_identity"] = "00000000-0000-4000-8000-000000000002".into(),
                }
                let submitted = case == "submitted_identity";
                let mut first = wire["waiting"].clone();
                if submitted {
                    first["kind"] = "backup".into();
                    other["kind"] = "backup".into();
                }
                let status = if submitted { StatusCode::ACCEPTED } else { StatusCode::OK };
                $transport.push_response(TransportResponse::json(status, &first).unwrap());
                $transport.push_response(TransportResponse::json(StatusCode::OK, &other).unwrap());
                let error = if submitted {
                    $finish!($client.backups().run(BackupRequest::default()).send()).unwrap_err()
                } else {
                    $finish!($client.tasks().wait(id).poll_interval(Duration::ZERO).send()).unwrap_err()
                };
                assert!(matches!(error, ApiError::TaskIdentityMismatch { task_id } if task_id == id));
                assert_eq!($transport.requests().len(), 2);
            }
            "archive_discovery" => {
                $transport.push_response(
                    TransportResponse::json(StatusCode::OK, &[&wire["waiting"]]).unwrap(),
                );
                let tasks = $finish!(
                    $client.tasks().query()
                        .kind(TaskKind::ArchiveQuery)
                        .collection_id(CollectionId::new(7).unwrap())
                        .output_state(TaskOutputDiscoveryState::NotProduced)
                        .status(TaskStatus::Waiting)
                        .list()
                ).unwrap();
                assert_eq!(tasks[0].kind, TaskKind::ArchiveQuery);
                let requests = $transport.requests();
                let params = requests[0].url.query_pairs().collect::<HashMap<_, _>>();
                assert_eq!(params["kind"], "archive_query");
                assert_eq!(params["collection_id"], "7");
                assert_eq!(params["output_state"], "not_produced");
                assert_eq!(params["status"], "waiting");
            }
            "history_expiry" => {
                $transport.push_response(TransportResponse::json(StatusCode::OK, &serde_json::json!([])).unwrap());
                $finish!($client.tasks().query().kind(TaskKind::HistoryExpiry).list()).unwrap();
                assert!($transport.requests()[0].url.query_pairs().any(|(k, v)| k == "kind" && v == "history_expiry"));
            }
            "mismatched_reason" => {
                $transport.push_response(
                    TransportResponse::json(StatusCode::CONFLICT, &wire["capacity"]).unwrap(),
                );
                let error = $finish!($client.tasks().get(id)).unwrap_err();
                assert_eq!(error.workload_reason(), None);
                assert_eq!(error.api_response().unwrap().reason.as_deref(), Some("api_capacity_reconciliation_required"));
            }
            "legacy_request" => {
                let mut response = TransportResponse::json(StatusCode::CONFLICT, &wire["legacy_request"]).unwrap();
                response.headers.insert("x-request-id", "legacy-id".parse().unwrap());
                $transport.push_response(response);
                let error = $finish!($client.backups().submit(BackupRequest::default()).idempotency_key("existing").send()).unwrap_err();
                assert_eq!(error.workload_reason(), Some(WorkloadReason::LegacyRequestUnverifiable));
                assert_eq!(error.request_id(), Some("legacy-id"));
                assert_eq!($transport.requests().len(), 1);
            }
            "work_budget" => {
                $transport.push_response(TransportResponse::json(
                    StatusCode::TOO_MANY_REQUESTS, &wire["work_budget"]
                ).unwrap());
                let op = $client.backups().submit(BackupRequest::default()).idempotency_key("existing");
                let error = $finish!(op.send()).unwrap_err();
                assert_eq!(error.workload_reason(), Some(WorkloadReason::TaskCapacityCumulativeWork));
                assert_eq!($transport.requests().len(), 1);
            }
            "capacity" => {
                let mut response =
                    TransportResponse::json(StatusCode::SERVICE_UNAVAILABLE, &wire["capacity"])
                        .unwrap();
                response
                    .headers
                    .insert("x-correlation-id", "example-correlation".parse().unwrap());
                response
                    .headers
                    .insert("retry-after", "19".parse().unwrap());
                $transport.push_response(response);
                let error = $finish!($client.tasks().get(id)).unwrap_err();
                assert_eq!(
                    error.workload_reason(),
                    Some(WorkloadReason::ApiCapacityReconciliationRequired)
                );
                assert_eq!(error.api_response().unwrap().retryable, Some(true));
                assert_eq!(error.retry_after(), Some(Duration::from_secs(19)));
                assert_eq!(error.correlation_id(), Some("example-correlation"));
                assert!(!format!("{error:?}").contains("example-correlation"));
            }
            case @ ("expired_details" | "changed_request" | "reserved_key") => {
                let fixtures: Value =
                    serde_json::from_str(include_str!("../fixtures/task_submission_outcomes.json"))
                        .unwrap();
                let status = StatusCode::from_u16(
                    u16::try_from(fixtures[case]["status"].as_u64().unwrap()).unwrap(),
                )
                .unwrap();
                $transport
                    .push_response(TransportResponse::json(status, &fixtures[case]["body"]).unwrap());
                let op = $client
                    .backups()
                    .submit(BackupRequest::default())
                    .idempotency_key("same");
                let error = $finish!(op.send()).unwrap_err();
                assert_eq!(error.status(), Some(status));
                assert!(error.workload_reason().is_some());
                assert_eq!(
                    error.expired_task_receipt().is_some(),
                    case == "expired_details"
                );
                assert_eq!($transport.requests().len(), 1);
            }
            case @ ("large" | "empty") => {
                let len = if case == "empty" { 0 } else { 4 * 1024 * 1024 };
                $transport.push_response(artifact(vec![0; len]));
                let stream = $finish!($client.backups().output_stream(id)).unwrap();
                assert_eq!($transport.requests()[0].headers["accept-encoding"], "identity");
                assert!(stream.expected_sha256().is_some());
                let mut sink = vec![];
                assert_eq!(
                    $finish!(stream.download_to(&mut sink)).unwrap(),
                    len as u64
                );
                assert_eq!(sink.len(), len);
                assert_eq!(
                    $transport.requests()[0].url.path(),
                    "/api/v1/backups/42/output"
                );
            }
            case @ ("corrupt" | "truncated") => {
                let mut output = artifact(vec![1, 2, 3]);
                if case == "corrupt" {
                    output.body[1] = 5;
                } else {
                    output.body.pop();
                }
                $transport.push_response(output);
                let stream = $finish!($client.exports().output_stream(id)).unwrap();
                let dir = tempfile::tempdir().unwrap();
                let path = dir.path().join("output");
                std::fs::write(&path, b"existing").unwrap();
                assert!($finish!(stream.download_to_path(&path)).is_err());
                assert_eq!(std::fs::read(path).unwrap(), b"existing");
                assert_eq!($transport.requests().len(), 1);
            }
            "malformed_hex" => {
                let mut output = TransportResponse::empty(StatusCode::OK);
                output.headers.insert("x-hubuum-backup-sha256", "+0".repeat(32).parse().unwrap());
                $transport.push_response(output);
                assert!($finish!($client.backups().output_stream(id)).is_err());
            }
            "expired" => {
                $transport.push_response(TransportResponse::empty(StatusCode::GONE));
                let err = $finish!($client.exports().output_stream(id))
                    .err()
                    .unwrap();
                assert_eq!(err.status(), Some(StatusCode::GONE));
            }
            _ => unreachable!(),
        }
    }};
}

#[rstest::rstest]
#[case::discovery("discovery")]
#[case::partial_discovery("partial_discovery")]
#[case::task_only("task_only")]
#[case::work_budget("work_budget")]
#[case::waiting("waiting")]
#[case::reused_id("reused_id")]
#[case::missing_identity("missing_identity")]
#[case::wrong_id("wrong_id")]
#[case::submitted_identity("submitted_identity")]
#[case::mismatched_reason("mismatched_reason")]
#[case::archive_discovery("archive_discovery")]
#[case::history_expiry("history_expiry")]
#[case::legacy_request("legacy_request")]
#[case::malformed_hex("malformed_hex")]
#[case::capacity("capacity")]
#[case::expired_details("expired_details")]
#[case::changed_request("changed_request")]
#[case::reserved_key("reserved_key")]
#[case::large("large")]
#[case::empty("empty")]
#[case::corrupt("corrupt")]
#[case::truncated("truncated")]
#[case::expired("expired")]
fn blocking_workload(#[case] case: &str) {
    macro_rules! finish {
        ($request:expr) => {
            $request
        };
    }
    let transport = MockTransport::default();
    let client = blocking::Client::builder(BaseUrl::new("https://example.invalid").unwrap())
        .with_transport(Arc::new(transport.clone()))
        .retry_policy(if case == "capacity" {
            RetryPolicy::disabled()
        } else {
            RetryPolicy::default()
        })
        .build()
        .unwrap()
        .authenticate(Token::new("original-bearer"));
    scenario!(client, transport, finish, case);
}

#[rstest::rstest]
#[case::discovery("discovery")]
#[case::partial_discovery("partial_discovery")]
#[case::task_only("task_only")]
#[case::work_budget("work_budget")]
#[case::waiting("waiting")]
#[case::reused_id("reused_id")]
#[case::missing_identity("missing_identity")]
#[case::wrong_id("wrong_id")]
#[case::submitted_identity("submitted_identity")]
#[case::mismatched_reason("mismatched_reason")]
#[case::archive_discovery("archive_discovery")]
#[case::history_expiry("history_expiry")]
#[case::legacy_request("legacy_request")]
#[case::malformed_hex("malformed_hex")]
#[case::capacity("capacity")]
#[case::expired_details("expired_details")]
#[case::changed_request("changed_request")]
#[case::reserved_key("reserved_key")]
#[case::large("large")]
#[case::empty("empty")]
#[case::corrupt("corrupt")]
#[case::truncated("truncated")]
#[case::expired("expired")]
#[tokio::test]
async fn async_workload(#[case] case: &str) {
    macro_rules! finish {
        ($request:expr) => {
            $request.await
        };
    }
    let transport = MockTransport::default();
    let client = Client::builder(BaseUrl::new("https://example.invalid").unwrap())
        .with_transport(Arc::new(transport.clone()))
        .retry_policy(if case == "capacity" {
            RetryPolicy::disabled()
        } else {
            RetryPolicy::default()
        })
        .build()
        .unwrap()
        .authenticate(Token::new("original-bearer"));
    scenario!(client, transport, finish, case);
}

#[rstest::rstest]
#[case::budget("work_budget", 1)]
#[case::transient("resident", 3)]
fn blocking_admission_retry(#[case] reason: &str, #[case] calls: usize) {
    let server = httpmock::MockServer::start();
    let attempt = server.mock(|when, then| {
        when.method("POST")
            .path("/api/v1/backups")
            .header("idempotency-key", "same");
        then.status(429).json_body(workload()[reason].clone());
    });
    let client = blocking::Client::builder(BaseUrl::new(server.base_url()).unwrap())
        .build()
        .unwrap()
        .authenticate(Token::new("original-bearer"));
    let error = client
        .backups()
        .submit(BackupRequest::default())
        .idempotency_key("same")
        .send()
        .unwrap_err();
    assert_eq!(error.status(), Some(StatusCode::TOO_MANY_REQUESTS));
    attempt.assert_calls(calls);
}

#[rstest::rstest]
#[case::budget("work_budget", 1)]
#[case::transient("resident", 3)]
#[tokio::test]
async fn async_admission_retry(#[case] reason: &str, #[case] calls: usize) {
    let server = httpmock::MockServer::start();
    let attempt = server.mock(|when, then| {
        when.method("POST")
            .path("/api/v1/backups")
            .header("idempotency-key", "same");
        then.status(429).json_body(workload()[reason].clone());
    });
    let client = Client::builder(BaseUrl::new(server.base_url()).unwrap())
        .build()
        .unwrap()
        .authenticate(Token::new("original-bearer"));
    let error = client
        .backups()
        .submit(BackupRequest::default())
        .idempotency_key("same")
        .send()
        .await
        .unwrap_err();
    assert_eq!(error.status(), Some(StatusCode::TOO_MANY_REQUESTS));
    attempt.assert_calls(calls);
}
