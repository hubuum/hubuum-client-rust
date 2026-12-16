use base64::{Engine, engine::general_purpose::STANDARD};
use hubuum_client::{
    ApiError, BackupRequest, BaseUrl, Client, LifecycleAvailability, MockTransport, RetryPolicy,
    TaskActivity, TaskId, TaskStatus, Token, TransportResponse, WorkloadReason, blocking,
};
use reqwest::StatusCode;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{sync::Arc, time::Duration};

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
#[case::waiting("waiting")]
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
#[case::waiting("waiting")]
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
