use crate::types::{
    ComputationRevision, ExportScopeKind, ImportAtomicity, ImportCollisionPolicy,
    ImportPermissionPolicy, SchemaWorkKind, SchemaWorkStatus, TaskOutputDiscoveryState,
    TaskRemoteSideEffectState, TaskTerminalReason, TaskTraceId,
};
use crate::types::{
    EventNotificationPreview, EventNotificationRequest, QueryUsageAnalysisRequest,
    QueryUsageAnalysisResponse, QueryUsageCreateRequest, QueryUsageDeclarationId,
    QueryUsageReplaceRequest, QueryUsageResponse, ResourceRevision, SystemEventSubscription,
};
use crate::types::{StructuredSearchEvent, StructuredSearchRequest, StructuredSearchResponse};
use crate::{ClassRelationId, ObjectRelationId};
use crate::{CollectionEventSink, EventSinkId};
use crate::{CredentialActivityPageOptions, CredentialActivityResponse, TokenId};
use crate::{
    HistoricalClassObjects, HistoricalComputedValues, HistoricalRelationships, HistoryId,
    HistoryMarker, HistoryPage, HistoryTimelineOptions, ObjectHistoryOptions,
    RelationHistoryOptions,
};
use crate::{SearchHydrationRequest, SearchHydrationResponse};
use log::{debug, trace};
use reqwest::blocking::Response;
use secrecy::SecretString;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::borrow::Cow;
use std::marker::PhantomData;
use std::sync::{Arc, OnceLock};

use super::diagnostics::{self, TraceSpan};
use super::{
    Authenticated, ClientCore, GetID, IntoQueryFilters, Unauthenticated, UrlParams, shared,
};
use crate::endpoints::Endpoint;
use crate::errors::ApiError;
use crate::resources::{
    ApiResource, Class, ClassId, ClassPatch, ClassRelation, ClassWithPath, Collection,
    CollectionId, EventSink, ExportTemplate, ExportTemplateId, Group, GroupId,
    GroupPermissionsResult, Object, ObjectAggregateDimension, ObjectAggregateMeasure,
    ObjectAggregateRow, ObjectAggregateSort, ObjectDataPatchDocument, ObjectId, ObjectPatch,
    ObjectPost, ObjectRelation, ObjectWithPath, RelatedClassGraph, RelatedObjectGraph, User,
    UserId,
};
use crate::resources::{
    MeResponse, PrincipalCollectionPermissions, PrincipalTokenMetadata, RemoteTarget,
    RemoteTargetId, ServiceAccount,
};
use crate::types::{
    AuthProvidersResponse, AuthenticationBrowserOrigin, BackupDocument, BackupRequest, BaseUrl,
    ClassComputationState, ClassHistory, ClassSchemaResponse, ClearRateLimitResponse, ClientConfig,
    CollectionHistory, ComplianceStatus, ComputedFieldDefinition, ComputedFieldDefinitionId,
    ComputedFieldDefinitionPatch, ComputedFieldDefinitionRequest, ComputedFieldDeleteResponse,
    ComputedFieldListResponse, ComputedFieldMutationResponse, ComputedFieldPreviewRequest,
    ComputedFieldPreviewResponse, ComputedFieldSelector, ComputedObject, CountsResponse,
    Credentials, DbStateResponse, EventDelivery, EventDeliveryHealthResponse, EventDeliveryId,
    EventDeliveryUpdateResponse, EventResponse, EventSubscription, EventSubscriptionId,
    ExportContentType, ExportJsonResponse, ExportRequest, ExportResult, ExportTemplateHistory,
    ExportTemplateRunRequest, FilterOperator, FullCollectionHistory, FullDbStateResponse,
    FullImportRequest, HubuumDateTime, ImportRequest, ImportRequestPayload, ImportRunResult,
    ImportTaskResultResponse, LoginRateLimitState, LogoutTokenRequest, NewEventSubscription,
    ObjectHistory, PersonalComputedFieldDefinitionRequest, PrincipalId, PrincipalSettings,
    PrincipalSettingsPatchDocument, PrincipalSettingsResponse, ProbeResponse,
    ReleaseRateLimitResponse, RemoteTargetHistory, RestoreCapability, RestoreConfirmRequest,
    RestoreId, RestoreStageResponse, Revisioned, RunningConfig, SchemaActivationRequest,
    SchemaActivationResponse, SchemaCompliancePage, SchemaPageOptions, SchemaRepairReportRequest,
    SchemaRevision, SchemaRevisionResponse, SchemaStageRequest, SchemaWorkResponse,
    SearchSseDecoder, SortDirection, TaskCancelRequest, TaskEventResponse, TaskId, TaskKind,
    TaskQueueStateResponse, TaskResponse, TaskStatus, Token, TypedObject, UnifiedSearchEvent,
    UnifiedSearchKind, UnifiedSearchResponse, UpdateEventSubscription,
};
use crate::types::{
    CredentialApprovalId, CredentialApprovalRecord, CredentialApprovalRequest, CredentialOperation,
    EntityTag,
};
use crate::{QueryFilter, RelatedObjectFilter};

#[derive(Deserialize, Debug)]
struct DeleteResponse;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmptyPostParams;

pub struct ExportOutputReader {
    integrity: shared::Integrity,
    pub content_type: ExportContentType,
    pub content_length: Option<u64>,
    body: StreamingResponse,
}

impl std::io::Read for ExportOutputReader {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        if self.integrity.done() {
            return self.integrity.finish().map(|()| 0);
        }
        let n = std::io::Read::read(&mut self.body, buffer).inspect_err(|e| {
            if e.kind() != std::io::ErrorKind::Interrupted {
                self.integrity.fail();
            }
        })?;
        if n == 0 {
            self.integrity.finish()?;
        } else {
            self.integrity.update(&buffer[..n])?;
        }
        Ok(n)
    }
}

impl ExportOutputReader {
    pub fn download_to<W: std::io::Write>(mut self, writer: &mut W) -> Result<u64, ApiError> {
        self.integrity.require_fresh()?;
        let written = std::io::copy(&mut self, writer)?;
        writer.flush()?;
        Ok(written)
    }

    /// Downloads into a temporary sibling file and atomically replaces the
    /// destination only after the complete response has been flushed.
    ///
    /// This does not synchronize the file or its containing directory to
    /// durable storage.
    pub fn download_to_path(self, path: impl AsRef<std::path::Path>) -> Result<u64, ApiError> {
        let path = path.as_ref();
        let mut temporary = shared::temporary_download_file(path)?;
        let written = self.download_to(temporary.as_file_mut())?;
        shared::persist_download_file(temporary, path)?;
        Ok(written)
    }
}

#[cfg(test)]
mod download_tests {
    use super::{ExportOutputReader, StreamingResponse};
    use crate::{ApiError, ExportContentType};

    struct InterruptedReader {
        returned_partial_chunk: bool,
    }

    impl std::io::Read for InterruptedReader {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            if self.returned_partial_chunk {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::ConnectionReset,
                    "stream interrupted",
                ));
            }

            self.returned_partial_chunk = true;
            let chunk = b"partial";
            buffer[..chunk.len()].copy_from_slice(chunk);
            Ok(chunk.len())
        }
    }

    fn output(body: impl std::io::Read + Send + Sync + 'static) -> ExportOutputReader {
        ExportOutputReader {
            content_type: ExportContentType::default(),
            integrity: super::shared::Integrity::default(),
            content_length: None,
            body: StreamingResponse {
                status: reqwest::StatusCode::OK,
                headers: reqwest::header::HeaderMap::new(),
                content_length: None,
                body: Box::new(body),
            },
        }
    }

    fn assert_only_destination_remains(directory: &std::path::Path, destination: &std::path::Path) {
        let entries = std::fs::read_dir(directory)
            .expect("temporary directory should remain readable")
            .map(|entry| entry.expect("directory entry should be readable").path())
            .collect::<Vec<_>>();
        assert_eq!(entries, [destination]);
    }

    #[test]
    fn failed_path_download_preserves_destination_and_removes_temporary_file() {
        let directory = tempfile::tempdir().expect("temporary directory should be created");
        let destination = directory.path().join("export.json");
        std::fs::write(&destination, b"existing").expect("fixture should be written");
        let reader = output(InterruptedReader {
            returned_partial_chunk: false,
        });

        let error = reader
            .download_to_path(&destination)
            .expect_err("interrupted download should fail");

        assert!(matches!(error, ApiError::Io(_)));
        assert_eq!(std::fs::read(&destination).unwrap(), b"existing");
        assert_only_destination_remains(directory.path(), &destination);
    }

    #[test]
    fn successful_path_download_atomically_replaces_destination() {
        let directory = tempfile::tempdir().expect("temporary directory should be created");
        let destination = directory.path().join("export.json");
        std::fs::write(&destination, b"existing").expect("fixture should be written");
        let reader = output(std::io::Cursor::new(b"replacement contents"));

        let written = reader
            .download_to_path(&destination)
            .expect("download should succeed");

        assert_eq!(written, 20);
        assert_eq!(
            std::fs::read(&destination).unwrap(),
            b"replacement contents"
        );
        assert_only_destination_remains(directory.path(), &destination);
    }
}

#[derive(Debug, Clone)]
struct ClientRuntime {
    request_timeout: std::time::Duration,
    wait_budget: Option<shared::WaitDeadline>,
    http_client: reqwest::blocking::Client,
    transport: Option<Arc<dyn super::transport::BlockingTransport>>,
    base_url: BaseUrl,
    options: shared::ClientOptions,
}

/// Blocking Hubuum client.
///
/// Clones share the immutable HTTP runtime and configuration.
#[derive(Debug, Clone)]
pub struct Client<S> {
    runtime: Arc<ClientRuntime>,
    state: S,
}

#[cfg(test)]
mod runtime_sharing_tests {
    use std::sync::Arc;

    use super::Client;
    use crate::Token;

    #[test]
    fn clones_and_authentication_share_runtime() {
        let client = Client::builder_from_url("https://example.invalid")
            .expect("base URL should be valid")
            .build()
            .expect("client should build");
        let authenticated = client.authenticate(Token::new("secret"));
        let cloned = authenticated.clone();

        assert!(Arc::ptr_eq(&client.runtime, &authenticated.runtime));
        assert!(Arc::ptr_eq(&authenticated.runtime, &cloned.runtime));
    }
}

#[derive(Debug, Clone)]
pub struct ClientBuilder {
    base_url: BaseUrl,
    validate_server_certificate: bool,
    timeout: Option<std::time::Duration>,
    user_agent: Option<String>,
    http_client: Option<reqwest::blocking::Client>,
    transport: Option<Arc<dyn super::transport::BlockingTransport>>,
    options: shared::ClientOptions,
}

impl ClientBuilder {
    fn new(base_url: BaseUrl) -> Self {
        Self {
            base_url,
            validate_server_certificate: true,
            timeout: None,
            user_agent: None,
            http_client: None,
            transport: None,
            options: shared::ClientOptions::default(),
        }
    }

    pub fn validate_certs(mut self, validate: bool) -> Self {
        self.validate_server_certificate = validate;
        self
    }

    pub fn timeout(mut self, timeout: std::time::Duration) -> Self {
        self.timeout = Some(timeout);
        self.options.authentication_request_timeout =
            timeout.min(std::time::Duration::from_secs(30));
        self
    }

    /// Pin the public origin allowed in hosted verification links. All HTTP
    /// requests continue to use the configured API base URL.
    pub fn authentication_browser_origin(mut self, origin: AuthenticationBrowserOrigin) -> Self {
        self.options.authentication_browser_origin = Some(origin);
        self
    }

    pub fn user_agent(mut self, user_agent: impl Into<String>) -> Self {
        self.user_agent = Some(user_agent.into());
        self
    }

    /// Use a preconfigured blocking reqwest client. TLS, proxy, redirect, and
    /// pool settings on this client take precedence over the corresponding
    /// builder options.
    pub fn with_http_client(mut self, http_client: reqwest::blocking::Client) -> Self {
        self.http_client = Some(http_client);
        self
    }

    pub fn with_transport(
        mut self,
        transport: Arc<dyn super::transport::BlockingTransport>,
    ) -> Self {
        self.transport = Some(transport);
        self
    }

    pub fn max_response_body_bytes(mut self, limit: usize) -> Self {
        self.options.max_response_body_bytes = limit;
        self
    }

    pub fn max_error_body_bytes(mut self, limit: usize) -> Self {
        self.options.max_error_body_bytes = limit;
        self
    }

    pub fn retry_policy(mut self, retry_policy: shared::RetryPolicy) -> Self {
        self.options.retry_policy = retry_policy;
        self
    }

    pub fn auto_pagination_limits(mut self, max_pages: usize, max_items: usize) -> Self {
        self.options.max_auto_pages = max_pages;
        self.options.max_auto_items = max_items;
        self
    }

    pub fn build(self) -> Result<Client<Unauthenticated>, ApiError> {
        let http_client = match self.http_client {
            Some(http_client) => http_client,
            None => {
                let mut builder =
                    reqwest::blocking::Client::builder()
                        .danger_accept_invalid_certs(!self.validate_server_certificate)
                        .redirect(reqwest::redirect::Policy::none())
                        .user_agent(self.user_agent.unwrap_or_else(|| {
                            format!("hubuum-client/{}", env!("CARGO_PKG_VERSION"))
                        }));
                if let Some(timeout) = self.timeout {
                    builder = builder.timeout(timeout);
                }
                builder.build()?
            }
        };

        Ok(Client {
            runtime: Arc::new(ClientRuntime {
                // Match reqwest's blocking default when applying a shorter wait budget.
                request_timeout: self.timeout.unwrap_or(std::time::Duration::from_secs(30)),
                wait_budget: None,
                http_client,
                transport: self.transport,
                base_url: self.base_url,
                options: self.options,
            }),
            state: Unauthenticated,
        })
    }
}

impl<S> ClientCore for Client<S> {
    fn build_url(&self, endpoint: &Endpoint, url_params: &UrlParams) -> String {
        shared::build_url(self.base_url(), endpoint, url_params)
    }
}

impl<S> Client<S> {
    /// API base URL used by this client.
    pub fn base_url(&self) -> &BaseUrl {
        &self.runtime.base_url
    }

    /// Underlying reusable blocking HTTP client.
    pub fn http_client(&self) -> &reqwest::blocking::Client {
        &self.runtime.http_client
    }

    fn transport(&self) -> Option<&Arc<dyn super::transport::BlockingTransport>> {
        self.runtime.transport.as_ref()
    }

    fn options(&self) -> &shared::ClientOptions {
        &self.runtime.options
    }

    pub fn retry_policy(&self) -> &shared::RetryPolicy {
        &self.options().retry_policy
    }

    /// Fetch the server's unauthenticated client capability configuration.
    pub fn config(&self) -> Result<ClientConfig, ApiError> {
        TraceSpan::request(
            "config",
            &reqwest::Method::GET,
            Endpoint::ClientConfig.path(),
        )
        .run(|| {
            let url = self.build_url(&Endpoint::ClientConfig, &UrlParams::default());
            let raw = if let Some(transport) = self.transport() {
                let plan =
                    shared::build_unauthenticated_request_plan(&reqwest::Method::GET, &url, &[])?;
                let response = self.execute_transport_with_retry(
                    &reqwest::Method::GET,
                    false,
                    transport.as_ref(),
                    plan,
                )?;
                shared::process_transport_response(
                    &reqwest::Method::GET,
                    &url,
                    response,
                    self.options(),
                )?
            } else {
                let response = self.send_with_retry(
                    &reqwest::Method::GET,
                    false,
                    self.http_client().get(&url),
                )?;
                let response = self.check_success(&reqwest::Method::GET, &url, response)?;
                let status = response.status();
                let body =
                    shared::read_blocking_body(response, self.options().max_response_body_bytes)?;
                shared::RawResponse {
                    status,
                    body,
                    etag: None,
                    next_cursor: None,
                    total_count: None,
                    page_limit: None,
                    content_type: None,
                }
            };

            shared::parse_response(&reqwest::Method::GET, raw.status, raw.body)?.ok_or_else(|| {
                ApiError::EmptyResult("Client configuration returned an empty response".into())
            })
        })
    }

    /// Fetch Prometheus exposition text from the server's default `/metrics`
    /// path without bearer authentication.
    pub fn metrics(&self) -> Result<String, ApiError> {
        self.metrics_at(crate::types::DEFAULT_METRICS_PATH)
    }

    /// Fetch Prometheus exposition text from a configured metrics path without
    /// bearer authentication.
    ///
    /// Use `RunningConfig::server.metrics_path` when the server does not use
    /// its default `/metrics` path. The path remains constrained to the
    /// configured base URL.
    pub fn metrics_at(&self, path: impl AsRef<str>) -> Result<String, ApiError> {
        TraceSpan::request("metrics", &reqwest::Method::GET, "(custom metrics route)").run(|| {
            let url = shared::build_relative_url(self.base_url(), path.as_ref(), &[])?;
            let request_url = url.to_string();

            if let Some(transport) = self.transport() {
                let plan = shared::build_unauthenticated_request_plan(
                    &reqwest::Method::GET,
                    &request_url,
                    &[],
                )?;
                let response = self.execute_transport_with_retry(
                    &reqwest::Method::GET,
                    false,
                    transport.as_ref(),
                    plan,
                )?;
                return Ok(shared::process_transport_response(
                    &reqwest::Method::GET,
                    &request_url,
                    response,
                    self.options(),
                )?
                .body);
            }

            debug!("GET {}", shared::redacted_url_for_log(&request_url));
            let request = self.http_client().get(&request_url);
            let response = self.send_with_retry(&reqwest::Method::GET, false, request)?;
            let response = self.check_success(&reqwest::Method::GET, &request_url, response)?;
            shared::read_blocking_body(response, self.options().max_response_body_bytes)
        })
    }

    /// Inspect a staged restore using only its one-time capability.
    ///
    /// This is available in both authentication states because a successful
    /// restore invalidates the bearer token that originally staged it.
    pub fn restore_status(
        &self,
        restore_id: impl Into<RestoreId>,
        capability: &RestoreCapability,
    ) -> Result<RestoreStageResponse, ApiError> {
        TraceSpan::request(
            "restore_status",
            &reqwest::Method::GET,
            Endpoint::RestoreStatus.path(),
        )
        .run(|| {
            let restore_id = restore_id.into();
            let url_params = vec![(Cow::Borrowed("restore_id"), restore_id.to_string().into())];
            let request_url = shared::build_request_url(
                &reqwest::Method::GET,
                self.build_url(&Endpoint::RestoreStatus, &url_params),
                &url_params,
                vec![],
            )?;
            let headers = [(
                "X-Hubuum-Restore-Capability",
                capability.as_str().to_owned(),
            )];

            let raw = if let Some(transport) = self.transport() {
                let plan = shared::build_unauthenticated_request_plan(
                    &reqwest::Method::GET,
                    &request_url,
                    &headers,
                )?;
                let response = self.execute_transport_with_retry(
                    &reqwest::Method::GET,
                    false,
                    transport.as_ref(),
                    plan,
                )?;
                shared::process_transport_response(
                    &reqwest::Method::GET,
                    &request_url,
                    response,
                    self.options(),
                )?
            } else {
                debug!("GET {}", shared::redacted_url_for_log(&request_url));
                let request = self
                    .runtime
                    .http_client
                    .get(&request_url)
                    .header(headers[0].0, shared::sensitive_header_value(&headers[0].1)?);
                let response = self.send_with_retry(&reqwest::Method::GET, false, request)?;
                let response = self.check_success(&reqwest::Method::GET, &request_url, response)?;
                let status = response.status();
                let (next_cursor, total_count, page_limit, content_type) =
                    shared::response_metadata(response.headers());
                let etag = shared::response_etag(response.headers())?;
                let body =
                    shared::read_blocking_body(response, self.options().max_response_body_bytes)?;
                shared::RawResponse {
                    status,
                    body,
                    etag,
                    next_cursor,
                    total_count,
                    page_limit,
                    content_type,
                }
            };

            shared::parse_response(&reqwest::Method::GET, raw.status, raw.body)?
                .ok_or_else(|| ApiError::EmptyResult("Restore status returned empty result".into()))
        })
    }
}

trait ResponseHandler {
    fn check_success(
        &self,
        method: &reqwest::Method,
        url: &str,
        response: Response,
    ) -> Result<Response, ApiError>;
}

impl<T> ResponseHandler for Client<T> {
    fn check_success(
        &self,
        method: &reqwest::Method,
        url: &str,
        response: Response,
    ) -> Result<Response, ApiError> {
        if !response.status().is_success() {
            let headers = response.headers().clone();
            let status = response.status();
            let body =
                shared::read_blocking_body_preview(response, self.options().max_error_body_bytes);
            let error_message = shared::parse_http_error_message(&body);
            return Err(ApiError::HttpWithBody {
                method: method.clone(),
                url: url.to_string(),
                status,
                message: error_message,
                body,
            }
            .with_workload_headers(&headers));
        }
        Ok(response)
    }
}

impl<S> Client<S> {
    fn retry_backoff(&self, attempt: usize, delay: std::time::Duration) -> Result<(), ApiError> {
        let delay = match self.runtime.wait_budget {
            Some(budget) => budget.bound(delay)?,
            None => delay,
        };
        diagnostics::backoff(attempt, delay);
        Ok(())
    }

    fn send_with_retry(
        &self,
        method: &reqwest::Method,
        has_idempotency_key: bool,
        request: reqwest::blocking::RequestBuilder,
    ) -> Result<Response, ApiError> {
        let policy = &self.options().retry_policy;
        let attempts = if shared::is_replay_safe(method, has_idempotency_key) {
            policy.max_attempts.max(1)
        } else {
            1
        };

        for attempt in 1..=attempts {
            let Some(attempt_request) = request.try_clone() else {
                return Ok(TraceSpan::attempt(method, attempt, "reqwest").send(|| request.send())?);
            };
            let attempt_request = match self.runtime.wait_budget {
                Some(budget) => {
                    attempt_request.timeout(budget.bound(self.runtime.request_timeout)?)
                }
                None => attempt_request,
            };
            match TraceSpan::attempt(method, attempt, "reqwest").send(|| attempt_request.send()) {
                Ok(response)
                    if attempt < attempts && policy.should_retry_status(response.status()) =>
                {
                    let delay = policy.delay(attempt, Some(response.headers()));
                    if response.status() == reqwest::StatusCode::TOO_MANY_REQUESTS {
                        let url = response.url().clone();
                        shared::check_capacity_retry(self.check_success(
                            method,
                            url.as_str(),
                            response,
                        ))?;
                    }
                    self.retry_backoff(attempt, delay)?;
                }
                Ok(response) => return Ok(response),
                Err(_error) if attempt < attempts => {
                    let delay = policy.delay(attempt, None);
                    self.retry_backoff(attempt, delay)?;
                }
                Err(error) => {
                    return Err(ApiError::retry_exhausted(attempts, error));
                }
            }
        }

        unreachable!("retry loop always returns")
    }

    fn execute_transport_with_retry(
        &self,
        method: &reqwest::Method,
        has_idempotency_key: bool,
        transport: &dyn super::transport::BlockingTransport,
        request: super::transport::RequestPlan,
    ) -> Result<super::transport::TransportResponse, ApiError> {
        let policy = &self.options().retry_policy;
        let attempts = if shared::is_replay_safe(method, has_idempotency_key) {
            policy.max_attempts.max(1)
        } else {
            1
        };

        for attempt in 1..=attempts {
            if let Some(budget) = self.runtime.wait_budget {
                budget.remaining()?;
            }
            match TraceSpan::attempt(method, attempt, "custom")
                .send(|| transport.execute(request.clone()))
            {
                Ok(response)
                    if attempt < attempts && policy.should_retry_status(response.status) =>
                {
                    let delay = policy.delay(attempt, Some(&response.headers));
                    if response.status == reqwest::StatusCode::TOO_MANY_REQUESTS {
                        shared::check_capacity_retry(shared::check_transport_response_success(
                            method,
                            request.url.as_str(),
                            response,
                            self.options().max_error_body_bytes,
                        ))?;
                    }
                    self.retry_backoff(attempt, delay)?;
                }
                Ok(response) => return Ok(response),
                Err(_error) if attempt < attempts => {
                    self.retry_backoff(attempt, policy.delay(attempt, None))?;
                }
                Err(error) => {
                    return Err(ApiError::RetryExhausted {
                        attempts,
                        last_error: error.to_string(),
                    });
                }
            }
        }

        unreachable!("retry loop always returns")
    }
}

impl<S> Client<S> {
    // Session exchange requests never enter the retry pipeline. A lost response
    // may already have consumed the single-use credential.
    fn exchange_session<T: Serialize>(
        &self,
        endpoint: &Endpoint,
        body: &T,
    ) -> Result<super::sessions::SessionPair, ApiError> {
        let url = self.build_url(endpoint, &UrlParams::default());
        let bytes = if let Some(transport) = self.transport() {
            let plan = shared::build_unauthenticated_json_request_plan(
                &reqwest::Method::POST,
                &url,
                body,
                &[],
            )?;
            let response = transport.execute(plan)?;
            shared::process_transport_response(
                &reqwest::Method::POST,
                &url,
                response,
                self.options(),
            )?
            .body
        } else {
            let response = self.http_client().post(&url).json(body).send()?;
            let response = self.check_success(&reqwest::Method::POST, &url, response)?;
            shared::read_blocking_body(response, self.options().max_response_body_bytes)?
        };
        super::sessions::SessionPair::decode(bytes.as_bytes())
    }
}

impl Client<Authenticated> {
    /// Advisory declarations and read-only administrative analysis for one class.
    pub fn class_query_usage(&self, class_id: impl Into<ClassId>) -> ClassQueryUsage {
        ClassQueryUsage {
            client: self.clone(),
            class_id: class_id.into(),
        }
    }

    /// Administrator-only system notification subscriptions.
    pub fn system_event_subscriptions(&self) -> SystemEventSubscriptions {
        SystemEventSubscriptions {
            client: self.clone(),
        }
    }

    /// Access optional fresh password approvals for credential management.
    pub fn credential_approvals(&self) -> CredentialApprovals {
        CredentialApprovals {
            client: self.clone(),
        }
    }

    pub fn users(&self) -> Resource<User> {
        Resource::new(self.clone(), UrlParams::default())
    }

    pub fn service_accounts(&self) -> Resource<ServiceAccount> {
        Resource::new(self.clone(), UrlParams::default())
    }

    pub fn remote_targets(&self) -> Resource<RemoteTarget> {
        Resource::new(self.clone(), UrlParams::default())
    }

    /// Discover and manage collection-owned destinations on server v0.0.18 and newer.
    pub fn collection_event_sinks(
        &self,
        collection_id: impl Into<CollectionId>,
    ) -> Resource<CollectionEventSink> {
        Resource::new(
            self.clone(),
            vec![("collection_id", collection_id.into().to_string())],
        )
    }

    pub fn event_sinks(&self) -> Resource<EventSink> {
        Resource::new(self.clone(), UrlParams::default())
    }

    pub fn events(&self) -> EventListRequest {
        EventListRequest::new(self.clone(), Endpoint::Events, UrlParams::default())
    }

    pub fn user_events(&self, user_id: impl Into<UserId>) -> EventListRequest {
        let user_id = user_id.into();
        EventListRequest::new(
            self.clone(),
            Endpoint::UserEvents,
            vec![(Cow::Borrowed("user_id"), user_id.to_string().into())],
        )
    }

    pub fn group_events(&self, group_id: impl Into<GroupId>) -> EventListRequest {
        let group_id = group_id.into();
        EventListRequest::new(
            self.clone(),
            Endpoint::GroupEvents,
            vec![(Cow::Borrowed("group_id"), group_id.to_string().into())],
        )
    }

    pub fn event_deliveries(&self) -> EventDeliveries {
        EventDeliveries::new(self.clone())
    }

    pub fn classes(&self) -> Resource<Class> {
        Resource::new(self.clone(), UrlParams::default())
    }

    /// Address a class by its exact natural key, including numeric-looking names.
    pub fn class_by_name(&self, class_name: impl Into<String>) -> ClassNameScope {
        ClassNameScope::new(self.clone(), class_name.into())
    }

    pub fn collections(&self) -> Resource<Collection> {
        Resource::new(self.clone(), UrlParams::default())
    }

    pub fn collection(&self, collection_id: impl Into<CollectionId>) -> CollectionScope {
        CollectionScope {
            client: self.clone(),
            collection_id: collection_id.into(),
        }
    }

    pub fn collection_events(&self, collection_id: impl Into<CollectionId>) -> EventListRequest {
        let collection_id = collection_id.into();
        EventListRequest::new(
            self.clone(),
            Endpoint::CollectionEvents,
            vec![(
                Cow::Borrowed("collection_id"),
                collection_id.to_string().into(),
            )],
        )
    }

    pub fn event_subscriptions(
        &self,
        collection_id: impl Into<CollectionId>,
    ) -> EventSubscriptions {
        let collection_id: CollectionId = collection_id.into();
        EventSubscriptions::new(self.clone(), collection_id)
    }

    pub fn groups(&self) -> Resource<Group> {
        Resource::new(self.clone(), UrlParams::default())
    }

    pub fn objects(&self, class_id: impl Into<ClassId>) -> Resource<Object> {
        let class_id = class_id.into();
        Resource::new(self.clone(), vec![("class_id", class_id.to_string())])
    }

    /// Build a permission-scoped aggregate query for objects in one class.
    pub fn object_aggregates(
        &self,
        class_id: impl Into<ClassId>,
    ) -> CursorRequest<ObjectAggregateRow> {
        let class_id = class_id.into();
        CursorRequest::new(
            self.clone(),
            Endpoint::ClassObjectAggregates,
            vec![(Cow::Borrowed("class_id"), class_id.to_string().into())],
        )
    }

    /// Atomically apply an RFC 6902 patch to one object's raw data document.
    pub fn patch_object_data(
        &self,
        class_id: impl Into<ClassId>,
        object_id: impl Into<ObjectId>,
        patch: &ObjectDataPatchDocument,
    ) -> Result<Object, ApiError> {
        patch.validate()?;
        let path = Endpoint::ObjectData
            .path()
            .replace("{class_id}", &class_id.into().to_string())
            .replace("{object_id}", &object_id.into().to_string());
        self.raw(reqwest::Method::PATCH, path)
            .header("Content-Type", "application/json-patch+json")
            .json(patch)?
            .send()
    }

    /// Query objects with shared and personal computed scopes included.
    pub fn computed_objects(&self, class_id: impl Into<ClassId>) -> CursorRequest<ComputedObject> {
        let class_id = class_id.into();
        CursorRequest::new(
            self.clone(),
            Endpoint::Objects,
            vec![(Cow::Borrowed("class_id"), class_id.to_string().into())],
        )
        .query_param("include", "computed")
    }

    /// Fetch one object with shared and personal computed scopes included.
    pub fn computed_object(
        &self,
        class_id: impl Into<ClassId>,
        object_id: impl Into<ObjectId>,
    ) -> Result<ComputedObject, ApiError> {
        let class_id = class_id.into();
        let object_id = object_id.into();
        self.request_with_endpoint::<EmptyPostParams, ComputedObject>(
            reqwest::Method::GET,
            &Endpoint::ObjectsById,
            vec![
                (Cow::Borrowed("class_id"), class_id.to_string().into()),
                (Cow::Borrowed("object_id"), object_id.to_string().into()),
            ],
            vec![QueryFilter::raw("include", "computed")],
            EmptyPostParams,
        )?
        .ok_or_else(|| ApiError::EmptyResult("Computed object returned empty result".into()))
    }

    pub fn computed_fields(&self, class_id: impl Into<ClassId>) -> SharedComputedFields {
        SharedComputedFields::new(self.clone(), class_id.into())
    }

    pub fn personal_computed_fields(&self) -> PersonalComputedFields {
        PersonalComputedFields::new(self.clone())
    }

    pub fn typed_class<T>(&self, class_id: impl Into<ClassId>) -> TypedClass<T> {
        TypedClass {
            client: self.clone(),
            class_id: class_id.into(),
            _phantom: PhantomData,
        }
    }

    pub fn class_events(&self, class_id: impl Into<ClassId>) -> EventListRequest {
        let class_id = class_id.into();
        EventListRequest::new(
            self.clone(),
            Endpoint::ClassEvents,
            vec![(Cow::Borrowed("class_id"), class_id.to_string().into())],
        )
    }

    pub fn object_events(
        &self,
        class_id: impl Into<ClassId>,
        object_id: impl Into<ObjectId>,
    ) -> EventListRequest {
        let class_id = class_id.into();
        let object_id = object_id.into();
        EventListRequest::new(
            self.clone(),
            Endpoint::ObjectEvents,
            vec![
                (Cow::Borrowed("class_id"), class_id.to_string().into()),
                (Cow::Borrowed("object_id"), object_id.to_string().into()),
            ],
        )
    }

    pub fn class_relation(&self) -> Resource<ClassRelation> {
        Resource::new(self.clone(), UrlParams::default())
    }

    pub fn object_relation(&self) -> Resource<ObjectRelation> {
        Resource::new(self.clone(), UrlParams::default())
    }

    /// Execute version 1 structured POST search with typed results or SSE events.
    pub fn structured_search(&self, request: StructuredSearchRequest) -> StructuredSearchOp {
        StructuredSearchOp {
            client: self.clone(),
            request,
        }
    }

    pub fn search(&self, query: impl Into<String>) -> UnifiedSearchRequest {
        UnifiedSearchRequest::new(self.clone(), query.into())
    }

    pub fn export_templates(&self) -> Resource<ExportTemplate> {
        Resource::new(self.clone(), UrlParams::default())
    }

    pub fn templates(&self) -> Resource<ExportTemplate> {
        self.export_templates()
    }

    pub fn export_template_events(
        &self,
        template_id: impl Into<ExportTemplateId>,
    ) -> EventListRequest {
        let template_id = template_id.into();
        EventListRequest::new(
            self.clone(),
            Endpoint::ExportTemplateEvents,
            vec![(Cow::Borrowed("template_id"), template_id.to_string().into())],
        )
    }

    pub fn template_events(&self, template_id: impl Into<ExportTemplateId>) -> EventListRequest {
        self.export_template_events(template_id)
    }

    pub fn remote_target_events(&self, target_id: impl Into<RemoteTargetId>) -> EventListRequest {
        let target_id = target_id.into();
        EventListRequest::new(
            self.clone(),
            Endpoint::RemoteTargetEvents,
            vec![(Cow::Borrowed("target_id"), target_id.to_string().into())],
        )
    }

    pub fn exports(&self) -> Exports {
        Exports::new(self.clone())
    }

    pub fn backups(&self) -> Backups {
        Backups::new(self.clone())
    }

    pub fn restores(&self) -> Restores {
        Restores::new(self.clone())
    }

    pub fn imports(&self) -> Imports {
        Imports::new(self.clone())
    }

    /// Access immutable schema revisions, impact reports, and compliance.
    pub fn class_schema(&self, class_id: impl Into<ClassId>) -> ClassSchema {
        ClassSchema {
            client: self.clone(),
            class_id: class_id.into(),
        }
    }

    pub fn tasks(&self) -> Tasks {
        Tasks::new(self.clone())
    }
}

pub struct QueryPageIterator<T: ApiResource> {
    query: QueryOp<T>,
    pagination: shared::AutoPaginationGuard,
    seen_cursors: std::collections::HashSet<String>,
    pending_error: Option<ApiError>,
    finished: bool,
}

impl<T: ApiResource> QueryPageIterator<T> {
    fn new(query: QueryOp<T>) -> Self {
        let pagination = shared::AutoPaginationGuard::new(query.client.options());
        let seen_cursors = shared::pagination_cursors(&query.query_params);
        Self {
            query,
            pagination,
            seen_cursors,
            pending_error: None,
            finished: false,
        }
    }
}

impl<T: ApiResource> Iterator for QueryPageIterator<T> {
    type Item = Result<shared::Page<T::GetOutput>, ApiError>;

    fn next(&mut self) -> Option<Self::Item> {
        if let Some(error) = self.pending_error.take() {
            self.finished = true;
            return Some(Err(error));
        }
        if self.finished {
            return None;
        }
        if let Err(error) = self.pagination.before_request() {
            self.finished = true;
            return Some(Err(error));
        }

        let result = QueryOp::<T>::with_query_params(
            self.query.client.clone(),
            self.query.url_params.clone(),
            self.query.query_params.clone(),
        )
        .page();
        let page = match result {
            Ok(page) => page,
            Err(error) => {
                self.finished = true;
                return Some(Err(error));
            }
        };
        if let Err(error) = self.pagination.record_page(page.items.len()) {
            self.finished = true;
            return Some(Err(error));
        }

        match page.next_cursor.clone() {
            Some(cursor) => {
                if let Err(error) = shared::advance_cursor(
                    &mut self.query.query_params,
                    &mut self.seen_cursors,
                    cursor,
                ) {
                    self.pending_error = Some(error);
                }
            }
            None => self.finished = true,
        }
        Some(Ok(page))
    }
}

pub struct QueryItemIterator<T: ApiResource> {
    pages: QueryPageIterator<T>,
    current: std::vec::IntoIter<T::GetOutput>,
}

impl<T: ApiResource> Iterator for QueryItemIterator<T> {
    type Item = Result<T::GetOutput, ApiError>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if let Some(item) = self.current.next() {
                return Some(Ok(item));
            }
            match self.pages.next()? {
                Ok(page) => self.current = page.items.into_iter(),
                Err(error) => return Some(Err(error)),
            }
        }
    }
}

pub fn one_or_err<T>(v: Vec<T>) -> Result<T, ApiError> {
    shared::one_or_err(v)
}

mod admin;
pub use admin::*;

mod authentication;
pub use authentication::*;

mod interactions;
pub use interactions::*;

mod security_candidates;

mod computed;
pub use computed::*;

mod events;
pub use events::*;

mod history;
pub use history::*;

mod names;
pub use names::*;

mod pagination;
pub use pagination::*;

mod query;
pub use query::*;

mod request;
pub use request::*;

mod resources;
pub use resources::*;

mod discovery;
pub use discovery::*;
mod schema;
pub use schema::*;

mod search;
pub use search::*;

mod tasks;
pub use tasks::*;

mod transfers;
pub use transfers::*;
