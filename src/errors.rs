use reqwest::StatusCode;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Known workload outcomes. Unrecognized reason strings remain on the error envelope.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, strum::EnumString)]
#[strum(serialize_all = "snake_case")]
pub enum WorkloadReason {
    TaskCapacityDeployment,
    TaskCapacityPrincipal,
    TaskCapacityKind,
    TaskCapacityPrincipalKind,
    TaskCapacityCollection,
    TaskCapacityInternal,
    TaskCapacityResidentBytes,
    TaskCapacityCumulativeWork,
    TaskCapacityIdentityUnavailable,
    TaskCapacityReconciliationRequired,
    ApiCapacityDeployment,
    ApiCapacityPrincipal,
    ApiCapacityInputBytes,
    ApiCapacityCandidates,
    ApiCapacitySourceBytes,
    ApiCapacityOutputBytes,
    ApiCapacityDeadlineExceeded,
    ApiCapacityIdentityUnavailable,
    ApiCapacityReconciliationRequired,
    IdempotencyKeyConflict,
    IdempotencyKeyReserved,
    LegacyRequestUnverifiable,
    TaskDetailsExpired,
}

impl WorkloadReason {
    fn status(self) -> StatusCode {
        match self {
            Self::TaskCapacityDeployment
            | Self::TaskCapacityPrincipal
            | Self::TaskCapacityKind
            | Self::TaskCapacityPrincipalKind
            | Self::TaskCapacityCollection
            | Self::TaskCapacityInternal
            | Self::TaskCapacityResidentBytes
            | Self::TaskCapacityCumulativeWork
            | Self::ApiCapacityDeployment
            | Self::ApiCapacityPrincipal => StatusCode::TOO_MANY_REQUESTS,
            Self::TaskCapacityIdentityUnavailable
            | Self::TaskCapacityReconciliationRequired
            | Self::ApiCapacityIdentityUnavailable
            | Self::ApiCapacityReconciliationRequired => StatusCode::SERVICE_UNAVAILABLE,
            Self::ApiCapacityInputBytes
            | Self::ApiCapacityCandidates
            | Self::ApiCapacitySourceBytes
            | Self::ApiCapacityOutputBytes => StatusCode::PAYLOAD_TOO_LARGE,
            Self::ApiCapacityDeadlineExceeded => StatusCode::UNPROCESSABLE_ENTITY,
            Self::IdempotencyKeyConflict
            | Self::IdempotencyKeyReserved
            | Self::LegacyRequestUnverifiable => StatusCode::CONFLICT,
            Self::TaskDetailsExpired => StatusCode::GONE,
        }
    }
}

/// A recognized submission. Its receipt expiry is not a result availability deadline.
#[derive(Clone, Deserialize, PartialEq, Eq)]
#[non_exhaustive]
pub struct ExpiredTaskReceipt {
    pub task_identity: crate::TaskIdentity,
    pub kind: crate::TaskKind,
    pub expires_at: Option<crate::HubuumDateTime>,
}

/// Error payload returned by Hubuum API endpoints.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[non_exhaustive]
pub struct ApiErrorResponse {
    pub error: String,
    pub message: String,
    /// Stable machine-readable reason, when supplied by the server.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retryable: Option<bool>,
}

#[non_exhaustive]
#[derive(Error)]
pub enum ApiError {
    #[error(
        "Invalid security configuration; use the server's discovered schema and deployment bounds"
    )]
    InvalidSecurityConfiguration,
    #[error("Candidate is not verified, has expired, or has no activation receipt")]
    SecurityCandidateNotVerified,
    #[error("Invalid or unsupported authentication interaction")]
    InvalidAuthenticationInteraction,
    #[error("Authentication interaction expired; begin a new interaction")]
    AuthenticationInteractionExpired,
    #[error("Authentication interaction terminated; begin a new interaction")]
    AuthenticationInteractionTerminated,
    #[error("Authentication polling interval has not elapsed")]
    AuthenticationPollingTooEarly,
    #[error("{kind} must be a positive integer")]
    InvalidResourceId { kind: &'static str },
    #[error("Missing required request field: {field}")]
    MissingRequiredField { field: &'static str },
    #[error("Session expired or refresh outcome uncertain; sign in again")]
    SessionExpired,
    #[error("Invalid interactive session response")]
    InvalidSessionResponse,
    #[error("Client ID must contain 1-128 ASCII letters, digits, or -._:")]
    InvalidSessionClientId,

    #[error("Invalid credential activity pagination: {reason}")]
    InvalidCredentialActivityPagination { reason: &'static str },

    #[error("HTTP error: {0}")]
    Http(#[source] reqwest::Error),

    #[error("JSON error")]
    Json(serde_json::Error),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("API error: {0}")]
    Api(String),

    #[error("Transport error: {0}")]
    Transport(String),

    #[error("Invalid URL scheme: {0}")]
    InvalidScheme(String),

    #[error("URL cannot be a base: {0}")]
    UrlNotBase(String),

    #[error("Invalid base URL: {0}")]
    InvalidBaseUrl(String),

    #[error("Invalid URL: {0}")]
    UrlParse(#[from] url::ParseError),

    #[error("Invalid URL path: {0}")]
    InvalidUrlPath(String),

    #[error("URL serialization error: {0}")]
    UrlSerialize(#[from] serde_urlencoded::ser::Error),

    #[error("Query encoding error: {0}")]
    QueryEncoding(String),

    #[error("Principal settings must be a JSON object")]
    InvalidPrincipalSettings,

    #[error("Tracing sampling ratio must be finite and between zero and one")]
    InvalidSamplingRatio,

    #[error("Event delivery interval must be between 1 and 86400000 milliseconds")]
    InvalidEventDeliveryInterval,

    #[error("Resource revision must be a positive 64-bit integer, got {0}")]
    InvalidResourceRevision(i64),
    #[error(
        "Runtime settings patches require nonempty, non-null changes without revision metadata"
    )]
    InvalidRuntimeSettingsPatch,

    #[error("Schema revision must be a positive 64-bit integer, got {0}")]
    InvalidSchemaRevision(i64),

    #[error("Schema page continuation must be nonnegative")]
    InvalidSchemaContinuation,

    #[error(
        "Schema report URL must be absolute HTTP(S), without credentials or whitespace, at most 2048 bytes, and contain exactly one {{object_id}} placeholder"
    )]
    InvalidSchemaObjectUrlTemplate,

    #[error(
        "Task cancellation reason must be nonblank, contain no control characters, and fit within 512 UTF-8 bytes"
    )]
    InvalidTaskCancellationReason,

    #[error("Computation revision must be a nonnegative 64-bit integer, got {0}")]
    InvalidComputationRevision(i64),

    #[error("Task trace ID must be a nonzero 32-digit hexadecimal value")]
    InvalidTaskTraceId,

    #[error("Invalid search hydration: {reason}")]
    InvalidSearchHydration { reason: &'static str },

    #[error("Invalid structured search: {reason}")]
    InvalidStructuredSearch { reason: &'static str },

    #[error("Invalid related object filter: {reason}")]
    InvalidRelatedFilter { reason: &'static str },

    #[error("Invalid query usage: {reason}")]
    InvalidQueryUsage { reason: &'static str },

    #[error("Invalid task query: {reason}")]
    InvalidTaskQuery { reason: &'static str },

    #[error("Invalid history query: {reason}")]
    InvalidHistoryQuery { reason: &'static str },
    #[error("Invalid field discovery: {reason}")]
    InvalidFieldDiscovery { reason: &'static str },
    #[error("Invalid schema suggestion: {reason}")]
    InvalidSchemaSuggestion { reason: &'static str },

    #[error("Entity tag must be an opaque, quoted strong validator")]
    InvalidEntityTag,

    #[error("Principal settings patch contains {operations} operations; the maximum is {limit}")]
    PrincipalSettingsPatchLimit { operations: usize, limit: usize },

    #[error("Remote target invocation {field} must be a JSON object")]
    InvalidRemoteInvocationObject { field: &'static str },

    #[error("Remote target headers must be a JSON object with string template values")]
    InvalidRemoteTargetHeaders,

    #[error("Remote target header is invalid or transport-controlled: {name}")]
    InvalidRemoteTargetHeader { name: String },

    #[error("Missing location header for: {0}")]
    MissingLocationHeader(String),

    /// Workload responses with additional diagnostic headers. Use the standard
    /// response accessors to handle servers both with and without the headers.
    #[error("{source}")]
    Workload {
        #[source]
        source: Box<ApiError>,
        request_id: Option<String>,
        correlation_id: Option<String>,
        retry_after: Option<std::time::Duration>,
    },

    #[error("HTTP {method} request failed with {status}")]
    HttpWithBody {
        method: reqwest::Method,
        url: String,
        status: StatusCode,
        message: String,
        body: String,
    },

    #[error("Deserialization error")]
    DeserializationError(String),

    #[error("Response body exceeded the configured {limit} byte limit")]
    ResponseTooLarge {
        limit: usize,
        content_length: Option<u64>,
    },

    #[error("Timed out waiting for task {task_id} after {timeout:?}")]
    TaskTimeout {
        task_id: crate::types::TaskId,
        timeout: std::time::Duration,
    },

    #[error("Timed out discovering a task by UUID after {timeout:?}")]
    TaskDiscoveryTimeout { timeout: std::time::Duration },

    #[error("This operation requires a task UUID and advertised task identity checks")]
    TaskIdentityPreconditionUnavailable,

    #[error("Task {task_id} no longer matches the expected identity")]
    TaskIdentityMismatch { task_id: crate::types::TaskId },

    #[error("Task {task_id} completed unsuccessfully with status {status}")]
    TaskUnsuccessful {
        task_id: crate::types::TaskId,
        status: crate::types::TaskStatus,
    },

    #[error("Request retries exhausted after {attempts} attempts")]
    RetryExhausted { attempts: usize, last_error: String },

    #[error("Unsupported HTTP operation: {0}")]
    UnsupportedHttpOperation(String),

    #[error("Unexpected empty result: {0}")]
    EmptyResult(String),

    #[error("Too many results: {0}")]
    TooManyResults(String),

    #[error("Missing URL identifier")]
    MissingUrlIdentifier,

    #[error("Missing URL parameter: {0}")]
    MissingUrlParameter(String),

    #[error("Pagination cursor repeated: {0}")]
    PaginationCycle(String),

    #[error("Automatic pagination exceeded its safety limit ({pages} pages, {items} items)")]
    PaginationLimit { pages: usize, items: usize },

    #[error(
        "Token scope dimensions must be non-empty, unique, within their limits, and narrow at least one dimension"
    )]
    InvalidTokenScopes,

    #[error("Invalid JSON path: {reason}")]
    InvalidJsonPath { reason: &'static str },

    // Retained because `ApiError` is public. New JSON-path validation uses
    // `InvalidJsonPath` for both filters and aggregate fields.
    #[error("Invalid object aggregate JSON path: {reason}")]
    InvalidObjectAggregateJsonPath { reason: &'static str },

    #[error("Relation labels require 1–128 characters, no controls, and no surrounding whitespace")]
    InvalidRelationLabel,

    #[error("Object relation limit must be positive, got {value}")]
    InvalidObjectRelationLimit { value: i32 },

    #[error("Export scope {field} must be positive, got {value}")]
    InvalidExportScopeId { field: &'static str, value: i32 },

    #[error("Invalid export scope: {reason}")]
    InvalidExportScope { reason: &'static str },

    #[error("Object data patch contains {operations} operations; the maximum is {limit}")]
    ObjectDataPatchLimit { operations: usize, limit: usize },

    #[error("Page limit {value} is outside the supported range {min}..={max}")]
    InvalidPageLimit {
        value: usize,
        min: usize,
        max: usize,
    },

    #[error("Idempotency-Key must contain between 1 and 255 bytes")]
    InvalidIdempotencyKey,

    #[error("Unknown permission `{0}`")]
    UnknownPermission(#[from] strum::ParseError),
}

impl std::fmt::Debug for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidSecurityConfiguration => f.write_str("InvalidSecurityConfiguration"),
            Self::SecurityCandidateNotVerified => f.write_str("SecurityCandidateNotVerified"),
            Self::InvalidAuthenticationInteraction => {
                f.write_str("InvalidAuthenticationInteraction")
            }
            Self::AuthenticationInteractionExpired => {
                f.write_str("AuthenticationInteractionExpired")
            }
            Self::AuthenticationPollingTooEarly => f.write_str("AuthenticationPollingTooEarly"),
            Self::AuthenticationInteractionTerminated => {
                f.write_str("AuthenticationInteractionTerminated")
            }
            Self::InvalidResourceId { kind } => f
                .debug_struct("InvalidResourceId")
                .field("kind", kind)
                .finish(),
            Self::MissingRequiredField { field } => f
                .debug_struct("MissingRequiredField")
                .field("field", field)
                .finish(),
            Self::SessionExpired => f.write_str("SessionExpired"),
            Self::InvalidSessionResponse => f.write_str("InvalidSessionResponse"),
            Self::InvalidSessionClientId => f.write_str("InvalidSessionClientId"),
            Self::InvalidCredentialActivityPagination { reason } => f
                .debug_struct("InvalidCredentialActivityPagination")
                .field("reason", reason)
                .finish(),
            Self::Http(error) => f.debug_tuple("Http").field(error).finish(),
            Self::Json(error) => f
                .debug_struct("Json")
                .field("error", &"[REDACTED]")
                .field("category", &error.classify())
                .finish(),
            Self::Io(error) => f.debug_tuple("Io").field(error).finish(),
            Self::Api(message) => f.debug_tuple("Api").field(message).finish(),
            Self::Transport(message) => f.debug_tuple("Transport").field(message).finish(),
            Self::InvalidScheme(scheme) => f.debug_tuple("InvalidScheme").field(scheme).finish(),
            Self::UrlNotBase(url) => f.debug_tuple("UrlNotBase").field(url).finish(),
            Self::InvalidBaseUrl(message) => {
                f.debug_tuple("InvalidBaseUrl").field(message).finish()
            }
            Self::UrlParse(error) => f.debug_tuple("UrlParse").field(error).finish(),
            Self::InvalidUrlPath(message) => {
                f.debug_tuple("InvalidUrlPath").field(message).finish()
            }
            Self::UrlSerialize(error) => f.debug_tuple("UrlSerialize").field(error).finish(),
            Self::QueryEncoding(message) => f.debug_tuple("QueryEncoding").field(message).finish(),
            Self::InvalidPrincipalSettings => f.write_str("InvalidPrincipalSettings"),
            Self::InvalidSamplingRatio => f.write_str("InvalidSamplingRatio"),
            Self::InvalidEventDeliveryInterval => f.write_str("InvalidEventDeliveryInterval"),
            Self::InvalidSchemaRevision(value) => {
                f.debug_tuple("InvalidSchemaRevision").field(value).finish()
            }
            Self::InvalidSchemaContinuation => f.write_str("InvalidSchemaContinuation"),
            Self::InvalidSchemaObjectUrlTemplate => f.write_str("InvalidSchemaObjectUrlTemplate"),
            Self::InvalidTaskCancellationReason => f.write_str("InvalidTaskCancellationReason"),
            Self::InvalidComputationRevision(value) => f
                .debug_tuple("InvalidComputationRevision")
                .field(value)
                .finish(),
            Self::InvalidTaskTraceId => f.write_str("InvalidTaskTraceId"),
            Self::InvalidSearchHydration { reason } => f
                .debug_struct("InvalidSearchHydration")
                .field("reason", reason)
                .finish(),
            Self::InvalidStructuredSearch { reason } => f
                .debug_struct("InvalidStructuredSearch")
                .field("reason", reason)
                .finish(),
            Self::InvalidRelatedFilter { reason } => f
                .debug_struct("InvalidRelatedFilter")
                .field("reason", reason)
                .finish(),
            Self::InvalidQueryUsage { reason } => f
                .debug_struct("InvalidQueryUsage")
                .field("reason", reason)
                .finish(),
            Self::InvalidFieldDiscovery { reason } => f
                .debug_struct("InvalidFieldDiscovery")
                .field("reason", reason)
                .finish(),
            Self::InvalidSchemaSuggestion { reason } => f
                .debug_struct("InvalidSchemaSuggestion")
                .field("reason", reason)
                .finish(),
            Self::InvalidHistoryQuery { reason } => f
                .debug_struct("InvalidHistoryQuery")
                .field("reason", reason)
                .finish(),
            Self::InvalidTaskQuery { reason } => f
                .debug_struct("InvalidTaskQuery")
                .field("reason", reason)
                .finish(),
            Self::InvalidResourceRevision(value) => f
                .debug_tuple("InvalidResourceRevision")
                .field(value)
                .finish(),
            Self::InvalidEntityTag => f.write_str("InvalidEntityTag"),
            Self::PrincipalSettingsPatchLimit { operations, limit } => f
                .debug_struct("PrincipalSettingsPatchLimit")
                .field("operations", operations)
                .field("limit", limit)
                .finish(),
            Self::InvalidRemoteInvocationObject { field } => f
                .debug_struct("InvalidRemoteInvocationObject")
                .field("field", field)
                .finish(),
            Self::InvalidRuntimeSettingsPatch => f.write_str("InvalidRuntimeSettingsPatch"),
            Self::InvalidRemoteTargetHeaders => f.write_str("InvalidRemoteTargetHeaders"),
            Self::InvalidRemoteTargetHeader { name } => f
                .debug_struct("InvalidRemoteTargetHeader")
                .field("name", name)
                .finish(),
            Self::MissingLocationHeader(message) => f
                .debug_tuple("MissingLocationHeader")
                .field(message)
                .finish(),
            Self::Workload { source, .. } => f.debug_tuple("Workload").field(source).finish(),
            Self::HttpWithBody {
                method,
                url,
                status,
                message,
                body,
            } => f
                .debug_struct("HttpWithBody")
                .field("method", method)
                .field("url", &crate::client::redacted_url_for_log(url))
                .field("status", status)
                .field("message", &"[REDACTED]")
                .field("message_len", &message.len())
                .field("body", &"[REDACTED]")
                .field("body_len", &body.len())
                .finish(),
            Self::DeserializationError(message) => f
                .debug_struct("DeserializationError")
                .field("message", &"[REDACTED]")
                .field("message_len", &message.len())
                .finish(),
            Self::ResponseTooLarge {
                limit,
                content_length,
            } => f
                .debug_struct("ResponseTooLarge")
                .field("limit", limit)
                .field("content_length", content_length)
                .finish(),
            Self::TaskTimeout { task_id, timeout } => f
                .debug_struct("TaskTimeout")
                .field("task_id", task_id)
                .field("timeout", timeout)
                .finish(),
            Self::TaskDiscoveryTimeout { timeout } => f
                .debug_struct("TaskDiscoveryTimeout")
                .field("timeout", timeout)
                .finish(),
            Self::TaskIdentityPreconditionUnavailable => {
                f.write_str("TaskIdentityPreconditionUnavailable")
            }
            Self::TaskIdentityMismatch { task_id } => f
                .debug_struct("TaskIdentityMismatch")
                .field("task_id", task_id)
                .finish(),
            Self::TaskUnsuccessful { task_id, status } => f
                .debug_struct("TaskUnsuccessful")
                .field("task_id", task_id)
                .field("status", status)
                .finish(),
            Self::RetryExhausted {
                attempts,
                last_error,
            } => f
                .debug_struct("RetryExhausted")
                .field("attempts", attempts)
                .field("last_error", &"[REDACTED]")
                .field("last_error_len", &last_error.len())
                .finish(),
            Self::UnsupportedHttpOperation(method) => f
                .debug_tuple("UnsupportedHttpOperation")
                .field(method)
                .finish(),
            Self::EmptyResult(message) => f.debug_tuple("EmptyResult").field(message).finish(),
            Self::TooManyResults(message) => {
                f.debug_tuple("TooManyResults").field(message).finish()
            }
            Self::MissingUrlIdentifier => f.write_str("MissingUrlIdentifier"),
            Self::MissingUrlParameter(parameter) => f
                .debug_tuple("MissingUrlParameter")
                .field(parameter)
                .finish(),
            Self::PaginationCycle(cursor) => f
                .debug_struct("PaginationCycle")
                .field("cursor", &"[REDACTED]")
                .field("cursor_len", &cursor.len())
                .finish(),
            Self::PaginationLimit { pages, items } => f
                .debug_struct("PaginationLimit")
                .field("pages", pages)
                .field("items", items)
                .finish(),
            Self::InvalidTokenScopes => f.write_str("InvalidTokenScopes"),
            Self::InvalidJsonPath { reason } => f
                .debug_struct("InvalidJsonPath")
                .field("reason", reason)
                .finish(),
            Self::InvalidObjectAggregateJsonPath { reason } => f
                .debug_struct("InvalidObjectAggregateJsonPath")
                .field("reason", reason)
                .finish(),
            Self::InvalidRelationLabel => f.write_str("InvalidRelationLabel"),
            Self::InvalidObjectRelationLimit { value } => f
                .debug_struct("InvalidObjectRelationLimit")
                .field("value", value)
                .finish(),
            Self::InvalidExportScopeId { field, value } => f
                .debug_struct("InvalidExportScopeId")
                .field("field", field)
                .field("value", value)
                .finish(),
            Self::InvalidExportScope { reason } => f
                .debug_struct("InvalidExportScope")
                .field("reason", reason)
                .finish(),
            Self::ObjectDataPatchLimit { operations, limit } => f
                .debug_struct("ObjectDataPatchLimit")
                .field("operations", operations)
                .field("limit", limit)
                .finish(),
            Self::InvalidPageLimit { value, min, max } => f
                .debug_struct("InvalidPageLimit")
                .field("value", value)
                .field("min", min)
                .field("max", max)
                .finish(),
            Self::InvalidIdempotencyKey => f.write_str("InvalidIdempotencyKey"),
            Self::UnknownPermission(error) => {
                f.debug_tuple("UnknownPermission").field(error).finish()
            }
        }
    }
}

impl From<reqwest::Error> for ApiError {
    fn from(error: reqwest::Error) -> Self {
        Self::Http(crate::client::redact_reqwest_error(error))
    }
}

impl From<serde_json::Error> for ApiError {
    fn from(error: serde_json::Error) -> Self {
        Self::Json(error)
    }
}

impl ApiError {
    pub(crate) fn retry_exhausted(attempts: usize, error: reqwest::Error) -> Self {
        let error = crate::client::redact_reqwest_error(error);
        Self::RetryExhausted {
            attempts,
            last_error: error.to_string(),
        }
    }

    pub(crate) fn with_workload_headers(self, headers: &reqwest::header::HeaderMap) -> Self {
        if !matches!(
            self.status().map(|s| s.as_u16()),
            Some(409 | 410 | 413 | 422 | 429 | 503)
        ) || !self
            .api_response()
            .and_then(|r| r.reason)
            .is_some_and(|reason| {
                reason.starts_with("api_capacity_")
                    || reason.starts_with("task_capacity_")
                    || reason.starts_with("idempotency_key_")
                    || reason == "legacy_request_unverifiable"
                    || reason == "task_details_expired"
            })
        {
            return self;
        }
        let header = |name: &str| {
            headers
                .get(name)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned)
        };
        Self::Workload {
            source: Box::new(self),
            request_id: header("x-request-id"),
            correlation_id: header("x-correlation-id"),
            retry_after: crate::client::shared::retry_after(headers),
        }
    }

    /// Return a typed reason only for a recognized HTTP status and reason pair.
    pub fn workload_reason(&self) -> Option<WorkloadReason> {
        let reason: WorkloadReason = self.api_response()?.reason?.parse().ok()?;
        (self.status()? == reason.status()).then_some(reason)
    }

    /// Recognize only an explicit HTTP 410 receipt. Never resubmit automatically.
    pub fn expired_task_receipt(&self) -> Option<ExpiredTaskReceipt> {
        if self.workload_reason()? != WorkloadReason::TaskDetailsExpired {
            return None;
        }
        serde_json::from_str(self.response_body()?).ok()
    }

    pub fn request_id(&self) -> Option<&str> {
        match self {
            Self::Workload { request_id, .. } => request_id.as_deref(),
            _ => None,
        }
    }

    pub fn correlation_id(&self) -> Option<&str> {
        match self {
            Self::Workload { correlation_id, .. } => correlation_id.as_deref(),
            _ => None,
        }
    }

    pub fn retry_after(&self) -> Option<std::time::Duration> {
        match self {
            Self::Workload { retry_after, .. } => *retry_after,
            _ => None,
        }
    }

    /// HTTP status for API response errors.
    pub fn status(&self) -> Option<StatusCode> {
        match self {
            Self::Workload { source, .. } => source.status(),
            Self::HttpWithBody { status, .. } => Some(*status),
            Self::Http(error) => error.status(),
            _ => None,
        }
    }

    /// Parse the standard Hubuum error payload when the response uses it.
    pub fn api_response(&self) -> Option<ApiErrorResponse> {
        serde_json::from_str(self.response_body()?).ok()
    }

    /// Return whether this error represents the supplied HTTP status.
    pub fn is_status(&self, status: StatusCode) -> bool {
        self.status() == Some(status)
    }

    /// The server requires a fresh, operation-bound password approval.
    /// Other authorization errors must not trigger a password prompt or retry.
    pub fn is_reauthentication_required(&self) -> bool {
        self.is_status(StatusCode::FORBIDDEN)
            && self.api_response().is_some_and(|response| {
                response.reason.as_deref() == Some("reauthentication_required")
            })
    }

    /// The selected provider explicitly cannot produce the requested evidence.
    /// Never retry this operation with a weaker proof or another identity.
    pub fn is_capability_unsupported(&self) -> bool {
        self.is_status(StatusCode::UNPROCESSABLE_ENTITY)
            && self.api_response().is_some_and(|response| {
                response.reason.as_deref() == Some("capability_unsupported")
            })
    }

    /// Request method associated with a detailed API response error.
    pub fn request_method(&self) -> Option<&reqwest::Method> {
        match self {
            Self::Workload { source, .. } => source.request_method(),
            Self::HttpWithBody { method, .. } => Some(method),
            _ => None,
        }
    }

    /// Request URL associated with a detailed API response error.
    ///
    /// This explicit accessor can expose sensitive query values. `Display` and
    /// `Debug` diagnostics redact them.
    pub fn request_url(&self) -> Option<&str> {
        match self {
            Self::Workload { source, .. } => source.request_url(),
            Self::HttpWithBody { url, .. } => Some(url),
            _ => None,
        }
    }

    /// Raw response body associated with a detailed API response error.
    ///
    /// This explicit accessor can expose sensitive server data. `Display` and
    /// `Debug` diagnostics omit it.
    pub fn response_body(&self) -> Option<&str> {
        match self {
            Self::Workload { source, .. } => source.response_body(),
            Self::HttpWithBody { body, .. } => Some(body),
            _ => None,
        }
    }

    /// Server-provided message for API and detailed HTTP errors.
    ///
    /// This explicit accessor can expose sensitive server data. Default
    /// diagnostics omit detailed HTTP response messages.
    pub fn api_message(&self) -> Option<&str> {
        match self {
            Self::Workload { source, .. } => source.api_message(),
            Self::HttpWithBody { message, .. } => Some(message),
            Self::Api(message) => Some(message),
            _ => None,
        }
    }

    /// Underlying JSON codec error.
    ///
    /// This explicit accessor can expose values from an untrusted payload.
    /// `Display`, `Debug`, and the standard error source chain omit it.
    pub fn json_error(&self) -> Option<&serde_json::Error> {
        match self {
            Self::Json(error) => Some(error),
            _ => None,
        }
    }

    /// Detailed response or model decoding failure.
    ///
    /// This explicit accessor can expose values from an untrusted payload.
    /// `Display` and `Debug` omit it.
    pub fn deserialization_message(&self) -> Option<&str> {
        match self {
            Self::DeserializationError(message) => Some(message),
            _ => None,
        }
    }

    /// Final transport error retained after retries were exhausted.
    ///
    /// This explicit accessor can expose details supplied by a custom
    /// transport. `Display` and `Debug` omit it.
    pub fn last_retry_error(&self) -> Option<&str> {
        match self {
            Self::RetryExhausted { last_error, .. } => Some(last_error),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exposes_structured_api_error_response() {
        let error = ApiError::HttpWithBody {
            method: reqwest::Method::GET,
            url: "https://api.example.com/api/v1/classes".to_string(),
            status: StatusCode::UNAUTHORIZED,
            message: "Authentication failure".to_string(),
            body: r#"{"error":"Unauthorized","message":"Authentication failure"}"#.to_string(),
        };

        assert_eq!(error.status(), Some(StatusCode::UNAUTHORIZED));
        assert!(error.is_status(StatusCode::UNAUTHORIZED));
        assert_eq!(error.request_method(), Some(&reqwest::Method::GET));
        assert_eq!(
            error.request_url(),
            Some("https://api.example.com/api/v1/classes")
        );
        assert_eq!(error.api_message(), Some("Authentication failure"));
        assert!(error.response_body().is_some());
        assert_eq!(
            error.api_response(),
            Some(ApiErrorResponse {
                error: "Unauthorized".to_string(),
                message: "Authentication failure".to_string(),
                reason: None,
                retryable: None,
            })
        );
    }

    #[test]
    fn sensitive_decode_and_retry_details_require_explicit_access() {
        let json_error = serde_json::from_str::<usize>(r#""json-secret""#).unwrap_err();
        let json = ApiError::from(json_error);
        let deserialization =
            ApiError::DeserializationError("invalid value deserialization-secret".into());
        let retry = ApiError::RetryExhausted {
            attempts: 3,
            last_error: "custom transport retry-secret".into(),
        };

        for (error, secret) in [
            (&json, "json-secret"),
            (&deserialization, "deserialization-secret"),
            (&retry, "retry-secret"),
        ] {
            assert!(!error.to_string().contains(secret));
            assert!(!format!("{error:?}").contains(secret));
        }
        assert!(
            json.json_error()
                .unwrap()
                .to_string()
                .contains("json-secret")
        );
        assert!(
            deserialization
                .deserialization_message()
                .unwrap()
                .contains("deserialization-secret")
        );
        assert!(retry.last_retry_error().unwrap().contains("retry-secret"));
        assert!(std::error::Error::source(&json).is_none());
    }
}
