use reqwest::{
    Method, StatusCode,
    header::{AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue, LOCATION, ORIGIN},
};
use secrecy::{ExposeSecret, SecretString};
use serde::{Serialize, de::DeserializeOwned};

use crate::{
    ApiError, BaseUrl, RelatedObjectFilter, RequestPlan, TransportResponse, client::shared,
};

/// Request and successful response types for a single operation in the release contract.
pub trait Operation: super::sealed::Sealed {
    type Output;
    const METHOD: Method;
    const PATH: &'static str;
    #[doc(hidden)]
    fn request_parts(&self) -> Result<RequestParts, ApiError>;
    #[doc(hidden)]
    fn decode(response: &OpenApiResponse) -> Result<Self::Output, ApiError>;
}

/// Operation accepting an unauthenticated request or a dedicated single-purpose credential.
pub trait PublicOperation: Operation {}
/// Operation accepting the active API client's bearer credential.
pub trait BearerOperation: Operation {}

/// A decoded response together with the original status and headers for pagination,
/// ETags, cookie handoff and content negotiation.
pub struct OpenApiResult<T> {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: T,
}

impl<T> std::fmt::Debug for OpenApiResult<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpenApiResult")
            .field("status", &self.status)
            .finish_non_exhaustive()
    }
}

pub struct RedirectLocation(pub String);

/// Internal request representation used by generated operations.
#[doc(hidden)]
pub struct RequestParts {
    method: Method,
    path: String,
    query: Vec<(String, String)>,
    headers: HeaderMap,
    body: Option<Vec<u8>>,
}

impl RequestParts {
    pub(super) fn new(method: Method, path: &'static str) -> Self {
        Self {
            method,
            path: path.to_owned(),
            query: Vec::new(),
            headers: HeaderMap::new(),
            body: None,
        }
    }

    pub(super) fn segment(&mut self, name: &str, value: &impl ToString) {
        let segment = shared::encode_path_segment(&value.to_string());
        self.path = self.path.replace(&format!("{{{name}}}"), &segment);
    }

    pub(super) fn query(&mut self, name: &str, value: &impl ToString) {
        self.query.push((name.to_owned(), value.to_string()));
    }

    pub(super) fn related(&mut self, filters: &[RelatedObjectFilter]) -> Result<(), ApiError> {
        let mut query = Vec::new();
        for filter in filters {
            filter.clone().append_to(&mut query)?;
        }
        for f in query {
            let op = f.operator.to_string();
            let key = if op.is_empty() {
                f.key
            } else {
                format!("{}__{}", f.key, op)
            };
            self.query.push((key, f.value));
        }
        Ok(())
    }

    pub(super) fn header(&mut self, name: &'static str, value: &str) -> Result<(), ApiError> {
        let name = HeaderName::from_bytes(name.as_bytes()).expect("generated header name");
        self.headers
            .insert(name, shared::sensitive_header_value(value)?);
        Ok(())
    }

    pub(super) fn secret(
        &mut self,
        name: &'static str,
        prefix: &str,
        value: &SecretString,
    ) -> Result<(), ApiError> {
        self.header(name, &format!("{prefix}{}", value.expose_secret()))
    }

    fn body(&mut self, media: &'static str, bytes: Vec<u8>) {
        self.headers
            .insert(CONTENT_TYPE, HeaderValue::from_static(media));
        self.body = Some(bytes);
    }

    pub(super) fn json(
        &mut self,
        media: &'static str,
        body: &impl Serialize,
    ) -> Result<(), ApiError> {
        self.body(media, serde_json::to_vec(body)?);
        Ok(())
    }

    pub(super) fn form(
        &mut self,
        media: &'static str,
        body: &impl Serialize,
    ) -> Result<(), ApiError> {
        self.body(media, serde_urlencoded::to_string(body)?.into_bytes());
        Ok(())
    }

    pub(crate) fn prepare(
        mut self,
        base: &BaseUrl,
        bearer: Option<&str>,
    ) -> Result<RequestPlan, ApiError> {
        let url = shared::build_encoded_relative_url(base, &self.path, &self.query)?;
        if self.method == Method::POST && self.path.starts_with("/api/v1/auth/interactions/browser")
        {
            self.headers.insert(
                ORIGIN,
                shared::sensitive_header_value(&url.origin().ascii_serialization())?,
            );
        }
        if let Some(token) = bearer {
            self.headers
                .insert(AUTHORIZATION, shared::bearer_header_value(token)?);
        }
        let mut plan = RequestPlan::new(self.method, url);
        plan.headers = self.headers;
        if let Some(body) = self.body {
            plan = plan.with_body(body);
        }
        Ok(plan)
    }
}

/// Internal response representation used by generated decoders.
#[doc(hidden)]
pub struct OpenApiResponse(TransportResponse);

impl std::ops::Deref for OpenApiResponse {
    type Target = TransportResponse;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl OpenApiResponse {
    pub(crate) fn decode_operation<O: Operation>(
        response: TransportResponse,
        limit: usize,
    ) -> Result<OpenApiResult<O::Output>, ApiError> {
        let response = Self(response);
        if response.body.len() > limit {
            return Err(ApiError::ResponseTooLarge {
                limit,
                content_length: Some(response.body.len() as u64),
            });
        }
        let body = O::decode(&response)?;
        Ok(OpenApiResult {
            status: response.0.status,
            headers: response.0.headers,
            body,
        })
    }

    pub(super) fn media(&self) -> &str {
        self.headers
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(';').next())
            .unwrap_or("")
            .trim()
    }

    pub(super) fn json<T: DeserializeOwned>(&self) -> Result<T, ApiError> {
        serde_json::from_slice(&self.body).map_err(|_| {
            ApiError::DeserializationError("Response did not match the OpenAPI schema".into())
        })
    }

    pub(super) fn text(&self) -> Result<String, ApiError> {
        String::from_utf8(self.body.clone())
            .map_err(|_| ApiError::DeserializationError("Invalid UTF-8 response".into()))
    }

    pub(super) fn location(&self) -> Result<RedirectLocation, ApiError> {
        self.headers
            .get(LOCATION)
            .and_then(|v| v.to_str().ok())
            .filter(|v| !v.is_empty())
            .map(|v| RedirectLocation(v.into()))
            .ok_or_else(|| ApiError::MissingLocationHeader("See Other".into()))
    }

    pub(super) fn empty(&self) -> Result<(), ApiError> {
        if self.body.is_empty() {
            Ok(())
        } else {
            Err(ApiError::DeserializationError(
                "Unexpected response body".into(),
            ))
        }
    }

    pub(super) fn unexpected(&self, method: Method, path: &'static str) -> ApiError {
        if self.status.is_success() {
            return ApiError::DeserializationError(
                "Undocumented success status or media type".into(),
            );
        }
        let error = serde_json::from_slice::<crate::ApiErrorResponse>(&self.body).ok();
        // Authentication errors can echo secret-bearing input. Preserve the
        // recovery signal without retaining arbitrary text from these responses.
        let body = if path.starts_with("/api/v1/auth/") || path.contains("/security-candidates") {
            error.filter(|e| e.reason.as_deref() == Some("reauthentication_required"))
                .map(|_| r#"{"error":"forbidden","message":"Fresh authentication required","reason":"reauthentication_required"}"#.to_owned())
        } else {
            error.and_then(|e| serde_json::to_string(&e).ok())
        };
        ApiError::HttpWithBody {
            method,
            url: path.to_owned(),
            status: self.status,
            message: "Unexpected response status or content type".into(),
            body: body.unwrap_or_default(),
        }
    }
}
