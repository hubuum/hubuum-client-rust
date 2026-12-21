use super::*;
use crate::client::shared::EndpointRequest;
use crate::openapi::{BearerOperation, OpenApiResponse, OpenApiResult, Operation, PublicOperation};
use crate::{RequestPlan, TransportResponse};
use std::time::Duration;

pub(super) struct StreamingResponse {
    pub(super) status: reqwest::StatusCode,
    pub(super) headers: reqwest::header::HeaderMap,
    pub(super) content_length: Option<u64>,
    pub(super) body: Box<dyn std::io::Read + Send + Sync>,
}

impl StreamingResponse {
    pub(super) fn headers(&self) -> &reqwest::header::HeaderMap {
        &self.headers
    }

    pub(super) fn content_length(&self) -> Option<u64> {
        self.content_length
    }
}

impl std::io::Read for StreamingResponse {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        self.body.read(buffer)
    }
}

impl Client<Authenticated> {
    pub fn raw(&self, method: reqwest::Method, path: impl Into<String>) -> RawRequest {
        RawRequest {
            client: self.clone(),
            request: shared::RawRequestParts {
                method,
                path: path.into(),
                path_has_encoded_segments: false,
                query: Vec::new(),
                headers: Vec::new(),
                body: None,
            },
        }
    }

    pub(super) fn raw_with_encoded_segments(
        &self,
        method: reqwest::Method,
        path: impl Into<String>,
    ) -> RawRequest {
        RawRequest {
            client: self.clone(),
            request: shared::RawRequestParts {
                method,
                path: path.into(),
                path_has_encoded_segments: true,
                query: Vec::new(),
                headers: Vec::new(),
                body: None,
            },
        }
    }

    pub(crate) fn request_with_endpoint_raw<T: Serialize>(
        &self,
        method: reqwest::Method,
        endpoint: &Endpoint,
        url_params: UrlParams,
        query_params: Vec<QueryFilter>,
        post_params: T,
    ) -> Result<shared::RawResponse, ApiError> {
        self.request_endpoint(EndpointRequest {
            method,
            endpoint,
            url_params,
            query_params,
            body: post_params,
            headers: &[],
        })
    }

    pub(super) fn request_stream_with_endpoint<T: Serialize>(
        &self,
        method: reqwest::Method,
        endpoint: &Endpoint,
        url_params: UrlParams,
        query_params: Vec<QueryFilter>,
        post_params: T,
    ) -> Result<StreamingResponse, ApiError> {
        self.request_stream_endpoint(EndpointRequest {
            method,
            endpoint,
            url_params,
            query_params,
            body: post_params,
            headers: &[],
        })
    }

    pub(super) fn request_stream_endpoint<T: Serialize>(
        &self,
        request: EndpointRequest<'_, T>,
    ) -> Result<StreamingResponse, ApiError> {
        let token = self.ready_token()?;
        let method = request.method.clone();
        TraceSpan::request("stream", &method, request.endpoint.path()).run(|| {
            let plan = request.prepare(self.base_url(), &token)?.plan;
            let request_url = plan.url.to_string();
            debug!("{} {}", method, shared::redacted_url_for_log(&request_url));
            if let Some(transport) = self.transport() {
                let response =
                    self.execute_transport_with_retry(&method, false, transport.as_ref(), plan)?;
                let response = shared::check_transport_response_success(
                    &method,
                    &request_url,
                    response,
                    self.options().max_error_body_bytes,
                )?;
                let content_length =
                    shared::transport_content_length(&response.headers, response.body.len());
                return Ok(StreamingResponse {
                    status: response.status,
                    headers: response.headers,
                    content_length,
                    body: diagnostics::reader(Box::new(std::io::Cursor::new(response.body))),
                });
            }

            let request = plan.into_blocking_request(self.http_client());
            let response = self.send_with_retry(&method, false, request)?;
            let response = self.check_success(&method, &request_url, response)?;
            let headers = response.headers().clone();
            let content_length = response.content_length();
            Ok(StreamingResponse {
                status: response.status(),
                headers,
                content_length,
                body: diagnostics::reader(Box::new(response)),
            })
        })
    }

    pub(crate) fn request_endpoint<T: Serialize>(
        &self,
        request: EndpointRequest<'_, T>,
    ) -> Result<shared::RawResponse, ApiError> {
        let token = self.ready_token()?;
        let span = TraceSpan::request("request", &request.method, request.endpoint.path());
        let operation = || self.execute_prepared(request.prepare(self.base_url(), &token)?);
        let result = span.run(operation);
        if let Some(budget) = self.runtime.wait_budget {
            budget.remaining()?;
        }
        result
    }

    pub(super) fn execute_prepared(
        &self,
        prepared: shared::PreparedRequest,
    ) -> Result<shared::RawResponse, ApiError> {
        let shared::PreparedRequest {
            plan,
            has_idempotency_key,
        } = prepared;
        let method = plan.method.clone();
        let request_url = plan.url.to_string();
        debug!("{} {}", method, shared::redacted_url_for_log(&request_url));
        if let Some(transport) = self.transport() {
            let response = self.execute_transport_with_retry(
                &method,
                has_idempotency_key,
                transport.as_ref(),
                plan,
            )?;
            return shared::process_transport_response(
                &method,
                &request_url,
                response,
                self.options(),
            );
        }
        let request = plan.into_blocking_request(self.http_client());
        let now = std::time::Instant::now();
        let response = self.send_with_retry(&method, has_idempotency_key, request)?;
        trace!("Request took {:?}", now.elapsed());
        let response = self.check_success(&method, &request_url, response)?;
        let status = response.status();
        let headers = response.headers().clone();
        let body = shared::read_blocking_body(response, self.options().max_response_body_bytes)?;
        shared::RawResponse::new(status, &headers, body)
    }

    pub fn request_with_endpoint<T: Serialize, U: DeserializeOwned>(
        &self,
        method: reqwest::Method,
        endpoint: &Endpoint,
        url_params: UrlParams,
        query_params: Vec<QueryFilter>,
        post_params: T,
    ) -> Result<Option<U>, ApiError> {
        let raw = self.request_with_endpoint_raw(
            method.clone(),
            endpoint,
            url_params,
            query_params,
            post_params,
        )?;
        shared::parse_response(&method, raw.status, raw.body)
    }

    pub fn request<R: ApiResource, T: Serialize, U: DeserializeOwned>(
        &self,
        method: reqwest::Method,
        url_params: UrlParams,
        query_params: Vec<QueryFilter>,
        post_params: T,
    ) -> Result<Option<U>, ApiError> {
        self.request_with_endpoint(
            method,
            &R::COLLECTION_ENDPOINT,
            url_params,
            query_params,
            post_params,
        )
    }

    pub fn get<R: ApiResource, F: IntoQueryFilters<R>>(
        &self,
        url_params: UrlParams,
        filter: F,
    ) -> Result<Vec<R::GetOutput>, ApiError> {
        self.request::<R, _, _>(
            reqwest::Method::GET,
            url_params,
            filter.into_query_filters(),
            EmptyPostParams,
        )
        .and_then(|opt| opt.ok_or(ApiError::EmptyResult("GET returned empty result".into())))
    }

    pub(crate) fn search_resource<R: ApiResource>(
        &self,
        url_params: UrlParams,
        query_params: Vec<QueryFilter>,
    ) -> Result<Vec<R::GetOutput>, ApiError> {
        self.request::<R, _, _>(
            reqwest::Method::GET,
            url_params,
            query_params,
            EmptyPostParams,
        )
        .and_then(|opt| opt.ok_or(ApiError::EmptyResult("SEARCH returned empty result".into())))
    }

    pub(crate) fn search_resource_page<R: ApiResource>(
        &self,
        url_params: UrlParams,
        query_params: Vec<QueryFilter>,
    ) -> Result<shared::Page<R::GetOutput>, ApiError> {
        let raw = self.request_with_endpoint_raw(
            reqwest::Method::GET,
            &R::COLLECTION_ENDPOINT,
            url_params,
            query_params,
            EmptyPostParams,
        )?;
        shared::parse_page_response(&reqwest::Method::GET, raw)
    }

    pub fn post<R: ApiResource>(
        &self,
        url_params: UrlParams,
        params: R::PostParams,
    ) -> Result<R::PostOutput, ApiError> {
        self.request::<R, _, _>(reqwest::Method::POST, url_params, vec![], params)
            .and_then(|opt| opt.ok_or(ApiError::EmptyResult("POST returned empty result".into())))
    }

    pub fn patch<R: ApiResource, I>(
        &self,
        id: I,
        url_params: UrlParams,
        params: R::PatchParams,
    ) -> Result<R::PatchOutput, ApiError>
    where
        I: Into<R::Id>,
    {
        let id = id.into();
        let mut url_params = url_params;
        url_params.push(("patch_id".into(), id.to_string().into()));
        self.request::<R, _, _>(reqwest::Method::PATCH, url_params, vec![], params)
            .and_then(|opt| opt.ok_or(ApiError::EmptyResult("PATCH returned empty result".into())))
    }

    pub(super) fn patch_with_headers<R: ApiResource, I>(
        &self,
        id: I,
        mut url_params: UrlParams,
        params: R::PatchParams,
        headers: &[(&str, String)],
    ) -> Result<R::PatchOutput, ApiError>
    where
        I: Into<R::Id>,
    {
        url_params.push(("patch_id".into(), id.into().to_string().into()));
        let raw = self.request_endpoint(EndpointRequest {
            method: reqwest::Method::PATCH,
            endpoint: &R::COLLECTION_ENDPOINT,
            url_params,
            query_params: vec![],
            body: params,
            headers,
        })?;
        shared::parse_response(&reqwest::Method::PATCH, raw.status, raw.body)?
            .ok_or_else(|| ApiError::EmptyResult("Conditional PATCH returned empty result".into()))
    }

    pub fn delete<R: ApiResource, I>(&self, id: I, url_params: UrlParams) -> Result<(), ApiError>
    where
        I: Into<R::Id>,
    {
        let id = id.into();
        let mut url_params = url_params;
        url_params.push(("delete_id".into(), id.to_string().into()));
        self.request::<R, _, DeleteResponse>(
            reqwest::Method::DELETE,
            url_params,
            vec![],
            EmptyPostParams,
        )
        .map(|_| ())
    }

    pub(super) fn delete_with_headers<R: ApiResource, I>(
        &self,
        id: I,
        mut url_params: UrlParams,
        headers: &[(&str, String)],
    ) -> Result<(), ApiError>
    where
        I: Into<R::Id>,
    {
        url_params.push(("delete_id".into(), id.into().to_string().into()));
        self.request_endpoint(EndpointRequest {
            method: reqwest::Method::DELETE,
            endpoint: &R::COLLECTION_ENDPOINT,
            url_params,
            query_params: vec![],
            body: EmptyPostParams,
            headers,
        })?;
        Ok(())
    }
}

pub struct RawRequest {
    pub(super) client: Client<Authenticated>,
    pub(super) request: shared::RawRequestParts,
}

impl RawRequest {
    pub fn query_param(mut self, key: impl Into<String>, value: impl ToString) -> Self {
        self.request.query.push((key.into(), value.to_string()));
        self
    }

    pub fn header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.request.headers.push((name.into(), value.into()));
        self
    }

    pub fn json<T: Serialize>(mut self, value: &T) -> Result<Self, ApiError> {
        self.request.body = Some(serde_json::to_vec(value)?);
        Ok(self)
    }

    pub(super) fn execute(self) -> Result<shared::RawResponse, ApiError> {
        let token = self.client.ready_token()?;
        let span = TraceSpan::request("raw", &self.request.method, "(custom route)");
        let operation = || {
            let prepared = self.request.prepare(self.client.base_url(), &token)?;
            self.client.execute_prepared(prepared)
        };
        span.run(operation)
    }

    pub fn send_optional<T: DeserializeOwned>(self) -> Result<Option<T>, ApiError> {
        let method = self.request.method.clone();
        let raw = self.execute()?;
        shared::parse_response(&method, raw.status, raw.body)
    }

    pub fn send<T: DeserializeOwned>(self) -> Result<T, ApiError> {
        self.send_optional()?
            .ok_or_else(|| ApiError::EmptyResult("Raw request returned an empty response".into()))
    }

    pub fn send_text(self) -> Result<String, ApiError> {
        Ok(self.execute()?.body)
    }
}

impl<S> Client<S> {
    pub(super) fn execute_single_plan(
        &self,
        plan: RequestPlan,
        timeout: Option<Duration>,
    ) -> Result<TransportResponse, ApiError> {
        if let Some(transport) = self.transport() {
            return transport.execute(plan);
        }
        let mut request = plan.into_blocking_request(self.http_client());
        if let Some(timeout) = timeout {
            request = request.timeout(timeout);
        }
        let response = request.send()?;
        let status = response.status();
        let headers = response.headers().clone();
        let body = if status.is_success() {
            shared::read_blocking_body(response, self.options().max_response_body_bytes)?
        } else {
            shared::read_blocking_body_preview(response, self.options().max_error_body_bytes)
        };
        Ok(TransportResponse {
            status,
            headers,
            body: body.into_bytes(),
        })
    }
}
impl<S> Client<S> {
    fn execute_openapi<O: Operation>(
        &self,
        operation: O,
        bearer: Option<&str>,
    ) -> Result<OpenApiResult<O::Output>, ApiError> {
        let plan = operation
            .request_parts()?
            .prepare(self.base_url(), bearer)?;
        let timeout = O::PATH
            .starts_with("/api/v1/auth/")
            .then_some(self.options().authentication_request_timeout);
        let response = self.execute_single_plan(plan, timeout)?;
        OpenApiResponse::decode_operation::<O>(response, self.options().max_response_body_bytes)
    }
}

impl Client<Unauthenticated> {
    /// Send one public or capability-authorized request and decode its documented response.
    pub fn openapi<O: PublicOperation>(
        &self,
        operation: O,
    ) -> Result<OpenApiResult<O::Output>, ApiError> {
        self.execute_openapi(operation, None)
    }
}

impl Client<Authenticated> {
    /// Send one bearer-authorized request and decode its documented response.
    pub fn openapi<O: BearerOperation>(
        &self,
        operation: O,
    ) -> Result<OpenApiResult<O::Output>, ApiError> {
        let token = self.ready_token()?;
        self.execute_openapi(operation, Some(token.as_str()))
    }
}
