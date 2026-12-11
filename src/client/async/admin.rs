use super::*;
use crate::openapi::models::{
    PaginationSettingsRequest, QueryObservationSettingsRequest, RuntimeSettingsGroup,
    RuntimeSettingsHistoryResponse, RuntimeSettingsReport,
};
use crate::openapi::{BoundedInteger, models, operations};

impl Client<Authenticated> {
    pub async fn meta_counts(&self) -> Result<CountsResponse, ApiError> {
        self.request_with_endpoint::<EmptyPostParams, CountsResponse>(
            reqwest::Method::GET,
            &Endpoint::MetaCounts,
            UrlParams::default(),
            vec![],
            EmptyPostParams,
        )
        .await
        .and_then(|opt| {
            opt.ok_or(ApiError::EmptyResult(
                "META counts returned empty result".into(),
            ))
        })
    }

    pub async fn meta_db(&self) -> Result<DbStateResponse, ApiError> {
        self.request_with_endpoint::<EmptyPostParams, DbStateResponse>(
            reqwest::Method::GET,
            &Endpoint::MetaDb,
            UrlParams::default(),
            vec![],
            EmptyPostParams,
        )
        .await
        .and_then(|opt| {
            opt.ok_or(ApiError::EmptyResult(
                "META db state returned empty result".into(),
            ))
        })
    }

    /// Return complete database and connection-pool telemetry.
    pub async fn meta_db_full(&self) -> Result<FullDbStateResponse, ApiError> {
        self.request_with_endpoint::<EmptyPostParams, FullDbStateResponse>(
            reqwest::Method::GET,
            &Endpoint::MetaDb,
            UrlParams::default(),
            vec![],
            EmptyPostParams,
        )
        .await
        .and_then(|opt| {
            opt.ok_or(ApiError::EmptyResult(
                "Full META db state returned empty result".into(),
            ))
        })
    }

    pub async fn meta_tasks(&self) -> Result<TaskQueueStateResponse, ApiError> {
        self.request_with_endpoint::<EmptyPostParams, TaskQueueStateResponse>(
            reqwest::Method::GET,
            &Endpoint::MetaTasks,
            UrlParams::default(),
            vec![],
            EmptyPostParams,
        )
        .await
        .and_then(|opt| {
            opt.ok_or(ApiError::EmptyResult(
                "META task state returned empty result".into(),
            ))
        })
    }

    /// Return the server's effective process configuration with secrets redacted.
    pub async fn admin_config(&self) -> Result<RunningConfig, ApiError> {
        self.request_with_endpoint::<EmptyPostParams, RunningConfig>(
            reqwest::Method::GET,
            &Endpoint::AdminConfig,
            UrlParams::default(),
            vec![],
            EmptyPostParams,
        )
        .await
        .and_then(|opt| {
            opt.ok_or(ApiError::EmptyResult(
                "Admin config returned empty result".into(),
            ))
        })
    }

    pub fn meta_login_rate_limit(&self) -> MetaLoginRateLimitOp {
        MetaLoginRateLimitOp::new(self.clone())
    }

    pub async fn meta_login_rate_limit_release(
        &self,
        id: &str,
    ) -> Result<ReleaseRateLimitResponse, ApiError> {
        let raw = self
            .request_with_endpoint_raw(
                reqwest::Method::DELETE,
                &Endpoint::MetaLoginRateLimitById,
                vec![(Cow::Borrowed("id"), id.to_string().into())],
                vec![],
                EmptyPostParams,
            )
            .await?;
        shared::decode_json_body(&raw.body)
    }

    pub async fn meta_login_rate_limit_clear(&self) -> Result<ClearRateLimitResponse, ApiError> {
        let raw = self
            .request_with_endpoint_raw(
                reqwest::Method::DELETE,
                &Endpoint::MetaLoginRateLimit,
                UrlParams::default(),
                vec![],
                EmptyPostParams,
            )
            .await?;
        shared::decode_json_body(&raw.body)
    }
}

pub struct MetaLoginRateLimitOp {
    pub(super) client: Client<Authenticated>,
    pub(super) query_params: Vec<QueryFilter>,
}

impl MetaLoginRateLimitOp {
    pub(super) fn new(client: Client<Authenticated>) -> Self {
        Self {
            client,
            query_params: Vec::new(),
        }
    }

    pub fn include_all(mut self, include_all: bool) -> Self {
        if include_all {
            shared::set_raw_query_param(&mut self.query_params, "include", "all");
        } else {
            shared::remove_raw_query_param(&mut self.query_params, "include");
        }
        self
    }

    pub fn scope(mut self, scope: impl Into<String>) -> Self {
        shared::set_raw_query_param(&mut self.query_params, "scope", scope.into());
        self
    }

    pub fn q(mut self, needle: impl Into<String>) -> Self {
        shared::set_raw_query_param(&mut self.query_params, "q", needle.into());
        self
    }

    pub async fn send(self) -> Result<LoginRateLimitState, ApiError> {
        let raw = self
            .client
            .request_with_endpoint_raw(
                reqwest::Method::GET,
                &Endpoint::MetaLoginRateLimit,
                UrlParams::default(),
                self.query_params,
                EmptyPostParams,
            )
            .await?;
        shared::decode_json_body(&raw.body)
    }
}

use crate::{
    RuntimeSettingsCatalogue, RuntimeSettingsGroupState, RuntimeSettingsPatch,
    RuntimeSettingsUpdateResponse,
};

impl Client<Authenticated> {
    /// Read the complete snapshot, including ownership and the responding replica.
    pub async fn runtime_settings(&self) -> Result<RuntimeSettingsReport, ApiError> {
        Ok(self
            .openapi(operations::GetApiV1AdminRuntimeSettings {})
            .await?
            .body)
    }

    /// Read one audit page, newest revision first. Limits are inclusive from 1 to 100.
    pub async fn runtime_settings_history(
        &self,
        group: RuntimeSettingsGroup,
        limit: Option<BoundedInteger<1, 100>>,
        before_revision: Option<ResourceRevision>,
    ) -> Result<RuntimeSettingsHistoryResponse, ApiError> {
        Ok(self
            .openapi(operations::GetApiV1AdminRuntimeSettingsHistoryByGroup {
                group,
                limit,
                before_revision,
            })
            .await?
            .body)
    }

    /// Replace pagination at the supplied revision and return the full typed snapshot.
    pub async fn replace_pagination_settings(
        &self,
        body: PaginationSettingsRequest,
    ) -> Result<models::RuntimeSettingsUpdateResponse, ApiError> {
        Ok(self
            .openapi(operations::PutApiV1AdminRuntimeSettingsPagination { body })
            .await?
            .body)
    }

    /// Replace query observation policy at the supplied revision.
    pub async fn replace_query_observation_settings(
        &self,
        body: QueryObservationSettingsRequest,
    ) -> Result<models::RuntimeSettingsUpdateResponse, ApiError> {
        Ok(self
            .openapi(operations::PutApiV1AdminRuntimeSettingsQueryObservations { body })
            .await?
            .body)
    }

    /// Discover runtime groups and JSON Schema using discovery v1, required by the pinned server target.
    pub async fn runtime_settings_schema(&self) -> Result<RuntimeSettingsCatalogue, ApiError> {
        self.request_with_endpoint::<EmptyPostParams, RuntimeSettingsCatalogue>(
            reqwest::Method::GET,
            &Endpoint::RuntimeSettingsSchema,
            UrlParams::default(),
            vec![],
            EmptyPostParams,
        )
        .await
        .and_then(|value| {
            value.ok_or_else(|| {
                ApiError::EmptyResult("Runtime settings returned an empty result".into())
            })
        })
    }
    /// Read one discovered group, including requested values and replica application state.
    pub async fn runtime_settings_group(
        &self,
        group: &str,
    ) -> Result<RuntimeSettingsGroupState, ApiError> {
        self.request_with_endpoint::<EmptyPostParams, RuntimeSettingsGroupState>(
            reqwest::Method::GET,
            &Endpoint::RuntimeSettingsGroup,
            vec![(Cow::Borrowed("group"), group.to_string().into())],
            vec![],
            EmptyPostParams,
        )
        .await
        .and_then(|value| {
            value.ok_or_else(|| {
                ApiError::EmptyResult("Runtime settings returned an empty result".into())
            })
        })
    }
    /// Commit only the edited fields. Return stale revisions to the caller; never automatically refetch and retry an edit.
    pub async fn patch_runtime_settings(
        &self,
        group: &str,
        request: RuntimeSettingsPatch,
    ) -> Result<RuntimeSettingsUpdateResponse, ApiError> {
        let path = Endpoint::RuntimeSettingsGroup
            .path()
            .replace("{group}", &shared::encode_path_segment(group));
        self.raw_with_encoded_segments(reqwest::Method::PATCH, path)
            .json(&request)?
            .send()
            .await
    }
    /// Return a group to deployment ownership as a new audited revision.
    pub async fn release_runtime_settings(
        &self,
        group: &str,
        expected_revision: ResourceRevision,
    ) -> Result<RuntimeSettingsUpdateResponse, ApiError> {
        let path = Endpoint::RuntimeSettingsGroup
            .path()
            .replace("{group}", &shared::encode_path_segment(group));
        let raw = self
            .raw_with_encoded_segments(reqwest::Method::DELETE, path)
            .query_param("expected_revision", expected_revision)
            .execute()
            .await?;
        shared::decode_json_body(&raw.body)
    }
}
