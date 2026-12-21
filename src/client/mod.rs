use std::{borrow::Cow, sync::Arc};

use crate::QueryFilter;
use crate::endpoints::Endpoint;
#[cfg(feature = "async")]
pub mod r#async;
#[cfg(any(feature = "async", feature = "blocking"))]
mod diagnostics;
#[cfg(any(feature = "async", feature = "blocking"))]
mod interactions;
#[cfg(any(feature = "async", feature = "blocking"))]
mod sessions;
#[cfg(any(feature = "async", feature = "blocking"))]
pub use sessions::{SessionStore, SessionStoreGuard, StoredSession};
pub(crate) mod shared;
pub(crate) use shared::EndpointRequest;
#[cfg(feature = "blocking")]
pub mod sync;
#[cfg(all(test, feature = "async", feature = "blocking"))]
mod tests;
pub mod transport;

#[cfg(feature = "async")]
pub use self::r#async::{
    ApprovalCompletion, ApprovalInteraction, ApprovedCredentialOperation,
    AuthenticationInteraction, ClassNameObjects, ClassNameScope, ClassQueryUsage, ClassSchema,
    Client, CollectionScope, CredentialApprovals, ExportOutputStream, IssuedSessionCleanup,
    ItemStream, LoginCompletion, LoginInteraction, ObjectNameScope, PageStream,
    PrincipalSettingsScope, ProviderVerificationInteraction, SchemaProfileRunOp,
    SchemaProfileSubmitOp, SystemEventSubscriptions, TypedClass, VerificationCompletion,
};
pub use self::shared::{
    Page, QueryBoolField, QueryJsonField, QueryJsonPathField, QueryNumericField, QueryTextField,
    QueryValueField, RelatedObjectFilter, RetryPolicy,
};
pub(crate) use self::shared::{
    decode_json_body, decode_revisioned, if_match_headers, redact_reqwest_error,
    redacted_url_for_log,
};
#[cfg(feature = "async")]
pub use self::transport::AsyncTransport;
#[cfg(feature = "blocking")]
pub use self::transport::BlockingTransport;
pub use self::transport::{MockTransport, RequestPlan, TransportResponse};

use crate::resources::ApiResource;

/// Dynamic endpoint placeholder values used by the low-level request methods.
///
/// Values are unescaped input and are encoded as individual opaque URL path
/// segments when the request URL is built.
pub type UrlParams = Vec<(Cow<'static, str>, Cow<'static, str>)>;

pub trait GetID: ApiResource {
    fn id(&self) -> Self::Id;
}

trait ClientCore {
    fn build_url(&self, endpoint: &Endpoint, url_params: &UrlParams) -> String;
}

pub trait IntoQueryFilters<T: ApiResource> {
    fn into_query_filters(self) -> Vec<QueryFilter>;
}

impl<T: ApiResource> IntoQueryFilters<T> for Vec<QueryFilter> {
    fn into_query_filters(self) -> Vec<QueryFilter> {
        self
    }
}

impl<T: ApiResource> IntoQueryFilters<T> for QueryFilter {
    fn into_query_filters(self) -> Vec<QueryFilter> {
        vec![self]
    }
}

impl<T: ApiResource> IntoQueryFilters<T> for () {
    fn into_query_filters(self) -> Vec<QueryFilter> {
        vec![]
    }
}

#[derive(Debug, Clone)]
pub struct Unauthenticated;

#[derive(Clone)]
pub struct Authenticated {
    credentials: CredentialSource,
}

#[derive(Clone)]
enum CredentialSource {
    Static(Arc<crate::Token>),
    #[cfg(any(feature = "async", feature = "blocking"))]
    Session(Arc<sessions::SessionState>),
}

impl std::fmt::Debug for Authenticated {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Authenticated")
            .field("credentials", &"[REDACTED]")
            .finish()
    }
}

impl Authenticated {
    fn new(token: crate::Token) -> Self {
        Self {
            credentials: CredentialSource::Static(Arc::new(token)),
        }
    }

    #[cfg(any(feature = "async", feature = "blocking"))]
    fn with_session(pair: sessions::SessionPair, client_id: crate::SessionClientId) -> Self {
        Self {
            credentials: CredentialSource::Session(Arc::new(sessions::SessionState::new(
                pair, client_id,
            ))),
        }
    }

    #[cfg(any(feature = "async", feature = "blocking"))]
    fn with_session_store(
        pair: sessions::SessionPair,
        client_id: crate::SessionClientId,
        store: Arc<dyn SessionStore>,
    ) -> Self {
        Self {
            credentials: CredentialSource::Session(Arc::new(
                sessions::SessionState::new(pair, client_id).with_store(store),
            )),
        }
    }

    #[cfg(any(feature = "async", feature = "blocking"))]
    fn session(&self) -> Option<&Arc<sessions::SessionState>> {
        match &self.credentials {
            CredentialSource::Session(session) => Some(session),
            CredentialSource::Static(_) => None,
        }
    }

    fn token(&self) -> Result<crate::Token, crate::ApiError> {
        match &self.credentials {
            CredentialSource::Static(token) => Ok((**token).clone()),
            #[cfg(any(feature = "async", feature = "blocking"))]
            CredentialSource::Session(session) => session.token(),
        }
    }

    fn token_expires_at(&self) -> Option<crate::types::HubuumDateTime> {
        self.token().ok()?.expires_at().cloned()
    }
}

#[cfg(test)]
mod authenticated_state_tests {
    use std::sync::Arc;

    use super::Authenticated;
    use crate::types::Token;

    #[test]
    fn clones_share_redacted_token_storage() {
        let state = Authenticated::new(Token::new("shared-secret"));
        let cloned = state.clone();

        let (super::CredentialSource::Static(first), super::CredentialSource::Static(second)) =
            (&state.credentials, &cloned.credentials)
        else {
            panic!("expected static credentials")
        };
        assert!(Arc::ptr_eq(first, second));
        assert_eq!(cloned.token().unwrap().as_str(), "shared-secret");
        assert!(!format!("{cloned:?}").contains("shared-secret"));
    }
}

#[cfg(all(test, feature = "async", feature = "blocking"))]
mod parity_contract {
    use super::{Authenticated, Unauthenticated, r#async as async_client, sync as sync_client};
    use crate::resources::{
        Class, ClassId, ClassRelation, ClassRelationId, Collection, ExportTemplate, Group, Object,
        ObjectId, ObjectRelation, RelatedClassGraph, RemoteTarget, ServiceAccount, User,
    };
    use crate::types::BaseUrl;

    macro_rules! assert_constructor_capabilities {
        ($module:ident) => {
            let _: fn(BaseUrl) -> $module::ClientBuilder =
                $module::Client::<Unauthenticated>::builder;
            let _ = $module::Client::<Unauthenticated>::try_new;
            let _ = || $module::Client::<Unauthenticated>::from_url("https://example.invalid");
            let _ =
                || $module::Client::<Unauthenticated>::builder_from_url("https://example.invalid");
            let _ = $module::Client::<Unauthenticated>::base_url;
            let _ = $module::Client::<Unauthenticated>::http_client;
            let _ = $module::Client::<Unauthenticated>::auth_providers;
            let _ = $module::Client::<Unauthenticated>::openapi::<
                crate::openapi::operations::GetApiV1AuthMethods,
            >;
            let _ = $module::Client::<Authenticated>::openapi::<
                crate::openapi::operations::GetApiV1AdminRuntimeSettings,
            >;
            let _ = $module::Client::<Unauthenticated>::authentication_methods;
            let _ = $module::Client::<Unauthenticated>::begin_login_interaction;
            let _ = $module::Client::<Authenticated>::begin_provider_verification_interaction;
            let _ = $module::Client::<Authenticated>::begin_credential_approval_interaction::<
                crate::Token,
            >;
            let _ = $module::Client::<Authenticated>::create_security_candidate;
            let _ = $module::Client::<Authenticated>::security_candidate;
            let _ = $module::Client::<Authenticated>::verify_ldap_security_candidate;
            let _ = $module::Client::<Authenticated>::effective_authentication_settings;
            let _ = $module::LoginInteraction::complete;
            let _ = $module::LoginInteraction::complete_with_store;
            let _ = $module::LoginInteraction::poll;
            let _ = $module::LoginInteraction::cancel;
            let _ = $module::IssuedSessionCleanup::revoke;
            let _ = $module::ProviderVerificationInteraction::complete;
            let _ = $module::ApprovalInteraction::<crate::Token>::complete;
            let _ = $module::Client::<Unauthenticated>::config;
            let _ = $module::Client::<Unauthenticated>::healthz;
            let _ = $module::Client::<Unauthenticated>::readyz;
            let _ = $module::Client::<Unauthenticated>::metrics;
        };
    }

    macro_rules! assert_client_resource_accessors {
        ($module:ident) => {
            let _: fn(&$module::Client<Authenticated>) -> $module::Resource<User> =
                $module::Client::<Authenticated>::users;
            let _: fn(&$module::Client<Authenticated>) -> $module::Resource<ServiceAccount> =
                $module::Client::<Authenticated>::service_accounts;
            let _: fn(&$module::Client<Authenticated>) -> $module::Resource<RemoteTarget> =
                $module::Client::<Authenticated>::remote_targets;
            let _: fn(&$module::Client<Authenticated>) -> $module::Resource<Class> =
                $module::Client::<Authenticated>::classes;
            let _: fn(&$module::Client<Authenticated>) -> $module::Resource<Collection> =
                $module::Client::<Authenticated>::collections;
            let _: fn(&$module::Client<Authenticated>) -> $module::Resource<Group> =
                $module::Client::<Authenticated>::groups;
            let _: fn(&$module::Client<Authenticated>) -> $module::Resource<ExportTemplate> =
                $module::Client::<Authenticated>::export_templates;
            let _: fn(&$module::Client<Authenticated>) -> $module::Resource<ExportTemplate> =
                $module::Client::<Authenticated>::templates;
            let _: fn(
                &$module::Client<Authenticated>,
                crate::ClassId,
            ) -> $module::Resource<Object> = $module::Client::<Authenticated>::objects;
            let _: fn(&$module::Client<Authenticated>) -> $module::Resource<ClassRelation> =
                $module::Client::<Authenticated>::class_relation;
            let _: fn(&$module::Client<Authenticated>) -> $module::Resource<ObjectRelation> =
                $module::Client::<Authenticated>::object_relation;
            let _ = $module::Client::<Authenticated>::exports;
            let _ = $module::Client::<Authenticated>::backups;
            let _ = $module::Client::<Authenticated>::restores;
            let _: fn(&$module::Client<Authenticated>, ClassId) -> $module::SharedComputedFields =
                $module::Client::<Authenticated>::computed_fields;
            let _ = $module::Client::<Authenticated>::personal_computed_fields;
            let _: fn(
                &$module::Client<Authenticated>,
                ClassId,
            ) -> $module::CursorRequest<crate::types::ComputedObject> =
                $module::Client::<Authenticated>::computed_objects;
            let _ = $module::Client::<Authenticated>::imports;
            let _ = $module::Client::<Authenticated>::tasks;
            let _: fn(&$module::Client<Authenticated>, ClassId) -> $module::ClassSchema =
                $module::Client::<Authenticated>::class_schema;
            let _: fn(&$module::Client<Authenticated>, ClassId) -> $module::ClassQueryUsage =
                $module::Client::<Authenticated>::class_query_usage;
            let _ = $module::ClassQueryUsage::class_id;
            let _ = $module::ClassQueryUsage::list;
            let _ = $module::ClassQueryUsage::create;
            let _ = $module::ClassQueryUsage::replace;
            let _ = $module::ClassQueryUsage::delete;
            let _ = $module::ClassQueryUsage::analyze;
            let _ = $module::Handle::<Class>::query_usage;
            let _ = $module::Client::<Authenticated>::system_event_subscriptions;
            let _ = $module::SystemEventSubscriptions::list;
            let _ = $module::SystemEventSubscriptions::create;
            let _ = |scope: &$module::SystemEventSubscriptions,
                     request: crate::UpdateEventSubscription| {
                std::mem::drop(scope.get(crate::EventSubscriptionId::new(1).unwrap()));
                std::mem::drop(scope.update(crate::EventSubscriptionId::new(1).unwrap(), request));
                std::mem::drop(scope.delete(crate::EventSubscriptionId::new(1).unwrap()));
            };
            let _ = |client: &$module::Client<Authenticated>,
                     request: crate::EventNotificationRequest| {
                std::mem::drop(client.preview_event_notification(
                    crate::EventSinkId::new(1).unwrap(),
                    request.clone(),
                ));
                std::mem::drop(
                    client.test_event_notification(crate::EventSinkId::new(1).unwrap(), request),
                );
            };
            let _ = |client: &$module::Client<Authenticated>, id: ClassId| {
                drop(client.class_fields(id, &crate::FieldDiscoveryOptions::default()));
            };
            let _ = $module::ClassNameScope::fields;
            let _ = $module::Handle::<crate::Class>::fields;
            let _ = $module::ClassSchema::profile;
            let _ = $module::ClassSchema::suggest;
            let _ = $module::ClassSchema::profile_report;
            let _ = $module::SchemaProfileSubmitOp::send;
            let _ = $module::SchemaProfileRunOp::send;
            let _ = |op: $module::SchemaProfileSubmitOp| op.idempotency_key("profile-key");
            let _ = |op: $module::SchemaProfileRunOp| {
                op.idempotency_key("profile-key")
                    .poll_interval(std::time::Duration::from_secs(1))
                    .timeout(None)
            };
            let _ = $module::ClassSchema::get;
            let _ = $module::ClassSchema::revisions;
            let _ = $module::ClassSchema::objects;
            let _ = $module::ClassSchema::stage;
            let _ = $module::ClassSchema::revision;
            let _ = $module::ClassSchema::abandon;
            let _ = $module::ClassSchema::activate;
            let _ = $module::ClassSchema::impact;
            let _ = $module::ClassSchema::revalidate;
            let _ = |schema: &$module::ClassSchema, request: crate::SchemaRepairReportRequest| {
                std::mem::drop(schema.work(crate::TaskId::new(1).unwrap()));
                std::mem::drop(schema.cancel_work(crate::TaskId::new(1).unwrap()));
                std::mem::drop(schema.generate_report(crate::TaskId::new(1).unwrap(), request));
                std::mem::drop(schema.report(crate::TaskId::new(1).unwrap(), true));
            };
            let _ = |tasks: &$module::Tasks, request: crate::TaskCancelRequest| {
                std::mem::drop(tasks.cancel(crate::TaskId::new(1).unwrap(), request));
            };
        };
    }

    macro_rules! assert_authenticated_client_auth_surface {
        ($module:ident) => {
            let _ = |client: &$module::Client<Authenticated>| {
                std::mem::drop(client.token_activity(
                    crate::PrincipalId::new(1).unwrap(),
                    crate::TokenId::new(2).unwrap(),
                    crate::CredentialActivityPageOptions::default(),
                ));
            };
            let _ = $module::Client::<Unauthenticated>::resume_session;
            let _ = $module::Client::<Unauthenticated>::login_session_with_store;
            let _ = $module::Client::<Authenticated>::credential_approvals;
            let _ = |scope: &$module::CredentialApprovals,
                     operation: crate::CredentialOperation<crate::Token>| {
                std::mem::drop(scope.approve("password", operation));
            };
            let _ = |scope: &$module::CredentialApprovals| {
                std::mem::drop(scope.get(crate::CredentialApprovalId::new(1).unwrap()));
            };
            let _ = $module::ApprovedCredentialOperation::<crate::Token>::record;
            let _ = $module::ApprovedCredentialOperation::<crate::Token>::token_expires_at;
            let _ = $module::ApprovedCredentialOperation::<crate::Token>::send;
            let _ = |op: $module::ApprovedCredentialOperation<User>, etag: crate::EntityTag| {
                std::mem::drop(op.if_match(etag));
            };
            let _ = |op: $module::ApprovedCredentialOperation<crate::TaskResponse>| {
                std::mem::drop(op.idempotency_key("key"));
            };
            let _ = $module::Client::<Unauthenticated>::login_session;
            let _ = $module::Client::<Unauthenticated>::session_providers;
            let _ = $module::Client::<Authenticated>::session_info;
            let _ = $module::Client::<Authenticated>::token;
            let _ = $module::Client::<Authenticated>::token_expires_at;
            let _ = $module::Client::<Authenticated>::logout;
            let _ = $module::Client::<Authenticated>::logout_token;
            let _ = $module::Client::<Authenticated>::logout_user::<crate::UserId>;
            let _ = $module::Client::<Authenticated>::logout_all;
            let _ = $module::Client::<Authenticated>::meta_counts;
            let _ = $module::Client::<Authenticated>::meta_db;
            let _ = $module::Client::<Authenticated>::meta_db_full;
            let _ = $module::Client::<Authenticated>::meta_tasks;
            let _ = $module::Client::<Authenticated>::admin_config;
            let _ = $module::Client::<Authenticated>::runtime_settings;
            let _ = $module::Client::<Authenticated>::runtime_settings_history;
            let _ = $module::Client::<Authenticated>::replace_pagination_settings;
            let _ = $module::Client::<Authenticated>::replace_query_observation_settings;
            let _ = $module::Client::<Authenticated>::runtime_settings_schema;
            let _ = $module::Client::<Authenticated>::runtime_settings_group;
            let _ = $module::Client::<Authenticated>::patch_runtime_settings;
            let _ = $module::Client::<Authenticated>::release_runtime_settings;
            let _ = $module::Client::<Authenticated>::metrics;
            let _ = $module::Client::<Authenticated>::me;
            let _ = $module::Client::<Authenticated>::me_groups;
            let _ = $module::Client::<Authenticated>::me_groups_request;
            let _ = $module::Client::<Authenticated>::me_tokens;
            let _ = $module::Client::<Authenticated>::me_tokens_request;
            let _ = $module::Client::<Authenticated>::me_permissions;
            let _ = $module::Client::<Authenticated>::me_permissions_request;
            let _ = $module::Client::<Authenticated>::settings;
            let _ = $module::Client::<Authenticated>::principal_settings::<crate::PrincipalId>;
            let _ = $module::Client::<Authenticated>::principal_permissions::<crate::PrincipalId>;
            let _ = $module::PrincipalSettingsScope::get;
            let _ = $module::PrincipalSettingsScope::get_revisioned;
            let _ = $module::PrincipalSettingsScope::replace::<serde_json::Value>;
            let _ = $module::PrincipalSettingsScope::patch::<serde_json::Value>;
            let _ = $module::PrincipalSettingsScope::json_patch;
            let _ = $module::PrincipalSettingsScope::replace_if_match::<serde_json::Value>;
            let _ = $module::PrincipalSettingsScope::patch_if_match::<serde_json::Value>;
            let _ = $module::PrincipalSettingsScope::json_patch_if_match;
            let _ = $module::PrincipalSettingsScope::reset;
            let _ = $module::PrincipalSettingsScope::reset_if_match;
        };
    }

    macro_rules! assert_filter_builder_surface {
        ($module:ident) => {
            let _ = $module::QueryOp::<Class>::filter::<&str, i32>;
            let _ = $module::QueryOp::<Object>::related;
            let _ = $module::Resource::<Object>::related;
            let _ = $module::CursorRequest::<Object>::related;
            let _ = $module::QueryOp::<Class>::raw_param::<&str, &str>;
            let _ = $module::QueryOp::<Class>::set_raw_param::<&str, &str>;
            let _ = $module::QueryOp::<Class>::sort_by::<&str>;
            let _ = $module::QueryOp::<Class>::order_by::<&str>;
            let _ = $module::QueryOp::<Class>::sort::<&str>;
            let _ = $module::QueryOp::<Class>::sort_by_fields::<
                Vec<(&str, crate::types::SortDirection)>,
                &str,
            >;
            let _ = $module::QueryOp::<Class>::limit;
            let _ = $module::QueryOp::<Class>::include_total;
            let _ = $module::QueryOp::<Class>::cursor::<&str>;
            let _ = $module::QueryOp::<Class>::list;
            let _ = $module::QueryOp::<Class>::all;
            let _ = $module::QueryOp::<Class>::page;
            let _ = $module::QueryOp::<Class>::one;
            let _ = $module::QueryOp::<Class>::optional;
        };
    }

    #[allow(dead_code)]
    fn scoped_identity_query_surface_compiles() {
        let _ = async_client::Resource::<User>::identity_scope;
        let _ = async_client::Resource::<Group>::identity_scope;
        let _ = async_client::Resource::<ServiceAccount>::identity_scope;
        let _ = sync_client::Resource::<User>::identity_scope;
        let _ = sync_client::Resource::<Group>::identity_scope;
        let _ = sync_client::Resource::<ServiceAccount>::identity_scope;
    }

    macro_rules! assert_resource_surface {
        ($module:ident) => {
            let _ = $module::Resource::<Class>::query;
            let _ = $module::Resource::<Class>::all;
            let _ = $module::Resource::<Class>::create_checked;
            let _ = $module::Resource::<Class>::create_raw;
            let _ = $module::Resource::<Class>::update::<ClassId>;
            let _ = $module::Resource::<Class>::delete::<ClassId>;
            let _ = $module::Resource::<Class>::delete_if_match::<ClassId>;
            let _ = |operation: $module::UpdateOp<Class>, etag: crate::types::EntityTag| {
                operation.if_match(etag)
            };
            let _ = $module::Resource::<Class>::set_raw_param::<&str, &str>;
            let _ = $module::Resource::<Class>::include_total;
            let _ = $module::Resource::<Class>::get::<ClassId>;
            let _ = $module::Resource::<Class>::get_by_name;
        };
    }

    macro_rules! assert_handle_core_surface {
        ($module:ident) => {
            let _ = $module::Handle::<Class>::new;
            let _ = $module::Handle::<Class>::resource;
            let _ = $module::Handle::<Class>::id;
            let _ = $module::Handle::<Class>::client;
            let _ = $module::Handle::<Class>::etag;
        };
    }

    macro_rules! assert_cursor_request_surface {
        ($module:ident) => {
            let _ = $module::EventListRequest::all;
            let _ = $module::EventListRequest::include_total;
            let _ = $module::EventListRequest::include_relations;
            let _ = $module::Client::<Authenticated>::class_history_timeline;
            let _ = $module::Client::<Authenticated>::class_history_entry;
            let _ = $module::Client::<Authenticated>::class_relation_history;
            let _ = $module::Client::<Authenticated>::class_relations_as_of;
            let _ = $module::Client::<Authenticated>::object_history_timeline;
            let _ = $module::Client::<Authenticated>::object_history_entry;
            let _ = $module::Client::<Authenticated>::object_relation_history;
            let _ = $module::Client::<Authenticated>::object_relations_as_of;
            let _ = $module::Client::<Authenticated>::class_objects_as_of;
            let _ = $module::Client::<Authenticated>::object_computed_as_of;
            let _ = $module::HistoryRequest::<crate::types::ClassHistory>::all;
            let _ = $module::HistoryRequest::<crate::types::ClassHistory>::include_total;
            let _ = $module::Tasks::lifecycle_capabilities;
            let _ = $module::Tasks::wait_for;
            let _ = $module::Tasks::find_by_identity;
            let _ = $module::Tasks::wait_by_identity;
            let _ = $module::Tasks::guarded;
            let _ = $module::GuardedTask::cancel;
            let _ = $module::GuardedTask::acknowledge;
            let _ = $module::GuardedTask::events;
            let _ = $module::GuardedTask::import_results;
            let _ = $module::GuardedTask::backup_output;
            let _ = $module::GuardedTask::export_output;
            let _ = $module::GuardedTask::backup_output_stream;
            let _ = $module::GuardedTask::export_output_stream;
            let _ = $module::TaskResumeOp::send;
            let _ = $module::TaskResumeOp::poll_interval;
            let _ = $module::TaskResumeOp::timeout;
            let _ = $module::TaskResumeOp::adaptive_polling;
            let _ = $module::TaskWaitOp::adaptive_polling;
            let _ = $module::TaskWaitOp::task_identity;
            let _ = $module::TaskWaitOp::send_ref;
            let _ = $module::ImportRunOp::adaptive_polling;
            let _ = $module::SchemaProfileRunOp::adaptive_polling;
            let _ = $module::TaskListRequest::task_identity;
            let _ = $module::TaskWaitOp::task_id;
            let _ = |backups: &$module::Backups| {
                std::mem::drop(backups.output_stream(crate::TaskId::new(1).unwrap()));
            };
            let _ = $module::TaskListRequest::all;
            let _ = $module::TaskListRequest::class_id;
            let _ = $module::TaskListRequest::object_id;
            let _ = $module::TaskListRequest::collection_id;
            let _ = $module::TaskListRequest::schema_revision;
            let _ = $module::TaskListRequest::computation_revision;
            let _ = $module::TaskListRequest::schema_work_kind;
            let _ = $module::TaskListRequest::schema_work_status;
            let _ = $module::TaskListRequest::remote_target_id;
            let _ = $module::TaskListRequest::remote_side_effect_state;
            let _ = $module::TaskListRequest::export_scope_kind;
            let _ = $module::TaskListRequest::export_template_id;
            let _ = $module::TaskListRequest::export_has_warnings;
            let _ = $module::TaskListRequest::export_truncated;
            let _ = $module::TaskListRequest::import_dry_run;
            let _ = $module::TaskListRequest::import_atomicity;
            let _ = $module::TaskListRequest::import_collision_policy;
            let _ = $module::TaskListRequest::import_permission_policy;
            let _ = $module::TaskListRequest::import_has_failed_items;
            let _ = $module::TaskListRequest::backup_include_history;
            let _ = $module::TaskListRequest::output_state;
            let _ = $module::TaskListRequest::terminal;
            let _ = $module::TaskListRequest::acknowledged;
            let _ = $module::TaskListRequest::cancel_requested;
            let _ = $module::TaskListRequest::terminal_reason;
            let _ = $module::TaskListRequest::trace_id;
            let _ = $module::TaskListRequest::created_after;
            let _ = $module::TaskListRequest::created_before;
            let _ = $module::TaskListRequest::started_after;
            let _ = $module::TaskListRequest::started_before;
            let _ = $module::TaskListRequest::finished_after;
            let _ = $module::TaskListRequest::finished_before;
            let _ = $module::TaskListRequest::class_relation;
            let _ = $module::TaskListRequest::object_relation;
            let _: fn($module::TaskListRequest, [crate::types::TaskKind; 2]) -> _ =
                $module::TaskListRequest::kinds;
            let _: fn($module::TaskListRequest, [crate::types::TaskStatus; 2]) -> _ =
                $module::TaskListRequest::statuses;
            let _ = $module::TaskListRequest::include_total;
            let _ = $module::CursorRequest::<crate::types::TaskEventResponse>::all;
            let _ = $module::CursorRequest::<crate::types::TaskEventResponse>::include_total;
            let _ = $module::CursorRequest::<crate::types::TaskEventResponse>::set_query_param::<
                &str,
                &str,
            >;
            let _ = $module::GraphRequest::<RelatedClassGraph>::set_query_param::<&str, &str>;
        };
    }

    macro_rules! assert_structured_search_surface {
        ($module:ident) => {
            let _: fn(
                &$module::Client<Authenticated>,
                crate::StructuredSearchRequest,
            ) -> $module::StructuredSearchOp = $module::Client::<Authenticated>::structured_search;
            let _ = $module::Client::<Authenticated>::hydrate_search;
            let _ = $module::StructuredSearchOp::send;
            let _ = $module::StructuredSearchOp::stream;
            let _ = $module::StructuredSearchOp::collect_stream;
        };
    }

    macro_rules! assert_v002_surface {
        ($module:ident) => {
            let _ = $module::Backups::submit;
            let _ = $module::Backups::run;
            let _ = $module::BackupSubmitOp::send;
            let _ = $module::BackupRunOp::send;
            let _ = $module::ExportTemplateRunOp::adaptive_polling;
            let _ = $module::ExportTemplateRunOp::send_to::<Vec<u8>>;
            let _ = |run: $module::ExportTemplateRunOp| {
                std::mem::drop(run.on_submitted(|_| {}).send_to_path("output"));
            };
            let _ = $module::ExportRunOp::adaptive_polling;
            let _ = $module::ExportRunOp::send_to::<Vec<u8>>;
            let _ = |run: $module::ExportRunOp| {
                std::mem::drop(run.on_submitted(|_| {}).send_to_path("output"));
            };
            let _ = $module::BackupRunOp::adaptive_polling;
            let _ = $module::BackupRunOp::send_to::<Vec<u8>>;
            let _ = |run: $module::BackupRunOp| {
                std::mem::drop(run.on_submitted(|_| {}).send_to_path("output"));
            };
            let _ = $module::Restores::stage;
            let _ = $module::SharedComputedFields::list;
            let _ = $module::SharedComputedFields::create;
            let _ = |fields: &$module::SharedComputedFields, etag: &crate::types::EntityTag| {
                std::mem::drop(fields.get(crate::ComputedFieldDefinitionId::new(1).unwrap()));
                std::mem::drop(fields.update(
                    crate::ComputedFieldDefinitionId::new(1).unwrap(),
                    crate::types::ComputedFieldDefinitionPatch::default(),
                ));
                std::mem::drop(fields.update_if_match(
                    crate::ComputedFieldDefinitionId::new(1).unwrap(),
                    crate::types::ComputedFieldDefinitionPatch::default(),
                    etag,
                ));
                std::mem::drop(fields.delete(crate::ComputedFieldDefinitionId::new(1).unwrap()));
                std::mem::drop(
                    fields.delete_if_match(crate::ComputedFieldDefinitionId::new(1).unwrap(), etag),
                );
            };
            let _ = $module::SharedComputedFields::preview;
            let _ = $module::SharedComputedFields::rebuild;
            let _ = $module::PersonalComputedFields::query;
            let _ = $module::PersonalComputedFields::create;
            let _ = |fields: &$module::PersonalComputedFields, etag: &crate::types::EntityTag| {
                std::mem::drop(fields.get(crate::ComputedFieldDefinitionId::new(1).unwrap()));
                std::mem::drop(fields.update(
                    crate::ComputedFieldDefinitionId::new(1).unwrap(),
                    crate::types::ComputedFieldDefinitionPatch::default(),
                ));
                std::mem::drop(fields.update_if_match(
                    crate::ComputedFieldDefinitionId::new(1).unwrap(),
                    crate::types::ComputedFieldDefinitionPatch::default(),
                    etag,
                ));
                std::mem::drop(fields.delete(crate::ComputedFieldDefinitionId::new(1).unwrap()));
                std::mem::drop(
                    fields.delete_if_match(crate::ComputedFieldDefinitionId::new(1).unwrap(), etag),
                );
            };
            let _ = $module::PersonalComputedFields::preview;
        };
    }

    macro_rules! assert_v003_surface {
        ($module:ident) => {
            let _ = |client: &$module::Client<Authenticated>| {
                let _ = client.collection_event_sinks(crate::CollectionId::new(1).unwrap());
                let _ = client.collection(crate::CollectionId::new(1).unwrap()).event_sinks();
                std::mem::drop(client.event_sink_collections(crate::EventSinkId::new(1).unwrap()));
                std::mem::drop(client.grant_event_sink(crate::EventSinkId::new(1).unwrap(), crate::CollectionId::new(2).unwrap()));
                std::mem::drop(client.revoke_event_sink(crate::EventSinkId::new(1).unwrap(), crate::CollectionId::new(2).unwrap()));
                let _ = client.class_by_name(String::new());
                let _ = client.object_aggregates(crate::ClassId::new(1).unwrap());
                std::mem::drop(client.object_history_by_name(crate::ClassId::new(1).unwrap(), "name", crate::ObjectHistoryOptions::default()));
                let _ = client.collection_history_full(crate::CollectionId::new(1).unwrap());
                std::mem::drop(client.collection_history_as_of_full(
                    crate::CollectionId::new(1).unwrap(),
                    crate::types::HubuumDateTime::default(),
                ));
                let patch = crate::resources::ObjectDataPatchDocument::default();
                std::mem::drop(client.patch_object_data(crate::ClassId::new(1).unwrap(), crate::ObjectId::new(1).unwrap(), &patch));
            };

            let _ = $module::ClassNameScope::get;
            let _ = $module::ClassNameScope::update;
            let _ = $module::ClassNameScope::delete;
            let _ = $module::ClassNameScope::objects;
            let _ = $module::ClassNameScope::object_aggregates;
            let _ = $module::ClassNameScope::permissions;
            let _ = $module::ClassNameScope::related_classes;
            let _ = $module::ClassNameScope::related_relations;
            let _ = $module::ClassNameScope::related_graph;
            let _ = $module::Imports::submit_full;
            let _ = $module::Imports::run_full;
            let _ = $module::CollectionScope::history_full;

            let _ = $module::ClassNameObjects::query;
            let _ = $module::ClassNameObjects::create_raw;
            let _ = |objects: &$module::ClassNameObjects| {
                std::mem::drop(objects.create(
                    String::new(),
                    String::new(),
                    serde_json::Value::Null,
                ));
                let _ = objects.by_name(String::new());
            };

            let _ = $module::ObjectNameScope::get;
            let _ = $module::ObjectNameScope::get_computed;
            let _ = $module::ObjectNameScope::update;
            let _ = $module::ObjectNameScope::delete;
            let _ = $module::ObjectNameScope::patch_data;
            let _ = $module::ObjectNameScope::related_objects;
            let _ = $module::ObjectNameScope::related_relations;
            let _ = $module::ObjectNameScope::related_graph;

            let _ = $module::CursorRequest::<Object>::computed_filter::<i32>;
            let _ = $module::CursorRequest::<Object>::computed_sort;
            let _ = $module::CursorRequest::<crate::resources::ObjectAggregateRow>::group_by;
            let _ = |request: $module::CursorRequest<crate::resources::ObjectAggregateRow>| {
                request.group_by_all(Vec::<crate::resources::ObjectAggregateDimension>::new())
            };
            let _ = $module::CursorRequest::<crate::resources::ObjectAggregateRow>::aggregate;
            let _ = |request: $module::CursorRequest<crate::resources::ObjectAggregateRow>| {
                request.aggregate_all(Vec::<crate::resources::ObjectAggregateMeasure>::new())
            };
            let _ = $module::CursorRequest::<crate::resources::ObjectAggregateRow>::aggregate_sort;
            let _ = $module::CursorRequest::<crate::resources::ObjectAggregateRow>::computed_filter::<
                i32,
            >;
            let _ = $module::Handle::<Object>::patch_data;
        };
    }

    macro_rules! assert_handle_extension_surface {
        ($module:ident) => {
            let _ = $module::Handle::<Class>::objects;
            let _ = $module::Handle::<Class>::schema;
            let _ = $module::Handle::<Class>::objects_query;
            let _ = $module::Handle::<Class>::object_by_name;
            let _ = $module::Handle::<Class>::delete;
            let _ = $module::Handle::<Class>::permissions;
            let _ = $module::Handle::<Class>::permissions_request;
            let _ = $module::Handle::<Class>::related_classes;
            let _ = $module::Handle::<Class>::related_relations;
            let _ = $module::Handle::<Class>::related_graph;
            let _ = $module::Handle::<Class>::relation::<ClassRelationId>;
            let _ = $module::Handle::<Class>::create_relation::<ClassId>;
            let _ = $module::Handle::<Class>::create_relation_with_aliases::<ClassId>;
            let _ = $module::Handle::<Class>::create_relation_with_options::<ClassId>;
            let _ = $module::Handle::<Class>::delete_relation::<ClassRelationId>;

            let _ = $module::Handle::<Object>::related_objects;
            let _ = $module::Handle::<Object>::related_relations;
            let _ = $module::Handle::<Object>::related_graph;
            let _ = $module::Handle::<Object>::relation_to::<ClassId, ObjectId>;
            let _ = $module::Handle::<Object>::create_relation_to::<ClassId, ObjectId>;
            let _ = $module::Handle::<Object>::delete_relation_to::<ClassId, ObjectId>;

            let _ = $module::Handle::<User>::groups;
            let _ = $module::Handle::<User>::groups_request;
            let _ = $module::Handle::<User>::tokens;
            let _ = $module::Handle::<User>::tokens_request;
            let _ = $module::Handle::<User>::tokens_request_state;
            let _ = $module::Handle::<User>::tokens_create;
            let _ = $module::Handle::<User>::tokens_create_token;
            let _ = |handle: &$module::Handle<User>, etag: &crate::types::EntityTag| {
                std::mem::drop(handle.token(crate::TokenId::new(1).unwrap()));
                std::mem::drop(handle.token_activity(
                    crate::TokenId::new(1).unwrap(),
                    crate::CredentialActivityPageOptions::default(),
                ));
                std::mem::drop(handle.token_renew(
                    crate::TokenId::new(1).unwrap(),
                    crate::resources::RenewTokenRequest::default(),
                ));
                std::mem::drop(handle.token_revoke_if_match(crate::TokenId::new(1).unwrap(), etag));
            };
            let _ = $module::Handle::<User>::settings;
            let _ = $module::Handle::<User>::permissions;

            let _ = $module::Handle::<ServiceAccount>::disable;
            let _ = $module::Handle::<ServiceAccount>::tokens;
            let _ = $module::Handle::<ServiceAccount>::tokens_request;
            let _ = $module::Handle::<ServiceAccount>::tokens_request_state;
            let _ = $module::Handle::<ServiceAccount>::tokens_create;
            let _ = $module::Handle::<ServiceAccount>::tokens_create_token;
            let _ = |handle: &$module::Handle<ServiceAccount>, etag: &crate::types::EntityTag| {
                std::mem::drop(handle.token(crate::TokenId::new(1).unwrap()));
                std::mem::drop(handle.token_activity(
                    crate::TokenId::new(1).unwrap(),
                    crate::CredentialActivityPageOptions::default(),
                ));
                std::mem::drop(handle.token_renew(
                    crate::TokenId::new(1).unwrap(),
                    crate::resources::RenewTokenRequest::default(),
                ));
                std::mem::drop(handle.token_revoke_if_match(crate::TokenId::new(1).unwrap(), etag));
            };
            let _ = $module::Handle::<ServiceAccount>::settings;
            let _ = $module::Handle::<ServiceAccount>::permissions;

            let _ = $module::Handle::<RemoteTarget>::invoke;

            let _ = $module::Handle::<Group>::members;
            let _ = $module::Handle::<Group>::members_request;
            let _ = |handle: &$module::Handle<Group>, etag: &crate::types::EntityTag| {
                std::mem::drop(handle.member(crate::PrincipalId::new(1).unwrap()));
                std::mem::drop(
                    handle.remove_member_if_match(crate::PrincipalId::new(1).unwrap(), etag),
                );
            };

            let _ = $module::Handle::<Collection>::permissions;
            let _ = $module::Handle::<Collection>::permissions_revisioned;
            let _ = |handle: &$module::Handle<Collection>, etag: &crate::types::EntityTag| {
                std::mem::drop(
                    handle.group_permissions_revisioned(crate::GroupId::new(1).unwrap()),
                );
                std::mem::drop(handle.replace_permissions_if_match(
                    crate::GroupId::new(1).unwrap(),
                    vec![],
                    etag,
                ));
                std::mem::drop(handle.grant_permissions_if_match(
                    crate::GroupId::new(1).unwrap(),
                    vec![],
                    etag,
                ));
                std::mem::drop(
                    handle.revoke_permissions_if_match(crate::GroupId::new(1).unwrap(), etag),
                );
                std::mem::drop(handle.grant_permission_if_match(
                    crate::GroupId::new(1).unwrap(),
                    crate::types::Permissions::ReadCollection,
                    etag,
                ));
                std::mem::drop(handle.revoke_permission_if_match(
                    crate::GroupId::new(1).unwrap(),
                    crate::types::Permissions::ReadCollection,
                    etag,
                ));
            };
            let _ = $module::Handle::<Collection>::groups_with_permission;
        };
    }

    #[test]
    fn sync_async_parity_contract_compiles() {
        assert_constructor_capabilities!(sync_client);
        assert_constructor_capabilities!(async_client);

        assert_client_resource_accessors!(sync_client);
        assert_client_resource_accessors!(async_client);
        assert_authenticated_client_auth_surface!(sync_client);
        assert_authenticated_client_auth_surface!(async_client);

        assert_filter_builder_surface!(sync_client);
        assert_filter_builder_surface!(async_client);
        assert_cursor_request_surface!(sync_client);
        assert_cursor_request_surface!(async_client);
        assert_structured_search_surface!(sync_client);
        assert_structured_search_surface!(async_client);
        assert_v002_surface!(sync_client);
        assert_v002_surface!(async_client);
        assert_v003_surface!(sync_client);
        assert_v003_surface!(async_client);

        assert_resource_surface!(sync_client);
        assert_resource_surface!(async_client);

        assert_handle_core_surface!(sync_client);
        assert_handle_core_surface!(async_client);

        assert_handle_extension_surface!(sync_client);
        assert_handle_extension_surface!(async_client);
    }
}
