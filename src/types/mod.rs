mod auth;
mod authentication;
mod backup;
mod baseurl;
mod computed;
mod config;
mod credential_activity;
mod credential_approval;
mod datetime;
mod event;
mod export;
mod field_discovery;
mod filter;
mod historical;
mod history;
pub(crate) mod id;
mod identity;
mod import;
mod json_path;
mod meta;
mod params;
mod provenance;
mod provider_definition;
mod query_usage;
mod relation;
mod remote;
mod revision;
mod runtime_settings;
mod schema;
mod schema_profiling;
mod search;
mod search_hydration;
mod security_candidates;
mod session;
mod settings;
mod structured_search;
mod task;
mod token;
mod typed_object;

use serde::{Deserialize, Serialize};
use strum::{Display, EnumIter, EnumString};

#[cfg(any(feature = "async", feature = "blocking"))]
pub(crate) use auth::serialize_secret;
pub use auth::{AuthProvidersResponse, Credentials, LogoutTokenRequest, Token};
pub use authentication::{
    AuthenticationBrowserOrigin, AuthenticationInteractionId, AuthenticationInteractionRequest,
    AuthenticationInteractionState, AuthenticationInteractionStatus, AuthenticationMethod,
    AuthenticationMethods, AuthenticationNext, AuthenticationProviderId,
    AuthenticationProviderKind, PasswordInteractionMode, SecurityCandidateId,
    SecurityVerificationReceipt,
};
pub use backup::{
    BackupDocument, BackupHistory, BackupManifest, BackupRequest, BackupState,
    CURRENT_BACKUP_VERSION, RESTORE_CONFIRMATION_PHRASE, RestoreCapability, RestoreConfirmRequest,
    RestoreJobStatus, RestoreStageResponse, RestoreValidationSummary,
};
pub use baseurl::BaseUrl;
pub use computed::{
    ClassComputationState, ComputedFieldDefinition, ComputedFieldDefinitionPatch,
    ComputedFieldDefinitionRequest, ComputedFieldDeleteResponse, ComputedFieldError,
    ComputedFieldListResponse, ComputedFieldMutationResponse, ComputedFieldOperation,
    ComputedFieldPreviewRequest, ComputedFieldPreviewResponse, ComputedFieldQueryScope,
    ComputedFieldSelector, ComputedFieldVisibility, ComputedObject, ComputedObjectScopes,
    ComputedResultType, ComputedScope, PersonalComputedFieldDefinitionRequest, SharedComputedScope,
};
pub use config::{
    AuthenticationConfig, BackupConfig, BrowserReturnRegistration, BrowserSettings,
    ClientAllowlistStatus, ClientAuthenticationConfig, ClientConfig, ClientPaginationConfig,
    DEFAULT_METRICS_PATH, DatabaseConfig, EventConfig, ExportConfig, NetworkConfig,
    PaginationConfig, PermissionConfig, RemoteCallConfig, RestoreConfig, RunningConfig,
    RunningLoginRateLimitConfig, SamplingRatio, SchemaValidationConfig, SecretSourceConfig,
    SecretStatus, ServerConfig, TaskConfig, TlsConfig, TracingConfig,
};
pub use credential_activity::{
    CredentialActivityPageOptions, CredentialActivityResponse, CredentialCreationResponse,
    CredentialSourceResponse,
};
pub use credential_approval::{CredentialApprovalRecord, CredentialOperation};
pub(crate) use credential_approval::{
    CredentialApprovalRequest, CredentialApprovalResponse, CredentialOperationPayload,
};
pub use datetime::HubuumDateTime;
pub use event::{
    CollectionEventSink, CollectionEventSinkGet, EventDelivery, EventDeliveryHealthResponse,
    EventDeliveryPolicy, EventDeliveryPurpose, EventDeliveryQueueHealth, EventDeliveryStatus,
    EventDeliveryStatusCounts, EventDeliveryUpdateResponse, EventFanoutHealth,
    EventNotificationPreview, EventNotificationRequest, EventResponse, EventSink,
    EventSinkDeliveryHealth, EventSinkGet, EventSinkKind, EventSinkRouting, EventSubject,
    EventSubscription, EventSubscriptionDeliveryHealth, EventSubscriptionFilter, EventWorkerHealth,
    EventWorkerWakeupStats, NewEventSink, NewEventSubscription, SystemEventSubscription,
    UpdateEventSink, UpdateEventSubscription,
};
pub use export::{
    ExportContentType, ExportInclude, ExportIncludeRelatedDirection, ExportIncludeRelatedObject,
    ExportIncludeRelatedSort, ExportJsonResponse, ExportLimits, ExportMeta,
    ExportMissingDataPolicy, ExportRelationContext, ExportRequest, ExportResult, ExportScope,
    ExportScopeKind, ExportTemplateKind, ExportTemplateRunRequest, ExportWarning,
    ValidatedExportScope,
};
pub use field_discovery::{
    ClassFieldInventory, DiscoveredField, FieldDiscoveryOptions, FieldDiscoveryTruncation,
    FieldPathSegment, FieldSampleLimit, FieldSource, ObservedFieldType,
};
pub use filter::{FilterOperator, IntoQueryTuples, QueryFilter, SortDirection};
pub use history::{
    ClassHistory, CollectionHistory, ExportTemplateHistory, FullCollectionHistory, HistoryMetadata,
    ObjectHistory, RemoteTargetHistory,
};
pub use id::{
    ComputedFieldDefinitionId, CredentialApprovalId, EventDeliveryId, EventSubscriptionId,
    HistoryId, ImportResultId, PermissionId, PrincipalId, RemoteCallResultId, RestoreId,
    TaskEventId, TaskId, TokenId,
};
pub(crate) use identity::default_local_identity_value;
pub use identity::{LDAP_PROVIDER_KIND, LOCAL_IDENTITY_SCOPE, LOCAL_PROVIDER_KIND, PrincipalKind};
pub(crate) use import::ImportRequestPayload;
pub use import::{
    CURRENT_IMPORT_VERSION, ClassKey, CollectionKey, EventSinkKey, FullImportClassRelationInput,
    FullImportGraph, FullImportRequest, GroupKey, IdentityScopeKey, ImportAtomicity,
    ImportClassInput, ImportClassRelationInput, ImportCollectionInput,
    ImportCollectionPermissionInput, ImportCollisionPolicy, ImportComputedFieldInput,
    ImportComputedFieldVisibility, ImportEventSinkInput, ImportEventSubscriptionInput,
    ImportExportTemplateInput, ImportGraph, ImportGroupInput, ImportGroupMembershipInput,
    ImportIdentityScopeInput, ImportMembershipSourceInput, ImportMode, ImportObjectInput,
    ImportObjectRelationInput, ImportPermissionPolicy, ImportPrincipalInput,
    ImportPrincipalSubtype, ImportRemoteTargetInput, ImportRequest, ImportRunResult,
    ImportWriteCondition, ObjectKey, PrincipalKey, RestoreTimestamps,
};
pub use json_path::JsonPath;
pub use meta::{
    ClearRateLimitResponse, CountsResponse, DbStateResponse, FullDbStateResponse,
    LoginRateLimitConfig, LoginRateLimitEntry, LoginRateLimitState, ObjectsByClass, ProbeResponse,
    ReleaseRateLimitResponse,
};
pub use params::{ClassParams, CollectionPermissionsGrantParams, UserParams};
pub use provenance::{Provenance, ProvenanceActor, ProvenancePrincipal};
pub use provider_definition::{
    AuthenticationEndpoint, DelegatedBearerPolicy, MembershipClaimSource, MembershipKeyMode,
    OAuthProfile, OAuthProviderDefinition, OAuthSubjectType, OidcProviderDefinition,
    OidcSigningAlgorithm, ProviderAdmission, ProviderClientAuthentication, ProviderMembership,
};
pub use query_usage::{
    QueryObservationConfig, QueryObservationSettings, QueryObservationSnapshot,
    QueryPatternObservation, QueryUsageAdapterProgress, QueryUsageAnalysisRequest,
    QueryUsageAnalysisResponse, QueryUsageAnalysisStatus, QueryUsageAssessment,
    QueryUsageCompatibility, QueryUsageCreateRequest, QueryUsageDeclarationId, QueryUsageOperation,
    QueryUsagePattern, QueryUsageReplaceRequest, QueryUsageResource, QueryUsageResourceOwnership,
    QueryUsageResponse, QueryUsageSuggestion, QueryUsageValueType,
};
pub use relation::{ObjectRelationLimit, RelationLabel};
pub use remote::{
    NewRemoteTarget, RemoteAuthConfig, RemoteCallResult, RemoteHttpMethod, RemoteInvocationSubject,
    RemoteTarget, RemoteTargetGet, RemoteTargetInvokeRequest, RemoteTargetSubjectType,
    UpdateRemoteTarget,
};
pub use revision::{EntityTag, ResourceRevision, Revisioned};
pub use runtime_settings::{
    EffectiveAuthenticationSettings, RuntimeAuthenticationProviderState,
    RuntimeSecurityCapabilities, RuntimeSettingsApplicationStatus, RuntimeSettingsCatalogue,
    RuntimeSettingsDescriptor, RuntimeSettingsGroupState, RuntimeSettingsPatch,
    RuntimeSettingsReplicaStatus, RuntimeSettingsUpdateResponse,
};
pub use schema::{
    ClassSchemaResponse, ComplianceStatus, ImportSchemaActivation, ObjectComplianceResponse,
    ObjectSchemaEvidence, SchemaActivationPolicy, SchemaActivationRequest,
    SchemaActivationResponse, SchemaActualValue, SchemaComplianceCounts, SchemaCompliancePage,
    SchemaDiagnosticOmission, SchemaDiagnosticSnapshotResponse, SchemaDiagnostics,
    SchemaExpectedValue, SchemaFailure, SchemaFailureGroup, SchemaImpactCounts,
    SchemaImpactFindingResponse, SchemaImpactReadiness, SchemaImpactResponse, SchemaIssue,
    SchemaObjectUrlTemplate, SchemaPageOptions, SchemaReference, SchemaRepairReportRequest,
    SchemaRevision, SchemaRevisionResponse, SchemaRevisionStatus, SchemaStageRequest,
    SchemaWorkKind, SchemaWorkResponse, SchemaWorkStatus,
};
pub use schema_profiling::{
    ProfileSuggestionStatus, SchemaProfilePreset, SchemaProfileReport, SchemaProfileRequest,
};
#[cfg(any(feature = "async", feature = "blocking"))]
pub(crate) use search::SearchSseDecoder;
pub use search::{
    UnifiedSearchBatchResponse, UnifiedSearchDoneEvent, UnifiedSearchErrorEvent,
    UnifiedSearchEvent, UnifiedSearchKind, UnifiedSearchNext, UnifiedSearchResponse,
    UnifiedSearchResults, UnifiedSearchStartedEvent,
};
pub use security_candidates::{
    AuthenticationProviderUpdate, LdapCandidateVerificationRequest, ProviderConfigurationInput,
    ProviderCredentialInput, RuntimeAuthorizationBackend, RuntimeAuthorizationConnection,
    SecurityCandidateActivated, SecurityCandidateActivation, SecurityCandidateCheck,
    SecurityCandidateGroupPreview, SecurityCandidateProvider, SecurityCandidateReport,
    SecurityCandidateRequest, SecurityCandidateState, SecurityCandidateVerification,
    SecurityCandidateVerificationPreview, SecurityConfigurationSource, SecuritySettingsGroup,
};
pub use session::{SessionClientId, SessionInfo};
pub use structured_search::{
    StructuredClassSelector, StructuredRelatedPredicate, StructuredSearchDoneEvent,
    StructuredSearchErrorEvent, StructuredSearchEvent, StructuredSearchExpression,
    StructuredSearchField, StructuredSearchFieldPredicate, StructuredSearchOperator,
    StructuredSearchRequest, StructuredSearchResourceKind, StructuredSearchResponse,
    StructuredSearchResult, StructuredSearchSort, StructuredSearchSortDirection,
    StructuredSearchStartedEvent, StructuredSearchTarget,
};

pub use settings::{
    PrincipalSettings, PrincipalSettingsPatchDocument, PrincipalSettingsPatchOperation,
    PrincipalSettingsResponse,
};
pub use task::{
    ArchiveQueryModes, ArchiveResult, BackupTaskDetails, ComputationRevision, ExportTaskDetails,
    HistoryManagementCapabilities, ImportTaskDetails, ImportTaskResultResponse,
    LifecycleAvailability, LifecycleCapabilities, RebuildTaskDetails, RemoteCallTaskDetails,
    RetainedBackupDetails, RetainedExportDetails, RetainedImportDetails, SchemaProfileTaskDetails,
    SchemaTaskDetails, TaskActivity, TaskCancelRequest, TaskCancellationReason, TaskDetails,
    TaskDiscoveryTarget, TaskDownload, TaskEventResponse, TaskIdentity, TaskKind, TaskLinks,
    TaskObservation, TaskOutputDiscoveryState, TaskProgress, TaskQueueStateResponse,
    TaskRemoteSideEffectState, TaskResponse, TaskStatus, TaskTerminalReason, TaskTraceId,
};
pub use token::{MAX_TOKEN_RESOURCE_SCOPES, TokenListState, TokenResourceScope, TokenScopeDetails};
pub use typed_object::TypedObject;
#[cfg(feature = "typed-schemas")]
pub use typed_object::schema_for;

#[non_exhaustive]
#[derive(Debug, Clone, Serialize, Deserialize, EnumIter, EnumString, Display, PartialEq, Eq)]
#[serde(rename_all = "PascalCase")]
pub enum Permissions {
    ReadCollection,
    UpdateCollection,
    DeleteCollection,
    DelegateCollection,
    CreateClass,
    ReadClass,
    UpdateClass,
    DeleteClass,
    CreateObject,
    ReadObject,
    UpdateObject,
    DeleteObject,
    CreateClassRelation,
    ReadClassRelation,
    UpdateClassRelation,
    DeleteClassRelation,
    CreateObjectRelation,
    ReadObjectRelation,
    UpdateObjectRelation,
    DeleteObjectRelation,
    ReadTemplate,
    CreateTemplate,
    UpdateTemplate,
    DeleteTemplate,
    ReadRemoteTarget,
    CreateRemoteTarget,
    UpdateRemoteTarget,
    DeleteRemoteTarget,
    ExecuteRemoteTarget,
    ReadAudit,
    ManageEventSubscription,
    #[serde(other)]
    Unknown,
}

pub use search_hydration::{SearchHydrationPath, SearchHydrationRequest, SearchHydrationResponse};

pub(crate) use historical::HistoryPosition;
pub use historical::{
    HistoricalClassObjects, HistoricalComputationMode, HistoricalComputedField,
    HistoricalComputedFieldResult, HistoricalComputedObjectSource,
    HistoricalComputedUnavailableReason, HistoricalComputedValues, HistoricalEndpointContext,
    HistoricalEndpointUnavailableReason, HistoricalPersonalFields, HistoricalPopulationCoverage,
    HistoricalRelation, HistoricalRelationEndpoint, HistoricalRelationValue,
    HistoricalRelationships, HistoricalSharedComputedFields, HistoryDirection, HistoryMarker,
    HistoryPage, HistoryPageOptions, HistorySortField, HistoryTimelineOptions,
    ObjectHistoryOptions, RelationHistoryOptions,
};

mod permission_response;
pub use permission_response::{
    CollectionPermissionSet, CollectionPermissionsResponse, EffectiveGroupPermission, GroupGrant,
    GroupPermissionsResult, GroupResult, PermissionResult, PrincipalCollectionPermissions,
};
pub use token::{
    CurrentTokenMetadata, NewTokenRequest, PrincipalTokenMetadata, PrincipalTokenPointResponse,
    RenewTokenRequest,
};

mod principal;
pub use principal::{MeResponse, MembershipPrincipal, PrincipalMember};
