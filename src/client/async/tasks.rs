use super::*;
use crate::{LifecycleAvailability, TaskIdentity};
use std::time::Duration;

pub struct Tasks {
    pub(super) client: Client<Authenticated>,
}

impl Tasks {
    /// Discover permitted lifecycle operations. Older servers may return 404.
    pub async fn lifecycle_capabilities(&self) -> Result<crate::LifecycleCapabilities, ApiError> {
        self.client
            .request_with_endpoint(
                reqwest::Method::GET,
                &Endpoint::LifecycleConfig,
                vec![],
                vec![],
                EmptyPostParams,
            )
            .await?
            .ok_or_else(|| ApiError::EmptyResult("Missing lifecycle capabilities".into()))
    }

    /// Request durable cancellation. A returned running task still needs executor
    /// cleanup; use wait() to observe its terminal state. Remote side effects may
    /// already have occurred; inspect remote_side_effect_state and item counts.
    pub async fn cancel(
        &self,
        task_id: impl Into<TaskId>,
        request: TaskCancelRequest,
    ) -> Result<TaskResponse, ApiError> {
        let raw = self
            .client
            .request_with_endpoint_raw(
                reqwest::Method::POST,
                &Endpoint::TaskCancel,
                vec![(Cow::Borrowed("task_id"), task_id.into().to_string().into())],
                vec![],
                request,
            )
            .await?;
        shared::decode_json_body(&raw.body)
    }

    pub(super) fn new(client: Client<Authenticated>) -> Self {
        Self { client }
    }

    pub async fn get(&self, task_id: impl Into<TaskId>) -> Result<TaskResponse, ApiError> {
        let task_id = task_id.into();
        self.client
            .request_with_endpoint::<EmptyPostParams, TaskResponse>(
                reqwest::Method::GET,
                &Endpoint::TasksById,
                vec![(Cow::Borrowed("task_id"), task_id.to_string().into())],
                vec![],
                EmptyPostParams,
            )
            .await
            .and_then(|opt| opt.ok_or(ApiError::EmptyResult("Task returned empty result".into())))
    }

    pub fn events(&self, task_id: impl Into<TaskId>) -> CursorRequest<TaskEventResponse> {
        let task_id = task_id.into();
        CursorRequest::new(
            self.client.clone(),
            Endpoint::TaskEvents,
            vec![(Cow::Borrowed("task_id"), task_id.to_string().into())],
        )
    }

    /// Poll by ID, checking the first UUID observed against all later responses.
    pub fn wait(&self, task_id: impl Into<TaskId>) -> TaskWaitOp {
        TaskWaitOp::new(
            self.client.clone(),
            shared::TaskWaitTarget::new(task_id.into(), None),
        )
    }

    /// Wait for a submitted or rediscovered task, checking its UUID from the first poll.
    pub fn wait_for(&self, task: &TaskResponse) -> TaskWaitOp {
        TaskWaitOp::new(
            self.client.clone(),
            shared::TaskWaitTarget::new(task.id, task.task_identity),
        )
    }

    /// Look up one visible, retained task. Empty results include inaccessible tasks.
    pub async fn find_by_identity(
        &self,
        identity: TaskIdentity,
    ) -> Result<Option<TaskResponse>, ApiError> {
        let tasks = self
            .query()
            .task_identity(identity)
            .limit(1)
            .include_total(false)
            .list()
            .await?;
        shared::discover_task(identity, tasks)
    }

    /// Resolve a saved UUID and wait from that first observation.
    pub fn wait_by_identity(&self, identity: TaskIdentity) -> TaskResumeOp {
        TaskResumeOp {
            client: self.client.clone(),
            identity,
            options: shared::TaskWaitOptions::default(),
        }
    }

    /// Bind operations to this task after checking server support with the same client.
    ///
    /// Returns an error without attempting the operation if the UUID is absent,
    /// discovery fails or the server does not advertise the precondition.
    pub async fn guarded(&self, task: &TaskResponse) -> Result<GuardedTask, ApiError> {
        let identity = task
            .task_identity
            .ok_or(ApiError::TaskIdentityPreconditionUnavailable)?;
        let capabilities = self.lifecycle_capabilities().await?;
        if capabilities.task_identity_precondition != LifecycleAvailability::Available {
            return Err(ApiError::TaskIdentityPreconditionUnavailable);
        }
        Ok(GuardedTask {
            client: self.client.clone(),
            id: task.id,
            identity,
        })
    }

    /// Automatic result reads may use numeric routes only for legacy tasks.
    pub(super) async fn output_guard(
        &self,
        task: &TaskResponse,
    ) -> Result<Option<GuardedTask>, ApiError> {
        if task.task_identity.is_none() {
            return Ok(None);
        }
        self.guarded(task).await.map(Some)
    }

    pub fn query(&self) -> TaskListRequest {
        TaskListRequest {
            query: shared::TaskQuery::default(),
            inner: CursorRequest::new(self.client.clone(), Endpoint::Tasks, UrlParams::default()),
        }
    }
}

/// Typed task discovery with cursor pagination. Invalid combinations fail before transport.
/// Filters combine with AND; members of `kinds` and `statuses` combine with OR.
pub struct TaskListRequest {
    pub(super) inner: CursorRequest<TaskResponse>,
    pub(super) query: shared::TaskQuery,
}

impl TaskListRequest {
    /// Rediscover a task by stable UUID after reconnecting.
    pub fn task_identity(mut self, identity: crate::TaskIdentity) -> Self {
        self.query.task_identity = Some(identity);
        self
    }

    /// Explicit target class. This does not include every task touching a class.
    pub fn class_id(mut self, value: ClassId) -> Self {
        self.query.class_id = Some(value);
        self
    }

    /// Explicit target object.
    pub fn object_id(mut self, value: ObjectId) -> Self {
        self.query.object_id = Some(value);
        self
    }

    /// Explicit target collection for a remote call or archive query.
    pub fn collection_id(mut self, value: CollectionId) -> Self {
        self.query.collection_id = Some(value);
        self
    }

    /// Schema revision to discover; requires `class_id`.
    pub fn schema_revision(mut self, value: SchemaRevision) -> Self {
        self.query.schema_revision = Some(value);
        self
    }

    /// Computation revision to discover; requires `class_id`.
    pub fn computation_revision(mut self, value: ComputationRevision) -> Self {
        self.query.computation_revision = Some(value);
        self
    }

    /// Retained schema operation kind.
    pub fn schema_work_kind(mut self, value: SchemaWorkKind) -> Self {
        self.query.schema_work_kind = Some(value);
        self
    }

    /// Retained schema operation status.
    pub fn schema_work_status(mut self, value: SchemaWorkStatus) -> Self {
        self.query.schema_work_status = Some(value);
        self
    }

    /// Remote target configuration identity.
    pub fn remote_target_id(mut self, value: RemoteTargetId) -> Self {
        self.query.remote_target_id = Some(value);
        self
    }

    /// Whether a remote side effect may have occurred.
    pub fn remote_side_effect_state(mut self, value: TaskRemoteSideEffectState) -> Self {
        self.query.remote_side_effect_state = Some(value);
        self
    }

    /// Captured export scope kind.
    pub fn export_scope_kind(mut self, value: ExportScopeKind) -> Self {
        self.query.export_scope_kind = Some(value);
        self
    }

    /// Resolved export template identity.
    pub fn export_template_id(mut self, value: ExportTemplateId) -> Self {
        self.query.export_template_id = Some(value);
        self
    }

    /// Known export warning outcome; false does not match unknown facts.
    pub fn export_has_warnings(mut self, value: bool) -> Self {
        self.query.export_has_warnings = Some(value);
        self
    }

    /// Known export truncation outcome.
    pub fn export_truncated(mut self, value: bool) -> Self {
        self.query.export_truncated = Some(value);
        self
    }

    /// Captured import dry-run option.
    pub fn import_dry_run(mut self, value: bool) -> Self {
        self.query.import_dry_run = Some(value);
        self
    }

    /// Captured import atomicity policy.
    pub fn import_atomicity(mut self, value: ImportAtomicity) -> Self {
        self.query.import_atomicity = Some(value);
        self
    }

    /// Captured import collision policy.
    pub fn import_collision_policy(mut self, value: ImportCollisionPolicy) -> Self {
        self.query.import_collision_policy = Some(value);
        self
    }

    /// Captured import permission policy.
    pub fn import_permission_policy(mut self, value: ImportPermissionPolicy) -> Self {
        self.query.import_permission_policy = Some(value);
        self
    }

    /// Whether a terminal import has a known nonzero failure count.
    pub fn import_has_failed_items(mut self, value: bool) -> Self {
        self.query.import_has_failed_items = Some(value);
        self
    }

    /// Captured backup history option.
    pub fn backup_include_history(mut self, value: bool) -> Self {
        self.query.backup_include_history = Some(value);
        self
    }

    /// Output retention state for exports, backups, schema profiles and archive queries.
    pub fn output_state(mut self, value: TaskOutputDiscoveryState) -> Self {
        self.query.output_state = Some(value);
        self
    }

    /// Terminal or nonterminal tasks; must agree with every selected status.
    pub fn terminal(mut self, value: bool) -> Self {
        self.query.terminal = Some(value);
        self
    }

    /// Match shared review state. Unfinished tasks also match false.
    pub fn acknowledged(mut self, value: bool) -> Self {
        self.query.acknowledged = Some(value);
        self
    }

    /// Durable cancellation intent, independent of terminal status.
    pub fn cancel_requested(mut self, value: bool) -> Self {
        self.query.cancel_requested = Some(value);
        self
    }

    /// Terminal stop reason.
    pub fn terminal_reason(mut self, value: TaskTerminalReason) -> Self {
        self.query.terminal_reason = Some(value);
        self
    }

    /// Originating trace identity.
    pub fn trace_id(mut self, value: TaskTraceId) -> Self {
        self.query.trace_id = Some(value);
        self
    }

    /// Created timestamp inclusive lower bound, serialized as RFC 3339.
    pub fn created_after(mut self, value: HubuumDateTime) -> Self {
        self.query.created_after = Some(value);
        self
    }

    /// Created timestamp exclusive upper bound, serialized as RFC 3339.
    pub fn created_before(mut self, value: HubuumDateTime) -> Self {
        self.query.created_before = Some(value);
        self
    }

    /// Started timestamp inclusive lower bound, serialized as RFC 3339.
    pub fn started_after(mut self, value: HubuumDateTime) -> Self {
        self.query.started_after = Some(value);
        self
    }

    /// Started timestamp exclusive upper bound, serialized as RFC 3339.
    pub fn started_before(mut self, value: HubuumDateTime) -> Self {
        self.query.started_before = Some(value);
        self
    }

    /// Finished timestamp inclusive lower bound, serialized as RFC 3339.
    pub fn finished_after(mut self, value: HubuumDateTime) -> Self {
        self.query.finished_after = Some(value);
        self
    }

    /// Finished timestamp exclusive upper bound, serialized as RFC 3339.
    pub fn finished_before(mut self, value: HubuumDateTime) -> Self {
        self.query.finished_before = Some(value);
        self
    }

    /// Select a class relation target, setting its kind and ID together.
    /// Replaces any earlier relation target.
    pub fn class_relation(mut self, relation_id: ClassRelationId) -> Self {
        self.query.relation = Some(shared::TaskRelationTarget::Class(relation_id));
        self
    }

    /// Select a object relation target, setting its kind and ID together.
    /// Replaces any earlier relation target.
    pub fn object_relation(mut self, relation_id: ObjectRelationId) -> Self {
        self.query.relation = Some(shared::TaskRelationTarget::Object(relation_id));
        self
    }

    /// Match any of these kinds; replaces the earlier selection. Empty sets are rejected.
    pub fn kinds(mut self, values: impl IntoIterator<Item = TaskKind>) -> Self {
        self.query.kinds = Some(values.into_iter().collect());
        self
    }

    /// Match any of these statuses; replaces the earlier selection. Empty sets are rejected.
    pub fn statuses(mut self, values: impl IntoIterator<Item = TaskStatus>) -> Self {
        self.query.statuses = Some(values.into_iter().collect());
        self
    }

    pub fn kind(mut self, kind: TaskKind) -> Self {
        self.query.kinds = Some(vec![kind]);
        self
    }

    pub fn status(mut self, status: TaskStatus) -> Self {
        self.query.statuses = Some(vec![status]);
        self
    }

    pub fn submitted_by(mut self, principal_id: impl Into<PrincipalId>) -> Self {
        self.query.submitted_by = Some(principal_id.into());
        self
    }

    pub fn limit(mut self, limit: usize) -> Self {
        self.inner = self.inner.limit(limit);
        self
    }

    pub fn include_total(mut self, include_total: bool) -> Self {
        self.inner = self.inner.include_total(include_total);
        self
    }

    pub fn sort<S: AsRef<str>>(mut self, field: S, direction: SortDirection) -> Self {
        self.inner = self.inner.sort(field, direction);
        self
    }

    pub fn cursor<V: ToString>(mut self, cursor: V) -> Self {
        self.inner = self.inner.cursor(cursor);
        self
    }

    pub(super) fn prepare(mut self) -> Result<CursorRequest<TaskResponse>, ApiError> {
        self.inner.query_params.extend(self.query.into_filters()?);
        Ok(self.inner)
    }

    pub async fn page(self) -> Result<shared::Page<TaskResponse>, ApiError> {
        self.prepare()?.page().await
    }

    pub async fn list(self) -> Result<Vec<TaskResponse>, ApiError> {
        self.prepare()?.list().await
    }

    pub async fn all(self) -> Result<Vec<TaskResponse>, ApiError> {
        self.prepare()?.all().await
    }

    pub fn pages(self) -> PageStream<TaskResponse> {
        Box::pin(async_stream::try_stream! {
            use futures_util::StreamExt;
            let mut pages = self.prepare()?.pages();
            while let Some(page) = pages.next().await { yield page?; }
        })
    }

    pub fn items(self) -> ItemStream<TaskResponse> {
        Box::pin(async_stream::try_stream! {
            use futures_util::StreamExt;
            let mut items = self.prepare()?.items();
            while let Some(item) = items.next().await { yield item?; }
        })
    }
}

pub struct TaskWaitOp {
    pub(super) client: Client<Authenticated>,
    target: shared::TaskWaitTarget,
    pub(super) options: shared::TaskWaitOptions,
}

impl TaskWaitOp {
    /// Save this ID before starting a wait. Dropping the wait does not cancel the task.
    pub fn task_id(&self) -> TaskId {
        self.target.id()
    }

    fn new(client: Client<Authenticated>, target: shared::TaskWaitTarget) -> Self {
        Self {
            client,
            target,
            options: shared::TaskWaitOptions::default(),
        }
    }

    pub fn poll_interval(mut self, interval: std::time::Duration) -> Self {
        self.options = self.options.with_poll_interval(interval);
        self
    }

    pub fn timeout(mut self, timeout: Option<std::time::Duration>) -> Self {
        self.options = self.options.with_timeout(timeout);
        self
    }

    pub(super) fn with_options(mut self, options: shared::TaskWaitOptions) -> Self {
        self.options = options;
        self
    }

    /// Stable reference supplied at submission or learned by [Self::send_ref].
    pub fn task_identity(&self) -> Option<TaskIdentity> {
        self.target.identity()
    }

    /// Double the delay during inactivity with jitter and a five second cap.
    /// Calling `poll_interval` afterwards restores fixed polling.
    pub fn adaptive_polling(mut self) -> Self {
        self.options = self.options.adaptive();
        self
    }

    pub async fn send(mut self) -> Result<TaskResponse, ApiError> {
        self.send_ref().await
    }

    /// Keep this handle after timeout or interruption to recover the observed UUID.
    pub async fn send_ref(&mut self) -> Result<TaskResponse, ApiError> {
        let budget = shared::WaitDeadline::new(self.options, Some(self.task_id()));
        self.poll(budget, None).await
    }

    async fn poll(
        &mut self,
        budget: shared::WaitDeadline,
        mut first: Option<TaskResponse>,
    ) -> Result<TaskResponse, ApiError> {
        let tasks = self.client.tasks();
        let mut schedule = shared::PollSchedule::new(self.options);
        loop {
            let task = match first.take() {
                Some(task) => task,
                None => budget.request(tasks.get(self.task_id())).await?,
            };
            self.target.observe(&task)?;
            if task.status.is_terminal() {
                return Ok(task);
            }
            let delay = budget.bound(schedule.next(&task))?;
            tokio::time::sleep(delay).await;
            // A sleep can take the whole remaining budget. Never issue a final GET then.
            budget.remaining()?;
        }
    }
}

/// A UUID lookup and subsequent polls use a single wait budget.
pub struct TaskResumeOp {
    client: Client<Authenticated>,
    identity: TaskIdentity,
    options: shared::TaskWaitOptions,
}

impl TaskResumeOp {
    /// Set a fixed interval between observations.
    pub fn poll_interval(mut self, interval: Duration) -> Self {
        self.options = self.options.with_poll_interval(interval);
        self
    }

    /// Double the delay during inactivity with jitter and a five second cap.
    pub fn adaptive_polling(mut self) -> Self {
        self.options = self.options.adaptive();
        self
    }

    /// Include discovery in the timeout. Zero allows one immediate lookup.
    pub fn timeout(mut self, timeout: Option<Duration>) -> Self {
        self.options = self.options.with_timeout(timeout);
        self
    }

    /// Return `None` when discovery finds no visible, retained task.
    pub async fn send(self) -> Result<Option<TaskResponse>, ApiError> {
        let budget = shared::WaitDeadline::new(self.options, None);
        let tasks = self.client.tasks();
        let Some(task) = budget
            .request(tasks.find_by_identity(self.identity))
            .await?
        else {
            return Ok(None);
        };
        let mut wait = tasks.wait_for(&task).with_options(self.options);
        wait.poll(budget.resolved(task.id), Some(task))
            .await
            .map(Some)
    }
}

/// Operations on one task using a server-enforced UUID precondition.
/// Construct this through [Tasks::guarded] after each reconnect.
pub struct GuardedTask {
    client: Client<Authenticated>,
    id: TaskId,
    identity: TaskIdentity,
}

impl GuardedTask {
    /// Request cancellation only if the numeric ID still denotes this task.
    pub async fn cancel(&self, request: TaskCancelRequest) -> Result<TaskResponse, ApiError> {
        let raw = self
            .client
            .request_endpoint(shared::EndpointRequest {
                method: reqwest::Method::POST,
                endpoint: &Endpoint::TaskCancel,
                url_params: vec![("task_id".into(), self.id.to_string().into())],
                query_params: vec![],
                body: request,
                headers: &shared::task_headers(Some(self.identity)),
            })
            .await?;
        let task = shared::decode_json_body(&raw.body)?;
        shared::TaskWaitTarget::new(self.id, Some(self.identity)).observe(&task)?;
        Ok(task)
    }

    /// Mark the terminal task as reviewed for all readers.
    pub async fn acknowledge(&self) -> Result<(), ApiError> {
        self.client
            .request_endpoint(shared::EndpointRequest {
                method: reqwest::Method::POST,
                endpoint: &Endpoint::TaskAcknowledge,
                url_params: vec![("task_id".into(), self.id.to_string().into())],
                query_params: vec![],
                body: EmptyPostParams,
                headers: &shared::task_headers(Some(self.identity)),
            })
            .await?;
        Ok(())
    }

    /// Include the UUID precondition on every event page.
    pub fn events(&self) -> CursorRequest<TaskEventResponse> {
        let mut request = self.client.tasks().events(self.id);
        request.expected_task_identity = Some(self.identity);
        request
    }

    /// Include the UUID precondition on every result page.
    pub fn import_results(&self) -> CursorRequest<ImportTaskResultResponse> {
        let mut request = self.client.imports().results(self.id);
        request.expected_task_identity = Some(self.identity);
        request
    }

    /// Read and decode a backup with the configured response size limit.
    pub async fn backup_output(&self) -> Result<BackupDocument, ApiError> {
        self.client
            .backups()
            .output_for(self.id, Some(self.identity))
            .await
    }

    /// Read and decode an export with the configured response size limit.
    pub async fn export_output(&self) -> Result<ExportResult, ApiError> {
        self.client
            .exports()
            .output_for(self.id, Some(self.identity))
            .await
    }

    /// Stream the original backup with a mandatory digest check at EOF.
    pub async fn backup_output_stream(&self) -> Result<ExportOutputStream, ApiError> {
        self.client
            .backups()
            .stream_for(self.id, Some(self.identity))
            .await
    }

    /// Stream the original export with verification of the advertised digest.
    pub async fn export_output_stream(&self) -> Result<ExportOutputStream, ApiError> {
        self.client
            .exports()
            .stream_for(self.id, Some(self.identity))
            .await
    }
}
