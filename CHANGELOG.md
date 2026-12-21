# Changelog

All notable changes to this project will be documented in this file.

The format is based on Keep a Changelog, and this project aims to follow Semantic Versioning.

## [Unreleased]

### Added

- Resume tasks from a saved UUID and opt into adaptive polling. Use
  `send_ref()` to keep the observed UUID after a wait fails.
- Submit, wait and stream backups and exports with `send_to_path` or `send_to`.
  Save the task reference through `on_submitted` before waiting.
- Guard downloads, event and import pages, cancellation and single-task
  acknowledgement when the server advertises UUID checks. Discover shared
  review state with the `acknowledged` filter.
- Discover lifecycle capabilities, find tasks by stable UUID and inspect waiting
  activity, result windows, admission failures and protected submission receipts.
- Filter archive queries by collection and output state. Preserve known
  capabilities when discovery omits other fields.
- Recognize Project 3 backup formats 11 and 12. Restore them with a compatible
  server. The pinned v0.0.25 server still writes format 10.
- Stream exports and backups into a sink with byte count and SHA-256 checks.
  Treat a failed or interrupted transfer as incomplete.

### Changed

- Automatic backup, export and import result reads now require UUID checks
  when a task supplies its identity. This breaks compatibility with earlier
  Project 3 previews that return UUIDs without checking them. Upgrade those
  servers to advertise and enforce `task_identity_precondition`. The pinned
  release and explicit numeric lookups keep their existing behavior.
- Apply wait deadlines to status reads and retry delays. A zero timeout
  still allows one immediate check.
- Validate attached tokens on v1 first and use v0 only after a 404.
- Check task identity while waiting, including when a restored server reuses
  a numeric task ID. Pass the original task to `wait_for(&task)` to check the
  UUID on the first poll.
- Stop retrying submissions when the server reports an exhausted cumulative
  work budget. Keep the original key when a legacy request cannot be verified.

## [0.22.0] - 2026-12-11

This release explicitly targets Hubuum server v0.0.25.

### Security

- Require `serde_json` 1.0.157 or later to address
  [RUSTSEC-2026-0649](https://rustsec.org/advisories/RUSTSEC-2026-0649.html),
  [RUSTSEC-2026-0650](https://rustsec.org/advisories/RUSTSEC-2026-0650.html), and
  [RUSTSEC-2026-0659](https://rustsec.org/advisories/RUSTSEC-2026-0659.html).
- Require `url` 2.5.9 or later in the 2.x series to fix a stack overflow in
  URL origin resolution.
  [RustSec advisory RUSTSEC-2026-0592](https://rustsec.org/advisories/RUSTSEC-2026-0592.html)

### Added

- Generated blocking and async bindings for all v0.0.25 OpenAPI operations,
  with UUIDs, validated IDs, tagged alternatives and explicit nullability.
  Hosted browser operations expose HTML, redirect locations and cookies.
- Typed runtime-settings snapshots, audit history, pagination replacement and
  query-observation replacement. OIDC and OAuth candidate constructors accept
  typed provider definitions, including membership, admission and delegated
  bearer configuration. Existing JSON inputs are checked during construction.

- Project-only async/blocking external-authentication interactions, redacted
  proofs, bounded polling, cancellation, exact-family cleanup and ordinary
  rotating session/store adoption. Hubuum owns upstream protocol exchange.
- Runtime LDAP/OIDC/OAuth candidate administration with typed credential actions,
  verified activation receipts, revisions, locks and replica status. See
  [external authentication](docs/external-authentication.md).
- Hosted browser settings and security-candidate IDs in administrative responses.

### Changed

- **Breaking server behavior:** direct authentication preflight and reset and
  authorization replacement and reset now return a conflict. Migrate these
  changes to verified security candidates, using `release_ownership` to return
  a group to deployment ownership.

### Fixed

- Include the generated OpenAPI modules in the published crate.
- Hosted browser form submissions send the origin of the browser-facing client,
  including non-default ports.

- Authentication candidates accept a write-only administrator password for assigning
  LDAP, OIDC and OAuth deployment secret references. Browser interactions support
  a separately configured public browser origin for internal API clients.
- Runtime Treetop candidates accept the deployment-only trust profile and
  timeouts up to the server's 60,000 ms ceiling.
- Fresh approvals keep their original bearer through the exact mutation instead
  of refreshing onto another credential. Obtain a new approval after replacement
  or expiry.

## [0.21.0] - 2026-11-09

This release explicitly targets Hubuum server v0.0.22. Upgrade the server before
using runtime-settings discovery or replacing legacy query-observation calls.

### Added

- Discover runtime configuration groups and schemas, read requested/effective values, and send revision-checked partial edits or deployment resets through matching async and blocking APIs. Groups, fields, titles, descriptions, limits, and enum explanations are supplied by the server.
- Runnable async and blocking examples for field discovery, schema suggestion
  review, and explicit activation after whole-class impact analysis. CI checks
  the examples with each supported feature combination.

### Changed

- **Breaking:** remove `query_observations()`, `set_query_observations()`,
  `QueryObservationUpdateRequest`, `Endpoint::AdminQueryObservations`, and
  `QueryObservationSettings::runtime_override`, matching server v0.0.22. Use
  `runtime_settings_group("query_observations")` and `patch_runtime_settings()`
  with the revision read from that group; use `release_runtime_settings()` to
  restore deployment ownership. Read revisions and ownership from runtime
  settings instead of the removed override field.
- Preserve redacted runtime-settings reports in `RunningConfig`, including
  unfamiliar groups; group responses also expose change time and actor.
- Target the server's 272-operation contract and retain Rust 1.88 and the
  existing public feature combinations. The complete dependency graph remains
  at the latest versions compatible with that MSRV and repository policy.

## [0.20.0] - 2026-10-26

This release explicitly targets Hubuum server v0.0.21. Upgrade the server before
using field discovery or schema suggestions.

### Added

- Bounded field discovery by class ID, exact name, or class handle in async and
  blocking clients. Validated options preserve structured paths, sampled counts,
  computed-field sources, previews, and truncation without downloading objects.
- Typed schema profiling requests, task discovery, retained reports, and a
  submit/wait/fetch suggestion helper. Reviewed candidates feed explicit staging;
  whole-class impact analysis and activation remain separate actions. Failed,
  cancelled, expired, and inaccessible work retains actionable errors.
- Coverage of the server's profiling execution timeout in administrator settings.

### Changed

- **Breaking:** `TaskDetails` adds `schema_profiling`. Existing complete struct
  literals must add `schema_profiling: None` or use `..Default::default()`;
  exhaustive patterns must bind the new field or add `..`.
  Existing deserialization and accessors continue to accept older responses.
- Target Hubuum server v0.0.21 and its 261-operation contract. Refresh compatible
  dependencies while retaining Rust 1.88 and the existing public feature sets.

## [0.19.0] - 2026-10-24

This release explicitly targets Hubuum server v0.0.20.
The server image, Rust 1.88 MSRV, and public feature combinations are unchanged.
Existing callers must follow the [0.19 migration guide](docs/migration-0.19.md)
for the breaking Rust API changes below; no server data migration is required.

### Changed

- **Breaking:** resource IDs reject zero and negative values in constructors,
  parsing, and deserialization. Replace primitive conversions with `Id::new(value)?`
  or `Id::try_from(value)?`; pass typed IDs to resource queries and relation
  exclusions. ID-bearing resources and required-ID creation bodies no longer
  implement `Default`. Use checked creation builders or explicit request fields.
- **Breaking:** low-level resource requests select their resource with a type
  parameter instead of a dummy default instance. Historical relation variants
  now contain their matching typed endpoints. Computed response revisions use
  `ComputationRevision`. See [migration instructions](docs/migration-0.19.md).
- Task discovery validates typed filter state before serializing requests.
  Async and blocking requests share preparation, header validation, and request
  plans. Resource generation resolves each field type once for models and builders.

## [0.18.0] - 2026-10-23

This release explicitly targets Hubuum server v0.0.20.
The server image, Rust 1.88 MSRV, and public feature combinations are unchanged.
Existing 0.17.0 callers need no migration.

### Added

- Typed related-object filter groups for class object lists by ID or name in
  async and blocking clients. `RelatedObjectFilter` provides typed target-field
  predicates, exact class selectors, and bounded relationship depth. Query
  builders reject invalid aliases, duplicate groups, more than four groups, and
  invalid JSON paths before transport.

### Changed

- Refresh compatible dependencies, updating `smallvec` to 1.16.4.

## [0.17.0] - 2026-10-23

This release explicitly targets Hubuum server v0.0.20.
The server image, Rust 1.88 MSRV, and public feature combinations are unchanged.
Existing 0.16.0 callers need no migration.

### Added

- Typed coverage for all eleven remaining Hubuum v0.0.20 history routes in async
  and blocking clients: class/object timelines and entry lookup, exact-name
  history across identities, historical class populations, direct relationship
  history and as-of views, and historical computed values. Validated options
  preserve cursor metadata, retained-history coverage, and explicit unavailability.

- Opt-in persistent rotating sessions through `SessionStore`, `SessionStoreGuard`,
  and redacted, serializable `StoredSession` snapshots. Both client modes expose
  `login_session_with_store` and `resume_session`, coordinate refresh with an
  application-owned exclusive store lock, and persist single-use credential
  consumption before exchange. Clients remain bound to their original session
  family so concurrent logout cannot remove a newer login from storage.
  Existing in-memory sessions retain their behavior.

- Typed bounded search hydration in both client modes, with validated roots,
  target class selectors, depth/path limits, typed paths, and truncation metadata.

- Validated directional relation labels through `RelationLabel`, class-relation
  responses, and class-handle creation options in both client modes. Labels
  preserve the server's stored direction independently of template aliases.

- Typed administrator query-observation reads and enable/disable updates in both
  client modes, including the effective shared `runtime_override`.

- Typed credential creation provenance and recent source history through
  `token_activity` on authenticated clients and user/service-account handles,
  in both async and blocking modes. Validated offset pagination preserves
  session-family correlation, retention, collection status, and overflow evidence;
  debug output omits source addresses.
- Session lifetime and retention settings in public and administrator configuration,
  plus administrator credential-activity settings. These fields are optional so
  older server responses preserve unavailable values as `None`.

### Fixed

- Redact pagination cursors and class/object history snapshot contents from
  `Debug` output.

### Changed

- Refresh compatible dependencies, including ICU 2.4, `cc` 1.10.0,
  `webpki-root-certs` 1.0.11, and their supporting crates. Allowing newer Rust
  requirements did not enable additional dependency updates.
- Update the pinned RustSec audit Action to its Node 24 implementation; all
  other GitHub Actions already match their latest releases or selected branches.
- Document the server v0.0.20 class-deletion/rebuild deadlock and the workaround
  of waiting for all class reindex tasks before deletion.

## [0.16.0] - 2026-10-22

This release explicitly targets Hubuum server v0.0.20.

### Security

- Update `rustls-webpki` to 0.103.16 and `webpki-root-certs` to 1.0.10 for
  RUSTSEC-2026-0382 and RUSTSEC-2026-0383.

### Added

- Opt-in `login_session(credentials, client_id)` for the server's versioned
  interactive session API, with sync/async parity. Cloned clients serialize
  refresh and atomically replace both credentials. Passwords are not retained;
  refresh credentials remain in memory and are never automatically retried.
- `session_info()` exposes non-secret deadlines; `session_providers()` discovers
  providers on the versioned API. Legacy login and explicit PAT injection remain
  available for older servers and service credentials, respectively.

### Changed

- **Breaking server target:** upgrade to Hubuum v0.0.20 and use
  `login_session` for interactive authentication. Older server login routes are
  unavailable on this server. Upgrade API, worker, and restore binaries together
  during the documented offline migration; keep a pre-upgrade backup for rollback.
- Recognize backup format 10 and the 257-operation OpenAPI contract. New history,
  hydration, credential activity, and observation-management operations are
  available through `raw()`; see the documented typed API gaps.
- Refresh all dependencies compatible with Rust 1.88 and all GitHub Actions pins,
  including the HTTPmock 0.9 test API.
- **Breaking:** Client `token()` and deprecated `get_token()` now return
  `Result<Token, ApiError>` snapshots instead of borrowed strings, and
  `token_expires_at()` returns an owned timestamp. Callers must handle unavailable
  session credentials and use `client.token()?.as_str()` when raw bearer access
  is necessary. A refresh failure, cancellation, or ambiguous response requires
  login again; logout clears session credentials across clones.
- Enable Tokio's `sync` feature for async refresh coordination. The Rust 1.88
  MSRV and supported public feature combinations remain unchanged.

## [0.15.1] - 2026-10-19

This release explicitly targets Hubuum server v0.0.19.

### Added

- Emit versioned tracing spans for requests, HTTP/custom-transport attempts,
  retries, and streamed body lifetimes in both async and blocking clients.
  Automatic pagination emits page events. Fields exclude credentials, URLs,
  query values, bodies, and error text; applications control their subscriber.
  See [the diagnostics contract](docs/tracing.md).

### Changed

- Refresh build dependencies `cc` to 1.9.0 and `find-msvc-tools` to 0.1.15.
- Add `tracing` 0.1 as a direct dependency and `tracing-subscriber` 0.3 as a
  test dependency. Feature availability, Rust 1.88 MSRV, public method signatures,
  and the declared Hubuum server v0.0.19 target remain unchanged.

## [0.15.0] - 2026-10-19

### Compatibility

- This release explicitly targets Hubuum server v0.0.19 and its immutable
  released image, with a reconciled 240-operation contract. Rust 1.88 and public
  feature combinations are unchanged.
- Refresh all compatible direct and transitive dependencies, including Tokio,
  AWS-LC, Serde JSON, Schemars, Syn, and Trybuild. Upgrade the test dependency
  Rstest to 0.28, which remains compatible with the declared Rust minimum.

### Added

- Complete typed Hubuum server v0.0.19 query-usage management and administrative
  analysis in async and blocking clients: validated patterns, revision-checked
  replacement and deletion, schema assessments, bounded observations, suggestions,
  native resource ownership, and adapter progress.
- Typed system event subscription CRUD and notification preview/test operations.
  Authentication events expose typed event-time subjects and subscription filters.
  Class, object, and selected global audit queries support `include_relations`.
- Typed observation settings in administrative configuration and backup format 9
  support, preserving query-usage declarations through backup and restore.

- Typed structured POST search in async and blocking clients, including all seven
  resource targets, boolean and related-object predicates, sorting, cursor
  pagination, optional totals, and incremental SSE events. Requests validate the
  version 1 DSL and body limits locally; query values and cursors are redacted
  from debug output. Existing GET search remains available.

### Fixed

- Object `.data().path(...)` filters now use the server's `json_data` query key.
  Revision-checked DELETE requests preserve query parameters.

### Security

- Update the locked Rustls dependency from 0.23.45 to 0.23.46 to address
  RUSTSEC-2026-0346, RUSTSEC-2026-0347, RUSTSEC-2026-0348, and RUSTSEC-2026-0349.

### Changed

- **Breaking Rust API:** `EventSubscriptionFilter` adds subject principal,
  identity-scope, and administrator-status fields. Add these fields to exhaustive
  literals or use `..Default::default()`. This change requires client 0.15.0.
- **Server upgrade:** format 9 backups require server v0.0.19 or newer to restore;
  formats 6–8 remain recognized. Upgrade the restore server before using new
  backups, retain a pre-upgrade backup for rollback, and replace blank principal
  names before upgrading. Direct server connections use HTTP/1.1.

- Completed the async quick-start prerequisites, clarified collection parents, and pinned Atlas examples to the declared server target.

## [0.14.1] - 2026-10-06

### Compatibility

- Refresh compatible dependencies to Hyper 1.12, h2 0.4.20, and zeroize 1.9.1.
- This release explicitly targets Hubuum server v0.0.18. Reconcile its
  235-operation contract and pin required integration checks to its immutable
  released image. Rust 1.88, public APIs, and feature combinations are unchanged.
- Collection webhook setup in both async and blocking modes is now required in
  the canonical consumer suite. Global sink fixtures explicitly grant collection
  use before creating subscriptions, matching the server authorization model.
- **Breaking (server upgrade and backup output):** the new target requires an
  offline migration and emits format 8 backups. Formats 6 and 7 remain accepted.
  Stop all server writers and take a PostgreSQL snapshot before migrating; deploy
  matching v0.0.18 binaries together. Rollback requires that snapshot and matching
  v0.0.17 binaries; older servers cannot restore format 8.
- **Breaking (server authorization):** subscription creation and edits require
  `ReadAudit` plus `ManageEventSubscription` and collection ownership or a direct
  sink grant. Bind credential-bearing webhooks to a fixed destination before
  enabling delivery. These server requirements do not change the Rust API.

## [0.14.0] - 2026-10-06

### Compatibility

- This release explicitly targets Hubuum server v0.0.17 and its immutable tested
  image. The new collection integration methods are optional extensions requiring
  the coordinated server update after v0.0.17; existing APIs retain the pinned
  v0.0.17 baseline. Rust 1.88 and the public feature combinations are unchanged.
- Update the HTTP connection coordination dependency `want` to 0.3.2 after
  refreshing all dependencies compatible with the declared MSRV.

### Changed

- Recognize backup format 8 from the collection-integration server update while
  retaining formats 6 and 7. The pinned v0.0.17 server still emits format 7.

### Fixed

- Collection destination queries expose only filters supported by the server.

### Added

- Collection-owned webhook CRUD and permitted sink discovery through
  `collection(id).event_sinks()` and `collection_event_sinks(id)` in both client modes.
- Administrator methods to list, grant and revoke a global sink's collection use.
  Safe collection destination models omit configuration, URLs and credentials.

## [0.13.0] - 2026-10-05

### Compatibility

- This release explicitly targets Hubuum server v0.0.17, with its 227-operation,
  336-schema OpenAPI contract and immutable multi-platform image
  `sha256:cc0518167816bfddb38853b8b7217c4a347511318d51e1abca93ca418f31b302`.
  Rust 1.88 and public feature availability remain unchanged. The canonical
  pinned run passed 93 library and 33 consumer tests plus all four
  restore/recovery variants; 87 wire-model mappings are reconciled.
- Accept backup formats 6 and 7; `CURRENT_BACKUP_VERSION` is now 7. The server
  produces format 7 and accepts format 6 with legacy notification defaults.
- Preserve event sink delivery policies in CRUD and imports, task-kind
  subscription filters, and delivery purpose and deferral details. Delivery
  intervals are validated from 1 to 86,400,000 milliseconds. System-subscription
  CRUD and notification preview/test are available through `raw()`; see
  [the documented coverage](openapi/known-gaps.md#v0017-notifications).
- Refresh the lockfile to Mio 1.2.4 after checking all workspace dependencies.
  Verify all action pins against upstream releases and maintained branches;
  the existing pins are current, including the Node 24 audit action revision.

### Breaking changes and migration

- **Breaking Rust API:** `EventSubscriptionDeliveryHealth.collection_id` is now
  `Option<CollectionId>`. Handle `None` for system subscriptions and wrap
  collection IDs in `Some` when constructing this response type.
- **Breaking Rust API:** `NewEventSink`, `UpdateEventSink`, and
  `ImportEventSinkInput` gain `delivery_policy`; `EventSubscriptionFilter` gains
  `task_kinds`. Add `None` to exhaustive literals, use `..Default::default()`
  where available, and add `..` to exhaustive destructuring patterns.
- **Server upgrade:** stop all API, worker, and restore-executor writers, take a
  PostgreSQL snapshot, and apply the webhook-notification migration before
  starting matching v0.0.17 binaries. Binary-only rollback is unsupported;
  recovery requires that snapshot and matching v0.0.16 binaries. Older servers
  cannot restore new format-7 backups. Optional Treetop installations must
  upgrade Treetop and their policy bundles to protocol 0.1; see the
  [server release notes](https://github.com/hubuum/hubuum/releases/tag/v0.0.17).

### Changed

- Refresh direct and transitive Rust dependencies, including Tokio, thiserror,
  and TLS support, while retaining the Rust 1.88 minimum supported version.
- Documentation uses the shared warm Hubuum theme from the ecosystem site's
  unversioned stylesheet, including retained release editions. Future styling
  updates no longer require changes or rebuilds in this repository.

### Added

- A walkthrough using the shared Atlas example inventory, with classes, objects,
  relations, and permissions linked to the server-owned import and backup.

- A searchable, versioned documentation site with shared Hubuum navigation,
  automatic GitHub Pages publishing, the latest release as its default,
  immutable release snapshots, and an explicit development edition.

### Fixed

- Documentation tables keep long environment-variable names readable, use wider
  reference layouts, and scroll within the table on small screens. Shared style
  fixes also reach retained release documentation.

## [0.12.0] - 2026-09-22

### Added

- Full typed task discovery for Hubuum server v0.0.16 in both async and blocking
  clients: resource, revision, lifecycle, timestamp, operation-option, output,
  cancellation, and trace filters, including multiple kinds and statuses.
  All filters support cursor pagination through `page`, `all`, `pages`, and
  `items`, with local validation of incompatible combinations.
- Typed retained import/export/backup options and outcomes, explicit resource
  targets, and rebuild, remote-call, and schema-validation details. Unknown
  historical facts remain optional; output state distinguishes unknown,
  available, expired, and not produced.

### Changed

- This release targets Hubuum server v0.0.16 at the existing immutable image
  `sha256:37b3299edd845a0c2aa7772d7d68565233ac8c1802bc44be3fb4bbc6dfa8778e`.
  The 220-operation contract now reconciles 79 Rust wire models. The complete
  pinned library and downstream-consumer suites passed, including all four
  restore/recovery variants. Features, Rust 1.88, and locked dependency versions
  remain unchanged after checking all compatible dependency updates.

### Breaking changes and migration

- **Breaking Rust API:** `ImportTaskDetails`, `ExportTaskDetails`, and
  `BackupTaskDetails` gain optional `retained` fields; `TaskDetails` gains
  `reindex`, `remote_call`, and `schema_validation`. Add `retained: None` or
  the three new `None` fields to existing literals, or use the new
  `..Default::default()` support. Add `..` to exhaustive destructuring patterns.
  Reading existing fields and decoding historical responses remain supported.
- Invalid typed task discovery queries now fail locally with
  `ApiError::InvalidTaskQuery` before transport. Select compatible task kinds,
  include `class_id` for revision filters, use nonempty kind/status sets, and
  ensure timestamp bounds and terminal-status selections agree. `Unknown`
  response fallbacks are rejected as filters except the server-supported
  `TaskOutputDiscoveryState::Unknown`.

## [0.11.2] - 2026-09-22

### Changed

- This release explicitly targets Hubuum server v0.0.16, pinning its
  220-operation OpenAPI contract and immutable multi-platform image
  `sha256:37b3299edd845a0c2aa7772d7d68565233ac8c1802bc44be3fb4bbc6dfa8778e`.
  Required integration tests now assert credential approval enforcement.
- The existing async and blocking approval APIs cover both approval endpoints
  and all six protected operations. Task-discovery filters and additional
  retained details remain available through `raw()`; see
  [task discovery](docs/task-discovery.md) for the typed model limitations.
- Public Rust APIs, features, Rust 1.88, and backup format 6 remain unchanged.
  All dependencies were checked for updates; the existing constraints and
  locked dependency versions remain current under the repository policy.

### Breaking server behavior and upgrade notes

- **Breaking server behavior:** bearer-only token creation/renewal, local user
  creation, password changes, credential-bearing imports (including dry runs),
  and restore confirmation return `403 reauthentication_required`. Update
  applications to use the [explicit approval workflow](docs/credential-approvals.md)
  before upgrading the running server. Existing mutation calls do not prompt
  or automatically retry with a password.
- Keep a verified v0.0.15 backup, quiesce protected mutations, drain workers,
  and apply the task-discovery and credential-approval migrations with
  `hubuum-admin --migrate`. Deploy matching API, worker, administrator, and
  separately supervised restore-executor binaries before resuming operations.
  Older format-6 backups without discovery metadata remain accepted.

## [0.11.1] - 2026-09-22

### Added

- This release explicitly targets Hubuum server v0.0.15 with its existing
  immutable image and 218-operation OpenAPI contract. Credential approvals are
  optional forward support for the upcoming server release.
- Add optional async and blocking fresh credential approval workflows for servers
  incorporating Hubuum PR 423: token creation/renewal, user creation/password
  changes, credential imports, and restore confirmation. Approved operations
  retain the exact request and bearer, copy the server-resolved token expiry,
  support revision/idempotency headers, and expose retained consumption evidence.
- Expose structured API error reasons and `is_reauthentication_required()` so
  applications can request fresh authentication when the server requires it.
  Existing calls and the v0.0.15 target remain unchanged; older servers need not
  implement approvals. See [the approval guide](docs/credential-approvals.md).

### Changed

- Refresh the pinned PostgreSQL 18 integration fixture image.

- Refresh locked Rust dependencies, including hyper-rustls 0.27.10 and rand
  0.10.3, and pin GitHub Actions to verified current revisions. Rust 1.88 and
  public feature availability remain unchanged.

### Upgrade notes

- No breaking Rust API changes. Before upgrading to a server that enforces
  credential approvals, update applications to request fresh authentication
  and submit the approved operation. Updating the crate alone does not enable
  the approval flow; existing mutation methods retain their original behavior.
- The declared server target remains v0.0.15. Full integration coverage against
  an immutable candidate with approval enforcement supplements the pinned run;
  it does not declare support for every upcoming server API addition.

## [0.11.0] - 2026-09-16

### Added

- This release explicitly targets Hubuum server v0.0.15, pinning its
  218-operation OpenAPI contract and immutable multi-platform image
  `sha256:36af667dbc9e221a40448496d4a87e168c999d0834df4b69177345ff3d36e821`.
- Add equivalent async and blocking `class_schema()` and class-handle `schema()`
  helpers for revisions, staging, impact analysis, activation, compliance pages,
  revalidation, cancellation, and retained HTML repair reports. Schema revisions,
  report URLs, and page bounds are validated; diagnostic debug output is redacted.
- Add `tasks().cancel()`, validated cancellation reasons, the `SchemaValidation`
  task kind, and cancellation, deadline, unattempted-item, and remote-side-effect
  metadata. Cancellation may require polling before executor cleanup completes.
- Expose schema validation budgets, backup capture row limits, and execution
  timeouts for every task kind in the administrative configuration.

### Changed

- **Breaking (Rust API):** `ImportClassInput` now includes `schema_activation`.
  Add `schema_activation: None` to existing struct literals, or provide
  `ImportSchemaActivation` to activate an exact staged policy during import.
  The client version advances to 0.11.0; Rust 1.88 and public feature
  availability are unchanged.
- **Breaking (server behavior):** policy changes on nonempty classes now require
  staging, impact analysis, and explicit activation; direct schema PATCH and
  legacy import overwrites can return HTTP 409. Restart string-sorted pagination
  after upgrading locale-collated databases. Review the server's stricter schema,
  report, backup, and external-authorization traversal limits; see the schema
  guide and `COMPATIBILITY.md` for migration steps.
- **Breaking (backup compatibility):** `CURRENT_BACKUP_VERSION` is now 6, including
  schema revisions, state, evidence, and history. Restore format 5 artifacts with
  their matching older server before migrating and creating new format 6 backups.
  No artifact conversion is available. Drain old workers, run migrations, and
  upgrade API, worker, administrator, and restore-executor binaries together.
- Refresh all compatible locked dependencies, including `cc` 1.4.6,
  `lru-slab` 0.1.3, Quinn 0.11.12, `quinn-proto` 0.11.18, SmallVec 1.16.1,
  TinyVec 1.13.3, TOML 1.1.6, `toml_edit` 0.25.15, `synstructure` 0.14.0,
  `yoke-derive` 0.8.3, and `zerofrom-derive` 0.1.8. Direct dependency
  constraints already select their latest compatible releases.

### Security

- Update Rustls to 0.23.45, addressing RUSTSEC-2026-0285.

## [0.10.1] - 2026-09-10

### Changed

- This release explicitly targets Hubuum server v0.0.14, pinning its
  204-operation OpenAPI contract and immutable multi-platform image
  `sha256:6c1c8d7316a1f60a02e4505611a44e21030ba678b5b451f5b293a12f2bd87594`.
  The contract is unchanged from v0.0.13 apart from the server version; public
  client APIs, features, backup format 5, and the Rust 1.88 MSRV are unchanged.
- Upgrade matching server, administrator, template-worker, and separately
  deployed `hubuum-admin --restore-executor` binaries together to apply the
  server's backup/restore fixes. History-free restores preserve revisions and
  establish current temporal snapshots so subsequent backups remain restorable.
  The server adds no database migration. See `COMPATIBILITY.md` and the
  backup and restore guide for upgrade details.
- Refresh all locked dependencies to their latest Rust 1.88-compatible versions,
  updating `bitflags` to 2.13.2.

## [0.10.0] - 2026-09-09

### Added

- This release explicitly targets Hubuum server v0.0.13, pinning its
  204-operation OpenAPI contract and immutable multi-platform image
  `sha256:512562e789d6430875c5075faf832a9669a4f266f7fe9fbf8c1524b49a6476c5`.
- Expose administrative storage and database-role settings, secret-source policy,
  redacted tracing settings, token-hash key-ring state, export query budgets,
  and traversal work limits. `SamplingRatio` validates finite probabilities in
  the inclusive range 0..=1 while preserving `RunningConfig`'s `Eq` contract.

### Changed

- Refresh all locked dependencies to their latest Rust 1.88-compatible versions,
  including Reqwest 0.13.5, Rustls 0.23.44, `aws-lc-rs` 1.18.1,
  `aws-lc-sys` 0.45.0, `syn` 3.0.5, and Trybuild 1.0.121. Update the Rstest
  development dependency constraint to 0.27.
- **Breaking (backup compatibility):** `CURRENT_BACKUP_VERSION` is now 5.
  Version 4 artifacts must be restored with a compatible older server. Create
  new format 5 backups after upgrading the server; changing the version field
  on an old artifact does not convert it. Format 5 excludes password hashes and
  tokens; reset a local administrator password and issue fresh tokens after restore.
- **Breaking (restore completion):** Hubuum v0.0.13 confirmation returns a queued
  `Confirmed` response rather than completing synchronously. Callers must retain
  the capability and poll `restore_status()` until success or failure. Deploy
  the matching v0.0.13 `hubuum-admin --restore-executor` and run
  `hubuum-admin --migrate` separately before starting the new server. Upgrade
  server, administrator, and template-worker binaries together so the restore
  fixes apply. See `docs/backups-and-computed-fields.md`.
- Integration startup now performs the required migration and provisions the
  restore executor. Complete downstream coverage includes blocking and async
  full restore completion on the wrapper's disposable database, token
  invalidation, and recovery of a deleted object after administrator password
  reset. Server v0.0.13 fixes the drain-state race and JSON `null` insertion
  failure found during v0.0.12 verification; see `COMPATIBILITY.md`.
- Document the new POST structured-search endpoints and related-object filter
  groups as raw API extensions until dedicated typed builders are available.
  Public client features and the Rust 1.88 MSRV are unchanged.

### Fixed

- Preserve the server's backup creation instant as RFC 3339 UTC on upload.
  Removing the old timezone-free serializer fixes HTTP 400 responses when
  staging a downloaded format 5 backup through either client mode.

## [0.9.1] - 2026-08-29

### Added

- This release explicitly targets Hubuum server v0.0.9, with its 202-operation
  OpenAPI contract and immutable multi-platform image
  `sha256:1f12baf882b6d3df5b4b2dbdf26aad0793274e57f86a2c186b8e1e68632db5db`.
- Add machine-checked property-level reconciliation between pinned OpenAPI
  schemas and 34 generated or handwritten Rust wire models, including explicit
  point/list projection exceptions and regressions for relation cardinalities,
  import timestamps, and export timings.
- Create or update a GitHub Release from the matching dated changelog section
  after crate publication, with an idempotent backfill for existing stable tags
  and the newest stable release marked as `Latest`.

### Changed

- Update all locked Rust dependencies to their latest Rust 1.88-compatible
  releases and refresh the pinned PostgreSQL 18 integration-fixture image.
  Notable updates include Futures 0.3.34, `h2` 0.4.19, Hyper 1.11.1, ICU 2.3,
  `log` 0.4.34, `syn` 3.0.4, and `thiserror` 2.0.20.
- Validate JSON query paths while preserving the existing
  `.json_schema().path(["key"]).eq(value)` builder shape. Invalid or missing
  paths now return `ApiError::InvalidJsonPath` from the terminal query operation
  before transport; `try_path` provides eager validation and `with_path` accepts
  a reusable validated `JsonPath`. `ObjectAggregateJsonPath` remains as a
  compatibility alias for the shared `JsonPath` type.

### Fixed

- Reject empty JSON query paths, empty segments, and segments containing
  characters outside ASCII alphanumeric, `_`, or `$` before transport.
- Forward positive page and unified-search per-kind limits to the server instead
  of rejecting values above 250, allowing deployments to apply their advertised
  pagination maximum while the client continues to reject zero locally.
- Make async and blocking export path downloads publish atomically after a
  successful flush, preserving existing destination files and removing partial
  temporary files when a download fails.

### Security

- Pass release tags to workflow shell steps through environment variables instead
  of interpolating expressions into generated shell commands.
- Update `h2` to 0.4.19 (including the fix released in 0.4.16) to address
  RUSTSEC-2026-0258, which could allow an
  HTTP/2 peer to cause unbounded processing of empty DATA frames.
- Require release tags to point at the exact protected `main` head and pass the
  complete required CI suite for that commit before trusted publishing starts.

## [0.9.0] - 2026-08-07

### Added

- This release explicitly targets Hubuum server v0.0.9, with its 202-operation
  OpenAPI contract and immutable multi-platform image
  `sha256:1f12baf882b6d3df5b4b2dbdf26aad0793274e57f86a2c186b8e1e68632db5db`.
- Model positive resource revisions and opaque strong HTTP entity tags, retain
  point-response ETags on resource handles, and support optional `If-Match`
  preconditions on generic updates and deletes. Collection ACL reads retain
  SQL permission-set ETags, with conditional helpers for every ACL mutation.
- Add import v2 write conditions and computed-field inputs; bounded RFC 6902
  principal-settings patches; computed-field point reads; group-membership
  point reads; and principal-token active/expired state filters, point reads,
  renewal, and conditional revocation.
- Expose the server's maximum explicit token lifetime through public and
  administrative authentication configuration.

### Changed

- Compatible lockfile dependencies are refreshed, including `aws-lc-rs`
  1.18.0, `aws-lc-sys` 0.44.0, and `cc` 1.4.1.
- **Breaking:** authoritative resource, history, integration, token, event, and
  import response models expose v0.0.9 revisions. Struct-literal callers must
  populate the new `revision`, `condition`, or `computed_fields` fields.
- **Breaking:** collection permission reads return
  `CollectionPermissionsResponse`: SQL-backed responses contain a revisioned
  `CollectionPermissionSet`, while Treetop-backed responses preserve their
  expanded group/permission rows without inventing a revision. Group
  membership is represented by `PrincipalMember` with stable principal/group
  IDs and an optional nested principal projection.
- **Breaking:** principal settings operations return
  `PrincipalSettingsResponse { revision, settings }`; class point responses
  expose optional expanded collection data plus a stable `collection_id`.
- **Breaking:** user and service-account list/point projections now expose
  optional identity-scope/provider names plus stable `identity_scope_id`
  fields, matching the distinct v0.0.9 response shapes. Their `is_local()`
  helpers now return `Option<bool>` so point responses with no scope name are
  reported as unknown rather than incorrectly non-local.
- **Breaking:** `ClassPatch::collection_id` is now optional; struct-literal
  callers should wrap an intended move in `Some(...)`. This also fixes
  description-only fluent updates incorrectly serializing collection ID zero.
- **Breaking:** computed-field patches and deletes no longer carry an
  `expected_revision` body or query parameter. Use the new `If-Match` helpers
  with an ETag obtained from a point read when optimistic concurrency is
  required.
- **Breaking:** event deliveries no longer expose the removed `claim_token`;
  token metadata exposes lifecycle state, and event responses expose before
  and after revisions.
- **Breaking:** `CURRENT_BACKUP_VERSION` is 4, matching the v0.0.9 server's
  revision-aware disaster-recovery snapshot format. Older backup artifacts
  must be restored with the server version that produced them.

### Fixed

- Validate response ETags instead of silently discarding malformed values,
  and preserve path-aware JSON errors for successful responses with bodies,
  including DELETE operations.

## [0.8.0] - 2026-08-05

### Added

- Complete typed coverage for the fields added between Hubuum server v0.0.5
  and v0.0.8: validated positive `ObjectRelationLimit` values and per-side
  class-relation cardinalities, timestamp preservation for all five core graph
  import inputs, and total/query/hydration/render export-task timings.
- `ClassRelationCreateOptions` and matching async/blocking
  `create_relation_with_options()` helpers compose template aliases with
  per-side cardinality limits on class-scoped relation creation.
- Pinned downstream-consumer coverage verifies cardinality enforcement, core
  import timestamp preservation, export timing details, and Hubuum v0.0.8's
  resource-scoped administrator list visibility fix.

### Changed

- This release explicitly targets Hubuum server v0.0.8, with its 196-operation
  OpenAPI contract and immutable multi-platform image
  `sha256:850bfd95a2802485f93c1700fbff5a33465cbc7855cbc94962982c1074fd96f6`.
- Compatible lockfile dependencies are refreshed, including `aho-corasick`
  1.1.5, `ipnet` 2.12.1, `regex-automata` 0.4.18, and test-only `trybuild`
  1.0.120.
- **Breaking:** `ClassRelationPost`, the five core graph `Import*Input` models,
  and `ExportTaskDetails` have fields added for the v0.0.8 contract. Callers
  constructing them with struct literals must populate the new optional
  fields, usually with `None`; alternatively use the typed builders where
  available.
- **Breaking:** the nonfunctional class-relation template-alias query methods
  and matching `ClassRelationGet` fields are removed because Hubuum v0.0.8 does
  not support filtering relations by those fields.

### Fixed

- Typed class- and object-relation ID filters now emit Hubuum's actual query
  keys (`from_classes`, `to_classes`, `from_objects`, `to_objects`, and
  `class_relation`) instead of response-model field names that v0.0.8 rejects.

## [0.7.3] - 2026-08-01

### Changed

- This release explicitly targets Hubuum server v0.0.8, with its 196-operation
  OpenAPI contract and immutable multi-platform image
  `sha256:850bfd95a2802485f93c1700fbff5a33465cbc7855cbc94962982c1074fd96f6`.
- Resource API code generation now runs through the unpublished,
  repository-local `hubuum_reconcile` tool and commits ordinary Rust source.
  `hubuum_client_derive` is no longer a client dependency or separately
  published crate; this internal change leaves the `hubuum_client` public API
  unchanged.
- Direct and transitive dependencies are refreshed to their latest releases
  compatible with Rust 1.88, including the test-only `event-listener` 5.4.2
  update that resolves `RUSTSEC-2026-0221`.

## [0.7.2] - 2026-07-26

### Added

- Public client configuration now exposes Hubuum v0.0.5's effective default
  token lifetime through
  `ClientConfig::authentication.default_token_lifetime_hours`.
- Login and principal-token issuance preserve the server's authoritative
  expiry through `Client::token_expires_at()`, `Token::expires_at()`, and the
  additive user and service-account `tokens_create_token()` methods. Existing
  `tokens_create()` methods continue returning the one-time raw token string.
- Administrative configuration exposes the token-retention purge switch,
  retention period, interval, and bounded batch size.

### Changed

- This release explicitly targets Hubuum server v0.0.5 and pins its
  196-operation OpenAPI contract plus immutable multi-platform server image
  `sha256:6f3e0f0debd418acd5cbc2b1399db9859a85ca1fa397525a5ef0e2f493a77c9b`.
- Tokens minted without an explicit expiry now surface the server's
  materialized default expiry in issuance and token-metadata responses.

## [0.7.1] - 2026-07-25

### Changed

- This release explicitly targets Hubuum server v0.0.4 and retains its pinned
  196-operation OpenAPI contract plus immutable multi-platform server image
  `sha256:60142d605f423b1dc58d9dfe709164b0d5ec93befd2d702f9bdca7ee0654a583`.
- Compatible Rust dependencies are refreshed, including `syn` 3.0.3, `cc`
  1.4.0, `glob` 0.3.4, `libc` 0.2.189, and `rustls-pki-types` 1.15.1.
- Endpoint URL rendering now borrows dynamic path parameters instead of cloning
  their owned keys and values before every async and blocking request.

### Fixed

- Bearer tokens, restore capabilities, and caller-provided raw header values are
  now marked sensitive for built-in and custom transports, keeping them out of
  `Debug` output and HTTP/2 dynamic compression tables.

## [0.7.0] - 2026-07-25

### Added

- Typed coverage for the Hubuum v0.0.4 contract: nested
  permission/resource token scopes, hierarchical collection/class/object token
  boundaries, root-task provenance on audit/history/task-event models and
  subscription filters, initiator event queries, and up to four numeric object
  aggregate measures.
- Full database-state responses and async/blocking `meta_db_full()` accessors
  expose all v0.0.3 connection-pool acquisition, wait, timeout, creation, and
  closure metrics without breaking the original `DbStateResponse` model.
- Full collection-history responses and accessors preserve the server's
  `parent_collection_id` without breaking the original `CollectionHistory`
  model or its existing methods.
- Additive `FullImportGraph` and `FullImportRequest` models cover every Hubuum
  0.0.3 import section, including identity and integration state plus
  class-relation template aliases. Async and blocking clients expose matching
  `submit_full()` and `run_full()` task helpers while the original core import
  types remain source-compatible.
- Typed effective-permission lookup for any principal through
  `Client::principal_permissions`, plus `permissions()` convenience methods on
  user and service-account handles.

### Changed

- This release explicitly targets Hubuum server v0.0.4 and pins its
  196-operation OpenAPI contract plus immutable multi-platform server image
  `sha256:60142d605f423b1dc58d9dfe709164b0d5ec93befd2d702f9bdca7ee0654a583`.
- Principal-token mint requests now emit the v0.0.4 singular `scope` object.
  Existing `NewTokenRequest::scopes(...)` calls remain source-compatible and
  serialize as `scope.permissions`; use `NewTokenRequest::scope(...)` with
  `TokenScopeDetails` to combine permission and resource boundaries. Omit
  `scope` entirely to mint an unscoped token.
- Token, event, history, task-event, subscription-filter, and aggregate response
  structs have additive v0.0.4 fields. This is a source-breaking change only
  for callers constructing those response models with struct literals; add the
  new fields or deserialize server responses instead.
- Hubuum v0.0.4 history lists can omit stored versions the caller cannot read,
  and deleted-resource history requires an unscoped configured-backend
  administrator token. JSON filter and aggregate paths must use non-empty
  segments containing only ASCII letters, digits, `_`, or `$`.
- Hubuum v0.0.4 limits integer list/range filters to 1,024 unique expanded
  values. Callers must split larger requests rather than relying on server-side
  expansion.
- Custom-transport retry plans now share their immutable serialized request
  body across clones instead of copying the full payload for every attempt.
- Authenticated client and handle clones now share immutable bearer-token
  storage instead of duplicating the secret string on every clone.
- Async and blocking client clones now share their immutable HTTP runtime and
  configuration, avoiding repeated base-URL and option allocations when
  creating resource handles.
- Query-filter encoding now streams directly into the form serializer instead
  of cloning owned keys and values through two intermediate vectors.
- Raw JSON request bodies are serialized once when attached to the request
  instead of being materialized as a JSON value and serialized again at send
  time.
- Endpoint URL construction now borrows the normalized base URL instead of
  allocating an intermediate copy for every request.
- Collection-permission and group-membership methods now convert caller inputs
  to `GroupId` or `PrincipalId` before serializing route parameters, so
  into-only ID wrappers work and the typed conversion defines the wire value.
- `PrincipalSettings::deserialize` now decodes directly from the borrowed JSON
  document, avoiding a deep clone and permitting borrowed typed views.
- Date-time display, serialization, deserialization, and backup compatibility
  formatting avoid intermediate `String` allocations on their common
  successful paths while preserving the existing wire and query
  representations.
- The integration-test wrapper now defaults to the immutable target server
  image declared in `Cargo.toml`; the floating `main` image remains an explicit
  forward-compatibility override.

### Fixed

- Principal-token creation now decodes Hubuum v0.0.4's JSON login response
  before returning the one-time bearer secret. Previously, the serialized JSON
  document itself was returned and could not be used for authentication.
- Principal-token expiry now serializes in the naive UTC request shape accepted
  by the server, allowing `NewTokenRequest::expires_at(...)` tokens to be
  created and expire as configured.
- Reject task idempotency keys longer than the v0.0.4 server limit of 255 bytes
  before transport in both client modes.
- Validate export-scope identifier requirements and reject nonpositive class or
  object IDs before submission.
- Reject transport-controlled remote-target template and API-key headers such
  as `Host`, `Content-Length`, `Connection`, `Proxy-Authorization`, and
  `Transfer-Encoding` before create or update requests are sent.
- Model object-data patch documents as a bounded newtype that rejects more than
  the server's 1,000-operation limit during construction, deserialization, or
  mutation.
- Reject empty principal-token scope sets before sending a request, preserving
  the explicit distinction between unscoped tokens and invalid scoped-token
  requests for user and service-account handles.
- Validate object-aggregate JSON paths through a dedicated newtype, rejecting
  empty paths and invalid segments before either client transport is reached.
- Typed response decoding now rejects trailing non-whitespace data after a valid
  JSON value instead of silently accepting and ignoring it.
- Export responses recognize known HTTP media types case-insensitively, so
  mixed-case `Content-Type` headers are decoded through the same async and
  blocking paths as their lowercase equivalents.
- Absolute `Retry-After` dates that have already elapsed now request an
  immediate retry instead of falling back to a randomized exponential delay.
- The authenticated caller's group and token list helpers now follow cursor
  pagination instead of returning only the server's first page.
- Resource-handle list helpers now follow cursor pagination through every page
  instead of silently returning only the server's first page.
- Unified-search streams now apply `max_response_body_bytes` to each buffered
  SSE event across async and blocking clients, preventing an unterminated or
  oversized event from growing client memory without bound.
- Unified-search SSE decoding is now consistent across the public parser and
  async and blocking streams: unnamed events use the standard `message` type,
  one optional leading value space is removed without stripping significant
  whitespace, comment and empty frames are ignored, an initial byte-order mark
  is accepted, and incomplete events at end-of-stream are discarded.
- Dynamic endpoint parameters are encoded centrally as opaque URL path
  segments, preventing delimiters in low-level `UrlParams` or resource
  identifiers from altering the request target.
- Successful JSON and text responses now reject invalid UTF-8 instead of
  silently replacing malformed bytes before parsing or returning the body.
- Invalid `ApiResource` derives now emit span-aware compiler diagnostics for
  unsupported names, item shapes, field layouts, and missing display fields
  instead of panicking inside the procedural macro.
- Lazy `pages()` and `items()` traversal now honors the configured automatic
  pagination page and item limits, matching eager `all()` collection.
- Computed-field definitions with operation or result-type variants introduced
  by a newer server now decode as `Unknown` instead of failing the entire
  response.
- Typed pagination builders reject page sizes outside the Hubuum server
  contract's `1..=250` range before sending a request.
- Empty or whitespace-only idempotency keys are rejected before task
  submissions or raw requests reach the transport.
- Remote-target invocation parameters and body overrides are rejected before
  submission unless they are JSON objects, matching the server contract.

## [0.6.1] - 2026-07-23

### Security

- Configured custom transports now handle every client operation, including
  authentication, public discovery and probes, export downloads, and unified
  search streams, so credentials and network traffic cannot bypass the
  caller's transport boundary through the built-in HTTP client.
- Built-in async and blocking HTTP clients no longer follow redirects, keeping
  authenticated requests at the endpoint validated and constructed by the
  client.
- Transport failures now redact request query values from `ApiError` display
  and debug output, and detailed HTTP response errors omit server-provided
  messages from default diagnostics. JSON, model-decoding, and exhausted-retry
  details also require explicit inspection instead of appearing in default
  error output or source chains. Unsuccessful high-level backup and export
  runners avoid copying server-provided task summaries into their errors, and
  event-delivery diagnostics redact internal claim tokens and sink error
  details. Event sink configuration, subscription routing, and remote-call
  failure diagnostics are redacted as well. Password request bodies, raw
  transport responses and cursors, and rendered or JSON export payloads are
  also omitted from default diagnostics. Import schemas and object data, task
  summaries and links, task events, and import-result details are likewise
  excluded. Explicit response, error, task, import, export, and delivery APIs
  continue to expose the original details when callers intentionally inspect
  them.

### Changed

- This release explicitly targets Hubuum server v0.0.3 and retains its pinned
  OpenAPI contract and immutable tested server image.

### Fixed

- Blocking export readers and unified-search streams retain their existing
  `Send + Sync` contract.

## [0.6.0] - 2026-07-21

### Breaking

- `ObjectPost::collection_id` and `ObjectPost::hubuum_class_id` are now optional
  so class-scoped and natural-key object creation can let the server infer both
  values from the request path. Existing struct literals must wrap explicit IDs
  in `Some(...)`; class-scoped creation can instead omit both fields.

### Added

- Exact class- and object-name scopes, including numeric-looking names, cover
  CRUD, permissions, related resources, relations, and graph operations for
  async and blocking clients.
- Permission-aware object aggregates support ordered typed dimensions,
  aggregate sorting, computed-field filters, cursor pagination, total counts,
  and both class-ID and exact-name routes.
- Atomic object-data updates use typed RFC 6902 documents across numeric,
  exact-name, and object-handle APIs with the required
  `application/json-patch+json` media type.
- Public client configuration exposes the server's default and maximum
  pagination limits without authentication.
- Object list builders can filter and sort through typed shared or personal
  computed-field selectors.
- `Page<T>` now includes `page_limit`, exposing the effective server-applied
  limit from the `X-Page-Limit` response header. This is additive because
  `Page<T>` is non-exhaustive.

### Changed

- This release explicitly targets Hubuum server v0.0.3 and pins its 196-operation
  OpenAPI contract plus immutable multi-platform server image
  `sha256:f1f57a991f69005ee81f24e77533e61f75b5586949d98cccf1c40fc4329eb186`.
- Event list builders now expose the server's `include_total` control.
- Rust dependencies are refreshed to their latest releases, including `syn` 3
  and `httpmock` 0.8.3, the workspace MSRV is raised to Rust 1.88, and the
  pinned OpenLDAP integration fixture now tracks its current image.

## [0.5.1] - 2026-07-17

### Added

- Unauthenticated async and blocking Prometheus metrics retrieval through
  `metrics()` for the server default and `metrics_at(path)` for the path exposed
  by the read-only administrative configuration.

### Changed

- This release explicitly targets Hubuum server v0.0.2 and adds live
  coverage for its runtime-configurable metrics route, which is intentionally
  outside the server's OpenAPI document.

## [0.5.0] - 2026-07-17

### Added

- A compatibility history records the server target and immutable integration
  image used for each reproducibly tested client release.
- Typed backup submission, task inspection, output retrieval, and high-level
  backup runners for async and blocking clients.
- Typed destructive-restore staging, confirmation, and capability-only status
  inspection, with secret-bearing values redacted from debug output.
- Shared and personal computed-field definition, preview, update, deletion,
  rebuild, and computed-object read APIs.

### Changed

- This release explicitly targets Hubuum server v0.0.2. Required CI and the
  full library and consumer integration suites use the final v0.0.2 image at
  `sha256:8f543383b422124546c8d337fd557e1b182b1b6c7078d7870d3c5cd4f955ef1f`.
- The pinned OpenAPI contract now tracks the final server v0.0.2 release while
  scheduled drift and integration jobs continue checking the server's `main`
  branch for forward compatibility.
- Administrative configuration models now cover the backup, restore,
  permissions, task lease/recovery, and computed reindex settings introduced by
  server v0.0.2.

## [0.4.0] - 2026-07-13

### Breaking

- `RemoteCallResult::target_id` now uses `Option<RemoteTargetId>` instead of
  `Option<i32>`. Intentionally polymorphic identifiers such as event entities
  and invocation subjects remain raw integers.

### Added

- Administrative effective-configuration retrieval through `admin_config()`,
  with typed redacted configuration models for async and blocking clients.
- `include_total(bool)` controls on resource, cursor, history, and task list
  builders for opting into or out of exact pagination counts.
- Fluent ID arguments accept borrowed typed IDs in addition to owned IDs and
  raw integers, avoiding unnecessary copies or explicit conversions in generic
  consumer code.

### Changed

- Internal and end-to-end test helpers carry resource-specific ID types through
  workflows and unwrap them only at genuinely untyped wire boundaries.
- CI uses the Node 24-compatible RustSec audit action.

## [0.3.0] - 2026-07-11

### Breaking

- Default features now enable only the async client. Blocking consumers must
  enable the `blocking` feature explicitly.
- `logout()` consumes the authenticated client and returns an unauthenticated
  client, preventing reuse of a session after its token is revoked.
- Task, principal, token, history, permission, event-delivery, import-result,
  remote-call, and subscription identifiers now use dedicated ID newtypes.
- `UnifiedSearchRequest::stream()` now returns a lazy SSE stream or blocking
  iterator. Use `collect_stream()` when a collected `Vec` is required.
- Task wait timeouts now return structured `ApiError::TaskTimeout` values.
- Core response models and extensible enums are non-exhaustive. Unknown server
  enum and SSE event values are preserved instead of failing deserialization.

### Added

- Unauthenticated provider discovery through `auth_providers()` for building
  login selectors and CLI prompts before credentials are collected.
- Provider-scoped credentials through `Credentials::scoped()` and `in_scope()`,
  plus scope-aware identity queries and import group keys.
- Identity-provider metadata on users, groups, service accounts, and group
  members, including helpers for detecting local and provider-managed records.
- Object-only principal settings with fluent current-principal and
  cross-principal get, replace, merge-patch, and reset operations for both async
  and blocking clients.
- True streaming for unified search, cursor pages/items, and export downloads.
- Compile-time required-field builders through `create_checked()`; `create_raw()`
  remains the explicit request-struct escape hatch.
- Typed object payloads through `TypedObject<T>` and `typed_class::<T>()`, plus
  optional JSON Schema generation with the `typed-schemas` feature.
- Collection-scoped navigation for classes, export templates, remote targets,
  events, history, and subscriptions.
- Configurable replay-safe retries with jitter, `Retry-After` support, and
  idempotency-key protection for mutating requests.
- Independent normal and error response-size limits, bounded body readers, and
  streaming download-to-writer/path helpers.
- Transport-neutral `RequestPlan`, custom async/blocking transport traits,
  `MockTransport`, and authenticated relative `raw()` requests for new routes.
- High-level import runners that submit work, wait for terminal task state,
  reject unsuccessful tasks, and collect all result rows.
- A normalized OpenAPI operation snapshot covering 158 operations, executable
  endpoint coverage checks, documented upstream gaps, and scheduled drift CI.
- Strict formatting, clippy, docs, feature-matrix, MSRV, supply-chain, SemVer,
  pinned-server, and latest-server compatibility checks.
- `Page<T>` now preserves the OpenAPI-documented `X-Total-Count` response header
  and provides slice access plus `len()`, `is_empty()`, `has_next()`, `iter()`,
  and `into_items()` helpers.
- Event, history, and task list builders now support automatic cursor pagination
  through `all()`.
- `ApiError` accessors expose HTTP status, request context, raw response bodies,
  API messages, and the standard structured Hubuum error payload.
- Clients can be constructed directly from URL strings with `from_url()` and
  `builder_from_url()`, and expose `base_url()`, `http_client()`, and `token()`
  accessors. `BaseUrl::new()` provides direct validated parsing.
- Resource queries expose `set_raw_param()`, while cursor and graph requests expose
  `set_query_param()`, for replacing scalar raw options. The corresponding
  `raw_param()` and `query_param()` methods remain append-oriented for repeated keys.

### Fixed

- Raw requests cannot escape the configured origin or path prefix through
  network-path references, backslashes, or encoded dot segments before bearer
  authentication is attached.
- High-level import runners return a structured error for failed or cancelled
  terminal tasks instead of fetching result rows from unsuccessful work.
- Transport response diagnostics redact header values and bodies, and HTTP error
  diagnostics redact query values.
- Secret-bearing authentication and remote-target values use zeroizing secret
  storage and redact diagnostics. Request/response bodies and query values are
  no longer emitted through debug formatting or logs.
- Login-with-token preserves structured server failures instead of collapsing
  them into an invalid-token marker, and login borrows the unauthenticated client.
- Deserialization failures include the precise JSON field path.
- Custom transports now honor retry and response-size policies, matching the
  reqwest-backed transport behavior.
- Automatic pagination now returns `ApiError::PaginationCycle` when a server
  repeats a cursor instead of requesting the same page forever.
- Blocking login and sync/async health probes now preserve API error status,
  message, URL, and response body consistently with authenticated requests.
- Client debug logging no longer emits serialized request or response bodies,
  and authentication and remote-target secrets are redacted from `Debug` output.
- Fluent scalar options now replace earlier values instead of generating
  duplicate limit, cursor, sort, event, task, search, or rate-limit query keys.

### Changed

- Panicking client constructors, unchecked fluent `create()`, `get_token()`,
  graph `fetch()`, and search `execute()` are deprecated in favor of fallible,
  explicit alternatives.
- `ApiResource` is sealed and public imports are organized through `prelude` and
  `model` modules.
- Workspace packages declare Rust 1.86 as their minimum supported version.
- Nested resource, event, history, template, and remote-target helpers now use
  the corresponding typed resource IDs while continuing to accept `i32` values.
- Simplified the derive macro by sharing identical generated fluent methods
  across blocking and async implementations.
- Docker-backed integration coverage now uses verified LDAPS to exercise scoped
  provider discovery and login, synchronized identities and groups, and external
  user settings through both async and blocking clients.

## [0.2.0] - 2026-07-08

### Breaking

- Public resource terminology now follows the backend rename from namespaces to
  collections. `Namespace*`, `namespaces()`, `namespace_id`, and
  `/api/v1/namespaces` client surfaces are replaced by `Collection*`,
  `collections()`, `collection_id`, and `/api/v1/collections`.
- Public report terminology now follows the backend rename to exports:
  `Report*`, `reports()`, and `/api/v1/reports` are replaced by `Export*`,
  `exports()`, and `/api/v1/exports`; template routes move from
  `/api/v1/templates` to `/api/v1/export-templates`.
- Report task surfaces are now export task surfaces: `TaskKind::Report`,
  `links.report`, `links.report_output`, and `details.report` are replaced by
  `TaskKind::Export`, `links.export`, `links.export_output`, and
  `details.export`.
- Resource collections can now be queried directly with calls like
  `client.classes().name().contains("server").list()`; `query()` remains available
  as a compatibility escape hatch but is no longer the documented primary path.
- Resource primary IDs are now strongly typed (`ClassId`, `ObjectId`, `GroupId`,
  etc.) and generic `get`, `update`, and `delete` operations require values that
  convert into the correct resource ID type.
- Graph and unified search request builders now use `.send()` as the primary
  terminal method; older `.fetch()` / `.execute()` names are compatibility aliases.

### Added

- Collection hierarchy support: create collections with an optional
  `parent_collection_id`, list `children()` and `ancestors()`, and move a
  collection with `move_parent(...)`.
- Effective collection permission helpers for inherited group and principal
  permissions.
- Path-aware collection import keys and collection-aware search, remote target,
  export template, event, and history types.
- Cursor-backed resource and request builders support `.all()` to collect all
  pages, and `Page<T>` can be iterated directly.
- Handles dereference and `AsRef` to the wrapped resource and support
  `into_inner()`.
- HTTP API errors include method, URL, status, parsed message, and raw response
  body for easier diagnostics.
- Compile-fail coverage for typed query operators and wrong-resource ID usage.
- Dedicated export-template execution helpers:
  `client.export_templates().submit_export(template_id, request)` and
  `.run_export(template_id, request)` target
  `/api/v1/export-templates/{template_id}/exports`.

### Changed

- Docker-backed e2e coverage now exercises the renamed export/export-template
  routes and verifies rendered template output metadata from export task details.
- The README is now a shorter introduction, with detailed client setup,
  querying, export/import/task, and integration-test guides split into `docs/`.
- Refreshed the workspace lockfile to current compatible dependency releases.

## [0.1.0] - 2026-07-05

### Breaking

- The async client is now exported as `hubuum_client::Client`; the blocking client is
  exported as `hubuum_client::blocking::Client`.
- Resource lookup APIs now use `get(id)` and `get_by_name(name)`; the legacy
  `select*` names were removed.
- Query builders now expose `query().list()`, `query().one()`, typed field handles,
  and explicit raw escape hatches instead of the old `find()`, `execute*()`,
  `FilterBuilder`, and generated `field_eq`/`field_contains` shortcuts.

### Added

- Client builders for async and blocking clients with certificate validation, timeout,
  and user-agent controls.
- Typed query field handles such as `.name().contains(...)`, `.created_at().gte(...)`,
  and `.json_schema().path([...]).lt(...)`, with raw query escape hatches.
- Generated resource endpoint metadata used by the new `get(id)` path.
- Real `async` and `blocking` Cargo features. Defaults still enable both clients,
  while feature-specific builds expose only the selected client surface.

### Changed

- `HubuumDateTime` now formats as RFC3339 for typed query filters while still accepting
  both RFC3339 and naive UTC timestamp input during deserialization.

## [0.0.3] - 2026-07-05

### Breaking

- `Client::reports().run(...)` is now an asynchronous, task-based operation. It returns
  a `ReportRunOp` builder whose `.send()` submits the report, polls the task to a
  terminal status, and fetches the output. The previous synchronous `run()` that
  returned a `ReportResult` directly has been removed, matching the backend's move to
  `POST /api/v1/reports` → `202 TaskResponse`.

### Added

- `Client::reports().submit(...)`, `.get(task_id)`, and `.output(task_id)` low-level
  helpers mirroring the imports API, plus `ReportRunOp` poll-interval/timeout controls.
- `Client::tasks().wait(task_id)` poll-to-terminal helper and `Client::tasks().query()`
  cursor-paginated task listing (`kind`, `status`, `submitted_by` filters).
- Login rate-limit admin meta endpoints: `meta_login_rate_limit()`,
  `meta_login_rate_limit_release(id)`, and `meta_login_rate_limit_clear()`.
- Class relation template aliases (`forward_template_alias` / `reverse_template_alias`)
  via `create_relation_with_aliases(...)`.
- Report request `include` and `relation_context` fields, `ReportWarning.path`, and
  `report` / `report_output` task links plus `ReportTaskDetails` on task responses.
- Typed audit event support for `/api/v1/iam/users/{user_id}/events` and
  `/api/v1/iam/groups/{group_id}/events` via `user_events(user_id)` and
  `group_events(group_id)` on both sync and async clients.
- Global audit event `entity_type` and `entity_id` filters on `EventListRequest`.

### Changed

- Tightened dependency floors and added `tokio` (`time` feature) as a runtime dependency
  for the async poll helpers.

## [0.0.2] - 2026-03-14

### Changed

- Redesigned relationship helpers around the new relation endpoint layout:
  - `Class::related_classes()` now targets `/api/v1/classes/{class_id}/related/classes`
  - added `Class::related_relations()` for `/api/v1/classes/{class_id}/related/relations`
  - added `Class::related_graph()` for `/api/v1/classes/{class_id}/related/graph`
  - `Object::related_objects()` now targets `/api/v1/classes/{class_id}/objects/{object_id}/related/objects`
  - added `Object::related_relations()` for `/related/relations`
  - added `Object::related_graph()` for `/related/graph`
- Cursor-backed relationship requests now support query filters in addition to sorting, limits, and cursors, so connected-class, class-related-relation, related-object, and related-relation listings can all use the shared DB query interface.
- `Client::search(...)` is now the typed unified search builder for `/api/v1/search` and `/api/v1/search/stream`.

### Added

- Typed unified search models and SSE event parsing for grouped `/api/v1/search` responses.
- Endpoint-specific `ignore_classes(...)` and `ignore_self_class(...)` helpers for related-object listings and graph requests.

### Breaking

- The public `blocking::Client::search`/`Client::search` low-level resource helper has been replaced by the unified search builder. Resource querying continues through resource handles like `client.classes().query()`.
- `Class::transitive_relations()` and `Class::transitive_relations_to(...)` were removed. Class traversal now mirrors object traversal through `related_classes()`, `related_relations()`, and `related_graph()`.
- Relationship examples and fluent filters should use the new API query aliases such as `from_classes`, `to_classes`, `from_objects`, `to_objects`, and `class_relation` instead of the older storage-shaped field names.

## [0.0.1] - 2026-03-12

### Added

- Initial crates.io release for `hubuum_client` and its `hubuum_client_derive` support crate.
- Synchronous and asynchronous Hubuum API clients with typed resource handles and filters.
- Support for reports, report templates, imports, task polling helpers, and Docker-backed integration tests.
- GitHub Actions release automation for crates.io trusted publishing, with release metadata checks.
