# Hubuum client library (Rust)

Project #6 delivered [external authentication](docs/external-authentication.md) on the integration branch `project/auth-support`.

[Documentation](https://hubuum.github.io/hubuum-client-rust/) · [Hubuum ecosystem](https://hubuum.github.io/)

A Rust client library for the Hubuum API. It provides synchronous and asynchronous clients, type-state authentication, typed resource IDs, fluent query builders, and task helpers for long-running operations such as imports and exports.

`hubuum_client` 0.22.0 targets Hubuum server v0.0.25. Released December 11, 2026.
The tested server image is `ghcr.io/hubuum/hubuum-server@sha256:914bb2feb7b3dbcb29d611b65e42c0f56e5b9a576b1f05ffe63c6d8d185d7888`. Verification results are recorded in
[COMPATIBILITY.md](COMPATIBILITY.md).

Discover runtime configuration groups, field types, labels, help, limits, and
enum-choice explanations from the server. Both client modes support group reads,
revision-checked partial edits, and explicit resets to deployment configuration.
See [runtime settings](docs/query-usage.md#runtime-settings-discovery) and
[release notes](https://github.com/hubuum/hubuum-client-rust/releases/tag/v0.22.0).

**Upgrading from 0.21:** use Rust 1.88 or later and upgrade the server to v0.0.25.
Replace direct authentication preflight/reset and authorization replacement/reset
with verified security candidates. Use `release_ownership` to restore deployment
settings. Blocking and async clients now support OIDC, OAuth and LDAP workflows
and expose every operation through `hubuum_client::openapi`.

**Upgrading from 0.20:** upgrade the server to v0.0.22 first. Replace
`query_observations()` and `set_query_observations()` with
`runtime_settings_group("query_observations")` and `patch_runtime_settings()`;
use the fetched revision for every edit. Read ownership from runtime settings
instead of `QueryObservationSettings::runtime_override`. The release contract
contains 291 operations; dedicated helpers and remaining gaps are documented in
[typed API limitations](openapi/known-gaps.md).

**Upgrading from 0.19:** complete `TaskDetails` struct literals must add
`schema_profiling: None` or use `..Default::default()`; exhaustive patterns need
the new field or `..`. Upgrade the server to
v0.0.21 before using discovery or suggestions; follow its migration and matching
worker/restore-executor requirements. Rust 1.88 and the public feature
combinations remain unchanged.
Upgrades from 0.18 or earlier also require the
[0.19 typed-ID migration](docs/migration-0.19.md).

**Upgrading from before 0.16.0:** migrate password login to `login_session`, handle
the fallible `token()` snapshot, and upgrade the server and restore executor together.
See [session migration](docs/client-setup.md#rotating-interactive-sessions),
[typed API limitations](openapi/known-gaps.md), and [release notes](CHANGELOG.md).

The `hubuum_client::openapi` module exposes all 291 operations and 485 named
schemas in the pinned v0.0.25 document. Pass an `operations` request to
`client.openapi(...)` in the blocking or async client. Its return type
preserves the HTTP status, response headers, and decoded body. Typed models
distinguish omission and explicit null. Use the existing streaming methods
for incremental SSE or export consumption. The generated transport buffers
one response within the configured size limit.

## Features

- **Type-state authentication**: unauthenticated clients can only log in; authenticated clients expose the full API.
- **Async and blocking clients**: use `hubuum_client::Client` for async code or `hubuum_client::blocking::Client` for synchronous applications.
- **Configurable setup**: use `Client::from_url("https://...")` for secure defaults or a client builder for certificate validation, timeout, and user-agent controls.
- **Typed resource access**: collections, classes, objects, relations, users, groups, permissions, remote targets, event sinks, export templates, imports, and tasks use typed request and response models.
- **Fluent queries and pagination**: chain typed filters directly from resource helpers and choose `list()`, `page()`, `all()`, or `one()` depending on the result shape you need.
- **Lazy and bounded I/O**: stream cursor pages, individual items, search events, and export bytes without buffering entire result sets.
- **Safe extension points**: inject a custom or mock transport, issue authenticated requests to newly added relative routes, and configure retries and response-size limits.
- **Typed object payloads**: decode object `data` into application structs and optionally derive JSON Schema with the `typed-schemas` feature.
- **Exports, complete graph imports, and full-system backups**: submit asynchronous work, poll task state, and fetch typed outputs with high-level helpers.
- **JSON workload analysis**: declare expected query patterns, inspect observations and native index coverage, and explicitly adopt suggestions with [typed query-usage APIs](docs/query-usage.md).
- **Administrative recovery**: inspect redacted runtime configuration and stage, confirm, or inspect destructive restores with explicit capability handling.
- **Computed fields**: manage shared class definitions and personal definitions, preview expressions, request rebuilds, and read enriched objects.
- **Field discovery and schema suggestions**: inspect bounded, authorized data and computed fields with structured paths; generate a sampled candidate, review it, then stage it for whole-class impact analysis. See [the discovery workflow](docs/schema-evolution.md#discover-fields-and-suggest-a-policy).
- **Schema evolution**: stage immutable policies, inspect impact diagnostics and retained HTML reports, activate policies explicitly, and revalidate objects. See [the schema guide](docs/schema-evolution.md).
- **Task cancellation**: request durable cancellation and inspect deadlines, unattempted items, and possible remote side effects.
- **Natural-key routing**: address classes and objects by exact names, including numeric-looking names, across CRUD, permissions, relations, and graph operations.
- **Object aggregates and patching**: group permission-visible objects by typed dimensions, filter or sort by computed fields, and atomically patch object data with RFC 6902 documents.
- **Effective public configuration**: discover pagination limits and the default token lifetime, and inspect the server-applied page limit alongside cursors and optional totals.
- **Principal-centric identity**: users and service accounts are principals, with group membership, scoped tokens, and effective permission helpers.
- **Scoped identity providers**: discover available providers before login,
  authenticate against named scopes, filter principals by scope, inspect provider
  ownership, and disambiguate scoped group references in imports.
- **Principal settings**: get, replace, merge-patch, or reset object-only preferences for the current or an explicitly selected principal.
- **Health and readiness probes**: unauthenticated `healthz()` and `readyz()` calls are available for operational checks.
- **Prometheus metrics**: fetch exposition text without bearer authentication from the default or administratively configured metrics path.

## Installation

Add the dependency to your project's `Cargo.toml`:

```toml
[dependencies]
hubuum_client = "0.22.0"
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

Async support is enabled by default. Blocking applications can opt into only the synchronous surface:

```toml
[dependencies]
hubuum_client = { version = "0.22.0", default-features = false, features = ["blocking"] }
```

If you need unreleased changes, point Cargo at the Git repository:

```toml
[dependencies]
hubuum_client = { git = "https://github.com/hubuum/hubuum-client-rust" }
```

## Quick Start

Load the [Atlas inventory](docs/example-dataset.md) and use an account with read
access. Replace the example URL and credentials; this example does not write data.

The root `Client` is asynchronous. Blocking users can use `hubuum_client::blocking::Client`; the blocking API mirrors the async surface without `.await`.

```rust
use hubuum_client::{Client, Credentials};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let client = Client::from_url("https://server.example.com:443")?
        .login_session(Credentials::new("foo", "secret"), Default::default())
        .await?;

    let atlas = client
        .class_by_name("Service")
        .objects()
        .by_name("Atlas")
        .get()
        .await?;

    println!("{}: {:#?}", atlas.name, atlas.data);
    Ok(())
}
```

Resource identity is typed. Handles and resources expose IDs such as `ClassId`, `CollectionId`, `ObjectId`, and `GroupId`, so accidentally passing a group ID to `classes().get(...)` is rejected at compile time. Carry these types through application code; fluent API boundaries accept owned IDs, borrowed IDs, integer literals, and raw `i32` values. Use `.get()` only when crossing into an intentionally untyped or polymorphic interface.

## Common Flows

Collections are the top-level organizational resource for classes, objects, export templates, imports, remote targets, and scoped permissions:

```rust
let collection = client
    .collections()
    .create_checked()
    .name("platform")
    .description("Platform inventory")
    .group_id(admin_group_id)
    .parent_collection_id(parent_collection_id)
    .send()
    .await?;

let children = collection.children().await?;
let ancestors = collection.ancestors().await?;
let moved = collection.move_parent(new_parent_collection_id).await?;
let effective = collection.effective_group_permissions(admin_group_id).await?;
```

Queries compose by chaining field operators. Use `list()` for one page, `page()` when you need cursor metadata, `all()` to follow pagination, and `one()` when exactly one result is expected:

```rust
let classes = client
    .classes()
    .name()
    .icontains("server")
    .created_at()
    .gte(since)
    .validate_schema()
    .eq(true)
    .limit(25)
    .list()
    .await?;
```

Exact-name scopes avoid ambiguity when a class or object name contains only
digits. The same scopes expose aggregates and atomic object-data patches:

```rust
use hubuum_client::{
    ObjectAggregateDimension, ObjectDataPatchDocument, ObjectDataPatchOperation,
};

let class = client.class_by_name("123");
let object = class.objects().by_name("456");
let patch = ObjectDataPatchDocument::new([ObjectDataPatchOperation::Replace {
    path: "/owner".into(),
    value: serde_json::json!("network"),
}]);
object.patch_data(&patch).await?;

let page = class
    .object_aggregates()
    .group_by(ObjectAggregateDimension::Name)
    .include_total(true)
    .page()
    .await?;
println!("server applied page limit {:?}", page.page_limit);
```

Pagination defaults and the lifetime applied when token issuance omits an
explicit expiry are public and can be discovered before login with
`Client::config()`. Issued tokens preserve the server's authoritative expiry
through `Token::expires_at()`, while authenticated clients expose the login
expiry through `Client::token_expires_at()`.

Exports and imports are task-backed. High-level helpers submit work, poll the task to completion, and return the final output:

```rust
let export = client.exports().run(request).send().await?;

match export {
    hubuum_client::ExportResult::Json(body) => println!("{} rows", body.items.len()),
    hubuum_client::ExportResult::Rendered { body, .. } => println!("{body}"),
}

let imported = client
    .imports()
    .run(hubuum_client::ImportRequest::new(graph))
    .idempotency_key("inventory-import-2026-07-11")
    .send()
    .await?;
println!("{} changes applied", imported.succeeded());
```

Backups use the same task pattern. Restore confirmation is intentionally a
separate, destructive step and status inspection uses its one-time capability
instead of bearer authentication:

```rust
let document = client
    .backups()
    .run(hubuum_client::BackupRequest::default())
    .send()
    .await?;

let staged = client.restores().stage(&document).await?;
let capability = staged.restore_capability.clone().expect("one-time capability");
let status = client.restore_status(staged.id, &capability).await?;
```

Shared and personal computed fields use typed definitions. Enriched object
reads opt into both computed scopes:

```rust
use hubuum_client::{ComputedFieldDefinitionRequest, ComputedFieldOperation, ComputedResultType};

let definition = ComputedFieldDefinitionRequest::new(
    "total",
    "Total",
    ComputedFieldOperation::Sum { paths: vec!["/subtotal".into(), "/tax".into()] },
    ComputedResultType::Number,
);
client.computed_fields(class_id).create(definition).await?;

let object = client.computed_object(class_id, object_id).await?;
println!("{:?}", object.computed.shared.values.get("total"));
```

Unified search is exposed through `client.search(...)`:

```rust
let search = client
    .search("server")
    .kinds([
        hubuum_client::UnifiedSearchKind::Collection,
        hubuum_client::UnifiedSearchKind::Object,
    ])
    .limit_per_kind(5)
    .search_object_data(true)
    .send()
    .await?;
```

Structured search uses the version 1 DSL through `client.structured_search(...)`:

```rust
use hubuum_client::{
    StructuredClassSelector, StructuredSearchField, StructuredSearchFieldPredicate,
    StructuredSearchOperator, StructuredSearchRequest, StructuredSearchResult,
    StructuredSearchTarget,
};

let request = StructuredSearchRequest::new(StructuredSearchTarget::Object {
    class: Some(StructuredClassSelector::Id { id: class_id }),
})
.filter(StructuredSearchFieldPredicate::new(
    StructuredSearchField::Name,
    StructuredSearchOperator::IContains,
    "server",
))
.limit(25)
.include_total(true);

let page = client.structured_search(request.clone()).send().await?;
for result in page.results {
    if let StructuredSearchResult::Object(object) = result {
        println!("{}", object.name);
    }
}
if let Some(cursor) = page.next {
    let next_page = client.structured_search(request.cursor(cursor)).send().await?;
}
```

Targets also include collections, classes, audit events, users, groups, and
service accounts. `StructuredSearchExpression` supports `And`, `Or`, `Not`,
field predicates, and related-object predicates. JSON predicates use
`.path(JsonPath::new(["hardware", "cpu", "count"])?)`. Sorting uses
`StructuredSearchSort` with `StructuredSearchSortDirection`.

Use `.stream().await?` for incremental `StructuredSearchEvent` values, or
`.collect_stream().await?` to collect them. Events are `Started`, `Result`,
`Done` (including the next cursor and optional total), `Error`, or `Unknown`.
Handle `Error` events as server failures after streaming has begun; HTTP and
stream decoding failures return `ApiError`. Each event is bounded by the
client's configured response-body limit; collecting retains all events in memory.
The blocking client provides the same operations without `.await`, with an iterator
for streaming. Reuse the identical request and authentication context when
continuing with a cursor. Local validation covers DSL fields, operators and
limits; the server checks permissions, cursor validity and query work limits.

Principal settings preserve arbitrary JSON below an object root and expose the
server's replace, merge-patch, and reset behavior directly:

```rust
let settings = client
    .settings()
    .patch(&serde_json::json!({ "theme": "dark" }))
    .await?;
```

Administrators can inspect effective permissions for either principal kind
without first resolving it as a user or service account:

```rust
let permissions = client.principal_permissions(principal_id).await?;
```

Operational clients can scrape Prometheus text before authentication. For a
non-default path, use the value exposed by the read-only administrative config:

```rust
let metrics = client.metrics().await?;
let config = admin_client.admin_config().await?;
let configured_metrics = client.metrics_at(&config.server.metrics_path).await?;
```

Hubuum v0.0.20 requires [fresh password approvals](docs/credential-approvals.md)
for credential management. Use the async or blocking approval APIs before
deploying an enforcing server; ordinary mutation calls do not prompt or retry
automatically. See [task discovery](docs/task-discovery.md) for typed filters, cursor pagination,
and retained metadata for all six task kinds.

## More Documentation

- [Client setup](docs/client-setup.md): async and blocking initialization, token login, and builder options.
- [Querying resources](docs/querying.md): resource CRUD, typed filters, pagination, related-object traversal, and error details.
- [Exports, imports, and tasks](docs/exports-and-tasks.md): export templates, rendered output, task polling, and import results.
- [Historical views](docs/history.md): timelines, exact entries, name reuse, historical populations and relationships, and recomputed values.
- [Backups, restores, and computed fields](docs/backups-and-computed-fields.md): administrative recovery, capability handling, definition lifecycles, previews, rebuilds, and enriched reads.
- [Advanced usage](docs/advanced.md): lazy streams, retries, body limits, typed payloads, scoped navigation, mock transports, and raw requests.
- [Principal settings](docs/principal-settings.md): current-principal and administrative preference management with JSON Merge Patch.
- [Credential approvals](docs/credential-approvals.md): async and blocking examples, human authentication requirements, and handling servers with either credential policy.
- [Scoped authentication](docs/scoped-auth.md): provider-scoped login, identity
  metadata, queries, and import references.
- [Integration tests](docs/integration-tests.md): Docker-backed real-server tests, e2e client tests, seed data, and environment variables.
- [Resource code generation](docs/code-generation.md): repository-local specifications, checked-in output, and drift checks.
- [Server compatibility](COMPATIBILITY.md): declared server targets, immutable test images, and historical compatibility evidence.
- [Release procedure](RELEASING.md): crates.io release checklist and trusted publishing notes.

Release notes live in [CHANGELOG.md](CHANGELOG.md).

## Contributing

Contributions are welcome. If you find issues or have suggestions for improvements, please open an issue or submit a pull request on GitHub.

## License

Distributed under the MIT License. See LICENSE for more details.

## Documentation-only CI

Pull requests and pushes containing only prose or documentation-site inputs run
Markdown lint and documentation validation without the application test/build
matrix. Unknown files, source changes, executable examples, and declared
test/build inputs retain application CI. Mixed changes run both kinds of checks.

`scripts/ci-policy.py` owns the allowlist and exceptions. Update its regression
tests whenever a document becomes a build, test, or packaging input; direct
literal Rust includes are checked automatically. Run the policy tests with
`python3 scripts/test-ci-policy.py`.

The individually required feature-matrix checks still report lightweight
successful statuses for documentation-only changes, without checking out code,
installing toolchains, or compiling. This keeps their existing branch-protection
contexts available.

The `Formatting, Lints, and Docs` check is the aggregate CI gate: classification failures,
failed checks, and unexpectedly skipped required jobs fail it. Keep that check
required in branch protection. Add the `ci:full` pull-request label or dispatch
the CI workflow manually to request complete validation. Release validation
and separately scheduled checks retain their existing coverage.
