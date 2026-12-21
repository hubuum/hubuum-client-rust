# Exports, Imports, and Tasks

Exports, export-template execution, and imports are asynchronous server operations. They return task-shaped responses that can be inspected through `client.tasks()` or handled through higher-level helpers that submit, poll, and fetch output.

## Export Templates

Export templates are exposed as a regular resource. Executable templates need a scope, while fragment templates can use `ExportTemplateKind::Fragment` and omit the execution metadata:

```rust
let template = client
    .export_templates()
    .create_checked()
    .collection_id(7)
    .name("owner-export")
    .description("Owner listing")
    .content_type(hubuum_client::ExportContentType::TextPlain)
    .template("{{#each items}}{{this.name}}\n{{/each}}")
    .kind(hubuum_client::ExportTemplateKind::Export)
    .scope_kind(hubuum_client::ExportScopeKind::ObjectsInClass)
    .class_id(42)
    .send()?;
```

## Direct Exports

Submitting a direct export creates a task, and the rendered output is fetched once the task finishes. `client.exports().run(...)` is the high-level helper that submits, polls the task to completion, and returns a typed `ExportResult`:

```rust
let request = hubuum_client::ExportRequest {
    limits: None,
    missing_data_policy: None,
    query: Some("name__icontains=server".to_string()),
    scope: hubuum_client::ExportScope {
        class_id: Some(42.into()),
        kind: hubuum_client::ExportScopeKind::ObjectsInClass,
        object_id: None,
    },
    include: None,
    relation_context: None,
};

let export = client.exports().run(request).send()?;

match export {
    hubuum_client::ExportResult::Json(body) => println!("{} rows", body.items.len()),
    hubuum_client::ExportResult::Rendered { body, .. } => println!("{body}"),
}
```

The polling cadence and deadline are configurable, and the flow can also be driven manually with low-level helpers:

```rust
use std::time::Duration;

let export = client
    .exports()
    .run(request.clone())
    .poll_interval(Duration::from_millis(500))
    .timeout(Some(Duration::from_secs(120)))
    .send()?;

let task = client.exports().submit(request).send()?;
let task = client.tasks().wait_for(&task).send()?;
let output = client.exports().output(task.id)?;
```

## Template-Backed Exports

Executable templates use the backend's dedicated route:

```rust
let output = client
    .export_templates()
    .run_export(7, hubuum_client::ExportTemplateRunRequest::default())
    .poll_interval(Duration::from_millis(500))
    .send()?;

match output {
    hubuum_client::ExportResult::Rendered { content_type, body } => {
        assert_eq!(content_type, hubuum_client::ExportContentType::TextPlain);
        println!("{body}");
    }
    hubuum_client::ExportResult::Json(body) => println!("{} rows", body.items.len()),
}
```

Use `client.export_templates().submit_export(template_id, request)` when you want to submit the task but control polling and output retrieval yourself.

Migration from the old report API is a rename plus one route split: use `Export*` types instead of `Report*`, `client.exports()` instead of `client.reports()`, `client.export_templates()` instead of `client.templates()`, and `ExportTemplateRunRequest` for template-backed exports.

## Imports

Use `run()` to submit an import, wait for its terminal task state, and collect all result rows:

```rust
let imported = client
    .imports()
    .run(
        hubuum_client::ImportRequest::new(hubuum_client::ImportGraph::default())
            .dry_run(true),
    )
    .idempotency_key("inventory-preview-2026-07-11")
    .send()?;

println!("{} succeeded, {} failed", imported.succeeded(), imported.failed());
```

Failed and cancelled tasks return `ApiError::TaskUnsuccessful` without fetching result rows. Use distinct idempotency keys for dry-run and mutating imports.

`ImportGraph` and `ImportRequest` remain the source-compatible core graph
surface. Use `FullImportGraph`, `FullImportRequest`, and `run_full()` when an
import also contains identity scopes, groups, principals, memberships, export
templates, remote targets, event sinks, event subscriptions, or class-relation
template aliases:

```rust
let mut graph = hubuum_client::FullImportGraph::default();
graph
    .identity_scopes
    .push(hubuum_client::ImportIdentityScopeInput {
        ref_: Some("scope:directory".into()),
        name: "directory".into(),
        provider_kind: "ldap".into(),
        timestamps: None,
    });

let imported = client
    .imports()
    .run_full(hubuum_client::FullImportRequest::new(graph).dry_run(true))
    .idempotency_key("full-inventory-preview-2026-07-23")
    .send()?;
```

`FullImportGraph` is non-exhaustive so additional server sections can be added
without breaking downstream struct literals. Start with `default()` and append
typed items to its section vectors. Existing `ImportRequest` values can be
upgraded with `FullImportRequest::from(request)`.

The lower-level helpers remain available when polling must be controlled directly:

```rust
let task = client
    .imports()
    .submit(hubuum_client::ImportRequest::new(
        hubuum_client::ImportGraph::default(),
    ).dry_run(true))
    .idempotency_key("inventory-import-2026-03-07")
    .send()?;

let task_state = client.tasks().get(task.id)?;
let event_page = client.tasks().events(task.id).limit(50).page()?;
let result_page = client.imports().results(task.id).limit(50).page()?;
```

## Task Listing

Tasks can be listed and filtered with cursor-paged raw query parameters:

```rust
let tasks = client
    .tasks()
    .query()
    .kind(hubuum_client::TaskKind::Export)
    .status(hubuum_client::TaskStatus::Succeeded)
    .limit(50)
    .list()?;
```

Cursor-paged endpoints return `hubuum_client::Page<T>` with `items` and `next_cursor`.

Large rendered outputs can bypass in-memory buffering. Blocking clients expose a
`Read` implementation through `output_stream(task_id)`, while async clients
return a byte stream and support `download_output(task_id, path)`.
Path downloads are written to a uniquely named sibling temporary file and only
replace the destination after the complete response has been written and
flushed. This publication step is atomic on supported platforms, so a failed
download leaves an existing destination unchanged and removes the partial
temporary file. The helper does not call `fsync`/`sync_all`; successful return
does not guarantee that the file or containing directory has reached durable
storage after a system failure.

## Project 3 task and download helpers

### Save a reference and resume after reconnecting

Keep the submission’s `task_identity` UUID when present. Numeric IDs can change
on restore. For a saved UUID use `client.tasks().find_by_identity(identity)` to
inspect one task or `wait_by_identity(identity)` to wait. Both return `None` if
the task is inaccessible, unknown or no longer retained. The wait uses that
first lookup as its first observation, so an already terminal task needs
one request.

```rust
let Some(task) = client.tasks()
    .wait_by_identity(identity)
    .adaptive_polling()
    .send().await?
else {
    return Ok(());
};

if task.status.is_success() {
    let guarded = client.tasks().guarded(&task).await?;
    guarded.export_output_stream().await?
        .download_to_path("export.json").await?;
}
```

For a new submission use `client.tasks().wait_for(&task)` to check the numeric
ID and any known UUID starting with the first poll. The existing `wait(id)`
pins the first UUID it sees. A changed ID or the loss or replacement of a known UUID returns
`ApiError::TaskIdentityMismatch`. Older servers without UUIDs support numeric
checks only. Call `send_ref()` on a mutable wait to keep access to `task_id()`
and `task_identity()` after an error or interruption.

The default interval is one second. Opt into `adaptive_polling()` to double
the delay while progress, activity, cancellation and status are unchanged.
The cap is five seconds, with up to 10% jitter subtracted to spread requests.
A timestamp change alone does not reset the delay. Use `poll_interval(delay)`
afterwards to restore a fixed interval.

The default wait budget is five minutes, including any UUID lookup and status
request retries. With `timeout(Some(Duration::ZERO))` the client checks once
using the normal request timeout. Use `timeout(None)` to wait indefinitely.
An in-flight custom blocking transport must enforce its own I/O timeout.
A late response is discarded. Neither a timeout nor dropping the wait cancels
server work.

### Guard operations against numeric ID reuse

`client.tasks().guarded(&task)` checks for a UUID and discovers support for
`task_identity_precondition` using the same authenticated client. It requires
`available` and fails before sending the operation if discovery fails or
support is unknown. A guarded handle sends the expected UUID for
`backup_output()`, `export_output()`, `backup_output_stream()`,
`export_output_stream()`, `events()`, `import_results()`, `cancel(request)`
and `acknowledge()`. This includes every cursor page. A 404
can mean the identity no longer matches. Rediscover the original UUID after
reconnecting. Avoid retrying with a numeric ID alone.

Acknowledging a terminal task marks it reviewed for all readers. To list
outstanding completed tasks, use
`client.tasks().query().terminal(true).acknowledged(false)`. A missing
`TaskResponse.acknowledged` means the server did not supply review state.

When task discovery is available, `TaskKind::ArchiveQuery` supports both
`collection_id` and `output_state` in the same query. `TaskKind::HistoryExpiry`
also works as a kind filter. Enable only capabilities explicitly marked
`LifecycleAvailability::Available`. Missing modes are `Unknown` and omitted
administrator limits are `None`.

`TaskStatus::Waiting` is nonterminal. Check `TaskResponse.observation` for
persisted activity and `progress.known_total()` before computing percentages.
Compare the execution deadline and the separate result expiry when returning
later. HTTP failures retain status and body accessors. Check `workload_reason()`,
`expired_task_receipt()`, `retry_after()`, `request_id()` and `correlation_id()`
for [submission outcomes](../COMPATIBILITY.md#project-3-preview).

### Submit, wait and stream

For large outputs use `send_to_path(path)` on a backup, direct export or
template export run. This streams the original bytes past the default 16 MiB
buffer limit. The result contains the terminal task, `bytes_written` and
`verified_sha256`. When the task supplies a UUID these helpers require a
guarded download. Older servers without UUIDs use the numeric route. Backups
and guarded exports require a digest. Legacy exports without one return
`verified_sha256: None`.

```rust
let (tx, rx) = std::sync::mpsc::channel();
let result = client.backups()
    .run(hubuum_client::BackupRequest::default())
    .on_submitted(move |task| {
        let _ = tx.send((task.id, task.task_identity));
    })
    .adaptive_polling()
    .send_to_path("backup.json")
    .await;

// Keep this reference even if waiting or downloading failed.
let reference = rx.try_recv().ok();
let receipt = result?;
```

The optional callback runs once when submission returns successfully, before
polling starts. Keep it short. For recovery across process exits, save the
reference durably. An interrupted download must restart from byte zero.

Use `send_to(&mut writer)` for a caller-owned sink. Commit the sink only on
success and discard partial output on error. The existing `.run(...).send()`
helpers buffer the result. Automatic output reads and import result pages
require the same identity check whenever a UUID is known. Upgrade intermediate
preview servers that return UUIDs without advertising the check. For older
servers with no UUID the client continues to use numeric routes.
Explicit `output(id)`, `output_stream(id)` and `results(id)` are numeric lookups.

Check `expected_sha256()` before
consuming the stream if a digest is required. Streaming backup downloads always
require one. The async version awaits each write. Both modes report a late
integrity failure at EOF. Read through EOF or use `download_to` on a fresh
stream. Only commit a caller-owned sink after success. The path helper replaces
an existing destination only after successful verification and flush.

```rust
let stream = client.backups().output_stream(task.id).await?;
let written = stream.download_to_path("backup.json").await?;
```

The blocking client uses the same methods without `.await`. The buffered JSON
and rendered output helpers are unchanged.
