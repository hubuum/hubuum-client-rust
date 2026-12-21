# Backups, Restores, and Computed Fields

These APIs were introduced for Hubuum server v0.0.2 and remain available on the
current target. They are available on both the default
async client and `hubuum_client::blocking::Client`; remove `.await` for the
blocking equivalents.

## Full-System Backups

Backups are administrator-only task operations. `run()` submits the task, waits
for a successful terminal state, and decodes the resulting versioned backup
document. The pinned Hubuum v0.0.25 server writes format 10 and accepts
formats 6–10 for restore.

The Project 3 client recognizes formats 6–12. `CURRENT_BACKUP_VERSION` is 12.
`has_supported_version()` checks the format number only. Format 11 preserves
logical identities. Format 12 adds retained export artifacts in
`history.sections.export_artifacts`. Restore these backups on a matching
Project 3 server that can validate the sections, manifest and independent
recovery state. Keep the original bytes with `output_stream()` for digest
verification. Serializing the decoded document can change byte order and
timestamp formatting.

Format 10 adds shared computed-definition history. Older
servers cannot restore it; upgrade the restore executor with the server.
Format 9 retains logical query-usage declarations and their provenance; native
indexes and ownership records are excluded. Older servers cannot restore
format 9. Format 5 and earlier artifacts must be restored with their matching
older server before database migration and creation of a new backup. No artifact
converter is provided. Preserve the server-assigned `created_at`
instant when saving or staging a backup; the client serializes it as RFC 3339 UTC.

Format 8 preserves collection sink ownership and explicit collection grants.
Upgrading from v0.0.17 requires stopping all API, worker, and restore-executor
writers and taking a PostgreSQL snapshot before migration. Deploy matching
v0.0.18 binaries together; rollback requires that snapshot and matching
v0.0.17 binaries, losing writes made after the snapshot. See
[compatibility](../COMPATIBILITY.md#v0018-target).

Format 7 adds notification configuration and history, while restore resets
transient sink scheduling.

Format 6 adds schema revisions, class schema state, object validation evidence,
and schema history. Both history-preserving and history-free restores retain
the active policy and resource revisions. Backup capture enforces the configured
byte ceiling and `HUBUUM_BACKUP_MAX_CAPTURE_ROWS` (default 1,000,000 rows).
Deploy consistent limits across the API, workers, and administrator tools.

```rust
use hubuum_client::BackupRequest;

let document = client
    .backups()
    .run(BackupRequest::default())
    .idempotency_key("nightly-2026-07-17")
    .send()
    .await?;

assert!(document.has_supported_version());
```

Use `submit()`, `get()`, and `output()` separately when an application needs to
persist task IDs or control polling. Formats 6–9 contain privileged integration configuration but exclude
password hashes, bearer tokens, and token scopes. Their debug output is redacted,
but applications
must still protect serialized documents at rest and in transit. Large documents
may also require increasing the client's `max_response_body_bytes` setting.

## Destructive Restores

Restoring is deliberately a two-step operation. Staging validates a complete
`BackupDocument` and returns a one-time capability. Confirmation requires that
capability, the staged SHA-256, and the server-defined destructive confirmation
phrase. `RestoreConfirmRequest::new` supplies the exact phrase.
On v0.0.16 and newer, also collect the acting human's current password and obtain a fresh
operation-bound [approval](credential-approvals.md). The password and restore
capability are separate requirements.

```rust
use std::time::{Duration, Instant};
use hubuum_client::{CredentialOperation, RestoreConfirmRequest, RestoreJobStatus};

let staged = client.restores().stage(&document).await?;
let capability = staged
    .restore_capability
    .clone()
    .expect("a newly staged restore returns its capability once");

let inspected = client.restore_status(staged.id, &capability).await?;
assert_eq!(inspected.sha256, staged.sha256);

// Destructive: replaces all Hubuum data and invalidates existing bearer tokens.
let accepted = client
    .credential_approvals()
    .approve(
        acting_password,
        CredentialOperation::confirm_restore(
            staged.id,
            RestoreConfirmRequest::new(capability.clone(), staged.sha256.clone()),
        ),
    )
    .await?
    .send()
    .await?;
assert_eq!(accepted.status, RestoreJobStatus::Confirmed);

// Confirmation queues the restore; the separate server restore executor runs it.
let deadline = Instant::now() + Duration::from_secs(300);
loop {
    let status = client.restore_status(staged.id, &capability).await?;
    if status.status.is_terminal() {
        assert_eq!(status.status, RestoreJobStatus::Succeeded);
        break;
    }
    assert!(Instant::now() < deadline, "restore did not finish in time");
    tokio::time::sleep(Duration::from_millis(250)).await;
}
```

Hubuum v0.0.16 and newer return `202 Accepted` from confirmation. Deploy the matching
`hubuum-admin --restore-executor` before allowing web restores. Upgrade server,
administrator, and template-worker binaries together, including any separately
deployed restore executor. Drain old workers and apply migrations before starting
the upgraded processes. For blocking
applications, remove `.await` and use `std::thread::sleep` in the polling loop.
Inspect failed or expired terminal states and handle polling timeouts in the
application; a successful confirmation alone does not prove completion.

`restore_status()` is available on authenticated and unauthenticated clients and
sends no bearer token. This matters because a successful restore invalidates the
token that staged it. After completion, use `hubuum-admin --reset-password` to
recover a local administrator password and issue fresh tokens. Capabilities and
confirmation requests redact the secret
from debug output.

## Shared Computed Fields

Shared definitions belong to a class and require the server permissions needed
to update its collection. The v0.0.2 operation catalog is represented by
`ComputedFieldOperation`; paths are JSON Pointers into object `data`.

```rust
use hubuum_client::{
    ComputedFieldDefinitionPatch, ComputedFieldDefinitionRequest,
    ComputedFieldOperation, ComputedFieldPreviewRequest, ComputedResultType,
};

let definition = ComputedFieldDefinitionRequest::new(
    "average_load",
    "Average load",
    ComputedFieldOperation::Average {
        paths: vec!["/load/one".into(), "/load/five".into()],
    },
    ComputedResultType::Number,
);

let fields = client.computed_fields(class_id);
let created = fields.create(definition.clone()).await?;
let preview = fields
    .preview(ComputedFieldPreviewRequest::for_data(
        definition,
        serde_json::json!({"load": {"one": 0.5, "five": 1.5}}),
    ))
    .await?;

fields
    .update(
        created.definition.id,
        ComputedFieldDefinitionPatch::new(created.definition.revision)
            .label("Mean load"),
    )
    .await?;
let state = fields.rebuild().await?;
```

Updates and deletes require the current `revision` for optimistic concurrency.
Mutation responses include the class computation state so callers can observe
queued rebuilds.

## Personal Computed Fields

Personal definitions are owned by the current human user and require read access
to the target class. Service accounts cannot manage them.

```rust
use hubuum_client::PersonalComputedFieldDefinitionRequest;

let personal = client.personal_computed_fields();
let created = personal
    .create(PersonalComputedFieldDefinitionRequest::new(
        class_id,
        definition,
    ))
    .await?;

let all_for_class = personal.for_class(class_id).all().await?;
personal.delete(created.id, created.revision).await?;
```

Personal previews use `ComputedFieldPreviewRequest::for_class(class_id)` in
addition to either `for_data(...)` or `for_object(...)`.

## Reading Computed Values

Normal object reads retain their existing raw shape. Use the opt-in helpers when
computed scopes are needed:

```rust
let object = client.computed_object(class_id, object_id).await?;
let total = object.computed.shared.values.get("total");

let page = client
    .computed_objects(class_id)
    .limit(50)
    .page()
    .await?;
```

Shared results report their materialization revision and whether they are stale.
Personal results are optional and are evaluated for the requesting user.
