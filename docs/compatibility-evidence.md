# Compatibility evidence and history

The client and server are versioned independently. A client release "targets"
a server release when its pinned OpenAPI contract comes from that server tag and
the complete Docker-backed library and consumer integration suites pass against
an immutable image for the same release.

Client 0.22.0 targets server v0.0.25. Generated operations and models cover the release contract in both client modes.

## Compatibility history

| Client version | Server target | Tested server image | Evidence |
| --- | --- | --- | --- |
| 0.22.0 | 0.0.25 | `ghcr.io/hubuum/hubuum-server@sha256:914bb2feb7b3dbcb29d611b65e42c0f56e5b9a576b1f05ffe63c6d8d185d7888` | 181 pinned integration and recovery cases and 64 external authentication checks. See [release evidence](#client-0220-release). |
| 0.21.0 | 0.0.22 | `ghcr.io/hubuum/hubuum-server@sha256:71ff4090eac071f23ae59f7265dc07165939d42771a73d1d291defa023b4964b` | [Complete pinned verification](#client-0210-release): 181 test results passed on 2026-11-09. |
| 0.20.0 | 0.0.21 | `ghcr.io/hubuum/hubuum-server@sha256:a5e1ad7a17281eefb4c1ed4da172a80bf815840f78bde6390d1e42bb2d51e0b6` | [Complete pinned verification](#client-0200-release): 180 tests passed on 2026-10-26. |
| 0.19.0 | 0.0.20 | `ghcr.io/hubuum/hubuum-server@sha256:eaf59f8a4b4793030a78bc1637a8e2b9fad2f810b8621ff9a874dca534b9a23a` | [Complete release verification](#client-0190-release) on 2026-10-24: 107 library tests, 56 consumer cases, three native-resource phases, and four restore/recovery pairs with approval enforcement; 257 operations and 125 model mappings. |
| 0.17.0 | 0.0.20 | `ghcr.io/hubuum/hubuum-server@sha256:eaf59f8a4b4793030a78bc1637a8e2b9fad2f810b8621ff9a874dca534b9a23a` | [Complete release verification](#client-0170-release) on 2026-10-23: 105 library tests, 54 consumer cases, three native-resource phases, and four restore/recovery pairs with approval enforcement; 257 operations and 125 model mappings. |
| 0.16.0 | 0.0.20 | `ghcr.io/hubuum/hubuum-server@sha256:eaf59f8a4b4793030a78bc1637a8e2b9fad2f810b8621ff9a874dca534b9a23a` | 99 library tests, 40 consumer cases including two real rotation tests and four historical version gates, three native-resource phases, and four full restore/recovery pairs passed with approval enforcement on 2026-10-22; 257 operations and 111 model mappings. |
| 0.15.1 | 0.0.19 | `ghcr.io/hubuum/hubuum-server@sha256:6fbe91693356b8885e6b1115cea4417dbf80747ba4af3eb0a15b855ffff47225` | Tracing release reverified on 2026-10-19: 99 library tests, 38 ordinary consumer cases, three native-resource phases, and four full restore/recovery pairs; unchanged 240-operation contract and 111 model mappings. |
| 0.15.0 | 0.0.19 | `ghcr.io/hubuum/hubuum-server@sha256:6fbe91693356b8885e6b1115cea4417dbf80747ba4af3eb0a15b855ffff47225` | 240-operation contract and 111 wire-model mappings. Canonical run passed with approval enforcement: 99 library tests, 38 ordinary consumer cases (four legacy cases gated by server version), three native-resource phases, and four full restore/recovery pairs (2026-10-19). |
| 0.14.1 | 0.0.18 | `ghcr.io/hubuum/hubuum-server@sha256:5b54248f19171200dfa497174d385a48f90666a415cb31732797043d5e182fc4` | Declared target; 235-operation contract and 88 wire-model mappings. Canonical released-image run passed with approval enforcement: 93 library tests, 35 consumer tests including delegated setup in both modes, four full restores, and four recovery runs (2026-10-06). |
| 0.14.0 | 0.0.17 | `ghcr.io/hubuum/hubuum-server@sha256:cc0518167816bfddb38853b8b7217c4a347511318d51e1abca93ca418f31b302` | Declared target retained; canonical library, consumer, LDAP, and all four restore/recovery suites passed (2026-10-06). Optional collection integrations were separately verified against the updated server in both client modes. |
| 0.13.0 | 0.0.17 | `ghcr.io/hubuum/hubuum-server@sha256:cc0518167816bfddb38853b8b7217c4a347511318d51e1abca93ca418f31b302` | Declared target; 227-operation contract and 87 wire-model mappings. Canonical run passed with approval enforcement: 93 library tests, 33 consumer tests including both notification modes, and all four full restore/recovery variants (2026-10-05). |
| 0.12.0 | 0.0.16 | `ghcr.io/hubuum/hubuum-server@sha256:37b3299edd845a0c2aa7772d7d68565233ac8c1802bc44be3fb4bbc6dfa8778e` | Declared target; 220-operation contract and 79 wire-model mappings. Complete canonical run passed with approval enforcement required: 93 library tests, all downstream suites with typed discovery and retained details for all six task kinds, real cursor pagination, and four full restore/recovery variants (2026-09-22). |
| 0.11.2 | 0.0.16 | `ghcr.io/hubuum/hubuum-server@sha256:37b3299edd845a0c2aa7772d7d68565233ac8c1802bc44be3fb4bbc6dfa8778e` | Declared target; 220-operation contract and 73 wire-model mappings. Complete canonical run passed with approval enforcement required: 93 library tests, all downstream suites including async/blocking task discovery, and four full restore/recovery variants (2026-09-22). |
| 0.11.1 | 0.0.15 | `ghcr.io/hubuum/hubuum-server@sha256:36af667dbc9e221a40448496d4a87e168c999d0834df4b69177345ff3d36e821` | Declared target; unchanged 218-operation contract, optional credential approvals, and refreshed Rust 1.88-compatible dependencies. Complete canonical run passed: 93 library integration tests, all downstream consumer suites, and four async/blocking full restore/recovery variants (2026-09-22). |
| 0.11.0 | 0.0.15 | `ghcr.io/hubuum/hubuum-server@sha256:36af667dbc9e221a40448496d4a87e168c999d0834df4b69177345ff3d36e821` | Declared target; 218-operation pinned contract, 67 wire-model mappings, schema evolution, cancellation, format 6 backups, and refreshed Rust 1.88-compatible dependencies. 91 library and 26 consumer integration tests, plus four async/blocking full restores with and without history and schema-evidence-preserving recovery (2026-09-16). |
| 0.10.1 | 0.0.14 | `ghcr.io/hubuum/hubuum-server@sha256:6c1c8d7316a1f60a02e4505611a44e21030ba678b5b451f5b293a12f2bd87594` | Declared target; unchanged 204-operation OpenAPI contract, refreshed Rust 1.88-compatible dependencies, 89 library and 24 consumer integration tests, plus four async/blocking full restores with and without history and revision-preserving recovery with subsequent backup validation (2026-09-10) |
| 0.10.0 | 0.0.13 | `ghcr.io/hubuum/hubuum-server@sha256:512562e789d6430875c5075faf832a9669a4f266f7fe9fbf8c1524b49a6476c5` | Declared target; pinned OpenAPI, refreshed Rust 1.88-compatible dependencies, 89 library and 24 consumer integration tests, plus blocking and async full restore completion, token invalidation, and recovery after each restore (2026-09-09) |
| 0.9.1 | 0.0.9 | `ghcr.io/hubuum/hubuum-server@sha256:1f12baf882b6d3df5b4b2dbdf26aad0793274e57f86a2c186b8e1e68632db5db` | Declared target; JSON-path validation, advertised pagination limits, atomic export downloads, property-level OpenAPI model reconciliation, dependency and release-workflow security updates, with pinned Docker-backed library plus downstream-consumer integration coverage |
| 0.9.0 | 0.0.9 | `ghcr.io/hubuum/hubuum-server@sha256:1f12baf882b6d3df5b4b2dbdf26aad0793274e57f86a2c186b8e1e68632db5db` | Declared target; revision and ETag concurrency, import v2, settings JSON Patch, revision-owned permission and membership responses, computed-field points, token lifecycle state and renewal, with pinned Docker-backed library plus downstream-consumer integration coverage |
| 0.8.0 | 0.0.8 | `ghcr.io/hubuum/hubuum-server@sha256:850bfd95a2802485f93c1700fbff5a33465cbc7855cbc94962982c1074fd96f6` | Declared target; property-complete v0.0.8 cardinality, core-import timestamp, and export-timing models with pinned Docker-backed library plus downstream-consumer integration coverage |
| 0.7.3 | 0.0.8 | `ghcr.io/hubuum/hubuum-server@sha256:850bfd95a2802485f93c1700fbff5a33465cbc7855cbc94962982c1074fd96f6` | Declared target; pinned OpenAPI and complete Docker-backed library plus downstream-consumer integration suites |
| 0.7.2 | 0.0.5 | `ghcr.io/hubuum/hubuum-server@sha256:6f3e0f0debd418acd5cbc2b1399db9859a85ca1fa397525a5ef0e2f493a77c9b` | Declared target; pinned OpenAPI and full integration suites, including public default-token-lifetime discovery, authoritative login and token-mint expiry metadata, token retention configuration, scoped/unscoped token lifecycles, expiry enforcement, revocation, imports, exports, and downstream-consumer coverage |
| 0.7.1 | 0.0.4 | `ghcr.io/hubuum/hubuum-server@sha256:60142d605f423b1dc58d9dfe709164b0d5ec93befd2d702f9bdca7ee0654a583` | Declared target; pinned OpenAPI and full integration suites, including sensitive secret-header metadata plus blocking user and async service-account scoped/unscoped token lifecycles, expiry enforcement, revocation, and post-revocation rejection |
| 0.7.0 | 0.0.4 | `ghcr.io/hubuum/hubuum-server@sha256:60142d605f423b1dc58d9dfe709164b0d5ec93befd2d702f9bdca7ee0654a583` | Declared target; pinned OpenAPI and full integration suites, including blocking user and async service-account scoped/unscoped token lifecycles, expiry enforcement, revocation, and post-revocation rejection |
| 0.6.1 | 0.0.3 | `ghcr.io/hubuum/hubuum-server@sha256:f1f57a991f69005ee81f24e77533e61f75b5586949d98cccf1c40fc4329eb186` | Declared target; pinned OpenAPI and full integration suites, including async and blocking diagnostic redaction, custom-transport isolation, and redirect-confinement regressions |
| 0.6.0 | 0.0.3 | `ghcr.io/hubuum/hubuum-server@sha256:f1f57a991f69005ee81f24e77533e61f75b5586949d98cccf1c40fc4329eb186` | Declared target; pinned OpenAPI and full integration suites, including exact-name routing, aggregates, object-data patching, and public pagination configuration |
| 0.5.1 | 0.0.2 | `ghcr.io/hubuum/hubuum-server@sha256:8f543383b422124546c8d337fd557e1b182b1b6c7078d7870d3c5cd4f955ef1f` | Declared target; pinned OpenAPI and full integration suites, including the runtime-configurable metrics route |
| 0.5.0 | 0.0.2 | `ghcr.io/hubuum/hubuum-server@sha256:8f543383b422124546c8d337fd557e1b182b1b6c7078d7870d3c5cd4f955ef1f` | Declared target; pinned OpenAPI and full integration suites |
| 0.4.0 | `main@eed194f2339ce221ef251a14062e2a37850186b1` | `ghcr.io/hubuum/hubuum-server@sha256:9eb7d2eb83220ac6e38d9964df2e6f4268152a072b0cece3e81a63b52d7b8e19` | Reproducible pre-release snapshot, not a stable server release |
| 0.3.0 | `main@eed194f2339ce221ef251a14062e2a37850186b1` | `ghcr.io/hubuum/hubuum-server@sha256:9eb7d2eb83220ac6e38d9964df2e6f4268152a072b0cece3e81a63b52d7b8e19` | Reproducible pre-release snapshot, not a stable server release |
| 0.2.0 | `main` (floating) | Not recorded | No stable server target was declared |
| 0.1.0 | Not recorded | Not recorded | No stable server target was declared |
| 0.0.3 | `main` (floating) | Not recorded | No stable server target was declared |
| 0.0.2 | `no-tls-main` (floating) | Not recorded | No stable server target was declared |
| 0.0.1 | Not recorded | Not recorded | No stable server target was declared |

The client version 0.0.2 row predates and is unrelated to the independently
versioned Hubuum server v0.0.2 release.

## Client 0.22.0 release

The tagged server contract covers 291 operations and 485 named schemas. Its SHA-256 is
`4098983c0e86375a41d8c5e0f922c90e569bb7590a8ff2b5ac52a5acb93ea6f9`
at server commit `ccf4f8456f24f6136286e82cda30fddfa3981a5a`. The immutable
server image is `ghcr.io/hubuum/hubuum-server@sha256:914bb2feb7b3dbcb29d611b65e42c0f56e5b9a576b1f05ffe63c6d8d185d7888`.

The library, standalone consumer and recovery suite passed 181 cases. The async
and blocking consumers passed 64 checks across Keycloak ID-token, UserInfo and
synthetic OAuth configurations. See the [reviewed qualification](https://github.com/hubuum/hubuum-client-rust/pull/154).

## Client 0.21.0 release

Client 0.21.0 targets the released Server v0.0.22 image:
`ghcr.io/hubuum/hubuum-server@sha256:71ff4090eac071f23ae59f7265dc07165939d42771a73d1d291defa023b4964b`.
Both Linux image architectures identify source revision
`242285411044459c3ac73563d9338905f3b4f377` and version `v0.0.22`.
The tagged OpenAPI document has SHA-256
`4981b76ff4e4a96392f9a59e41e3c2e86b1d4b3d7049911b7565c224ba7ca2b7`;
reconciliation covers 272 operations, 189 paths, and 134 model mappings.

On 2026-11-09, the canonical combined wrapper passed 181 test results across
44 result groups, with zero failures or ignored tests, using Docker and the
published Linux ARM64 image. This includes the library suite, independent
`e2e_client`, native-resource phases, and four complete restore/recovery pairs.
Credential approval enforcement was required. Async and blocking runtime tests
cover discovery and field help, partial updates, stale revisions, authorization,
and exact restoration of original values and ownership.

The release also passed the complete non-container suite, all-feature Clippy and
Rustdoc with warnings denied, public feature combinations, Rust 1.88, generation
and tagged-contract checks, clean package verification, and dependency policy.
The pre-1.0 breaking bump to 0.21.0 passes SemVer verification. Replace the removed
legacy query-observation methods, request type, and override field as described
in [runtime settings](query-usage.md#runtime-settings-discovery).

## Forward compatibility

Client 0.11.1 introduced the fresh credential approval API for servers incorporating
[PR 423](https://github.com/hubuum/hubuum/pull/423). That release kept its declared
v0.0.15 target, pinned image, and OpenAPI snapshot. Existing calls do
not require the approval endpoints. On an enforcing server, credential mutations
return `reauthentication_required` until the caller uses the explicit
[approval workflow](credential-approvals.md).

Focused live verification on 2026-09-19 used the PR's merged source revision
`3a1c44c938cc9d06d665229612c0fb1b4f3c98c8` and immutable Linux amd64 image
`ghcr.io/hubuum/hubuum-server@sha256:62438f2473ee15f9699ccc904e79c4c20c27e06a1219986c04493d269127f3e0`.
With `HUBUUM_INTEGRATION_EXPECT_CREDENTIAL_APPROVALS=1`, async and blocking token
creation/renewal preserved approved expirations, and downstream user/password and
credential-import dry runs passed. Blocking and async full restore confirmation
and recovery passed with and without history. These focused checks supplement
the required complete pinned-server run; they do not declare compatibility with
all other changes on server `main`.

The canonical complete pinned-server command also passed on 2026-09-19 against
the v0.0.15 image declared in `Cargo.toml`, including library and downstream
consumer tests and all four restore/recovery scenarios. The new credential
scenarios passed through the original APIs without requiring approval support.

After the fixture repairs in [client PR 95](https://github.com/hubuum/hubuum-client-rust/pull/95),
the complete library and downstream consumer integration suite passed on
2026-09-22 against immutable server candidate
`61f1bfd3455af26254e1dc73e697a80b0536813a`, image
`ghcr.io/hubuum/hubuum-server@sha256:8944a31e47ff97eb14bf5072772149c06d87714a316db54aa4e010195c5811a0`.
Approval enforcement was required, and all four full restore/recovery variants
passed. This extends the earlier focused evidence to the complete suite.
This evidence preceded publication of v0.0.16. Client 0.11.2 targets the
released artifact and reviewed contract as described below.

Required CI is deterministic and stays pinned to the declared target. Scheduled
jobs separately compare the contract and run the integration suites against the
server's `main` branch. Those scheduled checks are early-warning signals; they
do not change a published client's declared target.

## Client 0.20.0 release

The release targets Hubuum server v0.0.21, with 261 operations and 130 wire-model
mappings. Field inventories preserve source and structured path identity, sample
bounds, preview truncation, and per-type/object counts. Schema suggestions support
all three presets, task resumption, review, explicit staging, impact, and activation
in synchronous and asynchronous clients. Complete `TaskDetails` literals need the
new `schema_profiling` field or a default tail.

Immutable image: `ghcr.io/hubuum/hubuum-server@sha256:a5e1ad7a17281eefb4c1ed4da172a80bf815840f78bde6390d1e42bb2d51e0b6`.
On 2026-10-26, the canonical combined library and downstream-consumer wrapper
passed all 180 tests across 43 batches against the published Linux AMD64 image,
with credential approvals required. Coverage includes both client runtimes,
LDAP/LDAPS, field discovery by ID and name, three suggestion presets, task
resumption, explicit stage/impact/activation, native resources, and all four
serialized full restore/recovery pairs. No tests were ignored in this run.
Both image architectures identify server commit
`19db1547936f9a3844544085243e6d64b8e318a0`. The pinned operation contract also
matches the authoritative v0.0.21 tag.

## Client 0.19.0 release

Client 0.19.0 validates positive resource IDs and strengthens resource queries,
creation builders, computed revisions, and historical relation endpoints.
Existing callers must follow the [migration guide](migration-0.19.md).
The release retains server v0.0.20, its immutable image
`ghcr.io/hubuum/hubuum-server@sha256:eaf59f8a4b4793030a78bc1637a8e2b9fad2f810b8621ff9a874dca534b9a23a`,
the 257-operation snapshot, 125 wire-model mappings, Rust 1.88, and all public
feature combinations. No server data migration is required for this client update.

On 2026-10-24, `cargo update --verbose` and `cargo outdated --workspace` found
no compatible dependency updates across all four workspace members. The lockfile
and manifest constraints remain unchanged. The newer `generic-array` 0.14.9
cannot resolve with the upstream `crypto-common` 0.1.7 requirement `=0.14.7`.

After that dependency review, the canonical combined command passed with
credential approval enforcement against the declared image:

```sh
HUBUUM_INTEGRATION_EXPECT_CREDENTIAL_APPROVALS=1 \
  ./scripts/run-integration-tests.sh --with-e2e-client -- --test-threads=1
```

The run passed 107 library tests, 56 ordinary consumer cases, three native-resource
phases, and all four restore/recovery pairs. Both client modes covered rotating
and persistent sessions, LDAP/LDAPS authentication, and restore recovery. Local
containers used the host's rootless Podman SELinux adapter and the fully qualified
PostgreSQL image name with the same pinned digest; fixture contents were unchanged.

The complete non-container workspace suite passed 961 tests, with all 34 trybuild
fixtures checked. Formatting, generated resource reconciliation, strict Clippy
and rustdoc, all five public feature combinations, and Rust 1.88 across every
workspace target and feature passed. Pinned OpenAPI validation and comparison,
`cargo audit`, and `cargo deny check bans licenses sources` passed.

## Client 0.19.0 unreleased refactor

The unreleased 0.19.0 source retains server v0.0.20 and immutable image
`ghcr.io/hubuum/hubuum-server@sha256:eaf59f8a4b4793030a78bc1637a8e2b9fad2f810b8621ff9a874dca534b9a23a`.
The [migration guide](migration-0.19.md) covers the breaking Rust API changes;
server routes and wire formats are unchanged.

On 2026-10-24, the canonical combined library and consumer command passed with
credential approval enforcement: 107 library tests, 56 ordinary consumer cases,
three native-resource phases, and four restore/recovery pairs. The run used the
pinned PostgreSQL and LDAP/LDAPS fixtures. Podman required its local SELinux
adapter, a fully qualified PostgreSQL image name with the unchanged digest, and
a readable auth fixture after the worktree's restrictive umask prevented startup.

The non-container workspace suite passed 961 tests, including all 34 compile
fixtures. Formatting, generated code, strict Clippy, strict rustdoc, all five
feature combinations, Rust 1.88, and the pinned OpenAPI comparison passed.
The contract remains at 257 operations and 125 model mappings. Documentation
navigation and rendered links passed the strict site build.

## Client 0.18.0 release

Client 0.18.0 adds typed related-object filter groups for class object lists by ID
or name in both client modes. Existing 0.17.0 callers need no migration. The
release retains server v0.0.20, its immutable image
`ghcr.io/hubuum/hubuum-server@sha256:eaf59f8a4b4793030a78bc1637a8e2b9fad2f810b8621ff9a874dca534b9a23a`,
the 257-operation snapshot, 125 wire-model mappings, Rust 1.88, and all public
feature combinations.

On 2026-10-23, the canonical combined command passed with credential approval
enforcement against that image:

```sh
HUBUUM_INTEGRATION_EXPECT_CREDENTIAL_APPROVALS=1 \
  ./scripts/run-integration-tests.sh --with-e2e-client -- --test-threads=1
```

The run passed 107 library tests, 56 ordinary consumer cases (including four
historical server-version gates), three native-resource phases, and all four
restore/recovery pairs. Related-filter authorization and grouping, live session
rotation and persistence, LDAP/LDAPS, and restore recovery passed in both client
modes. Local containers used a rootless Podman wrapper with
`--userns=keep-id:uid=0,gid=0` and disabled SELinux labels for fixture mounts;
the pinned images and fixture contents were unchanged.

The complete workspace suite passed 958 non-container tests, including all 30
trybuild cases. Formatting, generated-code reconciliation, strict Clippy/rustdoc,
all five public feature combinations, Rust 1.88 across every workspace target
and feature, and pinned OpenAPI validation/comparison passed. All 202 applicable
public API checks passed against v0.17.0 with additive compatibility required.

The tracing capture regression failed on the original harness when pagination
callsites were first used on a thread without a scoped subscriber. Keeping a
registry dispatcher alive avoids the upstream single-dispatch interest-cache
bug without installing a global subscriber or changing client instrumentation.
The regression passed with the fix, followed by 100 consecutive foundations runs
with 16 test threads: 6,700 passing cases. This is an internal test-harness fix.

The dependency refresh updated `smallvec` from 1.16.3 to 1.16.4. All direct and
compatible transitive dependencies are current; removing the Rust-version
restriction found no additional updates. `generic-array` remains at 0.14.7
because upstream `crypto-common` 0.1.7 requires that exact version. Advisory,
license, ban, and source checks passed. The audit used temporary Cargo and
advisory caches to avoid home-filesystem lock failures.

## Client 0.17.0 release

Client 0.17.0 retains server v0.0.20, its immutable image
`ghcr.io/hubuum/hubuum-server@sha256:eaf59f8a4b4793030a78bc1637a8e2b9fad2f810b8621ff9a874dca534b9a23a`,
the 257-operation snapshot, and 125 wire-model mappings. The new typed APIs and
persistent sessions are additive; existing 0.16.0 callers need no migration.

On 2026-10-23, the canonical combined suite passed against that image with
credential approval enforcement:

```sh
./scripts/run-integration-tests.sh --with-e2e-client -- --test-threads=1
```

The run passed 105 library tests, 54 ordinary consumer cases (including four
historical server-version gates), three native-resource phases, and all four
restore/recovery pairs. Both modes exercised typed history and real session
rotation; persistent-session workflows also passed. Local containers used the
existing Podman wrapper to disable SELinux labels for disposable fixture mounts;
the pinned images and fixture contents were unchanged.

On 2026-10-23, the complete workspace suite passed 932 non-container tests with
Rust 1.99. Formatting, generated-code reconciliation, strict Clippy/rustdoc, all
five public feature combinations, Rust 1.88 across every workspace target and
feature, and the pinned OpenAPI validation/comparison passed. All 202 applicable
public API checks passed against v0.16.0 with additive compatibility required.
The packaged crate also built successfully.

All 13 available dependency updates were applied and passed advisory, license,
ban, and source checks. Removing the Rust-version restriction found no additional
updates, so the MSRV remains 1.88. Cargo's only newer-version notice is
`generic-array` 0.14.9; its upstream `crypto-common` 0.1.7 dependency requires
exactly 0.14.7. The audit Action now pins the upstream Node 24 commit; the other
Actions match their latest releases or selected branch commits.

The original computed-history cleanup failed on repetition 22. PostgreSQL logs
confirmed a class-row/advisory-lock deadlock between deletion and a computed
rebuild. The corrected test waits for all of its class's reindex tasks, including
the deletion-triggered rebuild and superseded revisions. It passed 30 consecutive
repetitions in both client modes (60 cases). The underlying server v0.0.20
limitation and application workaround remain explicit in
[known gaps](../openapi/known-gaps.md#intentional-client-limitations).

An earlier stress run encountered a PostgreSQL connection-pool outage during
concurrent compilation, and the first combined run received HTTP 401 in the
async schema-cancellation scenario. The async harness already uses refreshable
sessions. The successful final verification separated heavy compilation from
live testing and retained the fixture's 30-second access-token lifetime.

## Pre-release typed history coverage

On 2026-10-23, the canonical combined command passed against the declared server
v0.0.20 image
`ghcr.io/hubuum/hubuum-server@sha256:eaf59f8a4b4793030a78bc1637a8e2b9fad2f810b8621ff9a874dca534b9a23a`:

```sh
./scripts/run-integration-tests.sh --with-e2e-client -- --test-threads=1
```

The run passed 105 library tests and 52 downstream consumer cases (including two
real session-rotation tests and four legacy server-version gates), followed by
all three native-resource phases and all four restore/recovery pairs. Local
containers used the existing Podman wrapper that disables SELinux labels for the
fixture mounts. The target image and fixture contents were unchanged.

Both client modes exercised all eleven new typed history routes. Coverage
includes denied root access, timeline anchors and cursor continuation, exact
entry lookup including deletion markers, cross-resource history-ID rejection,
name reuse across deleted and recreated identities, historical class/object
population pagination, deleted relationship history and historical endpoint names,
and recomputation using old object data and shared definitions. The server's
`I`, `U`, and `D` operation codes are preserved unchanged.

The workspace suite passed 913 non-container tests. Formatting, strict Clippy and
rustdoc, five feature combinations, Rust 1.88, generated-code reconciliation,
125 model mappings, pinned contract validation/comparison, and all 202 applicable
public API compatibility checks passed. The 257-operation snapshot, declared
server target, dependencies, and public feature availability are unchanged. See
[historical views](history.md) for the typed API and retained-history limits.

## v0.0.20 target

Client 0.16.0 targets the immutable v0.0.20 image recorded above. Both Linux
architectures identify server commit `3bede6e5b815585f3ac5372cc829734b2ae14a68`.
The upstream OpenAPI document has SHA-256
`7ad82a5d64f7c01966eb34b9b82009955c2d5d246206190d2210c6bdf03e8dbb`; its 257
operations across 177 paths match the normalized snapshot. All 111 wire-model
mappings reconcile, with explicit projections recorded in
[known typed API gaps](../openapi/known-gaps.md#v0020-coverage).

On 2026-10-22, the canonical combined suite passed against the released Linux
AMD64 image with `HUBUUM_INTEGRATION_EXPECT_CREDENTIAL_APPROVALS=1`: 99 library
tests and 40 consumer cases, including two real rotation/clone-invalidation
tests. Four historical v0.0.8/v0.0.9 cases intentionally return early for the
newer target. Three native-resource phases and all four blocking/async full
restore-and-recovery pairs also passed. The disposable server used 30-second
access tokens, so normal consumer workflows exercised automatic rotation too.
Local Podman fixture mounts used SELinux relabeling; CI retains its Docker setup.

The complete non-container workspace suite, all five supported feature
combinations, Rust 1.88 across every workspace target and feature, strict Clippy,
formatting, rustdoc, generated-code checks, upstream OpenAPI comparison, and
advisory/license/source checks passed on the combined dependency set.

**Breaking Rust API:** token accessors return owned, fallible snapshots. Use
`client.token()?.as_str()` only for immediate access and sign in again after
`SessionExpired`. Clones share rotating session state; refresh uncertainty
invalidates that state rather than replaying the single-use credential.

**Breaking server target:** use `login_session(credentials, client_id)` and
`session_providers()`. Legacy login remains only for older servers, while PAT
injection remains supported. Upgrade all API, worker, and restore binaries
together during the server's offline migration, retain a pre-upgrade PostgreSQL
snapshot, and sign in again. Backup format 10 preserves shared computed-definition
history; the client recognizes formats 6–10 and preserves section contents.

### Pre-release credential activity coverage

On 2026-10-22, typed credential activity and authentication configuration additions
passed the canonical combined suite against the same pinned v0.0.20 image:
101 library tests, 42 ordinary consumer cases (including four historical version
gates), three native-resource phases, and all four restore/recovery pairs.
The new cases verify human and service-account issuance provenance, retained
activity after revocation, unchanged token ETags, source pagination, public/admin
configuration agreement, and shared session-family activity across real rotations
in both client modes.

The first live run passed the new cases but received HTTP 503 in the existing
asynchronous schema-cancellation test. A complete fresh run passed that case and
every subsequent phase. Local rootless Podman required a temporary runtime wrapper
adding `--security-opt label=disable` for disposable containers so SELinux allowed
fixture bind mounts; server images and fixture contents were unchanged.

The complete non-container workspace suite passed 832 tests, with container cases
left ignored there. Formatting, strict Clippy, rustdoc, all five public feature
combinations, Rust 1.88 across all workspace targets/features, generated-code
checks, and pinned OpenAPI comparison passed. The unchanged 257-operation snapshot
now reconciles 115 Rust model mappings. Semver checking against `74349ba` passed
all 202 applicable checks; no dependency, MSRV, or declared server-target change
was needed.

### Pre-release bounded search hydration

On 2026-10-23, typed search hydration passed the canonical combined suite against
the pinned v0.0.20 image above with credential approval enforcement: 103 library
tests, 44 ordinary consumer cases, three native-resource phases, and all four
restore/recovery pairs. Both modes verify root authorization, empty neighborhoods,
bounded paths and truncation, intermediate objects, relation/path correspondence,
and equivalent target selection by exact class name or typed ID.

The full workspace suite passed 856 tests with `RUST_TEST_THREADS=1`, including
compile-fail checks for incorrect resource IDs and unauthenticated calls.
Formatting, strict Clippy, rustdoc, all five public feature combinations,
Rust 1.88 across all targets/features, pinned OpenAPI comparison, and model
reconciliation (118 mappings) passed. All 202 applicable API compatibility checks
passed against `fd12c8a`. Dependencies, MSRV, and the declared server target are
unchanged. Hydration is bounded independently of root-search pagination; callers
must inspect `truncated` and preserve server authorization/concurrency errors.

Local verification used a separate Cargo target directory and the existing
Podman SELinux wrapper with a container-readable public provider fixture.
The container setup and immutable server image were unchanged.

### Pre-release directional relation labels

On 2026-10-23, typed relation labels passed the canonical combined suite against
the pinned v0.0.20 image above with credential approval enforcement: 101 library
tests, 43 ordinary consumer cases, three native-resource phases, and all four
restore/recovery pairs. Both modes verify label creation and reads, including
server normalization that swaps labels when it sorts the supplied class IDs.

The full workspace suite passed 844 tests with `RUST_TEST_THREADS=1`. Formatting,
strict Clippy, rustdoc, all five public feature combinations, Rust 1.88 across
all targets/features, pinned OpenAPI comparison, and model reconciliation
(116 mappings) passed. All 202 applicable API compatibility checks passed against
`fd12c8a`. `ClassRelationPost` literals retain their existing fields; labeled
creation uses the class handle's typed options. Dependencies, MSRV, and the server
target are unchanged.

Local verification used an isolated Cargo target directory after shared worktree
artifacts caused an initial MSRV check to resolve another branch's library.
The fresh complete integration run used the disposable Podman SELinux wrapper
and a container-readable copy of the public provider fixture; an earlier stack
could not read that temporary checkout's fixture. Repository fixture contents
and server/container configuration were unchanged.

### Pre-release query-observation management

On 2026-10-22, typed observation reads and enable/disable updates passed the
canonical combined suite against the same pinned v0.0.20 image, with credential
approval enforcement: 101 library tests, 43 ordinary consumer cases, all three
native-resource phases, and all four restore/recovery pairs. Both client modes
verify denied non-administrator access, effective overrides, and agreement with
administrator configuration. Collection is restored after the toggle scenario.

Formatting, model reconciliation (116 mappings), strict Clippy, rustdoc, the full
workspace suite, all five feature combinations, Rust 1.88, and the authoritative
OpenAPI comparison passed. All 202 applicable public API checks passed against
`fd12c8a`. The non-container suite passed with `RUST_TEST_THREADS=1` after the
existing async tracing test missed an attempt in a parallel run. Local HTTP tests
required sockets outside the sandbox; Podman used the existing disposable-fixture
SELinux wrapper described above. Dependencies, MSRV, and server target are unchanged.

## v0.0.19 target

Client 0.15.1 retains this target and adds the versioned tracing contract. On
2026-10-19, the canonical combined integration command passed against the same
immutable server image: 99 library tests, 38 ordinary consumer cases (including
four historical version gates), three native-resource phases, and all four
blocking/async restore-and-recovery pairs. The release also passed 774 workspace
tests, every supported feature combination, Rust 1.88 across all workspace
targets and features, Clippy, documentation, generated-code and OpenAPI checks,
and dependency advisory/license/source checks. No endpoint or wire-model changes
were introduced. Temporary Podman fixture mounts used SELinux relabeling on the
local verification host; required CI continues to use the pinned Docker setup.

Client 0.15.0 targets the released server v0.0.19 image recorded above. Its
240-operation snapshot matches the authoritative tag. All five new query-usage
operations have typed async and blocking helpers, as do the seven system
notification operations previously available only through `raw()`.

Observation settings, event-time authentication subjects, subject subscription
filters, relation-inclusive audit queries, and backup format 9 are covered.
Existing structured search remains available. Native index preparation and
cleanup run through the separate server `hubuum-admin --reconcile-query-usage`
command; the HTTP analysis route only reports evidence and suggestions.

**Rust migration:** exhaustive `EventSubscriptionFilter` literals must include
`subject_principal_ids`, `subject_identity_scopes`, and `subject_is_admin`, or use
`..Default::default()`. Rust 1.88 and feature definitions are unchanged.

**Server migration:** follow the release's migration procedure and preserve a
pre-upgrade backup for rollback. Format 9 contains logical query-usage declarations;
physical native resources and ownership records are not portable backup content.
Older restore servers cannot read format 9. The client recognizes formats 6–9.
Replace empty or whitespace-only principal names before upgrading. Direct server
connections require HTTP/1.1; HTTP/2 may terminate at a reverse proxy.

The canonical combined integration command passed on 2026-10-19 against the
released image's Linux amd64 build, source revision
`59faad2641620e457d5b0d9d7e112ee395b151ff`, with credential approval enforcement.
All 99 library tests passed. The ordinary consumer runner reported 38 passing
cases; four historical v0.0.8/v0.0.9 cases return early for this newer server.
Both modes exercised query declarations, observations, suggestions, revision
conflicts, typed system notifications, and backup format 9. The three additional
native-resource phases verified preparation, ownership, introspection, and
cleanup: the administrator executor prepared one index and removed it after
declaration withdrawal. All four blocking/async restores with and without history
and their recovery runs passed, preserving logical query declarations.

The complete non-container workspace suite, five public feature combinations,
Rust 1.88 workspace/all-target check, formatting, Clippy, documentation,
resource/model reconciliation, pinned OpenAPI comparison, and supply-chain checks
also passed. The contract contains 240 operations and 111 reconciled model mappings.

Release preparation refreshed 25 packages, including the `rstest` 0.28 constraint,
and repeated the complete workspace, feature, Rust 1.88, supply-chain, contract,
and canonical integration checks on 2026-10-19. All passed with the same coverage
counts above. One earlier local run returned HTTP 503 during restore setup; the
server journal identified a PostgreSQL connection-pool acquisition timeout during
authorization. A fresh complete run passed all four restore/recovery pairs.
The lockfile selects the latest compatible releases. `generic-array` remains at
0.14.7 because `crypto-common` 0.1.7 requires that exact version through the
`httpmock` development dependency; a Rust minimum increase does not change that
upstream constraint.

## v0.0.18 target

Client 0.14.1 targets server v0.0.18. The pinned contract grows from 227 to
235 operations and includes the collection sink and grant APIs already exposed
in 0.14.0. Public client APIs, Rust 1.88, and feature combinations are unchanged.
The canonical live suite now requires delegated webhook setup in both client modes
and grants a global sink to its collection before creating a subscription.

The tested multi-platform image was published from server release commit
`35fcf6696d4d564e2d89534db0c5194c14129d9f`. Its native Linux AMD64 binary and
OCI source/version labels were verified before the complete 136-check live run.

Collection managers need `ManageEventSubscription` and `ReadAudit`. Shared sinks
require direct administrator grants, which do not inherit to child collections.
Credentials and static headers must be bound to a fixed destination; subscription
routing cannot override it. Revocation is checked before dispatch, and queued
claims retain configuration revisions. Collection-owned integrations survive the
creator losing access, and related-collection payloads omit resource snapshots.

The server emits backup format 8 and accepts formats 6 and 7 with legacy sink-grant
backfill. Older servers cannot restore format 8. Stop all API, worker, and restore
writers, take a PostgreSQL snapshot, apply the collection-event-sinks migration,
reconcile role grants, and start matching v0.0.18 binaries. Binary-only rollback is
unsupported; recovery requires that snapshot and matching v0.0.17 binaries and
loses later writes. See the
[server release notes](https://github.com/hubuum/hubuum/releases/tag/v0.0.18).

## v0.0.17 target

Client 0.13.0 targets server v0.0.17. The reviewed contract grows from 220 to
227 operations and from 330 to 336 schemas. Most other snapshot changes reorder
nullable schema alternatives after the server's Utoipa update; they do not alter
wire behavior. Rust 1.88 and the client feature sets are unchanged.

Event sink CRUD and import models preserve delivery policy, subscription filters
include task kinds, and delivery responses preserve purpose and deferral details.
Delivery health accepts an absent or null collection ID for system subscriptions.
The seven new system-subscription CRUD and notification preview/test operations
use the existing authenticated `raw()` extension point. Their routes and
limitations are recorded in [known gaps](../openapi/known-gaps.md#v0017-notifications).

This is a breaking Rust release: handle `None` in
`EventSubscriptionDeliveryHealth.collection_id`, add `delivery_policy: None` to
exhaustive sink request/import literals and `task_kinds: None` to exhaustive
subscription filter literals. Default-based construction remains available for
sink requests and filters; use `..` in exhaustive destructuring patterns.

The server emits backup format 7 and still accepts format 6 with legacy
notification defaults. The client recognizes both formats and rejects older or
unknown formats through `has_supported_version()`. Existing format-6 schema
sections and format-7 notification data remain intact in the generic backup
section maps. See the [backup guide](backups-and-computed-fields.md).

Upgrading from v0.0.16 requires a maintenance window. Stop all writers, including
API, worker, and restore-executor processes; take a PostgreSQL snapshot; then
apply the webhook-notification migration and deploy matching v0.0.17 binaries.
Binary-only rollback is unsupported. Recovery requires that snapshot with the
matching v0.0.16 binaries and loses writes made after the snapshot. Older servers
cannot restore format 7. Optional Treetop backends also require protocol 0.1 and
updated policy bundles. See the
[server release notes](https://github.com/hubuum/hubuum/releases/tag/v0.0.17).

The pinned multi-platform index is
`sha256:cc0518167816bfddb38853b8b7217c4a347511318d51e1abca93ca418f31b302`.
Its Linux amd64 manifest is
`sha256:a7082cb13a94d2c0f8934ade79f2117e39b66c1725b4ee9696e49c2895bcb672`.
The image's version and source labels identify v0.0.17 and tag commit
`4a03d56b27f35af62175a80d09d36d0d41c4a663`.

The canonical combined command passed on 2026-10-05 against that Linux amd64
image with `HUBUUM_INTEGRATION_EXPECT_CREDENTIAL_APPROVALS=1`: all 93 library
integration tests, 33 ordinary consumer tests, and all four async/blocking
restore/recovery variants with history included and omitted. The consumer tests
covered all seven new notification routes in both modes, nullable system health,
delivery-policy round trips and clearing, task-kind filter serialization,
rendered previews, and real test-delivery decoding. Format-7 backups staged and
restored successfully; recovery retained resource and schema revisions and
validated subsequent backups.

All workspace tests, feature combinations, Rust 1.88, lint, documentation,
generator, pinned contract, and dependency audit/policy checks passed. Dependency
resolution is current under Rust 1.88 and upstream constraints; `crypto-common`
0.1.7 still pins `generic-array` to 0.14.7. The normal public API check accepts
the 0.13.0 version; a stricter comparison confirms the documented added-field
breaks requiring this pre-1.0 major bump. All GitHub Action pins and the
PostgreSQL 18 fixture digest were verified current.

## v0.0.16 target

Clients 0.11.2 and 0.12.0 target server v0.0.16. The pinned contract grows from 218 to
220 operations and from 315 to 330 schemas. Both added approval routes already
have typed async and blocking APIs. Client 0.12.0 reconciles 79
wire-model mappings, including retained task details. Feature availability,
Rust 1.88, and backup format 6 are unchanged.

Credential mutations require fresh, operation-bound password approval. Before
upgrading the running server, update applications to use the
[approval workflow](credential-approvals.md). Existing mutation methods
retain their original behavior and return `reauthentication_required` when the
server enforces approvals; they do not prompt or automatically retry.

Client 0.12.0 exposes every task-discovery filter and retained detail projection
through the async and blocking typed APIs, including cursor pagination and local
query validation. Client 0.11.2 required `raw()` for those additions. The new
optional fields break exhaustive Rust struct literals and destructuring; see the
[task discovery migration guide](task-discovery.md#migration-from-011).

Keep a verified v0.0.15 backup, quiesce protected mutations, drain workers, and
apply `2026-09-18-000001_task_discovery` and
`2026-09-19-000001_credential_approvals` with `hubuum-admin --migrate`. Deploy
matching API, worker, administrator, and separately supervised restore-executor
binaries before resuming operations. Older format-6 backups without discovery
metadata remain accepted. See the
[server release notes](https://github.com/hubuum/hubuum/releases/tag/v0.0.16).

The immutable multi-platform release image is
`ghcr.io/hubuum/hubuum-server@sha256:37b3299edd845a0c2aa7772d7d68565233ac8c1802bc44be3fb4bbc6dfa8778e`.
Its Linux amd64 manifest is
`sha256:2f1e59519c3e5fb0a849ee6db8f3f3981b76145cac2f9ffb6f463a8927d4f7d2`,
and its source label matches the v0.0.16 tag commit
`8f4194ffe25d172d579b676f109efbdc71d9aab7`.

The canonical combined command passed on 2026-09-22 with
`HUBUUM_INTEGRATION_EXPECT_CREDENTIAL_APPROVALS=1`: all 93 library integration
tests, every downstream consumer suite, and all four async/blocking full
restore/recovery variants. The downstream discovery scenarios verified resource
and output filters, comma-separated statuses, retained export metadata, and
decoding of newer responses through the unchanged typed task models.

## v0.0.13 target

The 0.10.0 release targets server v0.0.13, which fixes the restore drain-state
race and JSON-null insertion failure found during v0.0.12 verification. Its
204-operation OpenAPI contract is unchanged from v0.0.12 apart from the server
version. Backup format 5 is unchanged.

Install matching server, administrator, and template-worker binaries, including
any separately deployed `hubuum-admin --restore-executor`. See the
[server release notes](https://github.com/hubuum/hubuum/releases/tag/v0.0.13)
and the [backup and restore guide](backups-and-computed-fields.md) for
migration and recovery steps.

The canonical combined integration command passed on 2026-09-09 against the
released immutable image above (Linux amd64). All 89 library and 24 ordinary
consumer tests passed, followed by blocking and async full restore completion
and recovery after each restore. Both modes reached `Succeeded`, rejected the
pre-restore bearer token, and recovered the deleted object after administrator
password reset and a fresh login.

The published image identifies source revision
`8ecefbf3e3147714014221598d9873ba92e0fdce`, matching the v0.0.13 release tag.
The manifest pins the multi-platform image index; this live run verifies its
Linux amd64 image.

## v0.0.14 target

The 0.10.1 patch release targets server v0.0.14. Its 204-operation OpenAPI
contract is unchanged from v0.0.13 apart from the server version. Public client
APIs, features, the Rust 1.88 MSRV, and backup format 5 are unchanged.

The server fixes backup and restore consistency, including preserving revisions
and establishing current temporal snapshots after history-free restores so later
backups remain restorable. Install matching server, administrator, and
template-worker binaries, including any separately deployed
`hubuum-admin --restore-executor`. Existing history-free format 5 artifacts can
be restored directly with the fixed executor. No database migration is added;
the server's certified upgrade and application rollback path is v0.0.13 to
v0.0.14. See the
[server release notes](https://github.com/hubuum/hubuum/releases/tag/v0.0.14)
and the [backup and restore guide](backups-and-computed-fields.md).

The canonical combined integration command passed on 2026-09-10 against the
released immutable image above (Linux amd64). All 89 library and 24 ordinary
consumer tests passed, followed by all four combinations of blocking/async full
restore and history included/omitted. Every restore reached `Succeeded`, rejected
the pre-restore bearer token, and recovered the deleted object with its original
revision after administrator password reset and a fresh login. Recovery also
created and successfully staged default backups both before and after another
mutation, covering the history-free restore fix.

The published image identifies source revision
`0b0aa17f278496a32cc018cfcac56f34a408ccd6`, matching the v0.0.14 release tag.
The manifest pins the multi-platform image index; this live run verifies its
Linux amd64 image.

## v0.0.15 target

The 0.11.0 release targets server v0.0.15. The contract grows from
204 to 218 operations and from 280 to 315 schemas. All 14 new operations have
typed async and blocking helpers, covering the class schema lifecycle, retained
HTML repair reports, and task cancellation. Feature availability and Rust 1.88
remain unchanged.

`ImportClassInput` gains `schema_activation`; add `schema_activation: None` to
existing struct literals or provide an explicit activation request. Changing
schema policy on a nonempty class now requires staging, impact analysis, and
activation instead of direct PATCH or legacy import overwrite. Imports must
provide the exact staged policy. See the [schema guide](schema-evolution.md).

Backup format 6 replaces format 5, adding schema revisions, state, evidence,
and history. Restore older artifacts using their matching older server before
migrating and creating new format 6 backups; no artifact converter is provided.
Drain old workers, apply the release's migrations, then deploy matching API,
worker, administrator, and restore-executor binaries. Existing enforced objects
start pending and need revalidation. See the
[backup guide](backups-and-computed-fields.md) and
[server release notes](https://github.com/hubuum/hubuum/releases/tag/v0.0.15).

The server also tightens schema validation and resource budgets, changes string
cursor ordering to byte ordering on locale-collated databases, and requires the
`CancelTask` external authorization action. Restart in-progress string-sorted
pagination, review stored schema admission, and deploy consistent schema, task,
and backup limits across processes. Report assembly can return HTTP 413, and
external-authorization traversal is bounded at 10,000 candidates.

All direct dependencies already use constraints that select the latest
compatible releases. The lockfile refresh updates twelve packages, including
Rustls 0.23.45 for RUSTSEC-2026-0285. `generic-array` remains at 0.14.7 because
the current `crypto-common` 0.1.7 dependency requires that exact version.

The pinned multi-platform image identifies source revision
`4bb889c66a5e2a1dfc86d1b6beac7495912fd02e`, matching the annotated v0.0.15 tag.

The canonical combined integration command passed on 2026-09-16 against this
image's Linux amd64 build. All 91 library and 26 ordinary consumer tests passed,
including both modes of the schema lifecycle, diagnostic HTML, import activation,
and task cancellation. All four combinations of blocking/async full restore and
history included/omitted reached `Succeeded` and invalidated the old bearer token.
Recovery after each restore preserved the object's resource revision, the active
schema revision, and validation evidence. Subsequent backups before and after a
mutation also passed restore staging validation.

## Collection integration APIs

Client `0.14.0` introduced these APIs as optional extensions after `v0.0.17`.
Client `0.14.1` includes them in its declared released-server `v0.0.18` contract.
Older servers return their unsupported-route response; these methods do not fall
back to global administrator discovery.

Use `client.collection(id).event_sinks()` to discover permitted destinations and
create a webhook with `NewEventSink.config` containing `destination_url`. The same
resource supports reads, edits, deletion, cursor pagination and conditional writes.
Use `client.event_subscriptions(id)` to select events. Writes require both
`ManageEventSubscription` and `ReadAudit` on the collection.

Administrators can use `event_sink_collections`, `grant_event_sink` and
`revoke_event_sink` for global sinks. Collection-owned sinks cannot be shared.
URLs in collection discovery are write-only, and credentials cannot be redirected
by subscription routing. Provision a fixed destination for credential-bearing
webhooks before using the newer server. Grants do not inherit to child collections.

Client 0.14.1 recognized backup formats 6, 7, and 8. Its `CURRENT_BACKUP_VERSION`
was 8, matching its pinned v0.0.18 server. Server v0.0.17 emits format 7 and cannot
restore format 8. The server validates restore support.
