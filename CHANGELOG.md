# Changelog

All notable changes to this workspace are recorded here. The five crates share
one version and are released from one `v*` tag.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and the project follows Semantic Versioning.

## [0.1.0] - 2026-12-13

The first published `0.1.0` release of all five crates:

- `neotales-docker-bake`
- `neotales-docker-buildkit`
- `neotales-docker-compose`
- `neotales-docker`
- `neotales-oci-distribution`

### Added

- **Engine:** opt-in Cargo features that keep the default client lean:
  `buildkit` (the `/session` h2c route and `neotales-docker-buildkit`),
  `context-archive` (bounded TAR/ZIP context import/export), `ssh` (native
  `ssh` on Unix and the managed `neotales-ssh` transport), and `tls` (HTTPS,
  CA verification, and client identity). The default feature set links none of
  those dependency trees.
- **Engine:** `SshForward::Socket` for explicit BuildKit SSH-agent forwarding.
  `SshForward::Key` is available when both `buildkit` and `ssh` are enabled on
  Unix; the key-backed provider has no non-Unix bridge.
- **Engine:** native `ssh` connect timeouts now reach the child process as
  `-o ConnectTimeout=<secs>` instead of being validated and discarded.
- **Engine:** BuildKit `Health/Check`, bounded HTTP/2 streams, and explicit
  cache credentials written into the cache specification. Ambient `ACTIONS_*`
  and `AWS_*` variables are never read into a cache request.
- **Compose:** safe YAML 1.2 parsing through `saphyr-parser`.
- **Bake:** bounded traversal and glob expansion.
- **OCI Distribution:** strict digest, reference, media-type negotiation, and
  authentication checks.
- **Workspace:** this changelog and real crates.io, docs.rs, and CI badges on
  the workspace and Engine READMEs.

### Changed

- **Engine:** `ContainerLogsOptions::default()` now selects both `stdout` and
  `stderr`, matching `SwarmLogOptions::default()` and Moby. A request that
  selects neither stream is still refused locally before dispatch.
- **Engine:** `SwarmLogOptions` is a distinct type. Its default selects both
  streams, and its `until` member is sent but ignored by the Swarm log handler;
  only `since` bounds the answer.
- **Engine:** `RawBodyError` is `#[non_exhaustive]`, so a future transport
  failure can be added without breaking an exhaustive caller match.
- **Engine:** the `tls` feature uses `rustls` with the `ring` provider. This is
  the provider the workspace already builds, and it avoids a second crypto
  backend in a consumer's graph.
- **Engine:** platform-scoped image deletion is omitted by this client, not
  absent from Docker. Moby's `DELETE /images/{name}` accepts an optional
  `platforms` parameter from API 1.50; `ImageRemoveOptions` carries only `force`
  and `noprune`, and the documentation now says so.
- **All crates:** upstream dependencies are at their `0.1.0` versions.

### Fixed

- **Compose:** interpolation, merge, include, runtime, and YAML-emitter
  correctness, including role-based redaction.
- **Engine:** TLS, context, key-permission, redaction, endpoint, plugin, log,
  stats, push, and stream correctness.
- **Engine/Swarm:** TTY Swarm logs, defaults, failure-text withholding, and
  secret zeroization.
- **Engine/SSH:** IPv6 endpoint parsing, path handling, and lock hygiene.
- **Bake:** bounded traversal and globs instead of unbounded walks.

### Migration from `0.0.0-alpha.4` to `0.1.0`

- **Dependencies:** upgrade all five crates together. They still share one
  version and the Engine still requires the exact `neotales-docker-buildkit`
  version from the same tag.
- **YAML:** Compose no longer uses `serde_yaml`. Parsing is YAML 1.2 through
  the safe `saphyr-parser` tree. A caller that depended on `serde_yaml`-specific
  behaviour or on the old tag-resolution rules should re-read the Compose
  compatibility notes.
- **Cargo features:** the Engine's `buildkit` and `context-archive` surfaces
  are opt-in. Enable `buildkit` before calling `build_image_buildkit` or using
  `SshForward`; enable `context-archive` before using `ContextArchiveStore` or
  `ContextStore::archive_store`. `ssh` and `tls` remain separate opt-ins.
- **Exhaustive matches:** `RawBodyError` is `#[non_exhaustive]`. Add a `_` arm
  to any exhaustive match.
- **Log options:** `ContainerLogsOptions::default()` now enables both streams.
  A caller that relied on the previous all-false default must set `stdout` and
  `stderr` explicitly. `SwarmLogOptions` is no longer the same type; migrate
  service and task log calls to `SwarmLogOptions`.
- **Compose policy:** `ComposePlanPolicy` defaults are the 0.1.0 values. A
  caller that relied on an alpha default should set the policy explicitly.
- **BuildKit:** the session now answers `Health/Check` and treats cache
  credentials as request data. Supply `token`/`url` for `gha` and
  `bucket`/`access_key_id` for `s3` in the cache specification; the crate does
  not inherit them from the environment.
- **OCI:** digests, references, media types, and authentication are validated
  strictly. A caller that relied on a permissive reference spelling or an
  implicit digest algorithm must normalize it before the call.

[0.1.0]: https://github.com/neotales/rs-docker/releases/tag/v0.1.0
