# Compose runtime model

This page carries the detailed lifecycle, planner, executor, binding, digest, and redaction notes that the crate README does not repeat. The README is the front page; this is the model behind it.

## Capability matrix

The crate has four distinct stages, and a caller can stop at any of them. Each row is a capability boundary, not a pipeline the crate forces.

| Stage | Entry point | Reads | Produces | Does not do |
| --- | --- | --- | --- | --- |
| Parse | `ComposeProject::parse_yaml`, `parse_sources`, `parse_sources_with_resolver` | Caller-supplied source text, plus files the caller's `ComposeFileResolver` or `env_files` map supplies | Normalized `ComposeProject` (services, networks, volumes, configs, secrets, dependency order, declared profiles) | Open a path the document names, read the process environment, contact a daemon |
| Plan | `ComposePlanner::create`, `ComposeConfigRenderer` | A normalized project | Deterministic operations + redacted canonical configuration + SHA-256 digest | Execute anything, publish a secret |
| Bind | `ComposeRuntime::bind` | A project and its plan | Typed container/network/volume specs with unredacted values | Issue a request, read a secret's bytes |
| Execute | `ComposeExecutor::{apply,create,down}` | A plan and a caller's `ComposeOperationSink` | Operation results, structured failures, rollback outcomes | Know about Docker, a process, or a stream |

A single-source load and a merged load run the **same** pipeline: `parse_yaml` is `parse_sources` with one source, so `env_file`/`label_file` resolution, profile selection, service selection, and final validation happen identically in both.

## Loading, interpolation, merge, and include

- **Interpolation is Compose's own expression language.** `${NAME}`, `$NAME`, `$$`, and the `:-`, `-`, `:?`, `?`, `:+`, `+` operators. A nested default such as `${A:-${B}}` is one expression with a nested one; a `}}` inside a balanced `${...}` span is not Go-template syntax and is not rejected. Go-template delimiters outside such a span still are.
- **A value is expanded exactly once.** Interpolating a value never recursively expands the result, a sequence `environment` entry is split into key and value *before* interpolation, and a mapping key is data rather than a template. Expanding keys would let an injected value choose which variable a service reads.
- **The caller's interpolation policy is applied everywhere.** Scalar fields, mapping values (`sysctls`, `annotations`, `storage_opt`, deploy resources), health-check entries, command/entrypoint, device and mount sources, and build fields all use the same `InterpolationPolicy`.
- **Merging follows Compose's rules.** `command` and `entrypoint` replace rather than concatenate. Ports merge by `(host_ip, target, published, protocol, mode)`, mounts by container target, configs/secrets by source, networks by name, and `depends_on` by service; a later winning entry keeps its own provenance so a path it declares is rebased against the file that wrote it. Environment and labels merge key by key. `extends` retains its existing field-wise inheritance.
- **An unnamed override cannot rename a project.** The name derived from a file's path is a fallback for Engine object naming; only an explicit `name:` in a later source replaces an earlier `name:`.
- **Dependency validation runs after the merge.** `depends_on` edges are validated on the merged project, a required edge to an undeclared service is an error, and a `required: false` edge to a service that is not part of the project contributes no edge.
- **A long-form `include.path` list is one included project.** Its files are merged with each other first, with the earlier path winning a shared service name, and merged into the parent once. Two files that define the same network, volume, config, or secret *differently* are reported as `compose_include_conflict` rather than silently resolved first-wins.
- **An explicit service selection narrows the project.** `ComposeProjectOptions::services` selects the named services plus their required dependencies, drops everything else, and narrows the networks/volumes/configs/secrets those services use. Naming a service selects it whatever its profile says.
- **Reads are bounded before they are copied.** A glob's match count and aggregate byte length are checked before any matching file is parsed, auxiliary `env_file`/`label_file` reads are snapshotted and charged like included documents, and an oversized dotenv source is refused before its contents are used.

## Planner, operation identity, and policy gates

`ComposePlanner` emits a canonical, SHA-256-addressed plan with explicit pull/build/resource/container/start/teardown operations, ownership labels, destructive markers, and redaction-safe intent.

- Every operation identifier in a plan is unique. Two services that share an image produce one `PullImage` operation.
- A fixed `container_name` with more than one replica is refused with `compose_container_name_replicas_conflict`: two creates cannot both ask for one name.
- The implicit `<project>_default` network is synthesized only when a service actually uses it and the document has not declared that key as an external network. A service with `network_mode:` never uses the project network, and a document that declares `default` owns it — the planner neither renames nor adopts an external resource.
- `ComposePlanPolicy` gates host paths, devices, privileged services, published ports, pulls, build contexts, and Docker socket mounts. It is `#[non_exhaustive]` and built with `with_*` methods, so a new gate is not a semver break.

## Configuration digest semantics

`ComposePlan::configuration_digest` is the SHA-256 of `ComposePlan::config_json`. That document is the **secret-safe** projection of the normalized project:

- Environment values, build arguments, user labels, and bind sources are `<redacted>` by field role.
- Key order is sorted explicitly by the renderer rather than inherited from `serde_json::Map`, so the digest is the same bytes whether or not another crate in the build graph enabled `serde_json`'s `preserve_order` feature.
- `ComposeRuntime::bind` verifies that the plan's digest describes the project it was given, so a plan from another project (or a stale one) cannot label created resources.

## Redaction contract

There are three views, and they intentionally differ:

| View | Environment values | User labels | Build args | Bind source |
| --- | --- | --- | --- | --- |
| `ComposeConfigRenderer::render_yaml`, `render_stack_yaml_with` | as written | as written | as written | as written |
| `ComposeConfigRenderer::render`, `ComposePlan::config_json` | `<redacted>` | `<redacted>` | `<redacted>` | `<redacted>` |
| `ComposeRuntime::bind` (`ComposeContainerSpec`) | concrete | concrete | concrete | concrete |

The YAML renderers are the `docker compose config` / `docker stack config` parity views; they exist to be diffed against the CLI. The JSON render is the secret-safe artifact and is what a digest is taken over. The binding is what a caller sends.

Redaction is by **field role**: every value of a field that can carry arbitrary caller text is replaced. It is not a key-name heuristic — the previous rule both missed names it did not know (`OTP_SEED`) and redacted names that were not secrets (`AUTHORITY_URL`).

`Debug` is metadata-only wherever a value could be a secret: `InterpolationValues`, `Environment`, `LoadedDotenv`, `ComposeResolvedFile`, `ComposeContainerSpec`, `ComposeProjectOptions`, and `ComposeExecutionError`. The execution error's `raw` text is never printed by `Debug` or `Display`; a caller that prints raw lower-layer text decides to do so. Errors themselves carry field paths and variable names, never interpolated values, and a document identity that would otherwise expose an interpolated path is replaced with a redaction marker in diagnostics.

## Executor, rollback, and failure reporting

`ComposeExecutor` is an operation-sink boundary rather than a second Docker client. It checks cooperative cancellation before each operation and rolls back only resources reported as created by the current invocation, in reverse order.

`ComposeExecutionOptions::default()` and `new()` are the same value, and both enable rollback: a derived `Default` used to leave rollback off, so a caller picking the obvious constructor silently got no rollback. A failure returns the **primary** error with the operations that had completed and each rollback attempt's outcome attached (`completed()`, `rollback_outcomes()`), so a partial application can be reconciled instead of guessed at.

## Applied runtime binding

`ComposeRuntime` is the inverse of the planner. A plan is redacted and serializable, so it is the right artifact to print and diff but not the right artifact to send. `ComposeRuntime::bind` produces the concrete typed values an Engine request needs — container image, argv, `NAME=value` environment, exposed ports and publications, bind and tmpfs mounts, network attachments with aliases, and unredacted labels — while staying free of any daemon client. A caller maps these specs onto its own Engine facade.

Binding is where unsupported input is rejected, so no request is issued for a service that cannot be created:

| Code | Rejected because |
| --- | --- |
| `compose_runtime_project_mismatch` | The plan and project describe different projects. |
| `compose_runtime_digest_mismatch` | The plan's digest does not describe the project. |
| `compose_undeclared_network` | A service attaches to a network the project does not declare. |
| `compose_undeclared_volume` | A service mounts a volume the project does not declare. |
| `compose_external_volume_not_attached` | The attached slice does not create or mount external volumes. |
| `compose_bind_mount_requires_source` | A `type: bind` mount has no source. |
| `compose_invalid_mount` | A mount source, target, or secret/config target contains `:`, `\`, or a control character, or a source is empty. |
| `compose_mount_option_unsupported` | A volume's `nocopy`/`subpath`, or a read-only anonymous volume, has no bind-string spelling. |
| `compose_runtime_unbound_operation` | A plan create operation has no request specification. |
| `compose_runtime_unplanned_network` | A container attaches to a network the plan does not create. |
| `compose_runtime_missing_image` | A service has no image. |

Request fidelity is explicit rather than approximate:

- **Mounts.** A bind carries `ro`, its `SELinux` label, and its propagation mode (`/src:/dst:ro,Z,rshared`). A tmpfs carries its declared `size=` and `mode=`. An option that the bind-string form cannot express is refused by name, not dropped.
- **Commands.** `ComposeContainerSpec::command_declared`/`entrypoint_declared` distinguish "the image's command" from an explicitly cleared one, and a quoted empty argument (`sh -c ""`) stays an argv entry.
- **Ports.** Every `ports:` entry asks for a host publication; one with no host port asks the daemon for an ephemeral one. `expose:` is a separate list and publishes nothing. Bracketed IPv6 hosts parse in both `[::1]:80` and `[::1]:8080:80` forms.
- **Networks.** A service's networks are attachments with aliases; the implicit default network is attached only to services that name no network and no `network_mode`.

Every spec carries the Compose ownership labels
(`com.docker.compose.project`, `com.docker.compose.version`,
`com.neotales.compose.config-digest`); containers add the service,
container-number, oneoff, depends-on, and network labels. The exported label
key constants are `COMPOSE_PROJECT_LABEL`, `COMPOSE_SERVICE_LABEL`,
`COMPOSE_VERSION_LABEL`, `COMPOSE_CONFIG_DIGEST_LABEL`,
`COMPOSE_CONTAINER_NUMBER_LABEL`, `COMPOSE_ONEOFF_LABEL`, `COMPOSE_ONEOFF_VALUE`,
`COMPOSE_NETWORK_LABEL`, `COMPOSE_DEPENDS_ON_LABEL`, and
`COMPOSE_DEFAULT_NETWORK_KEY`.

`ComposePlanOptions::default_network` makes the planner create the implicit
`<project>_default` network. The library default is `false`, so an explicitly
modeled project is planned exactly as written; a caller that executes containers
against a daemon enables it. Image pulls follow the same rule: the default
options request no pull operations and carry the strict policy, so a default plan
never asks for an operation its policy would refuse. `applied_create` and
`applied_up` are the daemon-facing opt-in — they set `default_network` together
with the matching start behavior, request the pull operations, and open the pull
gate.

`ComposeProject::select_services_with_dependencies` selects services together
with everything they require, in dependency order.
`ComposeProject::narrow` returns a project limited to those services and the
resources they reference, so an applied plan never creates an orphan. Narrowing
is a real change to the document: the rendered configuration and both the public
and concrete configuration digests are recomputed over the narrowed project, so a
narrowed plan's digest describes exactly the services and resources it will
create rather than the parent document.

`depends_on` conditions are normalized at parse time, and a condition outside
`service_started`, `service_healthy`, and `service_completed_successfully` is
rejected with `compose_invalid_dependency_condition`. The crate stays
daemon-free: it carries the condition on `ComposeDependency` and does not decide
when it is satisfied. A Compose adapter evaluates it by polling
`DockerClient::container_details` and gates the dependent container's create on
the result; see the Compose adapter's own documentation for the bounded-wait policy.

## YAML rendering

`plan_yaml` reproduces the Docker CLI's style, measured against `docker compose config` and `docker stack config`: Compose's key order, sequences indented under their key, and the same double/single/plain quoting split. The emitter also owns the parts a general YAML writer gets wrong for this input:

- a key that contains a line break is double-quoted, because a raw multi-line key is two mapping entries;
- a block scalar inside a sequence is indented past the dash that owns it;
- a no-break space is content rather than `_`;
- `.5` and `1.2e3` are recognized as YAML 1.2 numbers, so a string spelled that way is quoted.

Each of those has a round-trip test: the rendered document is read back by the crate's `saphyr-parser`-driven reader and compared to the value that was rendered.

The stack renderer keeps a `default` network the document actually declared (only a synthesized one is a Compose-spec artifact and is removed) and renders `deploy.rollback_config` alongside `deploy.update_config`.

## Bounded specification areas

Docker Compose 5.6.1 reference check: `docker compose config` rejects
`environment` and `file` directly in an item of `services.app.build.secrets`
as additional properties. A top-level `secrets.token.external: true` referenced
by `build.secrets: [token]` is accepted and renders as a `source: token` grant
and a top-level external secret with `name: token`. Secret source definitions
belong at the top level, not inside a build grant.
The same reference accepts build-grant `uid`, `gid`, and `mode` and preserves
them in the normalized output.

The project intentionally diagnoses rather than silently applies areas outside
this local slice:

- attaching external networks or external volumes;
- build execution, so a `build` declaration only ever becomes plan intent here.
  The declaration is normalized in full (`context`, `dockerfile`, `target`,
  `platform`, `no_cache`, `pull`, `args`, `labels`, `cache_from`), and any
  `BuildKit`-only field it declares is recorded by name in
  `ComposeBuild::buildkit` rather than dropped, so an executor can refuse it
  explicitly instead of quietly building something else;
- `include` forms outside the filesystem-backed subset above;
- Swarm `deploy`/task semantics;
- configs, secrets, and credential-spec materialization;
- classic image-build request bodies and `BuildKit` session/negotiation, which
  belong to the `neotales-docker` image facade rather than to this model;
- extensions with engine semantics and cross-project composition providers;
- the full runtime host configuration surface (capabilities, security options,
  namespace sharing, health/readiness polling, and lifecycle hooks).

The model supports `develop.watch` actions including `sync+exec`.
`ndocker compose watch` and `ndocker compose publish` are implemented by the
CLI; they are not daemon-free library lifecycle operations.

The small supported subset still has deterministic policy gates for host
paths, devices, privileged services, published ports, pulls, builds, and Docker
socket mounts. Callers must opt in to the corresponding gate before planning a
plan that contains that intent.
