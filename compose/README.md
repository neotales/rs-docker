# neotales-docker-compose

Parse and resolve Compose documents, then plan and bind a local runtime without embedding a Docker daemon.

By [x0craft](https://github.com/x0craft).

[![Neotales](https://github.com/neotales/brand/raw/main/assets/logo.png)](https://github.com/neotales/rs-docker)

[![crates.io](https://img.shields.io/crates/v/neotales-docker-compose.svg)](https://crates.io/crates/neotales-docker-compose)
[![docs.rs](https://img.shields.io/docsrs/neotales-docker-compose)](https://docs.rs/neotales-docker-compose)
[![CI](https://github.com/neotales/rs-docker/actions/workflows/ci.yml/badge.svg?branch=dev)](https://github.com/neotales/rs-docker/actions/workflows/ci.yml)

## Install

```sh
cargo add neotales-docker-compose
```

Templates and values files are opt-in:

```sh
cargo add neotales-docker-compose --features templates
```

## What you can do

🧩 **Resolve a Compose document against values you supply.** `ComposeResolver` applies interpolation, includes, merge policy, and validation. It never reads the process environment.

```rust
use neotales_docker_compose::{
    ComposeDocument, ComposePolicy, ComposeResolver, InterpolationValues,
};

# fn main() -> Result<(), Box<dyn std::error::Error>> {
let document = ComposeDocument::parse_yaml(
    "services:\n  web:\n    image: ghcr.io/example/web:${TAG:-dev}\n    environment:\n      MODE: test\n",
    "compose.yaml",
)?;
let values = InterpolationValues::from_pairs([("TAG", "2026.11")]);
let resolved = ComposeResolver::resolve(&[document], &values, ComposePolicy::default())?;
assert!(resolved.to_json()?.contains("ghcr.io/example/web:2026.11"));
# Ok(())
# }
```

🔐 **Keep dotenv and the process environment separate.** `load_dotenv`, `load_dotenv_path`, and `load_dotenv_sources` parse only the source you name. `DotenvPolicy` chooses invalid-node handling, invalid-key handling, interpolation, and whether caller values or later assignments win. With the `templates` feature the same values feed a Go template, and its `.env` namespace is those values — never the host's.

```rust,no_run
use neotales_docker_compose::{DotenvOptions, load_dotenv_path};

let loaded = load_dotenv_path(".env", DotenvOptions::new())?;
let values = loaded.into_parts().1;
# Ok::<(), neotales_docker_compose::ComposeError>(())
```

🧭 **Plan the lifecycle, then bind concrete requests.** The planner emits deterministic create, start, and teardown operations with ownership labels. `ComposeRuntime::bind` produces image, argv, environment, ports, mounts, networks, and labels for a caller's Engine facade. The plan is redacted by field role; the binding is not.

```rust
use neotales_docker_compose::{
    ComposePlanOptions, ComposePlanner, ComposeProject, ComposeProjectOptions, ComposeRuntime,
    InterpolationValues,
};

# fn main() -> Result<(), Box<dyn std::error::Error>> {
let values = InterpolationValues::from_pairs([("TAG", "2026.11")]);
let project = ComposeProject::parse_yaml(
    "name: demo\nservices:\n  web:\n    image: ghcr.io/example/web:${TAG}\n",
    "compose.yaml",
    &values,
    ComposeProjectOptions::default(),
)?;
let plan = ComposePlanner::create(&project, ComposePlanOptions::applied_up())?;
let runtime = ComposeRuntime::bind(&project, &plan)?;
assert_eq!(runtime.project_name, "demo");
# Ok(())
# }
```

🧮 **Merge values files for templates.** With `templates`, `parse_values` decodes JSON or YAML into the structured map a template ranges over, and `merge_values` recurses into nested mappings instead of replacing them. Numbers, booleans, and nulls stay distinct from strings.

```rust
# fn main() -> Result<(), Box<dyn std::error::Error>> {
# #[cfg(feature = "templates")]
# {
use neotales_docker_compose::{merge_values, parse_values};
use neotales_sprig::Value;

let mut values = parse_values(
    "services:\n  api:\n    image: api:1\n    replicas: 3\n",
    "values.yaml",
)?;
merge_values(
    &mut values,
    parse_values("services:\n  api:\n    image: api:2\n", "override.yaml")?,
);
let services = values.get("services").expect("services");
let Value::Map(services) = services else { unreachable!() };
let Value::Map(api) = services.get("api").expect("api") else { unreachable!() };
assert_eq!(api.get("image"), Some(&Value::String("api:2".into())));
// JSON integers decode to an exact `Int` (or `Uint` above `i64::MAX`), never a
// float: `3` is `Value::Int(3)`, and a 64-bit id is not rounded.
assert_eq!(api.get("replicas"), Some(&Value::Int(3)));
# }
# Ok(())
# }
```

The sample is compiled and run by both documentation passes. `parse_values` and
`merge_values` only exist with the `templates` feature, so the body is gated on
it; with the feature off the doctest still compiles and runs, and the same code
is exercised again by `tests/readme_example.rs` with the feature on.

## Redaction contract

The two `config` projections in this crate are deliberately different, and the difference is the contract:

- `ComposeConfigRenderer::render_yaml` is the `docker compose config` parity view. It prints environment values and bind sources as written, because it exists to be diffed against the CLI.
- `ComposeConfigRenderer::render` (and therefore `ComposePlan::config_json` and the configuration digest) is the secret-safe projection. Environment values, build arguments, user labels, and bind sources are `<redacted>` **by field role** — every value of a field that can carry caller text — not by guessing from key names.
- `ComposeRuntime::bind` carries the concrete, unredacted values, because that is where they are actually used to build an Engine request.

`Debug` is metadata-only on the types that hold caller values (`InterpolationValues`, `Environment`, `LoadedDotenv`, `ComposeResolvedFile`, `ComposeProject`, `ComposeProjectService`, `ComposeBuild`, `ComposeMount`, the config and secret declaration types, `ComposeContainerSpec`, `ComposeProjectOptions`, `ComposeExecutionError`), so a log line cannot print a secret, and `ComposeExecutionError`'s `raw` text is reported only by the caller that chooses to print it.

## Limits

The default schema is bounded and strict. Unsupported fields are diagnosed rather than applied. The crate does not contact a Docker daemon, shell out to `docker compose`, or read ambient Docker configuration. External network and volume attachment, build execution, Swarm `deploy` semantics, config and secret materialization, and the full container host configuration surface are outside this slice; profiles and profile-based service selection are supported. The detailed planner, executor, binding, digest, and redaction model is in [`docs/compose-runtime.md`](https://github.com/neotales/rs-docker/blob/dev/compose/docs/compose-runtime.md).

## Licence

[MIT](https://github.com/neotales/rs-docker/blob/dev/compose/LICENSE.md)
