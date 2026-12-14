//! Wave 2D-2 regressions: interpolation, merge, include, selection, plans,
//! runtime fidelity, redaction, and the request fields built from a document.
//!
//! Every test names the failure it locks down. The merge, include, and port
//! expectations follow `docker compose`'s own rules rather than a local reading
//! of them; where a rule was measured, the test says so.

#![allow(missing_docs)]

use std::collections::{BTreeMap, BTreeSet};

use neotales_docker_compose::{
    ComposeConfigRenderer, ComposeFileReadError, ComposeFileResolver, ComposePlanOperationKind,
    ComposePlanOptions, ComposePlanPolicy, ComposePlanner, ComposeProject, ComposeProjectOptions,
    ComposeResolvedFile, ComposeRuntime, InterpolationPolicy, InterpolationValues, MergePolicy,
    container_operation_id,
};

fn project(source: &str) -> ComposeProject {
    ComposeProject::parse_yaml(
        source,
        "compose.yaml",
        &InterpolationValues::new(),
        ComposeProjectOptions::default(),
    )
    .expect("project parses")
}

fn project_with(source: &str, values: &[(&str, &str)]) -> ComposeProject {
    ComposeProject::parse_yaml(
        source,
        "compose.yaml",
        &InterpolationValues::from_pairs(values.iter().copied()),
        ComposeProjectOptions::default(),
    )
    .expect("project parses")
}

fn merged(sources: &[(&str, &str)], merge: MergePolicy) -> ComposeProject {
    ComposeProject::parse_sources(
        sources,
        &InterpolationValues::new(),
        ComposeProjectOptions::default()
            .with_merge(merge)
            .with_interpolation(InterpolationPolicy::explicit_values()),
    )
    .expect("layered sources load")
}

fn bind(source: &str) -> Result<ComposeRuntime, neotales_docker_compose::ComposeError> {
    let project = project(source);
    let plan = ComposePlanner::create(
        &project,
        ComposePlanOptions::default()
            .with_policy(ComposePlanPolicy::permissive())
            .with_default_network(true),
    )?;
    ComposeRuntime::bind(&project, &plan)
}

// ---------------------------------------------------------------------------
// Interpolation
// ---------------------------------------------------------------------------

/// `${VAR:-${FALLBACK}}` is one expression with a nested one, not a Go template
/// that happens to contain `}}`.
#[test]
fn a_nested_default_is_interpolated() {
    let project = project_with(
        "services:\n  app:\n    image: alpine\n    environment:\n      A: '${OUTER:-${INNER}}'\n      B: '${OUTER:-plain}'\n",
        &[("INNER", "inner"), ("OUTER", "outer")],
    );
    let app = project.service("app").expect("app");
    assert_eq!(app.environment.get("A").map(String::as_str), Some("outer"));
    assert_eq!(app.environment.get("B").map(String::as_str), Some("outer"));

    // The fallback branch is the nested one.
    let project = project_with(
        "services:\n  app:\n    image: alpine\n    environment:\n      A: '${OUTER:-${INNER}}'\n",
        &[("INNER", "inner")],
    );
    assert_eq!(
        project
            .service("app")
            .unwrap()
            .environment
            .get("A")
            .map(String::as_str),
        Some("inner")
    );
}

/// A value is expanded exactly once. A value that itself contains `${...}` is
/// data, not another expression.
#[test]
fn a_value_is_expanded_exactly_once() {
    let project = project_with(
        "services:\n  app:\n    image: alpine\n    environment:\n      MAPPING: '${LITERAL}'\n      SEQUENCE: '${LITERAL}-x'\n",
        &[("LITERAL", "${EXPANDED}"), ("EXPANDED", "boom")],
    );
    let app = project.service("app").expect("app");
    assert_eq!(
        app.environment.get("MAPPING").map(String::as_str),
        Some("${EXPANDED}")
    );
    assert_eq!(
        app.environment.get("SEQUENCE").map(String::as_str),
        Some("${EXPANDED}-x")
    );
}

/// A sequence environment entry is split before interpolation, so `KEY=${V}`
/// expands the key and the value once each.
#[test]
fn a_sequence_environment_entry_is_interpolated_once() {
    let project = project_with(
        "services:\n  app:\n    image: alpine\n    environment:\n      - 'KEY=${LITERAL}'\n      - 'EMPTY='\n",
        &[("LITERAL", "${EXPANDED}"), ("EXPANDED", "boom")],
    );
    let app = project.service("app").expect("app");
    assert_eq!(
        app.environment.get("KEY").map(String::as_str),
        Some("${EXPANDED}")
    );
    assert_eq!(app.environment.get("EMPTY").map(String::as_str), Some(""));
}

/// The caller's interpolation policy reaches fields outside the obvious string
/// ones; a sysctl value is caller text too.
#[test]
fn interpolation_reaches_mapping_values() {
    let project = project_with(
        "services:\n  app:\n    image: alpine\n    sysctls:\n      net.core.somaxconn: '${BACKLOG}'\n",
        &[("BACKLOG", "1024")],
    );
    assert_eq!(
        project
            .service("app")
            .unwrap()
            .sysctls
            .get("net.core.somaxconn")
            .map(String::as_str),
        Some("1024")
    );
}

// ---------------------------------------------------------------------------
// Merge
// ---------------------------------------------------------------------------

const BASE: &str = "name: explicit-name\nservices:\n  app:\n    image: alpine\n    command: [one]\n    entrypoint: [/bin/base]\n    ports: ['8080:80']\n    volumes: ['data:/data']\n    depends_on: [db]\n  db:\n    image: postgres:16\nvolumes:\n  data: {}\n";

/// Compose replaces `command`/`entrypoint`; it does not append a second argv.
#[test]
fn commands_replace_instead_of_concatenating() {
    let project = merged(
        &[
            (BASE, "base.yaml"),
            (
                "services:\n  app:\n    command: [two]\n    entrypoint: [/bin/over]\n",
                "override.yaml",
            ),
        ],
        MergePolicy::MergeServices,
    );
    let app = project.service("app").expect("app");
    assert_eq!(app.command, ["two"]);
    assert_eq!(app.entrypoint, ["/bin/over"]);
}

/// A mount is unique by its container target; a later file replaces the earlier
/// mount there instead of asking for two.
#[test]
fn mounts_merge_by_target_and_ports_by_publication() {
    let project = merged(
        &[
            (BASE, "base.yaml"),
            (
                "services:\n  app:\n    ports: ['8080:80', '9090:90']\n    volumes: ['other:/data:ro']\nvolumes:\n  other: {}\n",
                "override.yaml",
            ),
        ],
        MergePolicy::MergeServices,
    );
    let app = project.service("app").expect("app");
    assert_eq!(app.volumes.len(), 1, "{:?}", app.volumes);
    assert_eq!(app.volumes[0].source.as_deref(), Some("other"));
    assert!(app.volumes[0].read_only);
    assert_eq!(app.ports.len(), 2);
    assert!(app.ports.iter().any(|port| port.target == 80));
    assert!(app.ports.iter().any(|port| port.target == 90));
}

/// A service repeated across files merges its dependency edge once.
#[test]
fn dependencies_merge_by_service() {
    let project = merged(
        &[
            (BASE, "base.yaml"),
            ("services:\n  app:\n    depends_on: [db]\n", "override.yaml"),
        ],
        MergePolicy::MergeServices,
    );
    let app = project.service("app").expect("app");
    assert_eq!(app.depends_on.len(), 1);
    assert_eq!(app.depends_on[0].service, "db");
}

/// An override that names no project must not rename the base's explicit
/// `name:` with the fallback derived from its own path.
#[test]
fn an_unnamed_override_does_not_clobber_an_explicit_name() {
    let project = ComposeProject::parse_sources(
        &[
            (BASE, "/project/base.yaml"),
            (
                "services:\n  app:\n    image: alpine:3.21\n",
                "/override/extra.yaml",
            ),
        ],
        &InterpolationValues::new(),
        ComposeProjectOptions::default().with_merge(MergePolicy::MergeServices),
    )
    .expect("layered");
    assert_eq!(project.name, "explicit-name");
}

/// A `required: false` dependency may name a service the project does not have;
/// a required one may not.
#[test]
fn optional_dependency_may_be_absent_and_required_one_may_not() {
    let project = project(
        "services:\n  app:\n    image: alpine\n    depends_on:\n      optional:\n        condition: service_started\n        required: false\n",
    );
    assert_eq!(project.services.len(), 1);

    let error = ComposeProject::parse_yaml(
        "services:\n  app:\n    image: alpine\n    depends_on: [missing]\n",
        "compose.yaml",
        &InterpolationValues::new(),
        ComposeProjectOptions::default(),
    )
    .expect_err("a required dependency must exist");
    assert_eq!(error.code(), "compose_unknown_dependency");
}

// ---------------------------------------------------------------------------
// Include and selection
// ---------------------------------------------------------------------------

struct Files(BTreeMap<String, String>);

impl ComposeFileResolver for Files {
    fn read(
        &self,
        _declaring: &str,
        reference: &str,
    ) -> Result<ComposeResolvedFile, ComposeFileReadError> {
        self.0
            .get(reference)
            .map(|contents| ComposeResolvedFile::new(reference, contents.clone()))
            .ok_or(ComposeFileReadError::NotFound)
    }

    fn glob(
        &self,
        _declaring: &str,
        _pattern: &str,
        _max_matches: usize,
    ) -> Result<Vec<ComposeResolvedFile>, ComposeFileReadError> {
        Err(ComposeFileReadError::Refused)
    }
}

/// Two files in one `path:` list that define the same network differently are a
/// conflict, not a first-wins coincidence.
#[test]
fn a_long_include_path_list_diagnoses_conflicting_resources() {
    let files = Files(BTreeMap::from([
        (
            "a.yaml".to_owned(),
            "networks:\n  n:\n    driver: bridge\n".to_owned(),
        ),
        (
            "b.yaml".to_owned(),
            "networks:\n  n:\n    driver: overlay\n".to_owned(),
        ),
    ]));
    let error = ComposeProject::parse_sources_with_resolver(
        &[("include: {path: [a.yaml, b.yaml]}\n", "/p/compose.yaml")],
        &InterpolationValues::new(),
        ComposeProjectOptions::default(),
        &files,
    )
    .expect_err("conflicting definitions");
    assert_eq!(error.code(), "compose_include_conflict");
    assert!(error.message().contains('n'), "{error}");
}

/// An explicit service selection keeps the requested services and their
/// required dependencies and drops the rest.
#[test]
fn an_explicit_selection_narrows_the_project_with_its_dependencies() {
    let project = ComposeProject::parse_yaml(
        "services:\n  db:\n    image: postgres:16\n  app:\n    image: alpine\n    depends_on: [db]\n  other:\n    image: busybox\n",
        "compose.yaml",
        &InterpolationValues::new(),
        ComposeProjectOptions::default().with_services(["app"]),
    )
    .expect("selected");
    assert_eq!(
        project.services.keys().cloned().collect::<BTreeSet<_>>(),
        BTreeSet::from(["app".to_owned(), "db".to_owned()])
    );
    assert_eq!(project.dependency_order, ["db", "app"]);
}

// ---------------------------------------------------------------------------
// Plans, operation identity, and redaction
// ---------------------------------------------------------------------------

/// Two services pulling one image produce one pull operation, and a fixed
/// container name with several replicas is refused before it becomes a plan.
#[test]
fn plan_operations_are_strictly_unique() {
    let shared = project(
        "services:\n  a:\n    image: alpine\n  b:\n    image: alpine\n    depends_on: [a]\n",
    );
    let plan = ComposePlanner::create(
        &shared,
        ComposePlanOptions::default()
            .with_policy(ComposePlanPolicy::permissive())
            // The strict default asks for no pull operations; this test is about
            // deduplicating the ones a daemon-facing plan does ask for.
            .with_pull_images(true),
    )
    .expect("plan");
    let pulls = plan
        .operations
        .iter()
        .filter(|operation| operation.kind == ComposePlanOperationKind::PullImage)
        .count();
    assert_eq!(pulls, 1);
    let mut ids = BTreeSet::new();
    for operation in &plan.operations {
        assert!(ids.insert(operation.id.clone()), "{}", operation.id);
    }

    let named =
        project("services:\n  a:\n    image: alpine\n    container_name: fixed\n    scale: 2\n");
    let error = ComposePlanner::create(
        &named,
        ComposePlanOptions::default().with_policy(ComposePlanPolicy::permissive()),
    )
    .expect_err("fixed name with two replicas");
    assert_eq!(error.code(), "compose_container_name_replicas_conflict");
}

/// The plan redacts by role — every environment value, user label, and bind
/// source — while the runtime binding keeps the concrete values.
#[test]
fn a_plan_is_redacted_by_role_and_the_binding_is_not() {
    let source = "name: demo\nservices:\n  app:\n    image: alpine\n    environment:\n      PLAIN: hunter2\n    labels:\n      tier: secrets\n    volumes: ['./src:/src']\n";
    let project = project(source);
    let plan = ComposePlanner::create(
        &project,
        ComposePlanOptions::default()
            .with_policy(ComposePlanPolicy::permissive())
            .with_default_network(true),
    )
    .expect("plan");
    assert!(
        !plan.config_json.contains("hunter2"),
        "{}",
        plan.config_json
    );
    assert!(plan.config_json.contains("<redacted>"));
    // A bind source is caller infrastructure, redacted in the plan.
    assert!(
        plan.config_json.contains("\"source\": \"<redacted>\""),
        "{}",
        plan.config_json
    );
    assert!(
        !plan.config_json.contains("\"./src\""),
        "{}",
        plan.config_json
    );
    assert_eq!(
        plan.configuration_digest,
        neotales_docker_compose::ComposeConfigRenderer::digest(&project)
    );

    let runtime = ComposeRuntime::bind(&project, &plan).expect("binding");
    let container = runtime
        .container(&container_operation_id("demo-app-1"))
        .expect("app");
    assert!(container.environment.contains(&"PLAIN=hunter2".to_owned()));
    assert_eq!(container.binds, ["./src:/src"]);
    assert_eq!(
        container.labels.get("tier").map(String::as_str),
        Some("secrets")
    );
}

/// The YAML `config` printer stays a Docker-parity view; the JSON projection is
/// the redacted one.
#[test]
fn the_two_config_projections_have_different_redaction_contracts() {
    let project = project(
        "name: demo\nservices:\n  app:\n    image: alpine\n    environment:\n      A: value\n",
    );
    let yaml = ComposeConfigRenderer::render_yaml(&project);
    assert!(yaml.contains("A: value"), "{yaml}");
    let json = ComposeConfigRenderer::render(&project);
    assert!(json.contains("\"A\": \"<redacted>\""), "{json}");
    assert!(!json.contains("\"value\""), "{json}");
}

// ---------------------------------------------------------------------------
// Runtime fidelity
// ---------------------------------------------------------------------------

/// A target-only `ports:` entry is an ephemeral publication, not an `expose:`.
#[test]
fn ports_with_no_host_port_publish_dynamically_and_ipv6_parses() {
    let runtime = bind(
        "name: demo\nservices:\n  app:\n    image: alpine\n    ports:\n      - '[::1]:8080:80'\n      - '90'\n    expose: ['70']\n",
    )
    .expect("binding");
    let container = runtime
        .container(&container_operation_id("demo-app-1"))
        .expect("app");
    assert_eq!(container.expose, ["70"]);
    assert_eq!(
        container.exposed_ports(),
        ["80/tcp".to_owned(), "90/tcp".to_owned()]
    );
    let publications = container.published_ports();
    assert_eq!(publications.len(), 2);
    assert_eq!(publications[0].0.container_port, "80/tcp");
    assert_eq!(publications[0].1.host_ip.as_deref(), Some("::1"));
    assert_eq!(publications[0].1.host_port, Some(8080));
    assert_eq!(publications[1].1.host_port, None);
}

/// The model tells "no `command`" from "`command: null`" and "`command: ''`",
/// and a quoted empty argument stays an argv entry.
#[test]
fn command_and_entrypoint_distinguish_absent_cleared_and_quoted_empty() {
    let absent = bind("name: demo\nservices:\n  app:\n    image: alpine\n").expect("binding");
    let container = absent
        .container(&container_operation_id("demo-app-1"))
        .expect("app");
    assert!(!container.command_declared);
    assert!(!container.entrypoint_declared);

    let cleared = bind("name: demo\nservices:\n  app:\n    image: alpine\n    command: null\n")
        .expect("bind");
    let container = cleared
        .container(&container_operation_id("demo-app-1"))
        .expect("app");
    // `command: null` resets to the image's default, so no command is sent.
    assert!(!container.command_declared);
    assert_eq!(container.command, Vec::<String>::new());

    let emptied =
        bind("name: demo\nservices:\n  app:\n    image: alpine\n    command: []\n").expect("bind");
    let container = emptied
        .container(&container_operation_id("demo-app-1"))
        .expect("app");
    // `command: []` is an explicit empty argv and must be sent.
    assert!(container.command_declared);
    assert_eq!(container.command, Vec::<String>::new());

    let quoted =
        bind("name: demo\nservices:\n  app:\n    image: alpine\n    command: 'sh -c \"\"'\n")
            .expect("bind");
    let container = quoted
        .container(&container_operation_id("demo-app-1"))
        .expect("app");
    assert_eq!(container.command, ["sh", "-c", ""]);
}

/// Mount options survive into the request where the request can carry them, and
/// an option it cannot carry is refused by name instead of dropped.
#[test]
fn mount_options_are_preserved_or_refused() {
    let runtime = bind(
        "name: demo\nservices:\n  app:\n    image: alpine\n    volumes:\n      - type: bind\n        source: /src\n        target: /dst\n        read_only: true\n        bind:\n          propagation: rshared\n          selinux: Z\n      - type: tmpfs\n        target: /scratch\n        tmpfs:\n          size: 64m\n          mode: 0440\n    tmpfs:\n      - /plain\n",
    )
    .expect("binding");
    let container = runtime
        .container(&container_operation_id("demo-app-1"))
        .expect("app");
    assert_eq!(container.binds, ["/src:/dst:ro,Z,rshared"]);
    assert_eq!(
        container.tmpfs.get("/scratch").map(String::as_str),
        // A tmpfs `mode=` is octal on both sides: `0440` parses to 288 and is
        // emitted as `440`, which the kernel reads back as `0440`.
        Some("size=67108864,mode=440")
    );
    assert_eq!(container.tmpfs.get("/plain").map(String::as_str), Some(""));

    let error = bind(
        "name: demo\nservices:\n  app:\n    image: alpine\n    volumes:\n      - type: volume\n        source: data\n        target: /data\n        volume:\n          subpath: inner\nvolumes:\n  data: {}\n",
    )
    .expect_err("subpath is unrepresentable");
    assert_eq!(error.code(), "compose_mount_option_unsupported");

    let error = bind(
        "name: demo\nservices:\n  app:\n    image: alpine\n    volumes:\n      - type: volume\n        target: /anon\n        read_only: true\n",
    )
    .expect_err("read-only anonymous volume is unrepresentable");
    assert_eq!(error.code(), "compose_mount_option_unsupported");
}

// ---------------------------------------------------------------------------
// SEC-B12: delimiters in request fields
// ---------------------------------------------------------------------------

/// A secret/config target is one file name; a colon or a backslash is a
/// delimiter somewhere downstream, and is refused while the document text is
/// still available.
#[test]
fn secret_and_config_targets_reject_delimiters_and_control_characters() {
    let config = "services:\n  app:\n    image: alpine\n    configs:\n      - source: c\n        target: 'a:b'\nconfigs:\n  c: {file: x}\n";
    let error = ComposeProject::parse_yaml(
        config,
        "compose.yaml",
        &InterpolationValues::new(),
        ComposeProjectOptions::default(),
    )
    .expect_err("a colon in a config target");
    assert_eq!(error.code(), "compose_invalid_resource_target");

    let secret = "services:\n  app:\n    image: alpine\n    secrets:\n      - source: s\n        target: 'a\\b'\nsecrets:\n  s: {file: x}\n";
    let error = ComposeProject::parse_yaml(
        secret,
        "compose.yaml",
        &InterpolationValues::new(),
        ComposeProjectOptions::default(),
    )
    .expect_err("a backslash in a secret target");
    assert_eq!(error.code(), "compose_invalid_resource_target");
}

/// A bind source or target containing the `:` separator would name a different
/// mount, so binding refuses it.
#[test]
fn bind_entries_reject_the_field_separator() {
    let error = bind(
        "name: demo\nservices:\n  app:\n    image: alpine\n    volumes: ['C:\\\\data:/data']\n",
    )
    .expect_err("a backslash source");
    assert_eq!(error.code(), "compose_invalid_mount");
}

/// An unknown top-level field names its own path; the format string used to be
/// left unexpanded, so every such diagnostic said `$.{key}`.
#[test]
fn an_unknown_field_names_the_field_it_rejected() {
    let error = ComposeProject::parse_yaml(
        "services: {}\nmystery: true\n",
        "compose.yaml",
        &InterpolationValues::new(),
        ComposeProjectOptions::default(),
    )
    .expect_err("an unknown field");
    assert_eq!(error.code(), "compose_unknown_field");
    assert_eq!(error.path(), "$.mystery");
}
