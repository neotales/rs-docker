//! Wave 6B regression tests for the pre-release blocker list.
//!
//! Every case here names the failure it locks down: a policy gate an ephemeral
//! port or a shared namespace slipped through, an interpolation or dotenv
//! expansion that materialized without a byte bound, an extension field that was
//! silently dropped, or a diagnostic that discarded its source identity.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use neotales_docker_compose::{
    ComposeDocument, ComposeFileReadError, ComposeFileResolver, ComposePolicy, ComposeProject,
    ComposeProjectOptions, ComposeResolvedFile, ComposeResolver, DotenvOptions, DotenvSource,
    EnvFilePolicy, IncludePolicy, InterpolationMode, InterpolationPolicy, InterpolationValues,
    MAX_DOTENV_BYTES, MAX_DOTENV_EXPANDED_BYTES, MAX_GLOB_MATCHES, MergePolicy, interpolate,
    load_dotenv_sources,
};

fn parse(source: &str) -> ComposeProject {
    ComposeProject::parse_yaml(
        source,
        "/p/compose.yaml",
        &InterpolationValues::new(),
        ComposeProjectOptions::default(),
    )
    .expect("project parses")
}

#[test]
fn a_deep_local_extends_chain_hits_the_depth_limit_before_descending() {
    let mut source = String::from("services:\n  s0:\n    image: alpine\n");
    for index in 1..=80 {
        let _ = writeln!(
            source,
            "  s{index}:\n    extends:\n      service: s{}",
            index - 1
        );
    }
    let error = ComposeProject::parse_yaml(
        &source,
        "/p/compose.yaml",
        &InterpolationValues::new(),
        ComposeProjectOptions::default(),
    )
    .expect_err("deep extends chain");
    assert_eq!(error.code(), "compose_load_limit");
    assert!(error.message().contains("deeper"));
}

#[test]
fn a_later_source_may_define_a_service_an_earlier_source_depends_on() {
    let project = ComposeProject::parse_sources(
        &[
            (
                "services:\n  app:\n    image: alpine\n    depends_on: [db]\n",
                "base.yaml",
            ),
            ("services:\n  side:\n    image: busybox\n", "override.yaml"),
            ("services:\n  db:\n    image: postgres:16\n", "later.yaml"),
        ],
        &InterpolationValues::new(),
        ComposeProjectOptions::default().with_merge(MergePolicy::MergeServices),
    )
    .expect("dependency is defined by a later source");
    assert_eq!(project.dependency_order, ["db", "side", "app"]);
}

#[test]
fn merged_configs_and_secrets_are_keyed_by_their_container_target() {
    let base = "services:\n  app:\n    image: alpine\n    configs:\n      - source: c1\n        target: /etc/app.conf\n    secrets:\n      - source: s1\n        target: /run/secrets/token\nconfigs:\n  c1: {file: c1.txt}\n  c2: {file: c2.txt}\nsecrets:\n  s1: {file: s1.txt}\n  s2: {file: s2.txt}\n";
    let over = "services:\n  app:\n    configs:\n      - source: c2\n        target: /etc/app.conf\n    secrets:\n      - source: s2\n        target: /run/secrets/token\n";
    let project = ComposeProject::parse_sources(
        &[(base, "base.yaml"), (over, "override.yaml")],
        &InterpolationValues::new(),
        ComposeProjectOptions::default().with_merge(MergePolicy::MergeServices),
    )
    .expect("merge");
    let app = &project.services["app"];
    assert_eq!(app.configs.len(), 1, "one file at one target");
    assert_eq!(app.configs[0].source, "c2", "the later declaration wins");
    assert_eq!(app.secrets.len(), 1, "one secret at one target");
    assert_eq!(app.secrets[0].source, "s2");
}

#[test]
fn extension_fields_survive_the_strict_document_model() {
    let document = ComposeDocument::parse_yaml(
        "x-top:\n  a: 1\nservices:\n  app:\n    image: alpine\n    x-service: [1, 2]\n",
        "compose.yaml",
    )
    .expect("extensions are allowed");
    assert_eq!(
        document.extensions["x-top"].as_json(),
        &serde_json::json!({"a": 1})
    );
    assert_eq!(
        document.services["app"].extensions["x-service"].as_json(),
        &serde_json::json!([1, 2])
    );
}

#[test]
fn a_scalar_parse_error_keeps_its_source_path() {
    let error = ComposeProject::parse_yaml(
        "services:\n  app:\n    image: alpine\n    tty: maybe\n",
        "/p/compose.yaml",
        &InterpolationValues::new(),
        ComposeProjectOptions::default(),
    )
    .expect_err("invalid boolean");
    assert_eq!(error.code(), "compose_invalid_boolean");
    assert_eq!(error.source_path(), Some("/p/compose.yaml"));
}

#[test]
fn resource_declarations_apply_the_callers_interpolation_policy() {
    // Compose expands the whole document before reading it, so a `${...}` in a
    // top-level network, volume, config, or secret is not a literal. These
    // fields used to be read raw while service fields were interpolated.
    let values = InterpolationValues::from_pairs([("PREFIX", "team"), ("FILE", "app.conf")]);
    let project = ComposeProject::parse_yaml(
        "networks:\n  private:\n    name: ${PREFIX}_net\n    driver: ${PREFIX}\n    labels:\n      owner: ${PREFIX}\nvolumes:\n  data: {}\nconfigs:\n  cfg:\n    file: ${FILE}\n    labels:\n      owner: ${PREFIX}\nsecrets:\n  token:\n    environment: ${PREFIX}_TOKEN\n",
        "/p/compose.yaml",
        &values,
        ComposeProjectOptions::default(),
    )
    .expect("resource fields interpolate");
    assert_eq!(project.networks["private"].name, "team_net");
    assert_eq!(project.networks["private"].driver.as_deref(), Some("team"));
    assert_eq!(project.networks["private"].labels["owner"], "team");
    assert_eq!(project.configs["cfg"].file.as_deref(), Some("app.conf"));
    assert_eq!(project.configs["cfg"].labels["owner"], "team");
    assert_eq!(
        project.secrets["token"].environment.as_deref(),
        Some("team_TOKEN")
    );
}

#[test]
fn resource_external_fields_apply_the_callers_interpolation_policy() {
    // `external` is caller text in every spelling: a template resolves to the
    // boolean it spells, and the legacy mapping form interpolates the Engine
    // name it declares. Reading the raw value handed `${EXTERNAL}` to the
    // boolean parser, so a caller-supplied `true` was refused, and a mapping
    // name kept its template.
    let values = InterpolationValues::from_pairs([
        ("EXTERNAL", "true"),
        ("NETWORK", "shared-net"),
        ("VOLUME", "team_data"),
    ]);
    let project = ComposeProject::parse_yaml(
        "networks:\n  outside:\n    external: ${EXTERNAL}\n  shared:\n    external:\n      name: ${NETWORK}\nvolumes:\n  data:\n    external:\n      name: ${VOLUME}\nconfigs:\n  cfg:\n    external: ${EXTERNAL}\nsecrets:\n  token:\n    external: ${EXTERNAL}\n",
        "/p/compose.yaml",
        &values,
        ComposeProjectOptions::default(),
    )
    .expect("external interpolates");
    assert!(project.networks["outside"].external);
    assert!(project.networks["shared"].external);
    assert_eq!(project.networks["shared"].name, "shared-net");
    assert!(project.volumes["data"].external);
    assert_eq!(project.volumes["data"].name, "team_data");
    assert!(project.configs["cfg"].external);
    assert!(project.secrets["token"].external);
}

#[test]
fn an_oversized_auxiliary_file_is_refused_before_it_is_copied() {
    // Every auxiliary read goes through the same size check, so `label_file`
    // cannot be copied unbounded while `env_file` is bounded.
    let oversized = "x".repeat(MAX_DOTENV_BYTES + 1);
    for field in ["env_file", "label_file"] {
        let options = ComposeProjectOptions::default()
            .with_env_file_policy(EnvFilePolicy::CallerSupplied)
            .with_env_files([("/p/app.data", oversized.as_str())]);
        let error = ComposeProject::parse_yaml(
            &format!("services:\n  app:\n    image: alpine\n    {field}: app.data\n"),
            "/p/compose.yaml",
            &InterpolationValues::new(),
            options,
        )
        .expect_err("oversized auxiliary file");
        assert_eq!(error.code(), "compose_dotenv_too_large", "{field}");
    }
}

#[test]
fn include_diagnostics_never_echo_an_interpolated_path() {
    // The include path is interpolated, so it is caller-derived text: a value
    // injected for interpolation chooses the key. The diagnostic therefore names
    // the declaration by position, never the resolved value — a secret that
    // reached the path must not reach a log line through an error.
    let values = InterpolationValues::from_pairs([("SECRET", "canary-include")]);
    let document = ComposeDocument::parse_yaml(
        "include:\n  - ${SECRET}.yaml\nservices:\n  app:\n    image: alpine\n",
        "compose.yaml",
    )
    .expect("document");
    let policy = ComposePolicy {
        include: IncludePolicy::CallerSupplied,
        ..ComposePolicy::default()
    };

    let error = ComposeResolver::resolve_with_includes(
        std::slice::from_ref(&document),
        &values,
        policy,
        &BTreeMap::new(),
    )
    .expect_err("missing include");
    assert_eq!(error.code(), "compose_include_missing");
    assert_eq!(error.path(), "$.include[0]");
    assert!(!format!("{error}").contains("canary-include"));

    let mut includes = BTreeMap::new();
    includes.insert("canary-include.yaml".to_owned(), document);
    let root = ComposeDocument::parse_yaml(
        "include:\n  - ${SECRET}.yaml\nservices:\n  app:\n    image: alpine\n",
        "compose.yaml",
    )
    .expect("document");
    let error = ComposeResolver::resolve_with_includes(&[root], &values, policy, &includes)
        .expect_err("include cycle");
    assert_eq!(error.code(), "compose_include_cycle");
    assert_eq!(error.path(), "$.include[0]");
    assert!(!format!("{error}").contains("canary-include"));
}

#[test]
fn a_debug_log_line_never_prints_a_concrete_value() {
    // One canary per scalar field `Debug` used to print verbatim, plus the
    // nested value-bearing types. None of them may appear in any rendering.
    let project = parse(
        "name: demo\nservices:\n  app:\n    image: canary-image\n    command: [canary-command]\n    entrypoint: [canary-entrypoint]\n    environment:\n      API_TOKEN: canary-env\n    labels:\n      secret: canary-label\n    build:\n      context: /canary/context\n      args:\n        ARG: canary-arg\n    volumes:\n      - /canary/bind:/data\n    container_name: canary-container\n    pull_policy: always\n    working_dir: /canary/workdir\n    user: canary-user\n    hostname: canary-hostname\n    domainname: canary-domain\n    cpuset: canary-cpuset\n    mac_address: canary-mac\n    stop_signal: canary-signal\n    runtime: canary-runtime\n    cgroup_parent: canary-cgroup\n",
    );
    let service = &project.services["app"];
    for debug in [
        format!("{project:?}"),
        format!("{service:?}"),
        format!("{:?}", service.build.as_ref().expect("build")),
        format!("{:?}", service.volumes[0]),
    ] {
        for sentinel in [
            "canary-env",
            "canary-label",
            "canary-arg",
            "/canary/bind",
            "/canary/context",
            "canary-image",
            "canary-command",
            "canary-entrypoint",
            "canary-container",
            "canary-workdir",
            "canary-user",
            "canary-hostname",
            "canary-domain",
            "canary-cpuset",
            "canary-mac",
            "canary-signal",
            "canary-runtime",
            "canary-cgroup",
        ] {
            assert!(!debug.contains(sentinel), "{sentinel} leaked in {debug}");
        }
    }
    // Presence is still reported, so the log line stays useful.
    assert!(format!("{service:?}").contains("pull_policy: true"));
}

#[test]
fn interpolation_refuses_to_materialize_more_than_its_byte_budget() {
    let ten_megabytes = 10 * 1024 * 1024;
    let mut values = InterpolationValues::new();
    values.insert("A", "x".repeat(ten_megabytes));
    let error = interpolate("${A}${A}", &values, InterpolationPolicy::default())
        .expect_err("interpolation bomb");
    assert_eq!(error.code(), "compose_interpolation_limit");
}

#[test]
fn interpolation_charges_multibyte_literals_by_their_utf8_bytes() {
    // Nine million two-byte characters are eighteen million bytes, past the
    // sixteen-megabyte budget. Charging one byte per `char` measured the string
    // at nine megabytes and let it through.
    let value = "é".repeat(9 * 1024 * 1024);
    let error = interpolate(
        &value,
        &InterpolationValues::new(),
        InterpolationPolicy::default(),
    )
    .expect_err("utf-8 bytes exceed the budget");
    assert_eq!(error.code(), "compose_interpolation_limit");
}

#[test]
fn a_resolve_pass_charges_pass_through_environment_values_too() {
    // `KEY:` with no value copies the injected variable straight into the
    // resolved document. Each copy is one megabyte, and seventeen of them are
    // seventeen megabytes; charging only `$` expansions let every pass-through
    // variable materialize for free while the cumulative budget never moved.
    let mut source = String::from("services:\n");
    for index in 0..17 {
        let _ = writeln!(
            source,
            "  s{index}:\n    image: alpine\n    environment:\n      VALUE:"
        );
    }
    let document = ComposeDocument::parse_yaml(&source, "compose.yaml").expect("document");
    let megabyte = "x".repeat(1024 * 1024);
    let values = InterpolationValues::from_pairs([("VALUE", megabyte.as_str())]);
    let error = ComposeResolver::resolve(&[document], &values, ComposePolicy::default())
        .expect_err("pass-through budget");
    assert_eq!(error.code(), "compose_interpolation_limit");
}

#[test]
fn a_resolve_pass_shares_one_interpolation_budget_across_every_scalar() {
    // Each expansion is one megabyte, and seventeen of them are seventeen
    // megabytes of expansion across seventeen services. A budget reset per
    // scalar passed every one of them; the resolver now carries one budget for
    // the whole pass, so the last expansions cannot be materialized.
    let mut source = String::from("services:\n");
    for index in 0..17 {
        let _ = writeln!(
            source,
            "  s{index}:\n    image: alpine\n    environment:\n      VALUE: ${{A}}"
        );
    }
    let document = ComposeDocument::parse_yaml(&source, "compose.yaml").expect("document");
    let megabyte = "x".repeat(1024 * 1024);
    let values = InterpolationValues::from_pairs([("A", megabyte.as_str())]);
    let error = ComposeResolver::resolve(&[document], &values, ComposePolicy::default())
        .expect_err("cumulative budget");
    assert_eq!(error.code(), "compose_interpolation_limit");
}

#[test]
fn dotenv_refuses_to_materialize_more_than_its_aggregate_budget() {
    let one_megabyte = 1024 * 1024;
    let mut values = InterpolationValues::new();
    values.insert("A", "x".repeat(one_megabyte));
    let mut source = String::new();
    for index in 0..20 {
        let _ = writeln!(source, "K{index}=${{A}}");
    }
    let source = DotenvSource::new("big.env", source);
    let error = load_dotenv_sources(&[source], &values, DotenvOptions::default())
        .expect_err("dotenv expansion bomb");
    assert_eq!(error.code(), "compose_dotenv_too_large");
}

#[test]
fn dotenv_charges_its_aggregate_budget_before_expanding_a_value() {
    // Fifteen one-megabyte expansions fill the aggregate budget; the sixteenth
    // assignment is three bytes of source but would materialize another
    // megabyte, so it is refused before that expansion runs.
    let one_megabyte = 1024 * 1024;
    let megabyte = "x".repeat(one_megabyte);
    let values = InterpolationValues::from_pairs([("A", megabyte.as_str())]);
    let source_with = |entries: usize| {
        let mut source = String::new();
        for index in 0..entries {
            let _ = writeln!(source, "K{index}=${{A}}");
        }
        DotenvSource::new("budget.env", source)
    };
    let loaded = load_dotenv_sources(&[source_with(15)], &values, DotenvOptions::default())
        .expect("fifteen expansions fit");
    let materialized = loaded
        .iter()
        .filter(|(key, _)| key.starts_with('K'))
        .map(|(key, value)| key.len() + value.len())
        .sum::<usize>();
    assert!(materialized <= MAX_DOTENV_EXPANDED_BYTES);
    let error = load_dotenv_sources(&[source_with(16)], &values, DotenvOptions::default())
        .expect_err("the sixteenth expansion does not fit");
    assert_eq!(error.code(), "compose_dotenv_too_large");
}

#[test]
fn auxiliary_dotenv_uses_the_callers_interpolation_policy() {
    let options = ComposeProjectOptions::default()
        .with_env_file_policy(EnvFilePolicy::CallerSupplied)
        .with_interpolation(InterpolationPolicy {
            mode: InterpolationMode::Disabled,
            ..InterpolationPolicy::default()
        })
        .with_env_files([("/p/app.env", "TOKEN=${SECRET}\n")]);
    let error = ComposeProject::parse_yaml(
        "services:\n  app:\n    image: alpine\n    env_file: app.env\n",
        "/p/compose.yaml",
        &InterpolationValues::new(),
        options,
    )
    .expect_err("auxiliary dotenv must not interpolate under a disabled policy");
    assert_eq!(error.code(), "compose_env_file_invalid");
}

#[test]
fn a_typed_file_cause_is_exposed_through_error_source() {
    struct Refusing;

    impl ComposeFileResolver for Refusing {
        fn read(
            &self,
            _declaring: &str,
            _reference: &str,
        ) -> Result<ComposeResolvedFile, ComposeFileReadError> {
            Err(ComposeFileReadError::OutsideRoot)
        }

        fn glob(
            &self,
            _declaring: &str,
            _pattern: &str,
            _max_matches: usize,
        ) -> Result<Vec<ComposeResolvedFile>, ComposeFileReadError> {
            Err(ComposeFileReadError::OutsideRoot)
        }
    }

    let error = ComposeProject::parse_sources_with_resolver(
        &[("include: child.yaml\n", "/p/main.yaml")],
        &InterpolationValues::new(),
        ComposeProjectOptions::default(),
        &Refusing,
    )
    .expect_err("refused include");
    let cause = std::error::Error::source(&error).expect("typed cause");
    assert_eq!(
        cause.to_string(),
        ComposeFileReadError::OutsideRoot.to_string()
    );
}

struct TooManyGlob;

impl ComposeFileResolver for TooManyGlob {
    fn read(
        &self,
        _declaring: &str,
        _reference: &str,
    ) -> Result<ComposeResolvedFile, ComposeFileReadError> {
        Err(ComposeFileReadError::NotFound)
    }

    fn glob(
        &self,
        _declaring: &str,
        _pattern: &str,
        max_matches: usize,
    ) -> Result<Vec<ComposeResolvedFile>, ComposeFileReadError> {
        assert_eq!(max_matches, MAX_GLOB_MATCHES);
        // The resolver stops enumerating at the limit rather than returning a
        // huge vector for the loader to reject after materializing it.
        Err(ComposeFileReadError::TooMany)
    }
}

#[test]
fn a_glob_is_bounded_at_enumeration_time() {
    let error = ComposeProject::parse_sources_with_resolver(
        &[("include: {path: '*.yaml'}\n", "/p/main.yaml")],
        &InterpolationValues::new(),
        ComposeProjectOptions::default(),
        &TooManyGlob,
    )
    .expect_err("too many glob matches");
    assert_eq!(error.code(), "compose_load_limit");
}
