//! Wave 6B regression tests for the pre-release blocker list.
//!
//! Every case here names the failure it locks down: a policy gate an ephemeral
//! port or a shared namespace slipped through, an interpolation or dotenv
//! expansion that materialized without a byte bound, an extension field that was
//! silently dropped, or a diagnostic that discarded its source identity.

use std::fmt::Write as _;

use neotales_docker_compose::{
    ComposeDocument, ComposeFileReadError, ComposeFileResolver, ComposeProject,
    ComposeProjectOptions, ComposeResolvedFile, DotenvOptions, DotenvSource, EnvFilePolicy,
    InterpolationMode, InterpolationPolicy, InterpolationValues, MAX_GLOB_MATCHES, MergePolicy,
    interpolate, load_dotenv_sources,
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
fn a_debug_log_line_never_prints_a_concrete_value() {
    let project = parse(
        "name: demo\nservices:\n  app:\n    image: alpine\n    environment:\n      API_TOKEN: canary-env\n    labels:\n      secret: canary-label\n    build:\n      context: /canary/context\n      args:\n        ARG: canary-arg\n    volumes:\n      - /canary/bind:/data\n",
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
        ] {
            assert!(!debug.contains(sentinel), "{sentinel} leaked in {debug}");
        }
    }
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
