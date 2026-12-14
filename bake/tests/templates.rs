//! Integration tests for safe template rendering into normalized bake documents.

#![cfg(feature = "templates")]

use std::{
    collections::BTreeMap,
    sync::atomic::{AtomicUsize, Ordering},
};

use neotales_docker_bake::{
    DotenvOptions, MAX_TEMPLATE_VALUE_BYTES, Platform, PlatformEnvironment, TemplateError,
    TemplateOptions, TemplateParseOptions, TemplateRenderOptions, TemplateValues, Value,
    VariableValues, load_dotenv, parse_normalized_json, render_template,
};

const SAFE_HELPERS: &str = include_str!("fixtures/templates/safe-helpers.gotmpl");
const UNSUPPORTED_NETWORK: &str =
    include_str!("fixtures/templates/unsupported-network-helper.gotmpl");
const DOTENV: &str = include_str!("fixtures/compose/v1/dotenv-quoting-order.env");

fn values() -> VariableValues {
    VariableValues::from_pairs([("repository", "REGISTRY.EXAMPLE/Team")])
}

#[test]
fn safe_helpers_feed_the_existing_normalized_bake_path() {
    let rendered = render_template(SAFE_HELPERS, &values(), &TemplateOptions::default())
        .expect("safe helper fixture renders");
    let normalized =
        parse_normalized_json(&rendered).expect("rendered source is normalized Bake JSON");
    let app = normalized.target("app").expect("app target");

    assert_eq!(app.tags, ["registry.example/team:latest"]);
}

#[test]
fn unsupported_network_helpers_are_rejected_without_side_effects() {
    let error = render_template(
        UNSUPPORTED_NETWORK,
        &VariableValues::new(),
        &TemplateOptions::default(),
    )
    .expect_err("network access is not a safe helper");
    // The refusal comes from the engine's function map rather than from the
    // helper set's own dispatch, so the wording is the engine's. What matters is
    // the property: the name is refused, and the error names it.
    assert!(
        error.to_string().contains("getHostByName"),
        "the error should name the helper: {error}"
    );
}

#[test]
fn parse_render_limits_and_cancellation_are_enforced() {
    let values = VariableValues::from_pairs([("value", "value")]);

    let source_limit = TemplateOptions::default()
        .with_parse_options(TemplateParseOptions::default().with_max_source_length(1));
    assert_eq!(
        render_template("{{ .value }}", &values, &source_limit),
        Err(TemplateError::ResourceLimitExceeded)
    );

    let output_limit = TemplateOptions::default()
        .with_render_options(TemplateRenderOptions::default().with_max_output_length(1));
    assert_eq!(
        render_template("{{ .value }}", &values, &output_limit),
        Err(TemplateError::ResourceLimitExceeded)
    );

    let cancelled = || true;
    let options = TemplateOptions::default().with_cancellation(&cancelled);
    assert_eq!(
        render_template("{{ .value }}", &values, &options),
        Err(TemplateError::Cancelled)
    );
}

#[test]
fn normalized_non_template_source_preserves_the_original_parse_path() {
    let source = r#"{"target":{"app":{"context":"."}}}"#;
    let callbacks = AtomicUsize::new(0);
    let cancellation = || {
        callbacks.fetch_add(1, Ordering::Relaxed);
        true
    };
    let options = TemplateOptions::default().with_cancellation(&cancellation);

    assert_eq!(
        render_template(source, &VariableValues::new(), &options)
            .expect("non-template source remains available"),
        source
    );
    assert_eq!(callbacks.load(Ordering::Relaxed), 0);
    parse_normalized_json(source).expect("the normalized parser remains available");
}

#[test]
fn loaded_dotenv_values_feed_templates_without_host_state() {
    let loaded = load_dotenv(DOTENV, "template.env", DotenvOptions::default())
        .expect("dotenv fixture for template values");
    assert_eq!(
        render_template("{{ .ROOT }}", loaded.values(), &TemplateOptions::default()),
        Ok("compose".to_owned())
    );
}

#[test]
fn legacy_typed_template_values_remain_source_compatible() {
    let values = BTreeMap::from([("value".to_owned(), Value::String("legacy".to_owned()))]);
    assert_eq!(
        render_template("{{ .value }}", &values, &TemplateOptions::default()),
        Ok("legacy".to_owned())
    );
}

#[test]
fn readme_template_example_uses_the_public_api() {
    let values = VariableValues::from_pairs([("TAG", "2026.11")]);
    let source = render_template("tags: [app:{{ .TAG }}]", &values, &TemplateOptions::new())
        .expect("README example renders");
    assert_eq!(source, "tags: [app:2026.11]");
}

#[test]
fn non_template_fast_path_enforces_the_output_limit() {
    let options = TemplateOptions::default()
        .with_render_options(TemplateRenderOptions::default().with_max_output_length(2));
    assert_eq!(
        render_template("abc", &VariableValues::new(), &options),
        Err(TemplateError::ResourceLimitExceeded)
    );
    assert_eq!(
        render_template("ab", &VariableValues::new(), &options),
        Ok("ab".to_owned())
    );
}

struct DeepValues;

impl TemplateValues for DeepValues {
    fn template_values(&self) -> Result<BTreeMap<String, Value>, TemplateError> {
        let mut value = Value::String("leaf".to_owned());
        for _ in 0..200 {
            value = Value::Map(BTreeMap::from([("next".to_owned(), value)]));
        }
        Ok(BTreeMap::from([("value".to_owned(), value)]))
    }
}

#[test]
fn deeply_nested_values_fail_with_a_resource_limit() {
    let error = render_template("{{ .value }}", &DeepValues, &TemplateOptions::default())
        .expect_err("the conversion depth is bounded");
    assert_eq!(error, TemplateError::ResourceLimitExceeded);
}

#[test]
fn typed_map_values_are_checked_before_they_are_cloned() {
    let mut value = Value::String("leaf".to_owned());
    for _ in 0..200 {
        value = Value::Map(BTreeMap::from([("next".to_owned(), value)]));
    }
    let values = BTreeMap::from([("value".to_owned(), value)]);
    let error = render_template("{{ .value }}", &values, &TemplateOptions::default())
        .expect_err("the pre-clone check is bounded");
    assert_eq!(error, TemplateError::ResourceLimitExceeded);
}

#[test]
fn aggregate_value_bytes_are_bounded() {
    let values = VariableValues::from_pairs([("value", "x".repeat(MAX_TEMPLATE_VALUE_BYTES + 1))]);
    let options = TemplateOptions::default().with_render_options(
        TemplateRenderOptions::default().with_max_output_length(64 * 1024 * 1024),
    );
    let error = render_template("{{ .value }}", &values, &options)
        .expect_err("the aggregate value budget is bounded");
    assert_eq!(error, TemplateError::ResourceLimitExceeded);
}

#[test]
fn environment_values_are_charged_before_they_are_copied() {
    let mut environment = PlatformEnvironment::new(Platform::host());
    environment.insert("BIG", "x".repeat(MAX_TEMPLATE_VALUE_BYTES + 1));
    let error = render_template("{{ .BIG }}", &environment, &TemplateOptions::default())
        .expect_err("the environment adapter is bounded before materialization");
    assert_eq!(error, TemplateError::ResourceLimitExceeded);
}
