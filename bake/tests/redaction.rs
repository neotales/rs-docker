//! Sentinel canaries proving `Debug` never prints environment values, dotenv
//! sources, or build arguments.

use neotales_docker_bake::{
    DotenvOptions, DotenvSource, Platform, PlatformEnvironment, VariableValues, load_dotenv,
    normalize, parse_json,
};

const CANARY: &str = "CANARY_SECRET_9c1f3a";

#[test]
fn environment_and_values_never_print_their_values() {
    let mut environment = PlatformEnvironment::new(Platform::Unix);
    environment.insert("TOKEN", CANARY);
    let debug = format!("{environment:?}");
    assert!(!debug.contains(CANARY), "environment leaked: {debug}");
    assert!(debug.contains("entries"));

    let values = VariableValues::from_pairs([("TOKEN", CANARY)]);
    let debug = format!("{values:?}");
    assert!(!debug.contains(CANARY), "values leaked: {debug}");
}

#[test]
fn document_targets_and_resolved_targets_never_print_build_values() {
    let json = format!(
        r#"{{
            "variable": {{"TOKEN": {{"default": "{CANARY}"}}}},
            "target": {{
                "app": {{
                    "args": {{"ARG": "{CANARY}"}},
                    "labels": {{"org.example.secret": "{CANARY}"}}
                }}
            }}
        }}"#
    );
    let document = parse_json(&json).expect("valid document");

    let document_debug = format!("{document:?}");
    assert!(
        !document_debug.contains(CANARY),
        "document leaked: {document_debug}"
    );

    let definition_debug = format!("{:?}", document.targets["app"]);
    assert!(
        !definition_debug.contains(CANARY),
        "target definition leaked: {definition_debug}"
    );

    let normalized = normalize(&document).expect("normalization");
    let resolved_debug = format!("{:?}", normalized.target("app").expect("app"));
    assert!(
        !resolved_debug.contains(CANARY),
        "resolved target leaked: {resolved_debug}"
    );
    assert!(!format!("{normalized:?}").contains(CANARY));
}

#[test]
fn dotenv_sources_and_loaded_values_never_print_source_text() {
    let source_text = format!("TOKEN={CANARY}\n");

    let source = DotenvSource::new("canary.env", source_text.clone());
    let source_debug = format!("{source:?}");
    assert!(
        !source_debug.contains(CANARY),
        "source leaked: {source_debug}"
    );
    assert!(source_debug.contains("source_bytes"));

    let loaded =
        load_dotenv(&source_text, "canary.env", DotenvOptions::default()).expect("valid dotenv");
    assert!(!format!("{loaded:?}").contains(CANARY));
    assert!(!format!("{:?}", loaded.document()).contains(CANARY));
}
