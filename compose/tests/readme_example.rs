//! The templates example in `README.md`, compiled and run.
//!
//! The README is crate documentation, but its `templates` example is marked
//! `ignore` there because a doctest cannot enable a feature of the crate under
//! test. This file is the executable half of that promise: it is the same code,
//! and it only compiles when the feature that provides it is on.

#![cfg(feature = "templates")]
#![allow(missing_docs)]

use neotales_docker_compose::{TemplateValue, TemplateValueMap, merge_values, parse_values};
use neotales_sprig::Value;

#[test]
fn the_readme_templates_example_compiles_and_runs() {
    let mut values = parse_values(
        r#"{"services":{"api":{"image":"api:1","replicas":3}}}"#,
        "values.json",
    )
    .expect("values parse");
    merge_values(
        &mut values,
        parse_values(r#"{"services":{"api":{"image":"api:2"}}}"#, "override.json")
            .expect("override parse"),
    );
    let services = values.get("services").expect("services");
    let Value::Map(services) = services else {
        panic!("services should be a map");
    };
    let Value::Map(api) = services.get("api").expect("api") else {
        panic!("api should be a map");
    };
    assert_eq!(api.get("image"), Some(&Value::String("api:2".to_owned())));
    assert_eq!(api.get("replicas"), Some(&Value::Int(3)));

    // The crate root also names the helper value type and the values map, so a
    // caller does not have to depend on `neotales-sprig` to spell them.
    let typed: TemplateValueMap = values;
    let _: Option<&TemplateValue> = typed.get("services");
}
