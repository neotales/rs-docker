//! The crate root names every public type a caller can hold.
//!
//! These types were reachable only through module paths that the crate does not
//! publish, so a downstream crate could receive one from a public field and have
//! no name for it. This file constructs each one from outside the crate, which
//! is the check that the re-export is real.

#![allow(missing_docs)]

use neotales_docker_compose::{
    ComposeBlkioConfig, ComposeBlkioDevice, ComposeBuildKitField, ComposeCredentialSpec,
    ComposeDevice, ComposeExecutionError, ComposeFileReadError, ComposePlanOptions,
    ComposePlanPolicy, ComposePortMode, ComposeProject, ComposeProjectOptions,
    ComposeValidationMode, DotenvDocument, DotenvOptions, EnvFilePolicy, InterpolationValues,
    MergePolicy, Platform, load_dotenv,
};

#[test]
fn every_public_model_type_is_nameable_at_the_crate_root() {
    let mode: ComposePortMode = ComposePortMode::Host;
    assert_eq!(mode, ComposePortMode::Host);

    let device = ComposeDevice {
        source: "/dev/sda".to_owned(),
        target: "/dev/sda".to_owned(),
        permissions: "rwm".to_owned(),
    };
    assert_eq!(device.permissions, "rwm");

    let weight = ComposeBlkioDevice {
        path: "/dev/sda".to_owned(),
        value: 500,
    };
    let blkio = ComposeBlkioConfig {
        weight: Some(500),
        weight_device: vec![weight],
        ..ComposeBlkioConfig::default()
    };
    assert_eq!(blkio.weight_device.len(), 1);

    let credential = ComposeCredentialSpec {
        file: Some("credential.json".to_owned()),
        ..ComposeCredentialSpec::default()
    };
    assert_eq!(credential.file.as_deref(), Some("credential.json"));
}

#[test]
fn intentional_interoperability_types_have_crate_root_paths() {
    // `DotenvDocument` is the source-retaining parser document a caller can get
    // from `LoadedDotenv::document`; it has a name here so the caller does not
    // depend on `neotales-dotenv` directly.
    let document: Option<DotenvDocument> = None;
    assert!(document.is_none());

    let loaded = load_dotenv("A=1\n", "app.env", DotenvOptions::default()).expect("dotenv");
    let _: &DotenvDocument = loaded.document();
}

#[test]
fn buildkit_fields_are_a_slice_with_compose_keys() {
    let fields: &'static [ComposeBuildKitField] = ComposeBuildKitField::all();
    assert_eq!(fields.len(), 7);
    assert!(fields.contains(&ComposeBuildKitField::Secrets));
    assert_eq!(ComposeBuildKitField::CacheTo.key(), "cache_to");
}

#[test]
fn evolving_options_are_built_through_named_constructors() {
    let project_options = ComposeProjectOptions::default()
        .with_merge(MergePolicy::MergeServices)
        .with_env_file_policy(EnvFilePolicy::CallerSupplied)
        .with_env_files([("/p/app.env", "A=1\n")])
        .with_validation(ComposeValidationMode::Strict);
    assert_eq!(project_options.merge, MergePolicy::MergeServices);

    let policy = ComposePlanPolicy::strict()
        .with_image_pulls(true)
        .with_published_ports(true);
    let plan_options = ComposePlanOptions::default()
        .with_policy(policy)
        .with_default_network(true)
        .with_start_services(false);
    assert!(plan_options.policy.allow_image_pulls);
}

#[test]
fn public_errors_are_std_errors_that_cross_threads() {
    fn assert_error<T: std::error::Error + Send + Sync + 'static>(value: T) {
        let boxed: Box<dyn std::error::Error + Send + Sync> = Box::new(value);
        assert_ne!(boxed.to_string(), "");
    }

    // A repeated mapping key is the cheapest real error to produce.
    let error = ComposeProject::parse_yaml(
        "name: a\nname: b\nservices: {}\n",
        "compose.yaml",
        &InterpolationValues::with_platform(Platform::host()),
        ComposeProjectOptions::default(),
    )
    .expect_err("a repeated key is an error");
    assert_eq!(error.code(), "compose_duplicate_key");
    assert_eq!(error.source_path(), Some("compose.yaml"));
    // `source()` is the standard chained cause and stays `None`; the document
    // path is `source_path()`, which cannot be confused with it.
    assert!(std::error::Error::source(&error).is_none());
    assert_error(error);

    assert_error(ComposeExecutionError::new("code", "message"));
    assert_error(ComposeFileReadError::Refused);
}
