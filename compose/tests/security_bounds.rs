//! Regression tests for the compose security and parser bounds.
//!
//! Each test names the failure it locks down: policy bypass markers, canonical
//! socket detection, teardown independence, binding correspondence, and the
//! parser/arithmetic/model-invariant limits.

use neotales_docker_compose::{
    ComposeDocument, ComposePlanOptions, ComposePlanPolicy, ComposePlanner, ComposeProject,
    ComposeProjectOptions, ComposeRuntime, InterpolationValues, MAX_COMPOSE_SOURCE_BYTES,
    parse_duration_nanos, parse_size_bytes,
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

fn pull_only_policy() -> ComposePlanPolicy {
    ComposePlanPolicy {
        allow_image_pulls: true,
        ..ComposePlanPolicy::strict()
    }
}

fn create_with(source: &str, policy: ComposePlanPolicy) -> Result<(), String> {
    ComposePlanner::create(
        &project(source),
        ComposePlanOptions {
            policy,
            ..ComposePlanOptions::create()
        },
    )
    .map(|_| ())
    .map_err(|error| error.code().to_owned())
}

#[test]
fn devices_and_device_rules_are_rejected_by_default() {
    for declaration in [
        "    devices: ['/dev/sda']\n",
        "    device_cgroup_rules: ['c 1:3 mr']\n",
    ] {
        let source = format!("services:\n  app:\n    image: alpine\n{declaration}");
        assert_eq!(
            create_with(&source, pull_only_policy()).unwrap_err(),
            "CP4001",
            "{declaration}"
        );
    }
}

#[test]
fn privileged_escapes_are_rejected_by_default() {
    for declaration in [
        "    privileged: true\n",
        "    cap_add: ['SYS_ADMIN']\n",
        "    security_opt: ['seccomp=unconfined']\n",
        "    pid: host\n",
        "    network_mode: host\n",
        "    ipc: host\n",
        "    uts: host\n",
        "    userns_mode: host\n",
        "    cgroup_parent: m-executor-abcd\n",
        "    volumes_from: ['container:other']\n",
    ] {
        let source = format!("services:\n  app:\n    image: alpine\n{declaration}");
        assert_eq!(
            create_with(&source, pull_only_policy()).unwrap_err(),
            "CP4001",
            "{declaration}"
        );
    }
}

#[test]
fn non_canonical_and_parent_runtime_sockets_are_rejected() {
    let policy = ComposePlanPolicy {
        allow_host_paths: true,
        ..pull_only_policy()
    };
    for source in [
        "/var/run//docker.sock",
        "/var/run/docker.sock/",
        "/var/run/../run/docker.sock",
        "/var/run/./docker.sock",
        "/run/docker.sock",
        "/var/run/podman/podman.sock",
        "/run/nerdctl/nerdctl.sock",
        "/run/containerd/containerd.sock",
        "/var/run/podman/podman.sock",
        "/",
        "/var",
        "/var/run",
        "/run",
        "/run/podman",
    ] {
        let declaration = format!("    volumes: ['{source}:/host']\n");
        let document = format!("services:\n  app:\n    image: alpine\n{declaration}");
        assert_eq!(
            create_with(&document, policy).unwrap_err(),
            "CP4001",
            "{source}"
        );
    }
    // A plain host bind is still allowed once host paths are opted in.
    create_with(
        "services:\n  app:\n    image: alpine\n    volumes: ['/opt/data:/data']\n",
        policy,
    )
    .expect("an ordinary host path is not a runtime socket");
}

#[test]
fn teardown_is_independent_of_creation_policy() {
    let source = "services:\n  app:\n    image: alpine\n    privileged: true\n    volumes: ['/var/run/docker.sock:/sock']\nvolumes:\n  data: {}\n";
    let project = project(source);
    assert!(
        ComposePlanner::create(&project, ComposePlanOptions::create()).is_err(),
        "creation must still be refused"
    );
    let plan = ComposePlanner::create(&project, ComposePlanOptions::down())
        .expect("teardown ignores creation policy");
    assert!(
        plan.operations
            .iter()
            .all(|operation| operation.destructive),
        "a teardown plan contains only removals"
    );
    // Named volumes are kept unless the caller asks for them.
    assert!(
        !plan
            .operations
            .iter()
            .any(|operation| operation.id.starts_with("remove-volume:"))
    );
    let plan = ComposePlanner::create(
        &project,
        ComposePlanOptions::down().with_volume_removal(true),
    )
    .expect("volume removal is an explicit choice");
    assert!(
        plan.operations
            .iter()
            .any(|operation| operation.id.starts_with("remove-volume:"))
    );
}

#[test]
fn binding_rejects_a_mismatched_project_and_plan() {
    let first = project("name: demo\nservices:\n  app:\n    image: alpine\n");
    let plan = ComposePlanner::create(
        &first,
        ComposePlanOptions {
            policy: ComposePlanPolicy::permissive(),
            ..ComposePlanOptions::create()
        }
        .with_default_network(true),
    )
    .expect("plan");
    let other_name = project("name: other\nservices:\n  app:\n    image: alpine\n");
    assert_eq!(
        ComposeRuntime::bind(&other_name, &plan).unwrap_err().code(),
        "compose_runtime_project_mismatch"
    );
    let other_config = project("name: demo\nservices:\n  app:\n    image: busybox\n");
    assert_eq!(
        ComposeRuntime::bind(&other_config, &plan)
            .unwrap_err()
            .code(),
        "compose_runtime_digest_mismatch"
    );
    let mut duplicate = plan.clone();
    duplicate.operations.push(duplicate.operations[0].clone());
    assert_eq!(
        ComposeRuntime::bind(&first, &duplicate).unwrap_err().code(),
        "compose_runtime_duplicate_operation"
    );
    let mut dropped = plan.clone();
    dropped
        .operations
        .retain(|operation| !operation.id.starts_with("container:"));
    assert_eq!(
        ComposeRuntime::bind(&first, &dropped).unwrap_err().code(),
        "compose_runtime_unplanned_resource"
    );
}

#[test]
fn stale_dependency_order_is_an_error_not_a_panic() {
    let mut project = project("name: demo\nservices:\n  app:\n    image: alpine\n");
    project.dependency_order = vec!["missing".to_owned()];
    let error = ComposePlanner::create(
        &project,
        ComposePlanOptions {
            policy: ComposePlanPolicy::permissive(),
            ..ComposePlanOptions::create()
        },
    )
    .unwrap_err();
    assert_eq!(error.code(), "compose_plan_order");
}

#[test]
fn alias_bombs_and_oversized_sources_fail_closed() {
    let bomb = "services:\n  app:\n    image: alpine\n    labels: &labels {a: b}\n    environment: *labels\n";
    assert!(
        ComposeProject::parse_yaml(
            bomb,
            "compose.yaml",
            &InterpolationValues::new(),
            ComposeProjectOptions::default(),
        )
        .is_err()
    );

    let oversized = "x".repeat(MAX_COMPOSE_SOURCE_BYTES + 1);
    for error in [
        ComposeProject::parse_yaml(
            &oversized,
            "compose.yaml",
            &InterpolationValues::new(),
            ComposeProjectOptions::default(),
        )
        .unwrap_err(),
        ComposeDocument::parse_yaml(&oversized, "compose.yaml").unwrap_err(),
        ComposeDocument::parse_json(&oversized, "compose.json").unwrap_err(),
    ] {
        assert_eq!(error.code(), "compose_source_too_large");
    }
}

#[test]
fn deploy_replicas_share_the_scale_ceiling_and_reject_conflicts() {
    let too_many = format!(
        "services:\n  app:\n    image: alpine\n    deploy:\n      replicas: {}\n",
        u32::MAX
    );
    let error = ComposeProject::parse_yaml(
        &too_many,
        "compose.yaml",
        &InterpolationValues::new(),
        ComposeProjectOptions::default(),
    )
    .unwrap_err();
    assert_eq!(error.code(), "compose_invalid_deploy");

    let conflict =
        "services:\n  app:\n    image: alpine\n    scale: 2\n    deploy:\n      replicas: 3\n";
    let error = ComposeProject::parse_yaml(
        conflict,
        "compose.yaml",
        &InterpolationValues::new(),
        ComposeProjectOptions::default(),
    )
    .unwrap_err();
    assert_eq!(error.code(), "compose_conflicting_replicas");

    // Equal spellings are accepted.
    project("services:\n  app:\n    image: alpine\n    scale: 2\n    deploy:\n      replicas: 2\n");
}

#[test]
fn cpu_and_decimal_arithmetic_overflow_is_rejected() {
    let exponent = "services:\n  app:\n    image: alpine\n    cpus: 1e999999999\n";
    assert!(
        ComposeProject::parse_yaml(
            exponent,
            "compose.yaml",
            &InterpolationValues::new(),
            ComposeProjectOptions::default(),
        )
        .is_err()
    );
    let places = format!(
        "services:\n  app:\n    image: alpine\n    cpus: 0.{}1\n",
        "0".repeat(80)
    );
    assert!(
        ComposeProject::parse_yaml(
            &places,
            "compose.yaml",
            &InterpolationValues::new(),
            ComposeProjectOptions::default(),
        )
        .is_err()
    );
    assert!(parse_size_bytes(&format!("1.{}1g", "0".repeat(80)), "$.x", "compose").is_err());
    assert!(parse_duration_nanos(&format!("1.{}1s", "0".repeat(80)), "$.x", "compose").is_err());
}

#[cfg(feature = "templates")]
#[test]
fn oversized_values_files_are_rejected() {
    let oversized = "a: b\n".to_owned() + &"x".repeat(MAX_COMPOSE_SOURCE_BYTES);
    let error = neotales_docker_compose::parse_values(&oversized, "values.yaml").unwrap_err();
    assert_eq!(error.code(), "compose_values_invalid");
}

#[test]
fn plan_and_binding_are_stable_for_a_normal_document() {
    // A control case: the permissive path still plans and binds, so the tests
    // above are rejecting the dangerous declaration rather than all input.
    let project = project(
        "name: demo\nservices:\n  db:\n    image: postgres:16\n  app:\n    image: alpine\n    depends_on: [db]\n",
    );
    let plan = ComposePlanner::create(
        &project,
        ComposePlanOptions {
            policy: ComposePlanPolicy::permissive(),
            ..ComposePlanOptions::create()
        }
        .with_default_network(true),
    )
    .expect("plan");
    let runtime = ComposeRuntime::bind(&project, &plan).expect("binding");
    assert_eq!(
        runtime.containers().len(),
        plan.operations
            .iter()
            .filter(|operation| {
                operation.kind == neotales_docker_compose::ComposePlanOperationKind::CreateContainer
            })
            .count()
    );
}
