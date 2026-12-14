//! Typed, daemon-free runtime binding for a normalized Compose project.
//!
//! The planner produces a redacted, serializable description of intent. That
//! is the right artifact to print and to diff, but it is deliberately not an
//! Engine request: environment values, bind sources, and user labels are
//! redacted there. This module produces the opposite projection — the concrete,
//! typed values an Engine request needs — while remaining free of any daemon
//! client. A caller adapts these specs to its own Engine facade.
//!
//! Two properties are deliberate:
//!
//! * Unsupported input is rejected while binding, so no request is issued for
//!   a service that cannot be created.
//! * A resource the project does not own is never adopted. Specs describe
//!   creation only, and every owned name carries the project label.

use std::collections::BTreeMap;

/// Maximum number of container specs one runtime binding may materialize.
const MAX_RUNTIME_CONTAINERS: usize = 100_000;

/// Maximum aggregate bytes of materialized container specs.
const MAX_RUNTIME_SPEC_BYTES: usize = 16 * 1024 * 1024;

use crate::{
    COMPOSE_CONFIG_DIGEST_LABEL,
    COMPOSE_CONTAINER_NUMBER_LABEL,
    COMPOSE_DEPENDS_ON_LABEL,
    COMPOSE_NETWORK_LABEL,
    COMPOSE_ONEOFF_LABEL,
    COMPOSE_ONEOFF_VALUE,
    COMPOSE_PROJECT_LABEL,
    COMPOSE_SERVICE_LABEL,
    COMPOSE_VERSION_LABEL,
    COMPOSE_VERSION_VALUE,
    ComposeError,
    ComposeHealthcheck,
    ComposeLogging,
    ComposeMountKind,
    ComposeMountSubtree,
    ComposePlan,
    ComposePlanOperationKind,
    ComposePort,
    ComposeProject,
    ComposeProjectService,
    ComposeRestart,
    ComposeUlimit,
    // Declared alongside the rest of the model in `project`, and reached by their
    // module path here because `lib.rs` is the only place a crate-root alias is
    // declared and it does not list them yet.
    project::{ComposeBlkioConfig, ComposeCredentialSpec, ComposeDevice},
};

/// One `secrets:` entry and where its bytes come from.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct ComposeSecretDelivery {
    /// In-container path, under `/run/secrets/` unless the document gave an
    /// absolute `target`.
    pub target: String,
    /// How the bytes are obtained.
    pub source: ComposeSecretSource,
}

/// Where a secret's bytes come from.
///
/// A `file:` secret becomes a read-only bind of the host file, which is what
/// Docker's non-Swarm Compose does — it leaves no Engine secret behind for a
/// file-backed one. An `environment:` secret has no host file, so its bytes are
/// written into the container once it is running; Docker's does the same and its
/// container shows no mount at all, just a 0444 file under `/run/secrets/`.
///
/// Neither form carries the material itself. A `file:` carries a *path* and an
/// `environment:` carries a *variable name*, so no secret value is ever held in a
/// spec that gets rendered into a plan document.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum ComposeSecretSource {
    /// A host file, absolute or relative to the project directory.
    File(String),
    /// An environment variable whose value is the secret's contents.
    Environment(String),
}

/// A host port published for one container port.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct ComposePortPublication {
    /// Optional host address. `None` asks the daemon for the default.
    pub host_ip: Option<String>,
    /// Optional host port. `None` asks the daemon to choose one.
    pub host_port: Option<u16>,
}

/// A container port and every host publication for it.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct ComposePortSpec {
    /// Container port and protocol, such as `80/tcp`.
    pub container_port: String,
    /// Host publications, in declaration order.
    pub publications: Vec<ComposePortPublication>,
}

/// One network attachment requested for a service container.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct ComposeNetworkAttachment {
    /// Engine network name.
    pub network: String,
    /// DNS aliases registered for the container on this network.
    pub aliases: Vec<String>,
}

/// A typed container-creation request for one Compose replica.
///
/// The booleans are the document's own flags — `privileged`, `read_only`,
/// `init`, `tty`, `stdin_open`, and `oom_kill_disable` — carried flat because
/// each maps to one request field and a wrapper would only make the mapping
/// harder to see.
///
/// Fields the Engine request has no place for are carried anyway, following
/// `isolation`: a service that declares a knob the container will not get must be
/// refusable by name, and silently dropping it is the failure this projection
/// exists to prevent.
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Default, Eq, PartialEq)]
pub struct ComposeContainerSpec {
    /// Plan operation identifier that creates this container.
    pub operation_id: String,
    /// Engine container name.
    pub name: String,
    /// Compose service name.
    pub service: String,
    /// One-based replica number.
    pub replica: u32,
    /// Image reference.
    pub image: String,
    /// Literal command argv.
    ///
    /// An empty vector uses the image's default unless
    /// [`Self::command_declared`] is set, which means the document wrote
    /// `command: []` and the caller must send an empty argv. `command: null`
    /// resets to the image default and therefore leaves this empty and
    /// `command_declared` false.
    pub command: Vec<String>,
    /// Whether the caller must send `command`, including an empty one.
    ///
    /// Absent and `command: null` both mean "use the image's command";
    /// `command: []` means "run nothing". The vector alone cannot distinguish
    /// them, so this bit is the one the request builder reads.
    pub command_declared: bool,
    /// Entrypoint override. `None` uses the image default.
    pub entrypoint: Option<Vec<String>>,
    /// Whether the caller must send `entrypoint`.
    ///
    /// `Some(empty)` and `entrypoint_declared` are what an explicit
    /// `entrypoint: []` produces; `entrypoint: null` and an absent field both
    /// produce `None` and leave this false.
    pub entrypoint_declared: bool,
    /// Environment entries in `NAME=value` form, in deterministic order.
    pub environment: Vec<String>,
    /// Ownership and user labels written to the Engine request.
    pub labels: BTreeMap<String, String>,
    /// Ports and their host publications, in deterministic order.
    pub ports: Vec<ComposePortSpec>,
    /// Mount specifications in Docker bind form, in declaration order.
    pub binds: Vec<String>,
    /// tmpfs mounts keyed by container target path.
    pub tmpfs: BTreeMap<String, String>,
    /// Restart policy, or `None` when the document did not declare one.
    pub restart: Option<ComposeRestart>,
    /// Health check, or `None` when the document did not declare one.
    pub healthcheck: Option<ComposeHealthcheck>,
    /// Ports the container listens on without publishing them to the host.
    pub expose: Vec<String>,
    /// Extra `/etc/hosts` entries, in the Engine's `name=value` spelling.
    pub extra_hosts: Vec<String>,
    /// Linux capabilities added to the container.
    pub cap_add: Vec<String>,
    /// Linux capabilities removed from the container.
    pub cap_drop: Vec<String>,
    /// Whether the container's root filesystem is mounted read-only.
    pub read_only: bool,
    /// Whether an init process is injected ahead of the service's own.
    pub init: bool,
    /// Stop grace period in nanoseconds, as the Engine's request wants it.
    ///
    /// The conversion from Compose's duration spelling happens while parsing, so
    /// a malformed duration is reported against the field that holds it rather
    /// than becoming a number the Engine rejects with a message naming no field.
    pub stop_grace_period: Option<i64>,
    /// Signal sent to stop the container.
    pub stop_signal: Option<String>,
    /// Logging driver and its options.
    pub logging: Option<ComposeLogging>,
    /// Size of `/dev/shm`, in bytes.
    pub shm_size: Option<i64>,
    /// DNS servers.
    pub dns: Vec<String>,
    /// DNS search domains.
    pub dns_search: Vec<String>,
    /// DNS resolver options.
    pub dns_opt: Vec<String>,
    /// Additional group IDs or names.
    pub group_add: Vec<String>,
    /// Kernel parameters set inside the container.
    pub sysctls: BTreeMap<String, String>,
    /// Per-process resource limits.
    pub ulimits: Vec<ComposeUlimit>,
    /// Security options such as `label=disable`.
    pub security_opt: Vec<String>,
    /// Container technology the service is isolated with.
    ///
    /// Carried so a caller can refuse it by name. The container-create request
    /// has no field for it, and a service that asks to be isolated and is not is a
    /// security-relevant difference that must not pass silently.
    pub isolation: Option<String>,
    /// Runtime the container runs under.
    pub runtime: Option<String>,
    /// PID namespace mode.
    pub pid: Option<String>,
    /// User namespace mode.
    pub userns_mode: Option<String>,
    /// Explicit network mode, when the document asks for one.
    pub network_mode: Option<String>,
    /// Requested replica count, when `deploy:` declared one.
    pub deploy_replicas: Option<u32>,
    /// Network Policy DNS name.
    pub domainname: Option<String>,
    /// `secrets:` entries the caller must deliver into the container.
    ///
    /// These are kept separate from `binds` rather than merged into them,
    /// because delivering one is the caller's job and not the library's: only the
    /// caller knows the project directory a relative path resolves against, and
    /// only the caller holds the host-path policy that decides whether a host file
    /// may be read at all. Merging them here would either resolve the path in the
    /// wrong place or make the policy unreachable.
    pub secrets: Vec<ComposeSecretDelivery>,
    /// File-backed configs delivered under the caller host-path policy.
    pub configs: Vec<ComposeSecretDelivery>,
    /// Network attachments applied in order.
    pub networks: Vec<ComposeNetworkAttachment>,
    /// Working directory.
    pub working_dir: Option<String>,
    /// User specification.
    pub user: Option<String>,
    /// Container hostname.
    pub hostname: Option<String>,
    /// Whether a TTY is requested.
    pub tty: bool,
    /// Whether standard input is kept open.
    pub stdin_open: bool,
    /// Whether the service requests privileged mode.
    pub privileged: bool,
    /// Host devices mapped into the container, in the Engine's own shape.
    pub devices: Vec<ComposeDevice>,
    /// Memory limit, in bytes.
    pub mem_limit: Option<i64>,
    /// Soft memory limit, in bytes.
    pub mem_reservation: Option<i64>,
    /// Kernel swappiness, 0 through 100.
    pub mem_swappiness: Option<i64>,
    /// Total memory-plus-swap limit, in bytes.
    pub memswap_limit: Option<i64>,
    /// Soft memory-plus-swap limit, in bytes.
    ///
    /// Carried for completeness. No Engine `ContainerHostConfig` field takes it,
    /// so a caller mapping this spec has nowhere to put the value; it is here so
    /// the caller can refuse it by name instead of finding it silently gone.
    pub memswap_reservation: Option<i64>,
    /// Available CPU, in nano-CPUs. The Engine's own unit for `cpus`.
    pub nano_cpus: Option<i64>,
    /// Relative CPU weight.
    pub cpu_shares: Option<i64>,
    /// CFS scheduler period, in microseconds.
    pub cpu_period: Option<i64>,
    /// CFS scheduler quota, in microseconds.
    pub cpu_quota: Option<i64>,
    /// CPUs the container may run on, such as `0,1`.
    pub cpuset_cpus: Option<String>,
    /// Number of CPUs the container may use, on Windows hosts only.
    pub cpu_count: Option<i64>,
    /// Usable CPU percentage, on Windows hosts only.
    pub cpu_percent: Option<i64>,
    /// Real-time scheduler period, in microseconds.
    pub cpu_rt_period: Option<i64>,
    /// Real-time scheduler runtime, in microseconds.
    pub cpu_rt_runtime: Option<i64>,
    /// Maximum number of processes and threads.
    pub pids_limit: Option<i64>,
    /// Whether the out-of-memory killer is disabled for the container.
    pub oom_kill_disable: bool,
    /// Out-of-memory score adjustment, from -1000 to 1000.
    pub oom_score_adj: Option<i64>,
    /// Block-I/O tuning.
    pub blkio_config: Option<ComposeBlkioConfig>,
    /// Parent cgroup for the container.
    pub cgroup_parent: Option<String>,
    /// Windows credential specification source.
    pub credential_spec: Option<ComposeCredentialSpec>,
    /// cgroup device-access rules, in the kernel's own spelling.
    pub device_cgroup_rules: Vec<String>,
    /// Links to containers outside this project.
    pub external_links: Vec<String>,
    /// IPC namespace sharing mode.
    pub ipc_mode: Option<String>,
    /// MAC address for the container's first network endpoint.
    pub mac_address: Option<String>,
    /// Storage-driver options for the container's writable layer.
    pub storage_opt: BTreeMap<String, String>,
    /// UTS namespace sharing mode.
    pub uts_mode: Option<String>,
    /// Containers whose volumes are inherited, in the Engine's own spelling.
    pub volumes_from: Vec<String>,
}

/// Metadata-only `Debug`: the spec carries unredacted environment values,
/// labels, and bind sources, any of which may be a secret.
impl std::fmt::Debug for ComposeContainerSpec {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ComposeContainerSpec")
            .field("operation_id", &self.operation_id)
            .field("name", &self.name)
            .field("service", &self.service)
            .field("replica", &self.replica)
            .field("environment", &self.environment.len())
            .field("labels", &self.labels.len())
            .field("ports", &self.ports.len())
            .field("binds", &self.binds.len())
            .field("networks", &self.networks.len())
            .field("secrets", &self.secrets.len())
            .field("configs", &self.configs.len())
            .finish_non_exhaustive()
    }
}

impl ComposeContainerSpec {
    /// Returns the container port keys, such as `80/tcp`.
    #[must_use]
    pub fn exposed_ports(&self) -> Vec<String> {
        self.ports
            .iter()
            .map(|port| port.container_port.clone())
            .collect()
    }

    /// Returns the published ports that require a host binding, in order.
    #[must_use]
    pub fn published_ports(&self) -> Vec<(&ComposePortSpec, &ComposePortPublication)> {
        self.ports
            .iter()
            .flat_map(|port| {
                port.publications
                    .iter()
                    .map(move |publication| (port, publication))
            })
            .collect()
    }
}

/// A typed network-creation request.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ComposeNetworkSpec {
    /// Plan operation identifier that creates this network.
    pub operation_id: String,
    /// Engine network name.
    pub name: String,
    /// Optional driver name.
    pub driver: Option<String>,
    /// Ownership and user labels written to the Engine request.
    pub labels: BTreeMap<String, String>,
}

/// A typed volume-creation request.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ComposeVolumeSpec {
    /// Plan operation identifier that creates this volume.
    pub operation_id: String,
    /// Engine volume name.
    pub name: String,
    /// Optional driver name.
    pub driver: Option<String>,
    /// Ownership and user labels written to the Engine request.
    pub labels: BTreeMap<String, String>,
}

/// The concrete, daemon-free binding between a project and its Engine requests.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ComposeRuntime {
    /// Project name used for Engine names and ownership labels.
    pub project_name: String,
    /// Digest of the redacted canonical configuration.
    pub configuration_digest: String,
    /// Network specs keyed by plan operation identifier.
    pub networks: BTreeMap<String, ComposeNetworkSpec>,
    /// Volume specs keyed by plan operation identifier.
    pub volumes: BTreeMap<String, ComposeVolumeSpec>,
    /// Container specs in plan order.
    pub containers: Vec<ComposeContainerSpec>,
}

impl ComposeRuntime {
    /// Builds the runtime binding for a plan.
    ///
    /// Every create operation in the plan must have exactly one matching spec,
    /// and every spec must be reachable from a plan operation. A mismatch is an
    /// error rather than a partially-applied request, because the executor
    /// drives creation by plan operation.
    ///
    /// # Errors
    ///
    /// Returns an error when the plan and the project disagree or when a
    /// service uses an input this slice cannot express.
    pub fn bind(project: &ComposeProject, plan: &ComposePlan) -> Result<Self, ComposeError> {
        if plan.project_name != project.name {
            return Err(runtime_error(
                "compose_runtime_project_mismatch",
                "the plan and the normalized project describe different projects".to_owned(),
                "$.name",
            ));
        }
        // The plan's digest has to describe this project, and its rendered
        // configuration has to be the document that digest was taken over. Copying
        // either from the plan without checking would let a mismatched plan label
        // every created resource with a digest of a different configuration.
        let expected_digest = crate::ComposeConfigRenderer::digest(project);
        if plan.configuration_digest != expected_digest
            || crate::plan::digest(&plan.config_json) != plan.configuration_digest
        {
            return Err(runtime_error(
                "compose_runtime_digest_mismatch",
                "the plan's configuration digest does not describe the normalized project"
                    .to_owned(),
                "$.plan",
            ));
        }
        // The public digest covers the redacted document, so two projects that
        // differ only in an environment value, label, build argument, or bind
        // source produce the same public digest. The concrete digest covers the
        // unredacted projection and is what catches that mutation; without it a
        // plan made before an edit would bind the edited values under a digest
        // that still described the originals.
        if plan.concrete_config_digest != crate::plan::concrete_digest(project) {
            return Err(runtime_error(
                "compose_runtime_digest_mismatch",
                "the plan's concrete configuration digest does not describe the normalized project"
                    .to_owned(),
                "$.plan",
            ));
        }
        // Recompute the order instead of trusting the public field: a project
        // deserialized from an untrusted artifact can carry a stale or unknown
        // order, which must be an error rather than a panic or a missing spec.
        crate::project::validate_dependency_order(project)?;
        let order = crate::project::dependency_order(&project.services)?;
        let mut planned_containers = 0_usize;
        for name in &order {
            let service = project.service(name).ok_or_else(|| {
                runtime_error(
                    "compose_runtime_order",
                    "the service dependency order names an undeclared service".to_owned(),
                    "$.plan",
                )
            })?;
            let replicas = usize::try_from(service.replicas).unwrap_or(usize::MAX);
            planned_containers = planned_containers.checked_add(replicas).ok_or_else(|| {
                runtime_error(
                    "compose_runtime_limit",
                    format!(
                        "a runtime binding may contain at most {MAX_RUNTIME_CONTAINERS} containers"
                    ),
                    "$.plan",
                )
            })?;
        }
        if planned_containers > MAX_RUNTIME_CONTAINERS {
            return Err(runtime_error(
                "compose_runtime_limit",
                format!(
                    "a runtime binding may contain at most {MAX_RUNTIME_CONTAINERS} containers"
                ),
                "$.plan",
            ));
        }
        let mut runtime = Self {
            project_name: project.name.clone(),
            configuration_digest: plan.configuration_digest.clone(),
            networks: BTreeMap::new(),
            volumes: BTreeMap::new(),
            containers: Vec::new(),
        };
        // One budget for every spec the binding materializes: network specs
        // first, then volume specs, then one container spec per replica. A
        // separate budget per kind would let a project with a thousand networks
        // and a thousand containers materialize twice the limit.
        let mut spec_bytes = 0_usize;
        runtime.bind_networks(project, plan, &mut spec_bytes)?;
        runtime.bind_volumes(project, plan, &mut spec_bytes)?;
        runtime.bind_containers(project, plan, &order, &mut spec_bytes)?;
        runtime.verify(project, plan)?;
        Ok(runtime)
    }

    /// Returns the network spec for a plan operation.
    #[must_use]
    pub fn network(&self, operation_id: &str) -> Option<&ComposeNetworkSpec> {
        self.networks.get(operation_id)
    }

    /// Returns the volume spec for a plan operation.
    #[must_use]
    pub fn volume(&self, operation_id: &str) -> Option<&ComposeVolumeSpec> {
        self.volumes.get(operation_id)
    }

    /// Returns the container spec for a plan operation.
    #[must_use]
    pub fn container(&self, operation_id: &str) -> Option<&ComposeContainerSpec> {
        self.containers
            .iter()
            .find(|container| container.operation_id == operation_id)
    }

    /// Returns the container specs in plan order.
    #[must_use]
    pub fn containers(&self) -> &[ComposeContainerSpec] {
        &self.containers
    }

    fn bind_networks(
        &mut self,
        project: &ComposeProject,
        plan: &ComposePlan,
        spec_bytes: &mut usize,
    ) -> Result<(), ComposeError> {
        for (key, resource) in &project.networks {
            if resource.external {
                continue;
            }
            // Every non-external declared network is bound, including a
            // declared `default`: the planner creates a declared `default`
            // whether or not any service implicitly attached to it, so skipping
            // it here left a planned operation with no spec. Only the
            // *synthesized* default below depends on `uses_default_network`.
            // Charge the spec before its generated name, operation id, driver,
            // and label map are materialized: the user labels are cloned into
            // the spec, and they are the large part.
            charge_spec_bytes(
                spec_bytes,
                estimate_resource_spec_bytes(
                    project,
                    plan,
                    key,
                    true,
                    resource.driver.as_deref(),
                    &resource.labels,
                ),
            )?;
            let name = project.resource_name(key, true);
            let operation_id = network_operation_id(&name);
            self.networks.insert(
                operation_id.clone(),
                ComposeNetworkSpec {
                    operation_id,
                    name,
                    driver: resource.driver.clone(),
                    labels: resource_labels(project, plan, None, &resource.labels),
                },
            );
        }
        // The implicit `<project>_default` network has no source declaration.
        // It exists only when the plan created it for a service that declares
        // no network of its own.
        let default_name = project.default_network_name();
        let default_operation = network_operation_id(&default_name);
        if !self.networks.contains_key(&default_operation)
            && plan
                .operations
                .iter()
                .any(|operation| operation.id == default_operation)
        {
            charge_spec_bytes(
                spec_bytes,
                estimate_resource_spec_bytes(
                    project,
                    plan,
                    crate::COMPOSE_DEFAULT_NETWORK_KEY,
                    true,
                    None,
                    &BTreeMap::new(),
                ),
            )?;
            self.networks.insert(
                default_operation.clone(),
                ComposeNetworkSpec {
                    operation_id: default_operation,
                    name: default_name,
                    driver: None,
                    labels: resource_labels(project, plan, None, &BTreeMap::new()),
                },
            );
        }
        Ok(())
    }

    fn bind_volumes(
        &mut self,
        project: &ComposeProject,
        plan: &ComposePlan,
        spec_bytes: &mut usize,
    ) -> Result<(), ComposeError> {
        for (key, resource) in &project.volumes {
            if resource.external {
                continue;
            }
            charge_spec_bytes(
                spec_bytes,
                estimate_resource_spec_bytes(
                    project,
                    plan,
                    key,
                    false,
                    resource.driver.as_deref(),
                    &resource.labels,
                ),
            )?;
            let name = project.resource_name(key, false);
            let operation_id = volume_operation_id(&name);
            self.volumes.insert(
                operation_id.clone(),
                ComposeVolumeSpec {
                    operation_id,
                    name,
                    driver: resource.driver.clone(),
                    labels: resource_labels(project, plan, None, &resource.labels),
                },
            );
        }
        Ok(())
    }

    /// Binds one container spec per replica of every service.
    ///
    /// The body is long because the spec is a flat enumeration of the request:
    /// every field is a copy of a model field that is already in the Engine's own
    /// shape, so there is nothing to factor out that would not be one field per
    /// function. Splitting it would move the whole mapping decision — which
    /// field goes where — out of view.
    #[allow(clippy::too_many_lines)]
    fn bind_containers(
        &mut self,
        project: &ComposeProject,
        plan: &ComposePlan,
        order: &[String],
        spec_bytes: &mut usize,
    ) -> Result<(), ComposeError> {
        for service_name in order {
            let service = project.service(service_name).ok_or_else(|| {
                runtime_error(
                    "compose_runtime_order",
                    "the service dependency order names an undeclared service".to_owned(),
                    "$.plan",
                )
            })?;
            // Charge the service's aggregate spec budget before any of its
            // resource vectors are materialized. The estimate only reads model
            // fields, so moving it ahead of `mounts`/`network_attachments`
            // means an oversized project is refused before the first clone. The
            // per-replica estimate includes the fields the binding *generates* —
            // the container name, its operation identifier, and the ownership
            // labels — which are not part of the service definition.
            let per_replica = estimate_spec_bytes(project, service_name, service).saturating_add(
                generated_replica_bytes(project, plan, service_name, service),
            );
            if self.containers.len() + usize::try_from(service.replicas).unwrap_or(usize::MAX)
                > MAX_RUNTIME_CONTAINERS
            {
                return Err(runtime_error(
                    "compose_runtime_limit",
                    format!(
                        "a runtime binding may contain at most {MAX_RUNTIME_CONTAINERS} containers"
                    ),
                    "$.plan",
                ));
            }
            let replicas = usize::try_from(service.replicas).unwrap_or(usize::MAX);
            let total = per_replica.checked_mul(replicas).ok_or_else(|| {
                runtime_error(
                    "compose_runtime_limit",
                    "the runtime specification memory budget is exceeded".to_owned(),
                    "$.plan",
                )
            })?;
            charge_spec_bytes(spec_bytes, total)?;
            let attachments = network_attachments(project, service_name, service)?;
            let mounts = mounts(project, service_name, service)?;
            let resources = deploy_resources(service_name, service)?;
            let depends_on = service
                .depends_on
                .iter()
                .map(|dependency| dependency.service.clone())
                .collect::<Vec<_>>()
                .join(",");
            for replica in 1..=service.replicas {
                let name = project.container_name(service_name, replica);
                let mut labels =
                    resource_labels(project, plan, Some(service_name), &service.labels);
                labels.insert(
                    COMPOSE_CONTAINER_NUMBER_LABEL.to_owned(),
                    replica.to_string(),
                );
                labels.insert(
                    COMPOSE_ONEOFF_LABEL.to_owned(),
                    COMPOSE_ONEOFF_VALUE.to_owned(),
                );
                if !depends_on.is_empty() {
                    labels.insert(COMPOSE_DEPENDS_ON_LABEL.to_owned(), depends_on.clone());
                }
                if let Some(attachment) = attachments.first() {
                    labels.insert(COMPOSE_NETWORK_LABEL.to_owned(), attachment.network.clone());
                }
                self.containers.push(ComposeContainerSpec {
                    operation_id: container_operation_id(&name),
                    name,
                    service: service_name.clone(),
                    replica,
                    image: service.image.clone(),
                    // Three states collapse to two fields. An absent command
                    // uses the image's default; `command: null` resets to that
                    // default too; `command: []` is the one that *declares* an
                    // empty argv. `command_declared` therefore means "send the
                    // field", not "the document mentioned it".
                    command: if service.command_reset {
                        Vec::new()
                    } else {
                        service.command.clone()
                    },
                    command_declared: service.declared_field("command") && !service.command_reset,
                    entrypoint: if service.entrypoint_reset {
                        None
                    } else if service.declared_field("entrypoint") {
                        Some(service.entrypoint.clone())
                    } else {
                        None
                    },
                    entrypoint_declared: service.declared_field("entrypoint")
                        && !service.entrypoint_reset,
                    environment: service
                        .environment
                        .iter()
                        .map(|(key, value)| format!("{key}={value}"))
                        .collect(),
                    labels,
                    ports: port_specs(service),
                    binds: mounts.binds.clone(),
                    // The service's own `tmpfs:` declarations merge with the ones a
                    // `volumes:` entry asked for, because both end up in the same
                    // request field and a document that sets both means the union.
                    tmpfs: {
                        let mut tmpfs = service.tmpfs.clone();
                        tmpfs.extend(mounts.tmpfs.clone());
                        tmpfs
                    },
                    secrets: mounts.secrets.clone(),
                    configs: mounts.configs.clone(),
                    networks: attachments.clone(),
                    working_dir: service.working_dir.clone(),
                    user: service.user.clone(),
                    hostname: service.hostname.clone(),
                    restart: service.restart.clone(),
                    healthcheck: service.healthcheck.clone(),
                    expose: service.expose.clone(),
                    extra_hosts: service.extra_hosts.clone(),
                    cap_add: service.cap_add.clone(),
                    cap_drop: service.cap_drop.clone(),
                    read_only: service.read_only,
                    init: service.init,
                    stop_grace_period: service.stop_grace_period,
                    stop_signal: service.stop_signal.clone(),
                    logging: service.logging.clone(),
                    shm_size: service.shm_size,
                    dns: service.dns.clone(),
                    dns_search: service.dns_search.clone(),
                    dns_opt: service.dns_opt.clone(),
                    group_add: service.group_add.clone(),
                    sysctls: service.sysctls.clone(),
                    ulimits: service.ulimits.clone(),
                    security_opt: service.security_opt.clone(),
                    isolation: service.isolation.clone(),
                    runtime: service.runtime.clone(),
                    pid: service.pid.clone(),
                    userns_mode: service.userns_mode.clone(),
                    network_mode: service.network_mode.clone(),
                    domainname: service.domainname.clone(),
                    // `deploy.replicas` and the service's own `replicas` are two
                    // spellings of one number, and Compose honors the `deploy`
                    // form when both are present because that is the one Swarm and
                    // `compose up` scale from.
                    deploy_replicas: service
                        .deploy
                        .as_ref()
                        .and_then(|deploy| deploy.replicas)
                        .or(if service.declared_field("replicas") {
                            Some(service.replicas)
                        } else {
                            None
                        }),
                    tty: service.tty,
                    stdin_open: service.stdin_open,
                    privileged: service.privileged,
                    // The resource limits, devices, and namespace modes are
                    // carried straight across: the model already resolved every
                    // one of them to the unit the Engine request wants, so there
                    // is nothing left to decide here. `cpus` is the one rename —
                    // Compose spells it as a fraction of a CPU and the request
                    // field is a nano-CPU count.
                    devices: service.devices.clone(),
                    mem_limit: resources.memory,
                    mem_reservation: resources.memory_reservation,
                    mem_swappiness: service.mem_swappiness,
                    memswap_limit: service.memswap_limit,
                    memswap_reservation: service.memswap_reservation,
                    nano_cpus: resources.cpus,
                    cpu_shares: service.cpu_shares,
                    cpu_period: service.cpu_period,
                    cpu_quota: service.cpu_quota,
                    cpuset_cpus: service.cpuset.clone(),
                    cpu_count: service.cpu_count,
                    cpu_percent: service.cpu_percent,
                    cpu_rt_period: service.cpu_rt_period,
                    cpu_rt_runtime: service.cpu_rt_runtime,
                    pids_limit: resources.pids,
                    oom_kill_disable: service.oom_kill_disable,
                    oom_score_adj: service.oom_score_adj,
                    blkio_config: service.blkio_config.clone(),
                    cgroup_parent: service.cgroup_parent.clone(),
                    credential_spec: service.credential_spec.clone(),
                    device_cgroup_rules: service.device_cgroup_rules.clone(),
                    external_links: service.external_links.clone(),
                    ipc_mode: service.ipc.clone(),
                    mac_address: service.mac_address.clone(),
                    storage_opt: service.storage_opt.clone(),
                    uts_mode: service.uts.clone(),
                    volumes_from: service.volumes_from.clone(),
                });
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    fn verify(&self, project: &ComposeProject, plan: &ComposePlan) -> Result<(), ComposeError> {
        let mut operation_ids = std::collections::BTreeSet::new();
        for operation in &plan.operations {
            if !operation_ids.insert(operation.id.as_str()) {
                return Err(runtime_error(
                    "compose_runtime_duplicate_operation",
                    format!("plan operation '{}' appears more than once", operation.id),
                    "$.plan",
                ));
            }
            let bound = match operation.kind {
                ComposePlanOperationKind::CreateNetwork => self
                    .networks
                    .get(&operation.id)
                    .is_some_and(|spec| spec.name == operation.resource_name),
                ComposePlanOperationKind::CreateVolume => self
                    .volumes
                    .get(&operation.id)
                    .is_some_and(|spec| spec.name == operation.resource_name),
                ComposePlanOperationKind::CreateContainer => self
                    .container(&operation.id)
                    .is_some_and(|spec| spec.name == operation.resource_name),
                _ => true,
            };
            if !bound {
                return Err(runtime_error(
                    "compose_runtime_unbound_operation",
                    format!(
                        "plan operation '{}' has no runtime request specification",
                        operation.id
                    ),
                    "$.plan",
                ));
            }
        }
        // The reverse direction: every spec has to be reachable from a create
        // operation. Without this the binding could carry a resource the plan
        // never creates, and the executor would never issue the request.
        for (id, spec) in &self.networks {
            if !plan.operations.iter().any(|operation| {
                operation.id == *id
                    && operation.kind == ComposePlanOperationKind::CreateNetwork
                    && operation.resource_name == spec.name
            }) {
                return Err(runtime_error(
                    "compose_runtime_unplanned_resource",
                    format!("network '{id}' has no matching create operation"),
                    "$.plan",
                ));
            }
        }
        for (id, spec) in &self.volumes {
            if !plan.operations.iter().any(|operation| {
                operation.id == *id
                    && operation.kind == ComposePlanOperationKind::CreateVolume
                    && operation.resource_name == spec.name
            }) {
                return Err(runtime_error(
                    "compose_runtime_unplanned_resource",
                    format!("volume '{id}' has no matching create operation"),
                    "$.plan",
                ));
            }
        }
        for container in &self.containers {
            if container.image.trim().is_empty() {
                return Err(runtime_error(
                    "compose_runtime_missing_image",
                    format!("service '{}' has no image to create", container.service),
                    "$.services",
                ));
            }
            if !plan.operations.iter().any(|operation| {
                operation.id == container.operation_id
                    && operation.kind == ComposePlanOperationKind::CreateContainer
                    && operation.resource_name == container.name
            }) {
                return Err(runtime_error(
                    "compose_runtime_unplanned_resource",
                    format!(
                        "container '{}' has no matching create operation",
                        container.operation_id
                    ),
                    "$.plan",
                ));
            }
            if container
                .labels
                .get(COMPOSE_CONFIG_DIGEST_LABEL)
                .is_none_or(|digest| digest != &plan.configuration_digest)
            {
                return Err(runtime_error(
                    "compose_runtime_digest_mismatch",
                    format!(
                        "container '{}' does not carry the plan's configuration digest",
                        container.operation_id
                    ),
                    "$.plan",
                ));
            }
            for attachment in &container.networks {
                let managed = self
                    .networks
                    .values()
                    .any(|spec| spec.name == attachment.network);
                let external = project.networks.iter().any(|(key, resource)| {
                    resource.external && project.resource_name(key, true) == attachment.network
                });
                if !managed && !external {
                    return Err(runtime_error(
                        "compose_runtime_unplanned_network",
                        format!(
                            "service '{}' attaches to network '{}' which the plan does not create",
                            container.service, attachment.network
                        ),
                        "$.plan",
                    ));
                }
            }
        }
        Ok(())
    }
}

/// Estimates the materialized size of one container spec.
///
/// Charges `amount` bytes against the one runtime specification budget.
///
/// Every spec the binding materializes — network, volume, and per-replica
/// container — is charged through this function *before* the spec is built, so
/// the budget bounds what is allocated rather than reporting what was.
fn charge_spec_bytes(spec_bytes: &mut usize, amount: usize) -> Result<(), ComposeError> {
    *spec_bytes = spec_bytes
        .checked_add(amount)
        .filter(|bytes| *bytes <= MAX_RUNTIME_SPEC_BYTES)
        .ok_or_else(|| {
            runtime_error(
                "compose_runtime_limit",
                "the runtime specification memory budget is exceeded".to_owned(),
                "$.plan",
            )
        })?;
    Ok(())
}

/// Estimates the bytes a network or volume spec materializes.
///
/// The Engine name and its operation identifier are generated from the model, so
/// they are estimated here without building either. The label map is the large
/// part: every user label is cloned into the spec beside the ownership entries.
fn estimate_resource_spec_bytes(
    project: &ComposeProject,
    plan: &ComposePlan,
    key: &str,
    network: bool,
    driver: Option<&str>,
    user_labels: &BTreeMap<String, String>,
) -> usize {
    let name_bytes = estimate_resource_name_bytes(project, key, network);
    let prefix = if network { "network:" } else { "volume:" };
    let mut total = prefix
        .len()
        .saturating_add(name_bytes)
        .saturating_add(name_bytes);
    total = total.saturating_add(driver.map_or(0, str::len));
    total = total.saturating_add(estimate_labels_bytes(
        project,
        &plan.configuration_digest,
        None,
        user_labels,
    ));
    total.saturating_add(64)
}

/// Returns an upper bound on the generated Engine name of a network or volume.
///
/// [`ComposeProject::resource_name`] returns the declared `name:` when it is set
/// and distinct from the Compose key, and `<project>_<key>` otherwise. Both
/// lengths are compared so the bound holds whichever spelling the model takes.
fn estimate_resource_name_bytes(project: &ComposeProject, key: &str, network: bool) -> usize {
    let declared = if network {
        project.networks.get(key)
    } else {
        project.volumes.get(key)
    }
    .map(|resource| resource.name.as_str())
    .filter(|name| !name.is_empty() && *name != key);
    let derived = project
        .name
        .len()
        .saturating_add(1)
        .saturating_add(key.len());
    declared.map_or(derived, |name| name.len().max(derived))
}

/// Estimates the bytes an ownership label map materializes.
fn estimate_labels_bytes(
    project: &ComposeProject,
    digest: &str,
    service: Option<&str>,
    user_labels: &BTreeMap<String, String>,
) -> usize {
    let mut total = 0usize;
    for (key, value) in user_labels {
        total = total.saturating_add(key.len() + value.len() + 2);
    }
    total = total.saturating_add(COMPOSE_PROJECT_LABEL.len() + project.name.len() + 2);
    total = total.saturating_add(COMPOSE_VERSION_LABEL.len() + COMPOSE_VERSION_VALUE.len() + 2);
    total = total.saturating_add(COMPOSE_CONFIG_DIGEST_LABEL.len() + digest.len() + 2);
    if let Some(service) = service {
        total = total.saturating_add(COMPOSE_SERVICE_LABEL.len() + service.len() + 2);
    }
    total
}

/// Estimates the fields one generated container spec adds beyond its service.
///
/// A container name, its operation identifier, and the ownership labels are
/// generated per replica rather than copied from the service definition, so
/// [`estimate_spec_bytes`] cannot see them. They are charged here, before the
/// first replica of the service is built: a service with a very large replica
/// count materializes one name and one label map per replica.
fn generated_replica_bytes(
    project: &ComposeProject,
    plan: &ComposePlan,
    service_name: &str,
    service: &ComposeProjectService,
) -> usize {
    // `<project>-<service>-<replica>`, or the fixed `container_name`. The
    // twelve-byte allowance covers the two separators and the longest `u32`
    // replica number.
    let name_bytes = service.container_name.as_ref().map_or_else(
        || {
            project
                .name
                .len()
                .saturating_add(service_name.len())
                .saturating_add(12)
        },
        String::len,
    );
    // The name is kept on the spec and again inside `container:<name>`.
    let mut total = name_bytes.saturating_mul(2);
    total = total.saturating_add(estimate_labels_bytes(
        project,
        &plan.configuration_digest,
        Some(service_name),
        &service.labels,
    ));
    total = total.saturating_add(COMPOSE_CONTAINER_NUMBER_LABEL.len() + 10 + 2);
    total = total.saturating_add(COMPOSE_ONEOFF_LABEL.len() + COMPOSE_ONEOFF_VALUE.len() + 2);
    if !service.depends_on.is_empty() {
        let names = service
            .depends_on
            .iter()
            .map(|dependency| dependency.service.len())
            .sum::<usize>();
        total = total
            .saturating_add(COMPOSE_DEPENDS_ON_LABEL.len() + names + service.depends_on.len() + 2);
    }
    // The primary-network label carries the first attachment's Engine name.
    let network_bytes = service.networks.first().map_or_else(
        || estimate_resource_name_bytes(project, crate::COMPOSE_DEFAULT_NETWORK_KEY, true),
        |network| estimate_resource_name_bytes(project, &network.name, true),
    );
    total = total.saturating_add(COMPOSE_NETWORK_LABEL.len() + network_bytes + 2);
    total.saturating_add(64)
}

/// This is deliberately a cheap upper-bound-ish count of the strings the spec
/// copies, not an exact allocator measurement: the point is to reject a project
/// whose aggregate specs would be enormous before the first one is built. Every
/// variable-length member of the service is counted, because omitting one lets a
/// document with a huge value in that field bypass the budget while the fields
/// that were counted stay small. Members the binding *resolves* — a network
/// attachment's Engine name and a volume mount's Engine name — are counted at
/// their resolved length, so a declared `name:` longer than the declaring key
/// cannot slip past the budget.
#[allow(
    clippy::too_many_lines,
    reason = "one flat enumeration of every service field is the clearest way to prove none is omitted"
)]
fn estimate_spec_bytes(
    project: &ComposeProject,
    service_name: &str,
    service: &ComposeProjectService,
) -> usize {
    fn text(total: &mut usize, value: &str) {
        *total = total.saturating_add(value.len());
    }
    #[allow(
        clippy::ref_option,
        reason = "call sites hold `&Option<String>` fields and this only reads them"
    )]
    fn optional(total: &mut usize, value: &Option<String>) {
        if let Some(value) = value {
            text(total, value);
        }
    }
    fn list(total: &mut usize, values: &[String]) {
        for value in values {
            text(total, value);
            *total = total.saturating_add(1);
        }
    }
    fn map(total: &mut usize, values: &BTreeMap<String, String>) {
        for (key, value) in values {
            text(total, key);
            text(total, value);
            *total = total.saturating_add(2);
        }
    }

    let mut total = 0_usize;
    text(&mut total, &service.image);
    list(&mut total, &service.command);
    list(&mut total, &service.entrypoint);
    map(&mut total, &service.environment);
    map(&mut total, &service.labels);
    map(&mut total, &service.sysctls);
    map(&mut total, &service.annotations);
    map(&mut total, &service.storage_opt);
    map(&mut total, &service.tmpfs);
    list(&mut total, &service.profiles);
    list(&mut total, &service.env_file);
    list(&mut total, &service.label_file);
    list(&mut total, &service.expose);
    list(&mut total, &service.extra_hosts);
    list(&mut total, &service.cap_add);
    list(&mut total, &service.cap_drop);
    list(&mut total, &service.dns);
    list(&mut total, &service.dns_search);
    list(&mut total, &service.dns_opt);
    list(&mut total, &service.group_add);
    list(&mut total, &service.security_opt);
    list(&mut total, &service.device_cgroup_rules);
    list(&mut total, &service.external_links);
    list(&mut total, &service.volumes_from);
    for value in [
        &service.container_name,
        &service.pull_policy,
        &service.working_dir,
        &service.user,
        &service.hostname,
        &service.stop_signal,
        &service.platform,
        &service.isolation,
        &service.runtime,
        &service.pid,
        &service.userns_mode,
        &service.network_mode,
        &service.domainname,
        &service.cpuset,
        &service.cgroup_parent,
        &service.ipc,
        &service.mac_address,
        &service.uts,
    ] {
        optional(&mut total, value);
    }
    for port in &service.ports {
        estimate_port_bytes(port, &mut total);
    }
    for mount in &service.volumes {
        text(&mut total, &mount.target);
        // A `volumes:` source is a host path for a bind mount and for tmpfs,
        // but for a volume mount it is the project key resolved through
        // `resource_name`. Charging the key would undercount both a declared
        // `name:` longer than the key and the `<project>_<key>` spelling, so the
        // resolved bound is counted here instead.
        match mount.kind {
            ComposeMountKind::Volume => {
                if let Some(source) = mount.source.as_deref() {
                    total =
                        total.saturating_add(estimate_resource_name_bytes(project, source, false));
                }
            }
            ComposeMountKind::Bind | ComposeMountKind::Tmpfs => {
                optional(&mut total, &mount.source);
            }
        }
        total = total.saturating_add(32);
        if let Some(subtree) = &mount.subtree {
            match subtree {
                ComposeMountSubtree::Bind(bind) => {
                    optional(&mut total, &bind.propagation);
                    optional(&mut total, &bind.selinux);
                }
                ComposeMountSubtree::Volume(volume) => {
                    optional(&mut total, &volume.subpath);
                }
                ComposeMountSubtree::Tmpfs(_) => {}
            }
        }
    }
    for dependency in &service.depends_on {
        text(&mut total, &dependency.service);
        text(&mut total, &dependency.condition);
    }
    if service.networks.is_empty() {
        // A service that declares no network still receives one attachment: the
        // implicit project default, with the service name as its alias. Neither
        // has a service field for the enumeration below to charge.
        total = total
            .saturating_add(estimate_resource_name_bytes(
                project,
                crate::COMPOSE_DEFAULT_NETWORK_KEY,
                true,
            ))
            .saturating_add(service_name.len())
            .saturating_add(2);
    }
    for network in &service.networks {
        // The attachment carries the resolved Engine name, not the key the
        // service declared: `resource_name` returns a declared `name:` or
        // `<project>_<key>`, either of which can be longer than the key.
        total = total
            .saturating_add(estimate_resource_name_bytes(project, &network.name, true))
            .saturating_add(2);
        list(&mut total, &network.aliases);
        // The binding inserts the service name as an alias of every declared
        // network unless a `container_name` replaced it or the document already
        // listed the name.
        if service.container_name.is_none()
            && !network.aliases.iter().any(|alias| alias == service_name)
        {
            text(&mut total, service_name);
        }
    }
    for config in &service.configs {
        text(&mut total, &config.source);
        optional(&mut total, &config.target);
    }
    for secret in &service.secrets {
        text(&mut total, &secret.source);
        optional(&mut total, &secret.target);
    }
    for device in &service.devices {
        text(&mut total, &device.source);
        text(&mut total, &device.target);
        text(&mut total, &device.permissions);
    }
    for limit in &service.ulimits {
        text(&mut total, &limit.name);
    }
    for rule in service.develop.iter().flat_map(|develop| &develop.watch) {
        text(&mut total, &rule.path);
        optional(&mut total, &rule.target);
        if let Some(exec) = &rule.exec {
            list(&mut total, exec);
        }
        list(&mut total, &rule.ignore);
    }
    if let Some(build) = &service.build {
        text(&mut total, &build.context);
        optional(&mut total, &build.dockerfile);
        optional(&mut total, &build.target);
        optional(&mut total, &build.platform);
        optional(&mut total, &build.network);
        map(&mut total, &build.arguments);
        map(&mut total, &build.labels);
        list(&mut total, &build.cache_from);
        list(&mut total, &build.cache_to);
        list(&mut total, &build.ssh);
        list(&mut total, &build.extra_hosts);
        for secret in &build.secrets {
            text(&mut total, &secret.source);
            for value in [&secret.target, &secret.uid, &secret.gid, &secret.mode] {
                optional(&mut total, value);
            }
        }
    }
    if let Some(restart) = &service.restart {
        text(&mut total, &restart.name);
    }
    if let Some(healthcheck) = &service.healthcheck {
        list(&mut total, &healthcheck.test);
        for value in [
            &healthcheck.interval,
            &healthcheck.timeout,
            &healthcheck.start_period,
            &healthcheck.start_interval,
        ] {
            optional(&mut total, value);
        }
    }
    if let Some(logging) = &service.logging {
        text(&mut total, &logging.driver);
        map(&mut total, &logging.options);
    }
    if let Some(blkio) = &service.blkio_config {
        for device in blkio
            .weight_device
            .iter()
            .chain(&blkio.device_read_bps)
            .chain(&blkio.device_read_iops)
            .chain(&blkio.device_write_bps)
            .chain(&blkio.device_write_iops)
        {
            text(&mut total, &device.path);
        }
    }
    if let Some(credential) = &service.credential_spec {
        for value in [&credential.file, &credential.config, &credential.registry] {
            optional(&mut total, value);
        }
    }
    if let Some(deploy) = &service.deploy {
        map(&mut total, &deploy.limits);
        map(&mut total, &deploy.reservations);
        map(&mut total, &deploy.labels);
        optional(&mut total, &deploy.restart_failure_action);
        optional(&mut total, &deploy.endpoint_mode);
        if let Some(placement) = &deploy.placement {
            list(&mut total, &placement.constraints);
            list(&mut total, &placement.preferences);
        }
        for update in [&deploy.update_config, &deploy.rollback_config]
            .into_iter()
            .flatten()
        {
            for value in [
                &update.failure_action,
                &update.max_failure_ratio,
                &update.order,
            ] {
                optional(&mut total, value);
            }
        }
        if let Some(restart) = &deploy.restart_policy {
            text(&mut total, &restart.name);
        }
    }
    total.saturating_add(1024)
}

/// Adds a port's string members to a size counter.
///
/// A port has more strings on the model side than the current spec copies
/// (a protocol and a mode are enums), so this counts the host address and a
/// fixed allowance for the rest rather than pretending the numbers cost nothing.
fn estimate_port_bytes(port: &ComposePort, total: &mut usize) {
    if let Some(host) = &port.host_ip {
        *total = total.saturating_add(host.len());
    }
    *total = total.saturating_add(32);
}

/// Container-create resource values after reconciling both Compose spellings.
struct RuntimeResources {
    memory: Option<i64>,
    memory_reservation: Option<i64>,
    cpus: Option<i64>,
    pids: Option<i64>,
}

fn deploy_resources(
    name: &str,
    service: &ComposeProjectService,
) -> Result<RuntimeResources, ComposeError> {
    let mut result = RuntimeResources {
        memory: service.mem_limit,
        memory_reservation: service.mem_reservation,
        cpus: service.cpus,
        pids: service.pids_limit,
    };
    let Some(deploy) = &service.deploy else {
        return Ok(result);
    };
    for (group, resources) in [
        ("limits", &deploy.limits),
        ("reservations", &deploy.reservations),
    ] {
        for (key, value) in resources {
            let path = format!("$.services.{name}.deploy.resources.{group}.{key}");
            let destination = match (group, key.as_str()) {
                ("limits", "memory") => &mut result.memory,
                ("reservations", "memory") => &mut result.memory_reservation,
                ("limits", "cpus") => &mut result.cpus,
                ("limits", "pids") => &mut result.pids,
                _ => {
                    return Err(runtime_error(
                        "compose_resource_unsupported",
                        format!(
                            "deploy.resources.{group}.{key} cannot be expressed by container create"
                        ),
                        &path,
                    ));
                }
            };
            let parsed = match key.as_str() {
                "memory" => crate::project::parse_size_bytes(value, &path, "compose")?,
                "cpus" => crate::project::parse_cpu_nanos(value, &path, "compose")?,
                "pids" => value.parse::<i64>().map_err(|_| {
                    runtime_error(
                        "compose_invalid_resource",
                        format!("deploy.resources.{group}.{key} must be an integer"),
                        &path,
                    )
                })?,
                _ => unreachable!(),
            };
            if parsed <= 0 {
                return Err(runtime_error(
                    "compose_invalid_resource",
                    format!("deploy.resources.{group}.{key} must be positive"),
                    &path,
                ));
            }
            if destination.is_some_and(|existing| existing != parsed) {
                return Err(runtime_error(
                    "compose_resource_conflict",
                    format!(
                        "deploy.resources.{group}.{key} conflicts with the service-level setting"
                    ),
                    &path,
                ));
            }
            *destination = Some(parsed);
        }
    }
    Ok(result)
}

/// Resolved mount values for one service.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct ComposeMountValues {
    binds: Vec<String>,
    tmpfs: BTreeMap<String, String>,
    secrets: Vec<ComposeSecretDelivery>,
    configs: Vec<ComposeSecretDelivery>,
}

/// Returns the plan operation identifier that creates a network.
#[must_use]
pub fn network_operation_id(name: &str) -> String {
    format!("network:{name}")
}

/// Returns the plan operation identifier that creates a volume.
#[must_use]
pub fn volume_operation_id(name: &str) -> String {
    format!("volume:{name}")
}

/// Returns the plan operation identifier that creates a container.
#[must_use]
pub fn container_operation_id(name: &str) -> String {
    format!("container:{name}")
}

fn resource_labels(
    project: &ComposeProject,
    plan: &ComposePlan,
    service: Option<&str>,
    user_labels: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    let mut labels = user_labels.clone();
    labels.insert(COMPOSE_PROJECT_LABEL.to_owned(), project.name.clone());
    labels.insert(
        COMPOSE_VERSION_LABEL.to_owned(),
        COMPOSE_VERSION_VALUE.to_owned(),
    );
    labels.insert(
        COMPOSE_CONFIG_DIGEST_LABEL.to_owned(),
        plan.configuration_digest.clone(),
    );
    if let Some(service) = service {
        labels.insert(COMPOSE_SERVICE_LABEL.to_owned(), service.to_owned());
    }
    labels
}

fn network_attachments(
    project: &ComposeProject,
    service_name: &str,
    service: &ComposeProjectService,
) -> Result<Vec<ComposeNetworkAttachment>, ComposeError> {
    if service.networks.is_empty() {
        return Ok(vec![ComposeNetworkAttachment {
            network: project.default_network_name(),
            aliases: vec![service_name.to_owned()],
        }]);
    }
    let mut attachments = Vec::with_capacity(service.networks.len());
    for network in &service.networks {
        if !project.networks.contains_key(&network.name) {
            return Err(runtime_error(
                "compose_undeclared_network",
                format!(
                    "service '{service_name}' uses undeclared network '{}'",
                    network.name
                ),
                "$.networks",
            ));
        }
        let mut aliases = network.aliases.clone();
        if service.container_name.is_none() && !aliases.iter().any(|alias| alias == service_name) {
            aliases.insert(0, service_name.to_owned());
        }
        attachments.push(ComposeNetworkAttachment {
            network: project.resource_name(&network.name, true),
            aliases,
        });
    }
    attachments.sort();
    attachments.dedup();
    Ok(attachments)
}

fn port_specs(service: &ComposeProjectService) -> Vec<ComposePortSpec> {
    let mut specs: Vec<ComposePortSpec> = Vec::new();
    for port in &service.ports {
        let container_port = format!("{}/{}", port.target, port.protocol.as_str());
        // Every `ports:` entry asks for a host publication. When the document
        // names no host port, the daemon chooses an ephemeral one — that is what
        // `ports: ["80"]` means, and it is *not* `expose: ["80"]`, which only
        // documents that the container listens and publishes nothing. The old
        // shape collapsed the two by emitting a port spec with no publication.
        let publication = ComposePortPublication {
            host_ip: port.host_ip.clone(),
            host_port: port.published,
        };
        match specs
            .iter_mut()
            .find(|spec| spec.container_port == container_port)
        {
            Some(spec) => {
                if !spec.publications.contains(&publication) {
                    spec.publications.push(publication);
                }
            }
            None => specs.push(ComposePortSpec {
                container_port,
                publications: vec![publication],
            }),
        }
    }
    specs.sort();
    specs
}

// One function per resource kind, in the order Compose's runtime contract
// lists them. Splitting the four kinds out would thread the same project,
// service name and error constructor through four helpers for no reader's
// benefit, so the length is deliberate.
#[allow(clippy::too_many_lines)]
fn mounts(
    project: &ComposeProject,
    service_name: &str,
    service: &ComposeProjectService,
) -> Result<ComposeMountValues, ComposeError> {
    let mut values = ComposeMountValues::default();
    for config in &service.configs {
        let resource = project.configs.get(&config.source).ok_or_else(|| {
            runtime_error(
                "compose_undeclared_config",
                format!(
                    "service '{service_name}' mounts undeclared config '{}'",
                    config.source
                ),
                "$.configs",
            )
        })?;
        if resource.external {
            return Err(runtime_error(
                "compose_external_config_not_attached",
                format!(
                    "service '{service_name}' mounts external config '{}' which cannot be delivered outside Swarm",
                    config.source
                ),
                "$.configs",
            ));
        }
        let file = resource.file.as_ref().ok_or_else(|| {
            runtime_error(
                "compose_config_source_unsupported",
                format!(
                    "config '{}' requires a file source for non-Swarm delivery",
                    config.source
                ),
                "$.configs",
            )
        })?;
        let target = config.target.as_deref().unwrap_or(&config.source);
        let target = if target.starts_with('/') {
            target.to_owned()
        } else {
            format!("/{target}")
        };
        validate_container_target(&target, service_name, "config", "$.configs")?;
        values.configs.push(ComposeSecretDelivery {
            target,
            source: ComposeSecretSource::File(file.clone()),
        });
    }
    for secret in &service.secrets {
        let Some(resource) = project.secrets.get(&secret.source) else {
            return Err(runtime_error(
                "compose_undeclared_secret",
                format!(
                    "service '{service_name}' mounts undeclared secret '{}'",
                    secret.source
                ),
                "$.secrets",
            ));
        };
        // Docker's own non-Swarm Compose does not attach an external secret: it
        // answers "unsupported external secret" and starts nothing. Refusing here
        // is the same answer, and it is the only safe one — silently starting a
        // container whose `/run/secrets/<target>` does not exist is the failure
        // this whole change exists to remove.
        if resource.external {
            return Err(runtime_error(
                "compose_external_secret_not_attached",
                format!(
                    "service '{service_name}' mounts external secret '{}'; Compose does not \
                     attach Engine secrets outside Swarm mode",
                    secret.source
                ),
                "$.secrets",
            ));
        }
        // A short-form reference mounts under the referenced key, which is what
        // `docker compose config` prints as `/run/secrets/<source>`.
        let target = secret_target(secret.target.as_deref(), &secret.source);
        validate_container_target(&target, service_name, "secret", "$.secrets")?;
        let source = match (resource.environment.as_deref(), resource.file.as_deref()) {
            (Some(variable), _) => ComposeSecretSource::Environment(variable.to_owned()),
            (None, Some(file)) => ComposeSecretSource::File(file.to_owned()),
            // The parser requires exactly one source for a managed resource, so
            // reaching here means the project and the declaration disagree.
            (None, None) => {
                return Err(runtime_error(
                    "compose_secret_without_source",
                    format!(
                        "secret '{}' declares neither a file nor an environment variable",
                        secret.source
                    ),
                    "$.secrets",
                ));
            }
        };
        values
            .secrets
            .push(ComposeSecretDelivery { target, source });
    }
    for mount in &service.volumes {
        match mount.kind {
            ComposeMountKind::Tmpfs => {
                // A tmpfs mount is the one kind whose options the request carries
                // verbatim, so the size and mode the document declared are kept
                // instead of being replaced by an empty option set.
                let mut options = String::new();
                if let Some(crate::project::ComposeMountSubtree::Tmpfs(tmpfs)) = &mount.subtree {
                    let mut parts = Vec::new();
                    if let Some(size) = tmpfs.size {
                        parts.push(format!("size={size}"));
                    }
                    if let Some(mode) = tmpfs.mode {
                        // Linux parses a tmpfs `mode=` option as *octal*
                        // (`mm/shmem.c`), so `01777` has to reach the kernel as
                        // `1777`. Emitting the parsed number in decimal wrote
                        // `1023`, which the kernel read as a different mode.
                        parts.push(format!("mode={mode:o}"));
                    }
                    options = parts.join(",");
                }
                values.tmpfs.insert(mount.target.clone(), options);
            }
            ComposeMountKind::Bind => {
                let Some(source) = mount.source.as_deref() else {
                    return Err(runtime_error(
                        "compose_bind_mount_requires_source",
                        format!("service '{service_name}' has a bind mount without a source"),
                        "$.services",
                    ));
                };
                // Propagation and SELinux relabelling are mount *options* on the
                // Engine's bind string. Dropping them silently changed how the
                // host subtree was mounted, so they are carried.
                let mut extra = Vec::new();
                if let Some(crate::project::ComposeMountSubtree::Bind(bind)) = &mount.subtree {
                    if let Some(selinux) = &bind.selinux {
                        extra.push(selinux.as_str());
                    }
                    if let Some(propagation) = &bind.propagation {
                        extra.push(propagation.as_str());
                    }
                }
                values.binds.push(bind_entry(
                    source,
                    &mount.target,
                    mount.read_only,
                    &extra,
                    service_name,
                )?);
            }
            ComposeMountKind::Volume => {
                // A volume's `nocopy` and `subpath` have no spelling in the
                // Engine's bind-string mount, and inventing one would silently
                // change which bytes the container sees. Refusing names the knob.
                if let Some(crate::project::ComposeMountSubtree::Volume(volume)) = &mount.subtree
                    && (volume.nocopy.is_some() || volume.subpath.is_some())
                {
                    return Err(runtime_error(
                        "compose_mount_option_unsupported",
                        format!(
                            "service '{service_name}' mounts a volume with 'nocopy' or 'subpath'; \
                             neither can be expressed in a bind-string mount"
                        ),
                        "$.services",
                    ));
                }
                match mount.source.as_deref() {
                    // An anonymous volume is addressed by its target alone. A
                    // read-only anonymous volume has no spelling here: `target:ro`
                    // would be read as a source and a target, which is a
                    // different mount.
                    None if mount.read_only => {
                        return Err(runtime_error(
                            "compose_mount_option_unsupported",
                            format!(
                                "service '{service_name}' declares a read-only anonymous volume at \
                                 '{}'; a bind-string mount cannot express it",
                                mount.target
                            ),
                            "$.services",
                        ));
                    }
                    None => {
                        validate_container_target(
                            &mount.target,
                            service_name,
                            "volume",
                            "$.volumes",
                        )?;
                        values.binds.push(mount.target.clone());
                    }
                    Some(source) => {
                        let Some(resource) = project.volumes.get(source) else {
                            return Err(runtime_error(
                                "compose_undeclared_volume",
                                format!(
                                    "service '{service_name}' mounts undeclared volume '{source}'"
                                ),
                                "$.volumes",
                            ));
                        };
                        if resource.external {
                            return Err(runtime_error(
                                "compose_external_volume_not_attached",
                                format!(
                                    "service '{service_name}' mounts external volume '{source}'; \
                                     the bounded create slice does not attach external volumes"
                                ),
                                "$.volumes",
                            ));
                        }
                        let resolved = project.resource_name(source, false);
                        values.binds.push(bind_entry(
                            &resolved,
                            &mount.target,
                            mount.read_only,
                            &[],
                            service_name,
                        )?);
                    }
                }
            }
        }
    }
    Ok(values)
}

/// Where a `secrets:` entry appears inside the container.
///
/// `/run/secrets/` unless the document gave an absolute `target`, which Compose
/// allows and which is the only way to place a secret outside that directory.
/// `None` is the short `- source` form, whose name is the referenced key.
fn secret_target(target: Option<&str>, source: &str) -> String {
    let Some(target) = target else {
        return format!("/run/secrets/{source}");
    };
    if target.starts_with('/') {
        return target.to_owned();
    }
    let name = if target.is_empty() { source } else { target };
    format!("/run/secrets/{name}")
}

/// Builds one `source:target[:option,...]` bind string.
///
/// `:` separates the three fields in the Engine's spelling, so neither a source
/// nor a target may contain one: `C:\\data:/data` or `name:with:colon` would
/// be read as three fields and silently name a different mount. A backslash,
/// NUL, or control character is refused for the same reason — it either renames
/// the path on another platform or is a delimiter in a request field.
fn bind_entry(
    source: &str,
    target: &str,
    read_only: bool,
    extra_options: &[&str],
    service_name: &str,
) -> Result<String, ComposeError> {
    validate_container_target(target, service_name, "mount", "$.volumes")?;
    if source.is_empty() {
        return Err(runtime_error(
            "compose_invalid_mount",
            format!("service '{service_name}' has a mount with an empty source"),
            "$.services",
        ));
    }
    if let Some(character) = source
        .chars()
        .find(|character| *character == ':' || *character == '\\' || character.is_control())
    {
        return Err(runtime_error(
            "compose_invalid_mount",
            format!(
                "service '{service_name}' has a mount source containing the unsupported \
                 character {character:?}"
            ),
            "$.services",
        ));
    }
    let mut options: Vec<&str> = Vec::new();
    if read_only {
        options.push("ro");
    }
    options.extend(extra_options.iter().copied());
    if options.is_empty() {
        Ok(format!("{source}:{target}"))
    } else {
        Ok(format!("{source}:{target}:{}", options.join(",")))
    }
}

/// Rejects a container path that cannot be expressed as one request field.
fn validate_container_target(
    target: &str,
    service_name: &str,
    kind: &str,
    field: &str,
) -> Result<(), ComposeError> {
    if target.trim().is_empty()
        || target.contains(['\\', ':'])
        || target.chars().any(char::is_control)
    {
        return Err(runtime_error(
            "compose_invalid_mount",
            format!(
                "service '{service_name}' has a {kind} target containing a delimiter or control \
                 character"
            ),
            field,
        ));
    }
    Ok(())
}

fn runtime_error(code: &str, message: String, path: &str) -> ComposeError {
    ComposeError::new(code, message, None, path.to_owned())
}

#[cfg(test)]
mod tests {
    use super::{
        ComposeRuntime, MAX_RUNTIME_SPEC_BYTES, charge_spec_bytes, container_operation_id,
        estimate_resource_spec_bytes, generated_replica_bytes, network_operation_id,
    };
    use crate::{
        ComposeMount, ComposeMountKind, ComposePlanOptions, ComposePlanPolicy, ComposePlanner,
        ComposeProject, ComposeProjectOptions, InterpolationValues,
    };

    fn project(source: &str) -> ComposeProject {
        ComposeProject::parse_yaml(
            source,
            "compose.yaml",
            &InterpolationValues::new(),
            ComposeProjectOptions::default(),
        )
        .expect("project")
    }

    fn bind(source: &str) -> Result<ComposeRuntime, crate::ComposeError> {
        let project = project(source);
        let plan = ComposePlanner::create(
            &project,
            ComposePlanOptions::default()
                .with_policy(ComposePlanPolicy::permissive())
                .with_default_network(true),
        )
        .expect("plan");
        ComposeRuntime::bind(&project, &plan)
    }

    #[test]
    fn binding_is_deterministic_and_ordered_by_dependency() {
        let source = "name: demo\nservices:\n  db:\n    image: postgres:16\n  app:\n    image: alpine:3.20\n    depends_on: [db]\n";
        let first = bind(source).expect("binding");
        let second = bind(source).expect("binding");
        assert_eq!(first, second);
        assert_eq!(
            first
                .containers()
                .iter()
                .map(|container| container.name.as_str())
                .collect::<Vec<_>>(),
            ["demo-db-1", "demo-app-1"]
        );
        assert_eq!(
            first
                .network(&network_operation_id("demo_default"))
                .expect("default network")
                .name,
            "demo_default"
        );
    }

    #[test]
    fn ownership_labels_identify_project_service_and_digest() {
        let runtime = bind("name: demo\nservices:\n  app:\n    image: alpine\n").expect("binding");
        let container = runtime
            .container(&container_operation_id("demo-app-1"))
            .expect("app");
        let digest = runtime.configuration_digest.clone();
        assert_eq!(
            container.labels.get("com.docker.compose.project"),
            Some(&"demo".to_owned())
        );
        assert_eq!(
            container.labels.get("com.docker.compose.service"),
            Some(&"app".to_owned())
        );
        assert_eq!(
            container.labels.get("com.docker.compose.container-number"),
            Some(&"1".to_owned())
        );
        assert_eq!(
            container.labels.get("com.docker.compose.oneoff"),
            Some(&"False".to_owned())
        );
        assert_eq!(
            container.labels.get("com.neotales.compose.config-digest"),
            Some(&digest)
        );
        assert_eq!(
            container.labels.get("com.docker.compose.network"),
            Some(&"demo_default".to_owned())
        );
    }

    #[test]
    fn default_network_is_created_only_when_a_service_uses_it() {
        let runtime =
            bind("name: demo\nservices:\n  app:\n    image: alpine\n    networks: [front]\nnetworks:\n  front: {}\n")
                .expect("binding");
        assert!(
            runtime
                .networks
                .contains_key(&network_operation_id("demo_front"))
        );
        assert!(
            !runtime
                .networks
                .contains_key(&network_operation_id("demo_default"))
        );
    }

    #[test]
    fn a_declared_default_network_is_bound_even_when_no_service_implicitly_uses_it() {
        // The planner creates a declared `default` network because the project
        // owns it, whether or not any service attaches implicitly. The binder
        // used to skip it whenever `uses_default_network()` was false, leaving a
        // planned operation with no spec.
        let runtime = bind(
            "name: demo\nservices:\n  app:\n    image: alpine\n    networks: [front]\nnetworks:\n  default: {driver: bridge}\n  front: {}\n",
        )
        .expect("binding");
        assert!(
            runtime
                .network(&network_operation_id("demo_default"))
                .is_some()
        );
    }

    #[test]
    fn a_redacted_value_mutated_between_plan_and_bind_is_rejected() {
        let project = project(
            "name: demo\nservices:\n  app:\n    image: alpine\n    environment:\n      TOKEN: original\n",
        );
        let plan = ComposePlanner::create(
            &project,
            ComposePlanOptions::default()
                .with_policy(ComposePlanPolicy::permissive())
                .with_default_network(true),
        )
        .expect("plan");
        ComposeRuntime::bind(&project, &plan).expect("binding");
        let mut mutated = project.clone();
        mutated
            .services
            .get_mut("app")
            .expect("app")
            .environment
            .insert("TOKEN".to_owned(), "changed".to_owned());
        // The public digest covers the redacted document, so it is unchanged.
        assert_eq!(
            crate::ComposeConfigRenderer::digest(&mutated),
            plan.configuration_digest
        );
        let error = ComposeRuntime::bind(&mutated, &plan).expect_err("mutated value");
        assert_eq!(error.code(), "compose_runtime_digest_mismatch");
    }

    #[test]
    fn resetting_a_command_and_declaring_an_empty_one_are_different_bindings() {
        // `command: null` resets the image's command and `command: []` declares
        // an empty argv. The rendered document prints neither key, so the public
        // digest cannot tell them apart; the concrete projection carries the
        // declaration and reset bits, and that is what refuses the switch.
        let declared =
            project("name: demo\nservices:\n  app:\n    image: alpine\n    command: []\n");
        let plan = ComposePlanner::create(
            &declared,
            ComposePlanOptions::default().with_default_network(true),
        )
        .expect("plan");
        let reset =
            project("name: demo\nservices:\n  app:\n    image: alpine\n    command: null\n");
        assert_eq!(
            crate::ComposeConfigRenderer::digest(&reset),
            plan.configuration_digest,
            "the redacted document is the same for both spellings"
        );
        let error = ComposeRuntime::bind(&reset, &plan).expect_err("command state changed");
        assert_eq!(error.code(), "compose_runtime_digest_mismatch");
    }

    #[test]
    fn network_and_volume_specs_are_charged_before_they_are_built() {
        let project = project(
            "name: demo\nnetworks:\n  private:\n    labels:\n      owner: platform\nvolumes:\n  data:\n    labels:\n      owner: platform\nservices:\n  app:\n    image: alpine\n    networks: [private]\n    volumes: ['data:/data']\n",
        );
        let plan = ComposePlanner::create(&project, ComposePlanOptions::default()).expect("plan");
        let network = estimate_resource_spec_bytes(
            &project,
            &plan,
            "private",
            true,
            None,
            &project.networks["private"].labels,
        );
        let volume = estimate_resource_spec_bytes(
            &project,
            &plan,
            "data",
            false,
            None,
            &project.volumes["data"].labels,
        );
        // Each estimate carries the user label and the generated Engine name,
        // so neither can be smaller than the label text it clones.
        for estimate in [network, volume] {
            assert!(estimate > "owner".len() + "platform".len());
        }
        // One budget covers both, and it is charged before either spec exists.
        let mut used = MAX_RUNTIME_SPEC_BYTES - network - volume;
        charge_spec_bytes(&mut used, network).expect("network fits");
        charge_spec_bytes(&mut used, volume).expect("volume fits");
        assert!(charge_spec_bytes(&mut used, 1).is_err());
    }

    #[test]
    fn generated_replica_names_and_labels_are_charged_against_the_budget() {
        // The service definition alone fits: a thousand replicas of a ~15.5 KiB
        // spec sit under the 16 MiB budget. What pushes the binding over is the
        // per-replica *generated* material — the container name, its operation
        // identifier, and the ownership label map — none of which the service
        // definition contains. Charging only the definition would let the
        // binding materialize a thousand of each and then refuse nothing.
        let mut source = String::from(
            "name: demo\nservices:\n  app:\n    image: alpine\n    scale: 1000\n    environment:\n      BLOB: \"",
        );
        source.push_str(&"x".repeat(15_500));
        source.push_str("\"\n");
        let bounded = project(&source);
        let service = bounded.service("app").expect("app");
        let generated = generated_replica_bytes(
            &bounded,
            &ComposePlanner::create(&bounded, ComposePlanOptions::default()).expect("plan"),
            "app",
            service,
        );
        assert!(
            generated > bounded.container_name("app", 1000).len() * 2,
            "the generated name and the label map are both charged"
        );
        let error = bind(&source).expect_err("generated replica material");
        assert_eq!(error.code(), "compose_runtime_limit");
    }

    #[test]
    fn resolved_network_attachment_names_are_charged_before_replicas_materialize() {
        // The service definition is tiny: one image and two short network keys.
        // Each replica's attachment, however, carries the Engine name its
        // declared `name:` resolves to. Charging the map key instead of that
        // resolved name would let every replica clone a multi-megabyte string
        // before the budget noticed.
        let resolved = "n".repeat(1536 * 1024);
        // The service's network list is sorted by key, and the primary-network
        // label always carries the first entry's name, so the oversized name is
        // declared under a key that sorts last: the label stays small and only
        // the attachment's own resolved name can push the replica over.
        let source = format!(
            "name: demo\n\
             networks:\n  front: {{}}\n  zback:\n    name: {resolved}\n\
             services:\n  app:\n    image: alpine\n    scale: 12\n    networks: [front, zback]\n"
        );
        assert!(source.len() < crate::MAX_COMPOSE_SOURCE_BYTES);
        let error = bind(&source).expect_err("resolved attachment names");
        assert_eq!(error.code(), "compose_runtime_limit");
    }

    #[test]
    fn resolved_volume_names_are_charged_before_replicas_materialize() {
        // The same shape for a volume mount: the mount's bind string names the
        // resolved Engine volume, not the key the service declared, and each
        // replica copies that string into its spec.
        let resolved = "v".repeat(1536 * 1024);
        let source = format!(
            "name: demo\n\
             volumes:\n  data:\n    name: {resolved}\n\
             services:\n  app:\n    image: alpine\n    scale: 12\n    volumes:\n      - \"data:/data\"\n"
        );
        assert!(source.len() < crate::MAX_COMPOSE_SOURCE_BYTES);
        let error = bind(&source).expect_err("resolved volume names");
        assert_eq!(error.code(), "compose_runtime_limit");
    }

    #[test]
    fn a_spec_larger_than_the_byte_budget_fails_before_materializing_replicas() {
        let mut source = String::from(
            "name: demo\nservices:\n  app:\n    image: alpine\n    scale: 6\n    environment:\n      BLOB: \"",
        );
        source.push_str(&"x".repeat(3 * 1024 * 1024));
        source.push_str("\"\n");
        let project = project(&source);
        let plan = ComposePlanner::create(
            &project,
            ComposePlanOptions::default()
                .with_policy(ComposePlanPolicy::permissive())
                .with_default_network(true),
        )
        .expect("plan");
        let error = ComposeRuntime::bind(&project, &plan).expect_err("oversized specs");
        assert_eq!(error.code(), "compose_runtime_limit");
    }

    #[test]
    fn a_tmpfs_octal_mode_is_emitted_as_octal() {
        let runtime = bind(
            "name: demo\nservices:\n  app:\n    image: alpine\n    volumes:\n      - type: tmpfs\n        target: /x\n        tmpfs:\n          mode: 01777\n",
        )
        .expect("binding");
        let container = runtime
            .container(&container_operation_id("demo-app-1"))
            .expect("app");
        // `01777` on a tmpfs mount is an octal mode, and the kernel parses the
        // `mode=` option as octal too (`mm/shmem.c`). The request therefore
        // carries `1777`, not the decimal value `1023` the document parses to.
        assert_eq!(
            container.tmpfs.get("/x").map(String::as_str),
            Some("mode=1777")
        );
    }

    #[test]
    fn undeclared_network_and_volume_are_rejected_before_any_request() {
        let network =
            bind("name: demo\nservices:\n  app:\n    image: alpine\n    networks: [missing]\n")
                .expect_err("undeclared network");
        assert_eq!(network.code(), "compose_undeclared_network");
        let volume =
            bind("name: demo\nservices:\n  app:\n    image: alpine\n    volumes: ['data:/data']\n")
                .expect_err("undeclared volume");
        assert_eq!(volume.code(), "compose_undeclared_volume");
    }

    #[test]
    fn ports_binds_and_tmpfs_map_to_typed_request_values() {
        let runtime = bind(
            "name: demo\nservices:\n  app:\n    image: alpine\n    ports:\n      - '8080:80'\n      - '90/udp'\n    volumes:\n      - data:/data:ro\n      - type: tmpfs\n        target: /scratch\nvolumes:\n  data: {}\n",
        )
        .expect("binding");
        let container = runtime
            .container(&container_operation_id("demo-app-1"))
            .expect("app");
        assert_eq!(
            container.exposed_ports(),
            ["80/tcp".to_owned(), "90/udp".to_owned()]
        );
        // Both entries come from `ports:`, so both ask for a host publication:
        // `8080:80` fixes the host port and `90/udp` asks the daemon for one.
        // Neither is `expose:`, which publishes nothing.
        assert_eq!(container.published_ports().len(), 2);
        assert_eq!(container.binds, ["demo_data:/data:ro".to_owned()]);
        assert_eq!(container.tmpfs.keys().collect::<Vec<_>>(), vec!["/scratch"]);
    }

    #[test]
    fn bind_mount_requires_an_explicit_source() {
        let mut project = project("name: demo\nservices:\n  app:\n    image: alpine\n");
        let mut service = project.service("app").expect("app").clone();
        service.volumes.push(ComposeMount {
            kind: ComposeMountKind::Bind,
            source: None,
            target: "/data".to_owned(),
            read_only: false,
            subtree: None,
            short_form: false,
        });
        project.services.insert("app".to_owned(), service);
        let plan = ComposePlanner::create(
            &project,
            ComposePlanOptions::default().with_policy(ComposePlanPolicy::permissive()),
        )
        .expect("plan");
        let error = ComposeRuntime::bind(&project, &plan).expect_err("bind without source");
        assert_eq!(error.code(), "compose_bind_mount_requires_source");
    }

    #[test]
    fn a_plan_without_the_default_network_operation_is_rejected() {
        let project = project("name: demo\nservices:\n  app:\n    image: alpine\n");
        let plan = ComposePlanner::create(
            &project,
            ComposePlanOptions::default().with_policy(ComposePlanPolicy::permissive()),
        )
        .expect("plan");
        let error = ComposeRuntime::bind(&project, &plan).expect_err("missing default network");
        assert_eq!(error.code(), "compose_runtime_unplanned_network");
    }

    /// The resource limits, devices, and namespace modes reach the request spec
    /// with nothing left to decide. `cpus` is the one rename — the document
    /// spells it as a fraction of a CPU and the request field is a nano-CPU
    /// count — and `cpuset` is the other, because that is the Engine's spelling
    /// of the same thing.
    #[test]
    fn resource_limits_devices_and_namespace_modes_reach_the_spec() {
        let runtime = bind(
            "name: demo
services:
  app:
    image: alpine
    mem_limit: 512m
    mem_swappiness: 60
    memswap_limit: 1g
    cpus: 0.5
    cpu_shares: 73
    cpuset: \"0,1\"
    pids_limit: 100
    oom_kill_disable: true
    oom_score_adj: 500
    devices:
      - \"/dev/sda\"
    device_cgroup_rules:
      - \"c 1:3 mr\"
    ipc: host
    uts: host
    mac_address: 02:42:ac:11:00:02
    cgroup_parent: m-executor-abcd
    storage_opt:
      size: 10G
    volumes_from:
      - container:elsewhere
    external_links:
      - redis
",
        )
        .expect("binding");
        let container = runtime
            .container(&container_operation_id("demo-app-1"))
            .expect("app");
        assert_eq!(container.mem_limit, Some(512 * 1024 * 1024));
        assert_eq!(container.mem_swappiness, Some(60));
        assert_eq!(container.memswap_limit, Some(1024 * 1024 * 1024));
        assert_eq!(container.nano_cpus, Some(500_000_000));
        assert_eq!(container.cpu_shares, Some(73));
        assert_eq!(container.cpuset_cpus.as_deref(), Some("0,1"));
        assert_eq!(container.pids_limit, Some(100));
        assert!(container.oom_kill_disable);
        assert_eq!(container.oom_score_adj, Some(500));
        assert_eq!(container.devices[0].target, "/dev/sda");
        assert_eq!(container.device_cgroup_rules, ["c 1:3 mr"]);
        assert_eq!(container.ipc_mode.as_deref(), Some("host"));
        assert_eq!(container.uts_mode.as_deref(), Some("host"));
        assert_eq!(container.mac_address.as_deref(), Some("02:42:ac:11:00:02"));
        assert_eq!(container.cgroup_parent.as_deref(), Some("m-executor-abcd"));
        assert_eq!(
            container.storage_opt.get("size").map(String::as_str),
            Some("10G")
        );
        assert_eq!(container.volumes_from, ["container:elsewhere"]);
        assert_eq!(container.external_links, ["redis"]);
        // Nothing the Engine request cannot express is dropped on the way here:
        // a caller has to be able to refuse these by name.
        assert_eq!(container.mem_reservation, None);
        assert!(container.blkio_config.is_none());
        assert!(container.credential_spec.is_none());
    }
}
