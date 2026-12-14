//! Typed, daemon-free Compose operation execution boundary.
//!
//! The executor deliberately knows nothing about Bollard or a process.  A
//! caller supplies one operation sink (a Compose adapter uses the public
//! `neotales-docker` facade; tests use a deterministic recorder).  This keeps
//! planning, ordering, cancellation checks, and rollback policy in the Compose
//! crate while leaving transport and stream ownership at the facade boundary.

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use crate::{ComposeError, ComposePlan, ComposePlanOperation, ComposePlanOperationKind};

/// A boxed future returned by a Compose operation sink.
pub type ComposeOperationFuture<'a, T> =
    Pin<Box<dyn Future<Output = Result<T, ComposeExecutionError>> + Send + 'a>>;

/// What happened when a created resource was removed during rollback.
#[derive(Clone, Eq, PartialEq)]
pub struct ComposeRollbackOutcome {
    /// Rollback operation identifier, derived from the create it undoes.
    pub operation_id: String,
    /// The error the sink reported, if the removal failed.
    pub error: Option<ComposeExecutionError>,
}

impl ComposeRollbackOutcome {
    /// Creates a successful rollback outcome.
    #[must_use]
    pub fn succeeded(operation_id: impl Into<String>) -> Self {
        Self {
            operation_id: operation_id.into(),
            error: None,
        }
    }

    /// Creates a failed rollback outcome.
    #[must_use]
    pub fn failed(operation_id: impl Into<String>, error: ComposeExecutionError) -> Self {
        Self {
            operation_id: operation_id.into(),
            error: Some(error),
        }
    }

    /// Returns whether the removal succeeded.
    #[must_use]
    pub fn is_ok(&self) -> bool {
        self.error.is_none()
    }
}

/// Metadata-only `Debug`: the nested error's raw text is never printed.
impl std::fmt::Debug for ComposeRollbackOutcome {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ComposeRollbackOutcome")
            .field("operation_id", &self.operation_id)
            .field("ok", &self.is_ok())
            .field("error", &self.error)
            .finish()
    }
}

/// A safe error raised while applying a Compose plan.
///
/// `#[non_exhaustive]` and accessor-based: the structured completed operations
/// and rollback outcomes are additive, and a caller reads them rather than
/// constructing the value with a struct literal.
#[derive(Clone, Default, Eq, PartialEq)]
#[non_exhaustive]
pub struct ComposeExecutionError {
    code: String,
    message: String,
    raw: Option<String>,
    completed: Vec<ComposeOperationResult>,
    rollback: Vec<ComposeRollbackOutcome>,
    remaining_operations: Vec<String>,
}

impl ComposeExecutionError {
    /// Creates a safe execution error.
    #[must_use]
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            raw: None,
            completed: Vec::new(),
            rollback: Vec::new(),
            remaining_operations: Vec::new(),
        }
    }

    /// Attaches unmodified lower-layer error text for caller-owned raw output.
    ///
    /// The text is never included in [`Self::message`], never printed by
    /// [`std::fmt::Debug`], and is not used to build diagnostics; a caller that
    /// renders raw errors decides whether to print it. Values that could contain
    /// secrets must not be attached.
    #[must_use]
    pub fn with_raw(mut self, raw: impl Into<String>) -> Self {
        self.raw = Some(raw.into());
        self
    }

    /// Attaches the operations that had completed before the failure.
    #[must_use]
    pub fn with_completed(mut self, completed: Vec<ComposeOperationResult>) -> Self {
        self.completed = completed;
        self
    }

    /// Attaches the outcomes of the rollback attempts.
    #[must_use]
    pub fn with_rollback(mut self, rollback: Vec<ComposeRollbackOutcome>) -> Self {
        self.rollback = rollback;
        self
    }

    /// Attaches the identifiers of selected operations that never ran.
    #[must_use]
    pub fn with_remaining_operations(mut self, remaining: Vec<String>) -> Self {
        self.remaining_operations = remaining;
        self
    }

    /// Returns the stable error code.
    #[must_use]
    pub fn code(&self) -> &str {
        &self.code
    }

    /// Returns the safe human-readable message.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }

    /// Returns the unmodified lower-layer error text, when one was attached.
    #[must_use]
    pub fn raw(&self) -> Option<&str> {
        self.raw.as_deref()
    }

    /// Returns the operations that had completed before the failure.
    ///
    /// The primary error is retained alongside this record rather than replaced
    /// by it: a caller needs both what failed and what had already happened, and
    /// discarding either makes a partial application impossible to reconcile.
    #[must_use]
    pub fn completed(&self) -> &[ComposeOperationResult] {
        &self.completed
    }

    /// Returns what the rollback attempts did, when rollback was enabled.
    #[must_use]
    pub fn rollback_outcomes(&self) -> &[ComposeRollbackOutcome] {
        &self.rollback
    }

    /// Returns the identifiers of selected operations that never executed.
    ///
    /// On a cancellation this includes the operation the executor stopped
    /// before; on a failure it starts at the operation after the one that
    /// failed. Together with [`Self::completed`] and [`Self::rollback_outcomes`],
    /// a caller can reconcile exactly what succeeded, what was undone, what
    /// failed, and what never ran.
    #[must_use]
    pub fn remaining_operations(&self) -> &[String] {
        &self.remaining_operations
    }
}

/// Metadata-only `Debug`: `raw` is lower-layer text that may echo a secret, so
/// it is reported as present or absent and never printed.
impl std::fmt::Debug for ComposeExecutionError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ComposeExecutionError")
            .field("code", &self.code)
            .field("message", &self.message)
            .field("has_raw", &self.raw.is_some())
            .field("completed", &self.completed.len())
            .field("rollback", &self.rollback)
            .field("remaining", &self.remaining_operations.len())
            .finish()
    }
}

impl std::fmt::Display for ComposeExecutionError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for ComposeExecutionError {}

impl From<ComposeError> for ComposeExecutionError {
    fn from(error: ComposeError) -> Self {
        Self::new(error.code(), error.message())
    }
}

const _: fn() = || {
    fn assert_error_bounds<T: std::error::Error + Send + Sync + 'static>() {}
    assert_error_bounds::<ComposeExecutionError>();
};

/// Result of applying one explicit operation.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct ComposeOperationResult {
    /// Operation identifier that was executed.
    pub operation_id: String,
    /// Resource name affected by the operation.
    pub resource_name: String,
    /// Whether the sink created a new resource.
    pub created: bool,
}

impl ComposeOperationResult {
    /// Creates a successful operation result.
    #[must_use]
    pub fn new(operation: &ComposePlanOperation, created: bool) -> Self {
        Self {
            operation_id: operation.id.clone(),
            resource_name: operation.resource_name.clone(),
            created,
        }
    }
}

/// A typed destination for one plan operation.
///
/// Implementations must return an unsupported-operation error rather than
/// silently emulating an operation with a shell or an unrelated Engine call.
pub trait ComposeOperationSink {
    /// Executes one operation.
    fn execute<'a>(
        &'a self,
        operation: &'a ComposePlanOperation,
    ) -> ComposeOperationFuture<'a, ComposeOperationResult>;
}

/// Cooperative cancellation and rollback policy for the executor.
#[derive(Clone)]
pub struct ComposeExecutionOptions {
    /// Optional callback checked before each operation.
    pub is_cancelled: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
    /// Remove resources created by the current invocation when a later step
    /// fails or cancellation is observed.
    pub rollback_on_failure: bool,
}

impl ComposeExecutionOptions {
    /// Creates options with rollback enabled and no cancellation callback.
    #[must_use]
    pub fn new() -> Self {
        Self {
            is_cancelled: None,
            rollback_on_failure: true,
        }
    }

    /// Adds one cooperative cancellation callback.
    #[must_use]
    pub fn with_cancellation(mut self, callback: Arc<dyn Fn() -> bool + Send + Sync>) -> Self {
        self.is_cancelled = Some(callback);
        self
    }

    /// Enables or disables rollback for this invocation.
    #[must_use]
    pub const fn with_rollback(mut self, enabled: bool) -> Self {
        self.rollback_on_failure = enabled;
        self
    }
}

impl Default for ComposeExecutionOptions {
    /// The same value [`Self::new`] returns.
    ///
    /// A derived `Default` would leave `rollback_on_failure` at `false`, so
    /// `ComposeExecutionOptions::default()` and `new()` described two different
    /// policies and a caller picking the "obvious" one silently got no rollback.
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for ComposeExecutionOptions {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ComposeExecutionOptions")
            .field("has_cancellation", &self.is_cancelled.is_some())
            .field("rollback_on_failure", &self.rollback_on_failure)
            .finish()
    }
}

/// Executes local Compose plans through a typed operation sink.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ComposeExecutor;

impl ComposeExecutor {
    /// Applies non-destructive operations and starts declared containers.
    ///
    /// # Errors
    ///
    /// Returns a sink error or cancellation. If rollback is enabled, only
    /// resources successfully created by this invocation are removed in
    /// reverse order.
    #[allow(
        clippy::result_large_err,
        reason = "the structured failure record is the result a caller reconciles"
    )]
    pub async fn apply<S>(
        sink: &S,
        plan: &ComposePlan,
        options: &ComposeExecutionOptions,
    ) -> Result<Vec<ComposeOperationResult>, ComposeExecutionError>
    where
        S: ComposeOperationSink + ?Sized,
    {
        execute_selected(sink, plan, options, |operation| !operation.destructive).await
    }

    /// Creates resources and containers without starting them.
    ///
    /// # Errors
    ///
    /// Returns a sink error or cancellation with the same rollback guarantee
    /// as [`Self::apply`].
    #[allow(
        clippy::result_large_err,
        reason = "the structured failure record is the result a caller reconciles"
    )]
    pub async fn create<S>(
        sink: &S,
        plan: &ComposePlan,
        options: &ComposeExecutionOptions,
    ) -> Result<Vec<ComposeOperationResult>, ComposeExecutionError>
    where
        S: ComposeOperationSink + ?Sized,
    {
        execute_selected(sink, plan, options, |operation| {
            !operation.destructive && operation.kind != ComposePlanOperationKind::StartContainer
        })
        .await
    }

    /// Executes only destructive teardown operations.
    ///
    /// # Errors
    ///
    /// Returns a sink error or cancellation.
    #[allow(
        clippy::result_large_err,
        reason = "the structured failure record is the result a caller reconciles"
    )]
    pub async fn down<S>(
        sink: &S,
        plan: &ComposePlan,
        options: &ComposeExecutionOptions,
    ) -> Result<Vec<ComposeOperationResult>, ComposeExecutionError>
    where
        S: ComposeOperationSink + ?Sized,
    {
        execute_selected(sink, plan, options, |operation| operation.destructive).await
    }
}

#[allow(
    clippy::result_large_err,
    reason = "the structured failure record is the result a caller reconciles"
)]
async fn execute_selected<S, F>(
    sink: &S,
    plan: &ComposePlan,
    options: &ComposeExecutionOptions,
    include: F,
) -> Result<Vec<ComposeOperationResult>, ComposeExecutionError>
where
    S: ComposeOperationSink + ?Sized,
    F: Fn(&ComposePlanOperation) -> bool,
{
    let mut completed = Vec::new();
    let mut created = Vec::new();
    let selected = plan
        .operations
        .iter()
        .filter(|operation| include(operation))
        .collect::<Vec<_>>();
    for (index, operation) in selected.iter().enumerate() {
        if cancelled(options) {
            let rollback = rollback(sink, &created, options).await;
            return Err(ComposeExecutionError::new(
                "compose_cancelled",
                "Compose operation was cancelled",
            )
            .with_completed(completed)
            .with_rollback(rollback)
            .with_remaining_operations(
                selected[index..]
                    .iter()
                    .map(|operation| operation.id.clone())
                    .collect(),
            ));
        }
        match sink.execute(operation).await {
            Ok(result) => {
                if result.created && is_creation(operation.kind) {
                    created.push(rollback_operation(operation));
                }
                completed.push(result);
            }
            Err(error) => {
                let rollback = rollback(sink, &created, options).await;
                return Err(error
                    .with_completed(std::mem::take(&mut completed))
                    .with_rollback(rollback)
                    .with_remaining_operations(
                        selected[index + 1..]
                            .iter()
                            .map(|operation| operation.id.clone())
                            .collect(),
                    ));
            }
        }
    }
    Ok(completed)
}

/// Undoes the creations of this invocation, recording each removal's outcome.
///
/// A rollback failure is recorded rather than swallowed: the primary error is
/// what the caller acts on, but a resource that could not be removed is state a
/// reconciler has to know about, and dropping the error left it invisible.
async fn rollback<S>(
    sink: &S,
    created: &[ComposePlanOperation],
    options: &ComposeExecutionOptions,
) -> Vec<ComposeRollbackOutcome>
where
    S: ComposeOperationSink + ?Sized,
{
    if !options.rollback_on_failure {
        return Vec::new();
    }
    let mut outcomes = Vec::with_capacity(created.len());
    for operation in created.iter().rev() {
        outcomes.push(match sink.execute(operation).await {
            Ok(_) => ComposeRollbackOutcome::succeeded(operation.id.clone()),
            Err(error) => ComposeRollbackOutcome::failed(operation.id.clone(), error),
        });
    }
    outcomes
}

fn is_creation(kind: ComposePlanOperationKind) -> bool {
    matches!(
        kind,
        ComposePlanOperationKind::CreateNetwork
            | ComposePlanOperationKind::CreateVolume
            | ComposePlanOperationKind::CreateContainer
    )
}

fn rollback_operation(operation: &ComposePlanOperation) -> ComposePlanOperation {
    let kind = match operation.kind {
        ComposePlanOperationKind::CreateNetwork => ComposePlanOperationKind::RemoveNetwork,
        ComposePlanOperationKind::CreateVolume => ComposePlanOperationKind::RemoveVolume,
        ComposePlanOperationKind::CreateContainer => ComposePlanOperationKind::RemoveContainer,
        _ => return operation.clone(),
    };
    ComposePlanOperation {
        id: format!("rollback:{}", operation.id),
        kind,
        resource_name: operation.resource_name.clone(),
        labels: operation.labels.clone(),
        intent: BTreeMap::new(),
        destructive: true,
        externally_visible: true,
    }
}

fn cancelled(options: &ComposeExecutionOptions) -> bool {
    options
        .is_cancelled
        .as_ref()
        .is_some_and(|is_cancelled| is_cancelled())
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::{
        ComposeExecutionError, ComposeExecutionOptions, ComposeExecutor, ComposeOperationResult,
        ComposeOperationSink,
    };
    use crate::{
        ComposePlan, ComposePlanOperationKind, ComposePlanner, ComposeProject,
        ComposeProjectOptions, InterpolationValues,
    };

    struct Recorder {
        calls: Arc<Mutex<Vec<String>>>,
    }

    impl ComposeOperationSink for Recorder {
        fn execute<'a>(
            &'a self,
            operation: &'a crate::ComposePlanOperation,
        ) -> super::ComposeOperationFuture<'a, ComposeOperationResult> {
            let calls = Arc::clone(&self.calls);
            let id = operation.id.clone();
            let created = matches!(
                operation.kind,
                ComposePlanOperationKind::CreateNetwork
                    | ComposePlanOperationKind::CreateVolume
                    | ComposePlanOperationKind::CreateContainer
            );
            Box::pin(async move {
                calls.lock().expect("recorder lock").push(id);
                Ok(ComposeOperationResult::new(operation, created))
            })
        }
    }

    fn plan() -> ComposePlan {
        let project = ComposeProject::parse_yaml(
            "name: demo\nservices:\n  app:\n    image: alpine\n",
            "compose.yaml",
            &InterpolationValues::new(),
            ComposeProjectOptions::default(),
        )
        .expect("project");
        ComposePlanner::create(
            &project,
            crate::ComposePlanOptions::default()
                .with_policy(crate::ComposePlanPolicy::permissive())
                // The pull operation is what makes the container create a
                // *second* operation, which is the point of the ordering tests
                // below; the strict default no longer asks for one.
                .with_pull_images(true),
        )
        .expect("plan")
    }

    #[tokio::test]
    async fn executor_rolls_back_only_resources_created_by_the_invocation() {
        struct Failing {
            calls: Arc<Mutex<Vec<String>>>,
        }
        impl ComposeOperationSink for Failing {
            fn execute<'a>(
                &'a self,
                operation: &'a crate::ComposePlanOperation,
            ) -> super::ComposeOperationFuture<'a, ComposeOperationResult> {
                let calls = Arc::clone(&self.calls);
                let id = operation.id.clone();
                let should_fail = operation.kind == ComposePlanOperationKind::StartContainer;
                Box::pin(async move {
                    calls.lock().expect("calls lock").push(id);
                    if should_fail {
                        Err(ComposeExecutionError::new("fixture", "start failed"))
                    } else {
                        Ok(ComposeOperationResult::new(operation, true))
                    }
                })
            }
        }
        let sink = Failing {
            calls: Arc::new(Mutex::new(Vec::new())),
        };
        let error = ComposeExecutor::apply(&sink, &plan(), &ComposeExecutionOptions::new())
            .await
            .expect_err("start failure");
        assert_eq!(error.code(), "fixture");
        // The structured record is attached rather than discarded.
        assert_ne!(error.rollback_outcomes(), []);
        assert!(
            error
                .rollback_outcomes()
                .iter()
                .all(super::ComposeRollbackOutcome::is_ok)
        );
        let calls = sink.calls.lock().expect("calls lock");
        assert!(calls.iter().any(|call| call.starts_with("rollback:")));
    }

    #[tokio::test]
    async fn a_failure_reports_the_operations_that_never_ran() {
        struct FailingContainer;
        impl ComposeOperationSink for FailingContainer {
            fn execute<'a>(
                &'a self,
                operation: &'a crate::ComposePlanOperation,
            ) -> super::ComposeOperationFuture<'a, ComposeOperationResult> {
                let id = operation.kind;
                Box::pin(async move {
                    if id == ComposePlanOperationKind::CreateContainer {
                        Err(ComposeExecutionError::new("fixture", "create failed"))
                    } else {
                        Ok(ComposeOperationResult::new(operation, true))
                    }
                })
            }
        }
        let error =
            ComposeExecutor::apply(&FailingContainer, &plan(), &ComposeExecutionOptions::new())
                .await
                .expect_err("create failure");
        assert_eq!(error.code(), "fixture");
        assert_ne!(error.completed(), []);
        assert_eq!(error.remaining_operations(), ["start:demo-app-1"]);
    }

    #[tokio::test]
    async fn cancellation_is_checked_before_the_first_operation() {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let recorder = Recorder {
            calls: Arc::clone(&calls),
        };
        let options = ComposeExecutionOptions::new().with_cancellation(Arc::new(|| true));
        let result = ComposeExecutor::apply(&recorder, &plan(), &options).await;
        assert_eq!(result.expect_err("cancelled").code(), "compose_cancelled");
        assert!(calls.lock().expect("calls lock").is_empty());
    }

    #[test]
    fn default_options_enable_rollback_like_new() {
        assert!(ComposeExecutionOptions::default().rollback_on_failure);
        assert_eq!(
            ComposeExecutionOptions::default().rollback_on_failure,
            ComposeExecutionOptions::new().rollback_on_failure
        );
    }
}
