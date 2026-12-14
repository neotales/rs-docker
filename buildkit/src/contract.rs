//! Adapter, status stream, and cancellation ownership contracts.

use std::{
    fmt,
    future::Future,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use serde::Deserialize;
use tokio::sync::{mpsc, watch};

use crate::{BuilderEndpoint, BuilderSelection, SolveRequest};

const MAX_SOLVE_ID_BYTES: usize = 128;

/// Capabilities exposed by a BuildKit adapter implementation.
///
/// The type is `#[non_exhaustive]`: an adapter gains capabilities as transports
/// land, so start from [`AdapterCapabilities::none`] or `Default` and enable
/// each flag with its `with_` builder.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
#[allow(clippy::struct_excessive_bools)]
pub struct AdapterCapabilities {
    /// The adapter can start Dockerfile solves.
    pub solve: bool,
    /// The adapter exposes solve status updates.
    pub status: bool,
    /// The adapter observes caller cancellation requests.
    pub cancellation: bool,
    /// The adapter owns a remote BuildKit session.
    pub sessions: bool,
    /// The adapter supports cache import or export.
    pub cache_import_export: bool,
    /// The adapter can connect over cleartext HTTP/2.
    pub h2c: bool,
}

impl AdapterCapabilities {
    /// Creates a capability set that implements nothing.
    #[must_use]
    pub const fn none() -> Self {
        Self {
            solve: false,
            status: false,
            cancellation: false,
            sessions: false,
            cache_import_export: false,
            h2c: false,
        }
    }

    /// Enables or disables Dockerfile solves.
    #[must_use]
    pub const fn with_solve(mut self, solve: bool) -> Self {
        self.solve = solve;
        self
    }

    /// Enables or disables status updates.
    #[must_use]
    pub const fn with_status(mut self, status: bool) -> Self {
        self.status = status;
        self
    }

    /// Enables or disables caller cancellation.
    #[must_use]
    pub const fn with_cancellation(mut self, cancellation: bool) -> Self {
        self.cancellation = cancellation;
        self
    }

    /// Enables or disables remote session ownership.
    #[must_use]
    pub const fn with_sessions(mut self, sessions: bool) -> Self {
        self.sessions = sessions;
        self
    }

    /// Enables or disables cache import and export.
    #[must_use]
    pub const fn with_cache_import_export(mut self, cache_import_export: bool) -> Self {
        self.cache_import_export = cache_import_export;
        self
    }

    /// Enables or disables cleartext HTTP/2.
    #[must_use]
    pub const fn with_h2c(mut self, h2c: bool) -> Self {
        self.h2c = h2c;
        self
    }
}

impl Default for AdapterCapabilities {
    fn default() -> Self {
        Self::none()
    }
}

/// BuildKit features that this first adapter contract does not provide.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum UnsupportedFeature {
    /// Remote BuildKit session ownership.
    Sessions,
    /// Cache import or export.
    Cache,
    /// Cleartext HTTP/2 transport.
    H2c,
}

impl fmt::Display for UnsupportedFeature {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sessions => formatter.write_str("BuildKit session ownership"),
            Self::Cache => formatter.write_str("BuildKit cache import/export"),
            Self::H2c => formatter.write_str("cleartext HTTP/2 transport"),
        }
    }
}

/// Stable error categories returned by an adapter boundary.
///
/// The enum is `#[non_exhaustive]`: adapters add typed transport and protocol
/// categories over time, so a caller matches the variants it handles and a
/// final `_` arm.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum AdapterError {
    /// The request endpoint did not match the adapter's configured endpoint.
    BuilderMismatch {
        /// Builder endpoint requested by the solve.
        requested: BuilderEndpoint,
        /// Builder endpoint configured on the adapter.
        expected: BuilderEndpoint,
    },
    /// The context exceeded the adapter's application-specific limit.
    ContextTooLarge {
        /// Actual context size in bytes.
        actual: usize,
        /// Adapter context limit in bytes.
        maximum: usize,
    },
    /// A checked-in or programmatic fixture status plan was invalid.
    ///
    /// The message is withheld from `Debug`; it can echo the caller's own
    /// fixture text and is only available through `Display`.
    InvalidFixture(String),
    /// A required transport or BuildKit feature is not implemented.
    Unsupported(UnsupportedFeature),
    /// A general transport failure.
    ///
    /// Adapters report this for connection, TLS, h2c, and I/O faults. The
    /// adapter owns the detail; it is not surfaced at this boundary.
    Transport,
    /// The peer violated the wire protocol or framing contract.
    Protocol,
    /// The status stream closed before any terminal status was observed.
    ///
    /// This is distinct from a clean end after
    /// [`SolveStatus::Completed`], [`SolveStatus::Failed`], or
    /// [`SolveStatus::Cancelled`].
    PrematureClosure,
}

impl fmt::Debug for AdapterError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BuilderMismatch {
                requested,
                expected,
            } => formatter
                .debug_struct("BuilderMismatch")
                .field("requested", requested)
                .field("expected", expected)
                .finish(),
            Self::ContextTooLarge { actual, maximum } => formatter
                .debug_struct("ContextTooLarge")
                .field("actual", actual)
                .field("maximum", maximum)
                .finish(),
            Self::InvalidFixture(_) => formatter.write_str("InvalidFixture"),
            Self::Unsupported(feature) => {
                formatter.debug_tuple("Unsupported").field(feature).finish()
            }
            Self::Transport => formatter.write_str("Transport"),
            Self::Protocol => formatter.write_str("Protocol"),
            Self::PrematureClosure => formatter.write_str("PrematureClosure"),
        }
    }
}

impl fmt::Display for AdapterError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BuilderMismatch {
                requested,
                expected,
            } => write!(
                formatter,
                "BuildKit builder mismatch: requested {requested}, adapter requires {expected}"
            ),
            Self::ContextTooLarge { actual, maximum } => write!(
                formatter,
                "Build context has {actual} bytes; adapter limit is {maximum}"
            ),
            Self::InvalidFixture(message) => {
                write!(formatter, "invalid BuildKit fixture: {message}")
            }
            Self::Unsupported(feature) => write!(formatter, "unsupported {feature}"),
            Self::Transport => formatter.write_str("BuildKit transport failure"),
            Self::Protocol => formatter.write_str("BuildKit protocol failure"),
            Self::PrematureClosure => {
                formatter.write_str("BuildKit status stream closed before a terminal status")
            }
        }
    }
}

impl std::error::Error for AdapterError {}

/// Result of requesting cancellation for a solve.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum CancellationRequest {
    /// This call made the first cancellation request.
    Requested,
    /// Cancellation had already been requested.
    AlreadyRequested,
}

/// A cloneable caller-owned cancellation signal for one solve.
///
/// Requesting cancellation is idempotent. The adapter owns remote BuildKit
/// cleanup and must observe this signal; callers do not own or directly tear
/// down the remote session.
#[derive(Clone)]
pub struct SolveCancellation {
    inner: Arc<CancellationInner>,
}

struct CancellationInner {
    requested: AtomicBool,
    sender: watch::Sender<bool>,
}

impl SolveCancellation {
    /// Creates an uncancelled solve signal.
    #[must_use]
    pub fn new() -> Self {
        let (sender, _) = watch::channel(false);
        Self {
            inner: Arc::new(CancellationInner {
                requested: AtomicBool::new(false),
                sender,
            }),
        }
    }

    /// Requests cancellation and reports whether this call was the first.
    #[must_use]
    pub fn cancel(&self) -> CancellationRequest {
        if self.inner.requested.swap(true, Ordering::AcqRel) {
            CancellationRequest::AlreadyRequested
        } else {
            self.inner.sender.send_replace(true);
            CancellationRequest::Requested
        }
    }

    /// Returns whether cancellation has been requested.
    #[must_use]
    pub fn is_requested(&self) -> bool {
        self.inner.requested.load(Ordering::Acquire)
    }

    /// Waits until cancellation is requested.
    pub async fn cancelled(&self) {
        let mut receiver = self.inner.sender.subscribe();
        loop {
            if *receiver.borrow_and_update() || self.is_requested() {
                return;
            }
            if receiver.changed().await.is_err() {
                return;
            }
        }
    }
}

impl Default for SolveCancellation {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for SolveCancellation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SolveCancellation")
            .field("requested", &self.is_requested())
            .finish()
    }
}

/// Errors returned while validating a BuildKit solve reference.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum SolveIdError {
    /// The solve reference was empty or too long.
    InvalidLength,
    /// The solve reference contained a control character.
    InvalidCharacter,
}

/// A bounded BuildKit solve reference.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct SolveId(String);

impl SolveId {
    /// Validates a BuildKit solve reference.
    ///
    /// # Errors
    ///
    /// Returns an error when the reference is empty, too long, or contains a
    /// control character.
    pub fn new(value: impl Into<String>) -> Result<Self, SolveIdError> {
        let value = value.into();
        if value.is_empty() || value.len() > MAX_SOLVE_ID_BYTES {
            return Err(SolveIdError::InvalidLength);
        }
        if value.chars().any(char::is_control) {
            return Err(SolveIdError::InvalidCharacter);
        }
        Ok(Self(value))
    }

    /// Returns the solve reference.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for SolveId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl fmt::Display for SolveIdError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength => formatter.write_str("BuildKit solve ID is empty or too long"),
            Self::InvalidCharacter => {
                formatter.write_str("BuildKit solve ID contains a control character")
            }
        }
    }
}

impl std::error::Error for SolveIdError {}

/// A transport-neutral status update from one solve.
///
/// The enum is `#[non_exhaustive]`: adapters add phases as transports land.
/// `Debug` reports byte counts and field names, never vertex names, image
/// references, or diagnostic text.
#[derive(Clone, Deserialize, Eq, PartialEq)]
#[non_exhaustive]
#[serde(tag = "phase", rename_all = "snake_case")]
pub enum SolveStatus {
    /// The adapter accepted the solve but has not prepared its context.
    Queued,
    /// The adapter bounded and transferred the build context.
    PreparingContext {
        /// Number of context bytes in the archive.
        context_bytes: u64,
    },
    /// A BuildKit vertex made progress.
    Solving {
        /// Stable BuildKit vertex identifier or a sanitized display name.
        vertex: String,
        /// Current progress count.
        current: u64,
        /// Optional total progress count.
        total: Option<u64>,
    },
    /// An image reference is being exported.
    Exporting {
        /// Explicit image reference selected by the caller or adapter policy.
        image_ref: String,
    },
    /// The solve completed successfully.
    Completed {
        /// Exported image references.
        image_refs: Vec<String>,
    },
    /// The solve failed.
    Failed {
        /// Stable machine-readable failure category.
        code: String,
        /// Bounded, diagnostic-safe failure summary.
        message: String,
    },
    /// The adapter observed cancellation and stopped the solve.
    Cancelled,
}

impl SolveStatus {
    /// Returns whether this status ends the status stream.
    #[must_use]
    pub const fn is_terminal(&self) -> bool {
        matches!(
            self,
            Self::Completed { .. } | Self::Failed { .. } | Self::Cancelled
        )
    }

    /// Classifies this status as a terminal outcome, if it is terminal.
    #[must_use]
    pub fn outcome(&self) -> Option<SolveOutcome> {
        match self {
            Self::Completed { image_refs } => Some(SolveOutcome::Completed {
                image_refs: image_refs.clone(),
            }),
            Self::Failed { code, message } => Some(SolveOutcome::Failed {
                code: code.clone(),
                message: message.clone(),
            }),
            Self::Cancelled => Some(SolveOutcome::Cancelled),
            _ => None,
        }
    }
}

impl fmt::Debug for SolveStatus {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Queued => formatter.write_str("Queued"),
            Self::PreparingContext { context_bytes } => formatter
                .debug_struct("PreparingContext")
                .field("context_bytes", context_bytes)
                .finish(),
            Self::Solving {
                vertex,
                current,
                total,
            } => formatter
                .debug_struct("Solving")
                .field("vertex_bytes", &vertex.len())
                .field("current", current)
                .field("total", total)
                .finish(),
            Self::Exporting { image_ref } => formatter
                .debug_struct("Exporting")
                .field("image_ref_bytes", &image_ref.len())
                .finish(),
            Self::Completed { image_refs } => formatter
                .debug_struct("Completed")
                .field("image_refs", &image_refs.len())
                .finish(),
            Self::Failed { code, message } => formatter
                .debug_struct("Failed")
                .field("code", code)
                .field("message_bytes", &message.len())
                .finish(),
            Self::Cancelled => formatter.write_str("Cancelled"),
        }
    }
}

/// How a solve ended.
///
/// The enum is `#[non_exhaustive]`: new terminal categories are additive.
/// `Debug` reports metadata only, never fabricated image references or
/// diagnostic text.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SolveOutcome {
    /// The adapter exported at least one image reference.
    Completed {
        /// Exported image references.
        image_refs: Vec<String>,
    },
    /// The adapter reported a stable failure category.
    Failed {
        /// Stable machine-readable failure category.
        code: String,
        /// Bounded, diagnostic-safe failure summary.
        message: String,
    },
    /// The adapter observed cancellation and stopped the solve.
    Cancelled,
    /// The status stream closed before any terminal status was observed.
    PrematureClosure,
}

impl SolveOutcome {
    /// Reports whether the solve ended without a terminal status.
    #[must_use]
    pub const fn is_premature(&self) -> bool {
        matches!(self, Self::PrematureClosure)
    }
}

impl fmt::Debug for SolveOutcome {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Completed { image_refs } => formatter
                .debug_struct("Completed")
                .field("image_refs", &image_refs.len())
                .finish(),
            Self::Failed { code, message } => formatter
                .debug_struct("Failed")
                .field("code", code)
                .field("message_bytes", &message.len())
                .finish(),
            Self::Cancelled => formatter.write_str("Cancelled"),
            Self::PrematureClosure => formatter.write_str("PrematureClosure"),
        }
    }
}

impl fmt::Display for SolveOutcome {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Completed { image_refs } => {
                write!(
                    formatter,
                    "completed with {} image references",
                    image_refs.len()
                )
            }
            Self::Failed { code, .. } => write!(formatter, "failed with code {code}"),
            Self::Cancelled => formatter.write_str("cancelled"),
            Self::PrematureClosure => formatter.write_str("stream closed before a terminal status"),
        }
    }
}

/// Future returned when starting a solve.
///
/// The future is `'static` so adapters can be held behind trait objects and
/// own any connection setup needed before returning [`SolveHandle`].
pub type StartSolveFuture =
    Pin<Box<dyn Future<Output = Result<SolveHandle, AdapterError>> + Send + 'static>>;

/// Status receiver and cancellation control for one active solve.
///
/// Dropping the handle requests cancellation only while the solve has not yet
/// reached a terminal status. Once a terminal status is observed, or the stream
/// closes, drop leaves the solve alone: the adapter already owns an ended
/// solve. Cancellation is cooperative, so the caller observes
/// [`SolveStatus::Cancelled`] when cleanup completes.
pub struct SolveHandle {
    solve_id: SolveId,
    cancellation: SolveCancellation,
    statuses: mpsc::Receiver<Result<SolveStatus, AdapterError>>,
    terminal: Option<SolveOutcome>,
    closed: bool,
}

impl SolveHandle {
    /// Creates a solve handle from an adapter-owned status receiver.
    #[must_use]
    pub const fn new(
        solve_id: SolveId,
        cancellation: SolveCancellation,
        statuses: mpsc::Receiver<Result<SolveStatus, AdapterError>>,
    ) -> Self {
        Self {
            solve_id,
            cancellation,
            statuses,
            terminal: None,
            closed: false,
        }
    }

    /// Returns the selected builder's solve reference.
    #[must_use]
    pub const fn solve_id(&self) -> &SolveId {
        &self.solve_id
    }

    /// Returns the terminal outcome once one has been observed.
    #[must_use]
    pub const fn outcome(&self) -> Option<&SolveOutcome> {
        self.terminal.as_ref()
    }

    /// Returns whether a terminal status has been observed.
    #[must_use]
    pub const fn is_terminal(&self) -> bool {
        self.terminal.is_some()
    }

    /// Waits for the next status update.
    ///
    /// A conforming adapter emits exactly one terminal status before closing
    /// the stream. After a terminal status, `None` reports a clean end. If the
    /// stream closes without any terminal status, the call yields
    /// `Some(Err(AdapterError::PrematureClosure))` once and `None` thereafter.
    /// Adapter-reported failures arrive as `Some(Err(error))` and end the
    /// stream.
    pub async fn next_status(&mut self) -> Option<Result<SolveStatus, AdapterError>> {
        if self.closed {
            return None;
        }
        match self.statuses.recv().await {
            Some(Ok(status)) => {
                // A terminal status ends the solve. Record the *first* terminal
                // outcome and close the receiver, so a misbehaving adapter that
                // keeps the channel open cannot make the caller poll forever,
                // and a second terminal status cannot overwrite the real
                // result.
                if self.terminal.is_none()
                    && let Some(outcome) = status.outcome()
                {
                    self.terminal = Some(outcome);
                    self.closed = true;
                    // Close the receiver as soon as the terminal outcome is
                    // observed. `closed` already makes this handle stop
                    // polling, but closing is what tells a misbehaving adapter
                    // its next `send` has failed instead of queueing a status
                    // nobody will ever read.
                    self.statuses.close();
                }
                Some(Ok(status))
            }
            Some(Err(error)) => {
                self.closed = true;
                Some(Err(error))
            }
            None => {
                self.closed = true;
                if self.terminal.is_some() {
                    None
                } else {
                    Some(Err(AdapterError::PrematureClosure))
                }
            }
        }
    }

    /// Returns a cloneable cancellation signal for this solve.
    #[must_use]
    pub fn cancellation(&self) -> SolveCancellation {
        self.cancellation.clone()
    }

    /// Requests cancellation through the adapter-owned signal.
    #[must_use]
    pub fn cancel(&self) -> CancellationRequest {
        self.cancellation.cancel()
    }
}

impl fmt::Debug for SolveHandle {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SolveHandle")
            .field("solve_id", &self.solve_id)
            .field("cancellation_requested", &self.cancellation.is_requested())
            .field("outcome", &self.terminal)
            .field("closed", &self.closed)
            .finish_non_exhaustive()
    }
}

impl Drop for SolveHandle {
    fn drop(&mut self) {
        // A terminal status (or an already closed stream) means the adapter has
        // finished; sending a cancellation for an ended solve would be a
        // spurious signal on a session the caller no longer owns.
        if self.terminal.is_none() && !self.closed {
            let _request = self.cancellation.cancel();
        }
    }
}

/// Transport-neutral BuildKit adapter boundary.
pub trait BuildKitAdapter: Send + Sync {
    /// Returns the capabilities implemented by this adapter.
    fn capabilities(&self) -> AdapterCapabilities;

    /// Returns the one builder endpoint this adapter will accept.
    fn builder(&self) -> &BuilderSelection;

    /// Starts a solve without falling back to another builder.
    fn start_solve(&self, request: SolveRequest) -> StartSolveFuture;
}

#[cfg(test)]
mod tests {
    use super::{SolveId, SolveIdError, SolveOutcome, SolveStatus};

    #[cfg(feature = "fixture")]
    use super::{AdapterError, CancellationRequest, SolveCancellation, SolveHandle};

    #[cfg(feature = "fixture")]
    #[tokio::test]
    async fn cancellation_is_cloneable_idempotent_and_wakes_waiters() {
        let cancellation = SolveCancellation::new();
        let waiter = cancellation.clone();
        let waiting = tokio::spawn(async move { waiter.cancelled().await });

        assert_eq!(cancellation.cancel(), CancellationRequest::Requested);
        assert_eq!(cancellation.cancel(), CancellationRequest::AlreadyRequested);
        waiting.await.expect("cancellation waiter");
        assert!(cancellation.is_requested());
    }

    #[test]
    fn solve_ids_and_terminal_statuses_are_bounded() {
        assert_eq!(
            SolveId::new("contains\ncontrol"),
            Err(SolveIdError::InvalidCharacter)
        );
        assert!(SolveStatus::Cancelled.is_terminal());
        assert!(!SolveStatus::Queued.is_terminal());
        assert_eq!(
            SolveStatus::Completed {
                image_refs: vec!["registry.example/app:latest".to_owned()],
            }
            .outcome(),
            Some(SolveOutcome::Completed {
                image_refs: vec!["registry.example/app:latest".to_owned()],
            })
        );
    }

    #[cfg(feature = "fixture")]
    #[tokio::test]
    async fn terminal_status_is_a_clean_end_and_skips_drop_cancellation() {
        let cancellation = SolveCancellation::new();
        let (sender, receiver) = tokio::sync::mpsc::channel(4);
        let mut handle = SolveHandle::new(
            SolveId::new("terminal").expect("solve id"),
            cancellation.clone(),
            receiver,
        );

        sender
            .send(Ok(SolveStatus::Completed {
                image_refs: vec!["registry.example/app:latest".to_owned()],
            }))
            .await
            .expect("status");
        drop(sender);

        assert!(matches!(
            handle.next_status().await,
            Some(Ok(SolveStatus::Completed { .. }))
        ));
        assert!(handle.is_terminal());
        assert_eq!(
            handle.outcome(),
            Some(&SolveOutcome::Completed {
                image_refs: vec!["registry.example/app:latest".to_owned()],
            })
        );
        assert_eq!(handle.next_status().await, None);

        drop(handle);
        assert!(
            !cancellation.is_requested(),
            "drop cancelled an ended solve"
        );
    }

    #[cfg(feature = "fixture")]
    #[tokio::test]
    async fn terminal_status_closes_the_receiver_and_keeps_the_first_outcome() {
        let cancellation = SolveCancellation::new();
        let (sender, receiver) = tokio::sync::mpsc::channel(4);
        let mut handle = SolveHandle::new(
            SolveId::new("terminal-twice").expect("solve id"),
            cancellation.clone(),
            receiver,
        );

        sender
            .send(Ok(SolveStatus::Completed {
                image_refs: vec!["registry.example/first:latest".to_owned()],
            }))
            .await
            .expect("first status");
        // An adapter that ignores the terminal contract and keeps sending.
        sender
            .send(Ok(SolveStatus::Failed {
                code: "late".to_owned(),
                message: "after-terminal".to_owned(),
            }))
            .await
            .expect("second status");

        assert!(matches!(
            handle.next_status().await,
            Some(Ok(SolveStatus::Completed { .. }))
        ));
        // The receiver is closed after the terminal outcome, so the queued
        // second status is never polled or observed.
        assert_eq!(handle.next_status().await, None);
        assert_eq!(
            handle.outcome(),
            Some(&SolveOutcome::Completed {
                image_refs: vec!["registry.example/first:latest".to_owned()],
            }),
            "the first terminal outcome must be preserved"
        );
        drop(sender);
        drop(handle);
        assert!(!cancellation.is_requested());
    }

    #[cfg(feature = "fixture")]
    #[tokio::test]
    async fn observing_a_terminal_status_closes_the_sender_channel() {
        let cancellation = SolveCancellation::new();
        let (sender, receiver) = tokio::sync::mpsc::channel(4);
        let mut handle = SolveHandle::new(
            SolveId::new("terminal-closes-sender").expect("solve id"),
            cancellation.clone(),
            receiver,
        );

        sender
            .send(Ok(SolveStatus::Completed {
                image_refs: vec!["registry.example/done:latest".to_owned()],
            }))
            .await
            .expect("terminal status");

        assert!(matches!(
            handle.next_status().await,
            Some(Ok(SolveStatus::Completed { .. }))
        ));
        // The receiver is closed at the boundary, so the adapter's next send
        // fails immediately instead of being queued into a channel that no one
        // will read. That is the signal that makes a late terminal status
        // impossible to observe after the first one.
        assert!(
            sender
                .send(Ok(SolveStatus::Failed {
                    code: "late".to_owned(),
                    message: "after-terminal".to_owned(),
                }))
                .await
                .is_err(),
            "a send after a terminal outcome must be refused"
        );
        assert_eq!(handle.next_status().await, None);
        drop(handle);
        assert!(!cancellation.is_requested());
    }

    #[cfg(feature = "fixture")]
    #[tokio::test]
    async fn closed_stream_without_terminal_status_is_premature() {
        let cancellation = SolveCancellation::new();
        let (sender, receiver) = tokio::sync::mpsc::channel(4);
        let mut handle = SolveHandle::new(
            SolveId::new("premature").expect("solve id"),
            cancellation.clone(),
            receiver,
        );
        drop(sender);

        assert!(matches!(
            handle.next_status().await,
            Some(Err(AdapterError::PrematureClosure))
        ));
        assert_eq!(handle.next_status().await, None);
        assert!(!handle.is_terminal());
        drop(handle);
        assert!(
            !cancellation.is_requested(),
            "drop cancelled an already closed stream"
        );
    }

    #[cfg(feature = "fixture")]
    #[tokio::test]
    async fn dropping_an_open_solve_requests_cancellation() {
        let cancellation = SolveCancellation::new();
        let (_sender, receiver) = tokio::sync::mpsc::channel(4);
        let handle = SolveHandle::new(
            SolveId::new("open").expect("solve id"),
            cancellation.clone(),
            receiver,
        );
        drop(handle);
        assert!(cancellation.is_requested());
    }

    #[test]
    fn diagnostics_never_print_status_payloads() {
        const CANARY: &str = "canary-status-91ad7e";
        let status = SolveStatus::Failed {
            code: "failed".to_owned(),
            message: CANARY.to_owned(),
        };
        assert!(!format!("{status:?}").contains(CANARY));
        let outcome = SolveOutcome::Failed {
            code: "failed".to_owned(),
            message: CANARY.to_owned(),
        };
        assert!(!format!("{outcome:?}").contains(CANARY));
        let exporting = SolveStatus::Exporting {
            image_ref: CANARY.to_owned(),
        };
        assert!(!format!("{exporting:?}").contains(CANARY));
        let solving = SolveStatus::Solving {
            vertex: CANARY.to_owned(),
            current: 1,
            total: Some(1),
        };
        assert!(!format!("{solving:?}").contains(CANARY));
    }
}
