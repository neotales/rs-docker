#![warn(missing_docs)]
#![allow(clippy::doc_markdown)]
//! Repository-owned BuildKit builder, solve, status, and cancellation contracts.
//!
//! This first slice is deliberately transport-free. It provides an optional
//! fixture-backed adapter, enabled by the default `fixture` feature, so the
//! public boundary can be tested before a real BuildKit transport exists. It
//! does not select a builder from the process environment, Docker
//! configuration, or Buildx state.
#![doc = include_str!("../README.md")]

mod contract;
mod endpoint;
#[cfg(feature = "fixture")]
mod fixture;
pub mod grpc;
mod input;
#[doc(hidden)] // Internal lockstep wire substrate shared with the Engine transport.
pub mod proto;

pub use contract::{
    AdapterCapabilities, AdapterError, BuildKitAdapter, CancellationRequest, SolveCancellation,
    SolveHandle, SolveId, SolveIdError, SolveOutcome, SolveStatus, StartSolveFuture,
    UnsupportedFeature,
};
pub use endpoint::{BuilderEndpoint, BuilderError, BuilderSelection};
#[cfg(feature = "fixture")]
pub use fixture::{BuildKitAdapterFixture, FIXTURE_FORMAT_VERSION, MAX_FIXTURE_BYTES};
pub use input::{
    BuildContext, BuildContextError, DockerfilePath, DockerfilePathError, MAX_BUILD_CONTEXT_BYTES,
    SolveRequest,
};

// Every exported error type must be usable behind `Box<dyn Error + Send + Sync>`
// and as a `'static` source. This is checked at compile time so a future edit
// that adds a borrowed field fails here instead of at a caller.
const _: fn() = || {
    fn assert_error<T: std::error::Error + Send + Sync + 'static>() {}
    assert_error::<AdapterError>();
    assert_error::<BuildContextError>();
    assert_error::<BuilderError>();
    assert_error::<DockerfilePathError>();
    assert_error::<grpc::GrpcError>();
    assert_error::<proto::ProtoError>();
    assert_error::<SolveIdError>();
};
