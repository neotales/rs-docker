//! Separate OCI Distribution policy and fixture boundary.
//!
//! `neotales-oci-distribution` is intentionally independent from the Docker
//! Engine client.  It owns registry reference normalization, content
//! addressing, explicit media-type negotiation, and short-lived registry
//! authentication policy.  The first bounded slice uses a deterministic
//! in-memory fixture; an HTTP transport, retries, resumable uploads, and
//! mirroring remain follow-up work.
//!
//! No type in this crate reads Docker Engine credentials or
//! `X-Registry-Auth`.  Callers provide an independent
//! [`RegistryCredentialProvider`] to a future transport.
#![doc = include_str!("../README.md")]

pub mod auth;
pub mod digest;
pub mod fixture;
pub mod negotiation;
pub mod reference;
pub mod transfer;

pub use auth::{
    AuthChallenge, CredentialError, CredentialScheme, InMemoryRegistryCredentialProvider,
    RealmPolicy, RegistryCredential, RegistryCredentialProvider, StaticRegistryCredentialProvider,
    parse_auth_challenge, parse_auth_challenge_with_policy, parse_auth_challenges,
    parse_auth_challenges_with_policy, redact_sensitive_text,
};
pub use digest::{Digest, DigestAlgorithm, DigestError, DigestMismatch, HeaderDigestError};
pub use fixture::{
    FIXTURE_BLOB, FIXTURE_INDEX_TAG, FIXTURE_REPOSITORY, FIXTURE_TAG, FixtureAuth, FixtureError,
    FixtureSession, LocalRegistryFixture,
};
pub use negotiation::{
    AcceptEntry, AcceptHeader, ContentPolicy, DOCKER_IMAGE_MANIFEST, DOCKER_MANIFEST_LIST,
    MediaType, NegotiationError, OCI_ARTIFACT_MANIFEST, OCI_IMAGE_INDEX, OCI_IMAGE_MANIFEST,
    VerifiedContent,
};
pub use reference::{
    DEFAULT_REGISTRY, DOCKER_HUB_REGISTRY, ReferenceError, ReferenceKind, RegistryEndpoint,
    RegistryReference, RegistryScheme, normalize_registry, normalize_repository,
};
pub use transfer::{
    DEFAULT_MAX_TRANSFER_BYTES, TransferError, TransferPolicy, TransferProgress, TransferReceipt,
};

/// The long-form package name used in documentation and issue references.
pub const CRATE_NAME: &str = "neotales-oci-distribution";

/// Creates the fixed local registry fixture used by deterministic tests.
#[must_use]
pub fn deterministic_fixture() -> LocalRegistryFixture {
    LocalRegistryFixture::deterministic()
}

#[cfg(test)]
mod tests {
    use super::{ContentPolicy, Digest, MediaType, OCI_IMAGE_MANIFEST, redact_sensitive_text};

    #[test]
    fn root_exports_keep_the_boundary_usable_without_engine_types() {
        let digest = Digest::sha256(b"boundary");
        assert!(digest.verify(b"boundary").is_ok());
        let policy =
            ContentPolicy::new([MediaType::constant(OCI_IMAGE_MANIFEST)], 32).expect("policy");
        assert!(policy.accept_header().contains("application/vnd.oci"));
        assert!(!redact_sensitive_text("Bearer top-secret").contains("top-secret"));
    }

    #[test]
    fn every_public_error_is_a_usable_std_error() {
        fn assert_error<E: std::error::Error + Send + Sync + 'static>() {}
        assert_error::<super::CredentialError>();
        assert_error::<super::DigestError>();
        assert_error::<super::DigestMismatch>();
        assert_error::<super::FixtureError>();
        assert_error::<super::HeaderDigestError>();
        assert_error::<super::NegotiationError>();
        assert_error::<super::ReferenceError>();
        assert_error::<super::TransferError>();
    }
}
