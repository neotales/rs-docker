//! Conformance tests for the OCI Distribution boundary.
//!
//! These run against the crate exactly as a consumer would, through its public
//! API only, so they cannot pass by reaching into an internal detail that the
//! published surface does not actually offer.

// `missing_docs` is a workspace lint aimed at the published API. A test binary
// has no public API to document, so the lint firing here is noise rather than a
// finding. Scoped to this file rather than the workspace, so a genuinely
// undocumented public item in the crate is still reported.
#![allow(missing_docs)]

use neotales_oci_distribution::{
    AuthChallenge, ContentPolicy, Digest, DigestAlgorithm, FixtureAuth, LocalRegistryFixture,
    MediaType, OCI_IMAGE_INDEX, OCI_IMAGE_MANIFEST, ReferenceError, RegistryCredential,
    RegistryEndpoint, RegistryReference, RegistryScheme, TransferPolicy, deterministic_fixture,
    redact_sensitive_text,
};

#[test]
fn normalizes_references_and_rejects_cross_origin_locations() {
    let reference = RegistryReference::parse("HTTPS://REGISTRY.EXAMPLE:443/Team/App:Stable")
        .expect("reference");
    assert_eq!(reference.registry(), "registry.example");
    assert_eq!(reference.repository(), "team/app");
    assert_eq!(reference.tag(), Some("Stable"));
    assert_eq!(reference.to_string(), "registry.example/team/app:Stable");

    let endpoint = RegistryEndpoint::parse("https://registry.example/prefix/").expect("endpoint");
    assert_eq!(
        endpoint
            .resolve_location("https://registry.example/upload/1?digest=sha256%3Aabc")
            .expect("same origin"),
        "https://registry.example/upload/1?digest=sha256%3Aabc"
    );
    assert_eq!(
        endpoint.resolve_location("https://attacker.example/upload/1"),
        Err(ReferenceError::ForeignOrigin)
    );
}

#[test]
fn verifies_digest_and_explicit_media_negotiation() {
    let body = br#"{"schemaVersion":2}"#;
    let digest = Digest::sha256(body);
    let policy = ContentPolicy::new(
        [
            MediaType::constant(OCI_IMAGE_MANIFEST),
            MediaType::constant(OCI_IMAGE_INDEX),
        ],
        body.len(),
    )
    .expect("policy");
    assert_eq!(
        policy.accept_header(),
        "application/vnd.oci.image.manifest.v1+json, application/vnd.oci.image.index.v1+json"
    );
    let content = policy
        .verify(Some(OCI_IMAGE_MANIFEST), Some(digest.as_str()), body)
        .expect("verified content");
    assert_eq!(content.digest(), &digest);
    assert!(
        policy
            .verify(Some(OCI_IMAGE_MANIFEST), Some("sha256:bad"), body)
            .is_err()
    );
}

#[test]
fn deterministic_fixture_round_trips_and_bounds_transfers() {
    let fixture = deterministic_fixture();
    let digest = Digest::sha256(neotales_oci_distribution::FIXTURE_BLOB);
    let blob = fixture
        .get_blob(
            neotales_oci_distribution::FIXTURE_REPOSITORY,
            &digest,
            TransferPolicy::bounded(),
        )
        .expect("blob");
    assert_eq!(blob.content(), neotales_oci_distribution::FIXTURE_BLOB);

    let manifest = fixture
        .get_manifest(
            neotales_oci_distribution::FIXTURE_REPOSITORY,
            neotales_oci_distribution::FIXTURE_TAG,
            &[MediaType::constant(OCI_IMAGE_MANIFEST)],
            TransferPolicy::bounded(),
        )
        .expect("manifest");
    assert_eq!(manifest.media_type().as_str(), OCI_IMAGE_MANIFEST);
    let index = fixture
        .get_index(
            neotales_oci_distribution::FIXTURE_REPOSITORY,
            neotales_oci_distribution::FIXTURE_INDEX_TAG,
            TransferPolicy::bounded(),
        )
        .expect("index");
    assert_eq!(index.media_type().as_str(), OCI_IMAGE_INDEX);
    assert!(
        fixture
            .get_manifest(
                neotales_oci_distribution::FIXTURE_REPOSITORY,
                neotales_oci_distribution::FIXTURE_TAG,
                &[MediaType::constant(OCI_IMAGE_MANIFEST)],
                TransferPolicy::new(1).expect("limit"),
            )
            .is_err()
    );
}

#[test]
fn fixture_keeps_auth_secrets_out_of_diagnostics() {
    let fixture = LocalRegistryFixture::with_auth(FixtureAuth::bearer("fixture-bearer-secret"));
    let challenge = fixture.challenge().expect("bearer challenge");
    assert!(matches!(challenge, AuthChallenge::Bearer { .. }));
    let diagnostics = format!("{fixture:?} {challenge:?}");
    assert!(!diagnostics.contains("fixture-bearer-secret"));
    assert!(
        !redact_sensitive_text("Authorization: Bearer fixture-bearer-secret")
            .contains("fixture-bearer-secret")
    );

    let basic = LocalRegistryFixture::with_auth(FixtureAuth::basic("alice", "fixture-password"));
    basic
        .session(Some(
            RegistryCredential::basic("alice", "fixture-password").expect("credential"),
        ))
        .put_blob("team/app", b"payload", None, TransferPolicy::bounded())
        .expect("authorized upload");
}

#[test]
fn relaxed_digest_policy_still_rejects_supplied_bad_headers() {
    let body = b"{}";
    let policy = ContentPolicy::default().without_digest_header();
    let digest = Digest::sha256(body);

    assert!(policy.verify(Some(OCI_IMAGE_MANIFEST), None, body).is_ok());
    assert!(
        policy
            .verify(Some(OCI_IMAGE_MANIFEST), Some(digest.as_str()), body)
            .is_ok()
    );
    assert!(
        policy
            .verify(Some(OCI_IMAGE_MANIFEST), Some("sha256:bad"), body)
            .is_err()
    );
    let wrong = Digest::sha256(b"other");
    assert!(
        policy
            .verify(Some(OCI_IMAGE_MANIFEST), Some(wrong.as_str()), body)
            .is_err()
    );
}

#[test]
fn typed_digest_verification_rejects_the_wrong_expected_digest() {
    let body = b"{}";
    let policy = ContentPolicy::default();
    let digest = Digest::sha256(body);
    assert!(
        policy
            .verify_with_digest(
                Some(OCI_IMAGE_MANIFEST),
                &digest,
                Some(digest.as_str()),
                body
            )
            .is_ok()
    );
    let wrong = Digest::sha256(b"other");
    assert!(
        policy
            .verify_with_digest(
                Some(OCI_IMAGE_MANIFEST),
                &wrong,
                Some(digest.as_str()),
                body
            )
            .is_err()
    );
}

#[test]
fn sha512_fixture_round_trip_uses_the_expected_algorithm() {
    let fixture = LocalRegistryFixture::new();
    let body = b"sha512 conformance payload";
    let digest = Digest::compute(DigestAlgorithm::Sha512, body);
    let receipt = fixture
        .put_blob("team/app", body, Some(&digest), TransferPolicy::bounded())
        .expect("sha512 upload");
    assert_eq!(receipt.digest().algorithm(), DigestAlgorithm::Sha512);
    let loaded = fixture
        .get_blob("team/app", &digest, TransferPolicy::bounded())
        .expect("sha512 download");
    assert_eq!(loaded.content(), body);
    assert_eq!(loaded.digest(), &digest);
}

#[test]
fn hostile_endpoints_and_at_suffixes_are_rejected() {
    assert!(RegistryEndpoint::parse("https://registry.example/a/../b").is_err());
    assert!(RegistryEndpoint::parse("https://registry.example/%2e%2e/b").is_err());
    assert!(RegistryEndpoint::from_parts(RegistryScheme::Https, "evil?x", None, "").is_err());
    assert!(RegistryEndpoint::from_parts(RegistryScheme::Https, "evil:5000", None, "").is_err());
    assert!(RegistryReference::parse("registry.example/team/app@latest").is_err());
    assert!(RegistryReference::parse("registry.example/team/app@sha256:bad").is_err());
}

#[test]
fn verified_content_and_redaction_keep_canaries_out_of_diagnostics() {
    let body = b"manifest-secret-canary";
    let digest = Digest::sha256(body);
    let verified = ContentPolicy::default()
        .verify(Some(OCI_IMAGE_MANIFEST), Some(digest.as_str()), body)
        .expect("verified");
    let debug = format!("{verified:?}");
    assert!(!debug.contains("manifest-secret-canary"));
    assert!(debug.contains("body_len"));

    for input in [r#"token: "quoted secret""#, r#"{"token": unquoted-secret}"#] {
        let redacted = redact_sensitive_text(input);
        assert!(!redacted.contains("quoted secret"));
        assert!(!redacted.contains("unquoted-secret"));
    }
}

#[test]
fn digest_addressed_manifest_can_be_read_back() {
    let fixture = LocalRegistryFixture::new();
    let body = br#"{"schemaVersion":2}"#;
    let media_type = MediaType::constant(OCI_IMAGE_MANIFEST);
    let receipt = fixture
        .put_manifest(
            "team/app",
            "stable",
            body,
            &media_type,
            TransferPolicy::bounded(),
        )
        .expect("manifest upload");
    let loaded = fixture
        .get_manifest(
            "team/app",
            receipt.digest().as_str(),
            &[media_type],
            TransferPolicy::bounded(),
        )
        .expect("digest lookup");
    assert_eq!(loaded.content(), body);
}
