//! Explicit media-type and response-content policy for registry manifests.

use std::{collections::BTreeSet, fmt};

use crate::digest::{Digest, DigestError};

/// OCI image manifest media type.
pub const OCI_IMAGE_MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
/// OCI image index media type.
pub const OCI_IMAGE_INDEX: &str = "application/vnd.oci.image.index.v1+json";
/// Docker Schema 2 image manifest media type.
pub const DOCKER_IMAGE_MANIFEST: &str = "application/vnd.docker.distribution.manifest.v2+json";
/// Docker Schema 2 manifest-list media type.
pub const DOCKER_MANIFEST_LIST: &str = "application/vnd.docker.distribution.manifest.list.v2+json";
/// OCI artifact manifest media type used by artifact-oriented clients.
pub const OCI_ARTIFACT_MANIFEST: &str = "application/vnd.oci.artifact.manifest.v1+json";

/// Maximum accepted length of a media type, including parameters.
const MAX_MEDIA_TYPE_LEN: usize = 256;
/// Maximum accepted number of parameters on one media type.
const MAX_MEDIA_TYPE_PARAMETERS: usize = 8;
/// Maximum accepted length of an `Accept` header.
const MAX_ACCEPT_HEADER_LEN: usize = 8 * 1024;
/// Maximum accepted number of `Accept` ranges.
const MAX_ACCEPT_ENTRIES: usize = 128;

/// A validated media type or media-range token.
#[derive(Clone, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct MediaType(String);

impl MediaType {
    /// Parses a media type, preserving parameters in canonical spelling.
    ///
    /// # Errors
    ///
    /// Returns [`NegotiationError::InvalidMediaType`] for malformed input or
    /// input that exceeds the crate's fixed length and parameter bounds.
    pub fn parse(value: &str) -> Result<Self, NegotiationError> {
        let value = value.trim();
        if value.is_empty()
            || value.len() > MAX_MEDIA_TYPE_LEN
            || value.bytes().any(|byte| byte.is_ascii_control())
        {
            return Err(NegotiationError::InvalidMediaType);
        }
        let mut parts = value.split(';');
        let essence = parts.next().unwrap_or_default().trim();
        let (type_name, subtype) = essence
            .split_once('/')
            .ok_or(NegotiationError::InvalidMediaType)?;
        if !valid_token(type_name) || !valid_subtype(subtype) {
            return Err(NegotiationError::InvalidMediaType);
        }
        let mut normalized = format!(
            "{}/{}",
            type_name.to_ascii_lowercase(),
            subtype.to_ascii_lowercase()
        );
        let mut parameter_count = 0;
        for parameter in parts {
            parameter_count += 1;
            if parameter_count > MAX_MEDIA_TYPE_PARAMETERS {
                return Err(NegotiationError::InputTooLarge);
            }
            let parameter = parameter.trim();
            if parameter.is_empty() {
                return Err(NegotiationError::InvalidMediaType);
            }
            let (key, value) = parameter
                .split_once('=')
                .ok_or(NegotiationError::InvalidMediaType)?;
            let key = key.trim();
            let value = value.trim().trim_matches('"');
            if !valid_token(key)
                || value.is_empty()
                || value.len() > MAX_MEDIA_TYPE_LEN
                || value.bytes().any(|byte| byte.is_ascii_control())
            {
                return Err(NegotiationError::InvalidMediaType);
            }
            normalized.push_str("; ");
            normalized.push_str(&key.to_ascii_lowercase());
            normalized.push('=');
            normalized.push_str(value);
        }
        Ok(Self(normalized))
    }

    /// Parses a media type and panics only for a compile-time-known constant.
    ///
    /// # Panics
    ///
    /// Panics when `value` is not a valid media type.
    #[must_use]
    pub fn constant(value: &str) -> Self {
        Self::parse(value).expect("constant media type must be valid")
    }

    /// Returns the canonical media type string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns the type/subtype portion without parameters.
    #[must_use]
    pub fn essence(&self) -> &str {
        self.0.split(';').next().unwrap_or(&self.0)
    }

    /// Returns whether this is an exact type/subtype rather than a wildcard.
    #[must_use]
    pub fn is_exact(&self) -> bool {
        self.essence() != "*/*" && !self.essence().ends_with("/*")
    }

    /// Returns the RFC 7231 media-range specificity.
    ///
    /// `2` is an exact `type/subtype`, `1` is `type/*`, and `0` is `*/*`.
    #[must_use]
    pub fn specificity(&self) -> u8 {
        let (type_name, subtype) = self.essence().split_once('/').unwrap_or_default();
        if type_name == "*" {
            0
        } else if subtype == "*" {
            1
        } else {
            2
        }
    }

    /// Returns whether this media range matches `candidate`.
    ///
    /// The type and subtype are compared after the `*` wildcard rules. A
    /// parameter on this range then restricts the match: every parameter must
    /// also appear on `candidate` with exactly the same value, compared
    /// case-insensitively by name. A range without parameters (a plain media
    /// type such as a registry manifest type) still matches a response that
    /// carries parameters such as `charset`, so parameter-insensitive callers
    /// keep their behavior.
    #[must_use]
    pub fn matches(&self, candidate: &MediaType) -> bool {
        let (left_type, left_subtype) = self.essence().split_once('/').unwrap_or_default();
        let (right_type, right_subtype) = candidate.essence().split_once('/').unwrap_or_default();
        if !((left_type == "*" || left_type == right_type)
            && (left_subtype == "*" || left_subtype == right_subtype))
        {
            return false;
        }
        self.parameters()
            .all(|(name, value)| candidate.parameter(name) == Some(value))
    }

    /// Returns the media type's parameters as canonical name/value pairs.
    fn parameters(&self) -> impl Iterator<Item = (&str, &str)> {
        self.0.split(';').skip(1).filter_map(|parameter| {
            let (name, value) = parameter.trim().split_once('=')?;
            Some((name.trim(), value.trim()))
        })
    }

    /// Returns the value of `name`, comparing parameter names case-insensitively.
    fn parameter(&self, name: &str) -> Option<&str> {
        self.parameters()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value)
    }
}

impl fmt::Display for MediaType {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl fmt::Debug for MediaType {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_tuple("MediaType").field(&self.0).finish()
    }
}

/// One entry in an `Accept` header.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AcceptEntry {
    media_type: MediaType,
    quality: u16,
}

impl AcceptEntry {
    /// Creates an entry with quality `1.0`.
    ///
    /// # Errors
    ///
    /// This constructor currently cannot fail; the result keeps the entry
    /// construction API uniform with quality-bearing constructors.
    pub fn new(media_type: MediaType) -> Result<Self, NegotiationError> {
        Ok(Self {
            media_type,
            quality: 1_000,
        })
    }

    /// Creates an entry with a quality value in thousandths (`0..=1000`).
    ///
    /// # Errors
    ///
    /// Returns [`NegotiationError::InvalidQuality`] above `1000`.
    pub fn with_quality(media_type: MediaType, quality: u16) -> Result<Self, NegotiationError> {
        if quality > 1_000 {
            return Err(NegotiationError::InvalidQuality);
        }
        Ok(Self {
            media_type,
            quality,
        })
    }

    /// Returns the media range.
    #[must_use]
    pub const fn media_type(&self) -> &MediaType {
        &self.media_type
    }

    /// Returns the quality value in thousandths.
    #[must_use]
    pub const fn quality(&self) -> u16 {
        self.quality
    }

    fn rendered(&self) -> String {
        if self.quality == 1_000 {
            self.media_type.to_string()
        } else {
            format!(
                "{};q={:.3}",
                self.media_type,
                f64::from(self.quality) / 1000.0
            )
        }
    }
}

/// Parsed and rendered `Accept` header entries.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AcceptHeader {
    entries: Vec<AcceptEntry>,
}

impl AcceptHeader {
    /// Parses an `Accept` header, retaining caller order for deterministic ties.
    ///
    /// Only the `q` parameter is understood here; any other parameter is
    /// rejected explicitly rather than silently discarded.
    ///
    /// # Errors
    ///
    /// Returns an error for an empty header, malformed media range, invalid
    /// quality value, unsupported parameter, or input over the fixed bounds.
    pub fn parse(value: &str) -> Result<Self, NegotiationError> {
        if value.trim().is_empty()
            || value
                .bytes()
                .any(|byte| byte.is_ascii_control() && byte != b'\t')
        {
            return Err(NegotiationError::EmptyAcceptHeader);
        }
        if value.len() > MAX_ACCEPT_HEADER_LEN {
            return Err(NegotiationError::InputTooLarge);
        }
        let mut entries = Vec::new();
        for raw_entry in split_header_parts(value) {
            let raw_entry = raw_entry.trim();
            if raw_entry.is_empty() {
                continue;
            }
            if entries.len() == MAX_ACCEPT_ENTRIES {
                return Err(NegotiationError::InputTooLarge);
            }
            let mut pieces = raw_entry.split(';');
            let media_type = MediaType::parse(pieces.next().unwrap_or_default())?;
            let mut quality = None;
            for parameter in pieces {
                let (key, value) = parameter
                    .split_once('=')
                    .ok_or(NegotiationError::InvalidQuality)?;
                if key.trim().eq_ignore_ascii_case("q") {
                    if quality.is_some() {
                        return Err(NegotiationError::InvalidQuality);
                    }
                    quality = Some(parse_quality(value.trim())?);
                } else {
                    return Err(NegotiationError::UnsupportedParameter);
                }
            }
            entries.push(AcceptEntry {
                media_type,
                quality: quality.unwrap_or(1_000),
            });
        }
        if entries.is_empty() {
            return Err(NegotiationError::EmptyAcceptHeader);
        }
        Ok(Self { entries })
    }

    /// Builds an accept header from entries.
    ///
    /// # Errors
    ///
    /// Returns [`NegotiationError::EmptyAcceptHeader`] for no entries.
    pub fn from_entries(entries: Vec<AcceptEntry>) -> Result<Self, NegotiationError> {
        if entries.is_empty() {
            return Err(NegotiationError::EmptyAcceptHeader);
        }
        Ok(Self { entries })
    }

    /// Returns the entries in deterministic caller order.
    #[must_use]
    pub fn entries(&self) -> &[AcceptEntry] {
        &self.entries
    }

    /// Renders the header.
    #[must_use]
    pub fn to_header_value(&self) -> String {
        self.entries
            .iter()
            .map(AcceptEntry::rendered)
            .collect::<Vec<_>>()
            .join(", ")
    }

    /// Selects the best matching entry for a response media type.
    ///
    /// Selection follows RFC 7231 precedence: the most specific matching
    /// media range decides first (`type/subtype` > `type/*` > `*/*`), and only
    /// then does the highest quality win. An explicit `q=0` exact match
    /// therefore excludes a response even when a broader wildcard has `q=1`.
    /// Returns `None` when the effective quality is zero.
    #[must_use]
    pub fn negotiate(&self, response: &MediaType) -> Option<&AcceptEntry> {
        let mut selected: Option<&AcceptEntry> = None;
        for entry in self
            .entries
            .iter()
            .filter(|entry| entry.media_type.matches(response))
        {
            let rank = (entry.media_type.specificity(), entry.quality);
            if selected
                .is_none_or(|current| rank > (current.media_type.specificity(), current.quality))
            {
                selected = Some(entry);
            }
        }
        selected.filter(|entry| entry.quality > 0)
    }
}

/// Explicit response policy for a registry transfer.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ContentPolicy {
    accepted: Vec<MediaType>,
    max_bytes: usize,
    require_digest_header: bool,
}

impl Default for ContentPolicy {
    fn default() -> Self {
        Self {
            accepted: default_manifest_media_types(),
            max_bytes: 4 * 1024 * 1024,
            require_digest_header: true,
        }
    }
}

impl ContentPolicy {
    /// Creates a policy from explicit accepted media types.
    ///
    /// # Errors
    ///
    /// Returns an error for an empty list, duplicate media type, or zero byte
    /// limit.
    pub fn new(
        accepted: impl IntoIterator<Item = MediaType>,
        max_bytes: usize,
    ) -> Result<Self, NegotiationError> {
        if max_bytes == 0 {
            return Err(NegotiationError::InvalidLimit);
        }
        let accepted: Vec<_> = accepted.into_iter().collect();
        if accepted.is_empty() {
            return Err(NegotiationError::EmptyAcceptHeader);
        }
        let mut seen = BTreeSet::new();
        if accepted
            .iter()
            .any(|media_type| !seen.insert(media_type.clone()))
        {
            return Err(NegotiationError::DuplicateMediaType);
        }
        Ok(Self {
            accepted,
            max_bytes,
            require_digest_header: true,
        })
    }

    /// Creates the standard OCI/Docker manifest policy.
    #[must_use]
    pub fn manifests() -> Self {
        Self::default()
    }

    /// Creates a bounded opaque-blob policy.
    ///
    /// # Errors
    ///
    /// Returns an error when `max_bytes` is zero.
    pub fn blob(max_bytes: usize) -> Result<Self, NegotiationError> {
        Self::new([MediaType::constant("application/octet-stream")], max_bytes)
    }

    /// Returns the accepted media types in caller order.
    #[must_use]
    pub fn accepted_media_types(&self) -> &[MediaType] {
        &self.accepted
    }

    /// Returns the maximum response size in bytes.
    #[must_use]
    pub const fn max_bytes(&self) -> usize {
        self.max_bytes
    }

    /// Returns whether a digest header is mandatory.
    #[must_use]
    pub const fn require_digest_header(&self) -> bool {
        self.require_digest_header
    }

    /// Changes the maximum response size.
    ///
    /// # Errors
    ///
    /// Returns [`NegotiationError::InvalidLimit`] when `max_bytes` is zero.
    pub fn with_max_bytes(mut self, max_bytes: usize) -> Result<Self, NegotiationError> {
        if max_bytes == 0 {
            return Err(NegotiationError::InvalidLimit);
        }
        self.max_bytes = max_bytes;
        Ok(self)
    }

    /// Allows a computed digest only when a registry omits
    /// `Docker-Content-Digest`.
    ///
    /// This relaxes presence, not verification: if the header is supplied it is
    /// always parsed and checked against the body, so a malformed or mismatched
    /// header still fails closed.
    #[must_use]
    pub const fn without_digest_header(mut self) -> Self {
        self.require_digest_header = false;
        self
    }

    /// Renders the explicit `Accept` header.
    #[must_use]
    pub fn accept_header(&self) -> String {
        self.accepted
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    }

    /// Returns whether a media type is explicitly accepted for an upload.
    #[must_use]
    pub fn accepts_upload(&self, media_type: &MediaType) -> bool {
        self.accepted
            .iter()
            .any(|accepted| accepted.matches(media_type))
    }

    /// Verifies and bounds a response body.
    ///
    /// # Errors
    ///
    /// Returns an error for an oversized body, missing/unsupported media type,
    /// missing/malformed digest header, or digest mismatch.
    pub fn verify(
        &self,
        content_type: Option<&str>,
        docker_content_digest: Option<&str>,
        content: &[u8],
    ) -> Result<VerifiedContent, NegotiationError> {
        let response_type = self.check_response(content_type, content)?;
        let digest = if let Some(header) = docker_content_digest {
            let advertised = Digest::parse(header).map_err(NegotiationError::InvalidDigest)?;
            if !advertised.matches(content) {
                return Err(NegotiationError::DigestMismatch);
            }
            advertised
        } else {
            if self.require_digest_header {
                return Err(NegotiationError::MissingDigestHeader);
            }
            Digest::sha256(content)
        };
        Ok(VerifiedContent {
            content: content.to_vec(),
            media_type: response_type,
            digest,
        })
    }

    /// Verifies a response against an expected typed digest.
    ///
    /// The header, when present, must parse and equal `expected`; the body must
    /// hash to `expected` regardless. An absent header is accepted only when
    /// this policy was relaxed with [`ContentPolicy::without_digest_header`].
    ///
    /// # Errors
    ///
    /// Returns the same policy errors as [`ContentPolicy::verify`].
    pub fn verify_with_digest(
        &self,
        content_type: Option<&str>,
        expected: &Digest,
        docker_content_digest: Option<&str>,
        content: &[u8],
    ) -> Result<VerifiedContent, NegotiationError> {
        let response_type = self.check_response(content_type, content)?;
        match docker_content_digest {
            Some(header) => {
                let advertised = Digest::parse(header).map_err(NegotiationError::InvalidDigest)?;
                if advertised != *expected {
                    return Err(NegotiationError::DigestMismatch);
                }
            }
            None if self.require_digest_header => {
                return Err(NegotiationError::MissingDigestHeader);
            }
            None => {}
        }
        expected
            .verify(content)
            .map_err(|_| NegotiationError::DigestMismatch)?;
        Ok(VerifiedContent {
            content: content.to_vec(),
            media_type: response_type,
            digest: expected.clone(),
        })
    }

    fn check_response(
        &self,
        content_type: Option<&str>,
        content: &[u8],
    ) -> Result<MediaType, NegotiationError> {
        if content.len() > self.max_bytes {
            return Err(NegotiationError::ResponseTooLarge {
                actual: content.len(),
                maximum: self.max_bytes,
            });
        }
        let content_type = content_type.ok_or(NegotiationError::MissingContentType)?;
        let response_type = MediaType::parse(content_type)?;
        if !self
            .accepted
            .iter()
            .any(|accepted| accepted.matches(&response_type))
        {
            return Err(NegotiationError::UnsupportedMediaType(response_type));
        }
        Ok(response_type)
    }
}

/// Content that passed media-type, size, and digest checks.
///
/// `Debug` deliberately reports only the media type, digest, and body length:
/// the verified bytes may themselves be secret-bearing, so they are never
/// written into a diagnostic.
#[derive(Clone, Eq, PartialEq)]
pub struct VerifiedContent {
    content: Vec<u8>,
    media_type: MediaType,
    digest: Digest,
}

impl fmt::Debug for VerifiedContent {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("VerifiedContent")
            .field("media_type", &self.media_type)
            .field("digest", &self.digest)
            .field("body_len", &self.content.len())
            .finish()
    }
}

impl VerifiedContent {
    /// Returns the verified bytes.
    #[must_use]
    pub fn content(&self) -> &[u8] {
        &self.content
    }

    /// Consumes the value and returns the verified bytes.
    #[must_use]
    pub fn into_content(self) -> Vec<u8> {
        self.content
    }

    /// Returns the negotiated media type.
    #[must_use]
    pub const fn media_type(&self) -> &MediaType {
        &self.media_type
    }

    /// Returns the verified digest.
    #[must_use]
    pub const fn digest(&self) -> &Digest {
        &self.digest
    }

    /// Returns the number of verified bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.content.len()
    }

    /// Returns whether the verified content is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.content.is_empty()
    }
}

/// Errors returned by media-type and content policy checks.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum NegotiationError {
    /// A media type was empty, malformed, or contained a control character.
    InvalidMediaType,
    /// An `Accept` header had no usable entries.
    EmptyAcceptHeader,
    /// A quality value was outside `0.000..=1.000` or malformed.
    InvalidQuality,
    /// An `Accept` entry carried a parameter other than `q`.
    UnsupportedParameter,
    /// An `Accept` header, media type, or parameter list exceeded its bound.
    InputTooLarge,
    /// The same media type was listed more than once.
    DuplicateMediaType,
    /// A configured transfer limit was zero.
    InvalidLimit,
    /// The response exceeded the configured byte limit.
    ResponseTooLarge {
        /// Actual response size.
        actual: usize,
        /// Configured maximum size.
        maximum: usize,
    },
    /// The response did not provide `Content-Type`.
    MissingContentType,
    /// The response media type was not accepted by policy.
    UnsupportedMediaType(MediaType),
    /// The response did not provide the required digest header.
    MissingDigestHeader,
    /// The digest header was malformed.
    InvalidDigest(DigestError),
    /// The response digest did not match its bytes.
    DigestMismatch,
}

impl fmt::Display for NegotiationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMediaType => formatter.write_str("media type is invalid"),
            Self::EmptyAcceptHeader => {
                formatter.write_str("content negotiation has no accepted media types")
            }
            Self::InvalidQuality => formatter.write_str("content negotiation quality is invalid"),
            Self::UnsupportedParameter => {
                formatter.write_str("content negotiation parameter is not supported")
            }
            Self::InputTooLarge => {
                formatter.write_str("content negotiation input exceeds its bound")
            }
            Self::DuplicateMediaType => {
                formatter.write_str("content negotiation contains duplicate media types")
            }
            Self::InvalidLimit => formatter.write_str("content transfer limit must be positive"),
            Self::ResponseTooLarge { actual, maximum } => {
                write!(
                    formatter,
                    "content response is too large: {actual} bytes exceeds {maximum}"
                )
            }
            Self::MissingContentType => formatter.write_str("content response has no media type"),
            Self::UnsupportedMediaType(media_type) => write!(
                formatter,
                "content media type is not accepted: {media_type}"
            ),
            Self::MissingDigestHeader => {
                formatter.write_str("content response has no Docker-Content-Digest header")
            }
            Self::InvalidDigest(error) => {
                write!(formatter, "content digest header is invalid: {error}")
            }
            Self::DigestMismatch => {
                formatter.write_str("content response digest does not match its bytes")
            }
        }
    }
}

impl std::error::Error for NegotiationError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidDigest(error) => Some(error),
            _ => None,
        }
    }
}

fn default_manifest_media_types() -> Vec<MediaType> {
    [
        OCI_IMAGE_MANIFEST,
        OCI_IMAGE_INDEX,
        DOCKER_IMAGE_MANIFEST,
        DOCKER_MANIFEST_LIST,
        OCI_ARTIFACT_MANIFEST,
    ]
    .into_iter()
    .map(MediaType::constant)
    .collect()
}

fn valid_token(value: &str) -> bool {
    !value.is_empty()
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(
                    byte,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

fn valid_subtype(value: &str) -> bool {
    valid_token(value)
}

/// Parses an RFC 7231 `qvalue` into thousandths.
///
/// Grammar: `("0" ["." 0*3DIGIT]) / ("1" ["." 0*3("0")])`. A leading plus or
/// minus, a leading zero (`01`), more than three fractional digits, and any
/// value above `1.000` are all rejected.
fn parse_quality(value: &str) -> Result<u16, NegotiationError> {
    let (whole, fraction) = match value.split_once('.') {
        Some((whole, fraction)) => (whole, Some(fraction)),
        None => (value, None),
    };
    if whole != "0" && whole != "1" {
        return Err(NegotiationError::InvalidQuality);
    }
    let mut thousandths = 0_u16;
    if let Some(fraction) = fraction {
        if fraction.len() > 3 || !fraction.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(NegotiationError::InvalidQuality);
        }
        for byte in fraction.bytes() {
            thousandths = thousandths * 10 + u16::from(byte - b'0');
        }
        for _ in fraction.len()..3 {
            thousandths *= 10;
        }
    }
    if whole == "1" {
        if thousandths != 0 {
            return Err(NegotiationError::InvalidQuality);
        }
        return Ok(1_000);
    }
    Ok(thousandths)
}

fn split_header_parts(value: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0;
    let mut quoted = false;
    let mut escaped = false;
    for (index, character) in value.char_indices() {
        if escaped {
            escaped = false;
        } else if character == '\\' && quoted {
            escaped = true;
        } else if character == '"' {
            quoted = !quoted;
        } else if character == ',' && !quoted {
            parts.push(&value[start..index]);
            start = index + character.len_utf8();
        }
    }
    parts.push(&value[start..]);
    parts
}

#[cfg(test)]
mod tests {
    use super::{
        AcceptHeader, ContentPolicy, Digest, MAX_ACCEPT_ENTRIES, MAX_ACCEPT_HEADER_LEN, MediaType,
        NegotiationError, OCI_IMAGE_INDEX, OCI_IMAGE_MANIFEST,
    };

    #[test]
    fn renders_explicit_accept_header() {
        let policy = ContentPolicy::new(
            [
                MediaType::constant(OCI_IMAGE_MANIFEST),
                MediaType::constant(OCI_IMAGE_INDEX),
            ],
            1024,
        )
        .expect("policy");
        assert_eq!(
            policy.accept_header(),
            "application/vnd.oci.image.manifest.v1+json, application/vnd.oci.image.index.v1+json"
        );
    }

    #[test]
    fn verifies_content_type_size_and_digest() {
        let policy = ContentPolicy::default();
        let body = b"{}";
        let digest = super::Digest::sha256(body);
        let content = policy
            .verify(Some(OCI_IMAGE_MANIFEST), Some(&digest.to_string()), body)
            .expect("verified content");
        assert_eq!(content.content(), body);
        assert_eq!(content.digest(), &digest);
    }

    #[test]
    fn relaxed_digest_header_still_verifies_when_present() {
        let policy = ContentPolicy::default().without_digest_header();
        let body = b"{}";
        let digest = super::Digest::sha256(body);

        let computed = policy
            .verify(Some(OCI_IMAGE_MANIFEST), None, body)
            .expect("absent header");
        assert_eq!(computed.digest(), &digest);

        assert!(matches!(
            policy.verify(Some(OCI_IMAGE_MANIFEST), Some("sha256:bad"), body),
            Err(NegotiationError::InvalidDigest(_))
        ));
        let wrong = super::Digest::sha256(b"other");
        assert_eq!(
            policy.verify(Some(OCI_IMAGE_MANIFEST), Some(wrong.as_str()), body),
            Err(NegotiationError::DigestMismatch)
        );
        assert!(
            policy
                .verify(Some(OCI_IMAGE_MANIFEST), Some(digest.as_str()), body)
                .is_ok()
        );
    }

    #[test]
    fn verify_with_digest_enforces_the_typed_digest() {
        let policy = ContentPolicy::default();
        let body = b"{}";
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
        assert_eq!(
            policy.verify_with_digest(
                Some(OCI_IMAGE_MANIFEST),
                &wrong,
                Some(digest.as_str()),
                body
            ),
            Err(NegotiationError::DigestMismatch)
        );
        assert!(matches!(
            policy.verify_with_digest(Some(OCI_IMAGE_MANIFEST), &digest, None, body),
            Err(NegotiationError::MissingDigestHeader)
        ));
        let relaxed = policy.clone().without_digest_header();
        assert!(
            relaxed
                .verify_with_digest(Some(OCI_IMAGE_MANIFEST), &digest, None, body)
                .is_ok()
        );
        assert!(matches!(
            relaxed.verify_with_digest(Some(OCI_IMAGE_MANIFEST), &digest, Some("sha256:bad"), body),
            Err(NegotiationError::InvalidDigest(_))
        ));
    }

    #[test]
    fn quality_grammar_is_strict() {
        for valid in ["0", "0.", "0.5", "0.500", "0.005", "1", "1.", "1.000"] {
            assert!(
                AcceptHeader::parse(&format!("{OCI_IMAGE_MANIFEST};q={valid}")).is_ok(),
                "expected {valid} to parse"
            );
        }
        for invalid in [
            "1.001", "2", "01", ".5", "-0.1", "+0.5", "0.1234", "1.1", "",
        ] {
            assert!(
                AcceptHeader::parse(&format!("{OCI_IMAGE_MANIFEST};q={invalid}")).is_err(),
                "expected {invalid} to fail"
            );
        }
    }

    #[test]
    fn specificity_precedes_quality_and_honors_q_zero() {
        let manifest = MediaType::constant(OCI_IMAGE_MANIFEST);

        let excluded =
            AcceptHeader::parse(&format!("{OCI_IMAGE_MANIFEST};q=0, */*;q=1")).expect("header");
        assert!(excluded.negotiate(&manifest).is_none());

        let exact_wins =
            AcceptHeader::parse(&format!("{OCI_IMAGE_MANIFEST};q=0.5, */*;q=1")).expect("header");
        assert_eq!(
            exact_wins
                .negotiate(&manifest)
                .map(super::AcceptEntry::quality),
            Some(500)
        );

        let type_wildcard = AcceptHeader::parse("application/*;q=0.7, */*;q=1").expect("header");
        assert_eq!(
            type_wildcard
                .negotiate(&manifest)
                .map(super::AcceptEntry::quality),
            Some(700)
        );

        let wildcard_only = AcceptHeader::parse("*/*;q=0").expect("header");
        assert!(wildcard_only.negotiate(&manifest).is_none());
    }

    #[test]
    fn rejects_unsupported_parameters_and_oversized_input() {
        assert_eq!(
            AcceptHeader::parse(&format!("{OCI_IMAGE_MANIFEST};level=1")),
            Err(NegotiationError::UnsupportedParameter)
        );

        let mut too_many = String::new();
        for _ in 0..=MAX_ACCEPT_ENTRIES {
            too_many.push_str(OCI_IMAGE_MANIFEST);
            too_many.push(',');
        }
        assert_eq!(
            AcceptHeader::parse(&too_many),
            Err(NegotiationError::InputTooLarge)
        );

        let oversized = format!("{OCI_IMAGE_MANIFEST}{}", "a".repeat(MAX_ACCEPT_HEADER_LEN));
        assert_eq!(
            AcceptHeader::parse(&oversized),
            Err(NegotiationError::InputTooLarge)
        );

        let mut many_parameters = String::from("application/octet-stream");
        for _ in 0..=super::MAX_MEDIA_TYPE_PARAMETERS {
            many_parameters.push_str(";a=b");
        }
        assert_eq!(
            MediaType::parse(&many_parameters),
            Err(NegotiationError::InputTooLarge)
        );
    }

    #[test]
    fn debug_never_dumps_verified_body_bytes() {
        let policy = ContentPolicy::default()
            .with_max_bytes(1024)
            .expect("limit");
        let body = b"super-secret-body-bytes";
        let digest = Digest::sha256(body);
        let verified = policy
            .verify(Some(OCI_IMAGE_MANIFEST), Some(digest.as_str()), body)
            .expect("verified");
        let debug = format!("{verified:?}");
        assert!(!debug.contains("super-secret-body-bytes"));
        assert!(debug.contains("body_len"));
        assert!(debug.contains(&digest.to_string()));
    }

    #[test]
    fn media_type_matching_honors_parameters() {
        let plain = MediaType::parse("text/plain").expect("type");
        let utf8 = MediaType::parse("text/plain; charset=utf-8").expect("type");
        let latin1 = MediaType::parse("text/plain; charset=latin1").expect("type");
        // Parameter names are case-insensitive, values are not.
        let upper_name = MediaType::parse("text/plain; Charset=utf-8").expect("type");
        let upper_value = MediaType::parse("text/plain; charset=UTF-8").expect("type");

        // A range without parameters matches any candidate parameters.
        assert!(plain.matches(&utf8));
        assert!(plain.matches(&latin1));
        // A range with parameters requires exactly those values.
        assert!(utf8.matches(&utf8));
        assert!(upper_name.matches(&utf8));
        assert!(utf8.matches(&upper_name));
        assert!(!utf8.matches(&latin1));
        assert!(!latin1.matches(&utf8));
        assert!(!utf8.matches(&plain));
        assert!(!utf8.matches(&upper_value));
        // Wildcards still apply before parameters.
        let wildcard = MediaType::parse("*/*; charset=utf-8").expect("type");
        assert!(wildcard.matches(&utf8));
        assert!(!wildcard.matches(&latin1));
        assert!(!wildcard.matches(&MediaType::parse("text/html").expect("type")));
    }

    #[test]
    fn content_policy_accepts_parameterized_responses_for_plain_manifest_types() {
        let policy = ContentPolicy::default();
        let body = b"{}";
        let digest = Digest::sha256(body);
        let content_type = format!("{OCI_IMAGE_MANIFEST}; charset=UTF-8");
        let verified = policy
            .verify(Some(&content_type), Some(digest.as_str()), body)
            .expect("a parameterized manifest response is still the accepted type");
        assert_eq!(
            verified.media_type().as_str(),
            "application/vnd.oci.image.manifest.v1+json; charset=UTF-8"
        );

        let restricted = ContentPolicy::new(
            [MediaType::parse("text/plain; charset=utf-8").expect("type")],
            1024,
        )
        .expect("policy");
        let body = b"hello";
        let digest = Digest::sha256(body);
        assert!(
            restricted
                .verify(
                    Some("text/plain; charset=utf-8"),
                    Some(digest.as_str()),
                    body
                )
                .is_ok()
        );
        assert!(matches!(
            restricted.verify(
                Some("text/plain; charset=latin1"),
                Some(digest.as_str()),
                body
            ),
            Err(NegotiationError::UnsupportedMediaType(_))
        ));
    }

    #[test]
    fn rejects_mismatch_and_oversized_content() {
        let policy = ContentPolicy::default().with_max_bytes(1).expect("limit");
        let body = b"{}";
        let wrong = super::Digest::sha256(b"other");
        assert!(
            policy
                .verify(Some(OCI_IMAGE_MANIFEST), Some(&wrong.to_string()), body)
                .is_err()
        );
        let digest = super::Digest::sha256(body);
        assert!(
            policy
                .verify(Some(OCI_IMAGE_MANIFEST), Some(&digest.to_string()), body)
                .is_err()
        );
    }
}
