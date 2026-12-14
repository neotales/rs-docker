//! Secret-safe authentication policy for OCI Distribution requests.
//!
//! This module intentionally defines its own credential provider.  It does
//! not consume Docker Engine credentials, `X-Registry-Auth`, or a Docker
//! credential-helper response.  A distribution caller must pass a provider
//! explicitly to the transport it constructs.

use std::{collections::BTreeMap, fmt};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use sha2::{Digest as ShaDigest, Sha256};
use url::{Host, Url};
use zeroize::{Zeroize, Zeroizing};

use crate::reference::{ReferenceError, normalize_registry};

const REDACTED: &str = "[REDACTED]";
/// Maximum accepted length of one credential component.
const MAX_CREDENTIAL_BYTES: usize = 8 * 1024;
/// Maximum accepted length of a `WWW-Authenticate` header value.
const MAX_CHALLENGE_HEADER_BYTES: usize = 8 * 1024;
/// Maximum accepted number of challenges in one header value.
const MAX_CHALLENGES: usize = 16;
/// Maximum accepted number of parameters on one challenge.
const MAX_CHALLENGE_PARAMETERS: usize = 16;
/// Maximum accepted length of one challenge parameter value.
const MAX_CHALLENGE_PARAMETER_BYTES: usize = 2 * 1024;

/// The HTTP authentication scheme used by a registry credential.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[non_exhaustive]
pub enum CredentialScheme {
    /// RFC 7617-style username/password authentication.
    Basic,
    /// A bearer token issued by a registry token service.
    Bearer,
}

impl CredentialScheme {
    /// Returns the canonical scheme name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Basic => "Basic",
            Self::Bearer => "Bearer",
        }
    }
}

impl fmt::Display for CredentialScheme {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

#[derive(Clone, Default, Eq, PartialEq)]
struct SecretValue(String);

impl SecretValue {
    fn new(value: String) -> Self {
        Self(value)
    }

    fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SecretValue {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(REDACTED)
    }
}

impl fmt::Display for SecretValue {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(REDACTED)
    }
}

impl Drop for SecretValue {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// A credential scoped to one registry operation.
///
/// The secret is zeroized on drop and is always redacted from `Debug` and
/// `Display`.  [`RegistryCredential::authorization_value`] is the explicit
/// escape hatch for a transport that must construct an HTTP header.
pub struct RegistryCredential {
    scheme: CredentialScheme,
    username: Option<String>,
    secret: SecretValue,
}

impl RegistryCredential {
    /// Validates and creates username/password credentials.
    ///
    /// # Errors
    ///
    /// Returns [`CredentialError::InvalidCredential`] when the username or
    /// password is empty, exceeds the fixed bound, contains a control character
    /// (including `\r`, `\n`, and `\0`), or when the username contains `:`.
    pub fn basic(
        username: impl Into<String>,
        password: impl Into<String>,
    ) -> Result<Self, CredentialError> {
        let username = username.into();
        let password = password.into();
        if username.is_empty()
            || password.is_empty()
            || username.len() > MAX_CREDENTIAL_BYTES
            || password.len() > MAX_CREDENTIAL_BYTES
            || username.contains(':')
            || contains_control(&username)
            || contains_control(&password)
        {
            return Err(CredentialError::InvalidCredential);
        }
        Ok(Self {
            scheme: CredentialScheme::Basic,
            username: Some(username),
            secret: SecretValue::new(password),
        })
    }

    /// Validates and creates bearer-token credentials.
    ///
    /// # Errors
    ///
    /// Returns [`CredentialError::InvalidCredential`] when the token is empty,
    /// exceeds the fixed bound, or contains whitespace or a control character
    /// (which would allow header injection).
    pub fn bearer(token: impl Into<String>) -> Result<Self, CredentialError> {
        let token = token.into();
        if token.is_empty()
            || token.len() > MAX_CREDENTIAL_BYTES
            || token
                .bytes()
                .any(|byte| byte.is_ascii_whitespace() || byte.is_ascii_control())
        {
            return Err(CredentialError::InvalidCredential);
        }
        Ok(Self {
            scheme: CredentialScheme::Bearer,
            username: None,
            secret: SecretValue::new(token),
        })
    }

    /// Alias for [`RegistryCredential::basic`].
    ///
    /// # Errors
    ///
    /// Returns the same validation errors as [`RegistryCredential::basic`].
    pub fn try_basic(
        username: impl Into<String>,
        password: impl Into<String>,
    ) -> Result<Self, CredentialError> {
        Self::basic(username, password)
    }

    /// Alias for [`RegistryCredential::bearer`].
    ///
    /// # Errors
    ///
    /// Returns the same validation errors as [`RegistryCredential::bearer`].
    pub fn try_bearer(token: impl Into<String>) -> Result<Self, CredentialError> {
        Self::bearer(token)
    }

    /// Parses one `Authorization` header value.
    ///
    /// The decoded Basic credentials are zeroized after the validated
    /// constructor copies them into the credential.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed, unsupported, oversized, or empty
    /// authorization values.
    pub fn from_authorization(value: &str) -> Result<Self, CredentialError> {
        if value.is_empty()
            || value.len() > MAX_CREDENTIAL_BYTES + 128
            || value.bytes().any(|byte| byte.is_ascii_control())
        {
            return Err(CredentialError::InvalidAuthorization);
        }
        let (scheme, parameter) = value
            .split_once(char::is_whitespace)
            .ok_or(CredentialError::InvalidAuthorization)?;
        let parameter = parameter.trim();
        if parameter.is_empty() {
            return Err(CredentialError::InvalidAuthorization);
        }
        if scheme.eq_ignore_ascii_case("basic") {
            let decoded = Zeroizing::new(
                STANDARD
                    .decode(parameter)
                    .map_err(|_| CredentialError::InvalidAuthorization)?,
            );
            let decoded =
                std::str::from_utf8(&decoded).map_err(|_| CredentialError::InvalidAuthorization)?;
            let (username, password) = decoded
                .split_once(':')
                .ok_or(CredentialError::InvalidAuthorization)?;
            Self::basic(username, password)
        } else if scheme.eq_ignore_ascii_case("bearer") {
            Self::bearer(parameter)
        } else {
            Err(CredentialError::UnsupportedScheme)
        }
    }

    /// Returns the authentication scheme.
    #[must_use]
    pub const fn scheme(&self) -> CredentialScheme {
        self.scheme
    }

    /// Returns the non-secret username for basic credentials.
    #[must_use]
    pub fn username(&self) -> Option<&str> {
        self.username.as_deref()
    }

    /// Returns whether a secret is present.
    #[must_use]
    pub fn has_secret(&self) -> bool {
        !self.secret.expose().is_empty()
    }

    /// Constructs an explicitly requested HTTP authorization value.
    ///
    /// The returned [`Zeroizing`] wrapper clears the temporary header string
    /// when it is dropped.  Callers should still avoid logging it.
    #[must_use]
    pub fn authorization_value(&self) -> Zeroizing<String> {
        match self.scheme {
            CredentialScheme::Basic => {
                let username = self.username.as_deref().unwrap_or_default();
                let credentials = Zeroizing::new(format!("{username}:{}", self.secret.expose()));
                let encoded = Zeroizing::new(STANDARD.encode(credentials.as_bytes()));
                Zeroizing::new(format!("Basic {}", encoded.as_str()))
            }
            CredentialScheme::Bearer => Zeroizing::new(format!("Bearer {}", self.secret.expose())),
        }
    }

    /// Returns a safe diagnostic representation of the authorization scheme.
    #[must_use]
    pub fn redacted_authorization(&self) -> String {
        format!("{} {REDACTED}", self.scheme)
    }

    /// Returns whether this credential authenticates the supplied header.
    #[must_use]
    pub fn matches_authorization(&self, value: &str) -> bool {
        Self::from_authorization(value).is_ok_and(|candidate| self.constant_time_eq(&candidate))
    }

    /// Compares two credentials without leaking the secret length through the
    /// number of loop iterations.
    ///
    /// Each credential is folded into a fixed-size SHA-256 fingerprint first,
    /// so the comparison always runs over exactly 32 bytes regardless of how
    /// long either secret is.
    fn constant_time_eq(&self, other: &Self) -> bool {
        let left = self.fingerprint();
        let right = other.fingerprint();
        let mut difference = 0_u8;
        for (left_byte, right_byte) in left.iter().zip(right.iter()) {
            difference |= left_byte ^ right_byte;
        }
        difference == 0
    }

    fn fingerprint(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update([match self.scheme {
            CredentialScheme::Basic => 1,
            CredentialScheme::Bearer => 2,
        }]);
        match &self.username {
            Some(username) => {
                hasher.update([1_u8]);
                hasher.update(username.as_bytes());
            }
            None => hasher.update([0_u8]),
        }
        // A non-ASCII separator cannot appear inside a validated Basic
        // username, so the hash input is unambiguous.
        hasher.update([0xFF]);
        hasher.update(self.secret.expose().as_bytes());
        let mut fingerprint = [0_u8; 32];
        fingerprint.copy_from_slice(&hasher.finalize());
        fingerprint
    }
}

impl PartialEq for RegistryCredential {
    fn eq(&self, other: &Self) -> bool {
        self.constant_time_eq(other)
    }
}

impl Eq for RegistryCredential {}

impl Clone for RegistryCredential {
    fn clone(&self) -> Self {
        Self {
            scheme: self.scheme,
            username: self.username.clone(),
            secret: self.secret.clone(),
        }
    }
}

impl fmt::Debug for RegistryCredential {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RegistryCredential")
            .field("scheme", &self.scheme)
            .field("username", &self.username.as_ref().map(|_| REDACTED))
            .field("secret", &REDACTED)
            .finish()
    }
}

impl fmt::Display for RegistryCredential {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.redacted_authorization())
    }
}

/// A challenge advertised by a registry or token service.
#[derive(Clone, Eq, PartialEq)]
#[non_exhaustive]
pub enum AuthChallenge {
    /// A basic-auth challenge, optionally naming a realm.
    Basic {
        /// Optional human-readable realm.
        realm: Option<String>,
    },
    /// A bearer challenge with the parameters needed to request a token.
    Bearer {
        /// Absolute HTTP(S) token endpoint.
        realm: String,
        /// Optional registry service name.
        service: Option<String>,
        /// Optional repository scope.
        scope: Option<String>,
    },
}

impl fmt::Debug for AuthChallenge {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Challenge parameters are untrusted response metadata. `realm`,
        // `service`, and `scope` routinely carry a registry host and a
        // repository path, and a hostile or careless response can put anything
        // in them. A diagnostic therefore reports only which fields were
        // present and how long each was, never their text.
        match self {
            Self::Basic { realm } => formatter
                .debug_struct("AuthChallenge")
                .field("scheme", &CredentialScheme::Basic)
                .field("realm_present", &realm.is_some())
                .field("realm_bytes", &realm.as_ref().map(String::len))
                .finish(),
            Self::Bearer {
                realm,
                service,
                scope,
            } => formatter
                .debug_struct("AuthChallenge")
                .field("scheme", &CredentialScheme::Bearer)
                .field("realm_bytes", &realm.len())
                .field("service_present", &service.is_some())
                .field("service_bytes", &service.as_ref().map(String::len))
                .field("scope_present", &scope.is_some())
                .field("scope_bytes", &scope.as_ref().map(String::len))
                .finish(),
        }
    }
}

impl AuthChallenge {
    /// Returns the challenge scheme.
    #[must_use]
    pub const fn scheme(&self) -> CredentialScheme {
        match self {
            Self::Basic { .. } => CredentialScheme::Basic,
            Self::Bearer { .. } => CredentialScheme::Bearer,
        }
    }

    /// Returns the realm associated with the challenge, if one is present.
    #[must_use]
    pub fn realm(&self) -> Option<&str> {
        match self {
            Self::Basic { realm } => realm.as_deref(),
            Self::Bearer { realm, .. } => Some(realm),
        }
    }

    /// Renders a challenge header.  The output contains no credential secret.
    #[must_use]
    pub fn to_header_value(&self) -> String {
        match self {
            Self::Basic { realm: None } => "Basic".to_owned(),
            Self::Basic { realm: Some(realm) } => {
                format!("Basic realm=\"{}\"", escape_quoted(realm))
            }
            Self::Bearer {
                realm,
                service,
                scope,
            } => {
                let mut value = format!("Bearer realm=\"{}\"", escape_quoted(realm));
                if let Some(service) = service {
                    value.push_str(",service=\"");
                    value.push_str(&escape_quoted(service));
                    value.push('"');
                }
                if let Some(scope) = scope {
                    value.push_str(",scope=\"");
                    value.push_str(&escape_quoted(scope));
                    value.push('"');
                }
                value
            }
        }
    }
}

/// Errors returned by the independent registry credential boundary.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum CredentialError {
    /// No credential was configured for the normalized registry.
    Unavailable(String),
    /// A supplied credential was empty or contained control characters.
    InvalidCredential,
    /// An authorization header was malformed.
    InvalidAuthorization,
    /// The authorization scheme is not supported.
    UnsupportedScheme,
    /// A challenge header was malformed.
    InvalidChallenge,
    /// A bearer challenge did not contain a valid HTTP(S) realm.
    InvalidRealm,
}

impl fmt::Display for CredentialError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable(registry) => write!(
                formatter,
                "registry credential is unavailable for {registry}"
            ),
            Self::InvalidCredential => formatter.write_str("registry credential is invalid"),
            Self::InvalidAuthorization => {
                formatter.write_str("registry authorization value is invalid")
            }
            Self::UnsupportedScheme => {
                formatter.write_str("registry authorization scheme is unsupported")
            }
            Self::InvalidChallenge => {
                formatter.write_str("registry authentication challenge is invalid")
            }
            Self::InvalidRealm => formatter.write_str("registry bearer challenge realm is invalid"),
        }
    }
}

impl std::error::Error for CredentialError {}

impl From<ReferenceError> for CredentialError {
    fn from(_: ReferenceError) -> Self {
        Self::Unavailable("<invalid registry>".to_owned())
    }
}

/// Supplies registry credentials without coupling to Engine authentication.
pub trait RegistryCredentialProvider: Send + Sync {
    /// Returns an owned credential for a normalized registry key.
    ///
    /// # Errors
    ///
    /// Returns an error when the registry is invalid or no credential is
    /// available.
    fn credential_for(&self, registry: &str) -> Result<RegistryCredential, CredentialError>;

    /// Returns an owned credential for a registry/repository scope.
    ///
    /// The default keeps providers simple while allowing a future provider to
    /// distinguish pull and push scopes without changing the transport.
    ///
    /// # Errors
    ///
    /// Returns an error when no scoped credential is available.
    fn credential_for_scope(
        &self,
        registry: &str,
        _repository: &str,
    ) -> Result<RegistryCredential, CredentialError> {
        self.credential_for(registry)
    }
}

/// A deterministic provider backed by an application-owned map.
#[derive(Clone, Default)]
pub struct InMemoryRegistryCredentialProvider {
    credentials: BTreeMap<String, RegistryCredential>,
}

impl InMemoryRegistryCredentialProvider {
    /// Creates an empty provider.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds or replaces a credential using a normalized registry key.
    ///
    /// # Errors
    ///
    /// Returns an error when the registry key cannot be normalized.
    pub fn insert(
        &mut self,
        registry: &str,
        credential: RegistryCredential,
    ) -> Result<(), CredentialError> {
        let key = normalize_registry(registry)
            .map_err(|_| CredentialError::Unavailable("<invalid registry>".to_owned()))?;
        self.credentials.insert(key, credential);
        Ok(())
    }

    /// Returns whether a key has a configured credential without exposing it.
    #[must_use]
    pub fn contains(&self, registry: &str) -> bool {
        normalize_registry(registry).is_ok_and(|key| self.credentials.contains_key(&key))
    }
}

impl fmt::Debug for InMemoryRegistryCredentialProvider {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("InMemoryRegistryCredentialProvider")
            .field("registries", &self.credentials.keys().collect::<Vec<_>>())
            .finish()
    }
}

impl RegistryCredentialProvider for InMemoryRegistryCredentialProvider {
    fn credential_for(&self, registry: &str) -> Result<RegistryCredential, CredentialError> {
        let key = normalize_registry(registry)
            .map_err(|_| CredentialError::Unavailable("<invalid registry>".to_owned()))?;
        self.credentials
            .get(&key)
            .cloned()
            .ok_or(CredentialError::Unavailable(key))
    }
}

/// A provider that always returns one explicitly supplied credential.
#[derive(Clone)]
pub struct StaticRegistryCredentialProvider {
    credential: RegistryCredential,
}

impl StaticRegistryCredentialProvider {
    /// Creates a provider for one credential.
    #[must_use]
    pub fn new(credential: RegistryCredential) -> Self {
        Self { credential }
    }
}

impl fmt::Debug for StaticRegistryCredentialProvider {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("StaticRegistryCredentialProvider")
            .field("credential", &self.credential)
            .finish()
    }
}

impl RegistryCredentialProvider for StaticRegistryCredentialProvider {
    fn credential_for(&self, _registry: &str) -> Result<RegistryCredential, CredentialError> {
        Ok(self.credential.clone())
    }
}

/// Policy applied to a bearer challenge `realm` URL.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[non_exhaustive]
pub enum RealmPolicy {
    /// Require an `https://` realm. This is the default.
    RequireHttps,
    /// Accept any `https://` realm and allow cleartext `http://` only when the
    /// realm host is loopback (`localhost`, `127.0.0.0/8`, or `::1`), for local
    /// disposable registries.
    ///
    /// The policy only relaxes the scheme rule for loopback hosts: a remote
    /// `http://` realm and every non-HTTP scheme are still rejected.
    AllowInsecureLoopback,
}

/// Parses one or more `WWW-Authenticate` challenge values.
///
/// Bearer realms must use `https://`. Use
/// [`parse_auth_challenges_with_policy`] for an explicit local-only downgrade.
///
/// # Errors
///
/// Returns an error for malformed or oversized challenges, too many challenges
/// or parameters, or an invalid bearer realm.
pub fn parse_auth_challenges(value: &str) -> Result<Vec<AuthChallenge>, CredentialError> {
    parse_auth_challenges_with_policy(value, RealmPolicy::RequireHttps)
}

/// Parses challenges under an explicit realm policy.
///
/// # Errors
///
/// Returns an error for malformed or oversized challenges, too many challenges
/// or parameters, or a realm the policy rejects.
pub fn parse_auth_challenges_with_policy(
    value: &str,
    policy: RealmPolicy,
) -> Result<Vec<AuthChallenge>, CredentialError> {
    if value.trim().is_empty()
        || value.len() > MAX_CHALLENGE_HEADER_BYTES
        || value
            .bytes()
            .any(|byte| byte.is_ascii_control() && byte != b'\t')
    {
        return Err(CredentialError::InvalidChallenge);
    }
    let mut challenges = Vec::new();
    for part in split_challenge_parts(value) {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        if challenges.len() == MAX_CHALLENGES {
            return Err(CredentialError::InvalidChallenge);
        }
        let (scheme, parameters) = part
            .split_once(char::is_whitespace)
            .map_or((part, ""), |(scheme, parameters)| (scheme, parameters));
        let parameters = parse_parameters(parameters)?;
        if scheme.eq_ignore_ascii_case("basic") {
            let realm = parameters.get("realm").cloned();
            challenges.push(AuthChallenge::Basic { realm });
        } else if scheme.eq_ignore_ascii_case("bearer") {
            let realm = parameters
                .get("realm")
                .ok_or(CredentialError::InvalidChallenge)?;
            let parsed = validate_bearer_realm(realm, policy)?;
            challenges.push(AuthChallenge::Bearer {
                realm: parsed,
                service: parameters.get("service").cloned(),
                scope: parameters.get("scope").cloned(),
            });
        } else {
            return Err(CredentialError::InvalidChallenge);
        }
    }
    if challenges.is_empty() {
        Err(CredentialError::InvalidChallenge)
    } else {
        Ok(challenges)
    }
}

/// Parses a single challenge and returns it.
///
/// # Errors
///
/// Returns an error when the value is malformed or contains multiple
/// challenges.
pub fn parse_auth_challenge(value: &str) -> Result<AuthChallenge, CredentialError> {
    parse_auth_challenge_with_policy(value, RealmPolicy::RequireHttps)
}

/// Parses a single challenge under an explicit realm policy.
///
/// # Errors
///
/// Returns an error when the value is malformed, contains multiple challenges,
/// or the realm is rejected by the policy.
pub fn parse_auth_challenge_with_policy(
    value: &str,
    policy: RealmPolicy,
) -> Result<AuthChallenge, CredentialError> {
    let mut challenges = parse_auth_challenges_with_policy(value, policy)?;
    if challenges.len() != 1 {
        return Err(CredentialError::InvalidChallenge);
    }
    challenges.pop().ok_or(CredentialError::InvalidChallenge)
}

fn validate_bearer_realm(realm: &str, policy: RealmPolicy) -> Result<String, CredentialError> {
    if realm.len() > MAX_CHALLENGE_PARAMETER_BYTES {
        return Err(CredentialError::InvalidRealm);
    }
    let parsed = Url::parse(realm).map_err(|_| CredentialError::InvalidRealm)?;
    if !matches!(parsed.scheme(), "http" | "https")
        || parsed.host().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.fragment().is_some()
    {
        return Err(CredentialError::InvalidRealm);
    }
    let allowed = match (policy, parsed.scheme()) {
        // HTTPS is always acceptable, under either policy and for any host.
        (_, "https") => true,
        // The loopback policy relaxes only cleartext HTTP, and only to a
        // loopback host.
        (RealmPolicy::AllowInsecureLoopback, "http") => is_loopback_host(&parsed),
        _ => false,
    };
    if !allowed {
        return Err(CredentialError::InvalidRealm);
    }
    Ok(parsed.to_string())
}

fn is_loopback_host(parsed: &Url) -> bool {
    match parsed.host() {
        Some(Host::Domain(domain)) => {
            let domain = domain.trim_end_matches('.');
            domain.eq_ignore_ascii_case("localhost")
        }
        Some(Host::Ipv4(address)) => address.is_loopback(),
        Some(Host::Ipv6(address)) => address.is_loopback(),
        None => false,
    }
}

/// Redacts common bearer, basic, token, password, and secret assignments.
///
/// This helper is intended for diagnostics assembled from headers or fixture
/// errors.  It is not a replacement for keeping secret-bearing types out of
/// debug implementations.
#[must_use]
pub fn redact_sensitive_text(value: &str) -> String {
    const KEYS: &[&str] = &[
        "authorization",
        "proxy-authorization",
        "password",
        "passwd",
        "secret",
        "client_secret",
        "token",
        "access_token",
        "accessToken",
        "refresh_token",
        "refreshToken",
        "identitytoken",
        "identityToken",
        "authToken",
        "credential",
    ];
    let mut output = String::with_capacity(value.len());
    let mut cursor = 0;
    while cursor < value.len() {
        if let Some((key_end, value_start)) = sensitive_assignment(value, cursor, KEYS) {
            output.push_str(&value[cursor..key_end]);
            output.push_str(REDACTED);
            cursor = value_start;
            continue;
        }
        if let Some((scheme_end, secret_start)) = auth_scheme_assignment(value, cursor) {
            output.push_str(&value[cursor..scheme_end]);
            output.push_str(REDACTED);
            cursor = secret_start;
            continue;
        }
        let character = value[cursor..].chars().next().unwrap_or_default();
        output.push(character);
        cursor += character.len_utf8();
    }
    output
}

fn sensitive_assignment(value: &str, start: usize, keys: &[&str]) -> Option<(usize, usize)> {
    let tail = &value[start..];
    for key in keys {
        let Some(candidate) = tail.get(..key.len()) else {
            continue;
        };
        if !candidate.eq_ignore_ascii_case(key) {
            continue;
        }
        let before = value[..start].chars().next_back();
        if before.is_some_and(|character| character.is_ascii_alphanumeric() || character == '_') {
            continue;
        }
        let key_end = start + key.len();
        let mut cursor = key_end;
        // Tolerate a closing quote after a quoted key: {"token": secret}.
        if matches!(value.as_bytes().get(cursor), Some(b'"' | b'\'')) {
            cursor += 1;
        }
        while cursor < value.len() && value.as_bytes()[cursor].is_ascii_whitespace() {
            cursor += 1;
        }
        if !matches!(value.as_bytes().get(cursor), Some(b'=' | b':')) {
            continue;
        }
        cursor += 1;
        while cursor < value.len() && value.as_bytes()[cursor].is_ascii_whitespace() {
            cursor += 1;
        }
        // The value may be quoted even after an unquoted key, so detect the
        // quote here rather than only at the key boundary. A quoted value can
        // contain spaces; an unquoted one ends at a structural delimiter.
        let value_end = if cursor < value.len() && matches!(value.as_bytes()[cursor], b'"' | b'\'')
        {
            consume_quoted(value, cursor)
        } else {
            consume_unquoted(value, cursor)
        };
        return Some((key_end, value_end));
    }
    None
}

/// Consumes a quoted value starting at `cursor` and returns the index after
/// the closing quote (or the end of input for an unterminated quote).
fn consume_quoted(value: &str, cursor: usize) -> usize {
    let quote = value.as_bytes()[cursor];
    let mut cursor = cursor + 1;
    while cursor < value.len() {
        if value.as_bytes()[cursor] == b'\\' {
            cursor = (cursor + 2).min(value.len());
        } else if value.as_bytes()[cursor] == quote {
            return cursor + 1;
        } else {
            cursor += 1;
        }
    }
    cursor
}

fn consume_unquoted(value: &str, mut cursor: usize) -> usize {
    for scheme in ["Bearer", "Basic"] {
        if value
            .get(cursor..cursor + scheme.len())
            .is_some_and(|candidate| candidate.eq_ignore_ascii_case(scheme))
        {
            let scheme_end = cursor + scheme.len();
            if value
                .as_bytes()
                .get(scheme_end)
                .is_some_and(u8::is_ascii_whitespace)
            {
                cursor = scheme_end;
                while cursor < value.len() && value.as_bytes()[cursor].is_ascii_whitespace() {
                    cursor += 1;
                }
                if matches!(value.as_bytes().get(cursor), Some(b'"' | b'\'')) {
                    let quote = value.as_bytes()[cursor];
                    cursor += 1;
                    while cursor < value.len() {
                        if value.as_bytes()[cursor] == b'\\' {
                            cursor = (cursor + 2).min(value.len());
                        } else if value.as_bytes()[cursor] == quote {
                            cursor += 1;
                            break;
                        } else {
                            cursor += 1;
                        }
                    }
                } else {
                    while cursor < value.len() && !value.as_bytes()[cursor].is_ascii_whitespace() {
                        cursor += 1;
                    }
                }
                return cursor;
            }
        }
    }
    while cursor < value.len()
        && !matches!(
            value.as_bytes()[cursor],
            b' ' | b'\t' | b',' | b';' | b'&' | b'}' | b']'
        )
    {
        cursor += 1;
    }
    cursor
}

fn auth_scheme_assignment(value: &str, start: usize) -> Option<(usize, usize)> {
    for scheme in ["Bearer", "Basic"] {
        let Some(candidate) = value.get(start..start + scheme.len()) else {
            continue;
        };
        if !candidate.eq_ignore_ascii_case(scheme) {
            continue;
        }
        let before = value[..start].chars().next_back();
        if before.is_some_and(|character| character.is_ascii_alphanumeric() || character == '_') {
            continue;
        }
        let mut cursor = start + scheme.len();
        if !value
            .as_bytes()
            .get(cursor)
            .is_some_and(u8::is_ascii_whitespace)
        {
            continue;
        }
        while cursor < value.len() && value.as_bytes()[cursor].is_ascii_whitespace() {
            cursor += 1;
        }
        let secret_start = cursor;
        if matches!(value.as_bytes().get(cursor), Some(b'"' | b'\'')) {
            let quote = value.as_bytes()[cursor];
            cursor += 1;
            while cursor < value.len() {
                if value.as_bytes()[cursor] == b'\\' {
                    cursor = (cursor + 2).min(value.len());
                } else if value.as_bytes()[cursor] == quote {
                    cursor += 1;
                    break;
                } else {
                    cursor += 1;
                }
            }
        } else {
            while cursor < value.len() && !value.as_bytes()[cursor].is_ascii_whitespace() {
                cursor += 1;
            }
        }
        if secret_start < cursor {
            return Some((start + scheme.len(), cursor));
        }
    }
    None
}

fn split_quoted_parts(value: &str) -> Vec<&str> {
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

fn split_challenge_parts(value: &str) -> Vec<&str> {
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
            let next = value[index + 1..].trim_start();
            if next
                .split_once(char::is_whitespace)
                .is_some_and(|(scheme, _)| {
                    matches!(scheme.to_ascii_lowercase().as_str(), "basic" | "bearer")
                })
            {
                parts.push(&value[start..index]);
                start = index + character.len_utf8();
            }
        }
    }
    parts.push(&value[start..]);
    parts
}

fn parse_parameters(value: &str) -> Result<BTreeMap<String, String>, CredentialError> {
    let mut parameters = BTreeMap::new();
    for parameter in split_quoted_parts(value) {
        let parameter = parameter.trim();
        if parameter.is_empty() {
            continue;
        }
        if parameters.len() == MAX_CHALLENGE_PARAMETERS {
            return Err(CredentialError::InvalidChallenge);
        }
        let (key, raw_value) = parameter
            .split_once('=')
            .ok_or(CredentialError::InvalidChallenge)?;
        let key = key.trim().to_ascii_lowercase();
        if key.is_empty()
            || key.len() > 64
            || !key
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        {
            return Err(CredentialError::InvalidChallenge);
        }
        let raw_value = raw_value.trim();
        if raw_value.is_empty() || raw_value.len() > MAX_CHALLENGE_PARAMETER_BYTES {
            return Err(CredentialError::InvalidChallenge);
        }
        let unquoted =
            if raw_value.len() >= 2 && raw_value.starts_with('"') && raw_value.ends_with('"') {
                &raw_value[1..raw_value.len() - 1]
            } else {
                raw_value
            };
        if unquoted.bytes().any(|byte| byte.is_ascii_control()) || parameters.contains_key(&key) {
            return Err(CredentialError::InvalidChallenge);
        }
        parameters.insert(key, unquoted.replace("\\\"", "\""));
    }
    Ok(parameters)
}

fn escape_quoted(value: &str) -> String {
    value
        .chars()
        .map(|character| {
            if character.is_ascii_control() {
                '_'
            } else {
                character
            }
        })
        .collect::<String>()
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
}

fn contains_control(value: &str) -> bool {
    value.bytes().any(|byte| byte.is_ascii_control())
}

#[cfg(test)]
mod tests {
    use super::{
        AuthChallenge, CredentialError, InMemoryRegistryCredentialProvider,
        MAX_CHALLENGE_HEADER_BYTES, MAX_CHALLENGES, RealmPolicy, RegistryCredential,
        RegistryCredentialProvider, parse_auth_challenge, parse_auth_challenges,
        parse_auth_challenges_with_policy, redact_sensitive_text,
    };

    #[test]
    fn credentials_are_redacted_and_zeroized_by_type() {
        let credential = RegistryCredential::basic("alice", "super-secret").expect("credential");
        let debug = format!("{credential:?}");
        let display = credential.to_string();
        assert!(debug.contains("[REDACTED]"));
        assert!(!debug.contains("alice"));
        assert!(!debug.contains("super-secret"));
        assert!(!display.contains("super-secret"));
    }

    #[test]
    fn provider_is_scoped_and_does_not_expose_secrets() {
        let mut provider = InMemoryRegistryCredentialProvider::new();
        provider
            .insert(
                "https://REGISTRY.example:443",
                RegistryCredential::bearer("token-secret").expect("credential"),
            )
            .expect("insert");
        let credential = provider
            .credential_for("registry.example")
            .expect("credential");
        assert_eq!(credential.scheme(), super::CredentialScheme::Bearer);
        assert!(!format!("{provider:?}").contains("token-secret"));
        assert!(matches!(
            provider.credential_for("other.example"),
            Err(CredentialError::Unavailable(_))
        ));
    }

    #[test]
    fn parses_bearer_challenge_without_losing_scope() {
        let challenge = parse_auth_challenge(
            "Bearer realm=\"https://auth.example/token\",service=\"registry.example\",scope=\"repository:team/app:pull\"",
        )
        .expect("challenge");
        assert_eq!(
            challenge,
            AuthChallenge::Bearer {
                realm: "https://auth.example/token".to_owned(),
                service: Some("registry.example".to_owned()),
                scope: Some("repository:team/app:pull".to_owned()),
            }
        );
    }

    #[test]
    fn credential_constructors_share_validation() {
        for rejected in [
            RegistryCredential::basic("", "password"),
            RegistryCredential::basic("user", ""),
            RegistryCredential::basic("user:name", "password"),
            RegistryCredential::basic("user", "pass\nword"),
            RegistryCredential::basic("user", "pass\0word"),
            RegistryCredential::try_basic("user", "pass\rword"),
            RegistryCredential::bearer(""),
            RegistryCredential::bearer("token value"),
            RegistryCredential::bearer("token\tvalue"),
            RegistryCredential::try_bearer("token\nvalue"),
        ] {
            assert!(
                matches!(rejected, Err(CredentialError::InvalidCredential)),
                "unsafe credential was accepted"
            );
        }
        assert!(RegistryCredential::basic("user", "pass:word").is_ok());
        assert!(RegistryCredential::bearer("token-value_1").is_ok());
    }

    #[test]
    fn constant_time_comparison_covers_differing_lengths() {
        let short = RegistryCredential::basic("alice", "a").expect("credential");
        let same = RegistryCredential::basic("alice", "a").expect("credential");
        let long = RegistryCredential::basic("alice", "a".repeat(4096)).expect("credential");
        assert_eq!(short, same);
        assert_ne!(short, long);
        assert!(!short.matches_authorization("Basic b3RoZXI6c2VjcmV0"));
        assert!(long.matches_authorization(&long.authorization_value()));
    }

    #[test]
    fn authorization_values_round_trip_through_the_parser() {
        let basic = RegistryCredential::basic("alice", "p:a:ss").expect("credential");
        let parsed =
            RegistryCredential::from_authorization(&basic.authorization_value()).expect("parsed");
        assert_eq!(parsed.scheme(), super::CredentialScheme::Basic);
        assert_eq!(parsed.username(), Some("alice"));
        assert_eq!(parsed, basic);

        let bearer = RegistryCredential::bearer("token-value").expect("credential");
        let parsed =
            RegistryCredential::from_authorization(&bearer.authorization_value()).expect("parsed");
        assert_eq!(parsed, bearer);
        assert!(RegistryCredential::from_authorization("Digest abc").is_err());
    }

    #[test]
    fn bearer_realms_require_https_by_default() {
        assert!(matches!(
            parse_auth_challenges(r#"Bearer realm="http://auth.example/token""#),
            Err(CredentialError::InvalidRealm)
        ));
        assert!(parse_auth_challenges(r#"Bearer realm="https://auth.example/token""#).is_ok());
        assert!(matches!(
            parse_auth_challenges(r#"Bearer realm="http://localhost:5000/token""#),
            Err(CredentialError::InvalidRealm)
        ));
        assert!(matches!(
            parse_auth_challenges(r#"Bearer realm="https://user:pass@auth.example/token""#),
            Err(CredentialError::InvalidRealm)
        ));
        assert!(
            parse_auth_challenges_with_policy(
                r#"Bearer realm="http://localhost:5000/token""#,
                RealmPolicy::AllowInsecureLoopback
            )
            .is_ok()
        );
        assert!(
            parse_auth_challenges_with_policy(
                r#"Bearer realm="http://127.0.0.1/token""#,
                RealmPolicy::AllowInsecureLoopback
            )
            .is_ok()
        );
        assert!(matches!(
            parse_auth_challenges_with_policy(
                r#"Bearer realm="http://auth.example/token""#,
                RealmPolicy::AllowInsecureLoopback
            ),
            Err(CredentialError::InvalidRealm)
        ));
    }

    #[test]
    fn allow_insecure_loopback_accepts_https_and_only_loopback_cleartext() {
        let cases = [
            ("https://auth.example.com/token", true, true),
            ("https://127.0.0.1/token", true, true),
            ("http://127.0.0.1:5000/token", false, true),
            ("http://localhost/token", false, true),
            ("http://[::1]/token", false, true),
            ("http://auth.example.com/token", false, false),
            ("ftp://auth.example.com/token", false, false),
            ("file:///tmp/token", false, false),
        ];
        for (realm, require_https_ok, allow_loopback_ok) in cases {
            let challenge = format!("Bearer realm=\"{realm}\"");
            assert_eq!(
                parse_auth_challenges_with_policy(&challenge, RealmPolicy::RequireHttps).is_ok(),
                require_https_ok,
                "RequireHttps decision for {realm}"
            );
            assert_eq!(
                parse_auth_challenges_with_policy(&challenge, RealmPolicy::AllowInsecureLoopback)
                    .is_ok(),
                allow_loopback_ok,
                "AllowInsecureLoopback decision for {realm}"
            );
        }
    }

    #[test]
    fn challenge_debug_never_echoes_realm_service_scope_or_parameters() {
        let realm_canary = "realm-canary-7d1f";
        let service_canary = "service-canary-9c2a";
        let scope_canary = "scope-canary-4b8e";
        let parameter_canary = "parameter-canary-3e5d";
        let challenge = parse_auth_challenge(&format!(
            r#"Bearer realm="https://auth.example/token/{realm_canary}",service="{service_canary}",scope="{scope_canary}",extension="{parameter_canary}""#
        ))
        .expect("challenge");
        let debug = format!("{challenge:?}");
        for canary in [
            realm_canary,
            service_canary,
            scope_canary,
            parameter_canary,
            "auth.example",
            "token",
        ] {
            assert!(
                !debug.contains(canary),
                "{canary} leaked into challenge debug: {debug}"
            );
        }
        assert!(debug.contains("realm_bytes"));
        assert!(debug.contains("scope_bytes"));

        let basic = parse_auth_challenge(r#"Basic realm="basic-canary-55aa""#).expect("challenge");
        let debug = format!("{basic:?}");
        assert!(!debug.contains("basic-canary-55aa"), "{debug}");
        assert!(debug.contains("realm_present"));
    }

    #[test]
    fn rejects_oversized_challenge_input() {
        let oversized = format!("Basic realm=\"{}\"", "a".repeat(MAX_CHALLENGE_HEADER_BYTES));
        assert!(matches!(
            parse_auth_challenges(&oversized),
            Err(CredentialError::InvalidChallenge)
        ));

        let mut too_many = String::new();
        for _ in 0..=MAX_CHALLENGES {
            too_many.push_str("Basic realm=\"x\",");
        }
        assert!(matches!(
            parse_auth_challenges(&too_many),
            Err(CredentialError::InvalidChallenge)
        ));
    }

    #[test]
    fn redacts_quoted_and_structured_values() {
        for input in [
            r#"token: "secret val""#,
            r#"{"token": secret-val}"#,
            r#"{"password": "pw with spaces"}"#,
            "access_token = query-secret",
            "Authorization:Bearer glued-secret",
        ] {
            let output = redact_sensitive_text(input);
            for canary in [
                "secret val",
                "secret-val",
                "pw with spaces",
                "query-secret",
                "glued-secret",
            ] {
                assert!(
                    !output.contains(canary),
                    "{canary} leaked from {input}: {output}"
                );
            }
        }
    }

    #[test]
    fn redacts_headers_and_structured_values() {
        let input = "Authorization: Bearer token-secret Basic dXNlcjpwYXNz {\"password\":\"pw\"}?access_token=query-secret";
        let output = redact_sensitive_text(input);
        assert!(!output.contains("token-secret"));
        assert!(!output.contains("dXNlcjpwYXNz"));
        assert!(!output.contains("pw"));
        assert!(!output.contains("query-secret"));
        assert!(output.contains("[REDACTED]"));

        let quoted = redact_sensitive_text("Authorization: Bearer \"quoted-secret\"");
        assert!(!quoted.contains("quoted-secret"));
        let basic = redact_sensitive_text("Proxy-Authorization: Basic dXNlcjpwYXNz");
        assert!(!basic.contains("dXNlcjpwYXNz"));
    }
}
