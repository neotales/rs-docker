//! Engine registry authentication without exposing transport credentials.

use crate::{DockerClient, Error, RegistryCredentials};

/// Result of authenticating with a registry through `POST /auth`.
///
/// The daemon status is safe to display. The stored credentials retain the
/// facade's redacted `Debug` implementation and zeroization behavior.
#[derive(Clone, Debug)]
pub struct RegistryAuthenticationResult {
    /// Registry authentication status returned by Docker.
    pub status: String,
    /// Credentials to persist after successful login.
    pub credentials: RegistryCredentials,
}

impl RegistryAuthenticationResult {
    /// Returns whether Docker reported a successful login.
    #[must_use]
    pub fn succeeded(&self) -> bool {
        self.status.contains("Login Succeeded")
    }
}

impl DockerClient {
    /// Authenticates a registry through the Docker Engine API.
    ///
    /// The request body and its withholding policy are the same ones
    /// [`registry_authenticate`](crate::raw::registry_authenticate) uses; this
    /// method only adapts the raw result to the facade's credential type.
    /// Centralizing the serialization and error handling keeps the two entry
    /// points from drifting: every failure withholds peer and transport text
    /// and retains only the HTTP status and locally typed timeout markers.
    ///
    /// # Errors
    ///
    /// Returns a credential, transport, daemon, or response-decoding error.
    pub async fn authenticate_registry(
        &self,
        registry: &str,
        credentials: RegistryCredentials,
    ) -> Result<RegistryAuthenticationResult, Error> {
        credentials.validate_for(registry)?;
        // Preserve an identity-token-only credential rather than collapsing it
        // into a username/password pair: the Engine's `AuthConfig` has a
        // separate `IdentityToken` member, and the original shape must survive
        // both the request and the result.
        let identity_only =
            credentials.username().is_none() && credentials.identity_token().is_some();
        let (username, secret, configured_server) = credentials.into_auth_parts();
        let server_address = if configured_server.is_empty() {
            registry.to_owned()
        } else {
            configured_server
        };
        let engine = self.raw_engine()?;
        let auth = crate::raw::RegistryAuthentication {
            username: &username,
            password: secret.as_str(),
            serveraddress: &server_address,
            identitytoken: identity_only.then_some(secret.as_str()),
            registrytoken: None,
        };
        let result = crate::raw::registry_authenticate(&engine, &auth).await?;
        // The peer's status string is never returned. A caller learns success
        // from a fixed phrase, so a daemon or proxy cannot inject text into a
        // caller's log through this field.
        let status = if result.status.contains("Login Succeeded") {
            "Login Succeeded".to_owned()
        } else {
            "Login failed".to_owned()
        };
        let returned_identity =
            (!result.identity_token.is_empty()).then_some(result.identity_token);
        let credentials = if let Some(token) = returned_identity.as_deref() {
            RegistryCredentials::from_identity_token(token)
        } else if identity_only {
            RegistryCredentials::from_identity_token(secret.as_str())
        } else {
            RegistryCredentials::new(username, secret.as_str())
        }
        .with_server_address(server_address);
        Ok(RegistryAuthenticationResult {
            status,
            credentials,
        })
    }
}
