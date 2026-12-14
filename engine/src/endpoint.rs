//! Docker endpoint parsing and typed endpoint values.

use std::path::PathBuf;

use url::Url;

/// TLS material associated with a Docker context.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TlsMaterial {
    /// Path to the certificate authority bundle.
    pub ca_path: PathBuf,
    /// Path to the client certificate.
    pub cert_path: PathBuf,
    /// Path to the client private key.
    pub key_path: PathBuf,
}

/// A Docker Engine endpoint selected by a client.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Endpoint {
    /// Unix domain socket.
    Unix(PathBuf),
    /// Windows named pipe.
    NamedPipe(String),
    /// Plain HTTP or TCP endpoint.
    Http(String),
    /// HTTPS endpoint with optional context-local TLS material.
    Https {
        /// Docker endpoint URL.
        address: String,
        /// Optional Docker context TLS material.
        material: Option<TlsMaterial>,
    },
    /// Native OpenSSH endpoint.
    Ssh {
        /// SSH endpoint URL.
        address: String,
        /// Optional identity file.
        identity_path: Option<PathBuf>,
    },
}

/// Errors returned while parsing a Docker endpoint.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EndpointError {
    /// The endpoint was not a valid URL.
    InvalidUrl,
    /// The endpoint used an unsupported URL scheme.
    UnsupportedScheme,
    /// A Unix endpoint did not contain a socket path.
    MissingUnixPath,
    /// A named-pipe endpoint did not contain a pipe name.
    MissingNamedPipe,
    /// SSH endpoints must not contain passwords.
    PasswordInSshEndpoint,
    /// SSH endpoints must not contain path components.
    SshPath,
    /// Docker endpoints must not contain query or fragment components.
    QueryOrFragment,
    /// The endpoint contained an ASCII control character or whitespace.
    ControlCharacter,
    /// Only SSH endpoints may carry URL user information.
    CredentialsInEndpoint,
    /// A Unix endpoint must not contain a host component.
    UnixHostNotAllowed,
}

impl std::fmt::Display for EndpointError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidUrl => write!(formatter, "Docker endpoint is not a valid URL"),
            Self::UnsupportedScheme => write!(formatter, "Docker endpoint scheme is unsupported"),
            Self::MissingUnixPath => write!(formatter, "Unix Docker endpoint has no socket path"),
            Self::MissingNamedPipe => {
                write!(formatter, "Named-pipe Docker endpoint has no pipe name")
            }
            Self::PasswordInSshEndpoint => {
                write!(formatter, "Docker SSH endpoint must not contain a password")
            }
            Self::SshPath => write!(formatter, "Docker SSH endpoint must not contain a path"),
            Self::QueryOrFragment => {
                write!(
                    formatter,
                    "Docker endpoint must not contain a query or fragment"
                )
            }
            Self::ControlCharacter => {
                write!(
                    formatter,
                    "Docker endpoint must not contain control characters or whitespace"
                )
            }
            Self::CredentialsInEndpoint => write!(
                formatter,
                "Docker endpoint must not contain URL user information"
            ),
            Self::UnixHostNotAllowed => {
                write!(formatter, "Unix Docker endpoint must not contain a host")
            }
        }
    }
}

impl std::error::Error for EndpointError {}

/// Whether an endpoint string carries an ASCII control or whitespace character.
///
/// `Url::parse` strips tabs, carriage returns, and newlines before parsing, so a
/// value carrying one would silently parse into something that was never
/// written. Every endpoint entry point — the Docker endpoint, the SSH
/// `dial-stdio` destination, and the managed SSH client (which parses through
/// the same `SshDestination`) — uses this one predicate so the three cannot
/// disagree about what is acceptable.
pub(crate) fn endpoint_has_control_or_whitespace(value: &str) -> bool {
    value
        .chars()
        .any(|character| character.is_ascii_control() || character.is_ascii_whitespace())
}

impl Endpoint {
    /// Parses a Docker endpoint URL into a typed endpoint.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid URLs, unsupported schemes, malformed
    /// socket/pipe values, or passwords in SSH URLs.
    pub fn parse(value: &str) -> Result<Self, EndpointError> {
        if value.is_empty() {
            return Err(EndpointError::InvalidUrl);
        }
        // `Url::parse` silently strips tabs, carriage returns, and newlines
        // from a URL before parsing it, so a value carrying one would parse
        // into something that was never written. Reject them (and every other
        // ASCII control or whitespace character) before the parser sees the
        // string.
        if endpoint_has_control_or_whitespace(value) {
            return Err(EndpointError::ControlCharacter);
        }
        let url = Url::parse(value).map_err(|_| EndpointError::InvalidUrl)?;
        if url.query().is_some() || url.fragment().is_some() {
            return Err(EndpointError::QueryOrFragment);
        }
        // `Url::username()` is empty for both "no user-info" and an explicitly
        // empty user, so a `user:pass@` pair is detected from either field.
        let carries_userinfo = !url.username().is_empty() || url.password().is_some();
        match url.scheme() {
            "unix" => {
                if carries_userinfo {
                    return Err(EndpointError::CredentialsInEndpoint);
                }
                if url.host_str().is_some_and(|host| !host.is_empty()) {
                    return Err(EndpointError::UnixHostNotAllowed);
                }
                let path = url.path();
                if path.is_empty() {
                    return Err(EndpointError::MissingUnixPath);
                }
                Ok(Self::Unix(PathBuf::from(path)))
            }
            "npipe" => {
                if carries_userinfo {
                    return Err(EndpointError::CredentialsInEndpoint);
                }
                let pipe = value.strip_prefix("npipe://").unwrap_or_default();
                if pipe.is_empty() {
                    return Err(EndpointError::MissingNamedPipe);
                }
                Ok(Self::NamedPipe(pipe.to_owned()))
            }
            "tcp" | "http" => {
                if carries_userinfo {
                    return Err(EndpointError::CredentialsInEndpoint);
                }
                Ok(Self::Http(endpoint_origin(&url)?))
            }
            "https" => {
                if carries_userinfo {
                    return Err(EndpointError::CredentialsInEndpoint);
                }
                Ok(Self::Https {
                    address: endpoint_origin(&url)?,
                    material: None,
                })
            }
            "ssh" => {
                if url.password().is_some() {
                    return Err(EndpointError::PasswordInSshEndpoint);
                }
                if !url.path().is_empty() && url.path() != "/" {
                    return Err(EndpointError::SshPath);
                }
                Ok(Self::Ssh {
                    address: ssh_origin(&url)?,
                    identity_path: None,
                })
            }
            _ => Err(EndpointError::UnsupportedScheme),
        }
    }
}

/// Rebuilds an HTTP/TCP endpoint from its parsed URL fields.
///
/// The stored address is the origin (`scheme://host[:port]`), never the raw
/// input, so a caller cannot smuggle user information or a path past the
/// parser and into a transport that reads the string again. An HTTP(S) or TCP
/// endpoint with a non-root path is refused because the Engine's transports
/// address a daemon origin, not a base path.
fn endpoint_origin(url: &Url) -> Result<String, EndpointError> {
    let path = url.path();
    if !path.is_empty() && path != "/" {
        return Err(EndpointError::InvalidUrl);
    }
    let host = url.host_str().ok_or(EndpointError::InvalidUrl)?;
    let host = bracketed_host(url, host);
    match url.port() {
        Some(port) => Ok(format!("{}://{}:{port}", url.scheme(), host)),
        None => Ok(format!("{}://{}", url.scheme(), host)),
    }
}

/// Rebuilds an SSH endpoint from its parsed URL fields.
fn ssh_origin(url: &Url) -> Result<String, EndpointError> {
    let host = url.host_str().ok_or(EndpointError::InvalidUrl)?;
    let host = bracketed_host(url, host);
    let user = url.username();
    let authority = if user.is_empty() {
        host
    } else {
        format!("{user}@{host}")
    };
    match url.port() {
        Some(port) => Ok(format!("ssh://{authority}:{port}")),
        None => Ok(format!("ssh://{authority}")),
    }
}

/// Brackets an IPv6 literal exactly once for a URL authority.
fn bracketed_host(url: &Url, host: &str) -> String {
    if host.starts_with('[') {
        return host.to_owned();
    }
    match url.host() {
        Some(url::Host::Ipv6(_)) => format!("[{host}]"),
        _ => host.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::{Endpoint, EndpointError};

    #[test]
    fn parses_supported_endpoints() {
        assert_eq!(
            Endpoint::parse("unix:///var/run/docker.sock").unwrap(),
            Endpoint::Unix(PathBuf::from("/var/run/docker.sock"))
        );
        assert_eq!(
            Endpoint::parse("tcp://127.0.0.1:2375").unwrap(),
            Endpoint::Http("tcp://127.0.0.1:2375".to_owned())
        );
        assert!(matches!(
            Endpoint::parse("https://docker.example:2376").unwrap(),
            Endpoint::Https { .. }
        ));
        assert!(matches!(
            Endpoint::parse("ssh://deploy@example.com").unwrap(),
            Endpoint::Ssh { .. }
        ));
    }

    #[test]
    fn rejects_password_in_ssh_endpoint() {
        assert_eq!(
            Endpoint::parse("ssh://user:password@example.com"),
            Err(EndpointError::PasswordInSshEndpoint)
        );
    }

    #[test]
    fn rejects_ssh_paths_and_query_components() {
        assert_eq!(
            Endpoint::parse("ssh://user@example.com/path"),
            Err(EndpointError::SshPath)
        );
        assert_eq!(
            Endpoint::parse("ssh://user@example.com?check=true"),
            Err(EndpointError::QueryOrFragment)
        );
    }

    #[test]
    fn rejects_unsupported_endpoint() {
        assert_eq!(
            Endpoint::parse("ftp://example.com"),
            Err(EndpointError::UnsupportedScheme)
        );
    }

    #[test]
    fn rejects_control_characters_and_whitespace_before_parsing() {
        for value in [
            "tcp://127.0.0.1:2375\t",
            "tcp://127.0.0.1:2375\r",
            "tcp://127.0.0.1:2375\n",
            "tcp://127.0.0.1:2375\0",
            "tcp://127.0.0.1:2375 ",
            "https://docker.example:2376\t/",
        ] {
            assert_eq!(
                Endpoint::parse(value),
                Err(EndpointError::ControlCharacter),
                "{value:?}"
            );
        }
    }

    #[test]
    fn rejects_url_user_information_on_non_ssh_endpoints() {
        for value in [
            "tcp://user:password@host:2375",
            "http://user:password@host:2375",
            "https://user:password@host:2376",
            "unix://user:password@localhost/var/run/docker.sock",
        ] {
            assert_eq!(
                Endpoint::parse(value),
                Err(EndpointError::CredentialsInEndpoint),
                "{value:?}"
            );
        }
    }

    #[test]
    fn rejects_a_host_on_a_unix_endpoint() {
        assert_eq!(
            Endpoint::parse("unix://host/var/run/docker.sock"),
            Err(EndpointError::UnixHostNotAllowed)
        );
    }

    #[test]
    fn stores_a_normalized_origin_rather_than_the_raw_value() {
        assert_eq!(
            Endpoint::parse("tcp://127.0.0.1:2375").unwrap(),
            Endpoint::Http("tcp://127.0.0.1:2375".to_owned())
        );
        assert_eq!(
            Endpoint::parse("HTTP://DOCKER.EXAMPLE:2375").unwrap(),
            Endpoint::Http("http://docker.example:2375".to_owned())
        );
        assert_eq!(
            Endpoint::parse("https://[::1]:2376").unwrap(),
            Endpoint::Https {
                address: "https://[::1]:2376".to_owned(),
                material: None,
            }
        );
        assert_eq!(
            Endpoint::parse("ssh://deploy@example.com:2222").unwrap(),
            Endpoint::Ssh {
                address: "ssh://deploy@example.com:2222".to_owned(),
                identity_path: None,
            }
        );
    }
}
