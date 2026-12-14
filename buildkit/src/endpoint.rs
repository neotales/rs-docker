//! Explicit BuildKit builder selection without environment or Buildx discovery.

use std::{fmt, str::FromStr};

use url::Url;

const MAX_BUILDER_LABEL_BYTES: usize = 128;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum BuilderTransport {
    CleartextTcp,
    TlsTcp,
    UnixSocket,
}

/// Errors returned while parsing or naming an explicit BuildKit builder.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum BuilderError {
    /// The endpoint was empty or surrounded by whitespace.
    InvalidEndpointText,
    /// The endpoint was not a valid URL.
    InvalidEndpointUrl,
    /// The endpoint URL used an unsupported scheme.
    UnsupportedScheme,
    /// A TCP endpoint did not contain a host.
    MissingHost,
    /// A cleartext TCP endpoint did not contain an explicit port.
    MissingPort,
    /// A Unix endpoint did not contain an absolute socket path.
    MissingUnixPath,
    /// A Unix endpoint socket path was relative or not hierarchical.
    RelativeUnixPath,
    /// A Unix endpoint socket path contained `.`, `..`, or an empty component.
    UnixPathTraversal,
    /// A Unix endpoint socket path contained a NUL or control character.
    UnixPathCharacter,
    /// A network endpoint contained a path other than `/`.
    UnexpectedPath,
    /// Endpoint user information is forbidden.
    EndpointCredentials,
    /// Endpoint query parameters are forbidden.
    EndpointQuery,
    /// Endpoint fragments are forbidden.
    EndpointFragment,
    /// The diagnostic builder label was empty or too long.
    InvalidLabel,
    /// The diagnostic builder label contained a control character.
    InvalidLabelCharacter,
}

/// A validated BuildKit gRPC endpoint.
///
/// The type accepts explicit cleartext TCP, TLS TCP, and Unix socket endpoint
/// forms. It only records the selection; this crate does not establish a
/// transport connection.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct BuilderEndpoint {
    address: String,
    transport: BuilderTransport,
}

/// Requires an absolute, hierarchical Unix socket path.
///
/// The caller's raw path is percent-decoded and validated before the URL
/// parser normalises it, so encoded traversal (`%2e%2e`) and a literal `..`
/// are both rejected instead of being silently folded into a different socket.
fn validate_unix_path(endpoint: &str, url: &Url) -> Result<(), BuilderError> {
    if url.cannot_be_a_base() {
        return Err(BuilderError::RelativeUnixPath);
    }
    let raw = endpoint
        .split_once(':')
        .map_or(endpoint, |(_scheme, rest)| rest);
    let raw = raw.strip_prefix("//").unwrap_or(raw);
    let path = decode_path(raw).ok_or(BuilderError::InvalidEndpointUrl)?;
    if !path.starts_with('/') {
        return Err(BuilderError::RelativeUnixPath);
    }
    if path.chars().any(char::is_control) {
        return Err(BuilderError::UnixPathCharacter);
    }
    let Some(rest) = path.strip_prefix('/') else {
        return Err(BuilderError::MissingUnixPath);
    };
    if rest.is_empty() {
        return Err(BuilderError::MissingUnixPath);
    }
    if rest
        .split('/')
        .any(|component| matches!(component, "" | "." | ".."))
    {
        return Err(BuilderError::UnixPathTraversal);
    }
    Ok(())
}

/// Percent-decodes a URL path supplied by the `url` crate.
///
/// Returns `None` only for malformed escapes or non-UTF-8 output, which the
/// `url` crate does not produce.
fn decode_path(path: &str) -> Option<String> {
    let bytes = path.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            let high = hex_value(*bytes.get(index + 1)?)?;
            let low = hex_value(*bytes.get(index + 2)?)?;
            decoded.push((high << 4) | low);
            index += 3;
        } else {
            decoded.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8(decoded).ok()
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

impl BuilderEndpoint {
    /// Parses an explicit BuildKit endpoint.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed, ambiguous, credential-bearing, or
    /// unsupported endpoint values, and for Unix endpoints whose socket path is
    /// not an absolute hierarchical path. No environment or configuration
    /// fallback is attempted.
    pub fn parse(value: &str) -> Result<Self, BuilderError> {
        if value.is_empty() || value.trim() != value {
            return Err(BuilderError::InvalidEndpointText);
        }
        // `Url::parse` strips tabs, carriage returns, and newlines before
        // parsing, so a value carrying one would silently parse into text that
        // was never written. Reject every ASCII control character (and stray
        // internal whitespace) before the parser sees the string. This matches
        // the Engine endpoint parser's guard.
        if value
            .chars()
            .any(|character| character.is_ascii_control() || character.is_ascii_whitespace())
        {
            return Err(BuilderError::InvalidEndpointText);
        }
        let url = Url::parse(value).map_err(|_| BuilderError::InvalidEndpointUrl)?;
        if !url.username().is_empty() || url.password().is_some() {
            return Err(BuilderError::EndpointCredentials);
        }
        if url.query().is_some() {
            return Err(BuilderError::EndpointQuery);
        }
        if url.fragment().is_some() {
            return Err(BuilderError::EndpointFragment);
        }

        let transport = match url.scheme() {
            "tcp" | "http" => {
                if url.host_str().is_none_or(str::is_empty) {
                    return Err(BuilderError::MissingHost);
                }
                if !matches!(url.path(), "" | "/") {
                    return Err(BuilderError::UnexpectedPath);
                }
                if url.scheme() == "tcp" && url.port().is_none() {
                    return Err(BuilderError::MissingPort);
                }
                BuilderTransport::CleartextTcp
            }
            "https" => {
                if url.host_str().is_none_or(str::is_empty) {
                    return Err(BuilderError::MissingHost);
                }
                if !matches!(url.path(), "" | "/") {
                    return Err(BuilderError::UnexpectedPath);
                }
                BuilderTransport::TlsTcp
            }
            "unix" => {
                if url.host_str().is_some_and(|host| !host.is_empty()) || url.port().is_some() {
                    return Err(BuilderError::MissingUnixPath);
                }
                validate_unix_path(value, &url)?;
                BuilderTransport::UnixSocket
            }
            _ => return Err(BuilderError::UnsupportedScheme),
        };

        Ok(Self {
            address: url.into(),
            transport,
        })
    }

    /// Returns the normalized endpoint value.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.address
    }

    /// Returns whether selecting this endpoint requires cleartext HTTP/2.
    ///
    /// The fixture adapter never performs this transport. A future adapter must
    /// report h2c support before selecting a cleartext endpoint.
    #[must_use]
    pub const fn requires_h2c(&self) -> bool {
        !matches!(self.transport, BuilderTransport::TlsTcp)
    }
}

impl fmt::Display for BuilderEndpoint {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.address)
    }
}

impl FromStr for BuilderEndpoint {
    type Err = BuilderError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::parse(value)
    }
}

/// An explicitly selected BuildKit builder.
///
/// `label` is diagnostic metadata only. It is never interpreted as a Buildx
/// builder name, Docker context, or endpoint fallback key.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct BuilderSelection {
    label: String,
    endpoint: BuilderEndpoint,
}

impl fmt::Display for BuilderError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidEndpointText => {
                formatter.write_str("BuildKit endpoint text is empty or padded")
            }
            Self::InvalidEndpointUrl => formatter.write_str("BuildKit endpoint is not a valid URL"),
            Self::UnsupportedScheme => {
                formatter.write_str("BuildKit endpoint scheme is unsupported")
            }
            Self::MissingHost => formatter.write_str("BuildKit endpoint has no host"),
            Self::MissingPort => {
                formatter.write_str("cleartext BuildKit TCP endpoint has no explicit port")
            }
            Self::MissingUnixPath => {
                formatter.write_str("BuildKit Unix endpoint has no absolute socket path")
            }
            Self::RelativeUnixPath => formatter.write_str(
                "BuildKit Unix endpoint socket path must be an absolute hierarchical path",
            ),
            Self::UnixPathTraversal => {
                formatter.write_str("BuildKit Unix endpoint socket path contains a traversal")
            }
            Self::UnixPathCharacter => formatter
                .write_str("BuildKit Unix endpoint socket path contains a control character"),
            Self::UnexpectedPath => {
                formatter.write_str("BuildKit network endpoint must not contain a path")
            }
            Self::EndpointCredentials => {
                formatter.write_str("BuildKit endpoint must not contain credentials")
            }
            Self::EndpointQuery => {
                formatter.write_str("BuildKit endpoint must not contain a query")
            }
            Self::EndpointFragment => {
                formatter.write_str("BuildKit endpoint must not contain a fragment")
            }
            Self::InvalidLabel => {
                formatter.write_str("BuildKit builder label is empty or too long")
            }
            Self::InvalidLabelCharacter => {
                formatter.write_str("BuildKit builder label contains a control character")
            }
        }
    }
}

impl BuilderSelection {
    /// Creates an explicit builder selection.
    ///
    /// # Errors
    ///
    /// Returns an error when the diagnostic label is empty, too long, or
    /// contains a control character.
    pub fn new(label: impl Into<String>, endpoint: BuilderEndpoint) -> Result<Self, BuilderError> {
        let label = label.into();
        if label.is_empty() || label.len() > MAX_BUILDER_LABEL_BYTES {
            return Err(BuilderError::InvalidLabel);
        }
        if label.chars().any(char::is_control) {
            return Err(BuilderError::InvalidLabelCharacter);
        }
        Ok(Self { label, endpoint })
    }

    /// Returns the non-routing diagnostic label.
    #[must_use]
    pub fn label(&self) -> &str {
        &self.label
    }

    /// Returns the endpoint that the adapter must match exactly.
    #[must_use]
    pub const fn endpoint(&self) -> &BuilderEndpoint {
        &self.endpoint
    }
}

impl fmt::Display for BuilderSelection {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{} ({})", self.label, self.endpoint)
    }
}

impl std::error::Error for BuilderError {}

#[cfg(test)]
mod tests {
    use super::{BuilderEndpoint, BuilderError, BuilderSelection};

    #[test]
    fn parses_explicit_network_and_unix_endpoints() {
        let tcp = BuilderEndpoint::parse("tcp://builder.example:1234").expect("TCP endpoint");
        let tls = BuilderEndpoint::parse("https://builder.example:9443").expect("TLS endpoint");
        let unix =
            BuilderEndpoint::parse("unix:///run/buildkit/buildkitd.sock").expect("Unix endpoint");

        assert!(tcp.requires_h2c());
        assert!(!tls.requires_h2c());
        assert!(unix.requires_h2c());
    }

    #[test]
    fn rejects_ambiguous_or_credential_bearing_endpoints() {
        assert_eq!(
            BuilderEndpoint::parse("builder.example:1234"),
            Err(BuilderError::UnsupportedScheme)
        );
        assert_eq!(
            BuilderEndpoint::parse("tcp://builder.example"),
            Err(BuilderError::MissingPort)
        );
        assert_eq!(
            BuilderEndpoint::parse("tcp://user:password@builder.example:1234"),
            Err(BuilderError::EndpointCredentials)
        );
        assert_eq!(
            BuilderEndpoint::parse("https://builder.example:9443?token=secret"),
            Err(BuilderError::EndpointQuery)
        );
    }

    #[test]
    fn rejects_ascii_control_characters_before_url_parsing() {
        // `Url::parse` strips these and would otherwise accept a value that
        // was never written; each must be rejected explicitly.
        for value in [
            "tcp://builder.example:1234\n",
            "tcp://builder.example:1234\t",
            "tcp://builder.example\r:1234",
            "tcp://builder\u{0000}.example:1234",
            "https://builder.example:9443 with-space",
        ] {
            assert_eq!(
                BuilderEndpoint::parse(value),
                Err(BuilderError::InvalidEndpointText),
                "{value:?}"
            );
        }
    }

    #[test]
    fn rejects_relative_or_traversing_unix_sockets() {
        assert_eq!(
            BuilderEndpoint::parse("unix:buildkit.sock"),
            Err(BuilderError::RelativeUnixPath)
        );
        // `unix:/run/buildkit.sock` is still an absolute hierarchical path.
        assert!(BuilderEndpoint::parse("unix:/run/buildkit.sock").is_ok());
        assert_eq!(
            BuilderEndpoint::parse("unix:///"),
            Err(BuilderError::MissingUnixPath)
        );
        for path in [
            "unix:///run/../etc/buildkit.sock",
            "unix:///run/./buildkit.sock",
            "unix:///run//buildkit.sock",
            "unix:///run/%2e%2e/etc/buildkit.sock",
            "unix:///run/buildkit.sock/",
        ] {
            assert_eq!(
                BuilderEndpoint::parse(path),
                Err(BuilderError::UnixPathTraversal),
                "{path}"
            );
        }
        assert_eq!(
            BuilderEndpoint::parse("unix:///run/%00.sock"),
            Err(BuilderError::UnixPathCharacter)
        );
        assert_eq!(
            BuilderEndpoint::parse("unix://run/buildkit.sock"),
            Err(BuilderError::MissingUnixPath)
        );
    }

    #[test]
    fn selection_has_no_environment_or_buildx_fallback() {
        let endpoint =
            BuilderEndpoint::parse("https://builder.example:9443").expect("validated endpoint");
        let selection =
            BuilderSelection::new("contract-fixture", endpoint).expect("validated selection");

        assert_eq!(selection.label(), "contract-fixture");
        assert_eq!(
            selection.endpoint().as_str(),
            "https://builder.example:9443/"
        );
    }
}
