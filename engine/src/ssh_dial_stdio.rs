//! The `docker system dial-stdio` command, and the native `ssh` binary that
//! carries it.
//!
//! A remote Docker daemon has no socket to dial. Docker's answer, documented in
//! its own CLI and reproduced by every implementation, is to run a command on
//! the far end whose standard streams *are* an Engine HTTP connection:
//! `docker system dial-stdio`. The local end then speaks HTTP/1.1 over that
//! pair and never learns it is not a socket.
//!
//! Two mechanisms open that pair here, and both hand the same bytes to the same
//! owned transport:
//!
//! * this module, which spawns the system `ssh` binary;
//! * [`super::ssh_neotales`], which opens an SSH session with the
//!   repository's own `neotales-ssh` crate.
//!
//! Neither one has its own status mapping, stream decoder, or path escaping.
//! Both produce a [`StreamFactory`], and the transport above them is
//! unchanged — which is the point. The two mechanisms differ in *how* the bytes
//! arrive and in nothing else.
//!
//! # Why the factory is per request
//!
//! `docker system dial-stdio` is a one-request-per-process shape. Docker's CLI
//! and the .NET reference both queue concurrent requests behind a single
//! connection for the native backend, and the reason is the same one the owned
//! transport has: it opens a connection per request. So a factory here opens a
//! *new* `ssh` process, or a *new* SSH session, for every request, and the
//! duplex is dropped with the response. Holding one and handing it out again
//! would serve exactly one request and then fail on the second.

use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Stdio as ProcessStdio;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::process::{Child, Command};

use crate::Error;
use crate::raw::{Duplex, RawTarget, StreamFactory};

/// The remote command whose standard streams are an Engine HTTP connection.
///
/// The three arguments are passed separately rather than as one string so no
/// shell is involved on either end: the remote `sshd` hands the bytes to the
/// user's login shell, and Docker's own CLI does the same, so the command is
/// spelled the way a user would type it.
pub(crate) const DIAL_STDIO: [&str; 3] = ["docker", "system", "dial-stdio"];

/// The `Host` header value sent to a `dial-stdio` peer.
///
/// A socket target sends `localhost` and a TCP target sends its own authority,
/// because those have an authority. A `dial-stdio` peer has none: it is a
/// process attached to a channel, and the Engine ignores the value. `localhost`
/// is therefore the consistent choice with the rest of [`RawTarget`], and it is
/// a value a caller can override by naming its own
/// [`RawTarget::Stream`] rather than taking this one.
///
/// The .NET reference sends `http://docker/` for a `unix`, `npipe`, or `ssh`
/// endpoint, so its `Host` value differs here. That difference is stated rather
/// than reconciled: the Engine does not read the header, and matching it would
/// mean this crate's own two targets disagree with each other.
pub(crate) const DIAL_STDIO_AUTHORITY: &str = "localhost";

/// The parts of an `ssh://` endpoint an SSH mechanism needs.
///
/// `Endpoint::Ssh` keeps the address as the URL a caller wrote, so the pieces
/// have to be recovered from it. `url::Url` is already a dependency for the
/// `Host` header, and parsing the same string with a second hand-rolled parser
/// is the kind of thing that disagrees about percent-encoding.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct SshDestination {
    /// The login name, when the endpoint named one.
    pub(crate) user: Option<String>,
    /// The host to connect to.
    pub(crate) host: String,
    /// The TCP port, defaulting to 22.
    pub(crate) port: u16,
    /// The port the endpoint named, and `None` when it named none.
    ///
    /// This is distinct from [`Self::port`]: an endpoint with no port leaves
    /// the choice to `ssh_config`, while `ssh://host:22` names 22 and must
    /// override a `Port` in that configuration. Collapsing the two makes an
    /// explicit default port silently become "whatever the user's config
    /// says", which is a different endpoint.
    pub(crate) explicit_port: Option<u16>,
    /// The host token OpenSSH and `neotales-ssh` both use for a known-hosts
    /// lookup, spelled the OpenSSH way.
    pub(crate) host_token: String,
}

impl SshDestination {
    /// Reads the destination out of an `ssh://` address.
    ///
    /// # Errors
    ///
    /// Returns an error when the address does not parse or does not name a
    /// host. The port falls back to 22, which is the IANA-assigned SSH port and
    /// what every other implementation in this repository assumes.
    pub(crate) fn parse(address: &str) -> Result<Self, Error> {
        // Reject raw control bytes and whitespace before `url` can strip some of
        // them (tabs and newlines are removed by the URL parser) or
        // percent-encode others. The predicate is shared with the Docker
        // endpoint parser so the two entry points cannot diverge; the managed
        // SSH client parses through this same function.
        if crate::endpoint::endpoint_has_control_or_whitespace(address) {
            return Err(Error::invalid_input(
                "the SSH endpoint contains a control character or whitespace",
            ));
        }
        let url = url::Url::parse(address).map_err(|error| match error {
            url::ParseError::InvalidPort => {
                Error::invalid_input("the SSH endpoint names an invalid port")
            }
            _ => Error::invalid_input("the SSH endpoint is not a valid URL"),
        })?;
        if url.scheme() != "ssh" {
            return Err(Error::invalid_input(
                "the SSH endpoint must use the ssh:// scheme",
            ));
        }
        if url.password().is_some() {
            return Err(Error::invalid_input(
                "the SSH endpoint must not contain a password",
            ));
        }
        if !url.path().is_empty() && url.path() != "/" {
            return Err(Error::invalid_input(
                "the SSH endpoint must not contain a path",
            ));
        }
        if url.query().is_some() || url.fragment().is_some() {
            return Err(Error::invalid_input(
                "the SSH endpoint must not contain a query or fragment",
            ));
        }
        let Some(host) = url.host_str() else {
            return Err(Error::invalid_input("the SSH endpoint names no host"));
        };
        // `url::Url::host_str` serializes an IPv6 address with its outer
        // brackets (`[::1]`), but a socket address and an OpenSSH argument both
        // want the bare address. Leaving them on produced `[[::1]]:2222` and an
        // unresolvable host, so the brackets are stripped once here.
        let host = host
            .strip_prefix('[')
            .and_then(|host| host.strip_suffix(']'))
            .unwrap_or(host);
        let explicit_port = url.port();
        let port = explicit_port.unwrap_or(22);
        Ok(Self {
            user: non_empty(url.username()),
            host: host.to_owned(),
            port,
            explicit_port,
            // The known-hosts token is `[host]:port` for a non-default port and
            // a bare `host` otherwise, which is OpenSSH's own spelling and the
            // one `neotales_ssh::known_hosts` implements.
            host_token: if port == 22 {
                host.to_owned()
            } else {
                format!("[{host}]:{port}")
            },
        })
    }

    /// The OpenSSH destination argument: `[user@]host`.
    #[must_use]
    pub(crate) fn argument(&self) -> String {
        self.user.as_ref().map_or_else(
            || self.host.clone(),
            |user| format!("{user}@{host}", host = self.host),
        )
    }

    /// Builds the native `ssh` invocation for this destination.
    ///
    /// Only an explicit port reaches `-p`. When the endpoint named no port the
    /// argument is omitted, so a `Port` in the user's `ssh_config` still
    /// applies — which is what an endpoint without a port means. The reverse
    /// case matters just as much: `ssh://host:22` named 22, so it is passed
    /// even though it is OpenSSH's default.
    #[must_use]
    pub(crate) fn native_options(
        &self,
        program: &str,
        identity_path: Option<PathBuf>,
        config_file: Option<PathBuf>,
    ) -> NativeSshOptions {
        NativeSshOptions {
            program: program.to_owned(),
            destination: self.argument(),
            port: self.explicit_port,
            identity_path,
            config_file,
            timeout: None,
        }
    }
}

/// Returns `Some` for a non-empty slice, and `None` for an empty one.
fn non_empty(value: &str) -> Option<String> {
    (!value.is_empty()).then(|| value.to_owned())
}

/// How the native `ssh` binary should be invoked.
///
/// A struct rather than a parameter list, because this is the shape most likely
/// to grow: OpenSSH itself has a dozen options a caller may need, and adding
/// the seventh positional parameter is what makes a call unreadable. Every
/// field has a defined absence — `None` means "do not pass the flag", never
/// "pass a default" — because passing `-p 22` and omitting `-p` are
/// observably different to `ssh_config` and to a user's `~/.ssh/config`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct NativeSshOptions {
    /// The `ssh` executable to run.
    pub(crate) program: String,
    /// The already-assembled `[user@]host` destination.
    pub(crate) destination: String,
    /// An explicit port. Omitted when the endpoint named none.
    pub(crate) port: Option<u16>,
    /// An identity file passed as `-i`.
    pub(crate) identity_path: Option<PathBuf>,
    /// An OpenSSH configuration file passed as `-F`.
    ///
    /// This is how a caller keeps OpenSSH's own host-key, identity, proxy, and
    /// multiplexing behaviour without putting any of it in an endpoint URI.
    /// It is the same idea as the .NET reference's
    /// `DockerClientOptions.NativeSshConfigurationFile`.
    pub(crate) config_file: Option<PathBuf>,
    /// A connect-and-initial-handshake budget, passed as OpenSSH's
    /// `ConnectTimeout`.
    ///
    /// `None` leaves the system TCP timeout in place. A value is enforced by
    /// `ssh` itself, which applies `ConnectTimeout` both to the TCP connection
    /// and to the initial protocol handshake. Sub-second values are rounded up
    /// to one second because the option is whole seconds.
    pub(crate) timeout: Option<std::time::Duration>,
}

impl NativeSshOptions {
    /// Sets the connect-and-handshake budget.
    ///
    /// A builder rather than a fourth [`SshDestination::native_options`]
    /// argument, so the constructor lib.rs calls keeps its shape while the
    /// caller that has a timeout can attach it. `DockerClient::connect_ssh`
    /// and the `ssh://` endpoint constructor both pass their resolved budget
    /// through here, which is what turns it into `-o ConnectTimeout=<secs>`.
    #[must_use]
    pub(crate) fn with_timeout(mut self, timeout: Option<std::time::Duration>) -> Self {
        self.timeout = timeout;
        self
    }

    /// Returns the full argument vector, program excluded.
    ///
    /// The order is fixed and matches the .NET reference's
    /// `CreateNativeSshStartInfo`: `-T`, then `-F`, then `-p`, then `--`, then
    /// the destination, then the command. A timeout adds one `-o
    /// ConnectTimeout=<seconds>` before the destination.
    ///
    /// `-T` is not optional. Without it `ssh` asks for a pseudo-terminal when
    /// stdin is not one, and a pty translates every `\n` the daemon writes into
    /// `\r\n` and mangles anything that looks like a line editor key. The
    /// Engine's HTTP responses are binary — an 8-byte frame header precedes
    /// every multiplexed stream — so a pty does not merely reformat the
    /// stream, it corrupts it. `docker` itself passes `-T`.
    ///
    /// Paths are [`OsString`](std::ffi::OsString) values, not lossy text, so a
    /// valid non-UTF-8 Unix path reaches `ssh` exactly as the caller supplied it.
    ///
    /// # Errors
    ///
    /// Returns an error when a path is empty, begins with `-`, or contains a
    /// NUL or control byte, or when a supplied timeout is zero.
    pub(crate) fn arguments(&self) -> Result<Vec<std::ffi::OsString>, Error> {
        let mut arguments = vec![std::ffi::OsString::from("-T")];
        if let Some(timeout) = self.timeout {
            let seconds = timeout
                .as_secs()
                .saturating_add(u64::from(timeout.subsec_nanos() > 0));
            if seconds == 0 {
                return Err(Error::invalid_input(
                    "the native SSH connect timeout must be nonzero",
                ));
            }
            arguments.push(std::ffi::OsString::from("-o"));
            arguments.push(std::ffi::OsString::from(format!(
                "ConnectTimeout={seconds}"
            )));
        }
        if let Some(config) = &self.config_file {
            arguments.push(std::ffi::OsString::from("-F"));
            arguments.push(path_argument("-F", config)?);
        }
        if let Some(identity) = &self.identity_path {
            arguments.push(std::ffi::OsString::from("-i"));
            arguments.push(path_argument("-i", identity)?);
        }
        // A port is passed only when the endpoint named one. An endpoint
        // without a port leaves the choice to `ssh_config` and to the user's
        // own configuration, exactly as every other `ssh` invocation does; an
        // endpoint that did name a port, including 22, overrides it.
        if let Some(port) = self.port {
            arguments.push(std::ffi::OsString::from("-p"));
            arguments.push(std::ffi::OsString::from(port.to_string()));
        }
        // `--` ends option parsing, so a destination that begins with a dash
        // is a host name rather than a flag.
        arguments.push(std::ffi::OsString::from("--"));
        arguments.push(std::ffi::OsString::from(&self.destination));
        arguments.extend(
            DIAL_STDIO
                .iter()
                .map(|argument| std::ffi::OsString::from(*argument)),
        );
        Ok(arguments)
    }
}

/// Renders a path for an `ssh` argument without losing its native bytes.
///
/// A path that is not valid UTF-8 is a legitimate Unix path, and converting it
/// through `to_string_lossy` would hand `ssh` a different path than the caller
/// named. The value is therefore passed as an [`OsString`](std::ffi::OsString).
/// A path that could be read as an option (`-…`) or that contains a NUL or
/// control byte is refused with fixed text that names the flag rather than the
/// path.
fn path_argument(flag: &str, path: &Path) -> Result<std::ffi::OsString, Error> {
    use std::os::unix::ffi::OsStrExt as _;

    let bytes = path.as_os_str().as_bytes();
    if bytes.is_empty() {
        return Err(Error::invalid_input(format!(
            "the native SSH {flag} path is empty"
        )));
    }
    if bytes.first() == Some(&b'-') {
        return Err(Error::invalid_input(format!(
            "the native SSH {flag} path must not begin with '-'"
        )));
    }
    if bytes.contains(&0) {
        return Err(Error::invalid_input(format!(
            "the native SSH {flag} path contains a NUL byte"
        )));
    }
    if bytes.iter().any(|byte| *byte < 0x20 || *byte == 0x7f) {
        return Err(Error::invalid_input(format!(
            "the native SSH {flag} path contains a control byte"
        )));
    }
    Ok(path.as_os_str().to_os_string())
}

/// Builds the owned `RawTarget` for the native `ssh` binary.
///
/// The returned factory spawns one `ssh` process per request. Each duplex owns
/// its child, and dropping the duplex kills the child, so an abandoned request
/// cannot leave an `ssh` process holding a channel to a daemon.
///
/// Everything after the spawn — host key rejection, authentication failure, a
/// remote without Docker — is reported on first use, by the first request,
/// which is where a user sees it against the request they made.
pub(crate) fn native_ssh_target(options: NativeSshOptions) -> RawTarget {
    let authority = DIAL_STDIO_AUTHORITY.to_owned();
    let factory = StreamFactory::new(move || {
        let options = options.clone();
        // Not `async`: a spawn does not wait, and nothing about this duplex
        // becomes usable before the first write reaches the process. Making it
        // a future rather than a value keeps the factory's signature the same
        // as the managed client's, which does have a blocking prologue to wait
        // for, so a caller can swap one for the other without noticing.
        Box::pin(std::future::ready(open(&options)))
    });
    RawTarget::Stream {
        authority,
        open: factory,
    }
}

/// Spawns one `ssh … docker system dial-stdio` and returns its streams.
///
/// Used by the owned stream target with the caller's OpenSSH policy.
pub(crate) fn open(options: &NativeSshOptions) -> Result<Box<dyn Duplex>, Error> {
    #[cfg(test)]
    if crate::ssh_neotales::TEST_NATIVE_CALLS
        .try_with(|count| {
            count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        })
        .is_ok()
    {
        return Err(Error::transport("native SSH forbidden by controlled test"));
    }
    let mut child = Command::new(&options.program);
    child
        .args(options.arguments()?)
        .stdin(ProcessStdio::piped())
        .stdout(ProcessStdio::piped())
        // Standard error is inherited rather than piped. `ssh` reports host key
        // rejection, authentication failure, and a missing remote `docker` on
        // standard error, and a piped stream nobody reads is a second deadlock
        // on the same connection. Inheriting puts those words where a user can
        // see them, which is where Docker puts them.
        .stderr(ProcessStdio::inherit())
        // A duplex that is dropped mid-request must not leave the process
        // running. Without this, every cancelled or failed request would leak
        // one `ssh` process holding an SSH channel to the remote daemon.
        .kill_on_drop(true);
    let mut child = child.spawn().map_err(|error| {
        Error::transport(format!(
            "failed to start '{}' for the Engine SSH target: {error}",
            options.program
        ))
    })?;
    let stdin = child.stdin.take().ok_or_else(|| {
        Error::transport("the 'ssh' process was started without a standard input pipe".to_owned())
    })?;
    let stdout = child.stdout.take().ok_or_else(|| {
        Error::transport("the 'ssh' process was started without a standard output pipe".to_owned())
    })?;
    Ok(Box::new(NativeSshStream {
        stdin,
        stdout,
        _child: child,
    }))
}

/// The standard streams of a running `ssh … docker system dial-stdio`.
struct NativeSshStream {
    stdin: tokio::process::ChildStdin,
    stdout: tokio::process::ChildStdout,
    /// Held for the duplex's lifetime and never read.
    ///
    /// It is the ownership of the process, and it is what makes dropping the
    /// duplex cancel the request: `kill_on_drop` was set on the spawn, so
    /// dropping this handle terminates the local `ssh`. Waiting on it would say
    /// nothing the request had not already reported — the Engine's own answer
    /// arrives as bytes on `stdout` — and a duplex that could block on a
    /// process exit would make `poll_shutdown` a place a request hangs.
    _child: Child,
}

impl AsyncRead for NativeSshStream {
    fn poll_read(
        self: Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().stdout).poll_read(context, buffer)
    }
}

impl AsyncWrite for NativeSshStream {
    fn poll_write(
        self: Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
        bytes: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        Pin::new(&mut self.get_mut().stdin).poll_write(context, bytes)
    }

    fn poll_flush(
        self: Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().stdin).poll_flush(context)
    }

    fn poll_shutdown(
        self: Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().stdin).poll_shutdown(context)
    }
}

#[cfg(test)]
mod tests {
    use super::{DIAL_STDIO_AUTHORITY, NativeSshOptions, SshDestination, native_ssh_target};
    use crate::raw::RawTarget;

    /// Renders the arguments as text for the ASCII cases.
    fn arguments(options: &NativeSshOptions) -> Vec<String> {
        options
            .arguments()
            .expect("valid arguments")
            .into_iter()
            .map(|argument| argument.into_string().expect("a UTF-8 test argument"))
            .collect()
    }

    fn base_options() -> NativeSshOptions {
        NativeSshOptions {
            program: "ssh".to_owned(),
            destination: "deploy@example.test".to_owned(),
            port: None,
            identity_path: None,
            config_file: None,
            timeout: None,
        }
    }

    #[test]
    fn an_ssh_endpoint_yields_a_user_a_host_and_the_default_port() {
        assert_eq!(
            SshDestination::parse("ssh://deploy@example.test").expect("an ssh endpoint"),
            SshDestination {
                user: Some("deploy".to_owned()),
                host: "example.test".to_owned(),
                port: 22,
                explicit_port: None,
                host_token: "example.test".to_owned(),
            }
        );
    }

    #[test]
    fn an_explicit_default_port_is_not_the_same_as_an_absent_one() {
        let explicit = SshDestination::parse("ssh://deploy@example.test:22")
            .expect("an ssh endpoint with an explicit default port");
        assert_eq!(explicit.port, 22);
        assert_eq!(explicit.explicit_port, Some(22));
        // The known-hosts token is still the bare host: OpenSSH writes the
        // default port that way, and naming it explicitly does not change the
        // key it looks up.
        assert_eq!(explicit.host_token, "example.test");
        assert_eq!(
            arguments(&explicit.native_options("ssh", None, None)),
            vec![
                "-T",
                "-p",
                "22",
                "--",
                "deploy@example.test",
                "docker",
                "system",
                "dial-stdio",
            ]
        );

        let absent = SshDestination::parse("ssh://deploy@example.test")
            .expect("an ssh endpoint without a port");
        assert_eq!(absent.explicit_port, None);
        assert_eq!(
            arguments(&absent.native_options("ssh", None, None)),
            vec![
                "-T",
                "--",
                "deploy@example.test",
                "docker",
                "system",
                "dial-stdio",
            ]
        );
    }

    #[test]
    fn a_non_default_port_survives_into_the_known_hosts_token() {
        let destination = SshDestination::parse("ssh://deploy@example.test:2222")
            .expect("an ssh endpoint with a port");

        assert_eq!(destination.port, 2222);
        assert_eq!(destination.explicit_port, Some(2222));
        // This is the spelling OpenSSH writes, and the one
        // `neotales_ssh::known_hosts` looks up. A bare `host:port` would be a
        // hostname with a colon in it, which no known-hosts line ever contains.
        assert_eq!(destination.host_token, "[example.test]:2222");
        assert_eq!(destination.argument(), "deploy@example.test");
    }

    #[test]
    fn ipv6_hosts_lose_their_url_brackets() {
        let loopback = SshDestination::parse("ssh://[::1]:2222").expect("an IPv6 endpoint");
        assert_eq!(loopback.host, "::1");
        assert_eq!(loopback.port, 2222);
        // The bare address reaches the resolver; the known-hosts token keeps
        // the one bracket pair OpenSSH itself writes for a non-default port.
        assert_eq!(loopback.host_token, "[::1]:2222");
        assert_eq!(loopback.argument(), "::1");
        assert_eq!(
            arguments(&loopback.native_options("ssh", None, None)),
            vec![
                "-T",
                "-p",
                "2222",
                "--",
                "::1",
                "docker",
                "system",
                "dial-stdio",
            ]
        );

        let documented = SshDestination::parse("ssh://user@[2001:db8::1]")
            .expect("an IPv6 endpoint with a user");
        assert_eq!(documented.host, "2001:db8::1");
        assert_eq!(documented.port, 22);
        assert_eq!(documented.host_token, "2001:db8::1");
        assert_eq!(documented.argument(), "user@2001:db8::1");
    }

    #[test]
    fn an_endpoint_without_a_user_connects_as_the_local_user() {
        let destination =
            SshDestination::parse("ssh://example.test").expect("an ssh endpoint without a user");

        assert_eq!(destination.user, None);
        assert_eq!(destination.argument(), "example.test");
    }

    #[test]
    fn an_address_that_is_not_an_ssh_endpoint_is_refused() {
        assert!(SshDestination::parse("tcp://example.test:2375").is_err());
        assert!(SshDestination::parse("not a url").is_err());
    }

    #[test]
    fn an_endpoint_with_a_query_fragment_path_password_or_control_byte_is_refused() {
        for endpoint in [
            "ssh://deploy@example.test?check=true",
            "ssh://deploy@example.test#fragment",
            "ssh://deploy@example.test/run/docker.sock",
            "ssh://deploy:password@example.test",
            "ssh://deploy@example.test:99999",
        ] {
            let error = SshDestination::parse(endpoint).expect_err(endpoint);
            assert_eq!(error.kind(), crate::ErrorKind::InvalidInput, "{endpoint}");
            assert!(!error.to_string().contains("password@"), "{error}");
        }
        let control = SshDestination::parse("ssh://deploy@example.test\u{7}");
        assert!(control.is_err(), "a control byte was accepted");
    }

    #[test]
    fn the_ssh_arguments_match_dockers_own_invocation() {
        let options = NativeSshOptions {
            program: "ssh".to_owned(),
            destination: "deploy@example.test".to_owned(),
            port: Some(2222),
            identity_path: Some("/keys/id_ed25519".into()),
            config_file: None,
            timeout: None,
        };

        // `-T` first, then the flags, then `--`, the destination, and the
        // three command words. Anything else and the argument after the
        // destination stops being the command.
        assert_eq!(
            arguments(&options),
            vec![
                "-T",
                "-i",
                "/keys/id_ed25519",
                "-p",
                "2222",
                "--",
                "deploy@example.test",
                "docker",
                "system",
                "dial-stdio",
            ]
        );
    }

    #[test]
    fn the_default_port_is_left_to_ssh_rather_than_passed() {
        let options = NativeSshOptions {
            program: "ssh".to_owned(),
            destination: "deploy@example.test".to_owned(),
            port: None,
            identity_path: None,
            config_file: Some("/etc/ssh/ssh_config".into()),
            timeout: None,
        };

        // Passing `-p 22` here would override a `Port` in the user's own
        // configuration, which is a behaviour change the caller did not ask
        // for. The port is omitted and `ssh_config` decides.
        assert_eq!(
            arguments(&options),
            vec![
                "-T",
                "-F",
                "/etc/ssh/ssh_config",
                "--",
                "deploy@example.test",
                "docker",
                "system",
                "dial-stdio",
            ]
        );
    }

    #[test]
    fn a_timeout_becomes_a_whole_second_connect_timeout() {
        let options = base_options().with_timeout(Some(std::time::Duration::from_millis(1500)));
        assert_eq!(
            arguments(&options),
            vec![
                "-T",
                "-o",
                "ConnectTimeout=2",
                "--",
                "deploy@example.test",
                "docker",
                "system",
                "dial-stdio",
            ]
        );

        let zero = base_options().with_timeout(Some(std::time::Duration::ZERO));
        assert!(zero.arguments().is_err(), "a zero timeout was accepted");
    }

    #[test]
    fn a_non_utf8_path_reaches_the_argument_as_native_bytes() {
        use std::{ffi::OsString, os::unix::ffi::OsStringExt as _};

        let path = OsString::from_vec(b"/keys/id_\xff".to_vec());
        let options = NativeSshOptions {
            identity_path: Some(path.clone().into()),
            ..base_options()
        };
        let arguments = options.arguments().expect("a native path");
        let index = arguments
            .iter()
            .position(|argument| argument == "-i")
            .expect("the identity flag");
        assert_eq!(arguments[index + 1], path);
    }

    #[test]
    fn an_option_shaped_or_control_path_is_refused() {
        for path in ["-rf", "bad\npath"] {
            let options = NativeSshOptions {
                identity_path: Some(path.into()),
                ..base_options()
            };
            assert!(
                options.arguments().is_err(),
                "an unsafe path was accepted: {path:?}"
            );
        }
    }

    #[test]
    fn the_native_target_is_a_stream_target_naming_one_authority() {
        let target = native_ssh_target(base_options());

        assert!(
            matches!(&target, RawTarget::Stream { authority, .. } if authority == DIAL_STDIO_AUTHORITY)
        );
    }
}
