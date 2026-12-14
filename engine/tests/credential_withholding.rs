//! Credentialed pull and registry-authentication withholding at the wire.
//!
//! These tests stand a loopback HTTP fixture in for the daemon. They exist
//! because the leak they guard is only visible at the boundary: a peer can echo
//! the credential in an in-band `200` record, or in the text a transport error
//! carries when a chunked body is malformed. Unit tests of the mapper prove what
//! the mapper does with a record; only a real request and response prove the
//! credential-bearing route uses it.
//!
//! Every test checks the rendered error and the structured fields, because a
//! leak through `Debug` is as bad as one through `Display`.

#![allow(missing_docs)]

use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::thread;
use std::time::Duration;

use neotales_docker::{
    CredentialError, DockerApiError, DockerClient, ErrorKind, ImageStreamEvent, RegistryCredentials,
};

const CANARY: &str = "canary-credential-withheld-9f2c1a4d-do-not-log-me";
const FIXTURE_TIMEOUT: Duration = Duration::from_secs(20);

/// The fixed text a credentialed image stream substitutes for an in-band daemon
/// error (`engine/src/streams.rs`, `CREDENTIALED_TRANSFER_WITHHELD`).
const IN_BAND_WITHHELD: &str =
    "registry transfer error text withheld because the request carries a registry credential";

/// The fixed transport diagnostic for a credentialed pull stream
/// (`engine/src/raw/mod.rs`, `WITHHELD_IN_BAND_MESSAGE`), as `Error`'s
/// `Transport` arm renders it.
const PULL_TRANSPORT_WITHHELD: &str =
    "Docker transport error: in-band response text withheld for an authenticated forward proxy";

/// The fixed transport diagnostic for registry authentication
/// (`engine/src/raw/registry.rs`, `WITHHELD`), as `Error`'s `Transport` arm
/// renders it.
const REGISTRY_AUTH_WITHHELD: &str =
    "Docker transport error: registry authentication response withheld";

/// Reads a request head, which is all a pull or auth request sends before its
/// answer.
fn read_head(stream: &mut TcpStream) -> String {
    let mut request = Vec::new();
    let mut chunk = [0_u8; 1024];
    loop {
        let read = stream.read(&mut chunk).expect("read the request");
        assert_ne!(read, 0, "the request ended before its headers");
        request.extend_from_slice(&chunk[..read]);
        if let Some(end) = request.windows(4).position(|window| window == b"\r\n\r\n") {
            return String::from_utf8_lossy(&request[..end]).into_owned();
        }
    }
}

/// Serves one connection and hands the open stream to `handler`.
fn serve_once<F>(handler: F) -> (String, thread::JoinHandle<()>)
where
    F: FnOnce(&mut TcpStream) + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind the fixture");
    let address = listener.local_addr().expect("the fixture address");
    let server = thread::spawn(move || {
        listener.set_nonblocking(false).expect("blocking fixture");
        let (mut stream, _) = listener.accept().expect("accept the request");
        stream
            .set_read_timeout(Some(FIXTURE_TIMEOUT))
            .expect("read timeout");
        let _head = read_head(&mut stream);
        handler(&mut stream);
    });
    (format!("http://{address}"), server)
}

fn write_chunk(stream: &mut TcpStream, bytes: &[u8]) {
    write!(stream, "{:x}\r\n", bytes.len()).expect("chunk size");
    stream.write_all(bytes).expect("chunk body");
    stream.write_all(b"\r\n").expect("chunk terminator");
}

fn start_chunked(stream: &mut TcpStream) {
    stream
        .write_all(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
              Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
        )
        .expect("response head");
    stream.flush().expect("flush the head");
}

fn credentialed_pull(
    client: &DockerClient,
) -> Result<neotales_docker::DockerStream<ImageStreamEvent>, CredentialError> {
    client.pull_image_with_credentials_for_registry(
        "alpine:3.20",
        None,
        "registry.example",
        RegistryCredentials::new("user", "password"),
    )
}

#[tokio::test]
async fn a_credentialed_pull_withholds_an_in_band_200_error_echo() {
    let (endpoint, server) = serve_once(|stream| {
        start_chunked(stream);
        let body =
            format!("{{\"error\":\"{CANARY}\",\"errorDetail\":{{\"message\":\"{CANARY}\"}}}}\n");
        write_chunk(stream, body.as_bytes());
        stream.write_all(b"0\r\n\r\n").expect("end the body");
        stream.flush().expect("flush the body");
        let _ = stream.shutdown(Shutdown::Both);
    });
    let client = DockerClient::connect_http(&endpoint).expect("fixture client");
    let mut events = credentialed_pull(&client).expect("a credentialed pull");
    let event = tokio::time::timeout(FIXTURE_TIMEOUT, events.next())
        .await
        .expect("the fixture answered")
        .expect("one record")
        .expect("a progress record");

    let error = event.error.clone().expect("the record carried an error");
    assert!(
        !error.contains(CANARY),
        "the credentialed pull echoed the peer's in-band error: {error}"
    );
    assert!(!format!("{event:?}").contains(CANARY));
    assert_eq!(
        error, IN_BAND_WITHHELD,
        "the error must be the fixed withholding text"
    );

    server.join().expect("the fixture thread");
}

#[tokio::test]
async fn a_credentialed_pull_withholds_a_transport_failure() {
    let (endpoint, server) = serve_once(|stream| {
        start_chunked(stream);
        // One complete record, then a malformed chunk size line. The canary is
        // transmitted by the server in those bytes, so the assertion below is
        // about withholding a credential that really reached the wire rather
        // than about a fixture that never sent it. Hyper reports the malformed
        // chunk as a transport failure on the next poll.
        write_chunk(stream, b"{\"status\":\"starting\"}\n");
        stream
            .write_all(format!("{CANARY}\r\n").as_bytes())
            .expect("malformed chunk size carrying the canary");
        stream.flush().expect("flush the malformed chunk");
        let _ = stream.shutdown(Shutdown::Both);
    });
    let client = DockerClient::connect_http(&endpoint).expect("fixture client");
    let mut events = credentialed_pull(&client).expect("a credentialed pull");

    let first = tokio::time::timeout(FIXTURE_TIMEOUT, events.next())
        .await
        .expect("the fixture answered")
        .expect("one record")
        .expect("the complete record");
    assert_eq!(first.status.as_deref(), Some("starting"));

    let error = tokio::time::timeout(FIXTURE_TIMEOUT, events.next())
        .await
        .expect("the fixture answered")
        .expect("the transport failure is an item")
        .expect_err("an incomplete body is a transport error");
    assert_eq!(error.kind(), ErrorKind::Transport);
    assert_eq!(
        error.to_string(),
        PULL_TRANSPORT_WITHHELD,
        "the transport failure must be the fixed withholding text"
    );
    assert!(!error.to_string().contains(CANARY), "{error}");
    assert!(!format!("{error:?}").contains(CANARY), "{error:?}");

    server.join().expect("the fixture thread");
}

#[tokio::test]
async fn authenticate_registry_withholds_an_http_error_body() {
    let (endpoint, server) = serve_once(|stream| {
        let body = format!("{{\"message\":\"{CANARY}\"}}");
        let head = format!(
            "HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        stream.write_all(head.as_bytes()).expect("response head");
        stream.write_all(body.as_bytes()).expect("response body");
        stream.flush().expect("flush the response");
        let _ = stream.shutdown(Shutdown::Both);
    });
    let client = DockerClient::connect_http(&endpoint).expect("fixture client");
    let error = tokio::time::timeout(
        FIXTURE_TIMEOUT,
        client.authenticate_registry("registry.example", RegistryCredentials::new("user", "pass")),
    )
    .await
    .expect("the fixture answered")
    .expect_err("a 500 is an error");

    assert_eq!(error.kind(), ErrorKind::Docker);
    assert_eq!(
        error
            .api_error()
            .map(|api: &DockerApiError| api.status_code),
        Some(500)
    );
    assert!(!error.to_string().contains(CANARY), "{error}");
    assert!(!format!("{error:?}").contains(CANARY), "{error:?}");

    server.join().expect("the fixture thread");
}

#[tokio::test]
async fn authenticate_registry_withholds_a_transport_failure() {
    // The server really transmits the canary, inside the malformed bytes of a
    // chunked body, rather than closing an empty connection. That makes the
    // absence assertion meaningful: the credential reached the wire and was
    // still withheld from the caller.
    let (endpoint, server) = serve_once(|stream| {
        stream
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
                  Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
            )
            .expect("response head");
        stream
            .write_all(format!("{CANARY}\r\n").as_bytes())
            .expect("malformed chunk size carrying the canary");
        stream.flush().expect("flush the malformed response");
        let _ = stream.shutdown(Shutdown::Both);
    });
    let client = DockerClient::connect_http(&endpoint).expect("fixture client");
    let error = tokio::time::timeout(
        FIXTURE_TIMEOUT,
        client.authenticate_registry("registry.example", RegistryCredentials::new("user", "pass")),
    )
    .await
    .expect("the fixture answered")
    .expect_err("a malformed chunked body is a transport error");

    assert_eq!(error.kind(), ErrorKind::Transport);
    assert_eq!(
        error.to_string(),
        REGISTRY_AUTH_WITHHELD,
        "the transport failure must be the fixed withholding text"
    );
    assert!(!error.to_string().contains(CANARY), "{error}");
    assert!(!format!("{error:?}").contains(CANARY), "{error:?}");

    server.join().expect("the fixture thread");
}
