# neotales-docker

Talk to the Docker Engine API through a repository-owned transport, with typed models and caller-owned streams instead of a generated client.

By [x0craft](https://github.com/x0craft).

[![Neotales](https://github.com/neotales/brand/raw/main/assets/logo.png)](https://github.com/neotales/rs-docker)

[![CI](https://github.com/neotales/rs-docker/actions/workflows/ci.yml/badge.svg?branch=dev)](https://github.com/neotales/rs-docker/actions/workflows/ci.yml)
[![crates.io](https://img.shields.io/crates/v/neotales-docker.svg)](https://crates.io/crates/neotales-docker)
[![docs.rs](https://img.shields.io/docsrs/neotales-docker)](https://docs.rs/neotales-docker)
[![Licence: MIT](https://img.shields.io/badge/licence-MIT-blue.svg)](https://github.com/neotales/rs-docker/blob/dev/engine/LICENSE.md)

## Install

```sh
cargo add neotales-docker
```

The default feature set is the lean Engine API client: Unix sockets, named pipes, plain TCP, containers, images, volumes, networks, plugins, system, Swarm, streams, exec, logs, stats, and classic TAR build contexts. It links no TLS stack, SSH implementation, HTTP/2 server, or ZIP reader.

## Features

| Feature | Default | Adds |
| --- | --- | --- |
| `buildkit` | off | The explicit `BuildKit` build route: the `/session` h2c upgrade, filesync context transfer, secrets, `SshForward`, and `Control.Solve`/`Status`. Context snapshots are Linux-only. Pulls `neotales-docker-buildkit` and `h2`. |
| `context-archive` | off | `ContextArchiveStore` and bounded Docker context TAR/ZIP import and export. Pulls `zip`. |
| `ssh` | off | Native `ssh` support for `connect_ssh` and `ssh://` endpoints on Unix, the managed `neotales-ssh` transport (`connect_ssh_managed`, `connect_ssh_with_known_hosts`), also Unix-only, and `SshForward::Key` when `buildkit` is also on (Unix only). |
| `tls` | off | HTTPS with a caller-supplied CA bundle and client identity (`connect_https_with_trust`, and `https://` endpoints). |

```sh
cargo add neotales-docker --features buildkit
cargo add neotales-docker --features context-archive
cargo add neotales-docker --features tls,ssh
cargo add neotales-docker --features buildkit,ssh
```

The `tls` feature uses `rustls` with the `ring` provider deliberately: it is the provider both `rustls` and the rest of this workspace already build against, and it avoids a second crypto backend in the dependency graph. The choice is documented in [`docs/engine-api.md`](https://github.com/neotales/rs-docker/blob/dev/engine/docs/engine-api.md).

## SSH is two explicit mechanisms

- **Native `ssh`** — `connect_ssh` and `ssh://` endpoints. Unix-only, `ssh` feature only. The transport spawns the system `ssh` binary for `docker system dial-stdio`, so the invoking user's `ssh_config`, known-hosts files, identity discovery, and host-key policy apply. The caller's timeout becomes `-o ConnectTimeout=<secs>`.
- **Managed `neotales-ssh`** — `connect_ssh_managed` and `connect_ssh_with_known_hosts`. Unix-only, and requires the `ssh` feature but no system binary. A caller supplies a known-hosts path and a credential; managed failures never downgrade to native `ssh`.
- **`SshForward`** — available with `buildkit`. `SshForward::Socket` needs only `buildkit`; `SshForward::Key` needs both `buildkit` and `ssh`, and is Unix-only.

## What you can do

🔌 **Connect to the daemon you name.** `connect_local`, `connect_http`, `connect_socket`, `connect_ssh`, `connect_ssh_managed`, and the versioned endpoint constructors capture one target. An unavailable endpoint fails before dispatch; requests are not retried over another transport.

```rust
use neotales_docker::DockerClient;

# async fn example() -> Result<(), neotales_docker::Error> {
let client = DockerClient::connect_local()?;
client.ping().await?;
# Ok(())
# }
```

📋 **Read containers and images as owned values.** `ContainerSummary`, `ImageSummary`, `ImageInspect`, and their neighbours belong to this crate. Docker's JSON filter maps are ordered `BTreeMap` values, so the encoded query is deterministic.

```rust,no_run
use neotales_docker::{DockerClient, ImageListOptions};

# async fn example() -> Result<(), neotales_docker::Error> {
let client = DockerClient::connect_local()?;
let containers = client.list_containers().await?;
let images = client.list_images(Some(ImageListOptions::default())).await?;
println!("{} containers, {} images", containers.len(), images.len());
# Ok(())
# }
```

📜 **Stream logs, stats, and events.** A stream handle is independent of the client. Dropping it, or calling `cancel()` or `close()`, releases the response and closes the connection. `ContainerLogsOptions::default()` selects both stdout and stderr, matching Moby and `SwarmLogOptions::default()`.

```rust,no_run
use neotales_docker::{ContainerLogsOptions, DockerClient};

# async fn example() -> Result<(), neotales_docker::Error> {
let client = DockerClient::connect_local()?;
let mut logs = client.logs(
    "demo",
    Some(ContainerLogsOptions {
        follow: true,
        ..Default::default()
    }),
);
while let Some(frame) = logs.next().await {
    let frame = frame?;
    println!("{:?}: {:?}", frame.stream, frame.payload);
}
# Ok(())
# }
```

🏗️ **Build from a bounded context.** The classic `/build` route is the default and is always available. With the `buildkit` feature, `build_image_buildkit` uses the `/session` h2c upgrade, filesync context transfer, explicit secrets, and `Control.Solve`/`Status`. Neither path silently falls back to the other.

```rust,no_run
use neotales_docker::{DockerClient, ImageBuildContext, ImageBuildOptions};

# async fn example() -> Result<(), Box<dyn std::error::Error>> {
let client = DockerClient::connect_local()?;
let context = ImageBuildContext::from_directory(".")?;
let mut build = client.build_image(
    context,
    Some(ImageBuildOptions {
        tags: vec!["app:dev".to_owned()],
        ..Default::default()
    }),
)?;
while let Some(event) = build.next().await {
    println!("{:?}", event?);
}
# Ok(())
# }
```

🔒 **Keep secret reads on the owned path.** `list_secrets` and `inspect_secret` have no generated fallback. A non-success answer preserves the HTTP status but withholds daemon or proxy text, because that text can echo secret bytes. `SwarmSecret` and `SwarmSecretSpec` have hand-written `Debug` implementations that report identity lengths and counts, never names, labels, drivers, or unexpected `Data`.

🛠️ **Reach the versioned raw API when a typed model is too narrow.** `raw` exposes the same owned transport with `RawEngine`, `RawTarget`, and typed operation functions. The wire path carries the API version, and unmodelled members survive where the document functions retain them.

## Limits

The compatibility ceiling is Docker Engine API 1.55. That is the path prefix and request shape, not a claim that every 1.54 or 1.55 field has a typed member. In particular, image-list `identity`, `GET /images/{name}/attestations`, and per-device blkio members on container update are not implemented; some document functions preserve the daemon's JSON instead. There is no generated-client fallback: a route that the owned transport cannot reach fails closed, and a failed request is returned rather than retried through another client. Generated-client models are not part of the public contract. Compose, Bake, `BuildKit` contracts, `OCI` Distribution policy, and environment discovery live in separate crates. The conformance table, resource slices, security rationale, and migration notes are in [`docs/engine-api.md`](https://github.com/neotales/rs-docker/blob/dev/engine/docs/engine-api.md).

## Licence

[MIT](https://github.com/neotales/rs-docker/blob/dev/engine/LICENSE.md)
