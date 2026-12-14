# rs-docker contributor notes

`neotales/rs-docker` is a Docker tooling workspace: Bake document planning,
BuildKit solve contracts, Compose resolution, a repository-native Engine API
client, and OCI Distribution primitives.

## Layout

This is a **virtual workspace** of five crates; the repository root has no
package of its own. Every cargo command therefore passes `--workspace` (or names
the package) whenever it could otherwise pick one.

| Directory | Package |
| --- | --- |
| `bake/` | `neotales-docker-bake` |
| `buildkit/` | `neotales-docker-buildkit` |
| `compose/` | `neotales-docker-compose` |
| `engine/` | `neotales-docker` |
| `oci/` | `neotales-oci-distribution` |

- `Cargo.toml` at the root holds the workspace, the shared dependency table, and
  the lints; each crate has its own `Cargo.toml`, `src/`, `tests/`, and `docs/`.
- All five crates are published and share one version. The engine names
  `neotales-docker-buildkit` as an exact requirement (`=X.Y.Z`); a release bumps
  that requirement with the five `version` fields.
- `.github/scripts/*.vts` and `tools/*.vts` are VaelJS scripts, run with the
  pinned `vjs` installed by `.github/actions/setup-vjs`.
- `tools/package-preflight` packages each crate, extracts the tarball, and tests
  the extracted artifact with workspace siblings patched to the extracted copies.

## Toolchain and lints

- Pinned toolchain `1.100.0` in `rust-toolchain.toml`; MSRV `1.100`; edition
  `2024`. Do not float either to stable.
- `unsafe_code = "forbid"` is a workspace lint. Never add an `unsafe` block or
  relax the lint.
- `missing_docs`, `unreachable_pub`, `missing_debug_implementations`, the clippy
  `all`/`pedantic` groups, and `rustdoc` intra-doc lints are on.
- Every cargo command that builds the workspace passes `--locked`, so a
  dependency change arrives as a committed `Cargo.lock` diff.

## VaelJS scripting

- Scripts are VaelJS `.vts`, pinned to `v0.0.0-alpha.15` and run through
  `.github/actions/setup-vjs`. Do not invoke `deno`, `bun`, `uv`, or `python`.
- Use the synchronous module APIs: `readdirSync`, `readTextFileSync`,
  `writeTextFileSync`, `statSync`, `realpathSync`, `mkdirSync`, `rmSync`,
  `mkdtempSync` from `vael:fs`; `runSync`/`execSync` from `vael:exec`;
  `extractSync` from `vael:archive`. Test for a missing path with `statSync`
  inside `try`/`catch` plus `isNotFoundError`.
- Set `process.exitCode` rather than calling `process.exit()`; the runtime prints
  a termination notice for the latter even when the status is correct.

## Verify before submitting

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo test --workspace --all-targets --all-features --locked
cargo test --workspace --doc --all-features --locked
cargo test --workspace --doc --locked
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --all-features --no-deps --locked
cargo deny --locked check
cargo audit --deny yanked
ALLOW_DIRTY=1 vjs tools/package-preflight.vts
```

`cargo audit` reads no config file, so any advisory ignore must be repeated in
`deny.toml` with a reason and a delete condition. There are no ignores today;
never add one to make a red build green.

CI also runs a `features` job that checks each crate's default build plus every
optional feature on its own, because `--all-features` can hide a crate that only
builds because a sibling turned a feature on. BuildKit's default is its `fixture`
adapter, so that crate also gets a `--no-default-features` entry; every other
crate's default list is empty, so its `--no-default-features` build is the same
as its default entry. Locally, the equivalent for one package is:

```sh
cargo clippy -p neotales-docker --all-targets --locked -- -D warnings
cargo clippy -p neotales-docker --all-targets --features buildkit --locked -- -D warnings
cargo clippy -p neotales-docker --all-targets --features context-archive --locked -- -D warnings
cargo clippy -p neotales-docker --all-targets --features ssh --locked -- -D warnings
cargo clippy -p neotales-docker --all-targets --features tls --locked -- -D warnings
cargo test -p neotales-docker --all-targets --no-default-features --locked
```

The optional features are `templates` on bake and compose, `fixture` on
buildkit, and `buildkit`, `context-archive`, `ssh`, and `tls` on the engine.
`oci` has none.

## Branches and releases

- `dev` is the default branch. CI runs on every branch, not only `dev`.
- A release is triggered only by pushing a `v*` tag whose version matches every
  publishable crate. `workflow_dispatch` is a dry run: it checks and packages,
  and never publishes.
- The publish job runs only for a tag push and only after the check, version, and
  tagged-audit jobs pass. Do not republish a version or move a tag once any crate
  of that version has been uploaded. See `RELEASE.md`.
- The first version of a new crate is `0.0.0-alpha.0`, uploaded manually; later
  versions publish from their tag through crates.io trusted publishing with no
  GitHub environment.
