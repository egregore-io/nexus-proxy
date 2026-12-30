# Nexus Proxy

A separately installed model-traffic proxy plugin for Nexus. This repository is
local development for the coordinated 1.0 release; it is not bundled with Nexus,
Gateway or Lens.

The current source contains the version 1 schemas, authentication codec,
private SQLite control state, HTTP/SSE forwarding factories and an explicit
standalone process entry. It does not activate a native harness or implement
text edits. Harness Auth, Nexus Secrets and recording/rewind are separate
components. Node 24 is required for the built-in SQLite service.

`schemas/control` is the shared contract source. The runtime validator and later SDK
consume those schemas; they must not maintain independent schema forks. See
[the control wire contract](docs/control-protocol.md) for signing and transport rules.

Development checks use Node's built-in test runner. This package has no runtime
dependencies and is not publishable in this development state.
The standalone HTTPS integration fixtures additionally use `/usr/bin/openssl`
to generate disposable local certificates. They trust only their fixture CA in
the child process; no provider account or external network is involved.

The service needs a real data-plane readiness callback; its default is unready.
The standalone process binds only the two fixed loopback listeners from its
granted manifest, then enables readiness; neither installation nor Core starts it.
See [the standalone process contract](docs/model-process.md).
Filesystem ownership checks currently qualify private POSIX directories only.
The bounded operation and binding ledgers refuse capacity exhaustion rather than
forget spent IDs or retired tokens. See [service boundaries](docs/control-service.md).

## Build and test

Requires Node.js 24+ (for the built-in SQLite module and test runner) and Rust 1.93+ (for the native proxy binary).

### Linux

```sh
# Node tests (no npm install required)
npm test

# Rust lint, tests, and release build
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo build --release --locked
npm run stage:native
```

The release binary is written to `target/release/nexus-proxy` and staged to
`bin/nexus-proxy` alongside the retained `bin/nexus-proxy.mjs` rollback entry
before running `npm pack`. Pass `--out-manifest <path>` to render
`nexus-plugin.json` with platform-correct `binary` and SHA-256 `files` digests.
HTTPS integration fixtures additionally use `/usr/bin/openssl` when present.

### Windows (PowerShell)

```powershell
# Node tests (no npm install required)
npm test

# Rust lint, tests, and release build
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo build --release --locked
npm run stage:native
```

The release executable is written to `target\release\nexus-proxy.exe` and staged
to `bin\nexus-proxy.exe` alongside the retained `bin\nexus-proxy.mjs` rollback
entry before running `npm pack`.

## License

Apache License 2.0 — see [LICENSE](LICENSE).
