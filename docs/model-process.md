# Standalone process and transparent model forwarding

This development package remains private and separately installed for the
coordinated 1.0 release. It is not a Nexus/Gateway/Lens dependency. Nothing is
started by installation or discovery, and no service definition is installed.
Only an explicit operator invocation starts it:

```sh
nexus-proxy --config /absolute/owner-private/proxy.json
```

The closed configuration has exactly `pluginInterface: 1`, `grantId`,
`manifestDigest`, `manifestPath`, `controlKeyPath`, `stateDirectory`, and
`upstreams`. The digest is SHA-256 of the manifest file's exact original bytes,
not a reserialized object. The manifest is the unchanged shared v1 schema.
Control and model endpoints must be distinct fixed IPv4-loopback HTTP ports.
Unix control hosting refuses until its transport is qualified. There is no
ephemeral-port fallback, global environment discovery or automatic direct route.

Config, manifest and the raw 32-byte control-key file must be canonical absolute,
regular single-link owner-private POSIX files in owner-private directories.
Reads are bounded, no-follow, and check descriptor/path identity before and
after. SQLite independently checks its canonical private state directory and
files. Same-UID compromise secrecy and Windows ACL qualification are not claimed.
The key never appears in a public configuration snapshot, argv, startup output
or errors. Configuration is an immutable single-use snapshot.

`upstreams` has exactly the manifest's supported protocol keys. Each contains
only a canonical HTTPS `origin` without credentials/path/query and a fixed
canonical `basePath` (empty or slash-separated ASCII segments). Operator
configuration chooses the actual provider; request headers and model payloads
cannot select another host or protocol. This is not Harness Auth: the harness's
own authentication header values pass through to that configured provider, with
no account selection, login-file access, refresh, storage or substitution.

The process reserves both fixed listeners before opening the durable owner
claim, preventing a duplicate start on the same ports from fencing the live
instance. Readiness is false until both listeners and state are ready. A failed
second bind closes only this startup's sockets/listener, leaving the foreign
listener untouched. Each successful start has a new instance ID; routes remain
unknown until authenticated exact launch/rebind. On SIGINT/SIGTERM it first
disables readiness, closes state, cancels exact pending/upstream work, destroys
owned sockets, drains and closes both listeners. Output is one readiness record
with version/instance/status; errors expose only a typed refusal.

## Model data plane

Only these POST routes are supported:

- `/a/<64-lowercase-hex-token>/claude/v1/messages` → configured Claude basePath + `/v1/messages`.
- `/a/<token>/codex/v1/responses` → configured Codex basePath + `/responses`.

Raw query bytes are preserved. Other methods/paths, unknown tokens, absent
upstreams and unsupported protocols refuse. There is no proxy URL/target header,
arbitrary resource endpoint, WebSocket adapter or provider-discovery endpoint.
Native routing/auth/version canaries remain a separate Core/harness gate.

Before creating any pending request, timer or first witness, state admission
requires the fixed endpoint's expected harness and compares it to the token's
current durable binding. A wrong endpoint cannot consume route evidence or
quarantine the legitimate route. No caller-provided identity header is authority.
The bounded raw request body is hashed for the existing first-request witness.
No upstream request is constructed before its exact permit is available.
Immediately before construction, single-use claim rechecks current binding,
epoch, native proof, ownership, lease and cancellation; its harness must match
the route. No await separates claim/check/construction. This is an admission
boundary, not a claim to recall a request already sent or re-prove native
ownership after a delayed TLS handshake.

Provider JSON, unknown fields, tools, signatures, compressed bodies, error bodies,
SSE bytes/order/final events are neither parsed nor rewritten. Streaming response
backpressure is handled by Node pipelines without whole-response buffering.
Auth/vendor header values are retained; Host/framing are rebuilt. Hop-by-hop
and connection-nominated headers, local `x-nexus-*` headers and local-origin/
referer/forwarding headers are stripped. Conflicting framing, repeated sensitive
headers and malformed headers refuse. TLS uses normal certificate verification.
There is no retry, redirect following, auth substitution or uncertain replay.
A redirect response is refused without exposing its Location/body. Client
cancellation, control retirement/epoch invalidation, close and deadlines cancel
the exact upstream request. Once partial response bytes have escaped, failures
destroy the stream rather than invent a successful completion.

Defaults bound each listener to 64 simultaneous sockets including idle peers;
first headers must arrive within 10 seconds for control / 15 seconds for model.
The socket count remains charged through active SSE; the header deadline ends
when headers arrive. Separate active model request limit is 64; request bodies
are at most 16 MiB each, streamed responses at most 128 MiB, and whole model
operations at most 300 seconds. These are explicit deployment limits, not an
unlimited stream claim. Close destroys pre-header sockets before waiting for
handler work. The library's HTTP-upstream option exists only for explicit
hermetic 127.0.0.1 fixtures; production configuration cannot enable it.

No raw prompt/completion/auth/header/capability logging, PACT writes, edit hooks,
turn classification, injection, provider credentials utility, native activation
or package publication is included. Transparent synthetic fixtures establish
component behavior only; they do not establish actual native inference routing.
