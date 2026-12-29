# Control v1 wire contract

This slice defines authentication and closed DTOs. It does not grant a plugin,
implement a listener, authorize a native runtime or enable an edit. `schemas/control`
is the shared JSON Schema 2020-12 source; later SDK consumers pin its digest.

## HTTP representation

Every operation uses `POST /nexus/v1/<operation>` on the granted control endpoint.
There are no query strings, alternate paths or redirects. The exact operation
names are closed in the schema. A transport must reject multiple
`x-nexus-control-proof` header occurrences, rather than concatenate/select one.

`x-nexus-control-proof` is canonical base64url without padding of UTF-8 proof
JSON, at most 8,192 decoded bytes. The body is the original payload JSON, at most
65,536 bytes. Proof fields do not appear in the body. UTF-8 must be valid; duplicate
decoded object keys, unknown properties/versions, non-JSON values and numbers
outside safe integer range refuse. Numeric lexemes are decimal integers, without
fractions, exponents or negative zero. No body reserialization precedes hashing.

Proof timestamps are integer Unix milliseconds, at most `2^53-1`. Envelopes live
at most 30 seconds, allow at most 5 seconds of future clock skew, and expire at
`now >= expiresAtMs`. These are envelope limits, distinct from the 60-second route
lease and 15-second renewal. Both sides enforce freshness and replay checks.

New grant, request, nonce, instance, binding, witness and boundary IDs are 16
random bytes encoded as 32 lowercase hex characters. Route tokens are 32 random
bytes encoded as 64 lowercase hex characters. The control key is exactly 32
random bytes. Digests/MACs are SHA-256 encoded as 64 lowercase hex characters.
Existing registered agent/session/runtime identifiers and the public plugin
label retain their separate bounded identifier formats; they are not minted
control IDs. Fixture keys/tokens are public test constants, never usable config.

## Exact MAC input

For each field below, append **u32 big-endian UTF-8 byte length**, then its bytes,
in the listed order. There are no delimiters, terminators or implicit padding.
Integers use canonical unsigned decimal ASCII, not binary integers. Null in the
three nullable proof positions uses the empty string; an actual empty string is
invalid for those non-null schema alternatives.

1. Domain: `nexus-proxy/control/v1/core-to-plugin` for a request, or
   `nexus-proxy/control/v1/plugin-to-core` for a reply.
2. `pluginInterface` (`1`).
3. `grantId`.
4. `manifestDigest`.
5. `requestId`.
6. `issuedAtMs`.
7. `expiresAtMs`.
8. `nonce`.
9. `instanceId`, or empty for the initial health request only.
10. `coreEpoch`.
11. `operation`.
12. Original HTTP method (`POST`).
13. Original exact HTTP path (`/nexus/v1/` plus operation).
14. Actual response status as decimal ASCII, or empty for a request.
15. `requestDigest`, or empty for a request.
16. SHA-256 of the **original body bytes**, as lowercase hex ASCII.

`mac = HMAC-SHA256(controlKey, concatenatedFields)`. Compare decoded 32-byte MACs
in constant time. `requestDigest` in a reply is SHA-256 of the original request's
concatenated signing bytes, **not** its parsed/reserialized JSON, MAC or header.
A reply binds the same request ID and operation, the expected request digest,
current grant/manifest/epoch/instance and the actual HTTP status. A status/body
mismatch, redirects, wrong direction or different pending request refuses.

The initial authenticated health reply discovers a new plugin instance. Only
that health exchange allows an unknown expected instance. The new ID is not
authority to revive a retired route or accept an older epoch.

On the plugin side, supply the plugin's **own current** instance ID in trusted
context and set `allowHealthDiscovery: true`. Only an authenticated core-to-plugin
`health` request may then carry either null or that exact current ID; a foreign
ID refuses. Do not select expected context by copying the incoming instance ID.
Core-side health reply discovery remains bound to the exact pending request.

## Admission and replay

Decode/bound proof, compute MAC over the unchanged body, verify trusted context
and freshness, then validate the payload and reserve the nonce. Invalid MACs or
payloads must not consume replay capacity. A live nonce cannot be evicted to
admit another request. Expired entries can be removed; clock rollback refuses
instead of reopening already-retired replay entries. Replay state here is
process-instance memory. Durable epoch/retirement/ownership state is a separate
required Core/plugin service, not supplied by this codec.

A backward clock step is an operator-visible control failure: renewals refuse
until the wall clock reaches the replay watermark; routes subsequently expire
if they cannot renew. It must not be presented as a healthy silent stall.

An identical operation retry can use a fresh authenticated nonce and the same
stable operation request ID/payload. Operation-level idempotent acknowledgements
belong to the later control service. The codec neither calls callbacks nor
replays a model request. A repeated wire nonce refuses even if its bytes match.

Callers must derive expected context from the exact grant, pending request and
current ownership, never copy the received proof into `expected`. The HTTP
service must verify loaded-safe owner-private socket/config files and persist
its monotonic epoch before accepting state-changing work. No such service is
implemented by this first slice.

## Payload scope

`launch` reserves a pre-spawn binding with `nativeInstanceDigest: null`. A launch
acknowledgement is not native proof or upstream admission. Later activation must
persist the exact native-instance proof before dispatch. `renew`/`rebind` carry
its digest, not a PID-only assertion. Their schemas cannot themselves prove the
digest's origin. `rebind` requires Core to prove the same physical instance;
expiry suspension and terminal retirement remain distinct.

Before accepting a launch acknowledgement, Core must compare its binding ID and
descriptor to the exact pending launch: protocol and routeSuffix must equal the
values sent for that binding's harness. A signed, schema-valid Claude descriptor
cannot acknowledge a Codex launch. The later service needs that cross-request
negative control; DTO validation/authentication alone does not enforce it.

`witness.next`/`witness.ack` carry only bounded first-request evidence. The later
service must report and acknowledge it before first forwarding. A route witness
is not main-turn correlation. `turn.boundary` carries native facts, not edit
text, prompt bodies, provider credentials, user approval or a delivery receipt.
No injection/response-edit consumer is present.

`fixtures/control-vectors.json` provides public cross-language byte vectors, including
individual field hex, exact signed bytes, request digest and MAC, plus explicit
refusal cases. The Node tests validate them; Core should run the same vectors
independently before integration.
