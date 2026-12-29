# Control service boundaries

These control components remain library factories, not an installed service.
The separate explicit process entry and transparent model forwarding are
described in [model-process.md](model-process.md); there is no edit consumer.
`createControlServer` returns an **unbound** Node HTTP server. Its tests bind
only disposable loopback fixtures. The process verifies owner-private granted
listener/configuration and provides the separately admitted data plane.

## Authority and storage

`openControlStore` requires an existing canonical, UID-owned private POSIX
directory. Database and SQLite sidecars must be regular single-link private
files; symlink, ownership, inode and permission changes refuse. There is no
same-UID compromise secrecy claim or unqualified Windows ACL fallback.

SQLite uses FULL/WAL and synchronous transactions. Every open installs a fresh
private owner claim, fencing older handles even if an instance ID was reused.
The highest authenticated Core epoch is committed before business operations;
a later business refusal cannot reopen a lower epoch. Callbacks run once and
cannot await, retry, or perform provider I/O. The service checks the same owner
and epoch again inside the actual transaction.

Persistent records contain stable binding metadata, hashes of route tokens,
native-instance digests, ownership revisions, the acknowledged witness ID and
terminal retirement. They contain no raw route/control key, model body or
native login. Native identity, stable binding and token identity cannot change;
retirement and acknowledged witnesses cannot be cleared. Stored hashes do not
prove native ownership: authenticated Core must establish that separately.

The binding ledger defaults to 1,024 records including permanent tombstones.
The per-process HTTP operation ledger defaults to 1,024 total IDs (configurable
up to 65,536). It retains completed acknowledgements/spent IDs and refuses when
full. This is an explicit capacity limit, not unlimited long-running operation.
The HTTP ledger resets only with a new plugin instance; binding tombstones do
not. Neither table evicts an authority fence to admit more work. Deployment
capacity/lifecycle remains an integration qualification requirement.

## Leases and first forwarding

Launch is a pre-spawn reservation. Model admission refuses until Core renews
with the exact native-instance proof. Leases use a monotonic deadline of at
most 60 seconds; up to five seconds of Core clock skew can be clamped, not used
to extend the lease. Expiry suspends new dispatch. Recovery uses exact-token,
same-native-instance rebind with the original stored epoch, witness and current
ownership revision. A new Core epoch requires a new ownership revision.

`verifyCoreControl` authenticates a candidate against a trusted persisted
minimum epoch. It cannot itself advance epoch authority. The control service
must durably fence that candidate before effects or positive acknowledgements;
it never derives trusted grant/manifest/instance context from the request.

Admission requires the fixed endpoint's expected harness and checks it against
the current durable binding before any pending admission, witness or timer.
The first compatible model request creates bounded witness metadata. No dispatch
permit is released until authenticated Core acknowledges that exact witness.
An unacknowledged witness times out within 15 seconds, fails that attempt and
quarantines new admission without terminally retiring the surviving runtime.
Exact authenticated same-native-instance rebind can recover the same URL/token,
including after plugin/store reopen. Reopen itself restores no in-memory route:
new work remains refused until that explicit proof. The failed request is not
kept for replay; a new request needs a new witness and current matching ACK.
An old timed-out ACK cannot acknowledge the replacement request. Cancelling the
last unforwarded request clears that pending witness instead: ordinary turn cancellation does not retire
the runtime, and its next turn gets a fresh witness. Already witnessed native
instances retain their witness through rebind.
This is route observation, not native turn/message-delivery proof. No side-call
classification or text editing is implemented.

A dispatch permit is single-use and rechecks current ownership, epoch, native
identity, lease and cancellation at `claim()`. Future data-plane code must claim
immediately before dispatch, recheck across its own asynchronous preparation,
connect the permit signal to the exact upstream request, and release only after
that request settles. No permit promises recall of an admitted effect or safe
replay of an uncertain stream. This slice performs no upstream call.

## Transport and integration

The factory limits parser headers to 16 KiB, accepts only exact loopback control
paths, and rejects duplicate proof/framing headers, transfer coding, Expect,
upgrade, query paths, short/oversized bodies and connection reuse. Request
deadlines, active request counts, proof/body sizes and operation slots are bounded.
Node frames bytes after a valid Content-Length as another message, not as part
of that body; this source does not claim otherwise. The factory rejects another
operation on the connection and closes parser errors. No model URL is accepted
from an arbitrary request header.

MAC/context/freshness/schema checks precede operation execution. Identical live
operation retries with fresh nonces share the original work/acknowledgement;
changed payload under that ID refuses. A disconnected final waiter cancels the
operation. The state implementation must honor that signal before effects.
Replies bind the original request digest, current instance, epoch and actual
status. Every positive reply, including a cached acknowledgement, revalidates
the current binding, revision, native identity, lease and readiness. A launch
reservation cannot be redelivered as a pending launch once native activation
has already consumed it. Stale successes cannot be redelivered under another
epoch or after same-epoch retirement.

Core still must compare launch reply binding, protocol, route suffix and echoed
lease facts to its exact pending request, independently verify the public Rust
vectors, qualify physical runtime adoption and native routing, and supply the
effective-route/canary gate. No successful native routing, activation, injection,
response rewriting or provider-auth behavior follows from these library tests.
