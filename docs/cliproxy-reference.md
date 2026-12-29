# Provider routing reference

Compared with [CLIProxyAPI main](https://github.com/router-for-me/CLIProxyAPI/tree/4bcc50d0f164888104a1b64a79bb95dd3a459965) at 4bcc50d0f164888104a1b64a79bb95dd3a459965.
The original Nexus Codex (30bca48) and agy (467e357) implementations describe
CLIProxyAPI as a reference. Neither records an upstream SHA. The comparison
window starts 2026-12-13, their implementation date. Future reviews can diff
this pin against main in the reference checkout.

- Claude uses POST /v1/messages. Preserve native model IDs, query, Anthropic-Version
  and client beta flags. Union required OAuth beta tokens. The accounts provider
  selects Bearer or x-api-key. See internal/api/server_routes.go and
  internal/runtime/executor/claude_executor_request.go. Upstream 1fb379b7
  updates client defaults, 57bf1812 adds optional gzip and ce9abb59 adjusts
  chat translation. Native requests already carry the client headers and body.
- Codex uses /v1/responses for API keys or /backend-api/codex/responses for
  ChatGPT. Honor the selected account's full base path once. Preserve native
  model and effort. Upstream fa312c2b, 7b9234a4 and 39c5cfce concern custom
  user agents, catalog effort and opt-in WebSocket translation respectively.
- agy uses Google OAuth Bearer and JSON POST /v1internal:loadCodeAssist,
  :generateContent and :streamGenerateContent. Preserve native User-Agent,
  X-Goog-Api-Client, optional X-Goog-User-Project and project/model envelope.
  See internal/auth/antigravity/auth.go and antigravity_executor_request.go.
  Upstream 99df9c6d maps bare Gemini families by thinkingLevel during translation.
  Native CloudCode requests already carry the resolved model. 6544ed86 changes
  refresh internals, which are owned by the credential provider here.

Nexus checks local route ownership and session binding before forwarding.
Installation grants belong to the control plane. Node access rules belong to
node transport. Neither determines the provider request outcome. Explicit
session route disablement, provider credentials and destination validation
continue to apply.

# Rate-limit wait, backoff, and per-account pacing reference

Compared with [CLIProxyAPI main](https://github.com/router-for-me/CLIProxyAPI/tree/bdfbde680ea9ab11d8d8565cf4dc451234caea05) at `bdfbde680ea9ab11d8d8565cf4dc451234caea05`.

`src/rate-limit.mjs` mirrors CLIProxyAPI's upstream rate-limit, cooldown, retry,
and concurrency mechanics directly rather than inventing custom formulas:

- **Retry & cooldown constants** (`config.example.yaml:274,285`, `sdk/cliproxy/auth/conductor_refresh.go:73-76`):
  - `DEFAULT_REQUEST_RETRY = 3` (`request-retry: 3`)
  - `DEFAULT_MAX_RETRY_INTERVAL_MS = 30_000` (`max-retry-interval: 30`)
  - `QUOTA_BACKOFF_BASE_MS = 1_000` (`quotaBackoffBase = time.Second`)
  - `QUOTA_BACKOFF_MAX_MS = 30 * 60 * 1_000` (`quotaBackoffMax = 30 * time.Minute`)
- **Burst-safe exponential cooldown** (`sdk/cliproxy/auth/conductor_cooldown.go:6098-6128`, `quotaCooldownAfterFailure` + `nextQuotaCooldown`):
  - Exponential ladder `1s, 2s, 4s, 8s, ...` capped at `30m`; concurrent failures landing inside an already-open cooldown window reuse that window instead of escalating `backoffLevel`; any `2xx` resets `backoffLevel` to `0`.
- **Cooldown wait jitter** (`sdk/cliproxy/auth/conductor_selection.go:2289-2320`, `cooldownWaitJitterCap = 2s`, `jitteredCooldownWait`):
  - Adds random jitter in `[0, min(wait/4, 2s, remainingBudget - wait))` so waiting agents sharing one account do not wake in lockstep, without ever exceeding the request's wait budget.
- **Provider-specific `Retry-After` / reset parsing**:
  - **Google / Antigravity CloudCode** (`internal/runtime/executor/helps/antigravity_rpc_error.go`, `json_retry_helpers.go`): unwraps JSON array envelopes, reads `google.rpc.RetryInfo.retryDelay`, `ErrorInfo.metadata.quotaResetDelay`, `LocalizedMessage` / `error.message` durations, and `Retry-After`; respects `AntigravityRetryDelayCeiling = 240s`; skips inline retry on hard billing/daily/TOS terminal denials; applies Hub 2.36.0 TPU micro-retry backoff (`100ms, 200ms, 400ms`, max 3) on transient TPU markers.
  - **Anthropic / Claude** (`internal/runtime/executor/helps/claude_ratelimit.go`, `ParseClaudeRateLimitResetForError`, `ClaudeHeadersIndicateUnifiedRateLimitRejection`): honors `Retry-After` directly on explicit per-minute `rate_limit_error` and `529` overload; checks rejected `5h`/`7d`/`unified` reset headers while ignoring overage-only billing boundaries.
  - **Codex / OpenAI** (`internal/runtime/executor/codex_executor_terminal.go:634-669`, `openai_compat_executor.go:1557-1600`): parses `usage_limit_reached` `resets_at` / `resets_in_seconds`, `Retry-After`, `x-ratelimit-reset-requests`/`tokens`, and `60s` TPM fallback.
- **Pass-through by default (opt-in limiter)**:
  - By default the model proxy is a zero-limit pass-through stream: no request body size cap, no response body size cap, no concurrent request cap, no socket cap, no start spacing, no shared cooldown, and no proxy-originated retries. Provider status codes, `Retry-After` headers, and streaming bodies pass through byte-for-byte unchanged while passive observation emits usage, quota, and error status events for the UI (dropping observation cleanly on large bodies without ever interrupting forwarding).
  - The only request alteration allowed is credential replacement (and Cloud Code `projectId` / single reactive 401 token refresh) for an agent with an attached account. An attached account that cannot be opened or verified fails closed and never falls back to another account or the host login. Unattached agents pass through byte-for-byte even if daemon permit evaluation is unavailable.
  - The concurrency/cooldown/retry limiter in `src/rate-limit.mjs` is **OFF by default** and can be opted into explicitly via either:
    1. Proxy process config (`supervisor-config.json` optional `rateLimit` object): `{ "rateLimit": { "enabled": true, "maxConcurrencyPerAccount": 6, "maxConcurrencyByProvider": { "anthropic": 6, "openai": 6, "google": 4 } } }`.
    2. Environment override (takes precedence over config file): `NEXUS_PROXY_RATE_LIMIT_ENABLED=1`, plus optional `NEXUS_PROXY_MAX_CONCURRENCY` (global cap) and `NEXUS_PROXY_MAX_CONCURRENCY_ANTHROPIC`, `NEXUS_PROXY_MAX_CONCURRENCY_OPENAI`, `NEXUS_PROXY_MAX_CONCURRENCY_GOOGLE` (per-provider caps).
    - When enabled, invalid, non-integer, negative, or zero concurrency values fall back to the built-in default (`anthropic: 6`, `openai: 6`, `google: 4`, never to unlimited), and successful concurrency-slot waits are summarized per `(account, provider)` in `proxy.slot.wait_summary` logs (`wait_count`, `total_wait_ms`, `max_wait_ms`, `window_ms`) and `slot_wait_ms` on `proxy.model.request`.
- **Error pass-through & observability**:
  - Wait-budget exhaustion passes through the provider's exact status, `Retry-After`, and body (never converting rate limits or internal timeouts into synthetic `503`s; internal timeouts without a provider error return `504`).
  - Emits `rate_limit_wait` (`"rate limited, waiting Ns"`) on the `delivery` lane for Lens and logs `account`, `provider`, `retry_count`, `wait_ms`, and `trace_id` per request.
