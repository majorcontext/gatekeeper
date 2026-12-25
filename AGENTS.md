# AGENTS.md

Instructions for AI coding agents working in this repository.

## Project Overview

Gatekeeper is a standalone credential-injecting TLS-intercepting proxy. It transparently injects authentication headers (tokens, API keys) into proxied HTTPS requests based on hostname matching. Clients never see raw credentials — they route traffic through the proxy, which handles credential resolution, injection, and TLS interception.

Key capabilities:

- **Credential injection** — Resolve credentials from environment variables, static values, host command output, AWS Secrets Manager, GCP Secret Manager, GCP service account keys or Application Default Credentials, GitHub App keys, or RFC 8693 token exchange, then inject them as HTTP headers for matching hosts
- **Postgres data plane** — Credential-injecting Postgres proxy on a second listener: routes by TLS SNI, authenticates clients with their run token (sent as the Postgres password inside gatekeeper's TLS), and resolves per-branch Neon passwords (or a static password) on the fly so no database secret lives in the sandbox
- **TLS interception** — MITM proxy with per-host certificate generation from a configured CA
- **PROXY protocol** — Per-listener v1/v2 header parsing (`proxy.proxy_protocol`, `postgres.proxy_protocol`) recovers the real client IP behind a TCP-terminating load balancer, fail-open on headerless connections
- **Single-port multiplexing** — When `postgres.port` equals `proxy.port` (same host), gatekeeper serves the HTTP/CONNECT and Postgres planes on one shared listener, classifying each connection by its first bytes; no config flag, the matching ports are the trigger
- **MCP relay** — Forward Model Context Protocol requests with credential injection and SSE streaming
- **Network policy** — Allow/deny traffic by host pattern
- **Host routes** — Send selected requests for a host to another upstream that the operator runs, without the host's credentials
- **LLM policy** — Evaluate Anthropic API responses against Keep policy rules
- **Host gateway** — Route synthetic container hostnames to the actual host IP
- **OpenTelemetry** — Distributed traces, request metrics, and slog-to-OTel logs bridge; configured entirely via standard `OTEL_*` environment variables

## Architecture

```
proxy/              Core TLS-intercepting proxy engine
  doc.go              Package documentation (security model, firewall integration)
  proxy.go            Proxy type, NewProxy, run-context and callback types, log data types
  options.go          Set*/Add* configuration API (credentials, network policy, CA, loggers)
  inject.go           Credential lookup, per-request resolution, bundles, header injection
  companion.go        Credentials that accompany the selected ones (always_inject), removal of a client value for an optional credential
  injection_opt_out.go  Client opt-out from credential injection (";inject=off" proxy username suffix)
  default_user.go     Optional proxy login: the user of a client without a password
  routes.go           Host routes: rule validation, request matching, forwarding to the route upstream
  page_request.go     Requests made by a browser page: no injection, refused on proxy endpoints
  serve.go            ServeHTTP entry point and plain-HTTP request handling
  auth.go             ProxyAuth (Basic Proxy-Authorization parsing), network policy checks, deny responses
  connect.go          CONNECT handling, tunnels, interception context keys
  intercept.go        TLS interception, LLM response policy, intercepted request handling
  gateway.go          Host gateway rewriting, per-request policy lookups, /_aws/ and MCP relay routes
  httppolicy.go       Content-type checks, Keep HTTP policy call, duplicate JSON key detection
  logging.go          Request/policy logging, body capture, header filtering and sanitizing
  timings.go          Request timing: tunnel setup, credentials, upstream connection, first byte
  upstream_observability.go  Upstream 401 code capture and credential-safe filtering
  exchange.go         Model-exchange log: host allowlist, body tees, queue, GenAI event
  exchange_genai.go   Path classification and response summary (id, ending, usage)
  exchange_ws.go      Model-exchange tap for WebSocket calls
  ca.go              CA certificate loading and per-host cert generation (LRU-bounded cache)
  conntrack.go       Hijacked CONNECT/intercepted connection set, closed on shutdown
  branding.go        Client-visible wording of blocked responses and errors (neutral defaults, embedder override)
  hosts.go           Hostname matching (glob patterns, port policies, host-keyed map lookup)
  upgrade.go         Resolver declines, upgrade hints, and the X-Gatekeeper-Upgrade response header
  mcp.go             MCP relay handler (SSE streaming, tool credential injection)
  llmpolicy.go       LLM response policy evaluation via Keep
  relay.go           HTTP relay for non-CONNECT requests
  stream.go          Chunked, per-write-flushed response streaming (SSE and other incremental bodies)
  postgres.go        Postgres data-plane listener (TLS termination, run-token auth, SCRAM upstream, message relay)
  postgres_roles.go  Per-branch role rules for the Postgres plane (validation, check before password lookup)
  proxyproto.go      Shared PROXY protocol v1/v2 listener wrapping (fail-open, malformed-header logging) for both listeners
  demux.go           Single-port HTTP+Postgres demultiplexer: classifies connections by first bytes when proxy.port == postgres.port
  otel.go            OpenTelemetry handler wrapper, metrics instruments, span helpers
  server.go          Proxy server lifecycle (start/stop/listen)

gatekeeper.go       Standalone server wiring (config → proxy + credential sources)
gatekeeper_logging.go  Canonical request log line, policy log, and span enrichment installed on the proxy
gatekeeper_tokenexchange.go  Token-exchange config validation, proxy-auth subject/actor extraction, and conversion to proxy.CredentialResolver
config.go           YAML config parsing (proxy, TLS, credentials, network, log)
config_credential.go  Credential source resolution (maps source config to backends)

credentialsource/   Pluggable credential backends
  source.go           Source interface (CredentialSource, RefreshingSource), shared startup retry window
  env.go             Environment variable source
  static.go          Literal value source
  process.go         Host command (credential_process-style) source
  awssecretsmanager.go  AWS Secrets Manager source
  gcpsecretmanager.go   GCP Secret Manager source
  gcpserviceaccount.go  GCP service account OAuth2 token source
  gcpdefaultcredentials.go  Keyless gcp-service-account mode: Application Default Credentials tokens, optional impersonation, startup retry window
  githubapp.go       GitHub App installation token source
  tokenexchange.go   RFC 8693 token exchange source
  tokenexchange_resolver.go  Per-request token-exchange resolver (subject extraction, bot_subject, header shaping)
  neon.go            Neon endpoint parsing + per-branch Postgres password resolver
  tokenresponse.go   Shared bounded token-response reader (readTokenResponse)
  jwt.go             Shared RS256 JWT signing (signRS256JWT)

cmd/gatekeeper/     CLI entry point (--config flag), logging setup (logging.go), OTel providers (main.go)

examples/           Sample config, CA generation script, and test harness
```

### Key Types

- **`proxy.Proxy`** — The core proxy. Handles HTTP CONNECT, TLS interception, credential injection, network policy, and request logging.
- **`proxy.RunContextData`** — Per-caller credential and policy context. Holds credentials, network policy, MCP servers, host gateway config, and Keep engines for a single caller.
- **`SetContextResolver`** — Takes a `func(token string) (*RunContextData, bool)` that resolves a proxy auth token to per-caller context. Standalone mode uses a single static context; moat's daemon maps each registered run to its own scoped context.
- **`proxy.PostgresServer`** — The client-facing Postgres listener. Terminates client TLS with a CA-minted cert for the SNI host, authenticates the run token sent as the Postgres password, resolves the upstream password, completes SCRAM-SHA-256 upstream, and relays pgproto3 messages in both directions.
- **`proxy.PostgresCredentialResolver`** — Interface resolving an upstream Postgres password for a (host, user, database) tuple at connection time. Implemented by `credentialsource.NeonResolver` (per-branch passwords via the Neon API, cached with TTL) and `staticPostgresResolver` (a fixed password).
- **`gatekeeper.Server`** — Standalone server that loads config, resolves credential sources, and wires up the proxy.

### How Credential Injection Works

1. Client sends `CONNECT host:443` through the proxy (via `HTTP_PROXY` env var)
2. Proxy establishes TLS with the client using a dynamically-generated certificate for that host
3. Proxy reads the plaintext HTTP request from the client
4. `RunContextData.Credentials` is checked — if a credential matches the request host, the configured header (default: `Authorization`) is injected
5. Proxy forwards the request to the real server over a separate TLS connection. A plain-HTTP request that matches a credential is refused with 403 unless the credential sets `allow_insecure`
6. Response streams back to the client

### Host Gateway

The `HostGateway` field in `RunContextData` maps a synthetic hostname (used inside containers) to the host machine's IP. When `HostGatewayIP` resolves to a loopback address, the proxy also matches `localhost`/`127.0.0.1`/`::1` as equivalent — so credentials configured for the gateway hostname also apply to direct loopback connections.

### OpenTelemetry Instrumentation

OTel integration uses a callback-based architecture — no non-test file in `proxy/` other than `otel.go` imports OTel. Instrumentation is layered on externally:

- **`proxy.NewOTelHandler`** wraps the proxy as HTTP middleware, creating root spans and recording request duration/count metrics. Its `statusRecorder` implements `http.Hijacker` so CONNECT requests still work after hijack.
- **Request/policy loggers** (set in `gatekeeper_logging.go`) attach span events and record credential injection/policy denial metrics via exported functions `proxy.RecordCredentialInjection` and `proxy.RecordPolicyDenial`.
- **slog bridge** — `cmd/gatekeeper/logging.go` uses a `multiHandler` to fan out log records to both the configured slog handler and `otelslog.NewHandler`, correlating logs with trace context.
- **Provider setup** — `cmd/gatekeeper/main.go` creates OTLP HTTP exporters for traces, metrics, and logs, registering them as global providers, unless the standard `OTEL_SDK_DISABLED=true` env var is set (case-insensitive), in which case no exporters or providers are created at all. A dedicated OTel error handler (`logOTelError` in `cmd/gatekeeper/main.go`) logs SDK/export failures — e.g. no collector reachable — at DEBUG instead of letting them fall through to the OTel SDK's default handler, which routes through the standard `log` package and, once `slog.SetDefault` rewires it, would otherwise flood the canonical request log at INFO. All configuration is via standard `OTEL_*` env vars (no YAML knobs).

## Development Commands

```bash
# Build
go build ./...

# Run tests (includes race detector)
go test -race ./...

# Run a single test
go test -race -run TestName ./proxy/

# Vet
go vet ./...

# Build the binary
go build -o gatekeeper ./cmd/gatekeeper/
```

## Testing

Always work test-first. Write the test, run it and confirm it fails, then write the implementation and confirm it passes. This holds even for small bug fixes where the fix looks obvious — a test written after the fix can pass without ever having demonstrated the bug. The failing run is the evidence that the test is testing something.

- **Confirm the test fails for the right reason.** Prefer a failure that demonstrates the defect over one that is merely a compile error. If asserting against a not-yet-existing constant would only produce `undefined: X`, pin the expected value in the test instead, so it compiles and fails on behavior. A red state of `cached TTL = 7h56m12s, want <= 1m0s` names the bug; `undefined: maxTokenTTL` does not.
- **If you wrote the fix first, back it out.** `git checkout -- <file>`, write the test, watch it fail, then re-apply.
- **When a clean red is impossible** — adding a new struct field or method makes the compile error unavoidable — mutation-check afterward: neuter the implementation (make the new method a no-op), confirm the test fails, restore. This catches tests that pass vacuously.
- **Regression tests should encode the incident.** Name the real values from the bug report in the test, so the failure output reads like the original symptom.

## Code Style

- Follow standard Go conventions and `go fmt` formatting
- Follow the installed `.agents/skills/go-guide/SKILL.md` for Go layout, API design, concurrency, tests, and comments. Where it differs from this file, this file wins
- Use `go vet` to catch common issues
- No `internal/` packages — this is a library module meant to be imported

## Git Commits

- Use [Conventional Commits](https://www.conventionalcommits.org/) format: `type(scope): description`
  - Types: `feat`, `fix`, `docs`, `style`, `refactor`, `test`, `chore`, `build`, `ci`, `perf`
  - Scope is optional but encouraged (e.g., `feat(proxy): add header injection`)
- Do not include `Co-Authored-By` lines for AI agents in commit messages

## Releases

1. Merge a pull request that adds the `CHANGELOG.md` entry for the version to `main`.
2. Run the **Release** workflow on `main`: `gh workflow run release.yml --ref main -f version=vX.Y.Z`.

The workflow accepts `vMAJOR.MINOR.PATCH` only, creates the tag on the `main` commit it runs from, and publishes the container image. Do not push `v*` tags by hand; a pushed tag does not start a release.

If a release fails after the tag exists, re-run the failed workflow run. A re-run uses the same commit, so it continues with the existing tag. A new run fails once `main` has moved past the tagged commit.

## Architecture Review

Judge every change against the architecture as a whole, not the diff alone. Apply the installed `.agents/skills/architecture-review/SKILL.md`, then `.github/skills/gatekeeper-architecture-review/SKILL.md`.

## Security Considerations

This proxy handles sensitive credentials. When making changes:

- Never log credential values (tokens, keys, secrets) — log host/grant names only
- Credentials must not appear in error messages returned to clients
- The CA private key must stay in memory only — never written to temp files
- Validate that TLS interception cannot be bypassed (e.g., via malformed CONNECT requests)
- Host matching must be exact or use explicit glob patterns — no accidental wildcard leaks
- Auth token comparison must be constant-time to prevent timing attacks

## Relationship to Moat

This module (`go.majorcontext.com/gatekeeper`) was extracted from moat's `internal/proxy/` package. Moat imports gatekeeper as a dependency and provides the daemon layer (per-run registration, token-scoped contexts, Unix socket management API). Gatekeeper has no knowledge of moat — it's a general-purpose credential-injecting proxy.

## Creating Pull Requests

- Use `gh pr create` with default flags only (no `--base`, `--head`, etc.)
- If `gh pr create` fails, report the error to the operator immediately
- Do not attempt to work around failures by adding flags or changing configuration

## Responding to Review Feedback

- **After opening a PR, watch it and converge to zero.** Always read the top-level comments posted by Claude (the repo's reviewer), not just inline threads. Address every comment and observation — verify the claim, fix what's real, reply to what isn't — and repeat after each push until the reviewer posts no new findings. A PR isn't done while an observation stands unanswered.
- **Resolve a review thread once its finding is addressed.** Reply explaining what changed (or why nothing did), then resolve it. A thread left open after the fix has landed reads as unaddressed.
- Resolving requires GraphQL — `gh pr review` cannot do it:

```bash
# List threads and their IDs
gh api graphql -f query='{repository(owner:"majorcontext",name:"gatekeeper"){
  pullRequest(number:NN){reviewThreads(first:20){nodes{id isResolved}}}}}'

# Reply to a thread, then resolve it
gh api graphql -f query='mutation($tid:ID!,$body:String!){
  addPullRequestReviewThreadReply(input:{pullRequestReviewThreadId:$tid,body:$body}){comment{url}}}' \
  -f tid=THREAD_ID -f body='...'
gh api graphql -f query='mutation($tid:ID!){
  resolveReviewThread(input:{threadId:$tid}){thread{isResolved}}}' -f tid=THREAD_ID
```

- Verify a reviewer's claim before acting on it, and say so if the suggested fix is wrong. A reviewer can correctly identify a bug while proposing a remedy that does not fix it.
- Do not silently expand a PR's scope to fix pre-existing bugs a review surfaces. Note them, and ask whether to fold them in or track separately.
