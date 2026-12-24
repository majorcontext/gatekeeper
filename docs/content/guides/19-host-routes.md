---
title: "Host Routes"
description: "Send selected requests for a host to an upstream that you run, and what that upstream receives."
keywords: ["gatekeeper", "routes", "relay", "inspection", "upstream"]
---

# Host routes

A host route sends some requests for a host to another upstream that you run. Use it when a relay must inspect a request and decide on it, while other requests go to the original host. The client asks for the original host and does not change.

## Prerequisites

- TLS interception with a CA ([CA Setup](./01-ca-setup.md))
- An HTTP service that receives the routed requests

## Configure the routes

```yaml
routes:
  - host: api.example.com
    except_methods: [GET, HEAD]
    upstream: https://relay.example.com/some/prefix
    forward_proxy_auth: true
  - host: api.example.com
    paths: ["/graphql"]
    upstream: https://relay.example.com/some/prefix
    forward_proxy_auth: true
```

`POST https://api.example.com/items?x=1` goes to `https://relay.example.com/some/prefix/items?x=1`. `GET https://api.example.com/items` goes to `api.example.com` with the usual credential injection. See [routes](../reference/02-config-file.md#routes) for each field.

### Use one config with and without the upstream

Set `upstream_env` in place of `upstream` to read the URL from an environment variable at startup:

```yaml
routes:
  - host: api.example.com
    except_methods: [GET, HEAD]
    upstream_env: RELAY_URL
```

When `RELAY_URL` is unset or empty, the route is off: gatekeeper logs `route is off: upstream_env is empty` with the host and the variable, and every request goes to the original host. Check for this line in a deployment that must have the relay. When the variable is set, its value follows the same rules as `upstream`, and an invalid value stops startup.

## How requests match

A route names the methods that stay with the original host, not the methods that it takes. An unknown method, or a method in another letter case such as `get`, is therefore routed. An `X-HTTP-Method-Override`, `X-HTTP-Method`, or `X-Method-Override` header removes the exemption that `except_methods` gives, because some servers run such a request as another method. The header does not select a route by itself: a route with `paths` still needs a matching path.

Paths match as prefixes, after percent-decoding and without letter case. `/GraphQL`, `/graphql/`, and `/%67raphql` all match `/graphql`. Servers can disagree about some other paths. Gatekeeper answers these with `403` and `X-Gatekeeper-Blocked: route`:

- A path with a `.` or `..` segment, also when it is encoded, uses a backslash, or has a `;` parameter
- A path whose first segments are empty, or contain an encoded slash, a backslash, a second level of encoding, a `;`, or a character that is not printable ASCII. Gatekeeper checks as many segments as the longest `paths` entry of the host has

The second check does not run on a request that matches by method alone. A later segment can hold an encoded slash, so `GET /items/a%2Fb` still goes to the original host.

A route applies to HTTP/1.1 and HTTP/2 requests in a CONNECT tunnel, to plain proxy requests with an absolute URL, and to WebSocket and other upgrade requests. It applies on every port of the host.

## What the upstream receives

- The original method, path, query, body, and headers
- `X-Forwarded-Host` with the original host, and its port when it is not the default port
- `X-Forwarded-Proto` with the original scheme
- `Authorization` with the client's proxy username and password, when `forward_proxy_auth` is `true`

Gatekeeper removes the client's own `Authorization`, `Proxy-Authorization`, `Forwarded`, `X-Forwarded-For`, `X-Forwarded-Host`, and `X-Forwarded-Proto` headers, hop-by-hop headers, the subject headers of token-exchange credentials for the host, and headers listed in `log.capture_request_headers`. It runs no credential resolver, injects no credential of the original host, and applies no `add_headers` or `remove_headers`. Every other client header passes through, including `Cookie` and API key headers such as `X-Api-Key`.

The upstream must authenticate each request itself. Gatekeeper checks the proxy password only when `proxy.auth_token` is set, and it never checks the username. A client that authenticates with a Bearer proxy token, or without proxy credentials, reaches the upstream without `Authorization`.

Gatekeeper verifies the certificate of an `https://` upstream. An `http://` upstream receives the proxy password in clear text, so use it only on a trusted network path, such as an in-cluster service.

## Failures

When the upstream cannot be reached, gatekeeper answers `502` and names the route. It never sends the request to the original host instead. Redirects from the upstream go to the client unchanged.

## Limits

- **Injection opt-out:** a client that ends its proxy username with `;inject=off` uses its own credential, so its requests skip routes and go to the original host. Leave [`proxy.allow_injection_opt_out`](../reference/02-config-file.md#proxyallow_injection_opt_out) `false` when the upstream must see every request.
- **Browser pages:** a request [from a browser page](../concepts/02-credential-injection.md#requests-from-browser-pages) never goes to the upstream of a route. With `proxy.allow_injection_opt_out: true` it goes to the original host without a credential. Otherwise, or when a credential of the host has `allow_same_origin_pages` and the page is of the same origin, gatekeeper answers `403` with `X-Gatekeeper-Blocked: route`.
- **Relay and MCP endpoints:** a `/relay/` or `/mcp/` request whose target is a routed request answers `403`.
- **Other names:** a route matches the host name only. A client that has its own credential can still reach the same server under another name or by IP address. Use a strict [network policy](../concepts/04-network-policy.md) to prevent this.
- **Network policy:** the original host must be allowed. The policy does not apply to the upstream, because you chose it. Private, loopback, and link-local upstream addresses are allowed on purpose, so a relay can run in the same cluster or on the same machine.

Request logs keep the original host and add `route_upstream` with the host of the upstream.

## Next steps

- [Config File](../reference/02-config-file.md#routes) — the `routes` fields
- [Observability](../concepts/06-observability.md) — request log fields
