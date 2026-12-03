---
title: "TLS Interception"
description: "How Gatekeeper terminates TLS connections, generates per-host certificates, and enables credential injection into HTTPS requests."
keywords: ["gatekeeper", "TLS interception", "MITM proxy", "certificate generation"]
---

# TLS interception

Gatekeeper is a TLS-intercepting proxy. It terminates the client's TLS connection, reads the plaintext HTTP request, injects credentials, and forwards the request to the real server over a separate TLS connection. This is a man-in-the-middle architecture — the client must trust gatekeeper's CA certificate.

This page explains why TLS interception is necessary and how the certificate chain works.

## Why MITM is necessary

HTTP proxies see CONNECT tunnels as opaque byte streams. Without interception, the proxy knows the destination host but cannot read or modify the encrypted HTTP request inside the tunnel. Credential injection requires access to the plaintext request headers — so gatekeeper must terminate the client's TLS, read the request, inject headers, and re-encrypt for the upstream server.

## The CONNECT flow

When a client sends an HTTPS request through gatekeeper, the flow has five stages:

1. **CONNECT request.** The client sends `CONNECT api.github.com:443 HTTP/1.1` to the proxy.
2. **Network policy check.** Gatekeeper evaluates the target host against allow/deny rules. If denied, a `407` response is returned immediately.
3. **Tunnel establishment.** Gatekeeper responds with `HTTP/1.1 200 Connection Established` and hijacks the raw TCP connection.
4. **TLS handshake with the client.** Gatekeeper generates a certificate for `api.github.com` signed by its CA, then performs a TLS handshake as the server. The client validates the certificate against the CA it trusts.
5. **Request interception.** Gatekeeper reads the plaintext HTTP request, injects credential headers, opens a separate TLS connection to the real `api.github.com`, and forwards the request. A request whose `Host` header (or absolute-form URL host) is not the CONNECT target is refused with `421`, `X-Gatekeeper-Blocked: host-mismatch`, before any credential is resolved or any upstream is dialed. The names compare without regard to case, after the host mapping described under [Host matching](./02-credential-injection.md#host-matching); a `Host` header without a port, or with the CONNECT port, matches.

```text
Client                    Gatekeeper                   api.github.com
  |--- CONNECT :443 ------->|                               |
  |<-- 200 Connected --------|                               |
  |--- TLS handshake ------->| (CA-signed cert)              |
  |--- GET /repos (plain) -->|                               |
  |                          |-- inject Authorization ------>|
  |                          |--- TLS handshake ------------>|
  |                          |--- GET /repos (encrypted) --->|
  |                          |<-- 200 OK --------------------|
  |<-- 200 OK ---------------|                               |
```

## Two separate TLS connections

The proxy maintains two independent TLS sessions per intercepted request:

| Connection | Endpoint | Certificate |
|---|---|---|
| Client-side | Client to gatekeeper | Dynamically generated, signed by gatekeeper's CA |
| Server-side | Gatekeeper to origin | Origin server's real certificate, verified against system roots |

These connections use independent keys and cipher suites. The client never sees the origin server's certificate — it only sees gatekeeper's generated certificate.

## Per-host certificate generation

When gatekeeper intercepts a CONNECT tunnel for a host, `CA.GenerateCert` creates a certificate on the fly:

- The certificate's `CommonName` and Subject Alternative Name (SAN) match the target host.
- IP addresses are added as IP SANs; hostnames as DNS SANs.
- Each certificate is signed by gatekeeper's CA private key.
- Generated certificates are cached in memory by hostname to avoid repeated key generation.
- Leaf certificates are valid for one year. The CA certificate is valid for ten years.

The CA supports RSA, EC, and Ed25519 private keys via PKCS1, PKCS8, and SEC 1 formats.

### ML-DSA certificates

When an ML-DSA-65 CA is also configured (`tls.mldsa_ca_cert`, `tls.mldsa_ca_key`), gatekeeper chooses the leaf for each handshake. A client that negotiates TLS 1.3 and lists ML-DSA-65 in `signature_algorithms` gets an ML-DSA-65 leaf signed by the ML-DSA CA. All other clients get the ECDSA P-384 leaf from the main CA. The cache holds one leaf per host for each CA. Clients must trust both CA certificates.

## ALPN negotiation

The client-facing TLS handshake advertises `h2` before `http/1.1` in its ALPN `NextProtos` list, so gatekeeper prefers HTTP/2 with clients that support it and falls back to HTTP/1.1 otherwise. The negotiated protocol determines which transport gatekeeper uses to reach the upstream server: when the client negotiated `h2`, gatekeeper forwards over an `http2.Transport`, since an h2 request cannot be round-tripped through an HTTP/1.1 transport without framing errors; otherwise it forwards over a standard `http.Transport`. This matters for gRPC clients, which require h2 end-to-end — gatekeeper's `http2.Transport` never falls back to HTTP/1.1, so if the upstream only speaks HTTP/1.1, a connection from an h2 client to that upstream fails.

WebSocket upgrades follow a related but separate path through TLS interception — see [WebSockets](../guides/10-websockets.md).

## Why the client must trust the CA

The dynamically generated certificates are not signed by a public CA. Clients reject them unless they explicitly trust gatekeeper's CA certificate. In container environments, the CA certificate is mounted into the container's trust store (e.g., `/etc/ssl/certs/`). Without this, every HTTPS request through the proxy fails with a certificate verification error.

> **Note:** Applications with certificate pinning will fail even with the CA trusted. This is expected — interception requires replacing the origin certificate.

## Non-CONNECT relay path

Plain HTTP requests (no TLS) bypass the interception flow entirely. Gatekeeper reads the request directly, injects credentials, and forwards it using a standard `http.Transport`. No certificate generation occurs.

The relay path (`/relay/{name}/{path}`) handles a special case: when the target host is in `NO_PROXY` (e.g., a host-side service reachable at the same address as the proxy), direct connections bypass the proxy. The relay endpoint accepts direct HTTP requests, injects credentials, and forwards to the configured target URL.

## Without a CA

When no CA is configured, gatekeeper cannot perform TLS interception. CONNECT tunnels pass through as opaque TCP streams — the proxy relays bytes without reading them. Credential injection is impossible for HTTPS traffic in this mode. Per-path network rules also cannot be enforced, since the proxy cannot see the HTTP request inside the encrypted tunnel.
