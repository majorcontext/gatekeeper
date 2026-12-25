package proxy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	keeplib "go.majorcontext.com/keep"
)

// findCredByGrant searches all credentials for one matching the given grant
// name and returns its value. Returns "" if no match is found.
func findCredByGrant(creds map[string][]CredentialHeader, grant string) string {
	for _, cs := range creds {
		for _, c := range cs {
			if c.Grant == grant {
				return c.Value
			}
		}
	}
	return ""
}

// mcpRelayClient is a reused HTTP client for MCP relay requests.
// It bypasses proxy settings to prevent circular proxy loops.
// No client-level Timeout — MCP uses SSE streaming which is long-lived.
var mcpRelayClient = &http.Client{
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	Transport: &http.Transport{
		Proxy: nil,
		DialContext: (&net.Dialer{
			Timeout:   30 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 5 * time.Minute,
		IdleConnTimeout:       90 * time.Second,
	},
}

// formatCredValue prepends "Bearer " for OAuth grants; returns raw value otherwise.
func formatCredValue(grant, value string) string {
	if strings.HasPrefix(grant, "oauth:") {
		return "Bearer " + value
	}
	return value
}

// injectMCPCredentials checks if the request is to an MCP server and injects
// the real credential if a stub is detected. Uses the request's own context
// for RunContextData lookup.
func (p *Proxy) injectMCPCredentials(req *http.Request) {
	p.injectMCPCredentialsWithContext(req, req)
}

// injectMCPCredentialsWithContext checks if the target request is to an MCP
// server and injects the real credential if a stub is detected.
// The ctxReq parameter provides the RunContextData (from CONNECT request context),
// while targetReq is the actual request being modified.
func (p *Proxy) injectMCPCredentialsWithContext(ctxReq, targetReq *http.Request) {
	if injectionOptedOut(ctxReq) {
		return
	}
	mcpServers := p.getMCPServersForRequest(ctxReq)
	if len(mcpServers) == 0 {
		return
	}

	credStore := p.getCredStoreForRequest(ctxReq)

	// Parse request URL to get host
	reqHost := targetReq.URL.Host
	if reqHost == "" {
		reqHost = targetReq.Host
	}

	// Find matching MCP server by host
	var matchedServer *MCPServerConfig
	for i := range mcpServers {
		server := &mcpServers[i]
		if server.Auth == nil {
			continue // No auth required
		}

		// Parse server URL to get host
		serverURL, err := url.Parse(server.URL)
		if err != nil {
			slog.Debug("Failed to parse MCP server URL",
				"server", server.Name,
				"url", server.URL,
				"error", err)
			continue
		}

		// Match by host, in the form the request is dialed
		if canon, err := canonicalizeURLHost(serverURL); err == nil {
			serverURL = canon
		}
		if serverURL.Host == reqHost {
			matchedServer = server
			break
		}
	}

	if matchedServer == nil {
		return // No matching MCP server
	}

	// Check if the specified header exists
	headerValue := targetReq.Header.Get(matchedServer.Auth.Header)

	if headerValue == "" {
		slog.Debug("MCP: header not present in request",
			"server", matchedServer.Name,
			"header", matchedServer.Auth.Header)
		return // Header not present
	}

	// Check if header value is a stub
	stubPrefix := p.mcpStubPrefix()
	expectedStub := stubPrefix + matchedServer.Auth.Grant
	if headerValue != expectedStub {
		// Not a stub - could be a real credential or different value
		if strings.HasPrefix(headerValue, stubPrefix) {
			slog.Debug("MCP request has stub-like header value that doesn't match expected grant",
				"server", matchedServer.Name,
				"header", matchedServer.Auth.Header,
				"expected", expectedStub)
		} else {
			slog.Debug("MCP header has non-stub value",
				"server", matchedServer.Name,
				"header", matchedServer.Auth.Header)
		}
		return
	}

	if strings.EqualFold(targetReq.URL.Scheme, "http") && !matchedServer.Auth.AllowInsecure {
		slog.Warn("credential injection over plain HTTP refused",
			"subsystem", "proxy",
			"action", "refuse-cleartext",
			"host", reqHost)
		return
	}

	// Load real credential. In daemon mode, credentials are pre-resolved in
	// RunContextData.Credentials (keyed by host, with Grant field).
	var credValue string
	if rc := getRunContext(ctxReq); rc != nil {
		credValue = findCredByGrant(rc.Credentials, matchedServer.Auth.Grant)
	}
	if credValue == "" && credStore != nil {
		token, err := credStore.GetToken(matchedServer.Auth.Grant)
		if err == nil {
			credValue = token
		}
	}
	if credValue == "" {
		slog.Error("MCP credential load failed",
			"subsystem", "proxy",
			"action", "inject-error",
			"server", matchedServer.Name,
			"grant", matchedServer.Auth.Grant,
			"fix", p.grantHint(matchedServer.Auth.Grant))
		// Leave stub in place - request will fail with stub credential
		return
	}

	// Replace stub with real credential
	targetReq.Header.Set(matchedServer.Auth.Header, formatCredValue(matchedServer.Auth.Grant, credValue))

	slog.Debug("credential injected",
		"subsystem", "proxy",
		"action", "inject",
		"grant", matchedServer.Auth.Grant,
		"host", reqHost,
		"header", matchedServer.Auth.Header,
		"server", matchedServer.Name,
		"path", targetReq.URL.Path)
}

// handleMCPRelay proxies MCP requests directly through the proxy with credential injection.
// Path format: /mcp/{server-name}
// This allows MCP clients that don't respect HTTP_PROXY to connect directly to the proxy.
func (p *Proxy) handleMCPRelay(w http.ResponseWriter, r *http.Request) {
	start := time.Now()

	// Extract server name from path: /mcp/context7 -> context7
	serverName := strings.TrimPrefix(r.URL.Path, "/mcp/")
	if idx := strings.IndexByte(serverName, '/'); idx >= 0 {
		serverName = serverName[:idx]
	}

	mcpServers := p.getMCPServersForRequest(r)
	credStore := p.getCredStoreForRequest(r)

	// Base canonical log entry shared by every exit path below. Each path
	// copies it and sets only its own StatusCode/Duration/Err/InjectedHeaders/
	// Grants fields. URL/Host/Path are refreshed once the target URL is known,
	// mirroring the logBase pattern in handleRelay.
	logBase := RequestLogData{
		Method:       r.Method,
		URL:          r.URL.String(),
		Host:         serverName,
		Path:         r.URL.Path,
		RequestType:  "mcp",
		RequestSize:  r.ContentLength,
		ResponseSize: -1,
		ClientAddr:   r.RemoteAddr,
	}

	// Find the MCP server config
	var mcpServer *MCPServerConfig
	for i := range mcpServers {
		if mcpServers[i].Name == serverName {
			mcpServer = &mcpServers[i]
			break
		}
	}

	if mcpServer == nil {
		// Include diagnostic info in error that will show up in Claude Code.
		// No Err: an unconfigured server name is a client/config mistake,
		// not a proxy-side failure — the 404 status and request URL already
		// identify it. Mirrors the parallel unknown-relay-endpoint 404 in
		// relay.go, which also carries no Err.
		p.logExit(r, logBase, start, http.StatusNotFound, nil)
		http.Error(w, fmt.Sprintf("%s: MCP server '%s' not configured. Available servers: %d.",
			p.errorPrefix(), serverName, len(mcpServers)), http.StatusNotFound)
		return
	}

	// Build target URL by replacing /mcp/{server-name} with the actual MCP server URL
	targetURL, err := url.Parse(mcpServer.URL)
	if err != nil {
		p.logExit(r, logBase, start, http.StatusInternalServerError, func(d *RequestLogData) { d.Err = err })
		http.Error(w, fmt.Sprintf("%s: Invalid MCP server URL for '%s': %s", p.errorPrefix(), serverName, mcpServer.URL),
			http.StatusInternalServerError)
		return
	}

	if targetURL, err = canonicalizeURLHost(targetURL); err != nil {
		p.logExit(r, logBase, start, http.StatusInternalServerError, func(d *RequestLogData) { d.Err = err })
		http.Error(w, fmt.Sprintf("%s: Invalid MCP server URL for '%s'", p.errorPrefix(), serverName),
			http.StatusInternalServerError)
		return
	}

	// Preserve any path after /mcp/{server-name}
	// e.g., /mcp/context7/v1/endpoint -> https://mcp.context7.com/mcp/v1/endpoint
	relPath := strings.TrimPrefix(r.URL.Path, "/mcp/"+serverName)
	if relPath != "" && relPath != "/" {
		targetURL.Path = strings.TrimSuffix(targetURL.Path, "/") + relPath
	}

	// Preserve query string
	targetURL.RawQuery = r.URL.RawQuery

	// Refresh the base log entry now that the target URL is known, so every
	// remaining exit path logs the resolved upstream host/path/URL.
	logBase.URL = targetURL.String()
	logBase.Host = targetURL.Host
	logBase.Path = targetURL.Path
	if p.refusesRoutedTarget(w, r, targetURL, logBase, start) {
		return
	}

	// Evaluate Keep policy for MCP tool calls before consuming the body.
	// Engine key uses "mcp-" prefix to avoid collisions with "http" and "llm-gateway" keys.
	//
	// Every exit below calls both p.logPolicy (the policy-decision log) and
	// p.logRequest (the canonical per-request log), mirroring the http-scope
	// Keep denial handling in the denyHTTP closure: the two logs serve
	// different audiences (policy audit trail vs. request-level
	// observability) and neither substitutes for the other.
	if rc := getRunContext(r); rc != nil && rc.KeepEngines != nil {
		if eng, ok := rc.KeepEngines["mcp-"+serverName]; ok {
			bodyBytes, readErr := io.ReadAll(r.Body)
			if readErr != nil {
				p.logExit(r, logBase, start, http.StatusInternalServerError, func(d *RequestLogData) { d.Err = readErr })
				http.Error(w, "Failed to read request body", http.StatusInternalServerError)
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(bodyBytes))

			var mcpReq struct {
				Method string `json:"method"`
				Params struct {
					Name      string         `json:"name"`
					Arguments map[string]any `json:"arguments"`
				} `json:"params"`
			}
			if unmarshalErr := json.Unmarshal(bodyBytes, &mcpReq); unmarshalErr != nil {
				// Fail-closed: deny non-JSON requests when a policy is configured.
				slog.Warn("MCP request body is not valid JSON, denying (fail-closed)",
					"server", serverName, "error", unmarshalErr)
				p.logExit(r, logBase, start, http.StatusForbidden, func(d *RequestLogData) {
					d.Denied = true
					d.DenyReason = "Keep policy fail-closed: MCP request body is not valid JSON"
				})
				p.writeMCPBlocked(w, p.brandName()+": MCP request blocked — invalid JSON body.")
				return
			}
			if mcpReq.Method == "tools/call" && mcpReq.Params.Name != "" {
				scope := "mcp-" + serverName
				call := keeplib.NewMCPCall(mcpReq.Params.Name, mcpReq.Params.Arguments)
				call.Context.Scope = scope
				result, evalErr := keeplib.SafeEvaluate(r.Context(), eng, call, scope)
				if evalErr != nil {
					slog.Warn("Keep evaluation error for MCP call, denying (fail-closed)",
						"server", serverName,
						"tool", mcpReq.Params.Name,
						"error", evalErr)
					p.logPolicy(r, scope, "mcp.tool_call", "evaluation-error", "Policy evaluation failed")
					p.logExit(r, logBase, start, http.StatusForbidden, func(d *RequestLogData) {
						d.Denied = true
						d.DenyReason = "Keep policy evaluation error"
						d.Err = evalErr
					})
					p.writeMCPBlocked(w, p.brandName()+": MCP tool call blocked — policy evaluation error.")
					return
				}
				switch result.Decision {
				case keeplib.Deny:
					p.logPolicy(r, scope, "mcp.tool_call", result.Rule, result.Message)
					p.logExit(r, logBase, start, http.StatusForbidden, func(d *RequestLogData) {
						d.Denied = true
						d.DenyReason = "Keep policy denied: " + result.Rule + " " + result.Message
					})
					msg := p.brandName() + ": MCP tool call blocked by policy."
					if result.Message != "" {
						msg += " " + result.Message
					}
					p.writeMCPBlocked(w, msg)
					return
				case keeplib.Redact:
					mutated := keeplib.ApplyMutations(mcpReq.Params.Arguments, result.Mutations)
					// Re-encode the body with mutated arguments.
					var raw map[string]any
					if unmarshalErr := json.Unmarshal(bodyBytes, &raw); unmarshalErr != nil {
						slog.Warn("failed to unmarshal MCP body for redaction, denying (fail-closed)",
							"server", serverName, "error", unmarshalErr)
						p.logPolicy(r, scope, "mcp.tool_call", "redaction-error", "Failed to redact request")
						p.logExit(r, logBase, start, http.StatusForbidden, func(d *RequestLogData) {
							d.Denied = true
							d.DenyReason = "Keep policy redaction failed: could not unmarshal body"
							d.Err = unmarshalErr
						})
						p.writeMCPBlocked(w, p.brandName()+": MCP tool call blocked — redaction failed.")
						return
					}
					params, ok := raw["params"].(map[string]any)
					if !ok {
						slog.Warn("MCP body missing params map for redaction, denying (fail-closed)",
							"server", serverName)
						p.logPolicy(r, scope, "mcp.tool_call", "redaction-error", "Failed to redact request")
						p.logExit(r, logBase, start, http.StatusForbidden, func(d *RequestLogData) {
							d.Denied = true
							d.DenyReason = "Keep policy redaction failed: body missing params map"
							d.Err = errors.New("mutated MCP request lacked a params map")
						})
						p.writeMCPBlocked(w, p.brandName()+": MCP tool call blocked — redaction failed.")
						return
					}
					params["arguments"] = mutated
					mutatedBody, marshalErr := json.Marshal(raw)
					if marshalErr != nil {
						slog.Warn("failed to marshal redacted MCP body, denying (fail-closed)",
							"server", serverName, "error", marshalErr)
						p.logPolicy(r, scope, "mcp.tool_call", "redaction-error", "Failed to redact request")
						p.logExit(r, logBase, start, http.StatusForbidden, func(d *RequestLogData) {
							d.Denied = true
							d.DenyReason = "Keep policy redaction failed: could not marshal mutated body"
							d.Err = marshalErr
						})
						p.writeMCPBlocked(w, p.brandName()+": MCP tool call blocked — redaction failed.")
						return
					}
					bodyBytes = mutatedBody
					r.Body = io.NopCloser(bytes.NewReader(bodyBytes))
					r.ContentLength = int64(len(bodyBytes))
				}
			}
		}
	}

	// Create new request to target with context
	proxyReq, err := http.NewRequestWithContext(r.Context(), r.Method, targetURL.String(), r.Body)
	if err != nil {
		p.logExit(r, logBase, start, http.StatusInternalServerError, func(d *RequestLogData) { d.Err = err })
		http.Error(w, "Failed to create proxy request", http.StatusInternalServerError)
		return
	}

	// Copy headers (except Content-Length, which http.NewRequestWithContext
	// derives from r.Body; copying the original would be stale after redaction).
	for key, values := range r.Header {
		if key == "Proxy-Authorization" || key == "Proxy-Connection" || key == "Content-Length" {
			continue
		}
		for _, value := range values {
			proxyReq.Header.Add(key, value)
		}
	}
	proxyReq.ContentLength = r.ContentLength
	if proxyReq.Header.Get("X-Request-Id") == "" {
		proxyReq.Header.Set("X-Request-Id", RequestIDFromContext(r.Context()))
	}

	// The relay never injects a credential bundle: it picks its target from the
	// registered server list, so a bundle's scope says nothing about where this
	// request is going. Record a placeholder arriving here — the request is
	// forwarded and fails upstream on its own merits.
	if bundleID, carries := carriesBundlePlaceholder(proxyReq, p.getCredentialBundlesForRequest(r)); carries {
		p.logPolicyObservation(r, "credential-bundle", "mcp.request", "",
			"credential bundle "+bundleID+" is not available through the MCP relay")
	}

	if mcpServer.Auth != nil && strings.EqualFold(targetURL.Scheme, "http") && !mcpServer.Auth.AllowInsecure {
		p.logExit(r, logBase, start, http.StatusForbidden, func(d *RequestLogData) {
			d.Denied = true
			d.DenyReason = "credential injection over plain HTTP refused: " + targetURL.Host
		})
		p.writeCleartextRefusal(w, targetURL.Hostname())
		return
	}

	// Inject credentials.
	// In daemon mode, credentials are pre-resolved in RunContextData.Credentials
	// (keyed by host, with Grant field). Try that first, then fall back to credStore.
	// injectedHeaders and grants record the injection for the canonical log
	// lines below, mirroring injectCredentials' credentialInjectionResult.
	var injectedHeaders map[string]bool
	var injectedCreds []CredentialHeader
	var grants []string
	if mcpServer.Auth != nil {
		var credValue string

		// Try RunContextData credentials (daemon mode).
		if rc := getRunContext(r); rc != nil {
			credValue = findCredByGrant(rc.Credentials, mcpServer.Auth.Grant)
		}

		// Fall back to credential store (legacy single-run mode).
		if credValue == "" && credStore != nil {
			token, credErr := credStore.GetToken(mcpServer.Auth.Grant)
			if credErr == nil {
				credValue = token
			}
		}

		if credValue == "" {
			p.logExit(r, logBase, start, http.StatusInternalServerError, func(d *RequestLogData) {
				d.Err = fmt.Errorf("loading credential for MCP server %q (grant %q) returned empty", serverName, mcpServer.Auth.Grant)
			})
			http.Error(w, fmt.Sprintf("%s: Failed to load credential for '%s'. Grant: %s. %s",
				p.errorPrefix(), serverName, mcpServer.Auth.Grant, p.grantHint(mcpServer.Auth.Grant)),
				http.StatusInternalServerError)
			return
		}

		proxyReq.Header.Set(mcpServer.Auth.Header, formatCredValue(mcpServer.Auth.Grant, credValue))
		injectedCreds = []CredentialHeader{{Name: mcpServer.Auth.Header, Value: credValue}}
		injectedHeaders = map[string]bool{strings.ToLower(mcpServer.Auth.Header): true}
		if mcpServer.Auth.Grant != "" {
			grants = []string{mcpServer.Auth.Grant}
		}
	}

	p.dropOptionalHeader(r, proxyReq, lookupHostForURL(targetURL), injectedHeaders)

	slog.Debug("MCP relay forwarding", "server", serverName, "method", proxyReq.Method, "url", targetURL.String())

	// Send request to actual MCP server using the reused client
	resp, err := mcpRelayClient.Do(proxyReq)
	if err != nil {
		p.logExit(r, logBase, start, http.StatusBadGateway, func(d *RequestLogData) {
			d.Err = err
			d.InjectedHeaders = injectedHeaders
			d.Grants = grants
		})
		http.Error(w, fmt.Sprintf("%s: Failed to connect to MCP server '%s' at %s: %v",
			p.errorPrefix(), serverName, targetURL.String(), err), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	slog.Debug("MCP relay response", "server", serverName, "status", resp.StatusCode)

	authBody := captureUpstreamAuthCode(resp, proxyReq)
	written, copyErr := forwardStreaming(r.Context(), w, resp)

	p.logExit(r, logBase, start, resp.StatusCode, func(d *RequestLogData) {
		d.UpstreamAuthCode = upstreamAuthCode(authBody, proxyReq.Header, injectedCreds, false)
		d.Err = copyErr
		d.ResponseSize = written
		d.ResponseHeaders = resp.Header.Clone()
		d.InjectedHeaders = injectedHeaders
		d.Grants = grants
	})
}
