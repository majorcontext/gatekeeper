package proxy

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestRelay_ForwardsToTarget(t *testing.T) {
	var receivedPath, receivedMethod, receivedQuery string
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedPath = r.URL.Path
		receivedMethod = r.Method
		receivedQuery = r.URL.RawQuery
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("relay response"))
	}))
	defer backend.Close()

	p := NewProxy()
	if err := p.AddRelay("anthropic", backend.URL); err != nil {
		t.Fatalf("AddRelay: %v", err)
	}

	req := httptest.NewRequest("POST", "/relay/anthropic/v1/messages?model=claude", nil)
	rec := httptest.NewRecorder()
	p.handleRelay(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("status = %d, want 200", rec.Code)
	}
	if receivedPath != "/v1/messages" {
		t.Errorf("forwarded path = %q, want %q", receivedPath, "/v1/messages")
	}
	if receivedMethod != "POST" {
		t.Errorf("forwarded method = %q, want POST", receivedMethod)
	}
	if receivedQuery != "model=claude" {
		t.Errorf("forwarded query = %q, want %q", receivedQuery, "model=claude")
	}
	body := rec.Body.String()
	if body != "relay response" {
		t.Errorf("body = %q, want %q", body, "relay response")
	}
}

func TestRelay_InjectsCredentials(t *testing.T) {
	var receivedAuth, receivedBeta string
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedAuth = r.Header.Get("Authorization")
		receivedBeta = r.Header.Get("anthropic-beta")
		w.WriteHeader(http.StatusOK)
	}))
	defer backend.Close()

	p := NewProxy()
	if err := p.AddRelay("anthropic", backend.URL); err != nil {
		t.Fatalf("AddRelay: %v", err)
	}

	// Register credential for backend hostname (without port, matching real behavior)
	backendHost := strings.TrimPrefix(backend.URL, "http://")
	host, _, _ := strings.Cut(backendHost, ":")
	p.SetInsecureCredentialWithGrant(host, "Authorization", "Bearer sk-real-token", "claude")
	p.AddExtraHeader(host, "anthropic-beta", "oauth-2025-04-20")

	req := httptest.NewRequest("POST", "/relay/anthropic/v1/messages", nil)
	req.Header.Set("Authorization", "Bearer placeholder")
	rec := httptest.NewRecorder()
	p.handleRelay(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("status = %d, want 200", rec.Code)
	}
	if receivedAuth != "Bearer sk-real-token" {
		t.Errorf("Authorization = %q, want %q", receivedAuth, "Bearer sk-real-token")
	}
	if receivedBeta != "oauth-2025-04-20" {
		t.Errorf("anthropic-beta = %q, want %q", receivedBeta, "oauth-2025-04-20")
	}
}

// TestRelay_MismatchedAuthTokenRejectedBeforeResolver pins the relay-path
// half of the mismatched-proxy-password fix: handleRelay is reached
// directly (via the NO_PROXY bypass in ServeHTTP), so it never went through
// the CONNECT/plain-HTTP auth chain at all. A caller presenting another
// instance's still-valid password could reach getCredentialsForRequest and
// the STS behind it, exactly like the CONNECT path.
// A resolver call here stands in for the STS round trip a real
// token-exchange credential would make.
func TestRelay_MismatchedAuthTokenRejectedBeforeResolver(t *testing.T) {
	const ownToken = "box-b-own-token"

	tests := []struct {
		name              string
		proxyAuthHeader   string // "" means no Proxy-Authorization at all
		wantStatus        int
		wantResolverCalls int32
	}{
		{"mismatched password rejected before resolver runs", "Basic " + basicAuth("alice|box-a", "box-a-token"), http.StatusProxyAuthRequired, 0},
		{"matching password reaches resolver", "Basic " + basicAuth("alice|box-a", ownToken), http.StatusOK, 1},
		{"absent credentials unaffected, reaches resolver", "", http.StatusOK, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var resolverCalls atomic.Int32
			backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusOK)
			}))
			defer backend.Close()

			p := NewProxy()
			if err := p.AddRelay("anthropic", backend.URL); err != nil {
				t.Fatalf("AddRelay: %v", err)
			}
			p.SetAuthToken(ownToken)

			backendHost := strings.TrimPrefix(backend.URL, "http://")
			host, _, _ := strings.Cut(backendHost, ":")
			p.SetCredentialResolver(host, func(ctx context.Context, proxyReq, innerReq *http.Request, host string) ([]CredentialHeader, error) {
				resolverCalls.Add(1)
				return []CredentialHeader{{AllowInsecure: true, Name: "Authorization", Value: "Bearer exchanged"}}, nil
			})

			req := httptest.NewRequest("POST", "/relay/anthropic/v1/messages", nil)
			if tt.proxyAuthHeader != "" {
				req.Header.Set("Proxy-Authorization", tt.proxyAuthHeader)
			}
			rec := httptest.NewRecorder()
			p.handleRelay(rec, req)

			if rec.Code != tt.wantStatus {
				t.Errorf("status = %d, want %d", rec.Code, tt.wantStatus)
			}
			if n := resolverCalls.Load(); n != tt.wantResolverCalls {
				t.Errorf("resolver was called %d times, want %d", n, tt.wantResolverCalls)
			}
		})
	}
}

func TestRelay_RemovesHeaders(t *testing.T) {
	var receivedAPIKey string
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedAPIKey = r.Header.Get("x-api-key")
		w.WriteHeader(http.StatusOK)
	}))
	defer backend.Close()

	p := NewProxy()
	if err := p.AddRelay("anthropic", backend.URL); err != nil {
		t.Fatalf("AddRelay: %v", err)
	}

	backendHost := strings.TrimPrefix(backend.URL, "http://")
	host, _, _ := strings.Cut(backendHost, ":")
	p.RemoveRequestHeader(host, "x-api-key")

	req := httptest.NewRequest("POST", "/relay/anthropic/v1/messages", nil)
	req.Header.Set("x-api-key", "should-be-removed")
	rec := httptest.NewRecorder()
	p.handleRelay(rec, req)

	if receivedAPIKey != "" {
		t.Errorf("x-api-key should have been removed, got %q", receivedAPIKey)
	}
}

func TestRelay_UnknownName404(t *testing.T) {
	p := NewProxy()
	if err := p.AddRelay("anthropic", "http://localhost:9999"); err != nil {
		t.Fatalf("AddRelay: %v", err)
	}

	req := httptest.NewRequest("GET", "/relay/unknown/path", nil)
	rec := httptest.NewRecorder()
	p.handleRelay(rec, req)

	if rec.Code != http.StatusNotFound {
		t.Errorf("status = %d, want 404", rec.Code)
	}
	body := rec.Body.String()
	if !strings.Contains(body, "Unknown relay endpoint") {
		t.Errorf("body = %q, want message about unknown relay", body)
	}
}

// TestRelay_UnknownEndpointLogsClientError verifies that a request to an
// unregistered relay name is logged as a plain client/config error: no Err
// (the 404 status and request URL already identify a typo'd relay name —
// this mirrors the parallel unknown-MCP-server 404, which also carries no
// Err), and Denied/DenyReason left unset since this isn't a network/keep
// policy decision.
func TestRelay_UnknownEndpointLogsClientError(t *testing.T) {
	p := NewProxy()
	if err := p.AddRelay("anthropic", "http://localhost:9999"); err != nil {
		t.Fatalf("AddRelay: %v", err)
	}

	var mu sync.Mutex
	var logged []RequestLogData
	p.SetLogger(func(data RequestLogData) {
		mu.Lock()
		defer mu.Unlock()
		logged = append(logged, data)
	})

	req := httptest.NewRequest("GET", "/relay/unknown/path", nil)
	rec := httptest.NewRecorder()
	p.handleRelay(rec, req)

	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusNotFound)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(logged) != 1 {
		t.Fatalf("logged %d entries, want exactly 1: %+v", len(logged), logged)
	}
	data := logged[0]
	if data.StatusCode != http.StatusNotFound {
		t.Errorf("StatusCode = %d, want %d", data.StatusCode, http.StatusNotFound)
	}
	if data.Denied {
		t.Error("Denied = true, want false — an unknown relay name is a client/config error, not a policy decision")
	}
	if data.DenyReason != "" {
		t.Errorf("DenyReason = %q, want empty", data.DenyReason)
	}
	if data.Err != nil {
		t.Errorf("Err = %v, want nil — a wrong relay name is a client mistake, not a proxy failure; the 404 and URL already identify it", data.Err)
	}
	if data.ClientAddr == "" {
		t.Error("ClientAddr should not be empty")
	}
}

func TestRelay_FiltersProxyHeaders(t *testing.T) {
	var receivedProxyAuth, receivedContentType string
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedProxyAuth = r.Header.Get("Proxy-Authorization")
		receivedContentType = r.Header.Get("Content-Type")
		w.WriteHeader(http.StatusOK)
	}))
	defer backend.Close()

	p := NewProxy()
	if err := p.AddRelay("anthropic", backend.URL); err != nil {
		t.Fatalf("AddRelay: %v", err)
	}

	req := httptest.NewRequest("POST", "/relay/anthropic/v1/messages", nil)
	req.Header.Set("Proxy-Authorization", "Bearer secret")
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	p.handleRelay(rec, req)

	if receivedProxyAuth != "" {
		t.Errorf("Proxy-Authorization should be filtered, got %q", receivedProxyAuth)
	}
	if receivedContentType != "application/json" {
		t.Errorf("Content-Type = %q, want %q", receivedContentType, "application/json")
	}
}

func TestRelay_CopiesResponseHeaders(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Custom-Header", "test-value")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer backend.Close()

	p := NewProxy()
	if err := p.AddRelay("anthropic", backend.URL); err != nil {
		t.Fatalf("AddRelay: %v", err)
	}
	if err := p.SetCaptureResponseHeaders([]string{"X-Custom-Header"}); err != nil {
		t.Fatal(err)
	}
	var logged RequestLogData
	p.SetLogger(func(data RequestLogData) { logged = data })

	req := httptest.NewRequest("POST", "/relay/anthropic/v1/messages", nil)
	rec := httptest.NewRecorder()
	p.handleRelay(rec, req)

	if rec.Code != http.StatusCreated {
		t.Errorf("status = %d, want 201", rec.Code)
	}
	if rec.Header().Get("X-Custom-Header") != "test-value" {
		t.Errorf("X-Custom-Header = %q, want %q", rec.Header().Get("X-Custom-Header"), "test-value")
	}
	if got := logged.CapturedResponseHeaders.Get("X-Custom-Header"); got != "test-value" {
		t.Errorf("captured X-Custom-Header = %q, want test-value", got)
	}
}

func TestRelay_UnreachableTarget502(t *testing.T) {
	p := NewProxy()
	// Use a port that's definitely not listening
	if err := p.AddRelay("anthropic", "http://127.0.0.1:1"); err != nil {
		t.Fatalf("AddRelay: %v", err)
	}

	req := httptest.NewRequest("POST", "/relay/anthropic/v1/messages", nil)
	rec := httptest.NewRecorder()
	p.handleRelay(rec, req)

	if rec.Code != http.StatusBadGateway {
		t.Errorf("status = %d, want 502", rec.Code)
	}
	body := rec.Body.String()
	if !strings.Contains(body, "connection failed") {
		t.Errorf("body = %q, want connection failed message", body)
	}
}

func TestRelay_NoRelayPath(t *testing.T) {
	// Request to /relay/anthropic with no trailing path
	var receivedPath string
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedPath = r.URL.Path
		w.WriteHeader(http.StatusOK)
	}))
	defer backend.Close()

	p := NewProxy()
	if err := p.AddRelay("anthropic", backend.URL); err != nil {
		t.Fatalf("AddRelay: %v", err)
	}

	req := httptest.NewRequest("GET", "/relay/anthropic", nil)
	rec := httptest.NewRecorder()
	p.handleRelay(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("status = %d, want 200", rec.Code)
	}
	if receivedPath != "" && receivedPath != "/" {
		t.Errorf("forwarded path = %q, want empty or /", receivedPath)
	}
}

func TestRelay_StreamsBody(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Read the request body
		body, _ := io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
	}))
	defer backend.Close()

	p := NewProxy()
	if err := p.AddRelay("anthropic", backend.URL); err != nil {
		t.Fatalf("AddRelay: %v", err)
	}

	reqBody := `{"model":"claude","messages":[{"role":"user","content":"hello"}]}`
	req := httptest.NewRequest("POST", "/relay/anthropic/v1/messages", strings.NewReader(reqBody))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	p.handleRelay(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("status = %d, want 200", rec.Code)
	}
	if rec.Body.String() != reqBody {
		t.Errorf("response body = %q, want echoed request", rec.Body.String())
	}
}

func TestServeHTTP_ProxiedRequestWithRelayPathBypassesRelay(t *testing.T) {
	// A proxied request (r.URL.Host set) with /relay/ in the path
	// should NOT be handled by the relay — it should fall through
	// to the normal proxy handling (which requires auth if set).
	p := NewProxy()
	p.SetAuthToken("secret-token")
	if err := p.AddRelay("anthropic", "http://should-not-reach:9999"); err != nil {
		t.Fatalf("AddRelay: %v", err)
	}

	// Simulate a proxied request: absolute URL sets r.URL.Host
	req := httptest.NewRequest("GET", "http://evil.com/relay/anthropic/v1/messages", nil)
	rec := httptest.NewRecorder()
	p.ServeHTTP(rec, req)

	// Should hit the auth check (407) since it's a proxied request, not the relay
	if rec.Code != http.StatusProxyAuthRequired {
		t.Errorf("status = %d, want 407 (proxied request should not bypass auth via relay)", rec.Code)
	}
}

func TestAddRelay_Validation(t *testing.T) {
	p := NewProxy()

	tests := []struct {
		name      string
		relayName string
		targetURL string
		wantErr   bool
	}{
		{"valid", "anthropic", "http://localhost:8787", false},
		{"empty name", "", "http://localhost:8787", true},
		{"name with slash", "foo/bar", "http://localhost:8787", true},
		{"name with space", "foo bar", "http://localhost:8787", true},
		{"invalid URL scheme", "anthropic", "ftp://localhost:8787", true},
		{"missing host", "anthropic", "http://", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := p.AddRelay(tt.relayName, tt.targetURL)
			if tt.wantErr && err == nil {
				t.Error("expected error, got nil")
			}
			if !tt.wantErr && err != nil {
				t.Errorf("unexpected error: %v", err)
			}
		})
	}
}

// TestRelay_LogsClientAddr verifies the canonical log line for a relay
// request carries the client's network address as seen by the listener.
// httptest.NewRequest sets RemoteAddr to a fixed synthetic value, so the
// logged ClientAddr must match it exactly.
func TestRelay_LogsClientAddr(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("relay response"))
	}))
	defer backend.Close()

	p := NewProxy()
	if err := p.AddRelay("anthropic", backend.URL); err != nil {
		t.Fatalf("AddRelay: %v", err)
	}

	var mu sync.Mutex
	var logged []RequestLogData
	p.SetLogger(func(data RequestLogData) {
		mu.Lock()
		defer mu.Unlock()
		logged = append(logged, data)
	})

	req := httptest.NewRequest("POST", "/relay/anthropic/v1/messages", nil)
	rec := httptest.NewRecorder()
	p.handleRelay(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(logged) == 0 {
		t.Fatal("no request was logged")
	}
	for _, data := range logged {
		if data.ClientAddr != "192.0.2.1:1234" {
			t.Errorf("ClientAddr = %q, want %q", data.ClientAddr, "192.0.2.1:1234")
		}
	}
}

// TestRelay_ResponseSizeIsActualBytesDelivered verifies that the canonical
// log line's ResponseSize reflects the bytes actually streamed to the
// client, not resp.ContentLength (which is -1 for a streamed/chunked
// response — the backend below flushes mid-body so no Content-Length is
// known in advance).
func TestRelay_ResponseSizeIsActualBytesDelivered(t *testing.T) {
	const chunk1 = "partial-data-"
	const chunk2 = "more-data"
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(chunk1))
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		_, _ = w.Write([]byte(chunk2))
	}))
	defer backend.Close()

	p := NewProxy()
	if err := p.AddRelay("anthropic", backend.URL); err != nil {
		t.Fatalf("AddRelay: %v", err)
	}

	var mu sync.Mutex
	var logged []RequestLogData
	p.SetLogger(func(data RequestLogData) {
		mu.Lock()
		defer mu.Unlock()
		logged = append(logged, data)
	})

	req := httptest.NewRequest("GET", "/relay/anthropic/v1/messages", nil)
	rec := httptest.NewRecorder()
	p.handleRelay(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(logged) != 1 {
		t.Fatalf("logged %d entries, want exactly 1: %+v", len(logged), logged)
	}
	want := int64(len(chunk1) + len(chunk2))
	if got := logged[0].ResponseSize; got != want {
		t.Errorf("ResponseSize = %d, want %d (actual bytes delivered to the client)", got, want)
	}
}

// TestRelay_StreamingErrorLogsErr verifies that when the upstream connection
// is aborted mid-body (after headers and some bytes are already on the
// wire), the canonical log line for the relay records the error instead of
// reporting a clean 200. StatusCode still reflects the upstream status since
// the headers were already sent to the client.
func TestRelay_StreamingErrorLogsErr(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("partial-data"))
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		panic(http.ErrAbortHandler)
	}))
	defer backend.Close()

	p := NewProxy()
	if err := p.AddRelay("anthropic", backend.URL); err != nil {
		t.Fatalf("AddRelay: %v", err)
	}

	var mu sync.Mutex
	var logged []RequestLogData
	p.SetLogger(func(data RequestLogData) {
		mu.Lock()
		defer mu.Unlock()
		logged = append(logged, data)
	})

	req := httptest.NewRequest("POST", "/relay/anthropic/v1/messages", nil)
	rec := httptest.NewRecorder()
	p.handleRelay(rec, req)

	mu.Lock()
	defer mu.Unlock()
	if len(logged) != 1 {
		t.Fatalf("logged %d entries, want exactly 1: %+v", len(logged), logged)
	}
	data := logged[0]
	if data.StatusCode != http.StatusOK {
		t.Errorf("StatusCode = %d, want %d (headers were already sent)", data.StatusCode, http.StatusOK)
	}
	if data.Err == nil {
		t.Error("Err is nil, want the mid-stream read error to be recorded")
	}
}

// TestRelay_ClientCancelDoesNotSetErr verifies that when the client cancels
// the request context mid-stream (e.g. it disconnected or gave up waiting),
// the resulting upstream read failure is NOT recorded as Err. A client
// hanging up is a routine disconnect, not a proxy-side failure, and must not
// escalate the canonical log line to ERROR severity.
func TestRelay_ClientCancelDoesNotSetErr(t *testing.T) {
	firstByteSent := make(chan struct{})
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("partial-data"))
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		close(firstByteSent)
		// Block well past when the test cancels the client's request
		// context, so the proxy's upstream read is interrupted by the
		// cancellation rather than by a natural end of the response.
		// httptest.Server.Close (deferred below) waits for this handler
		// to return, so keep the sleep short to keep the test fast.
		time.Sleep(300 * time.Millisecond)
	}))
	defer backend.Close()

	p := NewProxy()
	if err := p.AddRelay("anthropic", backend.URL); err != nil {
		t.Fatalf("AddRelay: %v", err)
	}

	var mu sync.Mutex
	var logged []RequestLogData
	p.SetLogger(func(data RequestLogData) {
		mu.Lock()
		defer mu.Unlock()
		logged = append(logged, data)
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req := httptest.NewRequest("POST", "/relay/anthropic/v1/messages", nil).WithContext(ctx)
	rec := httptest.NewRecorder()

	go func() {
		<-firstByteSent
		// Give relayClient.Do time to return with the response headers
		// already read, so the cancellation lands in the streaming read
		// loop below rather than racing the initial round trip itself.
		time.Sleep(20 * time.Millisecond)
		cancel()
	}()

	p.handleRelay(rec, req)

	mu.Lock()
	defer mu.Unlock()
	if len(logged) != 1 {
		t.Fatalf("logged %d entries, want exactly 1: %+v", len(logged), logged)
	}
	data := logged[0]
	if data.Err != nil {
		t.Errorf("Err = %v, want nil — the client canceled the request, this is a routine disconnect", data.Err)
	}
}

// TestRelay_DefaultPortPinnedCredentialKey verifies the relay path presents
// a port-bearing lookup host even when the relay target URL omits the
// scheme-default port, so a key pinned to ":443" fires for a target like
// "https://api.example.com". Port-pinned keys are expressible only in
// embedder-built maps, so the key is written directly.
func TestRelay_DefaultPortPinnedCredentialKey(t *testing.T) {
	var receivedAuth string
	origTransport := relayClient.Transport
	defer func() { relayClient.Transport = origTransport }()
	relayClient.Transport = roundTripperFunc(func(req *http.Request) (*http.Response, error) {
		receivedAuth = req.Header.Get("Authorization")
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader("ok")),
			Request:    req,
		}, nil
	})

	p := NewProxy()
	if err := p.AddRelay("api", "https://api.example.com"); err != nil {
		t.Fatalf("AddRelay: %v", err)
	}
	p.mu.Lock()
	p.credentials["api.example.com:443"] = []CredentialHeader{{Name: "Authorization", Value: "Bearer pinned", Grant: "pinned-grant"}}
	p.mu.Unlock()

	req := httptest.NewRequest("POST", "/relay/api/v1/messages", nil)
	rec := httptest.NewRecorder()
	p.handleRelay(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if receivedAuth != "Bearer pinned" {
		t.Errorf("Authorization = %q, want %q (:443-pinned key must fire for a port-less relay target)", receivedAuth, "Bearer pinned")
	}
}

func TestRelay_StripsCaptureHeadersAndSubstitutesTokens(t *testing.T) {
	type seen struct{ path, auth, capture, body string }
	got := make(chan seen, 1)
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got <- seen{r.URL.Path, r.Header.Get("Authorization"), r.Header.Get("X-Trace-Id"), string(b)}
	}))
	defer backend.Close()

	p := NewProxy()
	if err := p.AddRelay("tg", backend.URL); err != nil {
		t.Fatalf("AddRelay: %v", err)
	}
	if err := p.SetCaptureRequestHeaders([]string{"X-Trace-Id"}); err != nil {
		t.Fatalf("SetCaptureRequestHeaders: %v", err)
	}
	p.SetInsecureTokenSubstitution(strings.TrimPrefix(backend.URL, "http://"), "placeholder-token", "real-secret")

	req := httptest.NewRequest("POST", "/relay/tg/bot"+"placeholder-token"+"/getUpdates", strings.NewReader(`{"t":"placeholder-token"}`))
	req.Header.Set("X-Trace-Id", "trace-1")
	req.Header.Set("Authorization", "Bearer placeholder-token")
	rec := httptest.NewRecorder()
	p.ServeHTTP(rec, req)

	w := <-got
	if w.capture != "" {
		t.Errorf("capture header reached relay target: X-Trace-Id = %q, want empty", w.capture)
	}
	if w.path != "/botreal-secret/getUpdates" {
		t.Errorf("relay path = %q, want %q", w.path, "/botreal-secret/getUpdates")
	}
	if w.auth != "Bearer real-secret" {
		t.Errorf("relay Authorization = %q, want %q", w.auth, "Bearer real-secret")
	}
	if w.body != `{"t":"real-secret"}` {
		t.Errorf("relay body = %q, want %q", w.body, `{"t":"real-secret"}`)
	}
}

func TestRelay_CrossHostRedirectNotFollowed(t *testing.T) {
	var secondHits atomic.Int32
	var leaked atomic.Value
	second := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		secondHits.Add(1)
		leaked.Store(r.Header.Get("x-api-key"))
	}))
	defer second.Close()
	secondURL := strings.Replace(second.URL, "127.0.0.1", "localhost", 1)

	first := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, secondURL, http.StatusFound)
	}))
	defer first.Close()

	p := NewProxy()
	if err := p.AddRelay("api", first.URL); err != nil {
		t.Fatalf("AddRelay: %v", err)
	}
	p.SetInsecureCredentialWithGrant("127.0.0.1", "x-api-key", "sk-secret", "api")

	req := httptest.NewRequest("GET", "/relay/api/v1", nil)
	req.Host = "localhost"
	rec := httptest.NewRecorder()
	p.ServeHTTP(rec, req)

	if rec.Code != http.StatusFound {
		t.Errorf("status = %d, want 302 returned unfollowed", rec.Code)
	}
	if loc := rec.Header().Get("Location"); loc != secondURL {
		t.Errorf("Location = %q, want %q", loc, secondURL)
	}
	if n := secondHits.Load(); n != 0 {
		t.Errorf("redirect target received %d requests (x-api-key=%v), want 0", n, leaked.Load())
	}
}

func TestRelay_ResolverSeesTargetURL(t *testing.T) {
	var leaked string
	upstream := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		leaked = r.Header.Get("X-Subject")
	}))
	defer upstream.Close()

	p := NewProxy()
	if err := p.AddRelay("git", upstream.URL+"/base"); err != nil {
		t.Fatal(err)
	}
	var path string
	p.SetCredentialResolver("127.0.0.1", func(_ context.Context, _, inner *http.Request, _ string) ([]CredentialHeader, error) {
		path = inner.URL.Path
		inner.Header.Del("X-Subject")
		return nil, nil
	})

	req := httptest.NewRequest(http.MethodGet, "/relay/git/acme/one.git/info/refs", nil)
	req.Host = "localhost"
	req.Header.Set("X-Subject", "alice")
	p.ServeHTTP(httptest.NewRecorder(), req)
	if path != "/base/acme/one.git/info/refs" || leaked != "" {
		t.Fatalf("resolver path = %q, subject sent upstream = %q; want the target path and no subject", path, leaked)
	}
}
