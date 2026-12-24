package proxy

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestPageRequestsGetNoCredential(t *testing.T) {
	tests := []struct {
		name     string
		headers  map[string]string
		injected bool
	}{
		{"command line", map[string]string{"Sec-Fetch-Mode": "cors"}, true},
		{"cross-site fetch", map[string]string{"Sec-Fetch-Site": "cross-site", "Origin": "https://page.example"}, false},
		{"navigation", map[string]string{"Sec-Fetch-Site": "none"}, false},
		{"websocket handshake", map[string]string{"Origin": "https://page.example"}, false},
		{"sandboxed page", map[string]string{"Origin": "null"}, false},
	}
	for _, scheme := range []string{"https", "http"} {
		setup := newInterceptTestSetup(t, http.NotFoundHandler())
		up, got := newContractUpstream(t, scheme == "https")
		if scheme == "https" {
			setup.Proxy.upstreamCAs.AddCert(up.Certificate())
		}
		host := mustParseURL(up.URL).Hostname()
		rc := &RunContextData{
			Policy:             "permissive",
			Credentials:        map[string][]CredentialHeader{host: authCred("Bearer gatekeeper", "g")},
			ExtraHeaders:       map[string][]ExtraHeader{host: {{Name: "X-Extra", Value: "gatekeeper"}}},
			TokenSubstitutions: map[string]*TokenSubstitution{host: NewTokenSubstitution("client-token", "gatekeeper")},
		}
		for i := range rc.Credentials[host] {
			rc.Credentials[host][i].AllowInsecure = true
		}
		rc.TokenSubstitutions[host].AllowInsecure = true
		setup.Proxy.SetContextResolver(func(string) (*RunContextData, bool) { return rc, true })
		client := optOutClient(t, setup, "alice")
		next := captureLog(t, setup.Proxy)
		for _, tt := range tests {
			t.Run(scheme+"/"+tt.name, func(t *testing.T) {
				req, _ := http.NewRequest("GET", up.URL+"/client-token", nil)
				for name, value := range tt.headers {
					req.Header.Set(name, value)
				}
				resp, err := client.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					t.Fatalf("status = %d, want 200", resp.StatusCode)
				}
				auth, extra, path := "", "", "/client-token"
				if tt.injected {
					auth, extra, path = "Bearer gatekeeper", "gatekeeper", "/gatekeeper"
				}
				w := <-got
				if g := w.header.Get("Authorization"); g != auth {
					t.Errorf("upstream Authorization = %q, want %q", g, auth)
				}
				if g := w.header.Get("X-Extra"); g != extra {
					t.Errorf("upstream X-Extra = %q, want %q", g, extra)
				}
				if w.path != path {
					t.Errorf("upstream path = %q, want %q", w.path, path)
				}
				for name, value := range tt.headers {
					if g := w.header.Get(name); g != value {
						t.Errorf("upstream %s = %q, want %q", name, g, value)
					}
				}
				if d := next(); d.InjectionOptOut == tt.injected {
					t.Errorf("log opt-out = %v, want %v", d.InjectionOptOut, !tt.injected)
				}
			})
		}
	}
}

func TestProxyEndpointsRefusePages(t *testing.T) {
	tests := []struct {
		name, host string
		headers    map[string]string
		refused    bool
	}{
		{"address", "192.0.2.1:8080", nil, false},
		{"IPv6 address", "[2001:db8::1]:8080", nil, false},
		{"private name", "host.docker.internal:8080", nil, false},
		{"single label", "proxy:8080", nil, false},
		{"origin", "192.0.2.1:8080", map[string]string{"Origin": "http://page.example"}, true},
		{"fetch metadata", "localhost:8080", map[string]string{"Sec-Fetch-Site": "cross-site"}, true},
		{"rebound name", "page.example.com:8080", nil, true},
		{"rebound name under a private suffix", "page.duckdns.org:8080", nil, true},
		{"rebound name with a final dot", "page.example.com.:8080", nil, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			up, got := newContractUpstream(t, false)
			p := NewProxy()
			p.SetAWSHandler(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
			p.SetMCPServers([]MCPServerConfig{{Name: "docs", URL: up.URL}})
			if err := p.AddRelay("api", up.URL); err != nil {
				t.Fatal(err)
			}
			want := http.StatusOK
			if tt.refused {
				want = http.StatusForbidden
			}
			for _, target := range []string{"/relay/api/v1", "/mcp/docs", "/_aws/credentials", "http://" + tt.host + "/mcp/docs", "http://" + tt.host + "/_aws/credentials"} {
				req := httptest.NewRequest("GET", target, nil)
				req.Host = tt.host
				if target[0] == '/' {
					req.URL.Host = ""
				}
				for name, value := range tt.headers {
					req.Header.Set(name, value)
				}
				w := httptest.NewRecorder()
				p.ServeHTTP(w, req)
				if w.Code != want {
					t.Errorf("%s = %d, want %d", target, w.Code, want)
				}
				if tt.refused && len(got) != 0 {
					t.Errorf("%s reached the upstream", target)
				}
				for len(got) > 0 {
					<-got
				}
			}
		})
	}
}

func TestAllowSameOriginPages(t *testing.T) {
	const own = "own"
	tests := []struct {
		name         string
		site, origin string
		injected     bool
	}{
		{"typed address", "none", "", true},
		{"own fetch", "same-origin", "", true},
		{"own post", "same-origin", own, true},
		{"own websocket", "", own, true},
		{"command line", "", "", true},
		{"cross-site fetch", "cross-site", "https://page.example", false},
		{"cross-site image", "cross-site", "", false},
		{"sibling host", "same-site", "", false},
		{"other websocket", "", "https://page.example", false},
		{"other port", "", "https://127.0.0.1:1", false},
		{"other scheme", "", "other scheme", false},
		{"sandboxed page", "same-origin", "null", false},
	}
	for _, scheme := range []string{"https", "http"} {
		for _, mode := range []string{"config", "run context"} {
			setup := newInterceptTestSetup(t, http.NotFoundHandler())
			up, got := newContractUpstream(t, scheme == "https")
			if scheme == "https" {
				setup.Proxy.upstreamCAs.AddCert(up.Certificate())
			}
			host := mustParseURL(up.URL).Hostname()
			allowed := CredentialHeader{Host: host, Name: "X-Allowed", Value: "gatekeeper", Grant: "a", AllowInsecure: true, AllowSameOriginPages: true}
			other := CredentialHeader{Host: host, Name: "X-Other", Value: "gatekeeper", Grant: "o", AllowInsecure: true}
			if mode == "config" {
				for _, c := range []CredentialHeader{allowed, other} {
					if err := setup.Proxy.SetCredentialEntry(c); err != nil {
						t.Fatal(err)
					}
				}
			} else {
				rc := &RunContextData{Policy: "permissive", Credentials: map[string][]CredentialHeader{host: {allowed, other}}}
				setup.Proxy.SetContextResolver(func(string) (*RunContextData, bool) { return rc, true })
			}
			client := optOutClient(t, setup, "alice")
			next := captureLog(t, setup.Proxy)
			for _, tt := range tests {
				t.Run(scheme+"/"+mode+"/"+tt.name, func(t *testing.T) {
					req, _ := http.NewRequest("GET", up.URL, nil)
					if tt.site != "" {
						req.Header.Set("Sec-Fetch-Site", tt.site)
					}
					switch tt.origin {
					case "":
					case own:
						req.Header.Set("Origin", up.URL)
					case "other scheme":
						req.Header.Set("Origin", map[string]string{"https": "http", "http": "https"}[scheme]+"://"+req.URL.Host)
					default:
						req.Header.Set("Origin", tt.origin)
					}
					page := tt.site != "" || tt.origin != ""
					resp, err := client.Do(req)
					if err != nil {
						t.Fatal(err)
					}
					_, _ = io.Copy(io.Discard, resp.Body)
					resp.Body.Close()
					w := <-got
					if g := w.header.Get("X-Allowed") != ""; g != tt.injected {
						t.Errorf("allowed credential injected = %v, want %v", g, tt.injected)
					}
					if g := w.header.Get("X-Other") != ""; g == page {
						t.Errorf("other credential injected = %v, want %v", g, !page)
					}
					if d := next(); d.AuthInjected != tt.injected || d.InjectionOptOut == tt.injected {
						t.Errorf("log injected = %v, opt-out = %v", d.AuthInjected, d.InjectionOptOut)
					}
				})
			}
		}
	}
}

func TestAllowSameOriginPagesRejectsRequestRules(t *testing.T) {
	for name, c := range map[string]CredentialHeader{
		"match":          {Match: &RequestMatch{Header: "X-Pick"}},
		"token exchange": {Source: SourceConfig{Type: "token-exchange"}},
		"postgres":       {Postgres: &PostgresCredentialConfig{}},
	} {
		c.Host, c.AllowSameOriginPages = "api.example.com", true
		if err := c.ValidateRequestPolicy(); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestPageRequestOnRoute(t *testing.T) {
	tests := []struct {
		name                   string
		allowOptOut, ownPage   bool
		wantStatus, wantOrigin int
	}{
		{"opt-out allowed", true, false, http.StatusOK, 1},
		{"opt-out not allowed", false, false, http.StatusForbidden, 0},
		{"page credential on the host", true, true, http.StatusForbidden, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := newRouteSetup(t, nil)
			s.route(t, Route{ForwardProxyAuth: true})
			s.Proxy.SetAllowInjectionOptOut(tt.allowOptOut)
			err := s.Proxy.SetCredentialEntry(CredentialHeader{Host: "localhost", Name: "Authorization", Value: "gatekeeper", AllowInsecure: true, AllowSameOriginPages: tt.ownPage})
			if err != nil {
				t.Fatal(err)
			}
			for plane, c := range s.planes(t, "alice") {
				req, _ := http.NewRequest("POST", c.origin+"/x", nil)
				req.Header.Set("Origin", c.origin)
				resp, err := c.client.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				resp.Body.Close()
				if resp.StatusCode != tt.wantStatus || len(s.atOrigin) != tt.wantOrigin || len(s.atRelay) != 0 {
					t.Errorf("%s: status = %d, origin got %d requests, route got %d", plane, resp.StatusCode, len(s.atOrigin), len(s.atRelay))
				}
				for len(s.atOrigin) > 0 {
					if got := (<-s.atOrigin).Header.Get("Authorization"); got != "" {
						t.Errorf("%s: origin Authorization = %q", plane, got)
					}
				}
			}
		})
	}
}
