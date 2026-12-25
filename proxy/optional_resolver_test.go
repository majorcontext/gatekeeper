package proxy

import (
	"context"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
)

func optionalIdentity(k hostKeys, skipReason string) CredentialHeader {
	return CredentialHeader{
		Host: k.h, Header: "X-Identity", Grant: "identity", AllowInsecure: true,
		Source: SourceConfig{Type: "token-exchange", SubjectFrom: "proxy-auth", Optional: true},
		Resolver: func(context.Context, *http.Request, *http.Request, string) ([]CredentialHeader, error) {
			if skipReason != "" {
				return nil, &ResolverDeclined{Grant: "identity", SkipReason: skipReason}
			}
			return []CredentialHeader{{Value: "signed-identity"}}, nil
		},
	}
}

func staticFor(k hostKeys, name, value string) CredentialHeader {
	return CredentialHeader{Host: k.h, Name: name, Value: value, Grant: "static", AllowInsecure: true}
}

func TestOptionalResolverHeaderNeverComesFromTheClient(t *testing.T) {
	forged := map[string]string{"X-Identity": "forged", "X_identity": "forged"}
	with := func(extra map[string]string) map[string]string {
		out := maps.Clone(forged)
		maps.Copy(out, extra)
		return out
	}
	for _, tc := range []struct {
		name    string
		creds   func(k hostKeys) []CredentialHeader
		headers map[string]string
		want    map[string]string
	}{
		{
			name:    "success",
			creds:   func(k hostKeys) []CredentialHeader { return []CredentialHeader{optionalIdentity(k, "")} },
			headers: forged,
			want:    map[string]string{"X-Identity": "signed-identity"},
		},
		{
			name: "success, client selects another credential",
			creds: func(k hostKeys) []CredentialHeader {
				return []CredentialHeader{optionalIdentity(k, ""), staticFor(k, "X-Api-Key", "real-key")}
			},
			headers: map[string]string{"X_identity": "forged", "X-Api-Key": "placeholder"},
			want:    map[string]string{"X-Api-Key": "real-key"},
		},
		{
			name: "timeout",
			creds: func(k hostKeys) []CredentialHeader {
				return append([]CredentialHeader{optionalIdentity(k, "timeout")}, companionStatics(k)...)
			},
			headers: forged,
			want:    alwaysInjectWant,
		},
		{
			name:    "decline without another credential",
			creds:   func(k hostKeys) []CredentialHeader { return []CredentialHeader{optionalIdentity(k, "declined")} },
			headers: with(map[string]string{"X-Other": "kept"}),
			want:    map[string]string{"X-Other": "kept"},
		},
		{
			name: "a placeholder still selects a static credential on the same header",
			creds: func(k hostKeys) []CredentialHeader {
				return []CredentialHeader{optionalIdentity(k, "error"), staticFor(k, "X-Identity", "default-identity"), staticFor(k, "X-Api-Key", "real-key")}
			},
			headers: forged,
			want:    map[string]string{"X-Identity": "default-identity"},
		},
		{
			name: "a match selects another credential",
			creds: func(k hostKeys) []CredentialHeader {
				matched := staticFor(k, "X-Api-Key", "real-key")
				matched.Match = &RequestMatch{Header: "X-Api-Key"}
				return []CredentialHeader{optionalIdentity(k, ""), matched}
			},
			headers: with(map[string]string{"X-Api-Key": "placeholder"}),
			want:    map[string]string{"X-Api-Key": "real-key"},
		},
		{
			name:    "a browser page",
			creds:   func(k hostKeys) []CredentialHeader { return []CredentialHeader{optionalIdentity(k, "")} },
			headers: with(map[string]string{"Origin": "https://other.example.com"}),
			want:    map[string]string{"Origin": "https://other.example.com"},
		},
		{
			name:    "a WebSocket upgrade",
			creds:   func(k hostKeys) []CredentialHeader { return []CredentialHeader{optionalIdentity(k, "refused")} },
			headers: with(map[string]string{"Connection": "Upgrade", "Upgrade": "websocket"}),
			want:    map[string]string{"Upgrade": "websocket"},
		},
	} {
		for _, host := range ruleHosts() {
			t.Run(host.name+"/"+tc.name, func(t *testing.T) {
				row := contractRow{name: tc.name, headers: tc.headers, want: tc.want}
				host.apply(&row, func(k hostKeys, _ *atomic.Int32) []CredentialHeader { return tc.creds(k) })
				runRuleRow(t, row)
			})
		}
	}
}

func TestClientHeaderPassesARuleThatIsNotOptional(t *testing.T) {
	row := contractRow{headers: map[string]string{"X-Identity": "client"}, want: map[string]string{"X-Identity": "client"}}
	row.proxy = func(p *Proxy, k hostKeys, _ *atomic.Int32) {
		rule := optionalIdentity(k, "declined")
		rule.Source.Optional = false
		mustSetEntry(p, rule)
	}
	runRuleRow(t, row)
}

func TestOptionalResolverOutrankedByStaticCredential(t *testing.T) {
	row := contractRow{host: "svc.example.com", headers: map[string]string{"X-Identity": "forged"}, want: map[string]string{"X-Api-Key": "real-key"}, plainHTTPOK: true}
	row.proxy = func(p *Proxy, k hostKeys, _ *atomic.Int32) {
		rule := optionalIdentity(k, "")
		rule.Host, rule.AlwaysInject = "*.example.com", true
		mustSetEntry(p, rule)
		mustSetEntry(p, staticFor(k, "X-Api-Key", "real-key"))
	}
	runContractHTTP(t, row.normalized())
}

// Requests that miss the match fall through to the wildcard rule, so the host
// trusts X-Identity and a client must not reach it with its own value by
// satisfying the match.
func TestOptionalWildcardRuleAppliesBesideAMatchOnlyHost(t *testing.T) {
	creds := func(k hostKeys, always bool) map[string][]CredentialHeader {
		rule := optionalIdentity(k, "")
		rule.Host, rule.AlwaysInject = "*.example.com", always
		matched := staticFor(k, "X-Api-Key", "real-key")
		matched.Match = &RequestMatch{Header: "X-Api-Key"}
		return map[string][]CredentialHeader{rule.Host: {rule}, k.h: {matched}}
	}
	for _, tc := range []struct {
		name   string
		always bool
		want   map[string]string
	}{
		{"always_inject", true, map[string]string{"X-Api-Key": "real-key", "X-Identity": "signed-identity"}},
		{"not always_inject", false, map[string]string{"X-Api-Key": "real-key"}},
	} {
		row := contractRow{
			host: "svc.example.com", plainHTTPOK: true, want: tc.want,
			headers: map[string]string{"X-Identity": "forged", "X-Api-Key": "placeholder"},
		}
		t.Run(tc.name+"/proxy", func(t *testing.T) {
			row := row
			row.proxy = func(p *Proxy, k hostKeys, _ *atomic.Int32) {
				for _, entries := range creds(k, tc.always) {
					mustSetEntry(p, entries[0])
				}
			}
			runContractHTTP(t, row.normalized())
		})
		t.Run(tc.name+"/run context", func(t *testing.T) {
			row := row
			row.rc = func(k hostKeys) *RunContextData {
				return &RunContextData{Policy: "permissive", Credentials: creds(k, tc.always)}
			}
			runContractHTTP(t, row.normalized())
		})
	}
}

func TestIdentityStandsInForAnEmptyCredential(t *testing.T) {
	for _, tc := range []struct {
		name       string
		edit       func(rule, shared *CredentialHeader)
		headers    map[string]string
		want       map[string]string
		wantStatus int
	}{
		{
			name:    "the client names the empty credential, so it gets no other one",
			headers: map[string]string{"Authorization": "Bearer placeholder"},
			want:    map[string]string{"X-Identity": "signed-identity"},
		},
		{
			name:    "the client names another credential",
			headers: map[string]string{"X-Api-Key": "placeholder"},
			want:    map[string]string{"X-Api-Key": "real-key", "X-Identity": "signed-identity"},
		},
		{
			name: "the client names none",
			want: map[string]string{"X-Api-Key": "real-key", "X-Identity": "signed-identity"},
		},
		{
			name: "a match selects the empty credential",
			edit: func(_, shared *CredentialHeader) {
				shared.Match = &RequestMatch{Header: "Authorization"}
			},
			headers:    map[string]string{"Authorization": "Bearer placeholder"},
			wantStatus: http.StatusForbidden,
		},
		{
			name:       "the rule is not always_inject",
			edit:       func(rule, _ *CredentialHeader) { rule.AlwaysInject = false },
			headers:    map[string]string{"Authorization": "Bearer placeholder"},
			wantStatus: http.StatusForbidden,
		},
	} {
		for _, host := range ruleHosts() {
			t.Run(host.name+"/"+tc.name, func(t *testing.T) {
				row := contractRow{name: tc.name, headers: tc.headers, want: tc.want, wantStatus: tc.wantStatus}
				host.apply(&row, func(k hostKeys, _ *atomic.Int32) []CredentialHeader {
					rule, shared := optionalIdentity(k, ""), staticFor(k, "Authorization", "")
					rule.AlwaysInject, shared.Unavailable, shared.Empty = true, true, true
					if tc.edit != nil {
						tc.edit(&rule, &shared)
					}
					return []CredentialHeader{rule, shared, staticFor(k, "X-Api-Key", "real-key")}
				})
				runRuleRow(t, row)
			})
		}
	}
}

func TestOptionalIsRefusedWithMatchAndExplicitFallback(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*CredentialHeader)
	}{
		{"match", func(c *CredentialHeader) { c.Match = &RequestMatch{Header: "X-Select"} }},
		{"static_fallback", func(c *CredentialHeader) { c.Source.StaticFallback = "explicit" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rule := optionalIdentity(hostKeys{h: "api.example.com"}, "declined")
			tc.edit(&rule)
			if err := NewProxy().SetCredentialResolverEntry(rule); err == nil || !strings.Contains(err.Error(), tc.name) {
				t.Errorf("SetCredentialResolverEntry() = %v, want an error that names %s", err, tc.name)
			}

			var reached atomic.Bool
			upstream := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached.Store(true) }))
			defer upstream.Close()
			p := NewProxy()
			p.SetContextResolver(func(string) (*RunContextData, bool) {
				return &RunContextData{Policy: "permissive", Credentials: map[string][]CredentialHeader{"127.0.0.1": {rule}}}, true
			})
			req := httptest.NewRequest(http.MethodGet, upstream.URL, nil)
			req.SetBasicAuth("run", "token")
			req.Header.Set("Proxy-Authorization", req.Header.Get("Authorization"))
			req.Header.Del("Authorization")
			req.Header.Set("X-Select", "placeholder")
			req.Header.Set("X-Identity", "forged")
			rec := httptest.NewRecorder()
			p.ServeHTTP(rec, req)
			if reached.Load() || rec.Code != http.StatusBadGateway {
				t.Errorf("run context: status %d, reached upstream %v; want 502 without a request", rec.Code, reached.Load())
			}
		})
	}
}

func TestOptionalResolverOnProxyEndpoints(t *testing.T) {
	for _, tc := range []struct {
		target, skipReason string
		want               []string
		wantLog            string
	}{
		{"/relay/api/v1", "", []string{"signed-identity"}, ""},
		{"/relay/api/v1", "timeout", nil, "timeout"},
		{"/mcp/api", "", nil, ""},
	} {
		t.Run(tc.target+" "+tc.skipReason, func(t *testing.T) {
			var got http.Header
			backend := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { got = r.Header.Clone() }))
			defer backend.Close()
			p := NewProxy()
			mustSetEntry(p, optionalIdentity(hostKeys{h: "127.0.0.1"}, tc.skipReason))
			if err := p.AddRelay("api", backend.URL); err != nil {
				t.Fatal(err)
			}
			p.SetMCPServers([]MCPServerConfig{{Name: "api", URL: backend.URL}})
			var logged RequestLogData
			p.SetLogger(func(d RequestLogData) { logged = d })

			req := httptest.NewRequest(http.MethodPost, tc.target, nil)
			req.Header.Set("X-Identity", "forged")
			req.Header.Set("X_identity", "forged")
			rec := httptest.NewRecorder()
			p.ServeHTTP(rec, req)

			if rec.Code != http.StatusOK || got == nil {
				t.Fatalf("status = %d, body %q", rec.Code, rec.Body)
			}
			if v := got.Values("X-Identity"); !slices.Equal(v, tc.want) {
				t.Errorf("upstream X-Identity = %q, want %q", v, tc.want)
			}
			if v := got.Values("X_identity"); v != nil {
				t.Errorf("upstream X_identity = %q, want none", v)
			}
			if logged.CredentialSkipReason != tc.wantLog {
				t.Errorf("logged skip reason = %q, want %q", logged.CredentialSkipReason, tc.wantLog)
			}
		})
	}
}

func TestOptionalResolverWithInjectionOptOutAndRoute(t *testing.T) {
	s := newRouteSetup(t, nil)
	s.Proxy.SetAuthToken("run-token")
	s.Proxy.SetAllowInjectionOptOut(true)
	mustSetEntry(s.Proxy, optionalIdentity(hostKeys{h: "localhost"}, ""))
	s.route(t, Route{ExceptMethods: []string{http.MethodGet}})
	for _, tc := range []struct {
		user, method string
		at           chan *http.Request
	}{
		{"alice", http.MethodPost, s.atRelay},
		{"alice;inject=off", http.MethodPost, s.atOrigin},
	} {
		for name, plane := range s.planes(t, tc.user) {
			t.Run(tc.user+"/"+name, func(t *testing.T) {
				req, err := http.NewRequest(tc.method, plane.origin+"/v1", strings.NewReader("x"))
				if err != nil {
					t.Fatal(err)
				}
				req.Header.Set("X-Identity", "forged")
				req.Header.Set("Authorization", "Bearer client")
				resp, err := plane.client.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				if v := (<-tc.at).Header.Values("X-Identity"); v != nil {
					t.Errorf("X-Identity = %q, want none", v)
				}
			})
		}
	}
}

func TestOptionalSkipReasonOnInterceptedRequest(t *testing.T) {
	setup := newInterceptTestSetup(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	mustSetEntry(setup.Proxy, optionalIdentity(hostKeys{h: "127.0.0.1"}, "refused"))
	logged := make(chan RequestLogData, 1)
	setup.Proxy.SetLogger(func(d RequestLogData) { logged <- d })
	resp, err := setup.Client.Get(setup.Backend.URL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if d := <-logged; d.CredentialSkipReason != "refused" {
		t.Errorf("logged skip reason = %q, want refused", d.CredentialSkipReason)
	}
}
