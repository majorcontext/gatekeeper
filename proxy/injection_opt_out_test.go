package proxy

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"testing"
)

func optOutClient(t *testing.T, setup *interceptTestSetup, user string) *http.Client {
	t.Helper()
	tr := setup.Client.Transport.(*http.Transport).Clone()
	u := mustParseURL(setup.ProxyServer.URL)
	u.User = url.UserPassword(user, "run-token")
	tr.Proxy = http.ProxyURL(u)
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr}
}

func TestInjectionOptOutForwardsClientCredentials(t *testing.T) {
	resolverCalls := 0
	kinds := map[string]func(p *Proxy, host string) *RunContextData{
		"static credential": func(p *Proxy, host string) *RunContextData {
			p.SetCredentialWithGrant(host, "Authorization", "Bearer gatekeeper", "g")
			return nil
		},
		"resolver": func(p *Proxy, host string) *RunContextData {
			p.SetCredentialResolver(host, func(context.Context, *http.Request, *http.Request, string) ([]CredentialHeader, error) {
				resolverCalls++
				return authCred("Bearer gatekeeper", "g"), nil
			})
			return nil
		},
		"run context": func(_ *Proxy, host string) *RunContextData {
			return &RunContextData{
				Policy:             "permissive",
				Credentials:        map[string][]CredentialHeader{host: authCred("Bearer gatekeeper", "g")},
				ExtraHeaders:       map[string][]ExtraHeader{host: {{Name: "X-Extra", Value: "gatekeeper"}}},
				RemoveHeaders:      map[string][]string{host: {"X-Client"}},
				TokenSubstitutions: map[string]*TokenSubstitution{host: NewTokenSubstitution("client-token", "gatekeeper")},
			}
		},
	}
	for name, configure := range kinds {
		for _, scheme := range []string{"https", "http"} {
			t.Run(name+"/"+scheme, func(t *testing.T) {
				resolverCalls = 0
				setup := newInterceptTestSetup(t, http.NotFoundHandler())
				up, got := newContractUpstream(t, scheme == "https")
				if scheme == "https" {
					setup.Proxy.upstreamCAs.AddCert(up.Certificate())
				}
				setup.Proxy.SetAllowInjectionOptOut(true)
				rc := configure(setup.Proxy, mustParseURL(up.URL).Hostname())
				if rc != nil {
					setup.Proxy.SetContextResolver(func(token string) (*RunContextData, bool) { return rc, token == "run-token" })
				} else {
					setup.Proxy.SetAuthToken("run-token")
				}
				next := captureLog(t, setup.Proxy)

				req, _ := http.NewRequest("GET", up.URL+"/client-token", nil)
				req.Header.Set("Authorization", "Bearer client-token")
				req.Header.Set("X-Client", "kept")
				resp, err := optOutClient(t, setup, "alice@example.com;inject=off").Do(req)
				if err != nil {
					t.Fatal(err)
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					t.Fatalf("status = %d, want 200", resp.StatusCode)
				}

				w := <-got
				want := map[string]string{"Authorization": "Bearer client-token", "X-Client": "kept", "X-Extra": "", "Proxy-Authorization": ""}
				for name, value := range want {
					if g := w.header.Get(name); g != value {
						t.Errorf("upstream %s = %q, want %q", name, g, value)
					}
				}
				if w.path != "/client-token" {
					t.Errorf("upstream path = %q, want it unchanged", w.path)
				}
				if resolverCalls != 0 {
					t.Errorf("resolver ran %d times, want 0", resolverCalls)
				}
				if d := next(); !d.InjectionOptOut || d.AuthInjected || d.UserID != "alice@example.com" {
					t.Errorf("log opt-out = %v, injected = %v, user = %q", d.InjectionOptOut, d.AuthInjected, d.UserID)
				}
			})
		}
	}
}

func TestInjectionOptOutKeepsNetworkPolicy(t *testing.T) {
	setup := newInterceptTestSetup(t, http.NotFoundHandler())
	setup.Proxy.SetAllowInjectionOptOut(true)
	if err := setup.Proxy.SetNetworkPolicy("strict", []string{"allowed.example.com"}, nil); err != nil {
		t.Fatal(err)
	}
	up, got := newContractUpstream(t, false)
	resp, err := optOutClient(t, setup, "alice;inject=off").Get(up.URL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusProxyAuthRequired || len(got) != 0 {
		t.Errorf("status = %d, upstream requests = %d; want 407 and 0", resp.StatusCode, len(got))
	}
}

func TestInjectionOptOutRefusedByDefault(t *testing.T) {
	setup := newInterceptTestSetup(t, http.NotFoundHandler())
	next := captureLog(t, setup.Proxy)
	up, got := newContractUpstream(t, false)
	resp, err := optOutClient(t, setup, "alice;inject=off").Get(up.URL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || resp.Header.Get("X-Gatekeeper-Blocked") != "injection-opt-out" {
		t.Errorf("status = %d, blocked = %q", resp.StatusCode, resp.Header.Get("X-Gatekeeper-Blocked"))
	}
	if len(got) != 0 {
		t.Error("the refused request reached the upstream")
	}
	if d := next(); !d.Denied || d.Host != "127.0.0.1" {
		t.Errorf("log denied = %v, host = %q", d.Denied, d.Host)
	}

	if _, err := optOutClient(t, setup, "alice;inject=off").Get(setup.Backend.URL); err == nil {
		t.Error("CONNECT with a refused opt-out succeeded")
	}
	if d := next(); !d.Denied || d.RequestType != "connect" || d.Host != "127.0.0.1" {
		t.Errorf("CONNECT log denied = %v, type = %q, host = %q", d.Denied, d.RequestType, d.Host)
	}
}
