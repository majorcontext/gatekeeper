package proxy

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestDefaultUserLogsInRequestsWithoutPassword(t *testing.T) {
	up, _ := newContractUpstream(t, false)
	for _, tc := range []struct {
		name, defaultUser, login, target string
		status                           int
		user                             string
	}{
		{"no login", "box", "", up.URL, http.StatusOK, "box"},
		{"username only", "box", "Basic " + basicAuth("alice", ""), up.URL, http.StatusOK, "alice"},
		{"opt-out only", "box", "Basic " + basicAuth(";inject=off", ""), up.URL, http.StatusOK, "box"},
		{"full login", "box", "Basic " + basicAuth("alice", "run-token"), up.URL, http.StatusOK, "alice"},
		{"wrong password", "box", "Basic " + basicAuth("alice", "other"), up.URL, http.StatusProxyAuthRequired, ""},
		{"unknown scheme", "box", "Digest x", up.URL, http.StatusProxyAuthRequired, ""},
		{"direct request", "box", "", "/", http.StatusProxyAuthRequired, ""},
		{"login required", "", "", up.URL, http.StatusProxyAuthRequired, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := NewProxy()
			p.SetAuthToken("run-token")
			p.SetAllowInjectionOptOut(true)
			if err := p.SetDelegateAuth(true); err != nil {
				t.Fatal(err)
			}
			if err := p.SetDefaultUser(tc.defaultUser); err != nil {
				t.Fatal(err)
			}
			var user string
			p.SetLogger(func(d RequestLogData) { user = d.UserID })
			r := httptest.NewRequest(http.MethodGet, tc.target, nil)
			if tc.login != "" {
				r.Header.Set("Proxy-Authorization", tc.login)
			}
			w := httptest.NewRecorder()
			p.ServeHTTP(w, r)
			if w.Code != tc.status || user != tc.user {
				t.Errorf("status = %d, user = %q, want %d, %q", w.Code, user, tc.status, tc.user)
			}
		})
	}
}

func TestDefaultUserLogsInConnect(t *testing.T) {
	setup := newInterceptTestSetup(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	setup.Proxy.SetAuthToken("run-token")
	if err := setup.Proxy.SetDefaultUser("box"); err != nil {
		t.Fatal(err)
	}
	next := captureLog(t, setup.Proxy)
	resp, err := setup.Client.Get(setup.Backend.URL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if got := next(); resp.StatusCode != http.StatusOK || got.UserID != "box" {
		t.Errorf("status = %d, user = %q, want 200, box", resp.StatusCode, got.UserID)
	}
}

func TestDefaultUserPostgresAsksForNoPassword(t *testing.T) {
	const host = "db.test.local"
	fake := startFakePostgres(t, host, "app", "real-password")
	p, ca := newTestProxyWithCA(t)
	p.SetUpstreamCAs(fake.certPool)
	p.SetAuthToken("run-token")
	if err := p.SetDefaultUser("box"); err != nil {
		t.Fatal(err)
	}
	p.SetContextResolver(func(token string) (*RunContextData, bool) {
		rc := &RunContextData{RunID: "run-1", postgresResolvers: []postgresResolverEntry{{Pattern: host, Resolver: NewStaticPostgresResolver("real-password")}}}
		return rc, token == "run-token"
	})
	next := captureLog(t, p)
	srv := newTestPostgresListener(t, p)
	srv.dialUpstream = func(context.Context, string) (string, error) { return fake.addr, nil }

	for name, password := range map[string]string{"no password": "", "old login": "run-token"} {
		t.Run(name, func(t *testing.T) {
			conn, err := connectThroughGatekeeper(t, srv, caTrustPool(t, ca), host, "app", "appdb", password)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := conn.Exec(context.Background(), "SELECT 1").ReadAll(); err != nil {
				t.Error(err)
			}
			conn.Close(context.Background())
			if got := next().RunID; got != "run-1" {
				t.Errorf("run ID = %q, want run-1", got)
			}
		})
	}
}

func TestDefaultUserNeedsAuthToken(t *testing.T) {
	if err := NewProxy().SetDefaultUser("box"); err == nil {
		t.Error("SetDefaultUser without an auth token succeeded, want an error")
	}
}
