package gatekeeper

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"go.majorcontext.com/gatekeeper/proxy"
)

func TestConfigRoutesValidation(t *testing.T) {
	const tls = "tls: {ca_cert: ca.crt, ca_key: ca.key}\n"
	const a, up = "host: api.example.com", "upstream: https://relay.example.com/some/prefix"
	rows := []struct {
		name, yaml, wantErr string
	}{
		{"methods and paths", tls + "routes: [{" + a + ", except_methods: [GET, HEAD], " + up + "}, {" + a + ", paths: [/graphql], " + up + "}]", ""},
		{"disjoint paths to two upstreams", tls + "routes: [{" + a + ", paths: [/a], " + up + "}, {" + a + ", paths: [/b], upstream: 'http://relay.internal:8080'}]", ""},
		{"wider path after a path with a slash", tls + "routes: [{" + a + ", paths: [/v1/], " + up + "}, {" + a + ", paths: [/v1], " + up + "}]", ""},
		{"no CA", "routes: [{" + a + ", " + up + "}]", "routes require tls.ca_cert and tls.ca_key"},
		{"no host", tls + "routes: [{" + up + "}]", "host is required"},
		{"wildcard host", tls + "routes: [{host: '*.example.com', " + up + "}]", "one exact host name"},
		{"host with a port", tls + "routes: [{host: 'api.example.com:443', " + up + "}]", "without a port"},
		{"no upstream", tls + "routes: [{" + a + "}]", "upstream is required"},
		{"relative upstream", tls + "routes: [{" + a + ", upstream: relay.example.com}]", "absolute http:// or https://"},
		{"upstream with a password", tls + "routes: [{" + a + ", upstream: 'https://u:hunter2@relay.example.com'}]", "username or password"},
		{"upstream with a query", tls + "routes: [{" + a + ", upstream: 'https://relay.example.com/?a=b'}]", "query"},
		{"upstream is the routed host", tls + "routes: [{" + a + ", upstream: 'https://API.example.com/x'}]", "is a routed host"},
		{"lower-case method", tls + "routes: [{" + a + ", except_methods: [get], " + up + "}]", "upper-case"},
		{"encoded path", tls + "routes: [{" + a + ", paths: [/%67raphql], " + up + "}]", "plain path prefix"},
		{"root path", tls + "routes: [{" + a + ", paths: [/], " + up + "}]", "plain path prefix"},
		{"duplicate", tls + "routes: [{" + a + ", " + up + "}, {host: API.example.com, " + up + "}]", "already matches"},
		{"covered path", tls + "routes: [{" + a + ", paths: [/graphql], " + up + "}, {" + a + ", paths: [/GraphQL/v2], " + up + "}]", "already matches"},
		{"overlap with another upstream", tls + "routes: [{" + a + ", except_methods: [GET], " + up + "}, {" + a + ", paths: [/graphql], upstream: 'https://other.example.com'}]", "differ in upstream"},
		{"overlap with other auth", tls + "routes: [{" + a + ", except_methods: [GET], " + up + "}, {" + a + ", paths: [/graphql], " + up + ", forward_proxy_auth: true}]", "forward_proxy_auth"},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			_, err := ParseConfig([]byte(row.yaml))
			if row.wantErr == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), row.wantErr) {
				t.Fatalf("error = %v, want it to contain %q", err, row.wantErr)
			}
			if strings.Contains(err.Error(), "hunter2") {
				t.Errorf("error leaks the password: %v", err)
			}
		})
	}
}

func TestConfiguredRouteServesAndLogs(t *testing.T) {
	relay := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, pass, _ := r.BasicAuth(); pass != "proxy-password" {
			w.WriteHeader(http.StatusUnauthorized)
		}
	}))
	defer relay.Close()
	dir := t.TempDir()
	if _, err := proxy.NewCA(dir); err != nil {
		t.Fatal(err)
	}
	var logs syncLogBuffer
	cfg := &Config{
		Proxy:  ProxyConfig{Host: "127.0.0.1", AuthToken: "proxy-password"},
		TLS:    TLSConfig{CACert: dir + "/ca.crt", CAKey: dir + "/ca.key"},
		Routes: []RouteConfig{{Route: proxy.Route{Host: "api.example.com", Upstream: relay.URL + "/secret-prefix", ForwardProxyAuth: true}}},
	}
	srv, err := New(context.Background(), cfg, Options{Logger: slog.New(slog.NewJSONHandler(&logs, nil))})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = srv.Start(ctx) }()
	waitForProxy(t, srv, 2*time.Second)

	proxyURL := &url.URL{Scheme: "http", Host: srv.ProxyAddr(), User: url.UserPassword("alice", "proxy-password")}
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL), DisableKeepAlives: true}}
	resp, err := client.Post("http://api.example.com/x", "text/plain", strings.NewReader("x"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("status = %d, want 200 from the relay", resp.StatusCode)
	}
	got := logs.String()
	if want := `"route_upstream":"` + strings.TrimPrefix(relay.URL, "http://") + `"`; !strings.Contains(got, want) {
		t.Errorf("request log has no %s: %s", want, got)
	}
	if strings.Contains(got, "proxy-password") || strings.Contains(got, "secret-prefix") {
		t.Errorf("request log leaks route details: %s", got)
	}
}

func TestRouteUpstreamEnv(t *testing.T) {
	const name = "TEST_ROUTE_UPSTREAM"
	serve := func(body string) *httptest.Server {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(body)) }))
		t.Cleanup(srv.Close)
		return srv
	}
	origin, relay := serve("origin"), serve("relay")
	relayURL := strings.Replace(relay.URL, "127.0.0.1", "localhost", 1)
	dir := t.TempDir()
	if _, err := proxy.NewCA(dir); err != nil {
		t.Fatal(err)
	}
	tls := "tls: {ca_cert: " + dir + "/ca.crt, ca_key: " + dir + "/ca.key}\n"
	const route = "host: 127.0.0.1, upstream_env: " + name
	const other = "{host: 127.0.0.1, paths: [/a], upstream: 'https://other.example.com'}"
	rows := []struct {
		name, yaml, env, want, wantErr string
	}{
		{"unset, no CA", "routes: [{" + route + "}]", "", "origin", ""},
		{"unset, two routes on one variable", "routes: [{" + route + ", except_methods: [GET]}, {" + route + ", paths: [/a]}]", "", "origin", ""},
		{"unset, covered route", tls + "routes: [{" + route + "}, " + other + "]", "", "", "already matches"},
		{"unset, conflict", tls + "routes: [{" + route + ", except_methods: [GET]}, " + other + "]", "", "", "differ in upstream"},
		{"unset, bad host", "routes: [{host: '*.example.com', upstream_env: " + name + "}]", "", "", "one exact host name"},
		{"unset, bad path", "routes: [{" + route + ", paths: [a]}]", "", "", "plain path prefix"},
		{"unset, bad method", "routes: [{" + route + ", except_methods: [get]}]", "", "", "upper-case"},
		{"set", tls + "routes: [{" + route + "}]", relayURL, "relay", ""},
		{"set, no CA", "routes: [{" + route + "}]", relayURL, "", "routes require tls.ca_cert"},
		{"set, conflict", tls + "routes: [{" + route + "}, " + other + "]", relayURL, "", "already matches"},
		{"password", tls + "routes: [{" + route + "}]", "https://u:hunter2@localhost", "", name},
		{"bad host", tls + "routes: [{" + route + "}]", "https://hunter2..example.com", "", name},
		{"routed host", tls + "routes: [{" + route + "}, {host: hunter2.example.com, upstream: 'https://other.example.com'}]", "https://hunter2.example.com", "", "is a routed host"},
		{"both", "routes: [{" + route + ", upstream: 'https://other.example.com'}]", "", "", "not both"},
		{"neither", "routes: [{host: 127.0.0.1}]", "", "", "upstream is required"},
		{"no host", "routes: [{upstream_env: " + name + "}]", "", "", "host is required"},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			t.Setenv(name, row.env)
			var logs syncLogBuffer
			var srv *Server
			cfg, err := ParseConfig([]byte(row.yaml))
			if err == nil {
				srv, err = New(context.Background(), cfg, Options{Logger: slog.New(slog.NewJSONHandler(&logs, nil))})
			}
			if row.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), row.wantErr) {
					t.Fatalf("error = %v, want it to contain %q", err, row.wantErr)
				}
				if row.env != "" && strings.Contains(err.Error(), "hunter2") {
					t.Errorf("error quotes the value: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			srv.proxy.ServeHTTP(w, httptest.NewRequest("POST", origin.URL+"/x", nil))
			if w.Body.String() != row.want {
				t.Errorf("answered by %q, want %q", w.Body, row.want)
			}
			off := `"level":"INFO","msg":"route is off: upstream_env is empty","host":"127.0.0.1","upstream_env":"` + name + `"`
			want := 0
			if row.env == "" {
				want = strings.Count(row.yaml, name)
			}
			if got := strings.Count(logs.String(), off); got != want {
				t.Errorf("log has %d route-off lines, want %d: %s", got, want, logs.String())
			}
		})
	}
}
