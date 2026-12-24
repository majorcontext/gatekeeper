package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

type routeSetup struct {
	*interceptTestSetup
	origin, plainOrigin *httptest.Server // both named localhost
	relay               *httptest.Server // named 127.0.0.1
	atOrigin, atRelay   chan *http.Request
}

func newRouteSetup(t *testing.T, relay http.HandlerFunc) *routeSetup {
	t.Helper()
	s := &routeSetup{atOrigin: make(chan *http.Request, 8), atRelay: make(chan *http.Request, 8)}
	s.interceptTestSetup = newInterceptTestSetup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.atRelay <- r.Clone(context.Background())
		if relay != nil {
			relay(w, r)
		}
	}))
	s.relay = s.Backend
	origin := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { s.atOrigin <- r.Clone(context.Background()) })
	cert, err := s.CA.GenerateCert("localhost")
	if err != nil {
		t.Fatal(err)
	}
	s.origin = httptest.NewUnstartedServer(origin)
	s.origin.TLS = &tls.Config{Certificates: []tls.Certificate{*cert}}
	s.origin.StartTLS()
	t.Cleanup(s.origin.Close)
	s.plainOrigin = httptest.NewServer(origin)
	t.Cleanup(s.plainOrigin.Close)
	s.Proxy.upstreamCAs.AppendCertsFromPEM(s.CA.certPEM)
	t.Cleanup(s.Proxy.CloseIdleConnections)
	return s
}

func (s *routeSetup) route(t *testing.T, routes ...Route) {
	t.Helper()
	for i := range routes {
		routes[i].Host = "localhost"
		if routes[i].Upstream == "" {
			routes[i].Upstream = s.relay.URL + "/some/prefix"
		}
	}
	if err := s.Proxy.SetRoutes(routes); err != nil {
		t.Fatal(err)
	}
}

// planes returns a client and an origin URL for each way a client can reach
// an original host through the proxy.
func (s *routeSetup) planes(t *testing.T, user string) map[string]struct {
	client *http.Client
	origin string
} {
	h1 := optOutClient(t, s.interceptTestSetup, user)
	h2 := optOutClient(t, s.interceptTestSetup, user)
	h2.Transport.(*http.Transport).ForceAttemptHTTP2 = true
	type plane = struct {
		client *http.Client
		origin string
	}
	named := func(u string) string { return strings.Replace(u, "127.0.0.1", "localhost", 1) }
	planes := map[string]plane{
		"intercept h1": {h1, named(s.origin.URL)},
		"intercept h2": {h2, named(s.origin.URL)},
		"absolute URI": {h1, named(s.plainOrigin.URL)},
	}
	for name, p := range planes {
		p.client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		planes[name] = p
	}
	return planes
}

func TestRouteSelectsRequests(t *testing.T) {
	const relay, origin, refused = "relay", "origin", "refused"
	rows := []struct{ method, path, override, want string }{
		{"GET", "/repos/a", "", origin},
		{"HEAD", "/repos/a", "", origin},
		{"GET", "/repos/a%2Fb/", "", origin},
		{"POST", "/repos/a", "", relay},
		{"PROPFIND", "/repos/a", "", relay},
		{"get", "/repos/a", "", relay},
		{"GET", "/repos/a", "DELETE", relay},
		{"GET", "/graphql", "", relay},
		{"GET", "/graphql/", "", relay},
		{"GET", "/GraphQL", "", relay},
		{"GET", "/%67raphql", "", relay},
		{"GET", "/graphql/x", "", relay},
		{"GET", "/v1/items", "", relay},
		{"GET", "/v1", "", relay},
		{"GET", "/v10/items", "", origin},
		{"GET", "//graphql", "", refused},
		{"GET", "/%2567raphql", "", refused},
		{"GET", "/%2Fgraphql", "", refused},
		{"GET", "/%5Cgraphql", "", refused},
		{"GET", "/;x/graphql", "", refused},
		{"GET", "/%C2%A0graphql", "", refused},
		{"GET", "/x/../graphql", "", refused},
		{"GET", "/x/%2e%2E/graphql", "", refused},
		{"GET", "/x/%252e%252e/graphql", "", refused},
		{"GET", "/x/..%2Fgraphql", "", refused},
		{"GET", "/x/..%5Cgraphql", "", refused},
		{"GET", "/x/..;y/graphql", "", refused},
		{"POST", "/x/../../other", "", refused},
	}
	s := newRouteSetup(t, nil)
	s.route(t, Route{ExceptMethods: []string{"GET", "HEAD"}}, Route{Paths: []string{"/graphql", "/v1/"}})
	for name, plane := range s.planes(t, "alice") {
		for _, row := range rows {
			t.Run(name+"/"+row.method+" "+row.path+" "+row.override, func(t *testing.T) {
				req, err := http.NewRequest(row.method, plane.origin+row.path+"?q=1;2", nil)
				if err != nil {
					t.Fatal(err)
				}
				if row.override != "" {
					req.Header.Set("X-HTTP-Method-Override", row.override)
				}
				resp, err := plane.client.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				resp.Body.Close()
				got := refused
				select {
				case r := <-s.atRelay:
					got = relay
					if want := "/some/prefix" + row.path + "?q=1;2"; r.RequestURI != want {
						t.Errorf("relay request URI = %q, want %q", r.RequestURI, want)
					}
				case <-s.atOrigin:
					got = origin
				default:
					if resp.StatusCode != http.StatusForbidden || resp.Header.Get("X-Gatekeeper-Blocked") != "route" {
						t.Errorf("status = %d, blocked = %q", resp.StatusCode, resp.Header.Get("X-Gatekeeper-Blocked"))
					}
				}
				if got != row.want {
					t.Errorf("went to %s, want %s", got, row.want)
				}
			})
		}
	}
}

func TestRoutedRequestCarriesNoHostCredential(t *testing.T) {
	configs := map[string]func(p *Proxy, fail func(), origins ...string){
		"resolver": func(p *Proxy, fail func(), _ ...string) {
			p.SetAuthToken("run-token")
			p.SetCredentialResolverWithStripHeaders("localhost", func(context.Context, *http.Request, *http.Request, string) ([]CredentialHeader, error) {
				fail()
				return authCred("Bearer host-secret", "g"), nil
			}, "X-Subject")
		},
		"static": func(p *Proxy, _ func(), _ ...string) {
			p.SetAuthToken("run-token")
			p.SetCredentialWithGrant("localhost", "X-Api-Key", "host-secret", "g")
			p.SetCredentialResolverWithStripHeaders("localhost", nil, "X-Subject")
		},
		"run context": func(p *Proxy, fail func(), origins ...string) {
			rc := &RunContextData{
				Policy: "permissive",
				Credentials: map[string][]CredentialHeader{"localhost": {
					{Name: "Authorization", Value: "Bearer host-secret", Grant: "g"},
					{Source: SourceConfig{Type: "token-exchange", SubjectHeader: "X-Subject"}, Resolver: func(context.Context, *http.Request, *http.Request, string) ([]CredentialHeader, error) {
						fail()
						return nil, nil
					}},
				}},
				ExtraHeaders:       map[string][]ExtraHeader{"localhost": {{Name: "X-Extra", Value: "host-secret"}}},
				TokenSubstitutions: map[string]*TokenSubstitution{"localhost": NewTokenSubstitution("placeholder", "host-secret")},
			}
			for _, origin := range origins {
				rc.MCPServers = append(rc.MCPServers, MCPServerConfig{URL: strings.Replace(origin, "127.0.0.1", "localhost", 1), Auth: &MCPAuthConfig{Grant: "g", Header: "X-Api-Key", AllowInsecure: true}})
			}
			p.SetContextResolver(func(token string) (*RunContextData, bool) { return rc, token == "run-token" })
		},
	}
	for name, configure := range configs {
		for _, forward := range []bool{true, false} {
			s := newRouteSetup(t, nil)
			configure(s.Proxy, func() { t.Errorf("%s: the resolver of the original host ran", name) }, s.origin.URL, s.plainOrigin.URL)
			s.route(t, Route{ForwardProxyAuth: forward})
			next := captureLog(t, s.Proxy)
			for plane, c := range s.planes(t, "alice") {
				t.Run(name+"/"+plane, func(t *testing.T) {
					req, _ := http.NewRequest("POST", c.origin+"/placeholder", strings.NewReader("placeholder"))
					for _, h := range []string{"Authorization", "X-Subject", "Forwarded", "X-Forwarded-Host", "X_Forwarded_Host", "X-Forwarded-Proto", "X-Forwarded-For"} {
						req.Header[h] = []string{"client-sent"}
					}
					req.Header.Set("X-Api-Key", "gatekeeper-stub-g")
					req.Header.Set("Content-Type", "text/plain")
					if plane != "intercept h2" {
						req.Header.Set("Connection", "X-Forwarded-Host, Authorization")
					}
					resp, err := c.client.Do(req)
					if err != nil {
						t.Fatal(err)
					}
					resp.Body.Close()
					if len(s.atRelay) != 1 || len(s.atOrigin) != 0 {
						t.Fatalf("relay got %d requests, origin got %d; want 1 and 0", len(s.atRelay), len(s.atOrigin))
					}
					r := <-s.atRelay
					user, pass, ok := r.BasicAuth()
					if ok != forward || (forward && (user != "alice" || pass != "run-token")) {
						t.Errorf("relay Basic auth = %q, ok = %v, want forwarded = %v", user, ok, forward)
					}
					u := mustParseURL(c.origin)
					if got := r.Header.Get("X-Forwarded-Host"); got != u.Host {
						t.Errorf("X-Forwarded-Host = %q, want %q", got, u.Host)
					}
					if got := r.Header.Get("X-Forwarded-Proto"); got != u.Scheme {
						t.Errorf("X-Forwarded-Proto = %q, want %q", got, u.Scheme)
					}
					for h, values := range r.Header {
						if v := strings.Join(values, ","); strings.Contains(v, "client-sent") || strings.Contains(v, "host-secret") {
							t.Errorf("relay got %s: %s", h, v)
						}
					}
					if r.URL.Path != "/some/prefix/placeholder" {
						t.Errorf("relay path = %q", r.URL.Path)
					}
					d := next()
					if d.RouteUpstream != mustParseURL(s.relay.URL).Host || d.AuthInjected || d.UserID != "alice" || d.StatusCode != 200 {
						t.Errorf("log route = %q, injected = %v, user = %q, status = %d", d.RouteUpstream, d.AuthInjected, d.UserID, d.StatusCode)
					}
					if string(d.RequestBody) != "placeholder" {
						t.Errorf("log request body = %q", d.RequestBody)
					}
					if d.RequestHeaders.Get("Proxy-Authorization") != "" || d.RequestHeaders.Get("Authorization") != "client-sent" {
						t.Error("log headers hold the proxy password")
					}
				})
			}
		}
	}
}

func TestRouteNeverFallsBack(t *testing.T) {
	rows := map[string]struct {
		configure  func(s *routeSetup)
		wantStatus int
	}{
		"upstream down": {func(s *routeSetup) { s.relay.Close() }, http.StatusBadGateway},
		"upstream certificate unknown": {func(s *routeSetup) {
			s.Proxy.SetUpstreamCAs(nil)
		}, http.StatusBadGateway},
		"redirect": {func(*routeSetup) {}, http.StatusTemporaryRedirect},
	}
	for name, row := range rows {
		s := newRouteSetup(t, func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://localhost/next", http.StatusTemporaryRedirect)
		})
		s.route(t, Route{})
		row.configure(s)
		for plane, c := range s.planes(t, "alice") {
			t.Run(name+"/"+plane, func(t *testing.T) {
				resp, err := c.client.Post(c.origin+"/x", "text/plain", strings.NewReader("x"))
				if err != nil {
					t.Fatal(err)
				}
				body, _ := io.ReadAll(resp.Body)
				resp.Body.Close()
				if resp.StatusCode != row.wantStatus || len(s.atOrigin) != 0 {
					t.Errorf("status = %d, want %d; origin got %d requests", resp.StatusCode, row.wantStatus, len(s.atOrigin))
				}
				if row.wantStatus == http.StatusBadGateway && !strings.Contains(string(body), "route for localhost") {
					t.Errorf("body = %q, want it to name the route", body)
				}
			})
		}
	}
}

func TestInjectionOptOutSkipsRoute(t *testing.T) {
	s := newRouteSetup(t, nil)
	s.route(t, Route{ForwardProxyAuth: true})
	s.Proxy.SetAllowInjectionOptOut(true)
	for plane, c := range s.planes(t, "alice;inject=off") {
		t.Run(plane, func(t *testing.T) {
			req, _ := http.NewRequest("POST", c.origin+"/x", nil)
			req.Header.Set("Authorization", "Bearer own")
			resp, err := c.client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if len(s.atOrigin) != 1 || len(s.atRelay) != 0 {
				t.Fatalf("origin got %d requests, relay got %d; want 1 and 0", len(s.atOrigin), len(s.atRelay))
			}
			if got := (<-s.atOrigin).Header.Get("Authorization"); got != "Bearer own" {
				t.Errorf("origin Authorization = %q", got)
			}
		})
	}
}

func TestRouteCarriesUpgrade(t *testing.T) {
	s := newRouteSetup(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Upgrade") != "websocket" {
			return
		}
		conn, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		_, _ = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
		line, _ := rw.ReadString('\n')
		_, _ = io.WriteString(conn, "echo "+line)
	})
	s.route(t, Route{})
	for plane, c := range s.planes(t, "alice") {
		if plane == "intercept h2" {
			continue
		}
		t.Run(plane, func(t *testing.T) {
			req, _ := http.NewRequest("GET", c.origin+"/ws", nil)
			req.Header.Set("Connection", "Upgrade")
			req.Header.Set("Upgrade", "websocket")
			resp, err := c.client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusSwitchingProtocols || len(s.atOrigin) != 0 {
				t.Fatalf("status = %d, origin got %d requests", resp.StatusCode, len(s.atOrigin))
			}
			conn := resp.Body.(io.ReadWriteCloser)
			_, _ = io.WriteString(conn, "hi\n")
			if line, _ := bufio.NewReader(conn).ReadString('\n'); line != "echo hi\n" {
				t.Errorf("read %q through the upgraded connection", line)
			}
		})
	}
}

func TestRouteRefusesPathsAroundIt(t *testing.T) {
	origin := func(s *routeSetup) *url.URL {
		return mustParseURL(strings.Replace(s.plainOrigin.URL, "127.0.0.1", "localhost", 1))
	}
	rows := map[string]struct {
		request     func(s *routeSetup) *http.Request
		wantStatus  int
		wantBlocked string
	}{
		"CONNECT without a CA": {func(s *routeSetup) *http.Request {
			s.Proxy.SetCA(nil)
			return httptest.NewRequest("CONNECT", origin(s).Host, nil)
		}, http.StatusForbidden, "route"},
		"relay endpoint": {func(s *routeSetup) *http.Request {
			if err := s.Proxy.AddRelay("api", origin(s).String()); err != nil {
				t.Fatal(err)
			}
			return httptest.NewRequest("POST", "/relay/api/x", nil)
		}, http.StatusForbidden, "route"},
		"MCP endpoint": {func(s *routeSetup) *http.Request {
			s.Proxy.SetMCPServers([]MCPServerConfig{{Name: "api", URL: origin(s).String()}})
			return httptest.NewRequest("POST", "/mcp/api", strings.NewReader("{}"))
		}, http.StatusForbidden, "route"},
		"host denied by network policy": {func(s *routeSetup) *http.Request {
			if err := s.Proxy.SetNetworkPolicy("strict", []string{"127.0.0.1"}, nil); err != nil {
				t.Fatal(err)
			}
			return httptest.NewRequest("POST", origin(s).String(), nil)
		}, http.StatusProxyAuthRequired, "request-rule"},
	}
	for name, row := range rows {
		t.Run(name, func(t *testing.T) {
			s := newRouteSetup(t, nil)
			s.route(t, Route{ExceptMethods: []string{"GET"}})
			req := row.request(s)
			w := httptest.NewRecorder()
			s.Proxy.ServeHTTP(w, req)
			if w.Code != row.wantStatus || w.Header().Get("X-Gatekeeper-Blocked") != row.wantBlocked {
				t.Errorf("status = %d, blocked = %q, body = %q", w.Code, w.Header().Get("X-Gatekeeper-Blocked"), w.Body)
			}
			if len(s.atOrigin)+len(s.atRelay) != 0 {
				t.Errorf("origin got %d requests, relay got %d; want none", len(s.atOrigin), len(s.atRelay))
			}
		})
	}
}

func TestRouteMatchesCanonicalHost(t *testing.T) {
	for host, target := range map[string]string{
		"api.example.com.":     "http://api.example.com/",
		"b\u00fccher.example":  "http://xn--bcher-kva.example/",
		"api\u3002example.com": "http://API.example.com./",
	} {
		t.Run(host, func(t *testing.T) {
			s := newRouteSetup(t, nil)
			if err := s.Proxy.SetRoutes([]Route{{Host: host, Upstream: s.relay.URL}}); err != nil {
				t.Fatal(err)
			}
			s.Proxy.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("POST", target, nil))
			if len(s.atRelay) != 1 {
				t.Errorf("a request to %s did not reach the relay", target)
			}
			if err := ValidateRoutes([]Route{{Host: host, Upstream: target}}); err == nil {
				t.Error("an upstream on the routed host was accepted")
			}
		})
	}
}

func TestRoutedResponseReplacedByTransformer(t *testing.T) {
	s := newRouteSetup(t, nil)
	s.route(t, Route{})
	s.Proxy.AddResponseTransformer("localhost", func(any, any) (any, bool) {
		return &http.Response{
			StatusCode: http.StatusUnauthorized,
			Header:     http.Header{"Content-Type": {"text/plain"}},
			Body:       io.NopCloser(strings.NewReader("no")),
		}, true
	})
	next := captureLog(t, s.Proxy)
	resp, err := s.planes(t, "alice")["intercept h1"].client.Post(strings.Replace(s.origin.URL, "127.0.0.1", "localhost", 1), "text/plain", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if d := next(); d.StatusCode != http.StatusUnauthorized {
		t.Errorf("logged status = %d, want 401", d.StatusCode)
	}
}
