package proxy

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestRequestTimings(t *testing.T) {
	const wait = 30 * time.Millisecond
	slow := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { time.Sleep(wait) })
	plain := httptest.NewServer(slow)
	defer plain.Close()
	for _, tc := range []struct {
		name             string
		tunnel, resolves bool
		routes           func(host string) []Route
	}{
		{name: "intercepted", tunnel: true, resolves: true},
		{name: "plain HTTP", resolves: true},
		{name: "routed", tunnel: true, routes: func(host string) []Route {
			return []Route{{Host: host, Upstream: strings.Replace(plain.URL, "127.0.0.1", "localhost", 1)}}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setup := newInterceptTestSetup(t, slow)
			target := plain.URL
			if tc.tunnel {
				target = setup.Backend.URL
			}
			setup.Proxy.SetCredentialResolver(setup.BackendHost, func(context.Context, *http.Request, *http.Request, string) ([]CredentialHeader, error) {
				time.Sleep(wait)
				return nil, nil
			})
			if tc.routes != nil {
				if err := setup.Proxy.SetRoutes(tc.routes(setup.BackendHost)); err != nil {
					t.Fatal(err)
				}
			}
			next := captureLog(t, setup.Proxy)
			for _, first := range []bool{true, false} {
				resp, err := setup.Client.Get(target)
				if err != nil {
					t.Fatal(err)
				}
				resp.Body.Close()
				got := next().Timings
				if (got.TunnelSetup > 0) != (tc.tunnel && first) || (got.Credentials >= wait) != tc.resolves ||
					got.UpstreamConnect <= 0 || got.UpstreamReused == first || got.UpstreamFirstByte < wait {
					t.Errorf("first request %v: timings = %+v", first, got)
				}
			}
		})
	}
}
