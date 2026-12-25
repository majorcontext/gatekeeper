package gatekeeper

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"go.majorcontext.com/gatekeeper/proxy"
	"go.opentelemetry.io/otel"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
)

const optionalConfig = `
credentials:
  - host: 127.0.0.1
    header: CF-Access-Client-Id
    grant: access-id
    always_inject: true
    allow_insecure: true
    source: {type: static, value: access-id}
  - host: 127.0.0.1
    header: CF-Access-Client-Secret
    grant: access-secret
    always_inject: true
    allow_insecure: true
    source: {type: static, value: access-secret-value}
  - host: 127.0.0.1
    grant: vendor
    allow_insecure: true
    source: {type: static, value: vendor-token}
  - host: 127.0.0.1
    header: X-Identity
    grant: identity
    always_inject: true
    allow_insecure: true
    source:
      type: token-exchange
      endpoint: STS_URL
      client_id: gk
      client_secret: gk-secret
      subject_from: proxy-auth
      bot_subject: "-"
      resource: https://api.example.com
      OPTIONAL
`

func TestOptionalTokenExchange_EndToEnd(t *testing.T) {
	const optional = "optional: true"
	statics := map[string]string{"Authorization": "Bearer vendor-token", "Cf-Access-Client-Id": "access-id", "Cf-Access-Client-Secret": "access-secret-value"}
	withIdentity := maps.Clone(statics)
	withIdentity["X-Identity"] = "Bearer signed-identity"

	for _, tc := range []struct {
		name, option, user string
		stsStatus          int
		stsBody            string
		headers            map[string]string
		want               map[string]string // nil means the request never reaches the host
		wantReason         string
		wantExchanges      int32
	}{
		{"success", optional, "alice", 200, `{"access_token":"signed-identity"}`, nil, withIdentity, "", 1},
		{"success, client selects Authorization", optional, "alice", 200, `{"access_token":"signed-identity"}`, map[string]string{"Authorization": "Bearer placeholder"}, withIdentity, "", 1},
		{"refused", optional, "alice", 403, `{"error":"access_denied","error_description":"alice-token"}`, nil, statics, "refused", 1},
		{"refused, client selects Authorization", optional, "alice", 403, `{}`, map[string]string{"Authorization": "Bearer placeholder"}, statics, "refused", 1},
		{"STS error", optional, "alice", 500, "alice-token", nil, statics, "error", 1},
		{"decline", optional, "alice", 400, `{"error":"invalid_target","gatekeeper_fallback":"default"}`, nil, statics, "declined", 1},
		{"no subject", optional, "-", 500, "", nil, statics, "", 0},
		{"not optional", "", "alice", 403, `{}`, nil, nil, "", 2},
		{"not optional, decline", "", "alice", 400, `{"error":"invalid_target","gatekeeper_fallback":"default"}`, nil, statics, "", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var exchanges atomic.Int32
			sts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				exchanges.Add(1)
				w.WriteHeader(tc.stsStatus)
				io.WriteString(w, tc.stsBody)
			}))
			defer sts.Close()
			var got []http.Header
			backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				got = append(got, r.Header.Clone())
			}))
			defer backend.Close()

			cfg, err := ParseConfig([]byte(strings.NewReplacer("STS_URL", sts.URL, "OPTIONAL", tc.option).Replace(optionalConfig)))
			if err != nil {
				t.Fatal(err)
			}
			var logs bytes.Buffer
			defer slog.SetDefault(slog.Default())
			slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
			srv := newBareServer(t)
			srv.installLoggers()
			if err := srv.loadCredentials(context.Background(), cfg); err != nil {
				t.Fatal(err)
			}

			// The second request finds the kept result.
			for range 2 {
				got = nil
				logs.Reset()
				req := httptest.NewRequest(http.MethodGet, backend.URL+"/v1", nil)
				req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(tc.user+":pw")))
				if tc.option != "" {
					req.Header.Set("X-Identity", "forged")
				}
				for k, v := range tc.headers {
					req.Header.Set(k, v)
				}
				rec := httptest.NewRecorder()
				srv.proxy.ServeHTTP(rec, req)

				if tc.want == nil {
					if rec.Code != http.StatusBadGateway || len(got) != 0 {
						t.Errorf("status = %d with %d upstream requests, want 502 and none", rec.Code, len(got))
					}
					continue
				}
				if len(got) != 1 {
					t.Fatalf("status = %d with %d upstream requests, want one", rec.Code, len(got))
				}
				for _, name := range []string{"Authorization", "Cf-Access-Client-Id", "Cf-Access-Client-Secret", "X-Identity"} {
					var want []string
					if v, ok := tc.want[name]; ok {
						want = []string{v}
					}
					if v := got[0].Values(name); !slices.Equal(v, want) {
						t.Errorf("upstream %s = %q, want %q", name, v, want)
					}
				}
				if reason := "credential_skip_reason=" + tc.wantReason; strings.Contains(logs.String(), "credential_skip_reason=") != (tc.wantReason != "") || !strings.Contains(logs.String()+"credential_skip_reason=", reason) {
					t.Errorf("log = %s, want skip reason %q", logs.String(), tc.wantReason)
				}
				for _, secret := range []string{"signed-identity", "alice-token", "vendor-token", "gk-secret", "access-secret-value"} {
					if strings.Contains(logs.String(), secret) {
						t.Errorf("log holds %q: %s", secret, logs.String())
					}
				}
			}
			if n := exchanges.Load(); n != tc.wantExchanges {
				t.Errorf("exchanges = %d, want %d", n, tc.wantExchanges)
			}
		})
	}
}

type transportFunc func(*http.Request) (*http.Response, error)

func (f transportFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestOptionalTokenExchange_TimeoutDeclines(t *testing.T) {
	orig := http.DefaultTransport
	defer func() { http.DefaultTransport = orig }()
	http.DefaultTransport = transportFunc(func(r *http.Request) (*http.Response, error) {
		<-r.Context().Done()
		return nil, r.Context().Err()
	})
	resolve, err := resolveTokenExchange(CredentialConfig{Host: "api.example.com", Grant: "identity", Header: "X-Identity", Source: SourceConfig{
		Type: "token-exchange", Endpoint: "https://sts.example.com/token", ClientID: "gk", ClientSecret: "s", SubjectHeader: "X-Subject", Optional: true}})
	if err != nil {
		t.Fatal(err)
	}
	synctest.Test(t, func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "https://api.example.com/", nil)
		req.Header.Set("X-Subject", "alice")
		start := time.Now()
		_, err := resolve(t.Context(), req, req, "api.example.com")
		var declined *proxy.ResolverDeclined
		if !errors.As(err, &declined) || declined.SkipReason != "timeout" {
			t.Fatalf("err = %v, want a decline with reason timeout", err)
		}
		if got := time.Since(start); got != 2*time.Second {
			t.Errorf("waited %v, want 2s", got)
		}
	})
}

func TestOptionalTokenExchange_LogsALocalError(t *testing.T) {
	var logs bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(prev) })

	resolve, err := resolveTokenExchange(CredentialConfig{Host: "api.example.com", Grant: "identity", Source: SourceConfig{
		Type: "token-exchange", Endpoint: "https://sts.example.com/token", ClientID: "gk", ClientSecret: "s",
		SubjectFrom: "proxy-auth", ActorTokenFrom: "proxy-auth-password", Optional: true}})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "https://api.example.com/", nil)
	_, err = resolve(t.Context(), req, req, "api.example.com")
	var declined *proxy.ResolverDeclined
	if !errors.As(err, &declined) || declined.SkipReason != "error" {
		t.Fatalf("err = %v, want a decline with reason error", err)
	}
	if !strings.Contains(logs.String(), "requires a proxy auth password") {
		t.Errorf("logs = %q, want the cause", logs.String())
	}
}

func TestOptional_Validation(t *testing.T) {
	te := SourceConfig{Type: "token-exchange", Endpoint: "https://sts.example.com/token", ClientID: "gk", ClientSecret: "s", SubjectFrom: "proxy-auth", Optional: true}
	explicit := te
	explicit.StaticFallback = "explicit"
	for _, tc := range []struct {
		name    string
		cred    CredentialConfig
		wantErr string
	}{
		{"token-exchange", CredentialConfig{Source: te}, ""},
		{"static_fallback explicit", CredentialConfig{Source: explicit}, "static_fallback"},
		{"match", CredentialConfig{Source: te, Match: &MatchConfig{Header: "X-Api-Key"}}, "match"},
		{"static source", CredentialConfig{Source: SourceConfig{Type: "static", Value: "v", Optional: true}}, "token-exchange"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.cred.Host = "api.example.com"
			_, _, err := resolveCredentialSource(tc.cred)
			if tc.wantErr == "" {
				if err != nil {
					t.Errorf("err = %v, want none", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), "optional") || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("err = %v, want it to name optional and %s", err, tc.wantErr)
			}
		})
	}
}

func TestOptionalTokenExchange_CountsSkips(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	orig := otel.GetMeterProvider()
	otel.SetMeterProvider(sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)))
	defer otel.SetMeterProvider(orig)

	srv := newBareServer(t)
	srv.installLoggers()
	if err := srv.proxy.SetCredentialResolverEntry(proxy.CredentialHeader{Host: "127.0.0.1", Header: "X-Identity", Source: SourceConfig{Optional: true},
		Resolver: func(context.Context, *http.Request, *http.Request, string) ([]proxy.CredentialHeader, error) {
			return nil, &proxy.ResolverDeclined{SkipReason: "timeout"}
		}}); err != nil {
		t.Fatal(err)
	}
	backend := httptest.NewServer(http.NotFoundHandler())
	defer backend.Close()
	srv.proxy.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, backend.URL, nil))

	var rm metricdata.ResourceMetrics
	if err := reader.Collect(t.Context(), &rm); err != nil {
		t.Fatal(err)
	}
	for _, scope := range rm.ScopeMetrics {
		for _, m := range scope.Metrics {
			sum, ok := m.Data.(metricdata.Sum[int64])
			if m.Name != "proxy.credential.skips" || !ok || len(sum.DataPoints) != 1 {
				continue
			}
			reason, _ := sum.DataPoints[0].Attributes.Value("proxy.credential.skip_reason")
			if sum.DataPoints[0].Value != 1 || reason.AsString() != "timeout" {
				t.Errorf("proxy.credential.skips = %+v, want 1 with reason timeout", sum.DataPoints[0])
			}
			return
		}
	}
	t.Error("proxy.credential.skips was not recorded")
}
