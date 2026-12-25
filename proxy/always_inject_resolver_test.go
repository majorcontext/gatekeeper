package proxy

import (
	"context"
	"fmt"
	"net/http"
	"sync/atomic"
	"testing"
)

func insecure(creds ...CredentialHeader) []CredentialHeader {
	out := make([]CredentialHeader, len(creds))
	for i, c := range creds {
		c.AllowInsecure = true
		out[i] = c
	}
	return out
}

func identityResolver(calls *atomic.Int32) CredentialResolver {
	return func(_ context.Context, _, innerReq *http.Request, _ string) ([]CredentialHeader, error) {
		calls.Add(1)
		if innerReq.Header.Get("X-Subject") == "" {
			return nil, nil
		}
		innerReq.Header.Del("X-Subject")
		return []CredentialHeader{{Value: "signed-identity", Grant: "identity"}}, nil
	}
}

func identityRule(k hostKeys, calls *atomic.Int32, always bool) CredentialHeader {
	return CredentialHeader{
		Host: k.h, Header: "X-Identity", Grant: "identity", AllowInsecure: true, AlwaysInject: always,
		Source:   SourceConfig{Type: "token-exchange", SubjectHeader: "X-Subject"},
		Resolver: identityResolver(calls),
	}
}

func mustSetEntry(p *Proxy, c CredentialHeader) {
	var strip []string
	if c.Source.SubjectHeader != "" {
		strip = []string{c.Source.SubjectHeader}
	}
	if c.Resolver == nil {
		if err := p.SetCredentialEntry(c); err != nil {
			panic(err)
		}
		return
	}
	if err := p.SetCredentialResolverEntry(c, strip...); err != nil {
		panic(err)
	}
}

// ruleHost registers creds in the proxy-level maps or in a run context.
type ruleHost struct {
	name  string
	apply func(row *contractRow, creds func(k hostKeys, calls *atomic.Int32) []CredentialHeader)
}

func ruleHosts() []ruleHost {
	return []ruleHost{
		{"proxy", func(row *contractRow, creds func(hostKeys, *atomic.Int32) []CredentialHeader) {
			row.proxy = func(p *Proxy, k hostKeys, calls *atomic.Int32) {
				for _, c := range creds(k, calls) {
					mustSetEntry(p, c)
				}
			}
		}},
		{"run context", func(row *contractRow, creds func(hostKeys, *atomic.Int32) []CredentialHeader) {
			var calls *atomic.Int32
			row.proxy = func(_ *Proxy, _ hostKeys, c *atomic.Int32) { calls = c }
			row.rc = func(k hostKeys) *RunContextData {
				return &RunContextData{Policy: "permissive", Credentials: map[string][]CredentialHeader{k.h: creds(k, calls)}}
			}
		}},
	}
}

func companionStatics(k hostKeys) []CredentialHeader {
	creds := insecure(alwaysInjectCreds()...)
	for i := range creds {
		creds[i].Host = k.h
	}
	return creds
}

func runRuleRow(t *testing.T, row contractRow) {
	t.Helper()
	row.plainHTTPOK = true
	row = row.normalized()
	t.Run("http", func(t *testing.T) { runContractHTTP(t, row) })
	t.Run("connect", func(t *testing.T) { runContractConnect(t, row) })
}

func TestAlwaysInjectBesideResolver(t *testing.T) {
	withIdentity := map[string]string{
		"Authorization":           "Bearer real-vendor-token",
		"CF-Access-Client-Id":     "real-cf-id",
		"CF-Access-Client-Secret": "real-cf-secret",
		"X-Identity":              "signed-identity",
	}
	matched := func(k hostKeys, header, name, value string) CredentialHeader {
		return CredentialHeader{Host: k.h, Header: name, Name: name, Value: value, Grant: "matched", AllowInsecure: true, Match: &RequestMatch{Header: header}}
	}
	for _, tc := range []struct {
		name    string
		creds   func(k hostKeys, calls *atomic.Int32) []CredentialHeader
		headers map[string]string
		want    map[string]string
		calls   int32
	}{
		{
			name: "static companions accompany a resolver without always_inject",
			creds: func(k hostKeys, calls *atomic.Int32) []CredentialHeader {
				return append([]CredentialHeader{identityRule(k, calls, false)}, companionStatics(k)...)
			},
			headers: map[string]string{"X-Subject": "alice"},
			want: map[string]string{
				"CF-Access-Client-Id":     "real-cf-id",
				"CF-Access-Client-Secret": "real-cf-secret",
				"X-Identity":              "signed-identity",
			},
			calls: 1,
		},
		{
			name: "an always_inject resolver accompanies the credential the client selected",
			creds: func(k hostKeys, calls *atomic.Int32) []CredentialHeader {
				return append([]CredentialHeader{identityRule(k, calls, true)}, companionStatics(k)...)
			},
			headers: map[string]string{"X-Subject": "alice", "Authorization": "Bearer placeholder"},
			want:    withIdentity,
			calls:   1,
		},
		{
			name: "an always_inject resolver does not suppress auto-injection",
			creds: func(k hostKeys, calls *atomic.Int32) []CredentialHeader {
				return append([]CredentialHeader{identityRule(k, calls, true)}, companionStatics(k)...)
			},
			headers: map[string]string{"X-Subject": "alice", "X-Identity": "forged"},
			want:    withIdentity,
			calls:   1,
		},
		{
			name: "a static credential on the header of an always_inject resolver loses",
			creds: func(k hostKeys, calls *atomic.Int32) []CredentialHeader {
				static := cred("X-Identity", "static-identity", "static")
				static.Host, static.AllowInsecure, static.AlwaysInject = k.h, true, true
				return []CredentialHeader{identityRule(k, calls, true), static}
			},
			headers: map[string]string{"X-Subject": "alice"},
			want:    map[string]string{"X-Identity": "signed-identity"},
			calls:   1,
		},
		{
			name: "a matched credential keeps its companions and the resolver",
			creds: func(k hostKeys, calls *atomic.Int32) []CredentialHeader {
				creds := append([]CredentialHeader{identityRule(k, calls, true)}, companionStatics(k)...)
				return append(creds, matched(k, "X-Api-Key", "X-Api-Key", "real-api-key"))
			},
			headers: map[string]string{"X-Subject": "alice", "X-Api-Key": "placeholder", "CF-Access-Client-Id": "placeholder"},
			want: map[string]string{
				"X-Api-Key":               "real-api-key",
				"CF-Access-Client-Id":     "real-cf-id",
				"CF-Access-Client-Secret": "real-cf-secret",
				"X-Identity":              "signed-identity",
			},
			calls: 1,
		},
		{
			name: "a matched credential wins the header it shares with an always_inject resolver",
			creds: func(k hostKeys, calls *atomic.Int32) []CredentialHeader {
				return []CredentialHeader{identityRule(k, calls, true), matched(k, "X-Api-Key", "X-Identity", "matched-identity")}
			},
			headers: map[string]string{"X-Subject": "alice", "X-Api-Key": "placeholder"},
			want:    map[string]string{"X-Identity": "matched-identity"},
			calls:   1,
		},
		{
			name: "a matched resolver and an always_inject resolver read the same subject header",
			creds: func(k hostKeys, calls *atomic.Int32) []CredentialHeader {
				other := identityRule(k, calls, false)
				other.Header, other.Grant, other.Match = "Authorization", "matched", &RequestMatch{Header: "X-Api-Key"}
				return []CredentialHeader{identityRule(k, calls, true), other}
			},
			headers: map[string]string{"X-Subject": "alice", "X-Api-Key": "placeholder"},
			want:    map[string]string{"X-Identity": "signed-identity", "Authorization": "signed-identity"},
			calls:   2,
		},
	} {
		for _, host := range ruleHosts() {
			t.Run(host.name+"/"+tc.name, func(t *testing.T) {
				row := contractRow{name: tc.name, headers: tc.headers, want: tc.want, wantCalls: tc.calls}
				host.apply(&row, tc.creds)
				runRuleRow(t, row)
			})
		}
	}
}

func TestExplicitFallbackKeepsCompanions(t *testing.T) {
	for _, always := range []bool{false, true} {
		for _, tc := range []struct {
			name    string
			headers map[string]string
			want    map[string]string
			status  int
		}{
			{"client names a static credential", map[string]string{"Authorization": "Bearer placeholder"}, alwaysInjectWant, http.StatusOK},
			{"client names none", nil, nil, http.StatusForbidden},
		} {
			for _, host := range ruleHosts() {
				t.Run(fmt.Sprintf("%s/always_inject=%t/%s", host.name, always, tc.name), func(t *testing.T) {
					row := contractRow{headers: tc.headers, want: tc.want, wantStatus: tc.status, wantCalls: 1}
					host.apply(&row, func(k hostKeys, calls *atomic.Int32) []CredentialHeader {
						rule := identityRule(k, calls, always)
						rule.Source.StaticFallback = "explicit"
						resolve := rule.Resolver
						rule.Resolver = func(ctx context.Context, proxyReq, innerReq *http.Request, h string) ([]CredentialHeader, error) {
							creds, err := resolve(ctx, proxyReq, innerReq, h)
							if host.name == "proxy" {
								return nil, &ResolverDeclined{ExplicitOnly: true, Grant: "identity"}
							}
							return creds, err
						}
						return append([]CredentialHeader{rule}, companionStatics(k)...)
					})
					runRuleRow(t, row)
				})
			}
		}
	}
}
