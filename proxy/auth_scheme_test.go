package proxy

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestProxyTokenSchemeIsCaseInsensitive(t *testing.T) {
	login := base64.StdEncoding.EncodeToString([]byte("user:secret"))
	for _, tc := range []struct {
		header string
		want   string
		ok     bool
	}{
		{"Basic " + login, "secret", true},
		{"basic " + login, "secret", true},
		{"bearer secret", "secret", true},
		{"Digest secret", "", false},
		{"basic", "", false},
	} {
		r := httptest.NewRequest(http.MethodConnect, "http://example.com:443", nil)
		r.Header.Set("Proxy-Authorization", tc.header)
		if got, ok := proxyToken(r); got != tc.want || ok != tc.ok {
			t.Errorf("proxyToken(%q) = %q, %v, want %q, %v", tc.header, got, ok, tc.want, tc.ok)
		}
	}
}
