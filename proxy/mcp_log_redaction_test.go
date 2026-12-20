package proxy

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestMCPCredentialInjection_DoesNotLogHeaderValue(t *testing.T) {
	cases := []struct {
		name   string
		value  string
		leaked string
	}{
		{"real credential", "sk-live-0123456789abcdefSECRET", "sk-live-"},
		{"stub-like value", "gatekeeper-stub-mcp-otherSECRET", "got="},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			logs := captureSlogText(t)

			backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
			defer backend.Close()

			p := &Proxy{
				credStore: &mockCredentialStore{tokens: map[string]string{"mcp-context7": "real-api-key-123"}},
				mcpServers: []MCPServerConfig{{
					Name: "context7",
					URL:  backend.URL,
					Auth: &MCPAuthConfig{Grant: "mcp-context7", Header: "API_KEY"},
				}},
			}

			req := httptest.NewRequest("GET", backend.URL, nil)
			req.Header.Set("API_KEY", tc.value)
			p.ServeHTTP(httptest.NewRecorder(), req)

			out := logs.String()
			if !strings.Contains(out, "server=context7") {
				t.Fatalf("expected MCP debug log line, got:\n%s", out)
			}
			if strings.Contains(out, tc.leaked) {
				t.Errorf("log contains %q from the request header value:\n%s", tc.leaked, out)
			}
		})
	}
}
