package gatekeeper

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestDefaultUserEnvMakesLoginOptional(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer up.Close()
	for user, want := range map[string]int{"box": http.StatusOK, "": http.StatusProxyAuthRequired} {
		t.Run("user "+user, func(t *testing.T) {
			t.Setenv("GK_TEST_DEFAULT_USER", user)
			srv, err := New(context.Background(), &Config{Proxy: ProxyConfig{
				Host: "127.0.0.1", AuthToken: "run-token", DefaultUserEnv: "GK_TEST_DEFAULT_USER",
			}}, Options{})
			if err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			srv.proxy.ServeHTTP(w, httptest.NewRequest(http.MethodGet, up.URL, nil))
			if w.Code != want {
				t.Errorf("status = %d, want %d", w.Code, want)
			}
		})
	}
}
