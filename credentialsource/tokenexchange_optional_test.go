package credentialsource

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

type stsFunc func(*http.Request) (*http.Response, error)

func (f stsFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func stsAnswer(status int, body string) (*http.Response, error) {
	return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body))}, nil
}

func hangingSTS(r *http.Request) (*http.Response, error) {
	<-r.Context().Done()
	return nil, r.Context().Err()
}

const issuedToken = `{"access_token":"signed","expires_in":60}`

func optionalSource(calls *atomic.Int32, sts stsFunc) *TokenExchangeSource {
	src := NewTokenExchangeSource(TokenExchangeConfig{Endpoint: "https://sts.example.com/token", ClientID: "gk", ClientSecret: "s", Resource: "https://api.example.com", Optional: true})
	src.client.Transport = stsFunc(func(r *http.Request) (*http.Response, error) {
		calls.Add(1)
		return sts(r)
	})
	return src
}

func failureReason(err error) string {
	var failed *TokenExchangeFailed
	if errors.As(err, &failed) {
		return failed.Reason
	}
	return ""
}

func TestOptionalTokenExchange_KeepsAFailureForFiveSeconds(t *testing.T) {
	for _, tc := range []struct {
		name, reason string
		wait         time.Duration
		sts          stsFunc
	}{
		{"hanging STS", "timeout", 2 * time.Second, hangingSTS},
		{"403", "refused", 0, func(*http.Request) (*http.Response, error) {
			return stsAnswer(403, `{"error":"access_denied","subject_token":"alice-secret"}`)
		}},
		{"404", "refused", 0, func(*http.Request) (*http.Response, error) { return stsAnswer(404, `{}`) }},
		{"408", "error", 0, func(*http.Request) (*http.Response, error) { return stsAnswer(408, `{}`) }},
		{"429", "error", 0, func(*http.Request) (*http.Response, error) { return stsAnswer(429, `{}`) }},
		{"500", "error", 0, func(*http.Request) (*http.Response, error) { return stsAnswer(500, "alice-secret") }},
		{"no token", "error", 0, func(*http.Request) (*http.Response, error) { return stsAnswer(200, `{}`) }},
		{"network", "error", 0, func(*http.Request) (*http.Response, error) { return nil, errors.New("connection refused") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var calls atomic.Int32
				var recovered atomic.Bool
				src := optionalSource(&calls, func(r *http.Request) (*http.Response, error) {
					if recovered.Load() {
						return stsAnswer(200, issuedToken)
					}
					return tc.sts(r)
				})

				start := time.Now()
				_, err := src.Resolve(t.Context(), "alice-secret", "", "")
				if got := failureReason(err); got != tc.reason {
					t.Fatalf("err = %v, want a failure with reason %q", err, tc.reason)
				}
				if strings.Contains(err.Error(), "alice-secret") {
					t.Errorf("err = %v, want no text from the STS", err)
				}
				if got := time.Since(start); got != tc.wait {
					t.Errorf("exchange took %v, want %v", got, tc.wait)
				}

				recovered.Store(true)
				time.Sleep(5*time.Second - time.Nanosecond)
				if _, err := src.Resolve(t.Context(), "alice-secret", "", ""); failureReason(err) != tc.reason {
					t.Errorf("within the wait: err = %v, want the kept failure", err)
				}
				if n := calls.Load(); n != 1 {
					t.Errorf("exchanges within the wait = %d, want 1", n)
				}
				if tok, err := src.Resolve(t.Context(), "bob", "", ""); err != nil || tok != "signed" {
					t.Errorf("another subject: token %q, err %v; want its own exchange", tok, err)
				}
				time.Sleep(time.Nanosecond)
				if tok, err := src.Resolve(t.Context(), "alice-secret", "", ""); err != nil || tok != "signed" {
					t.Errorf("after the wait: token %q, err %v; want a new exchange", tok, err)
				}
			})
		})
	}
}

func TestOptionalTokenExchange_ConcurrentRequestsShareOneFailedExchange(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var calls atomic.Int32
		src := optionalSource(&calls, hangingSTS)
		start := time.Now()
		var wg sync.WaitGroup
		for range 20 {
			wg.Go(func() {
				if _, err := src.Resolve(t.Context(), "alice", "", ""); failureReason(err) != "timeout" {
					t.Errorf("err = %v, want a timeout", err)
				}
			})
		}
		wg.Wait()
		if n := calls.Load(); n != 1 {
			t.Errorf("exchanges = %d, want 1", n)
		}
		if got := time.Since(start); got != 2*time.Second {
			t.Errorf("requests waited %v, want 2s", got)
		}
	})
}

func TestOptionalTokenExchange_ClientThatLeavesKeepsNoFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var calls atomic.Int32
		src := optionalSource(&calls, func(r *http.Request) (*http.Response, error) {
			select {
			case <-time.After(time.Second):
				return stsAnswer(200, issuedToken)
			case <-r.Context().Done():
				return nil, r.Context().Err()
			}
		})
		ctx, leave := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() {
			defer close(done)
			_, _ = src.Resolve(ctx, "alice", "", "")
		}()
		synctest.Wait()
		leave()
		<-done
		if tok, err := src.Resolve(t.Context(), "alice", "", ""); err != nil || tok != "signed" {
			t.Errorf("next client: token %q, err %v; want the token", tok, err)
		}
		if n := calls.Load(); n != 1 {
			t.Errorf("exchanges = %d, want 1", n)
		}
	})
}

func TestOptionalTokenExchange_InvalidateOfAnotherSubjectDoesNotDropAFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var calls atomic.Int32
		src := optionalSource(&calls, hangingSTS)
		go func() {
			time.Sleep(time.Second)
			src.Invalidate("bob", "")
		}()
		for range 2 {
			if _, err := src.Resolve(t.Context(), "alice", "", ""); failureReason(err) != "timeout" {
				t.Errorf("err = %v, want a timeout", err)
			}
		}
		if n := calls.Load(); n != 1 {
			t.Errorf("exchanges = %d, want 1", n)
		}
	})
}
