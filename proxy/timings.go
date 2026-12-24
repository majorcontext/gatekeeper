package proxy

import (
	"context"
	"net/http/httptrace"
	"sync"
	"time"
)

// RequestTimings splits the duration of a request. A zero field was not
// measured.
type RequestTimings struct {
	// TunnelSetup runs from the arrival of a CONNECT request to the end of the
	// TLS handshake with the client. Only the first request of a tunnel has it.
	TunnelSetup time.Duration
	// Credentials is the time to resolve the credentials, including a token
	// exchange.
	Credentials time.Duration
	// UpstreamConnect is the time to get an upstream connection, including the
	// DNS lookup, the dial and the TLS handshake of a new one.
	UpstreamConnect time.Duration
	// UpstreamReused is true when that connection had served a request before.
	UpstreamReused bool
	// UpstreamFirstByte runs from getting the connection to the first byte of
	// the response.
	UpstreamFirstByte time.Duration
}

type requestTimerKey struct{}

// requestTimer measures one request. A nil requestTimer does nothing.
type requestTimer struct {
	mu              sync.Mutex
	timings         RequestTimings
	getConn, gotten time.Time
}

func withRequestTimer(ctx context.Context) (context.Context, *requestTimer) {
	t := &requestTimer{}
	return context.WithValue(ctx, requestTimerKey{}, t), t
}

func requestTimerFrom(ctx context.Context) *requestTimer {
	t, _ := ctx.Value(requestTimerKey{}).(*requestTimer)
	return t
}

func (t *requestTimer) update(f func(*RequestTimings)) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	f(&t.timings)
}

func (t *requestTimer) snapshot() (timings RequestTimings) {
	t.update(func(rt *RequestTimings) { timings = *rt })
	return timings
}

// traceUpstream measures the upstream request that uses the returned context.
// A retry on a new connection counts as time to get the connection.
func (t *requestTimer) traceUpstream(ctx context.Context) context.Context {
	return httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		GetConn: func(string) {
			t.update(func(*RequestTimings) {
				if t.getConn.IsZero() {
					t.getConn = time.Now()
				}
			})
		},
		GotConn: func(info httptrace.GotConnInfo) {
			t.update(func(rt *RequestTimings) {
				t.gotten = time.Now()
				rt.UpstreamConnect, rt.UpstreamReused = t.gotten.Sub(t.getConn), info.Reused
			})
		},
		GotFirstResponseByte: func() {
			t.update(func(rt *RequestTimings) { rt.UpstreamFirstByte = time.Since(t.gotten) })
		},
	})
}
