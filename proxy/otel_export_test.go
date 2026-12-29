package proxy_test

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"

	"go.majorcontext.com/gatekeeper/proxy"
)

// GHSA-49pp-h3pg-v763: a client can put invalid UTF-8 into the server.address
// span attribute, which made the exporter drop every span in the batch.
func TestOTelHandlerExportsBatchWithInvalidUTF8Host(t *testing.T) {
	var exports atomic.Int64
	collector := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		exports.Add(1)
	}))
	defer collector.Close()

	ctx := t.Context()
	exp, err := otlptracehttp.New(ctx, otlptracehttp.WithEndpointURL(collector.URL+"/v1/traces"))
	require.NoError(t, err)
	tp := sdktrace.NewTracerProvider(sdktrace.WithBatcher(exp, sdktrace.WithBatchTimeout(time.Hour)))
	defer func() { _ = tp.Shutdown(ctx) }()

	handler, err := proxy.NewOTelHandler(
		http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}),
		proxy.OTelOptions{TracerProvider: tp},
	)
	require.NoError(t, err)
	srv := httptest.NewServer(handler)
	defer srv.Close()

	for _, target := range []string{"http://clean.test/", "http://bad%ff.test/"} {
		conn, err := net.Dial("tcp", strings.TrimPrefix(srv.URL, "http://"))
		require.NoError(t, err)
		_, err = io.WriteString(conn, "GET "+target+" HTTP/1.1\r\nHost: clean.test\r\nConnection: close\r\n\r\n")
		require.NoError(t, err)
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		require.NoError(t, err)
		assert.Equal(t, http.StatusOK, resp.StatusCode)
		_ = resp.Body.Close()
		_ = conn.Close()
	}
	srv.Close() // waits for the handlers, so both spans have ended

	require.NoError(t, tp.ForceFlush(ctx))
	assert.Equal(t, int64(1), exports.Load(), "both spans must reach the collector")
}
