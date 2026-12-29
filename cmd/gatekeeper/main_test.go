package main

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"sync/atomic"
	"testing"
	"time"

	"go.majorcontext.com/gatekeeper/proxy"
	"go.opentelemetry.io/contrib/bridges/otelslog"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	otellog "go.opentelemetry.io/otel/log"
	"go.opentelemetry.io/otel/log/global"
)

// TestOtelSDKDisabled pins the OTEL_SDK_DISABLED semantics: per the
// OpenTelemetry spec this is a boolean env var where only a case-insensitive
// "true" disables the SDK. Absent, "false", and any other garbage value
// leave it enabled.
func TestOtelSDKDisabled(t *testing.T) {
	tests := []struct {
		name string
		val  string
		set  bool
		want bool
	}{
		{name: "absent", set: false, want: false},
		{name: "empty", val: "", set: true, want: false},
		{name: "true lowercase", val: "true", set: true, want: true},
		{name: "TRUE uppercase", val: "TRUE", set: true, want: true},
		{name: "True mixed case", val: "True", set: true, want: true},
		{name: "false", val: "false", set: true, want: false},
		{name: "garbage", val: "yes", set: true, want: false},
		{name: "numeric one", val: "1", set: true, want: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			getenv := func(key string) string {
				if key != "OTEL_SDK_DISABLED" {
					t.Fatalf("unexpected env lookup: %q", key)
				}
				if !tt.set {
					return ""
				}
				return tt.val
			}
			if got := otelSDKDisabled(getenv); got != tt.want {
				t.Errorf("otelSDKDisabled() = %v, want %v", got, tt.want)
			}
		})
	}
}

// TestLogOTelError_DemotesToDebug pins that running gatekeeper
// without a collector produced one INFO line per second like
//
//	{"level":"INFO","msg":"Post \"https://localhost:4318/v1/logs\": dial tcp [::1]:4318: connect: connection refused"}
//
// because the OTel SDK's default global error handler routes export
// failures through the standard "log" package, which slog.SetDefault
// rewires to the configured slog handler at INFO level. logOTelError is
// registered as the OTel error handler instead, and must log at DEBUG so it
// doesn't drown the canonical request lines at the default "info" log
// level, while still being observable when debug logging is enabled.
func TestLogOTelError_DemotesToDebug(t *testing.T) {
	sampleErr := errors.New(`Post "https://localhost:4318/v1/logs": dial tcp [::1]:4318: connect: connection refused`)

	t.Run("invisible at info level", func(t *testing.T) {
		var buf bytes.Buffer
		prev := slog.Default()
		t.Cleanup(func() { slog.SetDefault(prev) })
		slog.SetDefault(slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelInfo})))

		logOTelError(sampleErr)

		if got := buf.String(); got != "" {
			t.Errorf("logOTelError logged at info level, want nothing; got %q", got)
		}
	})

	t.Run("visible at debug level", func(t *testing.T) {
		var buf bytes.Buffer
		prev := slog.Default()
		t.Cleanup(func() { slog.SetDefault(prev) })
		slog.SetDefault(slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))

		logOTelError(sampleErr)

		got := buf.String()
		if !bytes.Contains(buf.Bytes(), []byte(`"level":"DEBUG"`)) {
			t.Errorf("logOTelError did not log at DEBUG level; got %q", got)
		}
		if !bytes.Contains(buf.Bytes(), []byte("connection refused")) {
			t.Errorf("logOTelError did not include the underlying error; got %q", got)
		}
	})
}

// recordingHandler is a minimal slog.Handler that captures every record
// passed to it, for inspecting the attributes a call site attached.
type recordingHandler struct {
	records []slog.Record
}

func (h *recordingHandler) Enabled(context.Context, slog.Level) bool { return true }

func (h *recordingHandler) Handle(_ context.Context, r slog.Record) error {
	h.records = append(h.records, r)
	return nil
}

func (h *recordingHandler) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h *recordingHandler) WithGroup(string) slog.Handler      { return h }

// TestLogOTelError_MarksAsOTelDiagnostic pins that logOTelError marks its
// record with otelDiagnosticKey so newLogger's bridge filter drops it.
func TestLogOTelError_MarksAsOTelDiagnostic(t *testing.T) {
	var handler recordingHandler
	prev := slog.Default()
	t.Cleanup(func() { slog.SetDefault(prev) })
	slog.SetDefault(slog.New(&handler))

	logOTelError(errors.New(`Post "https://localhost:4318/v1/logs": dial tcp [::1]:4318: connect: connection refused`))

	if len(handler.records) != 1 {
		t.Fatalf("got %d records, want 1", len(handler.records))
	}

	marked := false
	handler.records[0].Attrs(func(a slog.Attr) bool {
		if a.Key == otelDiagnosticKey && a.Value.Kind() == slog.KindBool && a.Value.Bool() {
			marked = true
			return false
		}
		return true
	})
	if !marked {
		t.Errorf("logOTelError record missing %s=true attribute, so newLogger's bridge filter can't exclude it from the OTel log-export pipeline", otelDiagnosticKey)
	}
}

// TestInitOTel_MalformedLogHeadersStayOutOfLogs pins GHSA-g3pw-h497-xqr9: one
// malformed entry in OTEL_EXPORTER_OTLP_LOGS_HEADERS made the log exporter
// report the whole setting, valid credentials included, to the OTel error
// handler, which logOTelError writes at DEBUG.
func TestInitOTel_MalformedLogHeadersStayOutOfLogs(t *testing.T) {
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "http://127.0.0.1:1")
	t.Setenv("OTEL_EXPORTER_OTLP_LOGS_HEADERS", "authorization=DEMO_SECRET,broken")

	var buf bytes.Buffer
	prev := slog.Default()
	t.Cleanup(func() { slog.SetDefault(prev) })
	slog.SetDefault(slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))

	shutdown, err := initOTel(context.Background(), func(string) string { return "" })
	if err != nil {
		t.Fatalf("initOTel: %v", err)
	}
	t.Cleanup(func() { _ = shutdown(context.Background()) })

	got := buf.String()
	if !bytes.Contains(buf.Bytes(), []byte("invalid header")) {
		t.Fatalf("malformed header setting was not reported; got %q", got)
	}
	if bytes.Contains(buf.Bytes(), []byte("DEMO_SECRET")) {
		t.Errorf("log output contains the header credential: %q", got)
	}
}

// TestInitOTel_HugeRetryAfterDoesNotStallLogExport pins GHSA-fjhj-hvgg-j937:
// "Retry-After: 9223372037" overflowed the log exporter's retry budget check,
// so it waited for that delay until the export deadline ended it.
func TestInitOTel_HugeRetryAfterDoesNotStallLogExport(t *testing.T) {
	collector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/logs" {
			w.Header().Set("Retry-After", "9223372037")
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}))
	t.Cleanup(collector.Close)
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", collector.URL)

	shutdown, err := initOTel(context.Background(), func(string) string { return "" })
	if err != nil {
		t.Fatalf("initOTel: %v", err)
	}

	var record otellog.Record
	global.GetLoggerProvider().Logger("test").Emit(context.Background(), record)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := shutdown(ctx); errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("shutdown waited for the collector's Retry-After delay: %v", err)
	}
}

// TestInitOTel_InvalidUTF8DoesNotDropLogBatch pins GHSA-49pp-h3pg-v763: one
// request with "User-Agent: test-\xff" made protobuf marshaling fail with
// "string field contains invalid UTF-8", so no record of its batch was sent.
func TestInitOTel_InvalidUTF8DoesNotDropLogBatch(t *testing.T) {
	var exports atomic.Int64
	collector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/logs" {
			exports.Add(1)
		}
	}))
	t.Cleanup(collector.Close)
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", collector.URL)

	shutdown, err := initOTel(context.Background(), func(string) string { return "" })
	if err != nil {
		t.Fatalf("initOTel: %v", err)
	}

	logger := slog.New(otelslog.NewHandler("test"))
	logger.Info("request", "user_agent", "clean")
	logger.Info("request", "user_agent", "test-\xff")

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := shutdown(ctx); err != nil {
		t.Errorf("shutdown: %v", err)
	}
	if exports.Load() == 0 {
		t.Error("collector received no log export")
	}
}

// TestInitOTel_MalformedMetricHeadersStayOutOfStderr pins GHSA-g3pw-h497-xqr9
// for metrics: a malformed value in OTEL_EXPORTER_OTLP_METRICS_HEADERS was
// printed as written, credential included. The exporter writes this to stderr
// through the OTel internal logger, so the test reads a child process.
func TestInitOTel_MalformedMetricHeadersStayOutOfStderr(t *testing.T) {
	if os.Getenv("GATEKEEPER_TEST_INIT_OTEL") == "1" {
		shutdown, err := initOTel(context.Background(), func(string) string { return "" })
		if err != nil {
			t.Fatalf("initOTel: %v", err)
		}
		_ = shutdown(context.Background())
		return
	}

	cmd := exec.Command(os.Args[0], "-test.run=^TestInitOTel_MalformedMetricHeadersStayOutOfStderr$")
	cmd.Env = append(os.Environ(),
		"GATEKEEPER_TEST_INIT_OTEL=1",
		"OTEL_EXPORTER_OTLP_ENDPOINT=http://127.0.0.1:1",
		"OTEL_EXPORTER_OTLP_METRICS_HEADERS=authorization=DEMO_SECRET%zz",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("child process: %v\n%s", err, out)
	}
	if !bytes.Contains(out, []byte("OTEL_EXPORTER_OTLP_METRICS_HEADERS")) && !bytes.Contains(out, []byte("escape header value")) {
		t.Fatalf("malformed header setting was not reported; got %q", out)
	}
	if bytes.Contains(out, []byte("DEMO_SECRET")) {
		t.Errorf("process output contains the header credential: %q", out)
	}
}

// TestInitOTel_HugeRetryAfterDoesNotStallMetricExport pins
// GHSA-fjhj-hvgg-j937 for metrics: "Retry-After: 9223372037" overflowed the
// retry budget check, so the export waited until its deadline ended it.
func TestInitOTel_HugeRetryAfterDoesNotStallMetricExport(t *testing.T) {
	collector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/metrics" {
			w.Header().Set("Retry-After", "9223372037")
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}))
	t.Cleanup(collector.Close)
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", collector.URL)

	shutdown, err := initOTel(context.Background(), func(string) string { return "" })
	if err != nil {
		t.Fatalf("initOTel: %v", err)
	}

	counter, err := otel.Meter("test").Int64Counter("test.requests")
	if err != nil {
		t.Fatalf("Int64Counter: %v", err)
	}
	counter.Add(context.Background(), 1)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := shutdown(ctx); errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("shutdown waited for the collector's Retry-After delay: %v", err)
	}
}

// TestInitOTel_InvalidUTF8DoesNotDropMetricBatch pins GHSA-49pp-h3pg-v763 for
// metrics: a proxy request for "http://%ff.example/" puts a byte that is not
// UTF-8 in the server.address attribute, and protobuf marshaling then rejected
// the whole metric export.
func TestInitOTel_InvalidUTF8DoesNotDropMetricBatch(t *testing.T) {
	var exports atomic.Int64
	collector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/metrics" {
			exports.Add(1)
		}
	}))
	t.Cleanup(collector.Close)
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", collector.URL)

	shutdown, err := initOTel(context.Background(), func(string) string { return "" })
	if err != nil {
		t.Fatalf("initOTel: %v", err)
	}

	handler, err := proxy.NewOTelHandler(http.NotFoundHandler(), proxy.OTelOptions{})
	if err != nil {
		t.Fatalf("NewOTelHandler: %v", err)
	}
	handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "http://%ff.example/", nil))

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := shutdown(ctx); err != nil {
		t.Errorf("shutdown: %v", err)
	}
	if exports.Load() == 0 {
		t.Error("collector received no metric export")
	}
}

// TestInitOTel_MalformedTraceHeadersStayOutOfStderr pins GHSA-g3pw-h497-xqr9
// for the trace exporter, which wrote the malformed value, credential included,
// to stderr through the OTel internal logger. That logger holds the process
// stderr from startup, so the test reads the output of a child process.
func TestInitOTel_MalformedTraceHeadersStayOutOfStderr(t *testing.T) {
	const childEnv = "GATEKEEPER_TEST_TRACE_HEADERS_CHILD"
	if os.Getenv(childEnv) == "1" {
		shutdown, err := initOTel(context.Background(), func(string) string { return "" })
		if err != nil {
			t.Fatalf("initOTel: %v", err)
		}
		_ = shutdown(context.Background())
		return
	}

	cmd := exec.Command(os.Args[0], "-test.run=^TestInitOTel_MalformedTraceHeadersStayOutOfStderr$")
	cmd.Env = append(os.Environ(),
		childEnv+"=1",
		"OTEL_EXPORTER_OTLP_ENDPOINT=http://127.0.0.1:1",
		"OTEL_EXPORTER_OTLP_TRACES_ENDPOINT=http://127.0.0.1:1/v1/traces",
		"OTEL_EXPORTER_OTLP_TRACES_HEADERS=authorization=DEMO_SECRET%zz",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("child process: %v\n%s", err, out)
	}
	if !bytes.Contains(out, []byte("OTEL_EXPORTER_OTLP_TRACES_HEADERS")) && !bytes.Contains(out, []byte("escape header value")) {
		t.Fatalf("malformed header setting was not reported; got %q", out)
	}
	if bytes.Contains(out, []byte("DEMO_SECRET")) {
		t.Errorf("process output contains the header credential: %q", out)
	}
}

// TestInitOTel_HugeRetryAfterDoesNotStallTraceExport pins GHSA-fjhj-hvgg-j937
// for the trace exporter: "Retry-After: 9223372037" overflowed its retry budget
// check.
func TestInitOTel_HugeRetryAfterDoesNotStallTraceExport(t *testing.T) {
	var attempts atomic.Int64
	collector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/traces" {
			attempts.Add(1)
			w.Header().Set("Retry-After", "9223372037")
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}))
	t.Cleanup(collector.Close)
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", collector.URL)
	t.Setenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", collector.URL+"/v1/traces")

	shutdown, err := initOTel(context.Background(), func(string) string { return "" })
	if err != nil {
		t.Fatalf("initOTel: %v", err)
	}

	_, span := otel.Tracer("test").Start(context.Background(), "request")
	span.End()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := shutdown(ctx); errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("shutdown waited for the collector's Retry-After delay: %v", err)
	}
	if attempts.Load() == 0 {
		t.Error("collector received no trace export")
	}
}

// TestInitOTel_InvalidUTF8DoesNotDropTraceBatch pins GHSA-49pp-h3pg-v763 for
// the trace exporter: one span with "User-Agent: test-\xff" made protobuf
// marshaling fail, so no span of its batch was sent.
func TestInitOTel_InvalidUTF8DoesNotDropTraceBatch(t *testing.T) {
	var exports atomic.Int64
	collector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/traces" {
			exports.Add(1)
		}
	}))
	t.Cleanup(collector.Close)
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", collector.URL)
	t.Setenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", collector.URL+"/v1/traces")

	shutdown, err := initOTel(context.Background(), func(string) string { return "" })
	if err != nil {
		t.Fatalf("initOTel: %v", err)
	}

	for _, userAgent := range []string{"clean", "test-\xff"} {
		_, span := otel.Tracer("test").Start(context.Background(), "request")
		span.SetAttributes(attribute.String("user_agent", userAgent))
		span.End()
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := shutdown(ctx); err != nil {
		t.Errorf("shutdown: %v", err)
	}
	if exports.Load() == 0 {
		t.Error("collector received no trace export")
	}
}
