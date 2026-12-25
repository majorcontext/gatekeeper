package proxy

import (
	"context"
	"crypto/x509"
	"net/http"
	"sync"
	"time"

	"go.jetify.com/typeid"
	keeplib "go.majorcontext.com/keep"
)

// contextKey is the type for request-scoped context values.
type contextKey int

const (
	runContextKey contextKey = iota
	requestIDKey
	userIDKey
	injectionOptOutKey
	sameOriginPageKey
)

// newRequestID generates a TypeID with prefix "req" (e.g., "req_01h455vb4pex5vsknk084sn02q").
func newRequestID() string {
	tid, err := typeid.WithPrefix("req")
	if err != nil {
		return "req_unknown"
	}
	return tid.String()
}

// withRequestID returns a new context with the given request ID.
func withRequestID(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, requestIDKey, id)
}

// RequestIDFromContext extracts the request ID from a context, or empty string.
func RequestIDFromContext(ctx context.Context) string {
	if id, ok := ctx.Value(requestIDKey).(string); ok {
		return id
	}
	return ""
}

// withUserID returns a new context with the given user ID.
func withUserID(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, userIDKey, id)
}

// userIDFromContext extracts the user ID from a context, or empty string.
func userIDFromContext(ctx context.Context) string {
	if id, ok := ctx.Value(userIDKey).(string); ok {
		return id
	}
	return ""
}

// ResponseTransformer transforms HTTP responses before body capture.
// Cast to *http.Request and *http.Response in the transformer implementation.
// Returns the modified response and true if transformed, or original and false.
type ResponseTransformer func(req, resp any) (any, bool)

// MCPServerConfig holds the MCP server configuration needed by the proxy.
type MCPServerConfig struct {
	Name string
	URL  string
	Auth *MCPAuthConfig
}

// MCPAuthConfig defines authentication for an MCP server.
type MCPAuthConfig struct {
	Grant  string
	Header string

	// AllowInsecure permits injecting the credential into a request to an
	// http:// MCP server. The default refuses the request.
	AllowInsecure bool
}

// httpTransport is a shared transport for non-CONNECT HTTP forwarding with
// sane timeout defaults. No client-level Timeout is set because the proxy may
// handle streaming responses. Typed as http.RoundTripper so tests can swap
// in a recording transport.
var httpTransport http.RoundTripper = newHTTPTransport()

func newHTTPTransport() *http.Transport {
	return &http.Transport{
		Proxy:                 nil,
		DialContext:           dialContext,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 5 * time.Minute,
		IdleConnTimeout:       90 * time.Second,
	}
}

// MaxBodySize is the maximum size of request/response bodies to capture (8KB).
// Only this much is buffered for logging; the full body is always forwarded.
const MaxBodySize = 8 * 1024

// maxPolicyBodySize is the maximum request-body size (10MB) the proxy will
// buffer to evaluate http-scope Keep policy rules that inspect the body. Unlike
// MaxBodySize (a logging-only sample), the entire body must be buffered and
// parsed here, because partial JSON cannot be unmarshalled. Requests whose body
// exceeds this limit are denied (fail-closed) when a body rule is in effect.
// Mirrors maxLLMResponseSize, the equivalent cap on the response side.
const maxPolicyBodySize = 10 << 20

// RequestLogData contains all data for a logged request.
// Designed for canonical log lines: one wide structured entry per request.
type RequestLogData struct {
	RequestID   string // Unique request identifier (from X-Request-Id or generated)
	Method      string
	URL         string
	Host        string // Target hostname (extracted from URL or CONNECT)
	Path        string // Request path (empty for CONNECT tunnel-level logs)
	RequestType string // "http", "connect", "mcp", "relay", "postgres"
	StatusCode  int
	// UpstreamAuthCode is a validated code from a 401 response, when available.
	UpstreamAuthCode string
	Duration         time.Duration
	Timings          RequestTimings
	Err              error
	RequestHeaders   http.Header
	ResponseHeaders  http.Header
	// CapturedResponseHeaders contains configured response headers for logs.
	CapturedResponseHeaders http.Header
	RequestBody             []byte
	ResponseBody            []byte
	RequestSize             int64           // Content-Length of the request body, -1 if unknown. Always -1 for postgres connections (see RequestMessages).
	ResponseSize            int64           // For the streaming relay/MCP paths, the actual bytes delivered to the client; for other paths, the response Content-Length (-1 if unknown). Always -1 for postgres connections (see ResponseMessages).
	RequestMessages         int64           // Postgres protocol messages relayed client→upstream; 0 for non-postgres connections.
	ResponseMessages        int64           // Postgres protocol messages relayed upstream→client; 0 for non-postgres connections.
	AuthInjected            bool            // True if any credential header was injected for this host
	InjectedHeaders         map[string]bool // Lower-cased header names that were injected
	Grants                  []string        // Credential grant names that were injected
	InjectionOptOut         bool            // True if the client turned credential injection off
	CredentialSkipReason    string          // Why an optional credential is missing: "timeout", "refused", "error" or "declined"
	RouteUpstream           string          // Host of the route upstream that received the request, empty if not routed
	Denied                  bool            // True if request was denied by network/keep policy
	DenyReason              string          // Why the request was denied (e.g., "network_policy", "keep_policy")
	WouldDenyReason         string          // Why a log-only Postgres role rule would have denied the connection
	RunID                   string          // Run ID from per-run context (daemon mode)
	UserID                  string          // User ID from proxy auth username. For postgres connections this carries the Postgres role, not the proxy auth user.
	Ctx                     context.Context // Request context (for OTel span extraction, may be nil)

	// ClientAddr is the client's network address ("ip:port") as seen by the
	// listener. For intercepted CONNECT traffic it is the address of the
	// client that opened the tunnel, not the address of the (hijacked,
	// TLS-terminated) connection carrying the individual inner requests. For
	// postgres connections it is the TCP peer of the data-plane listener.
	ClientAddr string

	// ApplicationName is the client-supplied Postgres "application_name"
	// startup parameter, captured for request tracing. It is free-form,
	// client-controlled text (sanitized before being placed here — see
	// SanitizeLogValue) and, unlike RunID, is a correlation slug rather than
	// a trusted identity: a client can set it to anything, including another
	// caller's label. Empty for non-postgres connections and for postgres
	// connections whose client did not set it.
	ApplicationName string
}

// PolicyLogData contains data for a policy denial event.
type PolicyLogData struct {
	RunID     string
	Scope     string
	Operation string
	Rule      string
	Message   string
	Ctx       context.Context // Request context (for OTel span extraction, may be nil)

	// NonBlocking marks an entry that policy noticed but did not stop.
	// Consumers alert and count on denials, so an observation reported as one
	// would page an operator for traffic nothing blocked.
	//
	// The sense is negative on purpose: the zero value is a denial. This struct
	// is built as a literal in several places, and a field defaulting to
	// "observation" would silently drop any denial whose author did not know to
	// set it — the failure is silence in an alerting path, which is strictly
	// worse than an extra warning. Getting it wrong now over-reports.
	NonBlocking bool
}

// Credential carries YAML policy and the resolved header or resolver for one credential.
type Credential struct {
	Host string `yaml:"host"`
	// Header is the configured name for the credential output header.
	Header string `yaml:"header,omitempty"`
	// Name and Value hold the resolved HTTP header and value.
	Name  string `yaml:"-"`
	Value string `yaml:"-"`
	// Prefix and Format control how a source value becomes an HTTP header value.
	Prefix   string                    `yaml:"prefix,omitempty"`
	Format   string                    `yaml:"format,omitempty"`
	Source   SourceConfig              `yaml:"source"`
	Grant    string                    `yaml:"grant,omitempty"`
	Postgres *PostgresCredentialConfig `yaml:"postgres,omitempty"`
	// Match selects the credential by request header presence, path prefixes, and methods.
	Match *RequestMatch `yaml:"match,omitempty"`
	// AddHeaders append tokens after RemoveHeaders when this credential is injected.
	AddHeaders map[string]string `yaml:"add_headers,omitempty"`
	// RemoveHeaders are removed when this credential is injected unless credentials write them.
	RemoveHeaders []string `yaml:"remove_headers,omitempty"`
	// AllowInsecure permits injection into plain HTTP requests.
	AllowInsecure bool `yaml:"allow_insecure,omitempty"`
	// AlwaysInject injects this credential on every matching request, even when
	// the client's own headers select a different credential on the host. On a
	// resolver without Match, the host's other credentials are chosen as if
	// the resolver were absent, and its result is added to them.
	AlwaysInject bool `yaml:"always_inject,omitempty"`
	// AllowSameOriginPages injects this credential also into a request that a
	// browser page makes to its own origin.
	AllowSameOriginPages bool `yaml:"allow_same_origin_pages,omitempty"`
	// Resolver provides a runtime credential instead of a Source value.
	Resolver CredentialResolver `yaml:"-"`
	// Unavailable marks a placeholder for a credential whose source has not
	// yet produced a value. It matches like the real credential, and a
	// request that selects it is refused. Every consumer must read
	// credentials through getCredentialsForRequest.
	Unavailable bool `yaml:"-"`
	// Empty marks an Unavailable credential that the operator left empty on
	// purpose. The identity of an AlwaysInject resolver with Source.Optional
	// stands in for it: a request that carries the identity is sent without
	// this credential and without a client value for its header.
	Empty bool `yaml:"-"`

	// Invalidate drops cached state that produced Value when the destination
	// rejects the credential or reports an exhausted allowance.
	Invalidate func() `yaml:"-"`

	// InvalidateWithStatus replaces Invalidate when set and receives the upstream failure status.
	InvalidateWithStatus func(int) `yaml:"-"`

	UpgradeHint UpgradeHint `yaml:"-"`

	// companion marks the result of an AlwaysInject resolver. A client value
	// for its header selects nothing.
	companion bool
	// withheld marks an Empty credential that an identity stands in for. It
	// is selected like any other, and its header is removed, not written.
	withheld bool
}

// CredentialHeader is the resolved-header name for Credential.
type CredentialHeader = Credential

// SourceConfig describes where to read a credential value from.
// It is comparable because Gatekeeper deduplicates identical sources.
type SourceConfig struct {
	Type    string `yaml:"type"`
	Var     string `yaml:"var,omitempty"`
	Value   string `yaml:"value,omitempty"`
	Command string `yaml:"command,omitempty"`
	TTL     string `yaml:"ttl,omitempty"`
	Secret  string `yaml:"secret,omitempty"`
	Region  string `yaml:"region,omitempty"`
	Project string `yaml:"project,omitempty"`
	Version string `yaml:"version,omitempty"`

	AppID                string `yaml:"app_id,omitempty"`
	InstallationID       string `yaml:"installation_id,omitempty"`
	PrivateKeyPath       string `yaml:"private_key_path,omitempty"`
	PrivateKeyEnv        string `yaml:"private_key_env,omitempty"`
	Scopes               string `yaml:"scopes,omitempty"`
	ADC                  bool   `yaml:"adc,omitempty"`
	TargetServiceAccount string `yaml:"target_service_account,omitempty"`
	Endpoint             string `yaml:"endpoint,omitempty"`
	ClientID             string `yaml:"client_id,omitempty"`
	ClientSecret         string `yaml:"client_secret,omitempty"`
	ClientSecretEnv      string `yaml:"client_secret_env,omitempty"`
	SubjectHeader        string `yaml:"subject_header,omitempty"`
	SubjectFrom          string `yaml:"subject_from,omitempty"`
	SubjectTokenType     string `yaml:"subject_token_type,omitempty"`
	Resource             string `yaml:"resource,omitempty"`
	ResourcePathSegments int    `yaml:"resource_path_segments,omitempty"`
	ActorTokenFrom       string `yaml:"actor_token_from,omitempty"`
	ActorTokenType       string `yaml:"actor_token_type,omitempty"`
	BotSubject           string `yaml:"bot_subject,omitempty"`
	StaticFallback       string `yaml:"static_fallback,omitempty"`
	// Optional lets a request proceed without this token-exchange credential
	// when it cannot be resolved. The proxy then never forwards a client value
	// for its header. A custom resolver reports the missing credential with
	// *ResolverDeclined.
	Optional bool `yaml:"optional,omitempty"`
}

// PostgresCredentialConfig configures a Postgres credential resolver.
type PostgresCredentialConfig struct {
	Resolver   string `yaml:"resolver"`
	Project    string `yaml:"project,omitempty"`
	ProjectEnv string `yaml:"project_env,omitempty"`
	// BranchRoles limits the roles that clients may use, by Neon branch. It
	// requires the neon resolver.
	BranchRoles []PostgresBranchRoles `yaml:"branch_roles,omitempty"`
}

// ExtraHeader holds an additional header to inject for a host.
type ExtraHeader struct {
	Name  string
	Value string
}

// TokenSubstitution maps a placeholder string to the real token for a host.
type TokenSubstitution struct {
	placeholder string
	realToken   string

	// AllowInsecure permits substituting the token into a request whose
	// upstream scheme is http. The default refuses the request.
	AllowInsecure bool
}

// NewTokenSubstitution creates a TokenSubstitution with the given placeholder and real token.
func NewTokenSubstitution(placeholder, realToken string) *TokenSubstitution {
	return &TokenSubstitution{placeholder: placeholder, realToken: realToken}
}

// ParseHostPattern is the exported wrapper for parseHostPattern.
func ParseHostPattern(pattern string) HostPattern {
	return parseHostPattern(pattern)
}

// MatchesHostPattern reports whether a host:port matches a parsed host pattern.
// host must be canonical (ASCII, IDNA names in "xn--" form, no trailing dot).
func MatchesHostPattern(pattern HostPattern, host string, port int) bool {
	return matchesPattern(pattern, host, port)
}

// RunContextData holds per-run credential data resolved by the context resolver.
// The host-keyed maps are read without synchronization on every request —
// including linear scans for wildcard and case-fold matching — so they must
// not be mutated after the RunContextData is registered with the proxy.
type RunContextData struct {
	RunID                string
	Credentials          map[string][]CredentialHeader
	CredentialBundles    []CredentialBundle
	credentialBundles    []credentialBundle
	ExtraHeaders         map[string][]ExtraHeader
	RemoveHeaders        map[string][]string
	TokenSubstitutions   map[string]*TokenSubstitution
	ResponseTransformers map[string][]ResponseTransformer
	MCPServers           []MCPServerConfig
	Policy               string
	AllowedHosts         []HostPattern
	RequestCheck         func(host string, port int, method, path string) bool
	PathRulesCheck       func(host string, port int) bool
	AWSHandler           http.Handler
	CredStore            interface {
		GetToken(provider string) (string, error)
	}
	KeepEngines       map[string]*keeplib.Engine
	HostGateway       string
	HostGatewayIP     string // actual IP to forward allowed host-gateway requests to
	AllowedHostPorts  []int
	postgresResolvers []postgresResolverEntry
}

// CredentialResolver resolves credentials dynamically per-request. Unlike
// static credentials (pre-resolved at startup), resolvers may inspect and
// modify the request (e.g., strip a subject identity header) and may make
// external calls (e.g., RFC 8693 token exchange).
//
// proxyReq is the original proxy-level request (CONNECT for intercepted
// connections, or the same as innerReq for plain HTTP/relay). It carries
// Proxy-Authorization and other proxy-hop headers. innerReq is the
// application-level request the resolver may inspect and modify.
//
// Returns nil with no error when the resolver has no credentials to offer.
type CredentialResolver func(ctx context.Context, proxyReq, innerReq *http.Request, host string) ([]CredentialHeader, error)

// Proxy is an HTTP proxy that injects credentials into outgoing requests.
//
// # Security Model
//
// The proxy handles two distinct security concerns:
//
//  1. Credential injection: The proxy injects credential headers for
//     configured hosts (e.g., api.github.com, api.anthropic.com). When CA
//     is set, it performs TLS interception (MITM) to inject headers into
//     HTTPS requests. Supports custom header names (Authorization, x-api-key, etc).
//
//  2. Proxy authentication: When authToken is set, clients must authenticate
//     to the proxy itself via Proxy-Authorization header. This prevents
//     unauthorized access when the proxy binds to all interfaces (0.0.0.0),
//     which is required for Apple containers that access the host via
//     gateway IP rather than localhost.
//
// For Docker containers, the proxy binds to localhost (127.0.0.1) and
// authentication is not required. For Apple containers, the proxy binds
// to all interfaces with a cryptographically secure token for authentication.
type Proxy struct {
	credentials          map[string][]CredentialHeader        // host -> credential headers
	credentialResolvers  map[string][]credentialResolverEntry // host -> dynamic resolvers in selection order + declared strip headers
	postgresResolvers    []postgresResolverEntry              // host pattern -> Postgres password resolver
	extraHeaders         map[string][]ExtraHeader             // host -> additional headers to inject
	responseTransformers map[string][]ResponseTransformer     // host -> response transformers
	mu                   sync.RWMutex
	ca                   *CA                                                   // Optional CA for TLS interception
	mldsaCA              *CA                                                   // Optional ML-DSA CA for clients that advertise ML-DSA-65
	logger               func(data RequestLogData)                             // Optional request logger
	exchangeLog          *exchangeLog                                          // Optional model-exchange log
	authToken            string                                                // Optional auth token required for proxy access
	defaultUser          string                                                // user of a client without a login; empty requires a login
	delegateAuth         bool                                                  // When authToken is empty, require some non-empty password and delegate its validation to credential resolvers
	policy               string                                                // "permissive" or "strict"
	allowedHosts         []HostPattern                                         // parsed allow patterns for strict policy
	requestChecker       func(host string, port int, method, path string) bool // per-host request rules checker
	pathRulesChecker     func(host string, port int) bool                      // checks if host has path-level rules
	awsHandler           http.Handler                                          // Optional handler for AWS credential endpoint
	credStore            interface {
		GetToken(provider string) (string, error)
	}
	mcpServers             []MCPServerConfig
	removeHeaders          map[string][]string                        // host -> []headerName
	tokenSubstitutions     map[string]*TokenSubstitution              // host -> substitution
	relays                 map[string]string                          // name -> target URL for relay endpoints
	contextResolver        func(token string) (*RunContextData, bool) // optional per-run credential resolver
	policyLogger           func(data PolicyLogData)                   // optional policy decision logger
	upstreamCAs            *x509.CertPool                             // optional CA pool for upstream TLS verification
	captureRequestHeaders  []string
	captureResponseHeaders []string
	allowInjectionOptOut   bool
	routes                 map[string][]*route // routeHostKey -> host routes
	routeTransport         *http.Transport
	branding               Branding // client-visible wording of blocks and errors

	h2UpstreamTransports  map[poolKey]*http.Transport
	guardedHTTPTransports map[poolKey]*http.Transport

	conns connTracker
}

// NewProxy creates a new auth proxy.
func NewProxy() *Proxy {
	return &Proxy{
		credentials:          make(map[string][]CredentialHeader),
		credentialResolvers:  make(map[string][]credentialResolverEntry),
		extraHeaders:         make(map[string][]ExtraHeader),
		responseTransformers: make(map[string][]ResponseTransformer),
		removeHeaders:        make(map[string][]string),
		tokenSubstitutions:   make(map[string]*TokenSubstitution),
		policy:               "permissive", // default to permissive
	}
}

// ResolveContext looks up per-run context data by auth token.
// Returns nil, false when no resolver is set or the token is not found.
func (p *Proxy) ResolveContext(token string) (*RunContextData, bool) {
	if p.contextResolver == nil {
		return nil, false
	}
	return p.contextResolver(token)
}
