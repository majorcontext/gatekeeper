package proxy

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Route sends the matching requests of one host to another upstream.
type Route struct {
	// Host is the exact host the client asks for. It matches on every port.
	Host string `yaml:"host"`
	// ExceptMethods lists upper-case methods the route does not match.
	ExceptMethods []string `yaml:"except_methods,omitempty"`
	// Paths lists path prefixes, matched without letter case. Empty matches every path.
	Paths []string `yaml:"paths,omitempty"`
	// Upstream is the URL that the original path and query are appended to.
	Upstream string `yaml:"upstream"`
	// ForwardProxyAuth sends the client's proxy username and password to
	// Upstream as Basic Authorization.
	ForwardProxyAuth bool `yaml:"forward_proxy_auth,omitempty"`
}

type route struct {
	Route
	upstream *url.URL
}

var (
	errAmbiguousPath = errors.New("request path is ambiguous")
	errPageRequest   = errors.New("a browser page cannot use it")
)

// ValidateRoutes reports the first rule that SetRoutes would refuse.
func ValidateRoutes(routes []Route) error {
	_, err := compileRoutes(routes)
	return err
}

// SetRoutes replaces the host routes. Call it before serving.
func (p *Proxy) SetRoutes(routes []Route) error {
	compiled, err := compileRoutes(routes)
	if err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.routes = compiled
	return nil
}

func compileRoutes(routes []Route) (map[string][]*route, error) {
	compiled := make(map[string][]*route)
	for _, r := range routes {
		rt, err := compileRoute(r)
		if err != nil {
			return nil, fmt.Errorf("routes: %w", err)
		}
		key := routeHostKey(rt.Host)
		for _, earlier := range compiled[key] {
			if err := rt.conflict(earlier); err != nil {
				return nil, fmt.Errorf("routes: host %q: %w", rt.Host, err)
			}
		}
		compiled[key] = append(compiled[key], rt)
	}
	for _, rules := range compiled {
		for _, rt := range rules {
			if compiled[routeHostKey(rt.upstream.Hostname())] != nil {
				return nil, fmt.Errorf("routes: host %q: the upstream host is a routed host", rt.Host)
			}
		}
	}
	return compiled, nil
}

func compileRoute(r Route) (*route, error) {
	if r.Host == "" {
		return nil, errors.New("host is required")
	}
	host, err := canonicalTargetHost(r.Host)
	if err != nil || strings.ContainsAny(host, "*/@?#%[] \t\r\n") {
		return nil, fmt.Errorf("host %q must be one exact host name without a port", r.Host)
	}
	r.Host = host
	for _, method := range r.ExceptMethods {
		if !validMatchMethod(method) {
			return nil, fmt.Errorf("host %q: except_methods entry %q must be upper-case letters", r.Host, method)
		}
	}
	paths := make([]string, len(r.Paths))
	for i, path := range r.Paths {
		paths[i] = lowerASCII(path)
		u := &url.URL{Path: path}
		if !strings.HasPrefix(path, "/") || path == "/" || strings.ContainsAny(path, "?#") || checkRoutePath(u, pathDepth(path)) != nil {
			return nil, fmt.Errorf("host %q: paths entry %q must be a plain path prefix such as \"/graphql\"", r.Host, path)
		}
	}
	r.Paths, r.ExceptMethods = paths, slices.Clone(r.ExceptMethods)
	upstream, err := parseRouteUpstream(r.Upstream)
	if err != nil {
		return nil, fmt.Errorf("host %q: %w", r.Host, err)
	}
	return &route{Route: r, upstream: upstream}, nil
}

// parseRouteUpstream never quotes the value: it can hold a secret.
func parseRouteUpstream(raw string) (*url.URL, error) {
	if raw == "" {
		return nil, errors.New("upstream is required")
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return nil, errors.New("upstream must be an absolute http:// or https:// URL")
	}
	if u.User != nil {
		return nil, errors.New("upstream must not contain a username or password")
	}
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return nil, errors.New("upstream must not have a query or a fragment")
	}
	if u.Path != "" && checkRoutePath(u, 0) != nil {
		return nil, errors.New("upstream path has a dot segment")
	}
	if u, err = canonicalizeURLHost(u); err != nil {
		return nil, errors.New("upstream has an invalid host name")
	}
	return u, nil
}

// conflict reports a rule that has no effect after earlier, or whose result
// would depend on the order of the two.
func (rt *route) conflict(earlier *route) error {
	if earlier.covers(rt) {
		return errors.New("an earlier route already matches every request of this one")
	}
	sameTarget := *rt.upstream == *earlier.upstream && rt.ForwardProxyAuth == earlier.ForwardProxyAuth
	if !sameTarget && rt.overlaps(earlier) {
		return errors.New("two routes match the same requests but differ in upstream or forward_proxy_auth")
	}
	return nil
}

func (rt *route) covers(other *route) bool {
	for _, method := range rt.ExceptMethods {
		if !slices.Contains(other.ExceptMethods, method) {
			return false
		}
	}
	if len(rt.Paths) == 0 {
		return true
	}
	return len(other.Paths) > 0 && !slices.ContainsFunc(other.Paths, func(path string) bool { return !rt.hasPrefixOf(path) })
}

// overlaps ignores methods: each route matches all but a finite set of them.
func (rt *route) overlaps(other *route) bool {
	return len(rt.Paths) == 0 || len(other.Paths) == 0 ||
		slices.ContainsFunc(other.Paths, rt.hasPrefixOf) || slices.ContainsFunc(rt.Paths, other.hasPrefixOf)
}

// matchesPath lets the prefix "/v1/" match "/v1" too, because many servers
// answer both alike.
func (rt *route) matchesPath(path string) bool {
	path = lowerASCII(path)
	return rt.hasPrefixOf(path) || slices.Contains(rt.Paths, path+"/")
}

func (rt *route) hasPrefixOf(path string) bool {
	return slices.ContainsFunc(rt.Paths, func(prefix string) bool { return strings.HasPrefix(path, prefix) })
}

// methodOverrideHeaders make some servers run a request as another method.
var methodOverrideHeaders = []string{"X-Http-Method-Override", "X-Http-Method", "X-Method-Override"}

func (rt *route) exempts(req *http.Request) bool {
	return slices.Contains(rt.ExceptMethods, req.Method) &&
		!slices.ContainsFunc(methodOverrideHeaders, func(name string) bool { return len(req.Header.Values(name)) > 0 })
}

// routeFor returns the route for a request to u on host, or nil when the
// request goes to the host itself. It returns errAmbiguousPath when servers can
// read the path in ways that lead to different answers.
func (p *Proxy) routeFor(req *http.Request, host string, u *url.URL) (*route, error) {
	var hit *route
	var byPath []*route
	depth := 0
	for _, rt := range p.routesForHost(host) {
		switch {
		case rt.exempts(req):
		case len(rt.Paths) == 0:
			hit = rt
		default:
			byPath = append(byPath, rt)
			for _, path := range rt.Paths {
				depth = max(depth, pathDepth(path))
			}
		}
	}
	if hit == nil && len(byPath) == 0 {
		return nil, nil
	}
	if hit != nil {
		depth = 0
	}
	if req.Method == http.MethodConnect {
		return nil, errAmbiguousPath
	}
	if err := checkRoutePath(u, depth); err != nil {
		return nil, err
	}
	if hit != nil {
		return hit, nil
	}
	if i := slices.IndexFunc(byPath, func(rt *route) bool { return rt.matchesPath(u.Path) }); i >= 0 {
		return byPath[i], nil
	}
	return nil, nil
}

func (p *Proxy) routesForHost(host string) []*route {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.routes[routeHostKey(host)]
}

func routeHostKey(host string) string {
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.Unmap().String()
	}
	return lowerASCII(host)
}

func pathDepth(path string) int {
	return strings.Count(strings.Trim(path, "/"), "/") + 1
}

// checkRoutePath refuses a path with a dot segment, or with one of the first
// depth segments in a form that some servers read as another segment.
func checkRoutePath(u *url.URL, depth int) error {
	if u.Opaque != "" || (u.Path != "" && u.Path[0] != '/') || hasDotSegment(u.Path) {
		return errAmbiguousPath
	}
	segments := strings.Split(strings.TrimPrefix(u.EscapedPath(), "/"), "/")
	if last := len(segments) - 1; segments[last] == "" {
		segments = segments[:last]
	}
	for _, segment := range segments[:min(depth, len(segments))] {
		decoded, err := url.PathUnescape(segment)
		if err != nil || decoded == "" || strings.ContainsFunc(decoded, func(r rune) bool {
			return r <= ' ' || r > '~' || strings.ContainsRune(`%/\;`, r)
		}) {
			return errAmbiguousPath
		}
	}
	return nil
}

var pathEscapes = strings.NewReplacer("%2e", ".", "%2E", ".", "%2f", "/", "%2F", "/", "%5c", `\`, "%5C", `\`, "%3b", ";", "%3B", ";", "%25", "%")

// hasDotSegment also finds a dot segment behind repeated encoding, a
// backslash, or a ";" parameter. A path nested deeper counts as having one.
func hasDotSegment(path string) bool {
	for range 4 {
		for _, segment := range strings.FieldsFunc(path, func(r rune) bool { return r == '/' || r == '\\' }) {
			name, _, _ := strings.Cut(segment, ";")
			if name == "." || name == ".." {
				return true
			}
		}
		decoded := pathEscapes.Replace(path)
		if decoded == path {
			return false
		}
		path = decoded
	}
	return true
}

func (rt *route) target(in *url.URL) *url.URL {
	path, rawPath := in.Path, in.EscapedPath()
	if path == "" {
		path, rawPath = "/", "/"
	}
	out := *rt.upstream
	out.Path = strings.TrimSuffix(rt.upstream.Path, "/") + path
	out.RawPath = strings.TrimSuffix(rt.upstream.EscapedPath(), "/") + rawPath
	out.RawQuery, out.ForceQuery = in.RawQuery, in.ForceQuery
	return &out
}

type routedRequest struct {
	ctxReq *http.Request
	scheme string
	port   string
	start  time.Time
	log    RequestLogData
}

func (in routedRequest) lookupHost() string { return net.JoinHostPort(in.log.Host, in.port) }

func (in routedRequest) forwardedHost() string {
	if (in.scheme == "https" && in.port == "443") || (in.scheme == "http" && in.port == "80") {
		if strings.Contains(in.log.Host, ":") {
			return "[" + in.log.Host + "]"
		}
		return in.log.Host
	}
	return in.lookupHost()
}

// foldHeaderName folds "_" to "-", because a CGI-style server cannot tell the
// two apart.
func foldHeaderName(name string) string {
	return strings.ToLower(strings.ReplaceAll(name, "_", "-"))
}

func setsRouteHeader(name string) bool {
	switch foldHeaderName(name) {
	case "authorization", "proxy-authorization", "forwarded", "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto":
		return true
	}
	return false
}

func (p *Proxy) handleRoute(w http.ResponseWriter, ctxReq, req *http.Request, base RequestLogData, scheme string, port int, start time.Time) bool {
	if injectionOptedOut(ctxReq) && p.allowInjectionOptOut && len(p.sameOriginPageCredentials(ctxReq, net.JoinHostPort(base.Host, strconv.Itoa(port)))) == 0 {
		return false
	}
	rt, err := p.routeFor(req, base.Host, req.URL)
	if rt == nil && err == nil {
		return false
	}
	if err == nil && injectionOptedOut(ctxReq) {
		err = errPageRequest
	}
	in := routedRequest{ctxReq: ctxReq, scheme: lowerASCII(scheme), port: strconv.Itoa(port), start: start, log: base}
	p.stripSubjectHeaders(ctxReq, req, in.lookupHost())
	in.log.RequestHeaders = req.Header.Clone()
	in.log.RequestHeaders.Del("Proxy-Authorization")
	if err != nil {
		p.refuseRoute(w, ctxReq, in.log, start, base.Host, err.Error())
		return true
	}
	p.serveRouted(w, req, rt, in)
	return true
}

// serveRouted sends req to the upstream of rt. It never reads the credentials
// of the original host, and never falls back to that host.
func (p *Proxy) serveRouted(w http.ResponseWriter, req *http.Request, rt *route, in routedRequest) {
	in.log.RouteUpstream = rt.upstream.Host
	if in.log.RequestBody == nil {
		in.log.RequestBody, req.Body = captureBody(req.Body, req.Header.Get("Content-Type"))
	}

	transport, err := p.getRouteTransport()
	if err != nil {
		p.failRoute(w, rt, in, err)
		return
	}
	ex := p.beginExchange(in.ctxReq, req, in.lookupHost(), req.URL.Path, in.start)
	if ex != nil {
		ex.upgrades = true
		ex.wrapRequest(req)
		defer ex.finish()
	}
	timer := requestTimerFrom(req.Context())
	req = req.WithContext(timer.traceUpstream(req.Context()))
	(&httputil.ReverseProxy{
		Rewrite:        func(pr *httputil.ProxyRequest) { p.rewriteRouted(pr, rt, in, ex) },
		Transport:      transport,
		ModifyResponse: func(resp *http.Response) error { p.settleRouted(resp, in, ex); return nil },
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
			ex.fail(err, http.StatusBadGateway)
			in.log.Timings = timer.snapshot()
			p.failRoute(w, rt, in, err)
		},
	}).ServeHTTP(w, req)
}

func (p *Proxy) rewriteRouted(pr *httputil.ProxyRequest, rt *route, in routedRequest, ex *exchange) {
	out := pr.Out
	out.URL, out.Host = rt.target(pr.In.URL), ""
	for name := range out.Header {
		if setsRouteHeader(name) {
			delete(out.Header, name)
		}
	}
	for _, name := range p.captureRequestHeaders {
		out.Header.Del(name)
	}
	p.dropOptionalHeader(in.ctxReq, out, in.lookupHost(), nil)
	out.Header.Set("X-Forwarded-Host", in.forwardedHost())
	out.Header.Set("X-Forwarded-Proto", in.scheme)
	out.Header.Set("X-Request-Id", in.log.RequestID)
	if !rt.ForwardProxyAuth {
		return
	}
	if user, pass, ok := ProxyAuth(in.ctxReq); ok {
		out.SetBasicAuth(user, pass)
		encoded := strings.TrimPrefix(out.Header.Get("Authorization"), "Basic ")
		ex.noteOutbound(out, credentialInjectionResult{Injected: []CredentialHeader{{Value: pass}, {Value: encoded}}}, nil)
	}
}

func (p *Proxy) settleRouted(resp *http.Response, in routedRequest, ex *exchange) {
	settleUpstreamResponse(resp, nil, nil)
	req := resp.Request // a response transformer can replace *resp
	authBody := captureUpstreamAuthCode(resp, req)
	data := in.log
	data.Denied, data.DenyReason = p.applyResponsePolicies(in.ctxReq, req, resp, in.log.Host, in.lookupHost())
	data.StatusCode = resp.StatusCode
	data.Timings = requestTimerFrom(req.Context()).snapshot()
	data.ResponseHeaders = resp.Header.Clone()
	data.ResponseSize = resp.ContentLength
	defer ex.wrapResponse(resp)

	if !isTextContentType(resp.Header.Get("Content-Type")) || resp.StatusCode == http.StatusSwitchingProtocols {
		data.Duration = time.Since(in.start)
		p.logRequest(in.ctxReq, data)
		return
	}
	resp.Body = newCapturingBody(resp.Body, MaxBodySize, func(captured []byte) {
		data.ResponseBody = captured
		if data.StatusCode == http.StatusUnauthorized {
			data.UpstreamAuthCode = upstreamAuthCode(authBody, req.Header, nil, false)
		}
		data.Duration = time.Since(in.start)
		p.logRequest(in.ctxReq, data)
	})
}

func (p *Proxy) failRoute(w http.ResponseWriter, rt *route, in routedRequest, err error) {
	p.logExit(in.ctxReq, in.log, in.start, http.StatusBadGateway, func(d *RequestLogData) { d.Err = err })
	http.Error(w, p.errorPrefix()+": the upstream of the route for "+rt.Host+" did not answer", http.StatusBadGateway)
}

func (p *Proxy) refuseRoute(w http.ResponseWriter, ctxReq *http.Request, base RequestLogData, start time.Time, host, reason string) {
	reason = "route for " + host + ": " + reason
	p.logExit(ctxReq, base, start, http.StatusForbidden, func(d *RequestLogData) { d.Denied, d.DenyReason = true, reason })
	p.logPolicy(ctxReq, "network", "http.request", "route", reason)
	setBlocked(w.Header(), "route")
	http.Error(w, p.brandName()+": request blocked — "+reason+".", http.StatusForbidden)
}

func (p *Proxy) refusesRoutedTarget(w http.ResponseWriter, r *http.Request, target *url.URL, base RequestLogData, start time.Time) bool {
	rt, err := p.routeFor(r, target.Hostname(), target)
	if rt == nil && err == nil {
		return false
	}
	p.refuseRoute(w, r, base, start, target.Hostname(), "a relay endpoint cannot reach a routed request")
	return true
}

// stripSubjectHeaders removes the identity headers that the credential
// resolvers of host would have consumed.
func (p *Proxy) stripSubjectHeaders(ctxReq, req *http.Request, host string) {
	if rc := getRunContext(ctxReq); rc != nil {
		stripRunContextSubjectHeaders(req, allHostEntries(rc.Credentials, host), "")
		return
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	stripDeclared(req, allHostEntries(p.credentialResolvers, host), nil)
}

func allHostEntries[T any](entries map[string][]T, host string) []T {
	var all []T
	seen := make(map[string]bool)
	for {
		found, match := lookupHostKeyedExcluding(entries, host, func(items []T) bool { return len(items) > 0 }, seen)
		if len(found) == 0 || match.key == "" {
			return all
		}
		all = append(all, found...)
		seen[match.key] = true
	}
}
