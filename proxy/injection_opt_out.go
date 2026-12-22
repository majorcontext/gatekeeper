package proxy

import (
	"context"
	"net/http"
	"strings"
)

// injectionOptOutSuffix ends the proxy username of a client that sends its
// own credentials. It is part of the proxy URL because every HTTP client can
// set one, while many cannot add a request header.
const injectionOptOutSuffix = ";inject=off"

// SetAllowInjectionOptOut sets whether a client may turn off credential
// injection for a connection by ending its proxy username with
// ";inject=off". When it is false, such a request answers 403.
func (p *Proxy) SetAllowInjectionOptOut(allow bool) {
	p.allowInjectionOptOut = allow
}

func wantsInjectionOptOut(r *http.Request) bool {
	user, _, _ := basicProxyAuth(r)
	return strings.HasSuffix(user, injectionOptOutSuffix)
}

func withInjectionOptOut(ctx context.Context) context.Context {
	return context.WithValue(ctx, injectionOptOutKey, true)
}

// injectionOptedOut reports whether the client turned injection off. For an
// intercepted connection r is the CONNECT request.
func injectionOptedOut(r *http.Request) bool {
	if r == nil {
		return false
	}
	off, _ := r.Context().Value(injectionOptOutKey).(bool)
	return off
}

func (p *Proxy) refuseInjectionOptOut(w http.ResponseWriter, r *http.Request) {
	const reason = "injection opt-out is not allowed"
	host, requestType := r.URL.Hostname(), "http"
	if r.Method == http.MethodConnect {
		host, requestType = bareHost(r.Host), "connect"
	}
	p.logRequest(r, RequestLogData{
		Method:       r.Method,
		URL:          r.URL.String(),
		Host:         host,
		Path:         r.URL.Path,
		RequestType:  requestType,
		StatusCode:   http.StatusForbidden,
		RequestSize:  -1,
		ResponseSize: -1,
		ClientAddr:   r.RemoteAddr,
		Denied:       true,
		DenyReason:   reason,
	})
	p.logPolicy(r, "network", "http.request", "injection-opt-out", reason+": "+host)
	setBlocked(w.Header(), "injection-opt-out")
	http.Error(w, p.brandName()+": "+reason+". Remove \""+injectionOptOutSuffix+"\" from the proxy username.", http.StatusForbidden)
}
