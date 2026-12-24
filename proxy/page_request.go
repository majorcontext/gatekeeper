package proxy

import (
	"context"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"golang.org/x/net/publicsuffix"
)

// madeByPage reports whether a browser sent the request. Browsers send
// Sec-Fetch-Site on requests to https origins and Origin on WebSocket
// handshakes and cross-origin reads; a page can neither remove nor forge them.
func madeByPage(r *http.Request) bool {
	return len(r.Header.Values("Sec-Fetch-Site")) > 0 || len(r.Header.Values("Origin")) > 0
}

// withoutPageInjection returns ctxReq with injection turned off when a page
// made req, except for credentials with AllowSameOriginPages when the page
// has the origin of req. For an intercepted connection ctxReq is the CONNECT request and
// req is a request inside it.
func withoutPageInjection(ctxReq, req *http.Request) *http.Request {
	if !madeByPage(req) {
		return ctxReq
	}
	ctx := withInjectionOptOut(ctxReq.Context())
	if !injectionOptedOut(ctxReq) && sentToOwnOrigin(req) {
		ctx = context.WithValue(ctx, sameOriginPageKey, true)
	}
	return ctxReq.WithContext(ctx)
}

func sentToOwnOrigin(r *http.Request) bool {
	for _, site := range r.Header.Values("Sec-Fetch-Site") {
		if site != "none" && site != "same-origin" {
			return false
		}
	}
	scheme, port := "http", "80"
	if r.TLS != nil {
		scheme, port = "https", "443"
	}
	for _, origin := range r.Header.Values("Origin") {
		u, err := url.Parse(origin)
		if err != nil || u.Scheme != scheme || !sameHostPort(u.Host, r.Host, port) {
			return false
		}
	}
	return true
}

func sameHostPort(a, b, defaultPort string) bool {
	return strings.EqualFold(strings.TrimSuffix(a, ":"+defaultPort), strings.TrimSuffix(b, ":"+defaultPort))
}

func fromSameOriginPage(r *http.Request) bool {
	same, _ := r.Context().Value(sameOriginPageKey).(bool)
	return same
}

// sameOriginPageCredentials returns the credentials for host that a page of
// host itself may use. No resolver runs for a page.
func (p *Proxy) sameOriginPageCredentials(ctxReq *http.Request, host string) []CredentialHeader {
	if !fromSameOriginPage(ctxReq) {
		return nil
	}
	creds := p.getCredentials(host)
	if rc := getRunContext(ctxReq); rc != nil {
		creds, _ = lookupHostKeyed(rc.Credentials, host, nonEmptySlice)
	}
	return slices.DeleteFunc(slices.Clone(creds), func(c CredentialHeader) bool { return !c.AllowSameOriginPages })
}

// mayBeRebound reports whether a page may have made r under its own DNS name
// pointed at the proxy. Such a same-origin request has an Origin header unless
// its method is GET or HEAD.
func mayBeRebound(r *http.Request) bool {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	host := strings.TrimSuffix(bareHost(r.Host), ".")
	if net.ParseIP(host) != nil {
		return false
	}
	_, public := publicsuffix.PublicSuffix(strings.ToLower(host[strings.LastIndexByte(host, '.')+1:]))
	return public
}

// refusesPage answers 403 when a page may have made a request to an endpoint
// that the proxy serves itself.
func (p *Proxy) refusesPage(w http.ResponseWriter, r *http.Request) bool {
	if !madeByPage(r) && !mayBeRebound(r) {
		return false
	}
	const reason = "browser request to a proxy endpoint"
	p.logRequest(r, RequestLogData{
		Method:       r.Method,
		URL:          r.URL.String(),
		Host:         bareHost(r.Host),
		Path:         r.URL.Path,
		RequestType:  "http",
		StatusCode:   http.StatusForbidden,
		RequestSize:  -1,
		ResponseSize: -1,
		ClientAddr:   r.RemoteAddr,
		Denied:       true,
		DenyReason:   reason,
	})
	p.logPolicy(r, "network", "http.request", "browser-request", reason+": "+bareHost(r.Host))
	setBlocked(w.Header(), "browser-request")
	http.Error(w, p.brandName()+": "+reason+" is not allowed.", http.StatusForbidden)
	return true
}
