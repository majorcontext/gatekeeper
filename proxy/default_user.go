package proxy

import (
	"encoding/base64"
	"errors"
	"net/http"
	"strings"
)

// SetDefaultUser makes the proxy login optional for proxied requests and
// Postgres connections. A client that sends no password counts as logged in,
// as user when it names none. A wrong password is still refused, and so is a
// request that names the proxy itself, such as a relay request. An empty user
// requires the login.
//
// Everyone who can connect to the listeners then has the access of the login,
// so only the network may decide who connects. It needs an auth token,
// because credential resolvers use the login.
func (p *Proxy) SetDefaultUser(user string) error {
	if user != "" && p.authToken == "" {
		return errors.New("a default user requires an auth token")
	}
	p.defaultUser = user
	return nil
}

// withDefaultLogin gives a proxied request without a password the full login.
func (p *Proxy) withDefaultLogin(r *http.Request) *http.Request {
	proxied := r.Method == http.MethodConnect || r.URL.Host != ""
	if p.defaultUser == "" || !proxied {
		return r
	}
	user, pass, ok := basicProxyAuth(r)
	if pass != "" || !ok && r.Header.Get("Proxy-Authorization") != "" {
		return r
	}
	if strings.TrimSuffix(user, injectionOptOutSuffix) == "" {
		user = p.defaultUser + user
	}
	r = r.Clone(r.Context())
	r.Header.Set("Proxy-Authorization", "Basic "+basicAuth(user, p.authToken))
	return r
}

func basicAuth(user, pass string) string {
	return base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
}
