package proxy

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
)

// resolveCredentialsForRequest resolves the credentials for one request. A
// resolver marked AlwaysInject does not take part in the selection: its result
// joins the credentials that the host sends without it.
func (p *Proxy) resolveCredentialsForRequest(ctxReq, innerReq *http.Request, host, path string) (resolvedCredentials, error) {
	rule, rank := p.unmatchedResolver(ctxReq, host)
	if !rule.alwaysInject || rule.resolve == nil {
		return p.resolveSelectedCredentials(ctxReq, innerReq, host, path)
	}
	if getRunContext(ctxReq) == nil {
		if _, static := p.getCredentialsMatch(host); static.outranks(rank) {
			return p.resolveSelectedCredentials(ctxReq, innerReq, host, path)
		}
	}

	// Both resolvers can read the same subject header, and each removes it.
	ruleReq := innerReq.WithContext(innerReq.Context())
	ruleReq.Header = innerReq.Header.Clone()
	sent := sentHeaders(innerReq)

	res, err := p.resolveSelectedCredentials(ctxReq, innerReq, host, path)
	if err != nil {
		return resolvedCredentials{}, err
	}
	own, err := rule.resolve(ruleReq.Context(), ctxReq, ruleReq, host)
	var declined *ResolverDeclined
	switch {
	case errors.As(err, &declined):
		if declined.ExplicitOnly && !res.matched {
			if res.creds = explicitStatics(sent, innerReq, res.creds); len(res.creds) == 0 {
				return resolvedCredentials{}, &CredentialRequiredError{Grant: declined.Grant, Host: host, Reason: declined.Reason}
			}
		}
		if res.declined == nil {
			res.declined = declined
		}
		res.skipReason = declined.SkipReason
		return res, nil
	case err != nil:
		return resolvedCredentials{}, err
	}
	if res.matched {
		res.creds = alongside(res.creds, own)
		return res, nil
	}
	creds := slices.Clone(own)
	for i := range creds {
		creds[i].AlwaysInject, creds[i].companion = true, true
	}
	for _, c := range res.creds {
		if !answersHeader(own, c.Name) {
			c.withheld = rule.optional && len(own) > 0 && c.Empty && !c.AlwaysInject
			creds = append(creds, c)
		}
	}
	res.creds = creds
	return res, nil
}

// unmatchedResolver returns the resolver without a match that is in effect for
// host, and the rank of its host key. The zero entry means there is none.
func (p *Proxy) unmatchedResolver(ctxReq *http.Request, host string) (credentialResolverEntry, hostMatch) {
	rc := getRunContext(ctxReq)
	if rc == nil {
		p.mu.RLock()
		defer p.mu.RUnlock()
		unmatched := func(e credentialResolverEntry) bool { return e.match == nil }
		entries, rank := lookupHostKeyed(p.credentialResolvers, host, func(entries []credentialResolverEntry) bool {
			return slices.ContainsFunc(entries, unmatched)
		})
		if i := slices.IndexFunc(entries, unmatched); i >= 0 {
			return entries[i], rank
		}
		return credentialResolverEntry{}, hostMatch{}
	}
	entries, rank := lookupHostKeyed(rc.Credentials, host, func(entries []CredentialHeader) bool {
		return slices.ContainsFunc(entries, func(c CredentialHeader) bool { return c.Match == nil })
	})
	i := slices.IndexFunc(entries, func(c CredentialHeader) bool { return c.Match == nil && c.Resolver != nil })
	if i < 0 {
		return credentialResolverEntry{}, hostMatch{}
	}
	c := normalizeCredentialHeader(entries[i])
	resolve := credentialResolverWithPolicy(c, c.Resolver)
	return credentialResolverEntry{
		header: c.Name, alwaysInject: c.AlwaysInject, optional: c.Source.Optional,
		resolve: func(ctx context.Context, proxyReq, innerReq *http.Request, host string) ([]CredentialHeader, error) {
			resolved, err := resolve(ctx, proxyReq, innerReq, host)
			if err == nil && len(resolved) == 0 && c.Source.StaticFallback == "explicit" {
				err = &ResolverDeclined{ExplicitOnly: true, Grant: c.Grant}
			}
			return resolved, err
		},
	}, rank
}

// matchedCredentials returns the credentials that a match selected, with the
// static credentials that accompany every request to the host.
func matchedCredentials(selected, statics []CredentialHeader) resolvedCredentials {
	always := slices.DeleteFunc(slices.Clone(statics), func(c CredentialHeader) bool { return !c.AlwaysInject })
	return resolvedCredentials{creds: alongside(selected, always), matched: true}
}

// alongside adds the credentials of extra whose header selected does not
// answer. It marks every credential AlwaysInject when it adds one, so a client
// value for an added header cannot deselect the others.
func alongside(selected, extra []CredentialHeader) []CredentialHeader {
	out := slices.Clone(selected)
	for _, c := range extra {
		if !answersHeader(selected, c.Name) {
			out = append(out, c)
		}
	}
	if len(out) == len(selected) {
		return selected
	}
	for i := range out {
		out[i].AlwaysInject = true
	}
	return out
}

// explicitStatics returns the static credentials that the client named and the
// ones that accompany every request, or nil when the client named none.
func explicitStatics(sentBefore map[string]bool, req *http.Request, statics []CredentialHeader) []CredentialHeader {
	named := namedByClient(sentBefore, req, statics)
	if len(named) == 0 {
		return nil
	}
	out := named
	for _, c := range statics {
		if c.AlwaysInject && !answersHeader(named, c.Name) {
			out = append(out, c)
		}
	}
	return out
}

// dropOptionalHeader removes what the client sent in the header of an optional
// resolver of host, unless the proxy wrote it. The upstream reads that header
// as an identity that the proxy vouches for.
func (p *Proxy) dropOptionalHeader(ctxReq, out *http.Request, host string, injected map[string]bool) {
	rule, _ := p.unmatchedResolver(ctxReq, host)
	if !rule.optional {
		return
	}
	for name := range out.Header {
		if foldHeaderName(name) == foldHeaderName(rule.header) && !injected[strings.ToLower(name)] {
			delete(out.Header, name)
		}
	}
}
