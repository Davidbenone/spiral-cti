package intelligence

import (
	_ "embed"
	"net"
	"net/url"
	"strings"
)

//go:embed public_roots.txt
var rootData string
var publicRoots = func() map[string]bool {
	m := map[string]bool{}
	for _, s := range strings.Split(rootData, "\n") {
		if !strings.HasPrefix(s, "//") {
			m[s] = true
		}
	}
	return m
}()

func validPublicDomain(s string) bool {
	s = strings.ToLower(s)
	i := strings.LastIndex(s, ".")
	return i > 0 && domainPattern.MatchString(s) && publicRoots[s[i+1:]]
}
func validHost(s string) bool {
	return net.ParseIP(s) != nil || validPublicDomain(s) || strings.HasSuffix(s, ".onion") && domainPattern.MatchString(s)
}
func candidateContext(v ResearchIndicator) string {
	h := v.Value
	if v.Type == "url" {
		u, e := url.Parse(h)
		if e == nil {
			h = u.Hostname()
		}
	}
	if ip := net.ParseIP(h); ip != nil {
		if ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
			return "local/private address"
		}
	}
	if v.Type == "domain" || v.Type == "url" {
		for _, d := range []string{"virustotal.com", "any.run", "telegram.org", "t.me", "millenniumbcp.pt"} {
			if h == d || strings.HasSuffix(h, "."+d) {
				if v.Type == "url" && h == "t.me" {
					return "account reference; unverified"
				}
				return "known service context; not a verdict"
			}
		}
	}
	return "unverified candidate"
}
func displayCandidate(v ResearchIndicator) string {
	switch v.Type {
	case "url":
		u, e := url.Parse(v.Value)
		if e == nil {
			return strings.ReplaceAll(u.Scheme, "http", "hxxp") + "://" + strings.ReplaceAll(u.Host, ".", "[.]") + u.EscapedPath()
		}
	case "domain", "ipv4", "onion":
		return strings.ReplaceAll(v.Value, ".", "[.]")
	}
	return v.Value
}
