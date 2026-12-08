package providers

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

func rdapLookup(kind, value string) ([]byte, error) {
	file := "dns"
	if kind == "asn" {
		file = "asn"
	}
	if kind == "ip" {
		file = "ipv6"
		if net.ParseIP(value).To4() != nil {
			file = "ipv4"
		}
	}
	b, e := request("GET", "https://data.iana.org/rdap/"+file+".json", "", "", "", "")
	if e != nil {
		return nil, e
	}
	var boot struct{ Services [][][]string }
	if json.Unmarshal(b, &boot) != nil {
		return nil, fmt.Errorf("invalid IANA bootstrap")
	}
	best := -1
	var bases []string
	for _, s := range boot.Services {
		if len(s) != 2 {
			continue
		}
		for _, key := range s[0] {
			score := -1
			if kind == "domain" {
				if strings.HasSuffix(value, "."+key) {
					score = len(key)
				}
			} else if kind == "asn" {
				parts := strings.SplitN(key, "-", 2)
				lo, e := strconv.ParseUint(parts[0], 10, 32)
				hi := lo
				if len(parts) == 2 {
					hi, _ = strconv.ParseUint(parts[1], 10, 32)
				}
				n, err := strconv.ParseUint(value, 10, 32)
				if e == nil && err == nil && n >= lo && n <= hi {
					score = 0
				}
			} else {
				_, n, err := net.ParseCIDR(key)
				if err == nil && n.Contains(net.ParseIP(value)) {
					score, _ = n.Mask.Size()
				}
			}
			if score > best {
				best = score
				bases = s[1]
			}
		}
	}
	if best < 0 {
		return nil, fmt.Errorf("no authoritative RDAP service")
	}
	allowed := map[string]bool{}
	for _, s := range boot.Services {
		if len(s) != 2 {
			continue
		}
		for _, base := range s[1] {
			u, err := url.Parse(base)
			if err == nil && u.Scheme == "https" && u.User == nil {
				allowed[u.Host] = true
			}
		}
	}
	c := http.Client{Timeout: 25 * time.Second, CheckRedirect: func(r *http.Request, via []*http.Request) error {
		if len(via) >= 5 || r.URL.Scheme != "https" || r.URL.User != nil || !allowed[r.URL.Host] {
			return fmt.Errorf("RDAP redirect outside trusted bootstrap hosts")
		}
		return nil
	}}
	for _, base := range bases {
		u, err := url.Parse(base)
		if err != nil || u.Scheme != "https" || u.User != nil {
			continue
		}
		candidate := value
		resource := kind
		if kind == "asn" {
			resource = "autnum"
		}
		for {
			endpoint := strings.TrimRight(base, "/") + "/" + resource + "/" + url.PathEscape(candidate)
			r, err := c.Get(endpoint)
			if err != nil {
				return nil, fmt.Errorf("RDAP connection or redirect failed")
			}
			b, err := io.ReadAll(io.LimitReader(r.Body, 16<<20+1))
			r.Body.Close()
			if err != nil || len(b) > 16<<20 {
				return nil, fmt.Errorf("RDAP response too large or unreadable")
			}
			if r.StatusCode == 200 {
				return b, nil
			}
			if r.StatusCode != 404 {
				return nil, fmt.Errorf("RDAP HTTP %d", r.StatusCode)
			}
			if kind != "domain" || strings.Count(candidate, ".") < 2 {
				break
			}
			candidate = strings.SplitN(candidate, ".", 2)[1]
		}
	}
	return nil, fmt.Errorf("RDAP registration not found")
}
