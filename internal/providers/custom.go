package providers

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode"
)

// Custom sources are immutable HTTPS endpoints. Authentication is header-only.
// Each credential is bound to the complete endpoint and authentication mode.
type CustomSource struct {
	ID, Kind, Endpoint, Auth string
	Enabled                  bool
}

var customID = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
var cveID = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,}$`)

func (s CustomSource) Key() string {
	return fmt.Sprintf("CUSTOM_%x", sha256.Sum256([]byte(s.Kind+"\x00"+s.ID+"\x00"+s.Endpoint+"\x00"+s.Auth)))
}
func customInit(db *sql.DB) error {
	_, e := db.Exec(`CREATE TABLE IF NOT EXISTS custom_sources (kind TEXT NOT NULL,id TEXT NOT NULL,endpoint TEXT NOT NULL,auth TEXT NOT NULL,enabled INTEGER NOT NULL DEFAULT 1,PRIMARY KEY(kind,id))`)
	return e
}
func customEndpoint(raw string) (*url.URL, error) {
	u, e := url.Parse(raw)
	if e != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" || (u.RawQuery != "" || u.ForceQuery) || (u.Port() != "" && u.Port() != "443") || strings.ContainsAny(raw, "\r\n\t") || len(raw) > 2048 {
		return nil, fmt.Errorf("use an HTTPS endpoint without query, fragment, user info or nonstandard port")
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if host == "localhost" || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".onion") {
		return nil, fmt.Errorf("nonpublic endpoint rejected")
	}
	if ip, e := netip.ParseAddr(u.Hostname()); e == nil && !publicAddress(ip) {
		return nil, fmt.Errorf("nonpublic endpoint rejected")
	}
	return u, nil
}

var deniedNetworks = []string{"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4", "2001:db8::/32", "2001::/23", "2002::/16", "64:ff9b::/96", "64:ff9b:1::/48", "100::/64"}

func publicAddress(ip netip.Addr) bool {
	if ip.Zone() != "" {
		return false
	}
	ip = ip.Unmap()
	if ip.Is6() && !netip.MustParsePrefix("2000::/3").Contains(ip) {
		return false
	}
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
		return false
	}
	for _, p := range deniedNetworks {
		if netip.MustParsePrefix(p).Contains(ip) {
			return false
		}
	}
	return true
}
func customClient() *http.Client {
	t := &http.Transport{DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		h, p, e := net.SplitHostPort(addr)
		if e != nil {
			return nil, e
		}
		ips, e := net.DefaultResolver.LookupNetIP(ctx, "ip", h)
		if e != nil || len(ips) == 0 {
			return nil, fmt.Errorf("DNS lookup failed")
		}
		for _, ip := range ips {
			if !publicAddress(ip) {
				return nil, fmt.Errorf("nonpublic DNS result")
			}
		}
		d := net.Dialer{Timeout: 8 * time.Second}
		for _, ip := range ips {
			c, e := d.DialContext(ctx, network, net.JoinHostPort(ip.String(), p))
			if e == nil {
				return c, nil
			}
		}
		return nil, fmt.Errorf("connection failed")
	}, DisableKeepAlives: true, TLSHandshakeTimeout: 8 * time.Second}
	return &http.Client{Transport: t, Timeout: 25 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return fmt.Errorf("redirects prohibited") }}
}
func CustomGet(db *sql.DB, kind, id string) (CustomSource, error) {
	s := CustomSource{Kind: kind, ID: id}
	if !customID.MatchString(id) {
		return s, fmt.Errorf("invalid source ID")
	}
	if e := customInit(db); e != nil {
		return s, e
	}
	e := db.QueryRow(`SELECT endpoint,auth,enabled FROM custom_sources WHERE kind=? AND id=?`, kind, id).Scan(&s.Endpoint, &s.Auth, &s.Enabled)
	if e == sql.ErrNoRows {
		return s, fmt.Errorf("unknown custom source")
	}
	return s, e
}
func customText(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return ' '
		}
		return r
	}, s)
}
func customDecode(s CustomSource, b []byte) ([]byte, int, error) {
	if s.Kind == "news" {
		a, e := parseNewsFeed(b, s.ID)
		if e != nil {
			return nil, 0, fmt.Errorf("invalid or empty RSS/Atom feed")
		}
		raw, e := json.Marshal(object{"articles": a})
		return raw, len(a), e
	}
	// Deliberately narrow JSON adapter; arbitrary vendor schemas are not guessed.
	type record struct {
		ID          string `json:"id"`
		Title       string `json:"title"`
		Description string `json:"description"`
	}
	var a []record
	if err := json.Unmarshal(b, &a); err != nil {
		if s.Kind != "cve" {
			return nil, 0, fmt.Errorf("unsupported CTI JSON")
		}
		a = nil
		var d struct {
			Vulnerabilities []struct {
				CVE struct {
					ID           string                         `json:"id"`
					Descriptions []struct{ Lang, Value string } `json:"descriptions"`
				} `json:"cve"`
			} `json:"vulnerabilities"`
			CVEMetadata struct {
				CVEID string `json:"cveId"`
			} `json:"cveMetadata"`
			Containers struct {
				CNA struct {
					Title        string
					Descriptions []struct{ Lang, Value string }
				}
			}
		}
		var kev struct {
			Vulnerabilities []struct {
				CVEID             string `json:"cveID"`
				VulnerabilityName string `json:"vulnerabilityName"`
				ShortDescription  string `json:"shortDescription"`
			} `json:"vulnerabilities"`
		}
		if json.Unmarshal(b, &d) != nil {
			return nil, 0, fmt.Errorf("unsupported vulnerability JSON")
		}
		if d.CVEMetadata.CVEID != "" {
			desc := ""
			for _, x := range d.Containers.CNA.Descriptions {
				if x.Lang == "en" || desc == "" {
					desc = x.Value
				}
				if x.Lang == "en" {
					break
				}
			}
			title := d.Containers.CNA.Title
			if title == "" {
				title = d.CVEMetadata.CVEID
			}
			a = append(a, record{d.CVEMetadata.CVEID, title, desc})
		} else if len(d.Vulnerabilities) > 0 && d.Vulnerabilities[0].CVE.ID != "" {
			for _, v := range d.Vulnerabilities {
				desc := ""
				for _, x := range v.CVE.Descriptions {
					if x.Lang == "en" || desc == "" {
						desc = x.Value
					}
					if x.Lang == "en" {
						break
					}
				}
				a = append(a, record{v.CVE.ID, v.CVE.ID, desc})
			}
		} else if json.Unmarshal(b, &kev) == nil {
			for _, v := range kev.Vulnerabilities {
				a = append(a, record{v.CVEID, v.VulnerabilityName, v.ShortDescription})
			}
		}
	}
	if len(a) == 0 || len(a) > 5000 {
		return nil, 0, fmt.Errorf("expected supported JSON metadata (1..5000 records)")
	}
	out := []object{}
	seen := map[string]bool{}
	for _, v := range a {
		if s.Kind == "cve" && !cveID.MatchString(v.ID) {
			return nil, 0, fmt.Errorf("invalid CVE identifier")
		}
		if len(v.ID) > 128 || len(v.Title) > 1024 || len(v.Description) > 8192 || strings.TrimSpace(v.ID) == "" || strings.TrimSpace(v.Title) == "" {
			return nil, 0, fmt.Errorf("invalid record fields")
		}
		if seen[v.ID] {
			continue
		}
		seen[v.ID] = true
		out = append(out, object{"id": customText(v.ID), "title": customText(v.Title), "description": customText(v.Description)})
	}
	raw, e := json.Marshal(out)
	return raw, len(out), e
}
func customFetch(db *sql.DB, w io.Writer, s CustomSource, save bool, confirm func() bool) error {
	return customFetchWithClient(db, w, s, save, confirm, customClient())
}
func customFetchWithClient(db *sql.DB, w io.Writer, s CustomSource, save bool, confirm func() bool, client *http.Client) error {
	if !s.Enabled {
		return fmt.Errorf("source disabled")
	}
	u, e := customEndpoint(s.Endpoint)
	if e != nil {
		return e
	}
	fmt.Fprintln(w, "External HTTPS host:", u.Hostname())
	if !confirm() {
		return fmt.Errorf("cancelled")
	}
	key := ""
	if s.Auth != "none" {
		key = credential(s.Key())
		if key == "" {
			return fmt.Errorf("credential missing or vault locked")
		}
	}
	req, e := http.NewRequest("GET", s.Endpoint, nil)
	if e != nil {
		return fmt.Errorf("invalid request")
	}
	switch s.Auth {
	case "bearer":
		req.Header.Set("Authorization", "Bearer "+key)
	case "api-key":
		req.Header.Set("X-API-Key", key)
	case "none":
	default:
		return fmt.Errorf("unsupported authentication")
	}
	r, e := client.Do(req)
	if e != nil {
		return fmt.Errorf("custom source connection failed")
	}
	defer r.Body.Close()
	if r.StatusCode != 200 {
		return fmt.Errorf("source HTTP %d", r.StatusCode)
	}
	b, e := io.ReadAll(io.LimitReader(r.Body, (4<<20)+1))
	if e != nil || len(b) > 4<<20 {
		return fmt.Errorf("invalid response size")
	}
	if e = checkCredentialEcho(b, key); e != nil {
		return e
	}
	raw, n, e := customDecode(s, b)
	if e != nil {
		return e
	}
	if e = checkCredentialEcho(raw, key); e != nil {
		return e
	}
	if redactKnown(string(raw)) != string(raw) {
		return fmt.Errorf("response contains known authentication material; discarded")
	}
	if save {
		if e = initCache(db); e != nil {
			return e
		}
		kind := s.Kind
		if kind != "news" {
			kind = "custom-" + kind
		}
		_, e = db.Exec(`INSERT INTO provider_cache(provider,kind,value,fetched,response) VALUES(?,?,?,?,?) ON CONFLICT(provider,kind,value) DO UPDATE SET fetched=excluded.fetched,response=excluded.response`, "custom:"+s.Kind+":"+s.ID, kind, s.Key(), time.Now().Unix(), string(raw))
		if e != nil {
			return e
		}
		if kind == "news" {
			indexSavedNews(db, string(raw))
		}
	}
	fmt.Fprintf(w, "Validated records: %d | Cached: %t\n", n, save)
	return nil
}
func CustomCommand(db *sql.DB, w io.Writer, kind string, args []string, confirm func() bool) error {
	if kind != "news" && kind != "cve" && kind != "cti" {
		return fmt.Errorf("unsupported source kind")
	}
	if e := customInit(db); e != nil {
		return e
	}
	if len(args) == 0 {
		args = []string{"list"}
	}
	op := args[0]
	if op == "list" && len(args) == 1 {
		rows, e := db.Query(`SELECT id,endpoint,auth,enabled FROM custom_sources WHERE kind=? ORDER BY id`, kind)
		if e != nil {
			return e
		}
		defer rows.Close()
		n := 0
		for rows.Next() {
			s := CustomSource{Kind: kind}
			if e = rows.Scan(&s.ID, &s.Endpoint, &s.Auth, &s.Enabled); e != nil {
				return e
			}
			state := "public"
			if s.Auth != "none" {
				state = "not configured"
				if credentialStatus() != "UNLOCKED" {
					state = "vault unavailable"
				} else if credentialConfigured(s.Key()) {
					state = "configured"
				}
			}
			fmt.Fprintf(w, "%s | %s | enabled=%t | %s\n", s.ID, s.Auth, s.Enabled, state)
			n++
		}
		fmt.Fprintf(w, "Custom %s sources: %d\n", kind, n)
		return rows.Err()
	}
	if op == "add" {
		if len(args) < 3 || len(args) > 4 || !customID.MatchString(args[1]) {
			return fmt.Errorf("usage: add ID HTTPS_URL [none/bearer/api-key]")
		}
		if redactKnown(args[2]) != args[2] {
			return fmt.Errorf("endpoint contains known authentication material; use the vault")
		}
		if _, e := customEndpoint(args[2]); e != nil {
			return e
		}
		auth := "none"
		if len(args) == 4 {
			auth = args[3]
		}
		if auth != "none" && auth != "bearer" && auth != "api-key" {
			return fmt.Errorf("unsupported authentication")
		}
		res, e := db.Exec(`INSERT OR IGNORE INTO custom_sources(kind,id,endpoint,auth) VALUES(?,?,?,?)`, kind, args[1], args[2], auth)
		if e != nil {
			return e
		}
		n, e := res.RowsAffected()
		if e != nil {
			return e
		}
		if n == 0 {
			return fmt.Errorf("source already exists")
		}
		fmt.Fprintln(w, "Custom source registered. Test before syncing.")
		return nil
	}
	if op == "lookup" && kind == "cve" && len(args) == 3 && cveID.MatchString(strings.ToUpper(args[2])) {
		s, e := CustomGet(db, kind, args[1])
		if e != nil {
			return e
		}
		if e = initCache(db); e != nil {
			return e
		}
		var raw string
		if e = db.QueryRow(`SELECT response FROM provider_cache WHERE provider=? AND kind='custom-cve' AND value=?`, "custom:cve:"+s.ID, s.Key()).Scan(&raw); e != nil {
			return fmt.Errorf("no cached results")
		}
		var a []object
		if json.Unmarshal([]byte(raw), &a) != nil {
			return fmt.Errorf("invalid cached data")
		}
		for _, v := range a {
			if v["id"] == strings.ToUpper(args[2]) {
				b, e := json.Marshal(v)
				if e != nil {
					return e
				}
				fmt.Fprintln(w, redactKnown(string(b)))
				return nil
			}
		}
		return fmt.Errorf("CVE not present in source cache")
	}
	if len(args) != 2 {
		return fmt.Errorf("expected source ID")
	}
	s, e := CustomGet(db, kind, args[1])
	if e != nil {
		return e
	}
	switch op {
	case "enable", "disable":
		_, e = db.Exec(`UPDATE custom_sources SET enabled=? WHERE kind=? AND id=?`, op == "enable", kind, s.ID)
		if e == nil {
			fmt.Fprintln(w, "Source updated.")
		}
		return e
	case "remove":
		if s.Auth != "none" && credentialConfigured(s.Key()) {
			return fmt.Errorf("remove the encrypted key first")
		}
		if s.Auth != "none" && credentialStatus() != "UNLOCKED" {
			return fmt.Errorf("unlock vault before removing authenticated source")
		}
		_, e = db.Exec(`DELETE FROM custom_sources WHERE kind=? AND id=?`, kind, s.ID)
		if e == nil {
			fmt.Fprintln(w, "Source removed; historical cache retained.")
		}
		return e
	case "info":
		u, err := customEndpoint(s.Endpoint)
		if err != nil {
			return err
		}
		fmt.Fprintf(w, "%s | host=%s | %s | enabled=%t | key configured=%t\n", s.ID, u.Hostname(), s.Auth, s.Enabled, credentialConfigured(s.Key()))
		return nil
	case "test", "sync":
		return customFetch(db, w, s, op == "sync", confirm)
	case "results":
		k := kind
		if k != "news" {
			k = "custom-" + k
		}
		if e = initCache(db); e != nil {
			return e
		}
		var raw string
		e = db.QueryRow(`SELECT response FROM provider_cache WHERE provider=? AND kind=? AND value=?`, "custom:"+kind+":"+s.ID, k, s.Key()).Scan(&raw)
		if e == sql.ErrNoRows {
			return fmt.Errorf("no cached results")
		}
		if e != nil {
			return e
		}
		fmt.Fprintln(w, redactKnown(customText(raw)))
		return nil
	default:
		return fmt.Errorf("unknown source operation")
	}
}
