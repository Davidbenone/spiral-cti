package providers

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

const KeyEnv = "VIRUSTOTAL_API_KEY"
const ttl = 24 * time.Hour

var hashPattern = regexp.MustCompile(`^(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64})$`)
var domainPattern = regexp.MustCompile(`^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)

func Target(kind, value string) (string, string, error) {
	value = strings.TrimSpace(value)
	bad := func() (string, string, error) { return "", "", fmt.Errorf("invalid or unsupported %s indicator", kind) }
	switch kind {
	case "domain":
		value = strings.ToLower(strings.TrimSuffix(strings.ReplaceAll(value, "[.]", "."), "."))
		if len(value) > 253 || !strings.Contains(value, ".") || net.ParseIP(value) != nil {
			return bad()
		}
		for _, suffix := range []string{".local", ".localhost", ".internal", ".test", ".invalid", ".onion", ".home.arpa"} {
			if strings.HasSuffix(value, suffix) {
				return bad()
			}
		}
		for _, p := range strings.Split(value, ".") {
			if !domainPattern.MatchString(p) {
				return bad()
			}
		}
		return value, "domains/" + value, nil
	case "ip":
		ip := net.ParseIP(strings.ReplaceAll(value, "[.]", "."))
		if ip == nil || !ip.IsGlobalUnicast() || ip.IsPrivate() {
			return bad()
		}
		return ip.String(), "ip_addresses/" + ip.String(), nil
	case "hash":
		if !hashPattern.MatchString(value) {
			return bad()
		}
		value = strings.ToLower(value)
		return value, "files/" + value, nil
	case "url":
		value = strings.ReplaceAll(value, "[.]", ".")
		if strings.HasPrefix(value, "hxxps://") {
			value = "https://" + value[8:]
		} else if strings.HasPrefix(value, "hxxp://") {
			value = "http://" + value[7:]
		}
		u, e := url.Parse(value)
		if e != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || (u.Scheme != "https" && u.Scheme != "http") {
			return bad()
		}
		if ip := net.ParseIP(u.Hostname()); ip != nil {
			if !ip.IsGlobalUnicast() || ip.IsPrivate() {
				return bad()
			}
		} else {
			if _, _, err := Target("domain", u.Hostname()); err != nil {
				return bad()
			}
		}
		return value, "urls/" + base64.RawURLEncoding.EncodeToString([]byte(value)), nil
	default:
		return bad()
	}
}

type Report struct {
	Data struct {
		Attributes struct {
			Stats map[string]int `json:"last_analysis_stats"`
			Date  int64          `json:"last_analysis_date"`
		} `json:"attributes"`
	} `json:"data"`
}

func initCache(db *sql.DB) error {
	_, e := db.Exec(`CREATE TABLE IF NOT EXISTS provider_cache (provider TEXT NOT NULL, kind TEXT NOT NULL, value TEXT NOT NULL, fetched INTEGER NOT NULL, response TEXT NOT NULL, PRIMARY KEY(provider,kind,value))`)
	return e
}
func CacheCount(db *sql.DB) (int, error) {
	if e := initCache(db); e != nil {
		return 0, e
	}
	var n int
	e := db.QueryRow(`SELECT COUNT(*) FROM provider_cache`).Scan(&n)
	return n, e
}
func Lookup(db *sql.DB, kind, value string, confirm func() bool) error {
	return LookupProvider(db, "virustotal", kind, value, confirm)
}
func LookupProvider(db *sql.DB, provider, kind, value string, confirm func() bool) error {
	if provider == "all" {
		return All(db, kind, value, confirm)
	}
	value, path, e := Target(kind, value)
	if e != nil {
		return e
	}
	if e = initCache(db); e != nil {
		return e
	}
	// Normalize stored indicators before comparing, including defanged URLs.
	rows, e := db.Query(`SELECT i.type,i.value FROM research_indicators r JOIN indicators i ON i.id=r.indicator_id LEFT JOIN research_metadata m ON m.research_id=r.research_id WHERE COALESCE(m.classification,'PRIVATE')<>'PUBLIC'`)
	if e != nil {
		return e
	}
	for rows.Next() {
		var k, v string
		if e = rows.Scan(&k, &v); e != nil {
			rows.Close()
			return e
		}
		k = strings.ToLower(k)
		if k == "ipv4" || k == "ipv6" {
			k = "ip"
		}
		normalized, _, err := Target(k, v)
		if strings.EqualFold(v, value) || (err == nil && strings.EqualFold(normalized, value)) {
			rows.Close()
			return fmt.Errorf("indicator linked to non-public research; lookup blocked")
		}
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return e
	}
	if provider != "virustotal" && provider != "otx" {
		return extraLookup(db, provider, kind, value, confirm)
	}
	if provider == "otx" {
		return lookupOTX(db, kind, value, confirm)
	}
	var raw string
	var fetched int64
	e = db.QueryRow(`SELECT response,fetched FROM provider_cache WHERE provider='virustotal' AND kind=? AND value=?`, kind, value).Scan(&raw, &fetched)
	if e == nil && time.Since(time.Unix(fetched, 0)) < ttl {
		return display(raw, fetched, "CACHE")
	}
	if e != nil && e != sql.ErrNoRows {
		return e
	}
	if !credentialConfigured(KeyEnv) {
		return fmt.Errorf("%s unavailable; use vault unlock or vault set virustotal", KeyEnv)
	}
	fmt.Println("External provider: VirusTotal (GET existing report only)")
	fmt.Println("Indicator to disclose:", value)
	fmt.Println("Do not disclose private or confidential indicators.")
	if confirm == nil || !confirm() {
		return fmt.Errorf("lookup cancelled")
	}
	key := credential(KeyEnv)
	if key == "" {
		return fmt.Errorf("vault locked or credential unavailable; lookup cancelled")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	req, e := http.NewRequestWithContext(ctx, http.MethodGet, "https://www.virustotal.com/api/v3/"+path, nil)
	if e != nil {
		return fmt.Errorf("invalid request")
	}
	req.Header.Set("x-apikey", key)
	req.Header.Set("Accept", "application/json")
	client := &http.Client{Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, e := client.Do(req)
	if e != nil {
		return fmt.Errorf("VirusTotal connection failed")
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case 404:
		return fmt.Errorf("no existing report found; nothing submitted")
	case 429:
		return fmt.Errorf("provider quota or rate limit reached; retry later")
	case 401, 403:
		return fmt.Errorf("provider authentication or permission denied")
	case 200:
	default:
		return fmt.Errorf("provider HTTP %d", resp.StatusCode)
	}
	b, e := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if e != nil {
		return e
	}
	if e := checkCredentialEcho(b, key); e != nil {
		return e
	}
	var report Report
	if json.Unmarshal(b, &report) != nil || report.Data.Attributes.Stats == nil {
		return fmt.Errorf("invalid or incomplete provider response")
	}
	compact, e := json.Marshal(report)
	if e != nil {
		return e
	}
	fetched = time.Now().Unix()
	raw = string(compact)
	_, e = db.Exec(`INSERT INTO provider_cache(provider,kind,value,fetched,response) VALUES('virustotal',?,?,?,?) ON CONFLICT(provider,kind,value) DO UPDATE SET fetched=excluded.fetched,response=excluded.response`, kind, value, fetched, raw)
	if e != nil {
		return e
	}
	return display(raw, fetched, "LIVE")
}
func display(raw string, fetched int64, source string) error {
	var r Report
	if e := json.Unmarshal([]byte(raw), &r); e != nil {
		return e
	}
	fmt.Println("VIRUSTOTAL INTELLIGENCE —", source)
	fmt.Println("Fetched UTC:", time.Unix(fetched, 0).UTC().Format(time.RFC3339))
	if r.Data.Attributes.Date > 0 {
		fmt.Println("Analysis UTC:", time.Unix(r.Data.Attributes.Date, 0).UTC().Format(time.RFC3339))
	}
	for _, k := range []string{"malicious", "suspicious", "harmless", "undetected", "timeout"} {
		if n, ok := r.Data.Attributes.Stats[k]; ok {
			fmt.Printf("%-14s %d\n", k, n)
		}
	}
	fmt.Println("Provider results are not investigator assessments.")
	return nil
}
