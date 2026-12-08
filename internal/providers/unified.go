package providers

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"
)

type Service struct{ Name, Key, Kinds string }

var Services = []Service{
	{"virustotal", KeyEnv, "domain ip hash url"}, {"otx", OTXKeyEnv, "domain ip hash url"},
	{"threatfox", "ABUSECH_AUTH_KEY", "domain ip hash url"}, {"urlhaus", "ABUSECH_AUTH_KEY", "domain url"}, {"malwarebazaar", "ABUSECH_AUTH_KEY", "hash"}, {"rdap", "", "domain ip asn"},
	{"nvd", "NVD_API_KEY", "cve"}, {"cisa-kev", "", "cve"}, {"ransomwarelive", "RANSOMWARELIVE_API_KEY", "recent"}, {"gnews", "GNEWS_API_KEY", "news"}, {"onionsearch", "ONIONSEARCH_API_KEY", "search"},
}

func Status() {
	for _, s := range Services {
		state := "public"
		if s.Key != "" {
			state = "not configured"
			if credentialStatus() != "UNLOCKED" {
				state = "vault locked or not initialized"
			}
			if credentialConfigured(s.Key) {
				state = "configured"
			}
		}
		if s.Kinds == "" {
			state += "; endpoint pending verification"
		}
		fmt.Printf("%-18s %s\n", s.Name, state)
	}
}
func supports(s Service, k string) bool {
	for _, v := range strings.Fields(s.Kinds) {
		if v == k {
			return true
		}
	}
	return false
}
func All(db *sql.DB, k, v string, confirm func() bool) error {
	for _, s := range Services {
		if supports(s, k) {
			fmt.Println("---", s.Name)
			if e := LookupProvider(db, s.Name, k, v, confirm); e != nil {
				fmt.Println("[!]", e)
			}
		}
	}
	return nil
}
func request(method, endpoint, keyHeader, key, body, ctype string) ([]byte, error) {
	req, e := http.NewRequest(method, endpoint, strings.NewReader(body))
	if e != nil {
		return nil, fmt.Errorf("invalid request")
	}
	if keyHeader != "" {
		req.Header.Set(keyHeader, key)
	}
	if ctype != "" {
		req.Header.Set("Content-Type", ctype)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "SPIRAL-CTI/0.7-preview")
	c := http.Client{Timeout: 25 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	r, e := c.Do(req)
	if e != nil {
		return nil, fmt.Errorf("provider connection failed")
	}
	defer r.Body.Close()
	if r.StatusCode != 200 {
		return nil, fmt.Errorf("provider HTTP %d", r.StatusCode)
	}
	b, e := io.ReadAll(io.LimitReader(r.Body, 16<<20+1))
	if e != nil || len(b) > 16<<20 {
		return nil, fmt.Errorf("response unreadable or too large")
	}
	return b, nil
}
func extraLookup(db *sql.DB, p, k, v string, confirm func() bool) error {
	return extraLookupMode(db, p, k, v, confirm, false)
}
func extraLookupMode(db *sql.DB, p, k, v string, confirm func() bool, quiet bool) error {
	var s Service
	for _, x := range Services {
		if x.Name == p {
			s = x
		}
	}
	if !supports(s, k) {
		return fmt.Errorf("unsupported provider or indicator")
	}
	if e := initCache(db); e != nil {
		return e
	}
	var raw string
	var t int64
	e := db.QueryRow(`SELECT response,fetched FROM provider_cache WHERE provider=? AND kind=? AND value=?`, p, k, v).Scan(&raw, &t)
	if e == nil && time.Since(time.Unix(t, 0)) < ttl {
		if quiet {
			fmt.Println("Lookup mode: CACHE")
			return nil
		}
		if p == "onionsearch" {
			fmt.Println("Cache fetched UTC:", fetched25(t))
		}
		return showExtra(p, raw, "CACHE")
	}
	if e != nil && e != sql.ErrNoRows {
		return e
	}
	if s.Key != "" && !credentialConfigured(s.Key) {
		return fmt.Errorf("%s unavailable; use vault unlock or vault set %s", s.Key, p)
	}
	fmt.Println("External provider:", p, "\nQuery to disclose:", v)
	if confirm == nil || !confirm() {
		return fmt.Errorf("lookup cancelled")
	}
	key := credential(s.Key)
	if s.Key != "" && key == "" {
		return fmt.Errorf("vault locked or credential unavailable; lookup cancelled")
	}
	method, endpoint, header, body, ct := "GET", "", "", "", ""
	form := url.Values{}
	switch p {
	case "threatfox":
		method = "POST"
		endpoint = "https://threatfox-api.abuse.ch/api/v1/"
		header = "Auth-Key"
		ct = "application/json"
		q := map[string]any{"query": "search_ioc", "search_term": v, "exact_match": true}
		if k == "hash" {
			q = map[string]any{"query": "search_hash", "hash": v}
		}
		b, _ := json.Marshal(q)
		body = string(b)
	case "urlhaus":
		method = "POST"
		header = "Auth-Key"
		ct = "application/x-www-form-urlencoded"
		endpoint = "https://urlhaus-api.abuse.ch/v1/"
		if k == "domain" {
			endpoint += "host/"
			form.Set("host", v)
		} else {
			endpoint += "url/"
			form.Set("url", v)
		}
		body = form.Encode()
	case "malwarebazaar":
		method = "POST"
		endpoint = "https://mb-api.abuse.ch/api/v1/"
		header = "Auth-Key"
		ct = "application/x-www-form-urlencoded"
		form.Set("query", "get_info")
		form.Set("hash", v)
		body = form.Encode()
	case "rdap":
		endpoint = "https://rdap.org/" + k + "/" + url.PathEscape(v) // bootstrap redirects deliberately not followed
	case "nvd":
		endpoint = "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=" + url.QueryEscape(v)
		header = "apiKey"
	case "cisa-kev":
		endpoint = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	case "ransomwarelive":
		endpoint = "https://api-pro.ransomware.live/victims/recent"
		header = "X-API-KEY"
	case "onionsearch":
		if len(v) > 200 || strings.ContainsAny(v, "\r\n@") {
			return fmt.Errorf("Use a public keyword, maximum 200 characters")
		}
		endpoint = "https://onionsearchengine.com/api.php?page=1&q=" + url.QueryEscape(v)
		header = "X-API-Key"
	case "gnews":
		endpoint = "https://gnews.io/api/v4/search?max=10&q=" + url.QueryEscape(v) + "&apikey=" + url.QueryEscape(key)
	default:
		return fmt.Errorf("provider not implemented")
	}
	var b []byte
	if p == "rdap" {
		b, e = rdapLookup(k, v)
	} else {
		b, e = request(method, endpoint, header, key, body, ct)
	}
	if e != nil {
		return e
	}
	if e := checkCredentialEcho(b, key); e != nil {
		return e
	}
	var obj any
	if json.Unmarshal(b, &obj) != nil {
		return fmt.Errorf("invalid JSON response")
	}
	if m, ok := obj.(map[string]any); ok {
		if p == "onionsearch" && (m["status"] != "success" || m["results"] == nil) {
			return fmt.Errorf("Invalid search response")
		}
		if m["errors"] != nil || m["error"] != nil {
			return fmt.Errorf("provider returned an error")
		}
		if status, ok := m["query_status"].(string); ok && status != "ok" && status != "no_result" && status != "no_results" && status != "hash_not_found" && status != "no_results_found" {
			return fmt.Errorf("provider returned an unsupported query status")
		}
		if p == "cisa-kev" {
			a, ok := m["vulnerabilities"].([]any)
			if !ok {
				return fmt.Errorf("invalid KEV feed")
			}
			matches := []any{}
			for _, x := range a {
				if z, ok := x.(map[string]any); ok && z["cveID"] == v {
					matches = append(matches, z)
				}
			}
			obj = matches
		}
	}
	b, e = json.Marshal(obj)
	if e != nil {
		return e
	}
	_, e = db.Exec(`INSERT INTO provider_cache(provider,kind,value,fetched,response) VALUES(?,?,?,?,?) ON CONFLICT(provider,kind,value) DO UPDATE SET fetched=excluded.fetched,response=excluded.response`, p, k, v, time.Now().Unix(), string(b))
	if e != nil {
		return e
	}
	if k == "news" {
		indexSavedNews(db, string(b))
	}
	if quiet {
		fmt.Println("Lookup mode: LIVE")
		return nil
	}
	if p == "onionsearch" {
		fmt.Println("Collected UTC:", fetched25(time.Now().Unix()))
	}
	return showExtra(p, string(b), "LIVE")
}
func showExtra(p, raw, mode string) error {
	var obj any
	if json.Unmarshal([]byte(raw), &obj) != nil {
		return fmt.Errorf("invalid cache")
	}
	var b bytes.Buffer
	fmt.Fprintln(&b, strings.ToUpper(p), "INTELLIGENCE —", mode)
	if p == "onionsearch" {
		onionMetadata25(&b, obj)
	} else if err := renderTo(&b, p, obj); err != nil {
		return err
	}
	fmt.Fprintln(&b, "External reports are not investigator assessments.")
	_, err := os.Stdout.Write(b.Bytes())
	return err
}

var cvePattern = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,}$`)

func Special(db *sql.DB, p, k, v string, confirm func() bool) error {
	if k == "cve" && !cvePattern.MatchString(v) {
		return fmt.Errorf("invalid CVE ID")
	}
	return extraLookup(db, p, k, v, confirm)
}
