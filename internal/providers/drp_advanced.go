package providers

import (
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const drpSchema = `CREATE TABLE IF NOT EXISTS drp_alerts (
 id INTEGER PRIMARY KEY, fingerprint TEXT NOT NULL UNIQUE,
 watch_kind TEXT NOT NULL, watch_value TEXT NOT NULL, provider TEXT NOT NULL,
 category TEXT NOT NULL, candidate TEXT NOT NULL, title TEXT NOT NULL,
 risk TEXT NOT NULL, confidence TEXT NOT NULL, first_seen INTEGER NOT NULL,
 last_seen INTEGER NOT NULL, acknowledged INTEGER NOT NULL DEFAULT 0)`

func initDRPAlerts(db *sql.DB) error { _, err := db.Exec(drpSchema); return err }

// ASCII hostname-like tokens observed in cached text, not generated or resolved.
var drpHost = regexp.MustCompile(`(?i)[a-z0-9-]+(?:\.[a-z0-9-]+)+`)
var drpURL = regexp.MustCompile(`(?i)https?://[^\s<>"']+`)
var drpEmail = regexp.MustCompile(`(?i)[a-z0-9_.+%-]+@[a-z0-9.-]+`)

func observedDRPHosts(text string) []string {
	seen := map[string]bool{}
	out := []string{}
	add := func(host string) {
		host = strings.TrimSuffix(strings.ToLower(host), ".")
		if len(host) <= 253 && domainWatch.MatchString(host) && net.ParseIP(host) == nil && !strings.HasSuffix(host, ".onion") && !seen[host] {
			seen[host] = true
			out = append(out, host)
		}
	}
	text = drpURL.ReplaceAllStringFunc(text, func(raw string) string {
		u, e := url.Parse(strings.TrimRight(raw, ".,;!?)]"))
		if e == nil && u.User == nil {
			add(u.Hostname())
		}
		return " "
	})
	text = drpEmail.ReplaceAllString(text, " ")
	for _, m := range drpHost.FindAllStringIndex(text, -1) {
		// Do not split malformed dotted labels or embedded identifiers.
		if m[0] > 0 && strings.ContainsRune("._-@", rune(text[m[0]-1])) {
			continue
		}
		if m[1] < len(text) && (strings.ContainsRune("_-@", rune(text[m[1]])) || (text[m[1]] == '.' && m[1]+1 < len(text) && strings.ContainsRune(".-", rune(text[m[1]+1])))) {
			continue
		}
		add(text[m[0]:m[1]])
	}
	return out
}
func similarDRP(watched, candidate string) bool {
	if watched == candidate || net.ParseIP(candidate) != nil || !domainWatch.MatchString(candidate) || strings.HasSuffix(candidate, ".onion") || strings.HasSuffix(candidate, "."+watched) {
		return false
	}
	// Compare the first label only for a common suffix; require >=4 characters.
	a, as, _ := strings.Cut(watched, ".")
	b, bs, _ := strings.Cut(candidate, ".")
	if len(a) < 4 || len(b) < 3 || len(candidate) > 253 {
		return false
	}
	if a == b && as != bs && !strings.Contains(as, ".") && !strings.Contains(bs, ".") {
		return true
	}
	return as == bs && oneEditDRP(a, b)
}
func oneEditDRP(a, b string) bool {
	if a == b || len(a)-len(b) > 1 || len(b)-len(a) > 1 {
		return false
	}
	if len(a) > len(b) {
		a, b = b, a
	}
	i := 0
	for i < len(a) && a[i] == b[i] {
		i++
	}
	if len(a) == len(b) {
		if i+1 < len(a) && a[i] == b[i+1] && a[i+1] == b[i] && a[i+2:] == b[i+2:] {
			return true
		}
		return a[i+1:] == b[i+1:]
	}
	return a[i:] == b[i+1:]
}

type drpAlert struct {
	ID           int64  `json:"id"`
	WatchKind    string `json:"watch_kind"`
	WatchValue   string `json:"watch_value"`
	Provider     string `json:"provider"`
	Category     string `json:"category"`
	Candidate    string `json:"candidate,omitempty"`
	Title        string `json:"title"`
	Risk         string `json:"risk"`
	Confidence   string `json:"confidence"`
	FirstSeen    int64  `json:"first_seen_unix"`
	LastSeen     int64  `json:"last_seen_unix"`
	Acknowledged int64  `json:"acknowledged_unix"`
	fingerprint  string
}

func safeDRP(s string) string {
	if strings.TrimSpace(s) == "" {
		return ""
	}
	return clean25(redactKnown(s))
}
func makeDRP(a watchEntry, p, k, c, title, desc string, fetched int64) drpAlert {
	category := k
	risk, confidence := "LOW", "MEDIUM"
	if k == "recent" {
		category = "ransomware-claim"
		risk = "MEDIUM"
	}
	if k == "search" {
		category = "darkweb-index"
		risk = "MEDIUM"
		confidence = "LOW"
	}
	if c != "" {
		category = "similar-domain"
		risk = "MEDIUM"
		confidence = "LOW"
	}
	x := drpAlert{WatchKind: a.kind, WatchValue: safeDRP(a.value), Provider: safeDRP(p), Category: category, Candidate: safeDRP(c), Title: safeDRP(title), Risk: risk, Confidence: confidence, FirstSeen: fetched, LastSeen: fetched}
	// Stable identity: independent of the watchlist row ID and cache query; no raw URL or text persisted.
	identity, _ := json.Marshal([]string{a.kind, x.WatchValue, x.Provider, k, x.Category, x.Candidate, x.Title, safeDRP(desc)})
	x.fingerprint = fmt.Sprintf("%x", sha256.Sum256(identity))
	return x
}
func scanDRP(db *sql.DB, w io.Writer, watches []watchEntry) error {
	if len(watches) == 0 {
		fmt.Fprintln(w, "Watchlist empty.")
		return nil
	}
	if err := initCache(db); err != nil {
		return err
	}
	rows, err := db.Query(`SELECT provider,kind,fetched,response FROM provider_cache WHERE kind='news' OR (provider='ransomwarelive' AND kind='recent') OR (provider='onionsearch' AND kind='search') ORDER BY fetched DESC,provider,value`)
	if err != nil {
		return err
	}
	defer rows.Close()
	seen := map[string]drpAlert{}
	order := []string{}
	records, invalid := 0, 0
	for rows.Next() {
		var p, k, raw string
		var fetched int64
		if err = rows.Scan(&p, &k, &fetched, &raw); err != nil {
			return err
		}
		records++
		var data any
		if json.Unmarshal([]byte(raw), &data) != nil {
			invalid++
			continue
		}
		field := "articles"
		if k == "recent" {
			field = "victims"
		}
		if k == "search" {
			field = "results"
		}
		items, ok := obj(data)[field].([]any)
		if !ok {
			invalid++
			continue
		}
		for _, item := range items {
			q := obj(item)
			title, _ := indexTextRC3(q, "title", "name")
			if k == "recent" {
				title, _ = indexTextRC3(q, "victim")
			}
			desc, _ := indexTextRC3(q, "description", "snippet", "summary")
			body := redactKnown(title + " " + desc)
			if k == "recent" {
				website, _ := indexTextRC3(q, "website")
				body += " " + redactKnown(website)
			}
			for _, a := range watches {
				add := func(candidate string) {
					x := makeDRP(a, p, k, candidate, title, desc, fetched)
					if old, ok := seen[x.fingerprint]; ok {
						if fetched < old.FirstSeen {
							old.FirstSeen = fetched
						}
						seen[x.fingerprint] = old
						return
					}
					seen[x.fingerprint] = x
					order = append(order, x.fingerprint)
				}
				if watchMatch(a, body) {
					add("")
				}
				if a.kind == "domain" {
					for _, host := range observedDRPHosts(body) {
						if similarDRP(a.value, host) {
							add(host)
						}
					}
				}
			}
		}
	}
	if err = rows.Err(); err != nil {
		return err
	}
	if err = rows.Close(); err != nil {
		return err
	}
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	added := 0
	for _, key := range order {
		x := seen[key]
		r, e := tx.Exec(`INSERT INTO drp_alerts(fingerprint,watch_kind,watch_value,provider,category,candidate,title,risk,confidence,first_seen,last_seen) VALUES(?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(fingerprint) DO NOTHING`, key, x.WatchKind, x.WatchValue, x.Provider, x.Category, x.Candidate, x.Title, x.Risk, x.Confidence, x.FirstSeen, x.LastSeen)
		if e != nil {
			return e
		}
		n, e := r.RowsAffected()
		if e != nil {
			return e
		}
		added += int(n)
		if n == 0 {
			if _, e = tx.Exec(`UPDATE drp_alerts SET first_seen=min(first_seen,?),last_seen=max(last_seen,?) WHERE fingerprint=?`, x.FirstSeen, x.LastSeen, key); e != nil {
				return e
			}
		}
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	fmt.Fprintln(w, "DRP | Cached candidates only; not verified incidents. No network requests.")
	for i, key := range order {
		if i >= 100 {
			break
		}
		x := seen[key]
		fmt.Fprintf(w, "%s | %s | %s | %s | %s | %s\n", x.WatchValue, x.Provider, x.Category, x.Candidate, time.Unix(x.LastSeen, 0).UTC().Format(time.RFC3339), x.Title)
	}
	fmt.Fprintf(w, "Cache records: %d | Invalid records: %d | Candidate mentions: %d | New alerts: %d | Display limit: 100\n", records, invalid, len(order), added)
	return nil
}
func drpAlerts(db *sql.DB, w io.Writer, args []string) error {
	if args[0] == "ack" {
		if len(args) != 2 {
			return fmt.Errorf("usage: drp ack <id>")
		}
		id, e := strconv.ParseInt(args[1], 10, 64)
		if e != nil || id <= 0 {
			return fmt.Errorf("invalid alert ID")
		}
		r, e := db.Exec(`UPDATE drp_alerts SET acknowledged=? WHERE id=? AND acknowledged=0`, time.Now().Unix(), id)
		if e != nil {
			return e
		}
		n, e := r.RowsAffected()
		if e == nil {
			fmt.Fprintf(w, "Acknowledged: %d\n", n)
		}
		return e
	}
	if len(args) != 1 {
		return fmt.Errorf("unexpected arguments")
	}
	if args[0] == "stats" {
		var total, open int64
		if e := db.QueryRow(`SELECT count(*),count(CASE WHEN acknowledged=0 THEN 1 END) FROM drp_alerts`).Scan(&total, &open); e != nil {
			return e
		}
		fmt.Fprintf(w, "DRP alerts: %d | Open: %d | Acknowledged: %d\n", total, open, total-open)
		return nil
	}
	query := `SELECT id,watch_kind,watch_value,provider,category,candidate,title,risk,confidence,first_seen,last_seen,acknowledged FROM drp_alerts`
	if args[0] == "alerts" {
		query += ` WHERE acknowledged=0`
	}
	query += ` ORDER BY last_seen DESC,id DESC LIMIT 101`
	if args[0] == "export" {
		query = strings.Replace(query, "LIMIT 101", "LIMIT 1001", 1)
	}
	rows, e := db.Query(query)
	if e != nil {
		return e
	}
	defer rows.Close()
	list := []drpAlert{}
	for rows.Next() {
		var x drpAlert
		if e = rows.Scan(&x.ID, &x.WatchKind, &x.WatchValue, &x.Provider, &x.Category, &x.Candidate, &x.Title, &x.Risk, &x.Confidence, &x.FirstSeen, &x.LastSeen, &x.Acknowledged); e != nil {
			return e
		}
		x.WatchValue = safeDRP(x.WatchValue)
		x.Candidate = safeDRP(x.Candidate)
		x.Title = safeDRP(x.Title)
		x.Provider = safeDRP(x.Provider)
		list = append(list, x)
	}
	if e = rows.Err(); e != nil {
		return e
	}
	limit := 100
	if args[0] == "export" {
		limit = 1000
	}
	truncated := len(list) > limit
	if truncated {
		list = list[:limit]
	}
	if args[0] == "export" {
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(struct {
			Notice    string     `json:"notice"`
			Truncated bool       `json:"truncated"`
			Alerts    []drpAlert `json:"alerts"`
		}{"Unverified cached candidates; not confirmed incidents. Best-effort redaction.", truncated, list})
	}
	for _, x := range list {
		status := "OPEN"
		if x.Acknowledged != 0 {
			status = "ACKNOWLEDGED"
		}
		fmt.Fprintf(w, "%d | %s | %s | %s | %s | %s | %s | %s | %s\n", x.ID, status, x.WatchValue, x.Category, x.Risk, x.Confidence, x.Provider, x.Candidate, x.Title)
	}
	fmt.Fprintf(w, "Displayed alerts: %d | More available: %t\n", len(list), truncated)
	return nil
}
