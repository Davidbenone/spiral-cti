package providers

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"
)

func asObject19(v any) object { return obj(v) }

// Candidate groups use explicit entity and event terms, not publisher location.
func incidentGroups(items []object) map[string][]object {
	rules := []struct {
		name   string
		entity []string
		event  []string
	}{
		{"FIFA", []string{"fifa"}, []string{"breach", "cyber-attack", "ciberataque", "roubarem"}},
		{"FinCEN", []string{"fincen", "financial crimes agency"}, []string{"offline", "cyber intrusion", "cybersecurity incident"}},
		{"1Password", []string{"1password"}, []string{"breach", "hacked", "gehackt", "violata", "stolen"}},
		{"UK pensions", []string{"pension"}, []string{"offline", "cyberattack", "cyber incident"}},
		{"US Air Force cloud", []string{"air force"}, []string{"cloud"}},
		{"Barcelona and Girona arrests", []string{"barcelona"}, []string{"girona"}},
	}
	out := map[string][]object{}
	for _, q := range items {
		t := strings.ToLower(val(q["title"]) + " " + val(q["description"]))
		cat := classifyNews(val(q["title"]), val(q["description"]))
		if cat != "REPORTED INCIDENT" && cat != "LAW ENFORCEMENT" && cat != "UNVERIFIED CLAIM" {
			continue
		}
		for _, r := range rules {
			if has19(t, r.entity) && has19(t, r.event) {
				date, e := time.Parse(time.RFC3339, normalizedDate(val(q["publishedAt"])))
				if e == nil {
					k := r.name + " | " + date.Format("2006-01-02")
					out[k] = append(out[k], q)
				}
				break
			}
		}
	}
	for k, g := range out {
		if len(g) < 2 {
			delete(out, k)
		}
	}
	return out
}
func has19(t string, terms []string) bool {
	for _, s := range terms {
		if strings.Contains(t, s) {
			return true
		}
	}
	return false
}
func showIncidentCandidates(items []object) {
	g := incidentGroups(items)
	keys := []string{}
	for k := range g {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	fmt.Printf("Possible incident groups: %d (limited entity rules)\n", len(keys))
	for _, k := range keys {
		fmt.Printf("\n%s | %d reports | Geography: UNVERIFIED\n", k, len(g[k]))
		for _, q := range g[k] {
			fmt.Printf("  %s | %s\n", val(q["title"]), val(q["url"]))
		}
	}
	fmt.Println("Candidate matches only; publication date is not incident date.")
}

// Structural allowlist: no arbitrary provider text, URLs or account fields.
func SafeRaw(db *sql.DB, args []string) error {
	if len(args) < 5 {
		return fmt.Errorf("Usage: cache raw <provider> <kind> <value>")
	}
	return raw25(db, args[2], args[3], strings.Join(args[4:], " "))
}
func safeShape(v any) any {
	switch x := v.(type) {
	case map[string]any:
		m := map[string]any{}
		for _, k := range []string{"articles", "victims", "results", "vulnerabilities", "data", "pagination", "total_results", "total_pages", "totalArticles", "count", "status", "cveID", "id"} {
			if y, ok := x[k]; ok {
				m[k] = safeShape(y)
			}
		}
		return m
	case []any:
		a := make([]any, 0, len(x))
		for _, y := range x {
			a = append(a, safeShape(y))
		}
		return a
	case float64, bool, nil:
		return x
	default:
		return "[REDACTED]"
	}
}

// Regional sources are operator-configured; source region is never victim geography.
type newsSource struct{ Name, Region, Feed string }

func readNewsSources() ([]newsSource, error) {
	b, err := os.ReadFile("config/news_sources.json")
	if err != nil {
		return nil, err
	}
	var cfg struct{ Sources []newsSource }
	if err := json.Unmarshal(b, &cfg); err != nil {
		return nil, err
	}
	return cfg.Sources, nil
}

func syncRegional(db *sql.DB, region string, confirm func() bool) error {
	sources, e := readNewsSources()
	if e != nil {
		return e
	}
	n := 0
	failures := 0
	for _, s := range sources {
		if (s.Region == region || region == "all") && s.Feed != "" {
			n++
			if e = syncRSS(db, "rss:"+s.Name, s.Name, s.Feed, confirm); e != nil {
				fmt.Println("[!]", s.Name, e)
				failures++
			}
		}
	}
	if failures > 0 {
		return fmt.Errorf("%d of %d regional feeds failed", failures, n)
	}
	if n == 0 {
		return fmt.Errorf("No configured RSS feeds for region %s", region)
	}
	return nil
}

func syncRegionalAll(db *sql.DB, confirm func() bool) error {
	a := syncTHN(db, confirm)
	b := syncRegional(db, "all", confirm)
	if a != nil || b != nil {
		return fmt.Errorf("RSS sync incomplete: THN=%v; regional=%v", a, b)
	}
	return nil
}
