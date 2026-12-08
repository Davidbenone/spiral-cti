package providers

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

const newsQuery = "cybersecurity OR cyberattack OR phishing OR ransomware"

func cached(db *sql.DB, p, k, v string) (any, error) {
	if e := initCache(db); e != nil {
		return nil, e
	}
	var raw string
	var fetched int64
	if e := db.QueryRow(`SELECT response,fetched FROM provider_cache WHERE provider=? AND kind=? AND value=?`, p, k, v).Scan(&raw, &fetched); e != nil {
		return nil, fmt.Errorf("no cached %s report; sync first", p)
	}
	fmt.Printf("Cache fetched UTC: %s\n", time.Unix(fetched, 0).UTC().Format(time.RFC3339))
	var a any
	e := json.Unmarshal([]byte(raw), &a)
	return a, e
}
func Advanced(db *sql.DB, f []string, confirm func() bool) error {
	if len(f) < 2 {
		return fmt.Errorf("invalid command")
	}
	switch strings.ToLower(f[0]) {
	case "rdap":
		if len(f) != 3 || f[1] != "asn" {
			return fmt.Errorf("usage: rdap asn <number>")
		}
		n, e := strconv.ParseUint(strings.TrimPrefix(strings.ToUpper(f[2]), "AS"), 10, 32)
		if e != nil || n == 0 {
			return fmt.Errorf("invalid ASN")
		}
		return Special(db, "rdap", "asn", strconv.FormatUint(n, 10), confirm)
	case "cve":
		full := len(f) == 4 && f[3] == "--full"
		if f[1] != "intel" || (len(f) != 3 && !full) {
			return fmt.Errorf("usage: cve intel <CVE-ID> [--full]")
		}
		v := strings.ToUpper(f[2])
		if !cvePattern.MatchString(v) {
			return fmt.Errorf("invalid CVE ID")
		}
		for _, p := range []string{"nvd", "cisa-kev"} {
			if e := extraLookupMode(db, p, "cve", v, confirm, true); e != nil {
				return e
			}
		}
		return consolidatedCVE(db, v, full)
	case "ransomware":
		a, e := cached(db, "ransomwarelive", "recent", "recent")
		if e != nil {
			return e
		}
		rows := arr(obj(a)["victims"])
		if f[1] == "stats" {
			dimension := "group"
			chart := len(f) == 4 && f[3] == "--chart"
			if len(f) == 3 || chart {
				dimension = strings.ToLower(f[2])
			} else if len(f) != 2 {
				return fmt.Errorf("usage: ransomware stats [group|country|sector]")
			}
			key := dimension
			switch dimension {
			case "group", "country":
			case "sector":
				key = "activity"
			default:
				return fmt.Errorf("usage: ransomware stats [group|country|sector]")
			}
			counts := map[string]int{}
			for _, r := range rows {
				label := val(obj(r)[key])
				if dimension == "country" {
					label = strings.ToUpper(label)
				}
				counts[label]++
			}
			fmt.Printf("Cached claims by %s (%d entries)\n", dimension, len(rows))
			if chart {
				asciiCounts(counts)
			} else {
				countTable(os.Stdout, counts)
			}
			fmt.Println("Counts of cached claims, not confirmed incidents. Countries and sectors are provider-reported.")
			return nil
		}
		limit := 10
		country, group := "", ""
		for i := 2; i < len(f); i += 2 {
			if i+1 >= len(f) {
				return fmt.Errorf("missing filter value")
			}
			switch f[i] {
			case "--country":
				country = strings.ToUpper(f[i+1])
			case "--group":
				group = f[i+1]
			case "--limit":
				limit, e = strconv.Atoi(f[i+1])
				if e != nil || limit < 1 || limit > 100 {
					return fmt.Errorf("limit must be 1–100")
				}
			default:
				return fmt.Errorf("unknown filter")
			}
		}
		n := 0
		for _, r := range rows {
			q := obj(r)
			if country != "" && !strings.EqualFold(country, val(q["country"])) || group != "" && !strings.EqualFold(group, val(q["group"])) {
				continue
			}
			if n == limit {
				break
			}
			n++
			fmt.Printf("\n[%02d] UNVERIFIED CLAIM\n", n)
			fields(os.Stdout, q, "victim", "group", "country", "activity", "discovered", "permalink")
		}
		fmt.Printf("Showing %d cached claims; countries are unverified.\n", n)
		return nil
	case "news":
		return advancedNews(db, f, confirm)
	}
	return fmt.Errorf("invalid command")
}

const thnFeed = "https://feeds.feedburner.com/TheHackersNews"

func syncTHN(db *sql.DB, confirm func() bool) error {
	return syncRSS(db, "thn", "The Hacker News", thnFeed, confirm)
}
func syncRSS(db *sql.DB, provider, name, endpoint string, confirm func() bool) error {
	fmt.Println("External RSS source:", endpoint)
	if !confirm() {
		return fmt.Errorf("lookup cancelled")
	}
	raw, count, err := fetchRSS(context.Background(), name, endpoint)
	if err != nil {
		return err
	}
	if err := initCache(db); err != nil {
		return err
	}
	if err := storeRSS(context.Background(), db, provider, raw); err != nil {
		return err
	}
	indexSavedNews(db, string(raw))
	fmt.Printf("RSS LIVE | %s | %d entries\n", name, count)
	return nil
}

func fetchRSS(ctx context.Context, name, endpoint string) ([]byte, int, error) {
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Hostname() == "" {
		return nil, 0, fmt.Errorf("invalid RSS endpoint")
	}
	c := http.Client{Timeout: 25 * time.Second, CheckRedirect: func(r *http.Request, via []*http.Request) error {
		if len(via) >= 4 || r.URL.Scheme != "https" || r.URL.User != nil || r.URL.Hostname() != u.Hostname() {
			return fmt.Errorf("untrusted RSS redirect")
		}
		return nil
	}}
	req, e := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if e != nil {
		return nil, 0, e
	}
	r, e := c.Do(req)
	if e != nil {
		return nil, 0, fmt.Errorf("RSS connection failed")
	}
	defer r.Body.Close()
	if r.StatusCode != 200 {
		return nil, 0, fmt.Errorf("RSS HTTP %d", r.StatusCode)
	}
	b, e := io.ReadAll(io.LimitReader(r.Body, 4<<20+1))
	if e != nil || len(b) > 4<<20 {
		return nil, 0, fmt.Errorf("RSS response unreadable or too large")
	}
	articles, e := parseNewsFeed(b, name)
	if e != nil {
		return nil, 0, e
	}
	raw, e := json.Marshal(object{"articles": articles})
	return raw, len(articles), e
}

func storeRSS(ctx context.Context, db *sql.DB, provider string, raw []byte) error {
	_, err := db.ExecContext(ctx, `INSERT INTO provider_cache(provider,kind,value,fetched,response) VALUES(?,?,?,?,?) ON CONFLICT(provider,kind,value) DO UPDATE SET fetched=excluded.fetched,response=excluded.response`, provider, "news", "rss", time.Now().Unix(), string(raw))
	return err
}

var newsCVE = regexp.MustCompile(`(?i)\bCVE-[0-9]{4}-[0-9]{4,}\b`)

func advancedNews(db *sql.DB, f []string, confirm func() bool) error {
	if f[1] == "cluster" {
		if len(f) != 3 {
			return fmt.Errorf("Usage: news cluster <id>")
		}
		if !clusterID.MatchString(f[2]) {
			return fmt.Errorf("Invalid cluster ID. Expected 16 hexadecimal characters.")
		}
	}
	switch f[1] {
	case "sources":
		b, e := os.ReadFile("config/news_sources.json")
		if e != nil {
			return e
		}
		var catalog struct {
			Sources []struct{ Name, URL, Feed, Region string }
		}
		if e := json.Unmarshal(b, &catalog); e != nil {
			return e
		}
		for _, source := range catalog.Sources {
			status := "CATALOG ONLY"
			if source.Name == "The Hacker News" || source.Feed != "" {
				status = "RSS ENABLED"
			}
			fmt.Printf("%s | %s | %s\n", source.Name, status, source.URL)
		}
		fmt.Println("GNews | API ENABLED")
		return CustomCommand(db, os.Stdout, "news", []string{"list"}, confirm)
	case "sync":
		if len(f) != 3 {
			return fmt.Errorf("usage: news sync <gnews|thn|all>")
		}
		switch f[2] {
		case "gnews":
			return Special(db, "gnews", "news", newsQuery, confirm)
		case "thn":
			return syncTHN(db, confirm)
		case "all":
			e := Special(db, "gnews", "news", newsQuery, confirm)
			if e != nil {
				fmt.Println("[!]", e)
			}
			return syncRegionalAll(db, confirm)
		}
		return syncRegional(db, f[2], confirm)
	}
	if f[1] == "geo" || f[1] == "country" || f[1] == "region" {
		if f[1] == "geo" && len(f) != 2 || f[1] != "geo" && (len(f) != 3 || !geoValid(f[1], strings.ToLower(f[2]))) {
			return fmt.Errorf("usage: news geo | news country <supported ISO code|unknown> | news region <region|unknown>")
		}
	} else if f[1] != "latest" && f[1] != "stats" && f[1] != "vulnerabilities" && f[1] != "cyberattacks" && f[1] != "threatintel" && f[1] != "search" && f[1] != "unclassified" && f[1] != "clusters" && f[1] != "cluster" && f[1] != "correlate" && f[1] != "incidents" {
		return fmt.Errorf("unsupported news command")
	}
	query, source, limit, live := "", "", 0, false
	includeAll := false
	if f[1] == "unclassified" && len(f) != 2 {
		return fmt.Errorf("usage: news unclassified")
	}
	if f[1] == "search" {
		var err error
		var args []string
		for _, arg := range f[2:] {
			if arg == "--all" {
				includeAll = true
			} else {
				args = append(args, arg)
			}
		}
		query, source, limit, live, err = parseNewsSearch(args)
		if err != nil {
			return err
		}
		if live {
			if err := extraLookupMode(db, "gnews", "news", query, confirm, true); err != nil {
				return err
			}
		}
	}
	seen := map[string]bool{}
	urlSeen := map[string]bool{}
	unseen := map[string]bool{}
	counts := map[string]int{}
	var selected []object
	var clusterItems []object
	clusterSeen := map[string]bool{}
	providers := map[string]bool{}
	records, received, excluded, duplicates := 0, 0, 0, 0
	if err := initCache(db); err != nil {
		return err
	}
	rows, err := db.Query(`SELECT provider,value,fetched,response FROM provider_cache WHERE kind='news' ORDER BY fetched DESC,provider,value`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var p, v, raw string
		var fetched int64
		if err := rows.Scan(&p, &v, &fetched, &raw); err != nil {
			return err
		}
		if source != "" && source != p || live && (p != "gnews" || v != query) {
			continue
		}
		var a any
		if err := json.Unmarshal([]byte(raw), &a); err != nil {
			return fmt.Errorf("invalid cached news: %w", err)
		}
		fmt.Printf("Cache source: %s | fetched UTC: %s\n", p, time.Unix(fetched, 0).UTC().Format(time.RFC3339))
		records++
		providers[p] = true
		for _, r := range arr(obj(a)["articles"]) {
			received++
			q := obj(r)
			title := val(q["title"])
			cat := classifyNews(title, val(q["description"]))
			keyCluster := newsArticleKey(q)
			if keyCluster != "" && !clusterSeen[keyCluster] && !clusterSeen[newsURLKey(val(q["url"]))] {
				clusterSeen[keyCluster] = true
				clusterSeen[newsURLKey(val(q["url"]))] = true
				clusterItems = append(clusterItems, q)
			}
			if cat == "" {
				excluded++
				if f[1] == "unclassified" || f[1] == "search" && includeAll && strings.Contains(strings.ToLower(title+" "+val(q["description"])), strings.ToLower(query)) {
					key := newsArticleKey(q)
					if key == "" {
						key = title + "|" + val(q["publishedAt"])
					}
					if !unseen[key] {
						unseen[key] = true
						q["category"] = "UNCATEGORIZED"
						q["publishedAt"] = normalizedDate(val(q["publishedAt"]))
						selected = append(selected, q)
					}
				}
				continue
			}
			key := newsArticleKey(q)
			if seen[key] || urlSeen[newsURLKey(val(q["url"]))] {
				duplicates++
				continue
			}
			seen[key] = true
			urlSeen[newsURLKey(val(q["url"]))] = true
			counts[cat]++
			if f[1] == "unclassified" || f[1] == "stats" || f[1] == "vulnerabilities" && cat != "VULNERABILITY" || f[1] == "cyberattacks" && cat != "REPORTED INCIDENT" && cat != "RANSOMWARE" || f[1] == "threatintel" && (cat == "ADVISORY / ANALYSIS" || cat == "COMMERCIAL / PRESS RELEASE" || cat == "SECURITY ADVISORY") || f[1] == "search" && !strings.Contains(strings.ToLower(title+" "+val(q["description"])), strings.ToLower(query)) {
				continue
			}
			q["category"] = cat
			q["publishedAt"] = normalizedDate(val(q["publishedAt"]))
			selected = append(selected, q)
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if f[1] == "geo" || f[1] == "country" || f[1] == "region" {
		value := ""
		if len(f) == 3 {
			value = strings.ToLower(f[2])
		}
		showGeo24(clusterItems, f[1], value)
		return nil
	}
	if f[1] == "correlate" {
		if err := showNewsClusters(clusterItems, ""); err != nil {
			return err
		}
		showIncidentCandidates(clusterItems)
		showGeneric24(clusterItems)
		showCVECorrelation(clusterItems)
		return nil
	}
	if f[1] == "clusters" || f[1] == "cluster" {
		id := ""
		if f[1] == "cluster" {
			if len(f) != 3 {
				return fmt.Errorf("usage: news cluster <id>")
			}
			id = f[2]
		} else if len(f) != 2 {
			return fmt.Errorf("unexpected arguments")
		}
		return showNewsClusters(clusterItems, strings.ToLower(id))
	}
	if f[1] == "incidents" {
		showIncidentCandidates(clusterItems)
		showGeneric24(clusterItems)
		return nil
	}
	sort.SliceStable(selected, func(i, j int) bool { return val(selected[i]["publishedAt"]) > val(selected[j]["publishedAt"]) })
	if f[1] == "search" {
		fmt.Printf("NEWS SEARCH — %s\nQuery: %s\nResults: %d\n", map[bool]string{true: "GNews query", false: "Local cache"}[live], query, len(selected))
		if len(selected) == 0 {
			fmt.Println("No matching articles found.")
		}
		if limit > 0 && len(selected) > limit {
			selected = selected[:limit]
			fmt.Printf("Showing: %d\n", limit)
		}
	}
	if f[1] == "unclassified" {
		fmt.Printf("UNCATEGORIZED ARTICLES — %d unique entries\n", len(selected))
	}
	for _, q := range selected {
		fmt.Println("\n", val(q["category"]))
		fields(os.Stdout, q, "title", "publishedAt", "url")
		field(os.Stdout, "Publisher", obj(q["source"])["name"])
		if val(q["category"]) == "UNCATEGORIZED" {
			field(os.Stdout, "Description", q["description"])
		}
		if ids := uniqueNewsCVEs(val(q["title"]) + " " + val(q["description"])); len(ids) > 0 {
			field(os.Stdout, "Mentioned CVEs", ids)
		}
	}

	if f[1] == "stats" {
		fmt.Println("NEWS INTELLIGENCE STATISTICS — engine 0.8.1")
		fmt.Printf("Unique articles: %d\nCache records: %d\nData providers: %d\nArticle entries received: %d\nUnclassified entries: %d\nDuplicate entries: %d\n", len(seen), records, len(providers), received, excluded, duplicates)
		countTable(os.Stdout, counts)
		fmt.Printf("Possible incident groups: %d\nGeographic status: TEXT REFERENCES ONLY; attribution UNVERIFIED\n", len(incidentGroups(clusterItems)))
	}
	if f[1] == "search" {
		fmt.Printf("Article entries scanned: %d | Unclassified: %d | Duplicates: %d | Displayed: %d\n", received, excluded, duplicates, len(selected))
	}
	fmt.Println("Cached reports; canonical URL and same-publisher title/day deduplication. No verified incident geography.")
	return nil
}

func normalizedDate(s string) string {
	for _, layout := range []string{time.RFC3339Nano, time.RFC1123Z, time.RFC1123, time.RFC822Z} {
		if t, e := time.Parse(layout, s); e == nil {
			return t.UTC().Format(time.RFC3339)
		}
	}
	return s
}

var htmlTags = regexp.MustCompile(`<[^>]*>`)

func cleanDescription(s, fallback string) string {
	if strings.TrimSpace(s) == "" {
		s = fallback
	}
	s = strings.Join(strings.Fields(html.UnescapeString(htmlTags.ReplaceAllString(s, " "))), " ")
	r := []rune(s)
	if len(r) > 500 {
		s = string(r[:500])
	}
	return s
}

func parseNewsSearch(args []string) (query, source string, limit int, live bool, err error) {
	var terms []string
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--live":
			live = true
		case "--source", "--limit":
			flag := args[i]
			i++
			if i >= len(args) {
				err = fmt.Errorf("missing value for %s", flag)
				return
			}
			if flag == "--source" {
				source = args[i]
				if source != "thn" && source != "gnews" && !(strings.HasPrefix(source, "custom:news:") && customID.MatchString(strings.TrimPrefix(source, "custom:news:"))) {
					err = fmt.Errorf("invalid source")
					return
				}
			} else {
				limit, err = strconv.Atoi(args[i])
				if err != nil || limit < 1 || limit > 100 {
					err = fmt.Errorf("limit must be 1–100")
					return
				}
			}
		default:
			if strings.HasPrefix(args[i], "--") {
				err = fmt.Errorf("unknown search option")
				return
			}
			terms = append(terms, args[i])
		}
	}
	query = strings.Join(terms, " ")
	if query == "" || len([]rune(query)) > 200 || live && source != "" && source != "gnews" {
		err = fmt.Errorf("usage: news search <term> [--live] [--source gnews|thn|custom:news:ID] [--limit 1-100]; live requires GNews")
	}
	return
}

func uniqueNewsCVEs(s string) []string {
	seen := map[string]bool{}
	var ids []string
	for _, id := range newsCVE.FindAllString(strings.ToUpper(s), -1) {
		if !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	return ids
}
