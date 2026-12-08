package providers

import (
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

type socArticle struct {
	ID                string `json:"id"`
	CollectedUTC      string `json:"collected_utc,omitempty"`
	geography         newsGeography
	PublishedUTC      string `json:"published_utc"`
	OriginalTitle     string `json:"original_title,omitempty"`
	Title             string `json:"title"`
	Category          string `json:"category"`
	Provider          string `json:"provider"`
	Source            string `json:"source"`
	URL               string `json:"url,omitempty"`
	summary           string
	CountryReferences []string `json:"country_references,omitempty"`
	Regions           []string `json:"regions,omitempty"`
}

type socOptions struct {
	since, until time.Time
	limit        int
	out          string
	last         string
	category     string
	source       string
	country      string
	classified   bool
	triage       bool
	titleStyle   string
	id           string
	aurora       bool
}

type socSelection struct {
	records  []socArticle
	cached   int
	inPeriod int
	matched  int
}

type socReport struct {
	SchemaVersion int          `json:"schema_version"`
	GeneratedUTC  time.Time    `json:"generated_utc"`
	Filters       socFilters   `json:"filters"`
	CacheEntries  int          `json:"cache_entries"`
	TotalMatched  int          `json:"total_matched"`
	TotalExported int          `json:"total_exported"`
	EmptyReason   string       `json:"empty_reason,omitempty"`
	Articles      []socArticle `json:"articles"`
}

type socFilters struct {
	SinceUTC          *time.Time `json:"since_utc,omitempty"`
	UntilUTCExclusive *time.Time `json:"until_utc_exclusive,omitempty"`
	Last              string     `json:"last,omitempty"`
	Category          string     `json:"category,omitempty"`
	Source            string     `json:"source,omitempty"`
	CountryReference  string     `json:"country_reference,omitempty"`
	Triage            bool       `json:"triage,omitempty"`
	TitleStyle        string     `json:"title_style"`
	ClassifiedOnly    bool       `json:"classified_only"`
	Limit             int        `json:"limit,omitempty"`
}

func parseSOC(args []string, now time.Time) (socOptions, error) {
	var o socOptions
	seen := make(map[string]bool)
	for len(args) > 0 {
		flag := args[0]
		if seen[flag] {
			return o, fmt.Errorf("repeated option %s", flag)
		}
		seen[flag] = true
		if flag == "--classified" || flag == "--triage" {
			o.classified = true
			o.triage = o.triage || flag == "--triage"
			args = args[1:]
			continue
		}
		if len(args) < 2 || strings.HasPrefix(args[1], "--") {
			return o, fmt.Errorf("missing value for %s", flag)
		}
		value := args[1]
		consumed := 2
		switch flag {
		case "--category", "--source":
			for consumed < len(args) && !strings.HasPrefix(args[consumed], "--") {
				consumed++
			}
			value = strings.TrimSpace(strings.Trim(strings.Join(args[1:consumed], " "), `"`))
			if value == "" {
				return o, fmt.Errorf("%s requires a name", flag)
			}
			if flag == "--category" {
				o.category = strings.ToUpper(value)
			} else {
				o.source = value
			}
		case "--title":
			style, err := parseHeadlineStyle(value)
			if err != nil {
				return o, err
			}
			o.titleStyle = style
		case "--country":
			o.country = strings.ToUpper(value)
			if o.country != "UNKNOWN" && (len(o.country) != 2 || !geoValid("country", strings.ToLower(o.country))) {
				return o, fmt.Errorf("--country requires an ISO alpha-2 code or unknown")
			}
		case "--since", "--until":
			date, err := time.Parse(time.DateOnly, value)
			if err != nil {
				return o, fmt.Errorf("%s requires a UTC date in YYYY-MM-DD format", flag)
			}
			if flag == "--since" {
				o.since = date
			} else {
				o.until = date.AddDate(0, 0, 1)
			}
		case "--last":
			d, err := time.ParseDuration(value)
			if err != nil || d <= 0 || d > 365*24*time.Hour {
				return o, fmt.Errorf("--last requires a duration greater than zero and up to 8760h")
			}
			o.since, o.until = now.Add(-d), now.Add(time.Nanosecond)
			o.last = value
		case "--limit":
			n, err := strconv.Atoi(value)
			if err != nil || n < 1 || n > 10000 {
				return o, fmt.Errorf("--limit must be 1..10000")
			}
			o.limit = n
		case "--out":
			o.out = strings.TrimSpace(strings.Join(args[1:], " "))
			if len(o.out) >= 2 && o.out[0] == '"' && o.out[len(o.out)-1] == '"' {
				o.out = o.out[1 : len(o.out)-1]
			}
			if o.out == "" || !strings.EqualFold(filepath.Ext(o.out), ".json") {
				return o, fmt.Errorf("--out requires a .json path and must be the last option")
			}
			consumed = len(args)
		default:
			return o, fmt.Errorf("unknown Analytics option %s", flag)
		}
		args = args[consumed:]
	}
	if seen["--last"] && (seen["--since"] || seen["--until"]) {
		return o, fmt.Errorf("--last cannot be combined with --since or --until")
	}
	if !o.since.IsZero() && !o.until.IsZero() && !o.since.Before(o.until) {
		return o, fmt.Errorf("--since must be on or before --until")
	}
	if o.classified && o.category == "UNCATEGORIZED" {
		return o, fmt.Errorf("--classified cannot be combined with --category UNCATEGORIZED")
	}
	if o.triage && o.category == "COMMERCIAL / PRESS RELEASE" {
		return o, fmt.Errorf("--triage excludes commercial press releases")
	}
	return o, nil
}

func loadSOC(db *sql.DB, options socOptions) (socSelection, error) {
	selection := socSelection{records: make([]socArticle, 0)}
	if err := initCache(db); err != nil {
		return selection, err
	}
	var geography newsGeoCache
	if !options.aurora {
		geography = prepareNewsGeography(db)
	}
	rows, err := db.Query(`SELECT provider,fetched,response FROM provider_cache WHERE kind='news' ORDER BY fetched DESC,provider,value`)
	if err != nil {
		return selection, err
	}
	defer rows.Close()
	seenKeys, seenURLs := make(map[string]bool), make(map[string]bool)
	for rows.Next() {
		var provider, raw string
		var fetched int64
		if err := rows.Scan(&provider, &fetched, &raw); err != nil {
			return selection, err
		}
		for _, q := range articlesFromNewsCache(raw) {
			title := val(q["title"])
			if title == "UNKNOWN" {
				continue
			}
			selection.cached++
			published, _ := time.Parse(time.RFC3339, normalizedDate(val(q["publishedAt"])))
			if (!options.since.IsZero() && (published.IsZero() || published.Before(options.since))) ||
				(!options.until.IsZero() && (published.IsZero() || !published.Before(options.until))) {
				continue
			}
			selection.inPeriod++
			key, address := newsArticleKey(q), newsURLKey(val(q["url"]))
			identity := address
			if identity == "" || identity == "UNKNOWN" {
				identity = newsGeoKey(q)
			}
			digest := sha256.Sum256([]byte(identity))
			id := fmt.Sprintf("%x", digest[:8])
			if options.id != "" && options.id != id {
				continue
			}
			if (key != "" && key != "UNKNOWN" && seenKeys[key]) || (address != "" && address != "UNKNOWN" && seenURLs[address]) {
				continue
			}
			seenKeys[key], seenURLs[address] = true, true
			source := val(obj(q["source"])["name"])
			if source == "UNKNOWN" {
				source = val(provider)
			}
			if options.source != "" && !strings.EqualFold(source, options.source) && !strings.EqualFold(provider, options.source) {
				continue
			}
			description := val(q["description"])
			category := classifyNews(title, description)
			if category == "" {
				category = "UNCATEGORIZED"
			}
			if (options.classified && category == "UNCATEGORIZED") ||
				(options.triage && category == "COMMERCIAL / PRESS RELEASE") ||
				(options.category != "" && category != options.category) {
				continue
			}
			var region newsGeography
			if !options.aurora {
				region = geography.get(q)
			}
			switch options.country {
			case "":
			case "UNKNOWN":
				if len(region.Countries) != 0 {
					continue
				}
			default:
				if !hasExact24(options.country, region.Countries) {
					continue
				}
			}
			link, err := url.Parse(address)
			if err != nil || link.Hostname() == "" || link.User != nil || (link.Scheme != "https" && link.Scheme != "http") {
				address = ""
			} else {
				// Export the public article path without query strings.
				link.RawQuery, link.ForceQuery = "", false
				address = redactKnown(link.String())
			}
			record := socArticle{ID: id, geography: region, Title: clean25(title), Category: category, Provider: val(provider), Source: clean25(source), URL: address, CountryReferences: region.Countries, Regions: region.Regions}
			if options.aurora && description != "UNKNOWN" {
				record.summary = clean25(description)
			}
			if options.titleStyle == "edited" {
				edited := editHeadline(record.Title)
				if edited != record.Title {
					record.OriginalTitle, record.Title = record.Title, edited
				}
			}
			if fetched > 0 {
				record.CollectedUTC = time.Unix(fetched, 0).UTC().Format(time.RFC3339)
			}
			if !published.IsZero() {
				record.PublishedUTC = published.UTC().Format(time.RFC3339)
			}
			selection.records = append(selection.records, record)
		}
	}
	if err := rows.Err(); err != nil {
		return selection, err
	}
	slices.SortStableFunc(selection.records, func(a, b socArticle) int { return strings.Compare(b.PublishedUTC, a.PublishedUTC) })
	selection.matched = len(selection.records)
	if options.limit > 0 && selection.matched > options.limit {
		selection.records = selection.records[:options.limit]
	}
	return selection, nil
}

func exportSOC(path string, report socReport) error {
	return writeNewFile(path, func(w io.Writer) error {
		encoder := json.NewEncoder(w)
		encoder.SetIndent("", "  ")
		return encoder.Encode(report)
	})
}

func writeNewFile(path string, write func(io.Writer) error) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	err = write(file)
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		_ = os.Remove(path)
	}
	return err
}

func socArticleCount(count int) string {
	if count == 1 {
		return "1 cached article"
	}
	return fmt.Sprintf("%d cached articles", count)
}

func SOC(db *sql.DB, w io.Writer, args []string) error {
	return SOCWithWidth(db, w, args, 0)
}

// SOCWithWidth renders the human-readable output for a terminal of the given width.
func SOCWithWidth(db *sql.DB, w io.Writer, args []string, width int) error {
	view := newSOCView(w, width)
	if len(args) == 0 {
		return fmt.Errorf("use soc -h")
	}
	mode := strings.ToLower(args[0])
	if mode == "show" || mode == "related" {
		if len(args) < 2 || len(args[1]) != 16 {
			return fmt.Errorf("soc %s requires an article ID. Copy the 16-character ID from soc timeline, without the brackets", mode)
		}
		if _, err := strconv.ParseUint(args[1], 16, 64); err != nil {
			return fmt.Errorf("article ID must contain 16 hexadecimal characters (0–9, a–f)")
		}
		if mode == "related" {
			if len(args) != 2 {
				return fmt.Errorf("usage: soc related <article-id>")
			}
			return relatedSOC(db, view, strings.ToLower(args[1]))
		}
		options := socOptions{id: strings.ToLower(args[1])}
		if len(args) != 2 {
			if len(args) != 4 || args[2] != "--title" {
				return fmt.Errorf("usage: soc show <article-id> [--title original|edited]")
			}
			style, err := parseHeadlineStyle(args[3])
			if err != nil {
				return err
			}
			options.titleStyle = style
		}
		return showSOC(db, view, options)
	}
	if mode != "timeline" && mode != "stats" && mode != "export" {
		return fmt.Errorf("unknown Analytics command; use soc -h")
	}
	now := time.Now().UTC()
	options, err := parseSOC(args[1:], now)
	if err != nil {
		return err
	}
	if mode == "export" && options.out == "" {
		return fmt.Errorf("add a new JSON file path as the last option, for example: soc export --triage --out \"Analytics triage.json\"")
	}
	if mode != "export" && options.out != "" {
		return fmt.Errorf("--out is only available with soc export")
	}
	if mode == "stats" && options.limit > 0 {
		return fmt.Errorf("--limit applies to timeline and export")
	}
	if mode == "timeline" && options.limit == 0 {
		options.limit = 25
	}
	selection, err := loadSOC(db, options)
	if err != nil {
		return err
	}
	records := selection.records
	emptyReason := ""
	emptyMessage := ""
	if len(records) == 0 {
		switch {
		case selection.cached == 0:
			emptyReason = "empty_cache"
			emptyMessage = "No news articles in the local cache."
		case selection.inPeriod == 0:
			emptyReason = "empty_period"
			emptyMessage = "No cached articles were published in the selected UTC period."
		default:
			emptyReason = "no_filter_match"
			emptyMessage = "No articles match the selected filters."
		}
	}
	switch mode {
	case "export":
		titleStyle := options.titleStyle
		if titleStyle == "" {
			titleStyle = "original"
		}
		filters := socFilters{TitleStyle: titleStyle, Last: options.last, Category: options.category, Source: options.source,
			CountryReference: options.country, ClassifiedOnly: options.classified, Triage: options.triage, Limit: options.limit}
		if !options.since.IsZero() {
			filters.SinceUTC = &options.since
		}
		if !options.until.IsZero() {
			filters.UntilUTCExclusive = &options.until
		}
		report := socReport{SchemaVersion: 1, GeneratedUTC: now, Filters: filters, CacheEntries: selection.cached,
			TotalMatched: selection.matched, TotalExported: len(records), EmptyReason: emptyReason, Articles: records}
		if err := exportSOC(options.out, report); err != nil {
			if errors.Is(err, os.ErrExist) {
				return fmt.Errorf("%q already exists. Use a different --out filename: %w", options.out, os.ErrExist)
			}
			return err
		}
		if emptyMessage != "" {
			view.text("", emptyMessage)
		}
		fmt.Fprintf(w, "Exported %s to %s\n", socArticleCount(len(records)), options.out)
	case "timeline":
		summary := socArticleCount(len(records))
		if selection.matched > len(records) {
			summary = fmt.Sprintf("Showing %d of %d matching articles", len(records), selection.matched)
		}
		view.heading("ANALYTICS TIMELINE", summary+" · Publication UTC")
		if emptyMessage != "" {
			view.text("", emptyMessage)
		}
		for _, record := range records {
			view.article(record)
		}
	case "stats":
		if emptyMessage != "" {
			view.heading("ANALYTICS STATISTICS", socArticleCount(0))
			view.text("", emptyMessage)
			return nil
		}
		categories, sources, countries := map[string]int{}, map[string]int{}, map[string]int{}
		undated := 0
		for _, record := range records {
			categories[record.Category]++
			sources[record.Source]++
			for _, country := range record.CountryReferences {
				countries[country]++
			}
			if record.PublishedUTC == "" {
				undated++
			}
		}
		view.heading("ANALYTICS STATISTICS", fmt.Sprintf("%s · Undated: %d", socArticleCount(len(records)), undated))
		view.counts("Categories", categories)
		view.counts("Sources", sources)
		view.counts("Country references", countries)
	}
	return nil
}

func showSOC(db *sql.DB, view socView, options socOptions) error {
	id := options.id
	selection, err := loadSOC(db, options)
	if err != nil {
		return err
	}
	if len(selection.records) == 0 {
		return fmt.Errorf("article %s is no longer available in the local news cache", id)
	}
	if len(selection.records) != 1 {
		return fmt.Errorf("article ID %s matches multiple cached entries", id)
	}
	record := selection.records[0]
	view.heading("ANALYTICS ARTICLE ["+record.ID+"]", record.Title)
	fmt.Fprintln(view.w)
	for _, field := range []struct{ label, value string }{
		{"Source", record.Source},
		{"Feed", record.Provider},
		{"Category", record.Category},
		{"Original title", record.OriginalTitle},
		{"Published UTC", record.PublishedUTC},
		{"Collected UTC", record.CollectedUTC},
	} {
		if field.value != "" {
			view.text("  ", field.label+": "+field.value)
		}
	}
	view.link(record.URL)
	fmt.Fprintln(view.w, "\nGEOGRAPHIC EVIDENCE")
	if len(record.geography.Evidence) == 0 {
		view.text("  ", "No geographic evidence in the local cache.")
		return nil
	}
	view.text("  ", "Source references and claims. Attribution is unverified.")
	for _, item := range record.geography.Evidence {
		label := globeNewsTitle(item.Role)
		if item.Country != "" {
			label += " " + globeNewsTitle(item.Country)
		}
		origin, collected := item.Origin, record.CollectedUTC
		if origin == "Publisher article" {
			collected = record.geography.ArticleFetchedUTC
		} else if origin == "" {
			origin, collected = "Origin unavailable in older cache", ""
		}
		if collected != "" {
			origin += " | " + collected
		}
		fmt.Fprintln(view.w)
		view.text("  ", label+" · "+origin)
		view.text("    ", clean25(item.Text))
	}
	return nil
}
