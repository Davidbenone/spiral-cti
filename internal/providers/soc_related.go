package providers

import (
	"cmp"
	"database/sql"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
)

var relatedCVE = regexp.MustCompile(`(?i)\bCVE-\d{4}-\d{4,}\b`)

var relatedStop = strings.Fields("about across affected after against alleged amid attack attacked attacker attacks breach breached campaign claims company companies compromised confirmed confirms cyber cyberattack cyberattacks cybersecurity damage data department disclosed event exposed false following from government hacked hackers hacking impact incident infrastructure information leaked major malware multiple new news organization organizations outage personal platform public reported reports revealed security several signs source suspected system systems targeted targets these those threat threats under users vulnerability vulnerabilities warning weeks were when while with within worldwide")

func relatedHeadlineTerms(title string) map[string]bool {
	terms := make(map[string]bool)
	words := newsWords.FindAllString(strings.ToLower(relatedCVE.ReplaceAllString(title, " ")), -1)
	for i := 0; i < len(words); {
		locationSize := 0
		for n := min(8, len(words)-i); n > 0; n-- {
			if newsGeoAliases[strings.Join(words[i:i+n], " ")] != "" {
				locationSize = n
				break
			}
		}
		if locationSize != 0 {
			i += locationSize
			continue
		}
		word := words[i]
		i++
		if len([]rune(word)) < 4 || strings.IndexFunc(word, func(r rune) bool { return !unicode.IsLetter(r) }) >= 0 {
			continue
		}
		term := word
		if len([]rune(word)) > 4 && !strings.HasSuffix(word, "ss") {
			term = strings.TrimSuffix(word, "s")
		}
		if hasExact24(word, relatedStop) || hasExact24(term, relatedStop) || newsGeoAliases[word] != "" || newsGeoAliases[term] != "" {
			continue
		}
		terms[term] = true
	}
	return terms
}

type socRelatedArticle struct {
	article socArticle
	terms   []string
	gap     time.Duration
}

func findSOCRelated(anchor socArticle, candidates []socArticle) []socRelatedArticle {
	published, err := time.Parse(time.RFC3339, anchor.PublishedUTC)
	if err != nil {
		return nil
	}
	terms := relatedHeadlineTerms(anchor.Title)
	var results []socRelatedArticle
	for _, candidate := range candidates {
		if candidate.ID == anchor.ID || candidate.Category != anchor.Category ||
			candidate.Category == "UNCATEGORIZED" || candidate.Category == "COMMERCIAL / PRESS RELEASE" {
			continue
		}
		date, err := time.Parse(time.RFC3339, candidate.PublishedUTC)
		gap := date.Sub(published).Abs()
		if err != nil || gap > 72*time.Hour {
			continue
		}
		var shared []string
		for term := range relatedHeadlineTerms(candidate.Title) {
			if terms[term] {
				shared = append(shared, term)
			}
		}
		if len(shared) < 2 {
			continue
		}
		slices.Sort(shared)
		results = append(results, socRelatedArticle{article: candidate, terms: shared, gap: gap})
	}
	slices.SortFunc(results, func(a, b socRelatedArticle) int {
		if order := cmp.Compare(len(b.terms), len(a.terms)); order != 0 {
			return order
		}
		if order := cmp.Compare(a.gap, b.gap); order != 0 {
			return order
		}
		return cmp.Compare(a.article.ID, b.article.ID)
	})
	return results
}

func relatedSOC(db *sql.DB, view socView, id string) error {
	selection, err := loadSOC(db, socOptions{})
	if err != nil {
		return err
	}
	var anchor *socArticle
	for _, article := range selection.records {
		if article.ID == id {
			if anchor != nil {
				return fmt.Errorf("article ID %s matches multiple cached entries", id)
			}
			anchor = &article
		}
	}
	if anchor == nil {
		return fmt.Errorf("article %s is no longer available in the local news cache", id)
	}
	view.heading("POSSIBLY RELATED COVERAGE", anchor.Title)
	view.text("  ", "["+id+"]")
	fmt.Fprintln(view.w)
	if anchor.PublishedUTC == "" {
		view.text("", "Publication time unavailable. No date comparison was possible.")
		return nil
	}
	related := findSOCRelated(*anchor, selection.records)
	if len(related) == 0 {
		view.text("", "No related coverage matched the local rules.")
		return nil
	}
	view.text("", fmt.Sprintf("Matches: %d · Publication UTC", len(related)))
	view.text("", "Shared category, at least two headline terms and publication times within 72 hours.")
	for _, match := range related {
		view.article(match.article, "Shared terms: "+strings.Join(match.terms, ", "))
	}
	return nil
}
