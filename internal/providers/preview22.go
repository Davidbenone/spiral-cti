package providers

import (
	"fmt"
	"net/url"
	"sort"
	"strings"
)

// Canonicalize only known tracking parameters; preserve case-sensitive paths.
func newsURLKey(raw string) string {
	u, e := url.Parse(raw)
	if e != nil || u.Host == "" {
		return raw
	}
	u.Host = strings.ToLower(u.Host)
	u.Fragment = ""
	q := u.Query()
	for k := range q {
		if strings.HasPrefix(strings.ToLower(k), "utm_") || k == "fbclid" || k == "gclid" {
			q.Del(k)
		}
	}
	u.RawQuery = q.Encode()
	return u.String()
}

func showCVECorrelation(items []object) {
	groups := map[string][]object{}
	for _, q := range items {
		for _, id := range uniqueNewsCVEs(val(q["title"]) + " " + val(q["description"])) {
			groups[id] = append(groups[id], q)
		}
	}
	keys := []string{}
	for k, g := range groups {
		if len(g) > 1 {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	fmt.Printf("Shared CVE references: %d (not incident matches)\n", len(keys))
	for _, k := range keys {
		fmt.Println(k)
		for _, q := range groups[k] {
			fmt.Printf("  %s | %s\n", val(q["title"]), val(q["url"]))
		}
	}
}

// Same publisher, exact normalized title and UTC publication day are a conservative secondary key.
func newsArticleKey(q object) string {
	title := strings.Join(newsWords.FindAllString(strings.ToLower(val(q["title"])), -1), " ")
	date := normalizedDate(val(q["publishedAt"]))
	u, err := url.Parse(val(q["url"]))
	if err == nil && u.Hostname() != "" && len(title) >= 40 && len(date) >= 10 && date[4] == '-' {
		return "title:" + strings.ToLower(u.Hostname()) + "|" + date[:10] + "|" + title
	}
	return newsURLKey(val(q["url"]))
}
