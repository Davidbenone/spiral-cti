package providers

import (
	"encoding/xml"
	"fmt"
	"net/url"
	"strings"
)

// parseNewsFeed supports RSS 2.0 and Atom without following article links.
func parseNewsFeed(b []byte, name string) ([]any, error) {
	var f struct {
		XMLName xml.Name
		Items   []struct {
			Title           string `xml:"title"`
			Link            string `xml:"link"`
			Description     string `xml:"description"`
			Content         string `xml:"encoded"`
			Date            string `xml:"pubDate"`
			AttackerCountry string `xml:"attackerCountry"`
			TargetCountry   string `xml:"targetCountry"`
		} `xml:"channel>item"`
		Entries []struct {
			Title string `xml:"title"`
			Links []struct {
				Href string `xml:"href,attr"`
				Rel  string `xml:"rel,attr"`
			} `xml:"link"`
			Summary         string `xml:"summary"`
			Content         string `xml:"content"`
			Published       string `xml:"published"`
			Updated         string `xml:"updated"`
			AttackerCountry string `xml:"attackerCountry"`
			TargetCountry   string `xml:"targetCountry"`
		} `xml:"entry"`
	}
	if err := xml.Unmarshal(b, &f); err != nil {
		return nil, err
	}
	articles := []any{}
	add := func(title, link, date, desc, content, attacker, target string) {
		u, err := url.Parse(link)
		if err != nil || u.Hostname() == "" || u.User != nil || (u.Scheme != "https" && u.Scheme != "http") || title == "" {
			return
		}
		article := object{"title": title, "url": link, "publishedAt": normalizedDate(date), "description": cleanDescription(desc, content), "source": object{"name": name}}
		attacker, target = strings.ToUpper(strings.TrimSpace(attacker)), strings.ToUpper(strings.TrimSpace(target))
		if _, ok := globeCenters[attacker]; ok {
			article["attackerCountry"] = attacker
		}
		if _, ok := globeCenters[target]; ok {
			article["targetCountry"] = target
		}
		articles = append(articles, article)
	}
	switch f.XMLName.Local {
	case "rss":
		for _, i := range f.Items {
			add(i.Title, i.Link, i.Date, i.Description, i.Content, i.AttackerCountry, i.TargetCountry)
		}
	case "feed":
		for _, i := range f.Entries {
			date := i.Published
			if date == "" {
				date = i.Updated
			}
			for _, l := range i.Links {
				if l.Rel == "" || l.Rel == "alternate" {
					add(i.Title, l.Href, date, i.Summary, i.Content, i.AttackerCountry, i.TargetCountry)
					break
				}
			}
		}
	default:
		return nil, fmt.Errorf("unsupported feed format")
	}
	if len(articles) == 0 {
		return nil, fmt.Errorf("empty RSS/Atom feed")
	}
	return articles, nil
}
