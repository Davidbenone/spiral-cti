package providers

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	"golang.org/x/net/html"
)

type newsGeoEvidence struct {
	Role, Country, Text string
	Origin              string `json:",omitempty"`
}

const newsGeoVersion = 4

type newsGeography struct {
	Version           int
	Countries         []string
	Regions           []string
	Attacker          string
	Target            string
	Global            bool
	Article           bool
	ArticleFetchedUTC string `json:",omitempty"`
	Evidence          []newsGeoEvidence
}

type newsGeoCache map[string]newsGeography

const newsGeoSchema = `CREATE TABLE IF NOT EXISTS globe_news_geography (
	article_hash TEXT PRIMARY KEY, analysis TEXT NOT NULL)`

func newsGeoFields(article object) []string {
	fields := make([]string, 0, 8)
	for _, key := range []string{"url", "title", "description", "summary", "snippet", "content", "attackerCountry", "targetCountry"} {
		s, _ := article[key].(string)
		fields = append(fields, s)
	}
	return fields
}

func newsGeoKey(article object) string {
	fields, _ := json.Marshal(newsGeoFields(article))
	digest := sha256.Sum256(append([]byte("geo-v1:"), fields...))
	return hex.EncodeToString(digest[:])
}

var newsGeoAliases = func() map[string]string {
	aliases := make(map[string]string)
	ambiguous := []string{"turkey", "chad", "georgia", "jordan", "guinea", "congo", "niger"}
	for _, country := range geoCountries {
		for _, name := range country.names {
			key := strings.TrimSpace(geoText(name))
			if hasExact24(key, ambiguous) {
				key = "republic of " + key
			}
			if prior, exists := aliases[key]; exists && prior != country.code {
				aliases[key] = ""
			} else {
				aliases[key] = country.code
			}
		}
	}
	for name, code := range map[string]string{
		"lisboa": "PT", "lisbon": "PT", "coimbra": "PT",
		"zurich": "CH", "zürich": "CH", "zurique": "CH", "genebra": "CH", "geneva": "CH",
		"madrid": "ES", "paris": "FR", "berlin": "DE", "berlim": "DE",
		"london": "GB", "londres": "GB", "tokyo": "JP", "tóquio": "JP",
		"singapore": "SG", "singapura": "SG", "são paulo": "BR", "brasil": "BR",
		"brasilia": "BR", "brasília": "BR", "new delhi": "IN", "nouvelle delhi": "IN",
		"buenos aires": "AR", "mexico city": "MX", "cidade do méxico": "MX",
		"seoul": "KR", "seul": "KR", "kyiv": "UA", "kiev": "UA",
		"toronto": "CA", "vancouver": "CA", "washington dc": "US",
	} {
		aliases[name] = code
	}
	return aliases
}()

func newsSentenceCountries(sentence string) []string {
	words := strings.Fields(geoText(sentence))
	var result []string
	for i := 0; i < len(words); i++ {
		for n := min(8, len(words)-i); n > 0; n-- {
			if code := newsGeoAliases[strings.Join(words[i:i+n], " ")]; code != "" {
				if !hasExact24(code, result) {
					result = append(result, code)
				}
				i += n - 1
				break
			}
		}
	}
	return result
}

var (
	newsSentenceBreak = regexp.MustCompile(`(?:[.!?][ \t]+|[\r\n]+|[。！？])`)
	newsTargetPhrase  = regexp.MustCompile(`(?i)\b(?:affected|impacted|disrupted|targeted|hit|afetou|atingiu|visou|afectó|afectaron|touché|visé)\s+[^;:,.!?]{1,100}?\s+(?:in|em|en|à)\s+([^;:,.!?]{1,80})`)
	newsHQPhrase      = regexp.MustCompile(`(?i)(?:headquartered in|with headquarters in|tem sede em|com sede em|tiene sede en|con sede en|basée à|siège à)\s+([^;:,.!?]{1,80})`)
	newsUncertain     = regexp.MustCompile(`(?i)\b(?:suspected|suspect|possible|possibly|alleged|reportedly|may|might|could|denied|not|no|sem|não|nunca|suspeita|suspeito|possível|alegado|posible|presunto|aucun|présumé)\b`)
	newsSuspectedLink = regexp.MustCompile(`(?i)\b(?:suspected|possible|alleged|reportedly)\s+([\p{L}]+(?: [\p{L}]+){0,2})[- ]linked\b`)
	newsGlobalPhrase  = regexp.MustCompile(`(?i)\b(?:affected|impacted|disrupted|afetou|atingiu|afectó)\b.{0,100}\b(?:worldwide|globally|across the world|em todo o mundo|en todo el mundo|dans le monde entier)\b`)
)

func addNewsGeoEvidence(result *newsGeography, role, code, sentence, origin string) {
	if code != "" && !hasExact24(code, result.Countries) {
		result.Countries = append(result.Countries, code)
	}
	for _, item := range result.Evidence {
		if item.Role == role && item.Country == code {
			return
		}
	}
	if len(result.Evidence) < 12 {
		text := []rune(globeNewsTitle(redactTextRC2(redactKnown(sentence))))
		if len(text) > 240 {
			text = append(text[:239], '…')
		}
		result.Evidence = append(result.Evidence, newsGeoEvidence{Role: role, Country: code, Text: string(text), Origin: origin})
	}
}

var newsGeoRegions = []struct {
	name    string
	aliases []string
}{
	{"Europe", []string{"europe", "europa", "european union", "união europeia", "unión europea"}},
	{"Southeast Asia", []string{"southeast asia", "south east asia", "sudeste asiático"}},
	{"Asia", []string{"asia", "ásia", "asie"}},
	{"Africa", []string{"africa", "african", "africans", "áfrica", "afrique", "africano", "africana"}},
	{"Middle East", []string{"middle east", "médio oriente", "oriente médio", "oriente medio"}},
	{"Arctic", []string{"arctic", "ártico", "arctique", "north pole", "polo norte"}},
	{"Antarctica", []string{"antarctica", "antarctic", "antártida", "antarctique", "south pole", "polo sul"}},
	{"North America", []string{"north america", "américa do norte", "américa del norte"}},
	{"Latin America", []string{"latin america", "américa latina"}},
	{"South America", []string{"south america", "américa do sul", "américa del sur"}},
	{"Oceania", []string{"oceania", "océanie"}},
}

func addNewsRegionEvidence(result *newsGeography, sentence, origin string) {
	text := geoText(sentence)
	if strings.Contains(text, " southeast asia ") || strings.Contains(text, " south east asia ") {
		text = strings.NewReplacer(" southeast asia ", " sudeste asiático ", " south east asia ", " sudeste asiático ").Replace(text)
	}
	for _, region := range newsGeoRegions {
		for _, alias := range region.aliases {
			if !strings.Contains(text, " "+alias+" ") {
				continue
			}
			if !hasExact24(region.name, result.Regions) {
				result.Regions = append(result.Regions, region.name)
			}
			addNewsGeoEvidence(result, "Region: "+region.name, "", sentence, origin)
			break
		}
	}
}

func analyzeNewsGeography(article object, articleText string) newsGeography {
	fields := newsGeoFields(article)
	result := newsGeography{Version: newsGeoVersion, Article: articleText != ""}
	if result.Article {
		result.ArticleFetchedUTC = time.Now().UTC().Format(time.RFC3339)
	}
	for i, role := range []string{"Attacker", "Target"} {
		code := strings.ToUpper(strings.TrimSpace(fields[6+i]))
		if _, ok := globeCenters[code]; !ok {
			continue
		}
		addNewsGeoEvidence(&result, role, code, "Explicit country field supplied by the source.", "Feed country field")
		if i == 0 {
			result.Attacker = code
		} else {
			result.Target = code
		}
	}
	var targets []string
	origins := [...]string{"Feed title", "Feed description", "Feed summary", "Feed snippet", "Feed content", "Publisher article"}
	for index, field := range append(fields[1:6:6], articleText) {
		origin := origins[index]
		if len(field) > 48<<10 {
			field = field[:48<<10]
		}
		for _, raw := range newsSentenceBreak.Split(field, 100) {
			sentence := strings.TrimSpace(raw)
			if sentence == "" {
				continue
			}
			addNewsRegionEvidence(&result, sentence, origin)
			countries := newsSentenceCountries(sentence)
			uncertain := newsUncertain.MatchString(sentence)
			for _, code := range countries {
				addNewsGeoEvidence(&result, "Mention", code, sentence, origin)
			}
			if uncertain {
				for _, match := range newsSuspectedLink.FindAllStringSubmatch(sentence, -1) {
					if codes := newsSentenceCountries(match[1]); len(codes) == 1 {
						addNewsGeoEvidence(&result, "Suspected link", codes[0], sentence, origin)
					}
				}
				continue
			}
			for _, match := range newsHQPhrase.FindAllStringSubmatch(sentence, -1) {
				if codes := newsSentenceCountries(match[1]); len(codes) == 1 {
					addNewsGeoEvidence(&result, "Headquarters", codes[0], sentence, origin)
				}
			}
			for _, match := range newsTargetPhrase.FindAllStringSubmatch(sentence, -1) {
				phrase := strings.ToLower(match[0])
				if has19(phrase, []string{"based in", "headquartered in", "sede em", "sede en", "basée à", "siège à"}) {
					continue
				}
				if codes := newsSentenceCountries(match[1]); len(codes) == 1 {
					addNewsGeoEvidence(&result, "Affected location", codes[0], sentence, origin)
					if !hasExact24(codes[0], targets) {
						targets = append(targets, codes[0])
					}
				}
			}
			if newsGlobalPhrase.MatchString(sentence) {
				result.Global = true
				addNewsGeoEvidence(&result, "Global impact", "", sentence, origin)
			}
		}
	}
	if result.Target == "" && len(targets) == 1 && !result.Global {
		result.Target = targets[0]
	}
	return result
}

func saveNewsGeography(ctx context.Context, db *sql.DB, key string, result newsGeography) {
	raw, err := json.Marshal(result)
	if err == nil {
		_, _ = db.ExecContext(ctx, `INSERT INTO globe_news_geography(article_hash,analysis) VALUES(?,?)
			ON CONFLICT(article_hash) DO UPDATE SET analysis=excluded.analysis
			WHERE ? OR CASE WHEN json_valid(globe_news_geography.analysis)
				THEN COALESCE(json_extract(globe_news_geography.analysis, '$.Version'), 0)
				ELSE 0 END < ?`,
			key, raw, result.Article, newsGeoVersion)
	}
}

func (cache newsGeoCache) get(article object) newsGeography {
	if analysis, ok := cache[newsGeoKey(article)]; ok {
		return analysis
	}
	return analyzeNewsGeography(article, "")
}

func prepareNewsGeography(db *sql.DB) newsGeoCache {
	cache := make(newsGeoCache)
	if _, err := db.Exec(newsGeoSchema); err != nil {
		return cache
	}
	rows, err := db.Query(`SELECT response FROM provider_cache WHERE kind='news'`)
	if err != nil {
		return cache
	}
	articles := make(map[string]object)
	for rows.Next() {
		var raw string
		if rows.Scan(&raw) != nil {
			continue
		}
		for _, article := range articlesFromNewsCache(raw) {
			articles[newsGeoKey(article)] = article
		}
	}
	rows.Close()

	stmt, err := db.Prepare(`SELECT analysis FROM globe_news_geography WHERE article_hash=?`)
	if err != nil {
		return cache
	}
	defer stmt.Close()
	for key, article := range articles {
		var raw string
		var result newsGeography
		if stmt.QueryRow(key).Scan(&raw) != nil || json.Unmarshal([]byte(raw), &result) != nil {
			result = analyzeNewsGeography(article, "")
			saveNewsGeography(context.Background(), db, key, result)
		} else if result.Version < newsGeoVersion {
			if result.Article {
				// Preserve a successful publisher lookup when upgrading old cache entries.
				regions := analyzeNewsGeography(article, "")
				for _, entry := range result.Evidence {
					addNewsRegionEvidence(&regions, entry.Text, entry.Origin)
				}
				result.Regions = regions.Regions
				for _, entry := range regions.Evidence {
					if strings.HasPrefix(entry.Role, "Region: ") {
						addNewsGeoEvidence(&result, entry.Role, "", entry.Text, entry.Origin)
					}
				}
				result.Version = newsGeoVersion
			} else {
				result = analyzeNewsGeography(article, "")
			}
			saveNewsGeography(context.Background(), db, key, result)
		}
		cache[key] = result
	}
	return cache
}

func articlesFromNewsCache(raw string) []object {
	var payload struct{ Articles []object }
	if json.Unmarshal([]byte(raw), &payload) != nil {
		return nil
	}
	return payload.Articles
}

func indexSavedNews(db *sql.DB, raw string) {
	articles := articlesFromNewsCache(raw)
	if len(articles) == 0 {
		return
	}
	if _, err := db.Exec(newsGeoSchema); err != nil {
		return
	}
	for _, article := range articles {
		key := newsGeoKey(article)
		var exists int
		if db.QueryRow(`SELECT 1 FROM globe_news_geography WHERE article_hash=?`, key).Scan(&exists) == nil {
			continue
		}
		saveNewsGeography(context.Background(), db, key, analyzeNewsGeography(article, ""))
	}
}

func newsHTMLAttribute(node *html.Node, key string) string {
	for _, attr := range node.Attr {
		if attr.Key == key {
			return attr.Val
		}
	}
	return ""
}

func newsHTMLText(node *html.Node, text *strings.Builder) {
	if node.Type == html.TextNode {
		text.WriteString(node.Data)
	}
	if node.Type == html.ElementNode && (node.Data == "script" || node.Data == "style") {
		return
	}
	for child := node.FirstChild; child != nil; child = child.NextSibling {
		newsHTMLText(child, text)
	}
}

func newsArticleParagraphs(node *html.Node, paragraphs *[]string) {
	if len(*paragraphs) >= 32 {
		return
	}
	if node.Type == html.ElementNode {
		switch node.Data {
		case "script", "style", "nav", "footer", "header", "aside", "figure":
			return
		case "p":
			var text strings.Builder
			newsHTMLText(node, &text)
			if content := cleanDescription(text.String(), ""); content != "" {
				*paragraphs = append(*paragraphs, content)
			}
			return
		}
	}
	for child := node.FirstChild; child != nil; child = child.NextSibling {
		newsArticleParagraphs(child, paragraphs)
	}
}

func newsHTMLArticle(data []byte) string {
	root, err := html.Parse(strings.NewReader(string(data)))
	if err != nil {
		return ""
	}
	var article, main *html.Node
	var structured string
	var visit func(*html.Node)
	visit = func(node *html.Node) {
		if node.Type == html.ElementNode {
			switch node.Data {
			case "script":
				if newsHTMLAttribute(node, "type") == "application/ld+json" && node.FirstChild != nil {
					var record struct{ ArticleBody string }
					if json.Unmarshal([]byte(node.FirstChild.Data), &record) == nil && structured == "" {
						structured = record.ArticleBody
					}
				}
				return
			case "main":
				if main == nil {
					main = node
				}
			}
			if article == nil && (node.Data == "article" ||
				newsHTMLAttribute(node, "itemprop") == "articleBody" ||
				hasExact24("articlebody", strings.Fields(strings.ToLower(newsHTMLAttribute(node, "class"))))) {
				article = node
			}
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			visit(child)
		}
	}
	visit(root)
	for _, body := range []*html.Node{article, main} {
		if body != nil {
			var paragraphs []string
			newsArticleParagraphs(body, &paragraphs)
			if len(paragraphs) > 0 {
				return strings.Join(paragraphs, "\n")
			}
		}
	}
	return structured
}

func readNewsArticle(ctx context.Context, client *http.Client, address string) (string, error) {
	address = strings.SplitN(address, "#", 2)[0]
	u, err := customEndpoint(address)
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return "", err
	}
	request.Header.Set("Accept", "text/html")
	response, err := client.Do(request)
	if err != nil {
		return "", err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK || !strings.HasPrefix(strings.ToLower(response.Header.Get("Content-Type")), "text/html") {
		return "", fmt.Errorf("publisher did not return an HTML article")
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, 256<<10))
	if err != nil {
		return "", err
	}
	if text := newsHTMLArticle(data); strings.TrimSpace(text) != "" {
		return text, nil
	}
	return "", fmt.Errorf("article text unavailable")
}
