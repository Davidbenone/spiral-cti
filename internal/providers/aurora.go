package providers

import (
	"database/sql"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

const auroraNewsFormat = "news-phrase-v1"

var auroraName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)
var auroraWords = regexp.MustCompile(`[\p{L}\p{N}][\p{L}\p{M}\p{N}]*`)

type auroraRule struct {
	name   string
	phrase string
	status string
	words  []string
}

func loadAuroraRules(db *sql.DB) ([]auroraRule, error) {
	rows, err := db.Query(`SELECT name, content, status FROM aurora_rules WHERE format=? ORDER BY name, id`, auroraNewsFormat)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var rules []auroraRule
	for rows.Next() {
		var rule auroraRule
		if err := rows.Scan(&rule.name, &rule.phrase, &rule.status); err != nil {
			return nil, err
		}
		rule.words = auroraWords.FindAllString(norm.NFC.String(rule.phrase), -1)
		rules = append(rules, rule)
	}
	return rules, rows.Err()
}

// Aurora manages phrase rules for local news and investigations.
func Aurora(db *sql.DB, w io.Writer, args []string, width int) error {
	if len(args) == 0 {
		return fmt.Errorf("use aurora -h for commands")
	}
	mode := strings.ToLower(args[0])
	view := newSOCView(w, width)
	switch mode {
	case "about":
		if len(args) != 1 {
			return fmt.Errorf("use aurora about")
		}
		showAuroraAbout(view)
	case "add":
		if len(args) < 3 || !auroraName.MatchString(args[1]) {
			return fmt.Errorf("use aurora add NAME \"organization name\". NAME accepts 1–32 lowercase letters, digits or hyphens and must start with a letter or digit")
		}
		phrase := strings.Join(args[2:], " ")
		if len(phrase) >= 2 && phrase[0] == '"' && phrase[len(phrase)-1] == '"' {
			phrase = phrase[1 : len(phrase)-1]
		}
		phrase = norm.NFC.String(globeNewsTitle(redactTextRC2(phrase)))
		if utf8.RuneCountInString(phrase) > 120 || !auroraWords.MatchString(phrase) {
			return fmt.Errorf("an Aurora phrase must contain letters or digits and fit within 120 characters")
		}
		result, err := db.Exec(`INSERT INTO aurora_rules (name, format, content, status)
			SELECT ?, ?, ?, 'enabled' WHERE NOT EXISTS
			(SELECT 1 FROM aurora_rules WHERE name=? AND format=?)`, args[1], auroraNewsFormat, phrase, args[1], auroraNewsFormat)
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if count == 0 {
			return fmt.Errorf("Aurora rule %q already exists", args[1])
		}
		fmt.Fprintf(w, "Enabled rule %s. Evaluate it with aurora run %s.\n", args[1], args[1])
	case "list":
		if len(args) != 1 {
			return fmt.Errorf("use aurora list")
		}
		rules, err := loadAuroraRules(db)
		if err != nil {
			return err
		}
		view.heading("AURORA RULES", fmt.Sprintf("Rules saved: %d", len(rules)))
		for _, rule := range rules {
			fmt.Fprintln(w)
			view.text("", rule.name+" · "+rule.status)
			view.text("  ", "Phrase: "+rule.phrase)
		}
		if len(rules) == 0 {
			view.text("", `Create a rule with aurora add example-bank "Example Bank".`)
		}
	case "enable", "disable":
		if len(args) != 2 || !auroraName.MatchString(args[1]) {
			return fmt.Errorf("use aurora %s NAME. Find rule names with aurora list", mode)
		}
		result, err := db.Exec(`UPDATE aurora_rules SET status=? WHERE name=? AND format=?`, mode+"d", args[1], auroraNewsFormat)
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if count == 0 {
			return fmt.Errorf("Aurora rule %q was not found", args[1])
		}
		fmt.Fprintf(w, "Rule %s is %sd.\n", args[1], mode)
	case "run":
		return runAurora(db, view, args[1:])
	case "research":
		return runAuroraResearch(db, view, args[1:])
	case "sigma", "yara":
		return scanAuroraEvidence(db, view, mode, args[1:])
	default:
		return fmt.Errorf("unknown Aurora command. Use aurora -h")
	}
	return nil
}

func runAurora(db *sql.DB, view socView, args []string) error {
	name := ""
	if len(args) > 0 && !strings.HasPrefix(args[0], "--") {
		name, args = args[0], args[1:]
		if !auroraName.MatchString(name) {
			return fmt.Errorf("use aurora run [NAME] [--last DURATION] [--limit N]")
		}
	}
	for i := 0; i < len(args); i += 2 {
		if args[i] != "--last" && args[i] != "--limit" {
			return fmt.Errorf("unknown Aurora run option %q. Use man aurora run", args[i])
		}
	}
	options, err := parseSOC(args, time.Now().UTC())
	if err != nil {
		return err
	}
	enabled, err := enabledAuroraRules(db, name)
	if err != nil {
		return err
	}
	if len(enabled) == 0 {
		view.heading("AURORA MATCHES", "No enabled rules. Use aurora list to review saved rules.")
		return nil
	}

	limit := options.limit
	if limit == 0 {
		limit = 25
	}
	options.limit, options.aurora = 0, true
	selection, err := loadSOC(db, options)
	if err != nil {
		return err
	}
	view.heading("AURORA MATCHES", fmt.Sprintf("Rules evaluated: %d · Cached articles: %d", len(enabled), len(selection.records)))
	if len(selection.records) == 0 {
		view.text("", "No cached articles in the selected period.")
		return nil
	}
	total := 0
	for _, article := range selection.records {
		title, summary := newAuroraText(article.Title), newAuroraText(article.summary)
		for _, rule := range enabled {
			field, evidence := "Headline", title.match(rule.words)
			if evidence == "" {
				field, evidence = "Feed summary", summary.match(rule.words)
			}
			if evidence == "" {
				continue
			}
			total++
			if total <= limit {
				view.article(article, "Rule: "+rule.name, field+" excerpt: "+evidence)
			}
		}
	}
	fmt.Fprintln(view.w)
	view.text("", fmt.Sprintf("Matches: %d · Shown: %d", total, min(total, limit)))
	if total > 0 {
		view.text("", "Use soc show <article-id> to inspect a match.")
	}
	return nil
}

func enabledAuroraRules(db *sql.DB, name string) ([]auroraRule, error) {
	rules, err := loadAuroraRules(db)
	if err != nil {
		return nil, err
	}
	enabled := slices.DeleteFunc(rules, func(rule auroraRule) bool {
		return rule.status != "enabled" || len(rule.words) == 0 || (name != "" && rule.name != name)
	})
	if len(enabled) == 0 && name != "" {
		return nil, fmt.Errorf("no enabled Aurora rule named %q. Check aurora list", name)
	}
	return enabled, nil
}

type auroraText struct {
	text  string
	words [][]int
}

func newAuroraText(text string) auroraText {
	text = norm.NFC.String(text)
	return auroraText{text: text, words: auroraWords.FindAllStringIndex(text, -1)}
}

func (a auroraText) match(phrase []string) string {
	if len(phrase) == 0 {
		return ""
	}
	for start := 0; start+len(phrase) <= len(a.words); start++ {
		if !slices.EqualFunc(a.words[start:start+len(phrase)], phrase, func(span []int, word string) bool {
			return strings.EqualFold(a.text[span[0]:span[1]], word)
		}) {
			continue
		}
		end := start + len(phrase)
		first, last := max(start-3, 0), min(end+3, len(a.words))
		left, middle, right := a.words[first][0], a.words[start][0], a.words[end-1][1]
		excerpt := a.text[left:middle] + "[" + a.text[middle:right] + "]" + a.text[right:a.words[last-1][1]]
		if first > 0 {
			excerpt = "…" + excerpt
		}
		if last < len(a.words) {
			excerpt += "…"
		}
		return excerpt
	}
	return ""
}
