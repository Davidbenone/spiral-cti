package providers

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/abadojack/whatlanggo"
)

const globeTranslationSchema = `CREATE TABLE IF NOT EXISTS globe_news_translation
	(title_hash TEXT PRIMARY KEY, english TEXT NOT NULL)`

func globeHeadlineEnglish(title string) bool {
	language := whatlanggo.Detect(title)
	if language.Lang != whatlanggo.Eng {
		return false
	}
	if language.IsReliable() {
		return true
	}
	// Short headlines and product names often lower trigram confidence.
	for _, word := range strings.FieldsFunc(strings.ToLower(title), func(r rune) bool {
		return !unicode.IsLetter(r)
	}) {
		switch word {
		case "the", "and", "of", "in", "by", "with", "for", "from", "across":
			return true
		}
	}
	return false
}

var globeHeadlineNumber = regexp.MustCompile(`\p{N}+(?:[.,]\p{N}+)*`)

func globeTranslationPreservesDetails(original, translated string) bool {
	if translated == "" {
		return false
	}
	numbers := globeHeadlineNumber.FindAllString(original, -1)
	translatedNumbers := globeHeadlineNumber.FindAllString(translated, -1)
	slices.Sort(numbers)
	slices.Sort(translatedNumbers)
	if !slices.Equal(numbers, translatedNumbers) {
		return false
	}
	for _, brand := range []string{"pCloud", "1Password"} {
		if strings.Contains(original, brand) && !strings.Contains(translated, brand) {
			return false
		}
	}
	return true
}

func (headline *globeHeadline) setTranslation(title string) {
	headline.translated = title != headline.title
	headline.title = title
}

func globeTitleKey(title string) string {
	sum := sha256.Sum256([]byte(title))
	return hex.EncodeToString(sum[:])
}

func loadGlobeTranslation(ctx context.Context, db *sql.DB, title string) string {
	var translated string
	err := db.QueryRowContext(ctx, `SELECT english FROM globe_news_translation WHERE title_hash=?`, globeTitleKey(title)).Scan(&translated)
	if err != nil {
		return ""
	}
	translated = globeNewsTitle(translated)
	if !globeTranslationPreservesDetails(title, translated) {
		return ""
	}
	return translated
}

func prepareGlobePage(ctx context.Context, db *sql.DB, page []globeHeadline) ([]globeHeadline, []int) {
	display := append([]globeHeadline(nil), page...)
	var missing []int
	for i := range display {
		title := display[i].title
		if globeHeadlineEnglish(title) {
			continue
		}
		if translated := loadGlobeTranslation(ctx, db, title); translated != "" {
			display[i].setTranslation(translated)
		} else {
			missing = append(missing, i)
		}
	}
	return display, missing
}

type globeTranslationUpdate struct {
	generation, index int
	text              string
}

func translateGlobePage(ctx context.Context, db *sql.DB, page []globeHeadline, missing []int, generation int, updates chan<- globeTranslationUpdate, local *globeLocalTranslator) {
	for _, i := range missing {
		if ctx.Err() != nil {
			return
		}
		title := page[i].title
		text := loadGlobeTranslation(ctx, db, title)
		if text == "" {
			text, _ = local.translate(ctx, title)
			if !globeTranslationPreservesDetails(title, text) {
				text = ""
			}
			if text != "" {
				_, _ = db.ExecContext(ctx, `INSERT INTO globe_news_translation(title_hash,english) VALUES(?,?)
					ON CONFLICT(title_hash) DO UPDATE SET english=excluded.english`, globeTitleKey(title), text)
			}
		}
		if updates != nil {
			select {
			case updates <- globeTranslationUpdate{generation: generation, index: i, text: text}:
			case <-ctx.Done():
				return
			}
		}
	}
}
