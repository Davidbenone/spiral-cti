package intelligence

import (
	"crypto/sha256"
	"database/sql"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf8"
)

const maxResearchSize = 10 * 1024 * 1024

var (
	researchURLPattern = regexp.MustCompile(
		`(?i)\b(?:https?|hxxps?)://[^\s<>"'` + "`" + `]+`,
	)

	researchDomainPattern = regexp.MustCompile(
		`(?i)\b(?:[a-z0-9-]+\.)+[a-z0-9-]+\b`,
	)

	researchHashPattern = regexp.MustCompile(
		`(?i)\b(?:[a-f0-9]{64}|[a-f0-9]{40}|[a-f0-9]{32})\b`,
	)

	researchPhonePattern = regexp.MustCompile(
		`\b(?:351[ -]?)?[29][0-9]{2}[ -]?[0-9]{3}[ -]?[0-9]{3}\b`,
	)
)

type ResearchIndicator struct {
	Type  string
	Value string
}

// Initialize additional research tables.
func InitializeResearch(db *sql.DB) error {
	_, err := db.Exec(`
		CREATE TABLE IF NOT EXISTS research_metadata (
			research_id INTEGER PRIMARY KEY,
			classification TEXT NOT NULL DEFAULT 'PRIVATE',
			sha256 TEXT NOT NULL,
			original_path TEXT NOT NULL,
			FOREIGN KEY(research_id)
				REFERENCES research(id)
		);

		CREATE TABLE IF NOT EXISTS research_indicators (
			research_id INTEGER NOT NULL,
			indicator_id INTEGER NOT NULL,
			context TEXT NOT NULL DEFAULT 'Extracted candidate',
			PRIMARY KEY(research_id, indicator_id),
			FOREIGN KEY(research_id)
				REFERENCES research(id),
			FOREIGN KEY(indicator_id)
				REFERENCES indicators(id)
		);

		CREATE TABLE IF NOT EXISTS research_attack (
			research_id INTEGER NOT NULL REFERENCES research(id) ON DELETE CASCADE,
			technique_id TEXT NOT NULL,
			status TEXT NOT NULL CHECK(status IN ('suspected', 'confirmed')),
			note TEXT NOT NULL,
			PRIMARY KEY (research_id, technique_id)
		);

		CREATE TABLE IF NOT EXISTS research_model_notes (
			research_id INTEGER NOT NULL REFERENCES research(id) ON DELETE CASCADE,
			model TEXT NOT NULL CHECK(model IN ('chain', 'diamond')),
			field TEXT NOT NULL,
			status TEXT NOT NULL CHECK(status IN ('suspected', 'confirmed')),
			note TEXT NOT NULL,
			PRIMARY KEY (research_id, model, field)
		);

		CREATE INDEX IF NOT EXISTS idx_research_sha256
			ON research_metadata(sha256);
	`)

	return err
}

// Normalize defanged indicators without accessing them.
func NormalizeDefanged(value string) string {
	replacer := strings.NewReplacer(
		"hxxps://", "https://",
		"hxxp://", "http://",
		"HXXPS://", "https://",
		"HXXP://", "http://",
		"[.]", ".",
		"(.)", ".",
		"[at]", "@",
		"[@]", "@",
		"[:]", ":",
	)

	return replacer.Replace(value)
}

// Normalize a Portuguese telephone number.
func NormalizePhone(value string) (string, error) {
	value = strings.NewReplacer(
		" ", "",
		"-", "",
		"(", "",
		")", "",
	).Replace(strings.TrimSpace(value))

	value = strings.TrimPrefix(value, "+")

	if strings.HasPrefix(value, "00351") {
		value = value[2:]
	}

	if len(value) == 9 {
		value = "351" + value
	}

	if len(value) != 12 ||
		!strings.HasPrefix(value, "351") {

		return "", fmt.Errorf(
			"invalid Portuguese phone number",
		)
	}

	for _, char := range value {
		if char < '0' || char > '9' {
			return "", fmt.Errorf("invalid phone number")
		}
	}

	if value[3] != '2' && value[3] != '9' {
		return "", fmt.Errorf(
			"unsupported Portuguese phone prefix",
		)
	}

	return "+" + value, nil
}

// Extract candidate indicators from research text.
func ExtractIndicators(content string) []ResearchIndicator {
	content = NormalizeDefanged(content)

	results := make([]ResearchIndicator, 0)
	seen := make(map[string]bool)

	add := func(kind, value string) {
		key := kind + ":" + value

		if seen[key] {
			return
		}

		seen[key] = true

		results = append(results, ResearchIndicator{
			Type:  kind,
			Value: value,
		})
	}

	classify := func(value string) {
		value = strings.TrimRight(value, ".,;:!?)]}")

		kind, normalized, err := Classify(value)

		if err == nil {
			add(kind, normalized)
		}
	}

	for _, value := range researchURLPattern.FindAllString(
		content, -1,
	) {
		classify(value)
	}

	for _, value := range researchDomainPattern.FindAllString(
		content, -1,
	) {
		classify(value)
	}

	for value := range strings.FieldsFuncSeq(content, func(r rune) bool {
		return strings.ContainsRune(" \t\r\n[](){}<>\"',;=", r)
	}) {
		if !strings.Contains(value, ":") {
			continue
		}
		if address, err := netip.ParseAddr(strings.TrimSuffix(value, ".")); err == nil && address.Zone() == "" && address.Is6() {
			classify(address.String())
		}
	}

	for _, value := range researchHashPattern.FindAllString(
		content, -1,
	) {
		classify(value)
	}

	for _, value := range researchPhonePattern.FindAllString(
		content, -1,
	) {
		normalized, err := NormalizePhone(value)

		if err == nil {
			add("phone", normalized)
		}
	}

	return results
}

// Import a local text or Markdown investigation.
func ImportResearch(
	db *sql.DB,
	path string,
	classification string,
) error {
	classification = strings.ToUpper(
		strings.TrimSpace(classification),
	)

	switch classification {
	case "PUBLIC", "PRIVATE", "CONFIDENTIAL":
	default:
		return fmt.Errorf("invalid classification")
	}

	path = filepath.Clean(
		strings.Trim(strings.TrimSpace(path), `"`),
	)

	extension := strings.ToLower(filepath.Ext(path))

	if extension != ".txt" && extension != ".md" {
		return fmt.Errorf(
			"supported research formats: TXT and Markdown",
		)
	}

	file, err := os.Open(path)

	if err != nil {
		return err
	}

	defer file.Close()

	info, err := file.Stat()

	if err != nil {
		return err
	}

	if !info.Mode().IsRegular() {
		return fmt.Errorf("not a regular file")
	}

	data, err := io.ReadAll(
		io.LimitReader(file, maxResearchSize+1),
	)

	if err != nil {
		return err
	}

	if len(data) > maxResearchSize {
		return fmt.Errorf("research exceeds 10 MB limit")
	}

	if !utf8.Valid(data) {
		return fmt.Errorf("research must use UTF-8 encoding")
	}

	if len(strings.TrimSpace(string(data))) == 0 {
		return fmt.Errorf("empty research document")
	}

	hash := fmt.Sprintf("%x", sha256.Sum256(data))

	var existingID int64

	err = db.QueryRow(`
		SELECT research_id
		FROM research_metadata
		WHERE sha256 = ?
		LIMIT 1
	`, hash).Scan(&existingID)

	if err == nil {
		fmt.Println("[*] Research already registered")
		fmt.Println("Research ID:", existingID)
		return nil
	}

	if err != sql.ErrNoRows {
		return err
	}

	tx, err := db.Begin()

	if err != nil {
		return err
	}

	defer tx.Rollback()

	result, err := tx.Exec(`
		INSERT INTO research
			(title, category, content, source)
		VALUES (?, ?, ?, ?)
	`,
		filepath.Base(path),
		"phishing",
		string(data),
		path,
	)

	if err != nil {
		return err
	}

	id, err := result.LastInsertId()

	if err != nil {
		return err
	}

	_, err = tx.Exec(`
		INSERT INTO research_metadata
			(research_id, classification, sha256, original_path)
		VALUES (?, ?, ?, ?)
	`, id, classification, hash, path)

	if err != nil {
		return err
	}

	_, err = tx.Exec(`
		INSERT INTO evidence
			(research_id, type, reference, sha256)
		VALUES (?, ?, ?, ?)
	`, id, "document", path, hash)

	if err != nil {
		return err
	}

	if err := tx.Commit(); err != nil {
		return err
	}

	fmt.Println("[+] Research imported")
	fmt.Println("Research ID    :", id)
	fmt.Println("Title          :", filepath.Base(path))
	fmt.Println("Classification :", classification)
	fmt.Println("SHA-256        :", hash)
	fmt.Println("Size           :", len(data), "bytes")
	fmt.Println("Extraction     : Pending")

	return nil
}

// List registered investigations.
func ListResearch(db *sql.DB) error {
	rows, err := db.Query(`
		SELECT
			r.id,
			r.title,
			COALESCE(m.classification, 'PRIVATE'),
			r.created_at
		FROM research r
		LEFT JOIN research_metadata m
			ON r.id = m.research_id
		ORDER BY r.id DESC
	`)

	if err != nil {
		return err
	}

	defer rows.Close()

	fmt.Println("RESEARCH INTELLIGENCE")
	fmt.Println("----------------------------------------")

	count := 0

	for rows.Next() {
		var id int64
		var title, classification, created string

		err := rows.Scan(
			&id,
			&title,
			&classification,
			&created,
		)

		if err != nil {
			return err
		}

		fmt.Println("ID             :", id)
		fmt.Println("Title          :", title)
		fmt.Println("Classification :", classification)
		fmt.Println("Created        :", created)
		fmt.Println("----------------------------------------")

		count++
	}

	fmt.Println("Total investigations:", count)

	return rows.Err()
}

// Display investigation metadata.
func ShowResearch(db *sql.DB, id int64) error {
	var title, category, classification, hash string

	err := db.QueryRow(`
		SELECT
			r.title,
			r.category,
			COALESCE(m.classification, 'PRIVATE'),
			COALESCE(m.sha256, '')
		FROM research r
		LEFT JOIN research_metadata m
			ON r.id = m.research_id
		WHERE r.id = ?
	`, id).Scan(
		&title,
		&category,
		&classification,
		&hash,
	)

	if err != nil {
		return err
	}

	fmt.Println("RESEARCH DETAILS")
	fmt.Println("----------------------------------------")
	fmt.Println("ID             :", id)
	fmt.Println("Title          :", title)
	fmt.Println("Category       :", category)
	fmt.Println("Classification :", classification)
	fmt.Println("SHA-256        :", hash)

	return nil
}

// Preview candidate indicators without modifying the IOC database.
// Display registered evidence.
func ResearchEvidence(db *sql.DB, id int64) error {
	rows, err := db.Query(`
		SELECT id, type, reference, COALESCE(sha256, '')
		FROM evidence
		WHERE research_id = ?
		ORDER BY id
	`, id)

	if err != nil {
		return err
	}

	defer rows.Close()

	fmt.Println("RESEARCH EVIDENCE")
	fmt.Println("----------------------------------------")

	for rows.Next() {
		var evidenceID int64
		var kind, reference, hash string

		err := rows.Scan(
			&evidenceID,
			&kind,
			&reference,
			&hash,
		)

		if err != nil {
			return err
		}

		fmt.Println("Evidence ID :", evidenceID)
		fmt.Println("Type        :", kind)
		fmt.Println("Reference   :", reference)
		fmt.Println("SHA-256     :", hash)
		fmt.Println("----------------------------------------")
	}

	return rows.Err()
}

// Display research statistics.
func ResearchStats(db *sql.DB) error {
	var investigations, evidence, correlations int

	queries := []struct {
		query string
		value *int
	}{
		{"SELECT COUNT(*) FROM research", &investigations},
		{"SELECT COUNT(*) FROM evidence", &evidence},
		{"SELECT COUNT(*) FROM research_indicators", &correlations},
	}

	for _, item := range queries {
		err := db.QueryRow(item.query).Scan(item.value)

		if err != nil {
			return err
		}
	}

	fmt.Println("RESEARCH STATISTICS")
	fmt.Println("----------------------------------------")
	fmt.Println("Investigations :", investigations)
	fmt.Println("Evidence       :", evidence)
	fmt.Println("IOC links      :", correlations)

	return nil
}
