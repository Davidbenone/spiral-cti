package intelligence

import (
	"database/sql"
	"fmt"
	"net"
	"net/mail"
	"net/url"
	"regexp"
	"strings"
)

type Indicator struct {
	Type       string
	Value      string
	Source     string
	Confidence int
}

var (
	hexPattern = regexp.MustCompile(`^[a-fA-F0-9]+$`)

	domainPattern = regexp.MustCompile(
		`(?i)^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`,
	)
)

// Classify and normalize an indicator.
func Classify(value string) (string, string, error) {
	value = strings.TrimSpace(value)

	if value == "" {
		return "", "", fmt.Errorf("empty indicator")
	}

	if ip := net.ParseIP(value); ip != nil {
		if ip.To4() != nil {
			return "ipv4", ip.String(), nil
		}

		return "ipv6", ip.String(), nil
	}

	if hexPattern.MatchString(value) {
		switch len(value) {
		case 32:
			return "md5", strings.ToLower(value), nil
		case 40:
			return "sha1", strings.ToLower(value), nil
		case 64:
			return "sha256", strings.ToLower(value), nil
		}
	}

	if parsed, err := url.Parse(value); err == nil {
		scheme := strings.ToLower(parsed.Scheme)

		if (scheme == "http" || scheme == "https") &&
			parsed.Hostname() != "" {

			parsed.Scheme = scheme
			parsed.Host = strings.ToLower(parsed.Host)

			return "url", parsed.String(), nil
		}
	}

	if address, err := mail.ParseAddress(value); err == nil {
		if address.Address == value {
			parts := strings.SplitN(value, "@", 2)

			if len(parts) == 2 {
				return "email",
					parts[0] + "@" + strings.ToLower(parts[1]),
					nil
			}
		}
	}

	domain := strings.ToLower(
		strings.TrimSuffix(value, "."),
	)

	if len(domain) <= 253 &&
		domainPattern.MatchString(domain) {

		if strings.HasSuffix(domain, ".onion") {
			return "onion", domain, nil
		}

		return "domain", domain, nil
	}

	return "", "", fmt.Errorf(
		"unsupported or invalid indicator",
	)
}

// Store a normalized indicator.
func Add(db *sql.DB, value string) error {
	kind, normalized, err := Classify(value)

	if err != nil {
		return err
	}

	_, err = db.Exec(`
		INSERT INTO indicators
			(type, value, source, confidence)
		VALUES (?, ?, ?, ?)
		ON CONFLICT(type, value)
		DO NOTHING
	`, kind, normalized, "manual", 0)

	if err != nil {
		return err
	}

	fmt.Println("[+] Indicator registered")
	fmt.Println("Type       :", kind)
	fmt.Println("Value      :", normalized)
	fmt.Println("Source     : manual")
	fmt.Println("Assessment : Unverified")

	return nil
}

// Display query results.
func printResults(rows *sql.Rows) error {
	defer rows.Close()

	count := 0

	fmt.Println()
	fmt.Println("INTELLIGENCE RESULTS")
	fmt.Println("------------------------------------------------------------")

	for rows.Next() {
		var indicator Indicator

		err := rows.Scan(
			&indicator.Type,
			&indicator.Value,
			&indicator.Source,
			&indicator.Confidence,
		)

		if err != nil {
			return err
		}

		fmt.Println("Type       :", indicator.Type)
		fmt.Println("Value      :", indicator.Value)
		fmt.Println("Source     :", indicator.Source)
		fmt.Println("Confidence :", indicator.Confidence)
		fmt.Println("------------------------------------------------------------")

		count++
	}

	if err := rows.Err(); err != nil {
		return err
	}

	fmt.Println("Results:", count)

	return nil
}

// Look up an exact indicator.
func Lookup(db *sql.DB, value string) error {
	kind, normalized, err := Classify(value)

	if err != nil {
		return err
	}

	rows, err := db.Query(`
		SELECT type, value, source, confidence
		FROM indicators
		WHERE type = ? AND value = ?
	`, kind, normalized)

	if err != nil {
		return err
	}

	return printResults(rows)
}

// List the latest stored indicators.
func List(db *sql.DB) error {
	rows, err := db.Query(`
		SELECT type, value, source, confidence
		FROM indicators
		ORDER BY id DESC
		LIMIT 100
	`)

	if err != nil {
		return err
	}

	return printResults(rows)
}

// Search stored intelligence.
func Search(db *sql.DB, query string) error {
	rows, err := db.Query(`
		SELECT type, value, source, confidence
		FROM indicators
		WHERE instr(lower(value), lower(?)) > 0
		ORDER BY id DESC
		LIMIT 100
	`, query)

	if err != nil {
		return err
	}

	return printResults(rows)
}

// Display indicator statistics.
func Stats(db *sql.DB) error {
	rows, err := db.Query(`
		SELECT type, COUNT(*)
		FROM indicators
		GROUP BY type
		ORDER BY type
	`)

	if err != nil {
		return err
	}

	defer rows.Close()

	total := 0

	fmt.Println()
	fmt.Println("IOC STATISTICS")
	fmt.Println("----------------------------------------")

	for rows.Next() {
		var kind string
		var count int

		if err := rows.Scan(&kind, &count); err != nil {
			return err
		}

		fmt.Printf("%-20s : %d\n", kind, count)
		total += count
	}

	if err := rows.Err(); err != nil {
		return err
	}

	fmt.Println("----------------------------------------")
	fmt.Println("Total indicators:", total)

	return nil
}
