package providers

import (
	"database/sql"
	"fmt"
	"io"
	"regexp"
	"strings"
	"unicode"
)

// DRP is a local watchlist and cached metadata review. No external requests.
func DRP(db *sql.DB, w io.Writer, args []string) error {
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprintln(w, "drp add <brand|domain> <value> | drp remove <id> | drp list | drp scan | drp alerts | drp history | drp ack <id> | drp stats | drp export")
		return nil
	}
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS drp_watchlist (id INTEGER PRIMARY KEY, kind TEXT NOT NULL, value TEXT NOT NULL, UNIQUE(kind,value))`); err != nil {
		return err
	}
	if err := initDRPAlerts(db); err != nil {
		return err
	}
	switch args[0] {
	case "alerts", "history", "ack", "stats", "export":
		return drpAlerts(db, w, args)
	case "add":
		if len(args) < 3 {
			return fmt.Errorf("usage: drp add <brand|domain> <value>")
		}
		kind := strings.ToLower(args[1])
		value, err := watchValue(kind, strings.Join(args[2:], " "))
		if err != nil {
			return err
		}
		result, err := db.Exec(`INSERT INTO drp_watchlist(kind,value) VALUES(?,?) ON CONFLICT(kind,value) DO NOTHING`, kind, value)
		if err != nil {
			return err
		}
		n, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if n == 0 {
			fmt.Fprintln(w, "[!] Watchlist entry already exists.")
		} else {
			fmt.Fprintln(w, "Watchlist entry saved locally.")
		}
		return nil
	case "remove":
		if len(args) != 2 {
			return fmt.Errorf("usage: drp remove <id>")
		}
		var id int64
		if n, e := fmt.Sscan(args[1], &id); e != nil || n != 1 || id <= 0 || fmt.Sprint(id) != args[1] {
			return fmt.Errorf("invalid watchlist ID")
		}
		r, e := db.Exec(`DELETE FROM drp_watchlist WHERE id=?`, id)
		if e != nil {
			return e
		}
		n, e := r.RowsAffected()
		if e == nil {
			fmt.Fprintf(w, "Removed: %d\n", n)
		}
		return e
	case "list", "scan":
		if len(args) != 1 {
			return fmt.Errorf("unexpected arguments")
		}
	default:
		return fmt.Errorf("unknown DRP command")
	}
	rows, e := db.Query(`SELECT id,kind,value FROM drp_watchlist ORDER BY id`)
	if e != nil {
		return e
	}
	var watches []watchEntry
	for rows.Next() {
		var a watchEntry
		if e = rows.Scan(&a.id, &a.kind, &a.value); e != nil {
			rows.Close()
			return e
		}
		watches = append(watches, a)
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return e
	}
	if args[0] == "list" {
		for _, a := range watches {
			fmt.Fprintf(w, "%d | %s | %s\n", a.id, a.kind, clean25(a.value))
		}
		fmt.Fprintf(w, "Watchlist entries: %d\n", len(watches))
		return nil
	}
	return scanDRP(db, w, watches)
}

type watchEntry struct {
	id          int64
	kind, value string
}

var domainWatch = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$`)

func watchValue(kind, value string) (string, error) {
	value = strings.ToLower(strings.TrimSpace(value))
	if len(value) < 2 || len(value) > 253 {
		return "", fmt.Errorf("invalid watch value length")
	}
	switch kind {
	case "domain":
		if !domainWatch.MatchString(value) {
			return "", fmt.Errorf("invalid domain")
		}
	case "brand":
		for _, r := range value {
			if !unicode.IsLetter(r) && !unicode.IsNumber(r) && r != ' ' && r != '-' && r != '.' {
				return "", fmt.Errorf("invalid brand character")
			}
		}
	default:
		return "", fmt.Errorf("invalid watch kind")
	}
	return value, nil
}
func watchMatch(a watchEntry, s string) bool {
	r := []rune(strings.ToLower(s))
	v := []rune(a.value)
	boundary := func(c rune) bool {
		return !unicode.IsLetter(c) && !unicode.IsNumber(c) && c != '-' && (a.kind != "domain" || c != '.')
	}
	for i := 0; i+len(v) <= len(r); i++ {
		if string(r[i:i+len(v)]) == a.value && (i == 0 || boundary(r[i-1])) && (i+len(v) == len(r) || boundary(r[i+len(v)])) {
			return true
		}
	}
	return false
}
