package providers

import (
	"database/sql"
	"errors"
	"fmt"
	"strconv"
)

func runAuroraResearch(db *sql.DB, view socView, args []string) error {
	if len(args) == 0 || len(args) > 2 {
		return fmt.Errorf("use aurora research ID [NAME]. Find investigation IDs with research list")
	}
	id, err := strconv.ParseInt(args[0], 10, 64)
	if err != nil || id < 1 {
		return fmt.Errorf("invalid research ID. Find investigation IDs with research list")
	}
	name := ""
	if len(args) == 2 {
		name = args[1]
		if !auroraName.MatchString(name) {
			return fmt.Errorf("invalid rule name. Find rule names with aurora list")
		}
	}

	var title, body string
	err = db.QueryRow(`SELECT title, COALESCE(content, '') FROM research WHERE id=?`, id).Scan(&title, &body)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("investigation %d was not found", id)
	}
	if err != nil {
		return err
	}
	rules, err := enabledAuroraRules(db, name)
	if err != nil {
		return err
	}
	view.heading("AURORA RESEARCH", fmt.Sprintf("Investigation #%d · Rules evaluated: %d", id, len(rules)))
	title = globeNewsTitle(redactTextRC2(redactKnown(title)))
	view.text("", title)
	if len(rules) == 0 {
		view.text("", "No enabled rules. Use aurora list to review saved rules.")
		return nil
	}

	report := newAuroraText(globeNewsTitle(redactTextRC2(redactKnown(body))))
	reportTitle := newAuroraText(title)
	total := 0
	for _, rule := range rules {
		source, excerpt := "Saved report", report.match(rule.words)
		if excerpt == "" {
			source, excerpt = "Investigation title", reportTitle.match(rule.words)
		}
		if excerpt == "" {
			continue
		}
		total++
		fmt.Fprintln(view.w)
		view.text("", "Rule: "+rule.name)
		view.text("  ", source+": "+excerpt)
	}
	fmt.Fprintln(view.w)
	view.text("", fmt.Sprintf("Matched rules: %d", total))
	view.text("", fmt.Sprintf("Use research show %d to inspect the investigation.", id))
	return nil
}
