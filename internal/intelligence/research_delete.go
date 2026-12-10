package intelligence

import (
	"database/sql"
	"errors"
	"fmt"
)

// DeleteResearch removes an investigation and its database records after confirmation.
func DeleteResearch(db *sql.DB, id int64, confirm func(title string) bool) (bool, error) {
	var title, hash string
	err := db.QueryRow(`SELECT r.title, COALESCE(m.sha256, '') FROM research r
		LEFT JOIN research_metadata m ON m.research_id=r.id WHERE r.id=?`, id).Scan(&title, &hash)
	if errors.Is(err, sql.ErrNoRows) {
		return false, fmt.Errorf("investigation %d not found", id)
	}
	if err != nil {
		return false, err
	}
	if confirm == nil || !confirm(title) {
		return false, nil
	}

	tx, err := db.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback()

	var unchanged bool
	err = tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM research r
		LEFT JOIN research_metadata m ON m.research_id=r.id
		WHERE r.id=? AND r.title=? AND COALESCE(m.sha256, '')=?)`, id, title, hash).Scan(&unchanged)
	if err != nil {
		return false, err
	}
	if !unchanged {
		return false, fmt.Errorf("investigation %d changed during confirmation", id)
	}

	// Some history tables are only created the first time their feature is used.
	for _, table := range []string{
		"evidence", "evidence_detach_log", "research_indicators", "research_assessment_log",
		"research_review_log", "research_revisions", "research_attack", "research_model_notes", "research_metadata",
	} {
		var exists bool
		err := tx.QueryRow("SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name=?)", table).Scan(&exists)
		if err != nil {
			return false, err
		}
		if exists {
			if _, err := tx.Exec("DELETE FROM "+table+" WHERE research_id=?", id); err != nil {
				return false, err
			}
		}
	}
	if _, err := tx.Exec("DELETE FROM research WHERE id=?", id); err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}
