package intelligence

import (
	"database/sql"
	"fmt"
	"strings"
	"unicode"

	"spiral/internal/mitre"
)

type ResearchTechnique struct {
	ID     string
	Status string
	Note   string
}

// SetResearchTechnique records an analyst's assessment of a technique for a case.
func SetResearchTechnique(db *sql.DB, researchID int64, id, status, note string) error {
	catalog, err := mitre.Load()
	if err != nil {
		return err
	}
	id = strings.ToUpper(id)
	status = strings.ToLower(status)
	note = strings.TrimSpace(note)
	if _, ok := catalog.Techniques[id]; !ok {
		return fmt.Errorf("unknown ATT&CK technique %q", id)
	}
	if status != "suspected" && status != "confirmed" {
		return fmt.Errorf("status must be suspected or confirmed")
	}
	if note == "" || strings.ContainsFunc(note, unicode.IsControl) {
		return fmt.Errorf("provide an evidence note using printable text")
	}

	result, err := db.Exec(`INSERT INTO research_attack (research_id, technique_id, status, note)
		SELECT id, ?, ?, ? FROM research WHERE id=?
		ON CONFLICT (research_id, technique_id) DO UPDATE SET status=excluded.status, note=excluded.note`,
		id, status, note, researchID)
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err == nil && count == 0 {
		return fmt.Errorf("investigation %d not found", researchID)
	}
	return err
}

func ResearchTechniques(db *sql.DB, researchID int64) (string, []ResearchTechnique, error) {
	rows, err := db.Query(`SELECT r.title, COALESCE(a.technique_id, ''), COALESCE(a.status, ''), COALESCE(a.note, '')
		FROM research r LEFT JOIN research_attack a ON a.research_id=r.id
		WHERE r.id=? ORDER BY a.technique_id`, researchID)
	if err != nil {
		return "", nil, err
	}
	defer rows.Close()

	var title string
	var techniques []ResearchTechnique
	found := false
	for rows.Next() {
		found = true
		var tech ResearchTechnique
		if err := rows.Scan(&title, &tech.ID, &tech.Status, &tech.Note); err != nil {
			return "", nil, err
		}
		if tech.ID != "" {
			techniques = append(techniques, tech)
		}
	}
	if err := rows.Err(); err != nil {
		return "", nil, err
	}
	if !found {
		return "", nil, fmt.Errorf("investigation %d not found", researchID)
	}
	return title, techniques, nil
}

func RemoveResearchTechnique(db *sql.DB, researchID int64, id string) error {
	result, err := db.Exec(`DELETE FROM research_attack WHERE research_id=? AND technique_id=?`,
		researchID, strings.ToUpper(id))
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err == nil && count == 0 {
		return fmt.Errorf("no association for technique %q in investigation %d", id, researchID)
	}
	return err
}
