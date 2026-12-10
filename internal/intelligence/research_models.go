package intelligence

import (
	"database/sql"
	"fmt"
	"slices"
	"strings"
	"unicode"
)

type ResearchModelField struct {
	Key   string
	Label string
}

var chainFields = []ResearchModelField{
	{"reconnaissance", "Reconnaissance"},
	{"weaponization", "Weaponization"},
	{"delivery", "Delivery"},
	{"exploitation", "Exploitation"},
	{"installation", "Installation"},
	{"command-and-control", "Command and Control"},
	{"actions-on-objectives", "Actions on Objectives"},
}

var diamondFields = []ResearchModelField{
	{"adversary", "Adversary"},
	{"capability", "Capability"},
	{"infrastructure", "Infrastructure"},
	{"victim", "Victim"},
}

// ResearchModelFields lists the supported fields in display order.
func ResearchModelFields(model string) []ResearchModelField {
	switch model {
	case "chain":
		return slices.Clone(chainFields)
	case "diamond":
		return slices.Clone(diamondFields)
	default:
		return nil
	}
}

type ResearchModelNote struct {
	Model  string
	Field  string
	Status string
	Note   string
}

func SetResearchModelNote(db *sql.DB, researchID int64, entry ResearchModelNote) error {
	model, field, err := validateResearchModelField(entry.Model, entry.Field)
	if err != nil {
		return err
	}
	status := strings.ToLower(entry.Status)
	if status != "suspected" && status != "confirmed" {
		return fmt.Errorf("status must be suspected or confirmed")
	}
	note := strings.TrimSpace(entry.Note)
	if note == "" || strings.ContainsFunc(note, unicode.IsControl) {
		return fmt.Errorf("provide an evidence note using printable text")
	}

	result, err := db.Exec(`INSERT INTO research_model_notes (research_id, model, field, status, note)
		SELECT id, ?, ?, ?, ? FROM research WHERE id=?
		ON CONFLICT (research_id, model, field) DO UPDATE SET status=excluded.status, note=excluded.note`,
		model, field, status, note, researchID)
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err == nil && count == 0 {
		return fmt.Errorf("investigation %d not found", researchID)
	}
	return err
}

func RemoveResearchModelNote(db *sql.DB, researchID int64, model, field string) error {
	model, field, err := validateResearchModelField(model, field)
	if err != nil {
		return err
	}
	result, err := db.Exec(`DELETE FROM research_model_notes WHERE research_id=? AND model=? AND field=?`,
		researchID, model, field)
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err == nil && count == 0 {
		return fmt.Errorf("no %s note for %s in investigation %d", model, field, researchID)
	}
	return err
}

func validateResearchModelField(model, field string) (string, string, error) {
	model, field = strings.ToLower(model), strings.ToLower(field)
	fields := ResearchModelFields(model)
	if len(fields) == 0 {
		return "", "", fmt.Errorf("unknown model %q: use chain or diamond", model)
	}
	for _, entry := range fields {
		if entry.Key == field {
			return model, field, nil
		}
	}
	return "", "", fmt.Errorf("unknown %s field %q", model, field)
}

// ResearchModels reads the case and all model notes in a single SQLite snapshot.
func ResearchModels(db *sql.DB, researchID int64) (string, []ResearchModelNote, error) {
	rows, err := db.Query(`WITH annotations AS (
			SELECT model, field, status, note FROM research_model_notes WHERE research_id=?
			UNION ALL
			SELECT 'attack', technique_id, status, note FROM research_attack WHERE research_id=?
		)
		SELECT r.title, COALESCE(a.model, ''), COALESCE(a.field, ''), COALESCE(a.status, ''), COALESCE(a.note, '')
		FROM research r LEFT JOIN annotations a ON 1=1 WHERE r.id=? ORDER BY a.model, a.field`,
		researchID, researchID, researchID)
	if err != nil {
		return "", nil, err
	}
	defer rows.Close()

	var title string
	var entries []ResearchModelNote
	found := false
	for rows.Next() {
		found = true
		var entry ResearchModelNote
		if err := rows.Scan(&title, &entry.Model, &entry.Field, &entry.Status, &entry.Note); err != nil {
			return "", nil, err
		}
		if entry.Model != "" {
			entries = append(entries, entry)
		}
	}
	if err := rows.Err(); err != nil {
		return "", nil, err
	}
	if !found {
		return "", nil, fmt.Errorf("investigation %d not found", researchID)
	}
	return title, entries, nil
}
