package intelligence

import (
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

var (
	phishingCaseTitle = regexp.MustCompile(`(?i)\b(phishing|smishing|vishing)\b`)
	phishingLink      = regexp.MustCompile(`(?im)^\s*(?:[-*] )?(?:the )?phishing (?:sms|email|message) (?:contained|included) (?:a |an |the )?(?:link|url)\b`)
	phishingCall      = regexp.MustCompile(`(?im)^\s*(?:[-*] )?(?:the victim |the recipient )?received (?:a |an |the )?(?:phishing|vishing) (?:phone |voice )?call\b`)
)

// SuggestResearchTechniques returns local, unsaved mappings for documented phishing evidence.
func SuggestResearchTechniques(db *sql.DB, researchID int64) (string, []ResearchTechnique, error) {
	var title, report string
	var phishingIndicator, delivery bool
	err := db.QueryRow(`SELECT r.title, COALESCE(r.content, ''),
		EXISTS (SELECT 1 FROM research_model_notes n WHERE n.research_id=r.id
			AND n.model='chain' AND n.field='delivery' AND n.status='confirmed'),
		EXISTS (SELECT 1 FROM research_indicators ri JOIN indicators i ON i.id=ri.indicator_id
			JOIN research_assessment_log a ON a.id=(
				SELECT MAX(b.id) FROM research_assessment_log b
				WHERE b.research_id=ri.research_id AND b.indicator_id=ri.indicator_id
			)
			WHERE ri.research_id=r.id AND a.assessment IN ('SUSPICIOUS','MALICIOUS')
			AND i.type IN ('domain','url','phone')
			AND (lower(a.rationale) LIKE '%phishing page%' OR lower(a.rationale) LIKE '%phishing sms%'
				OR lower(a.rationale) LIKE '%smishing campaign%'))
		FROM research r WHERE r.id=?`, researchID).Scan(&title, &report, &delivery, &phishingIndicator)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil, fmt.Errorf("investigation %d not found", researchID)
	}
	if err != nil {
		return "", nil, err
	}
	_, saved, err := ResearchTechniques(db, researchID)
	if err != nil {
		return "", nil, err
	}

	var candidates []ResearchTechnique
	if phishingLink.MatchString(report) {
		candidates = append(candidates, ResearchTechnique{"T1566.002", "suspected", "The research report describes a link in a phishing message."})
	}
	if phishingCall.MatchString(report) {
		candidates = append(candidates, ResearchTechnique{"T1566.004", "suspected", "The research report describes receipt of a phishing call."})
	}
	if len(candidates) == 0 && phishingCaseTitle.MatchString(title) {
		switch {
		case reportsSMSDelivery(report):
			candidates = append(candidates, ResearchTechnique{"T1566", "suspected", "The case title identifies phishing or smishing and the report documents receipt of an SMS."})
		case phishingIndicator:
			candidates = append(candidates, ResearchTechnique{"T1566", "suspected", "The case title and a current assessment of an approved indicator reference phishing or smishing."})
		case delivery:
			candidates = append(candidates, ResearchTechnique{"T1566", "suspected", "The case title identifies phishing and the analyst confirmed Delivery in Cyber Kill Chain."})
		}
	}
	suggestions := candidates[:0]
	for _, candidate := range candidates {
		recorded := false
		for _, technique := range saved {
			if technique.ID == candidate.ID || candidate.ID == "T1566" && strings.HasPrefix(technique.ID, "T1566.") {
				recorded = true
				break
			}
		}
		if !recorded {
			suggestions = append(suggestions, candidate)
		}
	}
	return title, suggestions, nil
}

// AcceptResearchTechnique records a current suggestion without replacing an analyst assessment.
func AcceptResearchTechnique(db *sql.DB, researchID int64, id string) error {
	id = strings.ToUpper(id)
	_, suggestions, err := SuggestResearchTechniques(db, researchID)
	if err != nil {
		return err
	}
	for _, entry := range suggestions {
		if entry.ID == id {
			result, err := db.Exec(`INSERT INTO research_attack (research_id, technique_id, status, note)
				SELECT id, ?, ?, ? FROM research WHERE id=?
				ON CONFLICT (research_id, technique_id) DO NOTHING`, entry.ID, entry.Status, entry.Note, researchID)
			if err != nil {
				return err
			}
			count, err := result.RowsAffected()
			if err == nil && count == 0 {
				return fmt.Errorf("could not add %s to investigation %d: case removed or technique already recorded", id, researchID)
			}
			return err
		}
	}
	return fmt.Errorf("no current suggestion for %s in investigation %d", id, researchID)
}
