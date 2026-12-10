package intelligence

import (
	"database/sql"
	"fmt"
	"strings"
	"unicode"
)

const maxModelIndicatorExamples = 5

// SuggestResearchModelNotes reads local case evidence and returns reviewable drafts.
func SuggestResearchModelNotes(db *sql.DB, id int64) ([]ResearchModelNote, error) {
	var report string
	var phishingTechnique bool
	err := db.QueryRow(`SELECT COALESCE(r.content, ''), EXISTS(
			SELECT 1 FROM research_attack a WHERE a.research_id=r.id
				AND (a.technique_id='T1566' OR a.technique_id LIKE 'T1566.%')
		)
		FROM research r WHERE r.id=?`, id).Scan(&report, &phishingTechnique)
	if err != nil {
		return nil, err
	}

	var suggestions []ResearchModelNote
	switch {
	case reportsSMSDelivery(report):
		suggestions = append(suggestions, ResearchModelNote{
			Model: "chain", Field: "delivery", Status: "suspected",
			Note: "Research report records receipt of an SMS. Review its provenance before confirming Delivery.",
		})
	case phishingTechnique:
		suggestions = append(suggestions, ResearchModelNote{
			Model: "chain", Field: "delivery", Status: "suspected",
			Note: "Research has a recorded ATT&CK phishing technique. Review the delivery evidence for this case.",
		})
	}

	rows, err := db.Query(`SELECT i.type, i.value
		FROM research_indicators r
		JOIN indicators i ON i.id=r.indicator_id
		JOIN research_assessment_log a ON a.id=(
			SELECT MAX(b.id) FROM research_assessment_log b
			WHERE b.research_id=r.research_id AND b.indicator_id=i.id
		)
		WHERE r.research_id=? AND a.assessment IN ('SUSPICIOUS','MALICIOUS')
			AND i.type IN ('domain','url','ipv4','phone','telegram_bot_id','telegram_chat_id')
			AND (i.type<>'ipv4' OR (lower(a.rationale) NOT LIKE '%shared%'
				AND lower(a.rationale) NOT LIKE '%partilhad%'
				AND lower(a.rationale) NOT LIKE '%cdn%'))
		ORDER BY CASE a.assessment WHEN 'MALICIOUS' THEN 0 ELSE 1 END, i.id`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	seen := make(map[string]bool)
	examples := make([]string, 0, maxModelIndicatorExamples)
	total := 0
	for rows.Next() {
		var indicator ResearchIndicator
		if err := rows.Scan(&indicator.Type, &indicator.Value); err != nil {
			return nil, err
		}
		label := indicator.Type + " " + displayCandidate(indicator)
		label = strings.Join(strings.Fields(label), " ")
		if strings.ContainsFunc(label, unicode.IsControl) || seen[label] {
			continue
		}
		seen[label] = true
		total++
		if len(examples) < maxModelIndicatorExamples {
			examples = append(examples, label)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(examples) > 0 {
		note := "Approved indicators currently assessed as suspicious or malicious: " + strings.Join(examples, ", ")
		if total > len(examples) {
			note += fmt.Sprintf(" (+%d more)", total-len(examples))
		}
		suggestions = append(suggestions, ResearchModelNote{
			Model: "diamond", Field: "infrastructure", Status: "suspected",
			Note: note + ". Review their roles in the case.",
		})
	}
	return suggestions, nil
}

func reportsSMSDelivery(report string) bool {
	for raw := range strings.SplitSeq(report, "\n") {
		line := strings.ToLower(strings.TrimSpace(raw))
		for _, marker := range []string{"- ", "* "} {
			line = strings.TrimPrefix(line, marker)
		}
		for _, phrase := range []string{
			"received an sms", "received a phishing sms", "victim received an sms",
			"the victim received an sms", "an sms was received", "recebi um sms",
			"a vitima recebeu um sms", "a vítima recebeu um sms", "foi recebido um sms",
		} {
			if line == phrase || strings.HasPrefix(line, phrase+" ") ||
				strings.HasPrefix(line, phrase+".") || strings.HasPrefix(line, phrase+":") {
				return true
			}
		}
	}
	return false
}
