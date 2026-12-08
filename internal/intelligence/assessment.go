package intelligence

import (
	"database/sql"
	"fmt"
	"strings"
)

func InitAssessment(db *sql.DB) error {
	_, err := db.Exec(`CREATE TABLE IF NOT EXISTS research_assessment_log (
 id INTEGER PRIMARY KEY, research_id INTEGER NOT NULL REFERENCES research(id),
 indicator_id INTEGER NOT NULL REFERENCES indicators(id),
 assessment TEXT NOT NULL CHECK(assessment IN ('UNVERIFIED','SUSPICIOUS','MALICIOUS','BENIGN','INCONCLUSIVE')),
 confidence INTEGER NOT NULL CHECK(confidence BETWEEN 0 AND 100),
 rationale TEXT NOT NULL, created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP);
 CREATE INDEX IF NOT EXISTS idx_assessment_lookup ON research_assessment_log(research_id,indicator_id,id);`)
	return err
}

type AssessmentTarget struct {
	ID      int64
	Display string
}

func AssessmentTargets(db *sql.DB, rid int64) ([]AssessmentTarget, error) {
	rows, err := db.Query(`SELECT i.id,i.type,i.value FROM research_indicators r JOIN indicators i ON i.id=r.indicator_id WHERE r.research_id=? ORDER BY i.id`, rid)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var targets []AssessmentTarget
	for rows.Next() {
		var t AssessmentTarget
		var v ResearchIndicator
		if err = rows.Scan(&t.ID, &v.Type, &v.Value); err != nil {
			return nil, err
		}
		t.Display = v.Type + " " + displayCandidate(v)
		targets = append(targets, t)
	}
	return targets, rows.Err()
}
func RecordAssessment(db *sql.DB, rid, iid int64, status string, confidence int, rationale string) error {
	return RecordAssessmentBatch(db, rid, []int64{iid}, status, confidence, rationale)
}
func RecordAssessmentBatch(db *sql.DB, rid int64, ids []int64, status string, confidence int, rationale string) error {
	status = strings.ToUpper(strings.TrimSpace(status))
	rationale = strings.TrimSpace(rationale)
	switch status {
	case "UNVERIFIED", "SUSPICIOUS", "MALICIOUS", "BENIGN", "INCONCLUSIVE":
	default:
		return fmt.Errorf("invalid assessment")
	}
	if confidence < 0 || confidence > 100 || (status == "UNVERIFIED" && confidence != 0) {
		return fmt.Errorf("invalid confidence; UNVERIFIED requires zero")
	}
	if rationale == "" || len(rationale) > 4096 {
		return fmt.Errorf("rationale must contain 1 to 4096 bytes")
	}
	if len(ids) == 0 {
		return fmt.Errorf("empty selection")
	}
	if status == "MALICIOUS" && (strings.Contains(strings.ToLower(rationale), "involvement remains unverified") || strings.Contains(strings.ToLower(rationale), "involvement in the phishing campaign remains unverified")) {
		return fmt.Errorf("rationale contradicts assessment")
	}
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, iid := range ids {
		res, err := tx.Exec(`INSERT INTO research_assessment_log(research_id,indicator_id,assessment,confidence,rationale) SELECT research_id,indicator_id,?,?,? FROM research_indicators WHERE research_id=? AND indicator_id=?`, status, confidence, rationale, rid, iid)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n != 1 {
			return fmt.Errorf("indicator is not approved for this research")
		}
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	fmt.Println("[+] Assessment recorded.")
	return nil
}
func ListAssessments(db *sql.DB, rid int64, history bool) error {
	q := `SELECT i.type,i.value,COALESCE(a.assessment,'UNVERIFIED'),COALESCE(a.confidence,0),COALESCE(a.rationale,''),COALESCE(a.created_at,''),r.context FROM research_indicators r JOIN indicators i ON i.id=r.indicator_id LEFT JOIN research_assessment_log a ON a.id=(SELECT MAX(b.id) FROM research_assessment_log b WHERE b.research_id=r.research_id AND b.indicator_id=i.id) WHERE r.research_id=? ORDER BY i.id`
	if history {
		q = `SELECT i.type,i.value,a.assessment,a.confidence,a.rationale,a.created_at,CASE WHEN r.indicator_id IS NULL THEN 'Not currently approved' ELSE 'Currently approved' END FROM research_assessment_log a JOIN indicators i ON i.id=a.indicator_id LEFT JOIN research_indicators r ON r.research_id=a.research_id AND r.indicator_id=a.indicator_id WHERE a.research_id=? ORDER BY a.id`
	}
	rows, err := db.Query(q, rid)
	if err != nil {
		return err
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		var v ResearchIndicator
		var status, reason, date, ctx string
		var confidence int
		if err = rows.Scan(&v.Type, &v.Value, &status, &confidence, &reason, &date, &ctx); err != nil {
			return err
		}
		n++
		fmt.Printf("\nType       : %s\nValue      : %s\nAssessment : %s\nConfidence : %d%%\n", v.Type, displayCandidate(v), AssessmentColor(status), confidence)
		if history {
			fmt.Println("Review     :", ctx)
		} else {
			fmt.Println("Review     : APPROVED")
			ctx = strings.TrimPrefix(ctx, "Approved for research; unverified\n")
			fmt.Println("Sources    :", strings.ReplaceAll(ctx, "Research database snapshot", "Investigation report"))
		}
		if date != "" {
			fmt.Println("Date (UTC) :", date)
			fmt.Println("Rationale  :", reason)
		}
	}
	if n == 0 {
		fmt.Println("No records found.")
	}
	return rows.Err()
}
