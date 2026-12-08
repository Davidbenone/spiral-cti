package intelligence

import (
	"database/sql"
	"fmt"
	"os"
)

type candidateState struct {
	review, status string
	confidence     int
}

func candidateStates(db *sql.DB, rid int64) (map[string]candidateState, error) {
	m := map[string]candidateState{}
	rows, e := db.Query(`SELECT type,value,decision FROM research_review_log WHERE research_id=? ORDER BY id`, rid)
	if e != nil {
		return nil, e
	}
	for rows.Next() {
		var v ResearchIndicator
		var d string
		if e = rows.Scan(&v.Type, &v.Value, &d); e != nil {
			rows.Close()
			return nil, e
		}
		if d == "reject" {
			m[candidateKey(v)] = candidateState{"REJECTED", "UNVERIFIED", 0}
		} else {
			delete(m, candidateKey(v))
		}
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return nil, e
	}
	rows, e = db.Query(`SELECT i.type,i.value,COALESCE(a.assessment,'UNVERIFIED'),COALESCE(a.confidence,0) FROM research_indicators r JOIN indicators i ON i.id=r.indicator_id LEFT JOIN research_assessment_log a ON a.id=(SELECT MAX(b.id) FROM research_assessment_log b WHERE b.research_id=r.research_id AND b.indicator_id=i.id) WHERE r.research_id=?`, rid)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	for rows.Next() {
		var v ResearchIndicator
		s := candidateState{review: "APPROVED"}
		if e = rows.Scan(&v.Type, &v.Value, &s.status, &s.confidence); e != nil {
			return nil, e
		}
		m[candidateKey(v)] = s
	}
	return m, rows.Err()
}

// AssessmentColor formats assessment labels without changing stored values.
func AssessmentColor(status string) string {
	if _, disabled := os.LookupEnv("NO_COLOR"); disabled {
		return status
	}
	color := "\033[90m"
	switch status {
	case "MALICIOUS":
		color = "\033[91m"
	case "SUSPICIOUS":
		color = "\033[93m"
	case "BENIGN":
		color = "\033[92m"
	case "INCONCLUSIVE", "UNVERIFIED":
	default:
		return status
	}
	return color + status + "\033[0m"
}

func stateLabel(s candidateState) string {
	if s.review == "" {
		return "PENDING | " + AssessmentColor("UNVERIFIED")
	}
	return fmt.Sprintf("%s | %s | %d%%", s.review, AssessmentColor(s.status), s.confidence)
}

type SelectionCandidate struct{ Key, Display string }

func PendingCandidates(db *sql.DB, rid int64) ([]SelectionCandidate, error) {
	cs, sk, e := collectResearch(db, rid, 0)
	if e != nil {
		return nil, e
	}
	if sk != 0 {
		return nil, fmt.Errorf("resolve skipped evidence before review")
	}
	states, e := candidateStates(db, rid)
	if e != nil {
		return nil, e
	}
	var out []SelectionCandidate
	for _, c := range cs {
		k := candidateKey(c.ResearchIndicator)
		if !contextual(c.ResearchIndicator) && states[k].review == "" {
			out = append(out, SelectionCandidate{k, c.Type + " " + displayCandidate(c.ResearchIndicator)})
		}
	}
	return out, nil
}
func ApproveSelection(db *sql.DB, rid int64, keys []string) error {
	cs, sk, e := collectResearch(db, rid, 0)
	if e != nil {
		return e
	}
	if sk != 0 {
		return fmt.Errorf("resolve skipped evidence before review")
	}
	states, e := candidateStates(db, rid)
	if e != nil {
		return e
	}
	m := map[string]reviewCandidate{}
	for _, c := range cs {
		m[candidateKey(c.ResearchIndicator)] = c
	}
	var chosen []reviewCandidate
	seen := map[string]bool{}
	for _, k := range keys {
		c, ok := m[k]
		if !ok || contextual(c.ResearchIndicator) || states[k].review != "" || seen[k] {
			return fmt.Errorf("selection changed or invalid; review again")
		}
		seen[k] = true
		chosen = append(chosen, c)
	}
	if len(chosen) == 0 {
		return fmt.Errorf("empty selection")
	}
	return applyDecisions(db, rid, chosen, "approve")
}
func Overview(db *sql.DB, rid int64) error {
	if rid != 0 {
		var title string
		if e := db.QueryRow("SELECT title FROM research WHERE id=?", rid).Scan(&title); e != nil {
			return e
		}
		fmt.Println("RESEARCH OVERVIEW:", title)
	} else {
		var n int
		if e := db.QueryRow("SELECT COUNT(*) FROM research").Scan(&n); e != nil {
			return e
		}
		fmt.Println("INTELLIGENCE OVERVIEW\nInvestigations:", n)
	}
	rows, e := db.Query(`SELECT COALESCE(a.assessment,'UNVERIFIED'),COUNT(*) FROM research_indicators r LEFT JOIN research_assessment_log a ON a.id=(SELECT MAX(b.id) FROM research_assessment_log b WHERE b.research_id=r.research_id AND b.indicator_id=r.indicator_id) WHERE (?=0 OR r.research_id=?) GROUP BY COALESCE(a.assessment,'UNVERIFIED')`, rid, rid)
	if e != nil {
		return e
	}
	defer rows.Close()
	counts := map[string]int{}
	total := 0
	for rows.Next() {
		var s string
		var n int
		if e = rows.Scan(&s, &n); e != nil {
			return e
		}
		counts[s] = n
		total += n
	}
	if e = rows.Err(); e != nil {
		return e
	}
	fmt.Println("Approved research-indicator links:", total)
	fmt.Println("Evaluated:", total-counts["UNVERIFIED"])
	for _, s := range []string{"MALICIOUS", "SUSPICIOUS", "BENIGN", "INCONCLUSIVE", "UNVERIFIED"} {
		fmt.Printf("%s%*s %d\n", AssessmentColor(s), 14-len(s), "", counts[s])
	}
	return nil
}
