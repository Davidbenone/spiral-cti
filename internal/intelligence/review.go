package intelligence

import (
	"crypto/sha256"
	"database/sql"
	"fmt"
	"strings"
)

type reviewCandidate struct {
	ResearchIndicator
	Sources string
}

func contextual(v ResearchIndicator) bool {
	c := candidateContext(v)
	return c == "local/private address" || strings.HasPrefix(c, "known service context")
}
func candidateKey(v ResearchIndicator) string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(v.Type+":"+v.Value)))
}
func ExtractResearchEvidence(db *sql.DB, id, eid int64) error {
	return ExtractMode(db, id, eid, "", false)
}
func ExtractMode(db *sql.DB, id, eid int64, mode string, review bool) error {
	cs, skipped, err := collectResearch(db, id, eid)
	if err != nil {
		return err
	}
	states, err := candidateStates(db, id)
	if err != nil {
		return err
	}
	n, hidden := 0, 0
	fmt.Println("EXTRACTED INTELLIGENCE CANDIDATES")
	for _, c := range cs {
		ctx := contextual(c.ResearchIndicator)
		if (mode == "" && ctx) || (mode == "--context" && !ctx) {
			hidden++
			continue
		}
		n++
		fmt.Printf("%d. %-20s %s [%s]\n", n, c.Type, displayCandidate(c.ResearchIndicator), stateLabel(states[candidateKey(c.ResearchIndicator)]))
		if ctx {
			fmt.Println("  Context: contextual reference")
		}
		fmt.Println("  Sources:", strings.ReplaceAll(c.Sources, "\n", "; "))
		if review {
			fmt.Println("  Candidate key:", candidateKey(c.ResearchIndicator))
		}
	}
	fmt.Println("Unique candidates:", n)
	fmt.Println("Filtered references:", hidden)
	fmt.Println("Skipped text evidence:", skipped)
	fmt.Println("Database changes: None\nPending candidates require manual review.")
	return nil
}
func InitReview(db *sql.DB) error {
	_, err := db.Exec(`CREATE TABLE IF NOT EXISTS research_review_log (id INTEGER PRIMARY KEY, research_id INTEGER NOT NULL REFERENCES research(id), type TEXT NOT NULL, value TEXT NOT NULL, sources TEXT NOT NULL, decision TEXT NOT NULL, created_at DATETIME DEFAULT CURRENT_TIMESTAMP)`)
	return err
}
func DecideCandidate(db *sql.DB, id int64, key, decision string) error {
	if decision != "approve" && decision != "reject" {
		return fmt.Errorf("invalid decision")
	}
	cs, skipped, err := collectResearch(db, id, 0)
	if err != nil {
		return err
	}
	if skipped != 0 {
		return fmt.Errorf("text evidence skipped; resolve integrity issues before review")
	}
	var chosen *reviewCandidate
	for i := range cs {
		if candidateKey(cs[i].ResearchIndicator) == key {
			chosen = &cs[i]
			break
		}
	}
	if chosen == nil {
		return fmt.Errorf("candidate not found; run research review again")
	}
	c := chosen
	return applyDecisions(db, id, []reviewCandidate{*c}, decision)
}
func applyDecisions(db *sql.DB, id int64, cs []reviewCandidate, decision string) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, c := range cs {
		if _, err = tx.Exec(`INSERT INTO research_review_log(research_id,type,value,sources,decision) VALUES(?,?,?,?,?)`, id, c.Type, c.Value, c.Sources, decision); err != nil {
			return err
		}
		if decision == "approve" {
			if _, err = tx.Exec(`INSERT INTO indicators(type,value,source,confidence) VALUES(?,?,?,0) ON CONFLICT(type,value) DO NOTHING`, c.Type, c.Value, fmt.Sprintf("Research %d", id)); err != nil {
				return err
			}
			if _, err = tx.Exec(`INSERT INTO research_indicators(research_id,indicator_id,context) SELECT ?,id,? FROM indicators WHERE type=? AND value=? ON CONFLICT(research_id,indicator_id) DO UPDATE SET context=excluded.context`, id, "Approved for research; unverified\n"+c.Sources, c.Type, c.Value); err != nil {
				return err
			}
		} else {
			if _, err = tx.Exec(`DELETE FROM research_indicators WHERE research_id=? AND indicator_id IN (SELECT id FROM indicators WHERE type=? AND value=?)`, id, c.Type, c.Value); err != nil {
				return err
			}
		}
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	fmt.Printf("[+] %d decision(s) recorded.\n", len(cs))
	return nil
}

func ListReviewed(db *sql.DB, id int64) error {
	rows, err := db.Query(`SELECT i.type,i.value,r.context FROM research_indicators r JOIN indicators i ON i.id=r.indicator_id WHERE r.research_id=? ORDER BY i.id`, id)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var v ResearchIndicator
		var ctx string
		if err = rows.Scan(&v.Type, &v.Value, &ctx); err != nil {
			return err
		}
		fmt.Println(v.Type, displayCandidate(v), ctx)
	}
	return rows.Err()
}
