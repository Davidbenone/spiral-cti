package intelligence

import (
	"database/sql"
	"fmt"
	"os"
)

func MissingEvidence(db *sql.DB, id int64) error {
	if e := checkResearch(db, id); e != nil {
		return e
	}
	rows, e := db.Query("SELECT id,reference FROM evidence WHERE research_id=? ORDER BY id", id)
	if e != nil {
		return e
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		var eid int64
		var path string
		if e = rows.Scan(&eid, &path); e != nil {
			return e
		}
		if _, e = os.Lstat(path); e != nil {
			n++
			fmt.Printf("[!] %d %s: %v\n", eid, path, e)
		}
	}
	fmt.Printf("Unavailable evidence: %d\n", n)
	return rows.Err()
}
func DetachEvidence(db *sql.DB, id, eid int64, confirm bool) error {
	tx, e := db.Begin()
	if e != nil {
		return e
	}
	defer tx.Rollback()
	var kind, path, hash string
	if e = tx.QueryRow("SELECT type,reference,COALESCE(sha256,'') FROM evidence WHERE research_id=? AND id=?", id, eid).Scan(&kind, &path, &hash); e != nil {
		return e
	}
	if kind == "document" {
		return fmt.Errorf("primary document cannot be detached")
	}
	if !confirm {
		fmt.Printf("Evidence %d: %s\nRepeat with --confirm to detach (file preserved).\n", eid, path)
		return nil
	}
	if _, e = tx.Exec(`CREATE TABLE IF NOT EXISTS evidence_detach_log (id INTEGER PRIMARY KEY, research_id INTEGER NOT NULL, evidence_id INTEGER NOT NULL, type TEXT NOT NULL, reference TEXT NOT NULL, sha256 TEXT, detached_at DATETIME DEFAULT CURRENT_TIMESTAMP)`); e != nil {
		return e
	}
	if _, e = tx.Exec("INSERT INTO evidence_detach_log(research_id,evidence_id,type,reference,sha256) VALUES(?,?,?,?,?)", id, eid, kind, path, hash); e != nil {
		return e
	}
	if _, e = tx.Exec("DELETE FROM evidence WHERE research_id=? AND id=?", id, eid); e != nil {
		return e
	}
	if e = tx.Commit(); e != nil {
		return e
	}
	fmt.Println("[+] Evidence detached; file preserved.")
	return nil
}
