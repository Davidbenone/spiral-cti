package intelligence

import (
	"crypto/sha256"
	"database/sql"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"
)

// UpdateResearch preserves the previous database snapshot before replacing the current report.
func UpdateResearch(db *sql.DB, id int64, path string) error {
	path = evidencePath(path)
	ext := strings.ToLower(filepath.Ext(path))
	if ext != ".txt" && ext != ".md" {
		return fmt.Errorf("supported research formats: TXT and Markdown")
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("not a regular file")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxResearchSize+1))
	if err != nil {
		return err
	}
	if len(data) > maxResearchSize || !utf8.Valid(data) || strings.TrimSpace(string(data)) == "" {
		return fmt.Errorf("invalid research document: expected nonempty UTF-8 text up to 10 MB")
	}
	hash := fmt.Sprintf("%x", sha256.Sum256(data))
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var oldPath, oldHash, oldContent, classification string
	err = tx.QueryRow(`SELECT m.original_path,m.sha256,COALESCE(r.content,''),m.classification FROM research r JOIN research_metadata m ON r.id=m.research_id WHERE r.id=?`, id).Scan(&oldPath, &oldHash, &oldContent, &classification)
	if err != nil {
		return err
	}
	var other int64
	err = tx.QueryRow(`SELECT research_id FROM research_metadata WHERE sha256=? AND research_id<>? LIMIT 1`, hash, id).Scan(&other)
	if err == nil {
		return fmt.Errorf("document already belongs to research ID %d", other)
	}
	if err != sql.ErrNoRows {
		return err
	}
	if oldPath == path && oldHash == hash && oldContent == string(data) {
		fmt.Println("[*] Research unchanged")
		return nil
	}
	_, err = tx.Exec(`CREATE TABLE IF NOT EXISTS research_revisions (id INTEGER PRIMARY KEY, research_id INTEGER NOT NULL REFERENCES research(id), content TEXT NOT NULL, original_path TEXT NOT NULL, sha256 TEXT NOT NULL, classification TEXT NOT NULL, archived_at DATETIME DEFAULT CURRENT_TIMESTAMP)`)
	if err != nil {
		return err
	}
	_, err = tx.Exec(`INSERT INTO research_revisions(research_id,content,original_path,sha256,classification) VALUES(?,?,?,?,?)`, id, oldContent, oldPath, oldHash, classification)
	if err != nil {
		return err
	}
	result, err := tx.Exec(`UPDATE evidence SET reference=?,sha256=? WHERE research_id=? AND type='document' AND reference=? AND sha256=?`, path, hash, id, oldPath, oldHash)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return fmt.Errorf("expected exactly one primary document evidence, found %d; no changes saved", n)
	}
	_, err = tx.Exec(`UPDATE research SET content=?,source=? WHERE id=?`, string(data), path, id)
	if err != nil {
		return err
	}
	_, err = tx.Exec(`UPDATE research_metadata SET original_path=?,sha256=? WHERE research_id=?`, path, hash, id)
	if err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	fmt.Printf("[+] Research updated\nResearch ID: %d\nPrevious SHA-256: %s\nCurrent SHA-256: %s\nPrevious database revision preserved.\n", id, oldHash, hash)
	return nil
}
