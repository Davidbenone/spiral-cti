package intelligence

import (
	"crypto/sha256"
	"database/sql"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

func evidencePath(path string) string {
	return filepath.Clean(strings.Trim(strings.TrimSpace(path), `"`))
}

func hashEvidence(path string) (string, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("not a regular file")
	}
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err = io.Copy(h, f); err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", h.Sum(nil)), nil
}
func checkResearch(db *sql.DB, id int64) error {
	var found int64
	return db.QueryRow("SELECT id FROM research WHERE id=?", id).Scan(&found)
}
func AttachEvidence(db *sql.DB, id int64, path string) error {
	if err := checkResearch(db, id); err != nil {
		return err
	}
	path = evidencePath(path)
	kind := strings.TrimPrefix(strings.ToLower(filepath.Ext(path)), ".")
	switch kind {
	case "pcap", "pcapng", "html", "htm", "pdf", "png", "jpg", "jpeg", "txt", "md", "json", "jsonl", "ndjson", "zip",
		"doc", "docx", "docm", "xls", "xlsx", "xlsm", "ppt", "pptx", "pptm", "bin", "exe", "dll":
	default:
		return fmt.Errorf("unsupported evidence format")
	}
	hash, err := hashEvidence(path)
	if err != nil {
		return err
	}
	var existing string
	err = db.QueryRow("SELECT COALESCE(sha256,'') FROM evidence WHERE research_id=? AND reference=? LIMIT 1", id, path).Scan(&existing)
	if err == nil {
		if existing != hash {
			return fmt.Errorf("registered evidence has changed; original hash preserved")
		}
		fmt.Println("[*] Evidence already registered:", path)
		return nil
	}
	if err != sql.ErrNoRows {
		return err
	}
	_, err = db.Exec("INSERT INTO evidence(research_id,type,reference,sha256) VALUES(?,?,?,?)", id, kind, path, hash)
	if err != nil {
		return err
	}
	fmt.Printf("[+] Evidence registered: %s\nSHA-256: %s\n", path, hash)
	return nil
}
func ScanEvidence(db *sql.DB, id int64, folder string) error {
	if err := checkResearch(db, id); err != nil {
		return err
	}
	folder = evidencePath(folder)
	info, err := os.Lstat(folder)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("not a directory")
	}
	failed := 0
	err = filepath.WalkDir(folder, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		if err := AttachEvidence(db, id, path); err != nil {
			failed++
			fmt.Printf("[!] Skipped %s: %v\n", path, err)
		}
		return nil
	})
	if err != nil {
		return err
	}
	if failed > 0 {
		return fmt.Errorf("scan completed with %d skipped or failed files", failed)
	}
	return nil
}
func VerifyEvidence(db *sql.DB, id int64) error {
	if err := checkResearch(db, id); err != nil {
		return err
	}
	rows, err := db.Query("SELECT id,reference,COALESCE(sha256,'') FROM evidence WHERE research_id=? ORDER BY id", id)
	if err != nil {
		return err
	}
	defer rows.Close()
	ok, bad := 0, 0
	for rows.Next() {
		var eid int64
		var path, expected string
		if err := rows.Scan(&eid, &path, &expected); err != nil {
			return err
		}
		actual, err := hashEvidence(path)
		switch {
		case err != nil:
			bad++
			fmt.Printf("[!] UNREADABLE %d %s: %v\n", eid, path, err)
		case expected == "" || !strings.EqualFold(actual, expected):
			bad++
			fmt.Printf("[!] MISMATCH %d %s\n", eid, path)
		default:
			ok++
			fmt.Printf("[+] VERIFIED %d %s\n", eid, path)
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	fmt.Printf("Verified: %d | Failed: %d\n", ok, bad)
	if bad > 0 {
		return fmt.Errorf("integrity verification failed")
	}
	return nil
}
func RelocateResearch(db *sql.DB, id int64, path string) error {
	path = evidencePath(path)
	hash, err := hashEvidence(path)
	if err != nil {
		return err
	}
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var old, expected string
	if err = tx.QueryRow("SELECT original_path,sha256 FROM research_metadata WHERE research_id=?", id).Scan(&old, &expected); err != nil {
		return err
	}
	if !strings.EqualFold(hash, expected) {
		return fmt.Errorf("new file does not match original SHA-256")
	}
	for _, q := range []struct {
		sql  string
		args []any
	}{{"UPDATE research_metadata SET original_path=? WHERE research_id=?", []any{path, id}}, {"UPDATE research SET source=? WHERE id=?", []any{path, id}}, {"UPDATE evidence SET reference=? WHERE research_id=? AND type='document' AND reference=? AND sha256=?", []any{path, id, old, expected}}} {
		if _, err = tx.Exec(q.sql, q.args...); err != nil {
			return err
		}
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	fmt.Println("[+] Research relocated:", path)
	return nil
}
