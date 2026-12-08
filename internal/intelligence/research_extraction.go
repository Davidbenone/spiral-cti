package intelligence

import (
	"crypto/sha256"
	"database/sql"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf8"
)

var telegramSecret = regexp.MustCompile(`(?i)(?:bot)?[0-9]{5,}:[A-Za-z0-9_-]{8,}`)
var telegramID = regexp.MustCompile(`(?im)\b(bot[ _-]*id|chat[ _-]*id)\s*(?:\|\s*|[:=]\s*)["']?(-?[0-9]{5,20})\b`)
var telegramUser = regexp.MustCompile(`(?im)(?:reported username|telegram username|username)\s*(?:\|\s*|[:=]\s*)["']?@?([A-Za-z][A-Za-z0-9_]{4,31})\b`)
var telegramProfile = regexp.MustCompile(`(?i)https?://(?:t\.me|telegram\.me)/([a-z][a-z0-9_]{4,31})\b`)
var sensitiveLine = regexp.MustCompile(`(?i)(token|password|secret|api[_ -]?key|authorization|curl\s|bearer)`)

func safeCandidates(content string) []ResearchIndicator {
	content = telegramSecret.ReplaceAllString(content, "[REDACTED]")
	var lines []string
	for _, line := range strings.Split(content, "\n") {
		if !sensitiveLine.MatchString(line) {
			lines = append(lines, line)
		}
	}
	content = NormalizeDefanged(strings.Join(lines, "\n"))
	out := []ResearchIndicator{}
	for _, v := range ExtractIndicators(content) {
		// Suppress obvious filenames and numeric suffixes, not all benign infrastructure.
		if v.Type == "domain" {
			if !validPublicDomain(v.Value) {
				continue
			}
			ext := strings.ToLower(filepath.Ext(v.Value))
			switch ext {
			case ".md", ".txt", ".jpg", ".png", ".svg", ".pcap", ".pcapng", ".json":
				continue
			}
			if regexp.MustCompile(`^\.[0-9]+$`).MatchString(ext) {
				continue
			}
		}
		if v.Type == "url" { // Do not expose query strings, fragments or user credentials.
			if strings.Contains(v.Value, "@") {
				continue
			}
			u, err := url.Parse(v.Value)
			if err != nil || u.User != nil || !validHost(u.Hostname()) {
				continue
			}
			u.RawQuery = ""
			u.ForceQuery = false
			u.Fragment = ""
			u.RawFragment = ""
			if u.Path == "" {
				u.Path = "/"
			}
			v.Value = u.String()
		}
		out = append(out, v)
	}
	for _, m := range telegramID.FindAllStringSubmatch(content, -1) {
		kind := "telegram_bot_id"
		if strings.HasPrefix(strings.ToLower(m[1]), "chat") {
			kind = "telegram_chat_id"
		}
		out = append(out, ResearchIndicator{Type: kind, Value: m[2]})
	}
	for _, re := range []*regexp.Regexp{telegramUser, telegramProfile} {
		for _, m := range re.FindAllStringSubmatch(content, -1) {
			out = append(out, ResearchIndicator{Type: "telegram_username", Value: "@" + strings.ToLower(m[1])})
		}
	}
	return out
}

func ExtractResearch(db *sql.DB, id int64) error { return ExtractResearchEvidence(db, id, 0) }

func collectResearch(db *sql.DB, id, evidenceID int64) ([]reviewCandidate, int, error) {
	var content string
	if err := db.QueryRow("SELECT content FROM research WHERE id = ?", id).Scan(&content); err != nil {
		return nil, 0, err
	}
	type evidence struct {
		id         int64
		path, hash string
	}
	rows, err := db.Query(`SELECT id,reference,COALESCE(sha256,'') FROM evidence WHERE research_id=? ORDER BY id`, id)
	if err != nil {
		return nil, 0, err
	}
	var files []evidence
	for rows.Next() {
		var e evidence
		if err := rows.Scan(&e.id, &e.path, &e.hash); err != nil {
			rows.Close()
			return nil, 0, err
		}
		files = append(files, e)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return nil, 0, err
	}
	seen := map[string]int{}
	var candidates []reviewCandidate
	found := false
	skipped := 0
	emit := func(source, body string) {
		for _, v := range safeCandidates(body) {
			key := v.Type + ":" + v.Value
			if i, ok := seen[key]; ok {
				if !strings.Contains("\n"+candidates[i].Sources+"\n", "\n"+source+"\n") {
					candidates[i].Sources += "\n" + source
				}
				continue
			}
			seen[key] = len(candidates)
			candidates = append(candidates, reviewCandidate{v, source})
		}
	}
	if evidenceID == 0 {
		emit("Investigation report", content)
	}
	for _, e := range files {
		if evidenceID != 0 && e.id != evidenceID {
			continue
		}
		found = true
		ext := strings.ToLower(filepath.Ext(e.path))
		if ext != ".md" && ext != ".txt" {
			if evidenceID != 0 {
				return nil, 0, fmt.Errorf("selected evidence is not TXT or MD")
			}
			continue
		}
		f, err := os.Open(e.path)
		if err != nil {
			fmt.Printf("[!] Evidence %d skipped: unavailable\n", e.id)
			skipped++
			continue
		}
		info, err := f.Stat()
		if err != nil || !info.Mode().IsRegular() {
			f.Close()
			skipped++
			continue
		}
		b, err := io.ReadAll(io.LimitReader(f, maxResearchSize+1))
		f.Close()
		if err != nil || len(b) > maxResearchSize || !utf8.Valid(b) || !strings.EqualFold(fmt.Sprintf("%x", sha256.Sum256(b)), e.hash) {
			fmt.Printf("[!] Evidence %d skipped: invalid text, size or hash mismatch\n", e.id)
			skipped++
			continue
		}
		emit(fmt.Sprintf("Evidence %d (%s)", e.id, filepath.Base(e.path)), string(b))
	}
	if evidenceID != 0 && !found {
		return nil, 0, fmt.Errorf("evidence not found in research")
	}
	return candidates, skipped, nil
}
