package providers

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const auroraEvidenceLimit = 32 << 20
const auroraRuleLimit = 1 << 20

func scanAuroraEvidence(db *sql.DB, view socView, mode string, args []string) error {
	if len(args) < 3 {
		return fmt.Errorf("use aurora %s INVESTIGATION-ID EVIDENCE-ID RULE-FILE. Find evidence with research evidence INVESTIGATION-ID", mode)
	}
	id, err := strconv.ParseInt(args[0], 10, 64)
	evidenceID, evidenceErr := strconv.ParseInt(args[1], 10, 64)
	if err != nil || evidenceErr != nil || id <= 0 || evidenceID <= 0 {
		return fmt.Errorf("investigation and evidence IDs must be positive numbers")
	}
	rulePath := strings.Trim(strings.Join(args[2:], " "), `"`)
	ruleExt := strings.ToLower(filepath.Ext(rulePath))
	if mode == "sigma" && ruleExt != ".yml" && ruleExt != ".yaml" {
		return fmt.Errorf("Sigma requires a .yml or .yaml rule")
	}
	if mode == "yara" && ruleExt != ".yar" && ruleExt != ".yara" {
		return fmt.Errorf("YARA requires a .yar or .yara source rule")
	}

	var path, expected string
	err = db.QueryRow(`SELECT reference, COALESCE(sha256, '') FROM evidence WHERE research_id=? AND id=?`, id, evidenceID).Scan(&path, &expected)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("evidence %d is not registered in investigation %d", evidenceID, id)
	}
	if err != nil {
		return err
	}
	rule, err := readAuroraFile(rulePath, auroraRuleLimit)
	if err != nil {
		return fmt.Errorf("read rule: %w", err)
	}
	evidence, err := readAuroraFile(path, auroraEvidenceLimit)
	if err != nil {
		return fmt.Errorf("read evidence %d: %w", evidenceID, err)
	}
	if !strings.EqualFold(expected, fmt.Sprintf("%x", sha256.Sum256(evidence))) {
		return fmt.Errorf("evidence %d has a missing or mismatched SHA-256; verify it with research verify %d", evidenceID, id)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	label := fmt.Sprintf("Investigation #%d · Evidence #%d · %s", id, evidenceID, globeNewsTitle(filepath.Base(path)))
	if mode == "sigma" {
		return scanSigmaEvidence(ctx, view, label, filepath.Ext(path), rule, evidence)
	}
	return scanYaraEvidence(ctx, view, label, filepath.Base(path), rule, evidence)
}

func readAuroraFile(path string, limit int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("expected a regular file")
	}
	if info.Size() > limit {
		return nil, fmt.Errorf("file exceeds %d MiB", limit>>20)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("file exceeds %d MiB", limit>>20)
	}
	return data, nil
}
