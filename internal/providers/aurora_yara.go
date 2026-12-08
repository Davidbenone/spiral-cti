package providers

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
)

var yaraInclude = regexp.MustCompile(`(?s)\binclude(?:[[:space:]]|/\*.*?\*/|//[^\n]*\n)*"`)

func scanYaraEvidence(ctx context.Context, view socView, label, name string, rule, evidence []byte) error {
	if yaraInclude.Match(rule) {
		return fmt.Errorf("use a self-contained YARA source file without include directives")
	}
	engine, err := yaraEnginePath()
	if err != nil {
		return err
	}
	dir, err := os.MkdirTemp("", "spiral-yara-")
	if err != nil {
		dir, err = os.MkdirTemp(".", "spiral-yara-")
		if err != nil {
			return fmt.Errorf("create a local YARA scan workspace: %w", err)
		}
	}
	dir, err = filepath.Abs(dir)
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	if err := os.WriteFile(filepath.Join(dir, "rule.yar"), rule, 0600); err != nil {
		return err
	}
	parts, err := writeYaraTargets(dir, name, evidence)
	if err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, engine, "scan", "--output-format=json", "--threads", "1",
		"--timeout", "25", "--disable-console-logs", "--include-dir", ".", "rule.yar", "targets")
	cmd.Dir = dir
	stdout := auroraCommandOutput{limit: 1 << 20}
	stderr := auroraCommandOutput{limit: 16 << 10}
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return fmt.Errorf("YARA scan exceeded its time limit: %w", ctx.Err())
		}
		if details := globeNewsTitle(stderr.buffer.String()); details != "" {
			return fmt.Errorf("YARA scan failed: %s", details)
		}
		return fmt.Errorf("YARA scan failed: %w", err)
	}
	type match struct{ Rule, File string }
	var result struct{ Matches []match }
	if err := json.Unmarshal(stdout.buffer.Bytes(), &result); err != nil {
		return fmt.Errorf("invalid output from the bundled YARA engine: %w", err)
	}
	for i := range result.Matches {
		match := &result.Matches[i]
		label, ok := parts[filepath.Base(match.File)]
		if !ok || match.Rule == "" {
			return fmt.Errorf("unexpected match from the bundled YARA engine")
		}
		match.File = label
	}
	slices.SortFunc(result.Matches, func(a, b match) int {
		if cmp := strings.Compare(a.File, b.File); cmp != 0 {
			return cmp
		}
		return strings.Compare(a.Rule, b.Rule)
	})
	view.heading("AURORA YARA", label)
	view.text("", fmt.Sprintf("Targets scanned: %d · Rule matches: %d", len(parts), len(result.Matches)))
	for _, match := range result.Matches[:min(25, len(result.Matches))] {
		view.text("  ", globeNewsTitle(match.Rule)+" · "+globeNewsTitle(match.File))
	}
	if len(result.Matches) > 25 {
		view.text("", "Showing the first 25 matches.")
	}
	return nil
}

func yaraEnginePath() (string, error) {
	if runtime.GOARCH != "amd64" || (runtime.GOOS != "linux" && runtime.GOOS != "windows") {
		return "", fmt.Errorf("a bundled YARA engine is available for Linux and Windows x64")
	}
	executable, err := os.Executable()
	if err != nil {
		return "", err
	}
	name := "yr"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	path := filepath.Join(filepath.Dir(executable), "engines", name)
	if info, err := os.Stat(path); err != nil || !info.Mode().IsRegular() {
		return "", fmt.Errorf("bundled YARA engine missing: keep the engines folder beside the SPIRAL executable")
	}
	return path, nil
}

func writeYaraTargets(dir, name string, evidence []byte) (map[string]string, error) {
	targets := filepath.Join(dir, "targets")
	if err := os.Mkdir(targets, 0700); err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(targets, "original.bin"), evidence, 0600); err != nil {
		return nil, err
	}
	parts := map[string]string{"original.bin": name}
	switch strings.ToLower(filepath.Ext(name)) {
	case ".docx", ".docm", ".xlsx", ".xlsm", ".pptx", ".pptm":
	default:
		return parts, nil
	}
	pkg, err := zip.NewReader(bytes.NewReader(evidence), int64(len(evidence)))
	if err != nil {
		return nil, fmt.Errorf("cannot read Office Open XML package: %w", err)
	}
	if len(pkg.File) > 256 {
		return nil, fmt.Errorf("Office package exceeds 256 parts")
	}
	budget := int64(auroraEvidenceLimit)
	for i, entry := range pkg.File {
		if entry.FileInfo().IsDir() {
			continue
		}
		if entry.UncompressedSize64 > uint64(budget) {
			return nil, fmt.Errorf("Office package exceeds 32 MiB of decompressed content")
		}
		f, err := entry.Open()
		if err != nil {
			return nil, err
		}
		data, err := io.ReadAll(io.LimitReader(f, budget+1))
		f.Close()
		if err != nil {
			return nil, err
		}
		budget -= int64(len(data))
		if budget < 0 {
			return nil, fmt.Errorf("Office package exceeds 32 MiB of decompressed content")
		}
		file := fmt.Sprintf("part-%03d.bin", i+1)
		if err := os.WriteFile(filepath.Join(targets, file), data, 0600); err != nil {
			return nil, err
		}
		parts[file] = name + " / " + entry.Name
	}
	return parts, nil
}

type auroraCommandOutput struct {
	buffer bytes.Buffer
	limit  int
}

func (out *auroraCommandOutput) Write(p []byte) (int, error) {
	if len(p) > out.limit-out.buffer.Len() {
		return 0, fmt.Errorf("YARA output exceeds the configured limit")
	}
	return out.buffer.Write(p)
}
