package providers

import (
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
	"spiral/internal/intelligence"
)

// AuroraRuleDraft holds the rule shown in the current terminal session.
type AuroraRuleDraft struct {
	Source      string
	format      string
	defaultName string
}

func GenerateAuroraRule(db *sql.DB, args []string) (*AuroraRuleDraft, error) {
	const usage = "usage: aurora generate sigma ID [dns/phone/ip] or aurora generate yara ID"
	if len(args) < 2 || len(args) > 3 || (args[0] != "sigma" && args[0] != "yara") {
		return nil, errors.New(usage)
	}
	mode := ""
	if len(args) == 3 {
		mode = args[2]
		if args[0] != "sigma" || (mode != "dns" && mode != "phone" && mode != "ip") {
			return nil, errors.New(usage)
		}
	}
	id, err := strconv.ParseInt(args[1], 10, 64)
	if err != nil || id < 1 {
		return nil, fmt.Errorf("use the investigation ID from research list")
	}

	indicators, err := auroraRuleIndicators(db, id)
	if err != nil {
		return nil, err
	}
	draft := &AuroraRuleDraft{format: args[0]}
	switch draft.format {
	case "sigma":
		if mode == "" {
			switch {
			case len(indicators.domains) > 0:
				mode = "dns"
			case len(indicators.phones) > 0:
				mode = "phone"
			default:
				if len(indicators.ips) > 0 {
					return nil, fmt.Errorf("use aurora generate sigma %d ip for approved destination IPs", id)
				}
				return nil, fmt.Errorf("research %d has no approved DNS domains or phone numbers. Use research review %d to review candidates", id, id)
			}
		}
		switch mode {
		case "ip":
			if len(indicators.ips) == 0 {
				return nil, fmt.Errorf("research %d has no approved IP addresses. Use research review %d to review candidates", id, id)
			}
			draft.Source, err = sigmaIndicatorRule(id, "Network connections", "network_connection", "DestinationIp", indicators.ips)
		case "phone":
			if len(indicators.phones) == 0 {
				return nil, fmt.Errorf("research %d has no approved phone numbers for the Sigma phone rule", id)
			}
			draft.Source, err = sigmaIndicatorRule(id, "Call records", "telephony", "DestinationNumber", indicators.phones)
		default:
			if len(indicators.domains) == 0 {
				return nil, fmt.Errorf("research %d has no approved DNS domains for the Sigma DNS rule", id)
			}
			draft.Source, err = sigmaIndicatorRule(id, "DNS queries", "dns_query", "QueryName", indicators.domains)
		}
		if err != nil {
			return nil, err
		}
		draft.defaultName = fmt.Sprintf("research-%d-sigma-%s.yml", id, mode)
	case "yara":
		if len(indicators.domains)+len(indicators.urls)+len(indicators.phones) == 0 {
			return nil, fmt.Errorf("research %d has no approved domains, URLs, or phone numbers. Use research review %d to review candidates", id, id)
		}
		draft.Source = yaraIndicatorRule(id, indicators)
		draft.defaultName = fmt.Sprintf("research-%d-yara.yar", id)
	}
	if len(draft.Source) > auroraRuleLimit {
		return nil, fmt.Errorf("the generated rule exceeds the 1 MiB Aurora rule limit")
	}
	return draft, nil
}

type auroraIndicators struct {
	domains, urls, phones, ips []string
}

func auroraRuleIndicators(db *sql.DB, id int64) (auroraIndicators, error) {
	var indicators auroraIndicators
	var found int64
	if err := db.QueryRow(`SELECT id FROM research WHERE id=?`, id).Scan(&found); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			err = fmt.Errorf("research %d was not found", id)
		}
		return indicators, err
	}
	// Legacy research links can include candidates from before manual review.
	// Only the latest explicit approval for each indicator is eligible.
	rows, err := db.Query(`WITH decisions AS (
		SELECT type, value, decision,
			ROW_NUMBER() OVER (PARTITION BY type, value ORDER BY id DESC) AS priority
		FROM research_review_log WHERE research_id=? AND type IN ('domain','url','phone','ipv4','ipv6')
	)
	SELECT type, value FROM decisions WHERE priority=1 AND decision='approve' ORDER BY type, value`, id)
	if err != nil {
		return indicators, err
	}
	defer rows.Close()
	for rows.Next() {
		var kind, value string
		if err := rows.Scan(&kind, &value); err != nil {
			return indicators, err
		}
		if redactKnown(value) != value {
			continue
		}
		switch kind {
		case "ipv4", "ipv6":
			if address, err := netip.ParseAddr(value); err == nil && address.Zone() == "" {
				indicators.ips = append(indicators.ips, address.Unmap().String())
			}
			continue
		case "phone":
			if phone, err := intelligence.NormalizePhone(value); err == nil {
				indicators.phones = append(indicators.phones, phone)
			}
			continue
		case "domain":
			if domain := auroraDNSName(value); domain != "" && redactTextRC2(domain) == domain {
				indicators.domains = append(indicators.domains, domain)
			}
			continue
		}
		u, err := url.Parse(value)
		if err != nil || u.User != nil || (u.Scheme != "http" && u.Scheme != "https") || auroraDNSName(u.Hostname()) == "" {
			continue
		}
		u.RawQuery, u.ForceQuery, u.Fragment, u.RawFragment = "", false, "", ""
		if u.Path == "" {
			u.Path = "/"
		}
		safeURL := u.String()
		components := u.Host + u.EscapedPath()
		if len(safeURL) <= 4096 && redactTextRC2(components) == components {
			indicators.urls = append(indicators.urls, safeURL)
		}
	}
	if err := rows.Err(); err != nil {
		return indicators, err
	}
	for _, list := range []*[]string{&indicators.domains, &indicators.urls, &indicators.phones, &indicators.ips} {
		slices.Sort(*list)
		*list = slices.Compact(*list)
	}
	return indicators, nil
}

func auroraDNSName(value string) string {
	value = strings.ToLower(strings.TrimSuffix(value, "."))
	if len(value) > 253 || !strings.Contains(value, ".") {
		return ""
	}
	for _, label := range strings.Split(value, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return ""
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return ""
			}
		}
	}
	// A numeric last label is an address, not a DNS domain indicator.
	last := value[strings.LastIndexByte(value, '.')+1:]
	if strings.Trim(last, "0123456789") == "" {
		return ""
	}
	return value
}

func sigmaIndicatorRule(id int64, sourceName, category, field string, values []string) (string, error) {
	rule := struct {
		Title       string         `yaml:"title"`
		Status      string         `yaml:"status"`
		Description string         `yaml:"description"`
		Logsource   map[string]any `yaml:"logsource"`
		Detection   map[string]any `yaml:"detection"`
		Level       string         `yaml:"level"`
	}{
		Title:       fmt.Sprintf("%s matching approved indicators in research %d", sourceName, id),
		Status:      "experimental",
		Description: fmt.Sprintf("Review matches using events with a %s field.", field),
		Logsource:   map[string]any{"category": category},
		Detection:   map[string]any{"selection": map[string][]string{field: values}, "condition": "selection"},
		Level:       "informational",
	}
	data, err := yaml.Marshal(rule)
	return string(data), err
}

func yaraIndicatorRule(id int64, indicators auroraIndicators) string {
	var source strings.Builder
	fmt.Fprintf(&source, "rule research_%d_approved_indicators\n{\n    meta:\n        description = \"Review matches for approved indicators\"\n    strings:\n", id)
	for i, domain := range indicators.domains {
		fmt.Fprintf(&source, "        $domain_%d = %s ascii wide nocase fullword\n", i+1, yaraLiteral(domain))
	}
	for i, url := range indicators.urls {
		fmt.Fprintf(&source, "        $url_%d = %s ascii wide fullword\n", i+1, yaraLiteral(url))
	}
	for i, phone := range indicators.phones {
		fmt.Fprintf(&source, "        $phone_%d = %s ascii wide fullword\n", i+1, yaraLiteral(phone))
	}
	source.WriteString("    condition:\n        any of them\n}\n")
	return source.String()
}

func yaraLiteral(value string) string {
	var quoted strings.Builder
	quoted.WriteByte('"')
	for i := 0; i < len(value); i++ {
		b := value[i]
		switch {
		case b == '\\' || b == '"':
			quoted.WriteByte('\\')
			quoted.WriteByte(b)
		case b < 32 || b >= 127:
			fmt.Fprintf(&quoted, "\\x%02x", b)
		default:
			quoted.WriteByte(b)
		}
	}
	quoted.WriteByte('"')
	return quoted.String()
}

func (d *AuroraRuleDraft) Save(path string) (string, error) {
	if d == nil {
		return "", fmt.Errorf("generate a rule first. Use man aurora generate")
	}
	if path == "" {
		return d.saveDefault()
	}
	switch ext := strings.ToLower(filepath.Ext(path)); d.format {
	case "sigma":
		if ext != ".yml" && ext != ".yaml" {
			return "", fmt.Errorf("use a .yml or .yaml path for the Sigma rule")
		}
	case "yara":
		if ext != ".yar" && ext != ".yara" {
			return "", fmt.Errorf("use a .yar or .yara path for the YARA rule")
		}
	default:
		return "", fmt.Errorf("unsupported rule draft")
	}
	return path, d.write(path)
}

func (d *AuroraRuleDraft) saveDefault() (string, error) {
	const dir = "rules"
	if d.defaultName == "" {
		return "", fmt.Errorf("unsupported rule draft")
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", err
	}
	ext := filepath.Ext(d.defaultName)
	stem := strings.TrimSuffix(d.defaultName, ext)
	path := filepath.Join(dir, d.defaultName)
	for next := 2; ; next++ {
		err := d.write(path)
		if !errors.Is(err, os.ErrExist) {
			return path, err
		}
		path = filepath.Join(dir, fmt.Sprintf("%s-%d%s", stem, next, ext))
	}
}

func (d *AuroraRuleDraft) write(path string) error {
	return writeNewFile(path, func(w io.Writer) error {
		_, err := io.WriteString(w, d.Source)
		return err
	})
}
