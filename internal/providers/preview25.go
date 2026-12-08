package providers

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"
)

// Only public metadata is retained. Free text is best-effort sanitized, not an anonymization guarantee.
var sensitive25 = regexp.MustCompile(`(?i)(https?://[^\s<>"']+|[a-z2-7]{16,56}\.onion\b|[\w.+%-]+@[\w.-]+\.[a-z]{2,}|\b(?:api[ _-]?key|token|password|secret|authorization|cookie|credential)\s*[:=]\s*[^\s,;]+|\bbearer\s+[^\s,;]+|\b[A-Za-z0-9_-]{32,}\b|\b\+?[0-9][0-9 ()-]{8,}[0-9]\b)`)

// Preserve only complete CVE identifiers when the phone-number rule overlaps them.
// Credential, URL, email and token matches still take precedence.
var publicCVE26 = regexp.MustCompile(`(?i)\bCVE-[0-9]{4}-[0-9]{4,}\b`)
var numericSensitive26 = regexp.MustCompile(`^\+?[0-9][0-9 ()-]{8,}[0-9]$`)

func redactTextRC2(s string) string {
	spans := publicCVE26.FindAllStringIndex(s, -1)
	var b strings.Builder
	last := 0
	for _, m := range sensitive25.FindAllStringIndex(s, -1) {
		b.WriteString(s[last:m[0]])
		preserve := false
		if numericSensitive26.MatchString(s[m[0]:m[1]]) {
			for _, c := range spans {
				if m[0] == c[0]+4 && m[1] == c[1] {
					preserve = true
					break
				}
			}
		}
		if preserve {
			b.WriteString(s[m[0]:m[1]])
		} else {
			b.WriteString("[REDACTED]")
		}
		last = m[1]
	}
	b.WriteString(s[last:])
	return b.String()
}

func clean25(s string) string {
	s = redactTextRC2(val(s))
	r := []rune(s)
	if len(r) > 500 {
		s = string(r[:500]) + "…"
	}
	return s
}

var metadata25 = func() map[string]bool {
	m := map[string]bool{}
	for _, k := range strings.Fields("articles victims results vulnerabilities data pagination total_results total_pages totalArticles totalResults count resultsPerPage startIndex cve cveID id title description descriptions summary snippet name source publishedAt published lastModified timestamp discovered attackdate country activity group victim vendor product vendorProject vulnerabilityName shortDescription requiredAction dateAdded dueDate knownRansomwareCampaignUse affected affectedData defaultStatus versions version versionType lessThan lessThanOrEqual changes at status metrics cvssMetricV2 cvssMetricV30 cvssMetricV31 cvssMetricV40 cvssData baseScore baseSeverity vectorString type configurations nodes cpeMatch criteria vulnerable versionStartIncluding versionStartExcluding versionEndIncluding versionEndExcluding operator negate children lang value cwes") {
		m[k] = true
	}
	return m
}()

func sanitized25(v any, key string) any {
	switch x := v.(type) {
	case map[string]any:
		m := object{}
		for k, y := range x {
			if metadata25[k] {
				m[k] = sanitized25(y, k)
			}
		}
		return m
	case []any:
		a := make([]any, 0, len(x))
		for _, y := range x {
			a = append(a, sanitized25(y, key))
		}
		return a
	case string:
		if redacted := redactKnown(x); redacted != x {
			return clean25(redacted)
		}
		if key == "id" || key == "cveID" {
			if !cvePattern.MatchString(x) {
				return "[REDACTED]"
			}
			return x
		}
		if key == "publishedAt" || key == "published" || key == "lastModified" || key == "timestamp" || key == "discovered" || key == "attackdate" || key == "dateAdded" || key == "dueDate" {
			if _, e := time.Parse(time.RFC3339, x); e == nil {
				return x
			}
			if _, e := time.Parse("2006-01-02", x); e == nil {
				return x
			}
		}
		return clean25(x)
	case float64, bool, nil:
		return x
	default:
		return nil
	}
}
func raw25(db *sql.DB, p, k, v string) error {
	a, e := cached(db, p, k, v)
	if e != nil {
		return e
	}
	b, e := json.MarshalIndent(sanitized25(a, ""), "", "  ")
	if e == nil {
		fmt.Println(string(b))
	}
	return e
}

// --raw is always cache-only, with no network or disclosure prompt.
func RawCommand25(db *sql.DB, f []string) error {
	if len(f) < 3 || f[len(f)-1] != "--raw" {
		return fmt.Errorf("invalid --raw command")
	}
	f = f[:len(f)-1]
	switch {
	case len(f) >= 3 && f[0] == "darkweb" && f[1] == "search":
		return raw25(db, "onionsearch", "search", strings.Join(f[2:], " "))
	case len(f) == 3 && f[0] == "cve" && (f[1] == "search" || f[1] == "kev"):
		id := strings.ToUpper(f[2])
		if !cvePattern.MatchString(id) {
			return fmt.Errorf("invalid CVE ID")
		}
		p := "nvd"
		if f[1] == "kev" {
			p = "cisa-kev"
		}
		return raw25(db, p, "cve", id)
	case len(f) == 2 && f[0] == "ransomware" && f[1] == "recent":
		return raw25(db, "ransomwarelive", "recent", "recent")
	default:
		return fmt.Errorf("unsupported --raw command; use cache raw <provider> <kind> <value>")
	}
}
func onionMetadata25(w io.Writer, data any) {
	a := arr(obj(data)["results"])
	fmt.Fprintf(w, "Indexed matches: %d (metadata only; unverified)\n", len(a))
	seen := map[string]bool{}
	n := 0
	for _, v := range a {
		q := obj(v)
		title, titleState := indexTextRC3(q, "title", "name")
		desc, descState := indexTextRC3(q, "description", "snippet", "summary")
		// Compare original metadata, never the redacted display strings. Do not expose addresses.
		key := strings.ToLower(strings.Join(strings.Fields(title), " ")) + "\n" + strings.ToLower(strings.Join(strings.Fields(desc), " "))
		if titleState != "present" && descState != "present" {
			key += fmt.Sprintf("\nentry:%d", n)
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		n++
		fmt.Fprintf(w, "\n[%02d] UNVERIFIED INDEX METADATA\n", n)
		field(w, "Title", indexDisplayRC3(title, titleState))
		field(w, "Description", indexDisplayRC3(desc, descState))
	}
	fmt.Fprintf(w, "Distinct displayed metadata: %d; addresses omitted; no direct access.\n", n)
}
func indexTextRC3(q object, keys ...string) (string, string) {
	invalid := false
	for _, k := range keys {
		if v, ok := q[k]; ok && v != nil {
			if s, ok := v.(string); ok {
				if strings.TrimSpace(s) != "" {
					return s, "present"
				}
			} else {
				invalid = true
			}
		}
	}
	if invalid {
		return "", "invalid"
	}
	return "", "absent"
}
func indexDisplayRC3(s, state string) string {
	if state == "invalid" {
		return "UNSUPPORTED FIELD TYPE"
	}
	if state == "absent" {
		return "NOT PROVIDED"
	}
	return clean25(s)
}
func fetched25(t int64) string { return time.Unix(t, 0).UTC().Format(time.RFC3339) }

// Preserve vendor version semantics and explicit bounds; never guess branch membership or fixed versions.
var version25 = regexp.MustCompile(`^[0-9][0-9A-Za-z._+~-]*$`)

func affected25(w io.Writer, c object, full bool) {
	seen := map[string]bool{}
	for _, a := range arr(c["affected"]) {
		for _, d := range arr(obj(a)["affectedData"]) {
			q := obj(d)
			for _, v := range arr(q["versions"]) {
				r := obj(v)
				if r["status"] != "affected" {
					continue
				}
				base := val(r["version"])
				line := val(q["vendor"]) + " / " + val(q["product"]) + " : " + base
				for _, b := range []struct{ k, op string }{{"lessThan", "<"}, {"lessThanOrEqual", "<="}} {
					if r[b.k] != nil {
						end := val(r[b.k])
						if version25.MatchString(base) && version25.MatchString(end) {
							if val(r["versionType"]) == "patch" {
								line += " ; branch " + base + ", build " + b.op + " " + end + " (source bound)"
							} else {
								line += " ; " + b.op + " " + end + " (source bound)"
							}
						} else {
							line += " ; source " + b.k + "=" + end + " (unparsed)"
						}
					}
				}
				key := identity(val(q["vendor"])) + "|" + identity(val(q["product"])) + "|" + strings.ToLower(base) + "|" + val(r["lessThan"]) + "|" + val(r["lessThanOrEqual"])
				if seen[key] {
					continue
				}
				seen[key] = true
				field(w, "Affected", line)
				if r["versionType"] != nil {
					field(w, "Version scheme", r["versionType"])
				}
				for _, change := range arr(r["changes"]) {
					z := obj(change)
					field(w, "Source status change", val(z["at"])+" : "+val(z["status"]))
				}
			}
		}
	}
	// CPE configurations are applicability expressions, not a flat list of affected products.
	if len(arr(c["configurations"])) > 0 {
		if !full {
			cpeSummaryRC3(w, c)
			return
		}
		fmt.Fprintln(w, "CPE applicability (source logic; not a flat affected list):")
		for _, v := range arr(c["configurations"]) {
			cpeNode25(w, obj(v), 0)
		}
	}
}
func cpeNode25(w io.Writer, n object, depth int) {
	if depth > 32 {
		fmt.Fprintln(w, "[!] CPE depth limit reached; consult cached source data.")
		return
	}
	pad := strings.Repeat("  ", depth)
	fmt.Fprintf(w, "%sNode operator=%s negate=%s\n", pad, val(n["operator"]), val(n["negate"]))
	for _, v := range arr(n["cpeMatch"]) {
		q := obj(v)
		fmt.Fprintf(w, "%s  CPE %s | vulnerable=%s", pad, val(q["criteria"]), val(q["vulnerable"]))
		for _, k := range []string{"versionStartIncluding", "versionStartExcluding", "versionEndIncluding", "versionEndExcluding"} {
			if q[k] != nil {
				fmt.Fprintf(w, " | %s=%s", k, val(q[k]))
			}
		}
		fmt.Fprintln(w)
	}
	for _, k := range []string{"nodes", "children"} {
		for _, v := range arr(n[k]) {
			cpeNode25(w, obj(v), depth+1)
		}
	}
}
