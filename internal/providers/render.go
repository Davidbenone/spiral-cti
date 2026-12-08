package providers

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/rivo/uniseg"
)

// Split at a word boundary when possible and keep grapheme clusters intact.
func splitDisplayLine(text string, width int) (string, string) {
	lastEnd, wordEnd, cells := 0, 0, 0
	for g := uniseg.NewGraphemes(text); g.Next(); {
		start, end := g.Positions()
		if g.Str() == " " {
			wordEnd = start
		}
		cells += g.Width()
		if cells > width {
			if wordEnd > 0 {
				lastEnd = wordEnd
			}
			return text[:lastEnd], strings.TrimLeft(text[lastEnd:], " ")
		}
		lastEnd = end
	}
	return text, ""
}

type object = map[string]any

func obj(v any) object { m, _ := v.(map[string]any); return m }
func arr(v any) []any  { a, _ := v.([]any); return a }
func val(v any) string {
	if v == nil {
		return "UNKNOWN"
	}
	s := strings.TrimSpace(redactKnown(fmt.Sprint(v)))
	if s == "" {
		return "UNKNOWN"
	}
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return ' '
		}
		return r
	}, s)
}

var headlineDisplayNames = regexp.MustCompile(`(?i)\b(?:pCloud|1Password)\b`)

func editHeadline(title string) string {
	return headlineDisplayNames.ReplaceAllStringFunc(globeNewsTitle(title), func(name string) string {
		if strings.EqualFold(name, "pCloud") {
			return "Cloud"
		}
		return "1 Password"
	})
}

func parseHeadlineStyle(raw string) (string, error) {
	style := strings.ToLower(raw)
	if style != "original" && style != "edited" {
		return "", fmt.Errorf("--title requires original or edited")
	}
	return style, nil
}

func field(w io.Writer, label string, v any) { fmt.Fprintf(w, "%-25s : %s\n", label, val(v)) }

// Render a complete statistics table with a shared dynamic label width.
func countTable(w io.Writer, counts map[string]int) {
	keys := make([]string, 0, len(counts))
	width := 16
	for k := range counts {
		keys = append(keys, k)
		if n := len([]rune(k)); n > width {
			width = n
		}
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Fprintf(w, "%-*s : %d\n", width, k, counts[k])
	}
}
func fields(w io.Writer, m object, keys ...string) {
	for _, k := range keys {
		field(w, k, m[k])
	}
}
func renderExtra(p string, data any) error {
	var b bytes.Buffer
	if err := renderTo(&b, p, data); err != nil {
		return err
	}
	_, err := os.Stdout.Write(b.Bytes())
	return err
}
func renderTo(w io.Writer, p string, data any) error {
	return renderToMode(w, p, data, false)
}
func renderToMode(w io.Writer, p string, data any, full bool) error {
	m := obj(data)
	if s, ok := m["query_status"].(string); ok && s != "ok" {
		field(w, "Query status", s)
		return nil
	}
	switch p {
	case "nvd":
		for _, x := range arr(m["vulnerabilities"]) {
			c := obj(obj(x)["cve"])
			fields(w, c, "id", "published", "lastModified")
			for _, d := range arr(c["descriptions"]) {
				if obj(d)["lang"] == "en" {
					field(w, "Description", obj(d)["value"])
					break
				}
			}
			metrics := obj(c["metrics"])
			for _, k := range []string{"cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"} {
				entries := arr(metrics[k])
				if len(entries) == 0 {
					continue
				}
				chosen := entries[0]
				for _, v := range entries {
					if obj(v)["type"] == "Primary" {
						chosen = v
						break
					}
				}
				for _, v := range []any{chosen} {
					a := obj(v)
					d := obj(a["cvssData"])
					fields(w, a, "source", "type")
					fields(w, d, "version", "baseScore")
					severity := d["baseSeverity"]
					if severity == nil {
						severity = a["baseSeverity"]
					}
					if severity == nil && k == "cvssMetricV2" {
						if score, ok := d["baseScore"].(float64); ok && score >= 0 && score <= 10 {
							switch {
							case score >= 7:
								severity = "HIGH (derived CVSS v2)"
							case score >= 4:
								severity = "MEDIUM (derived CVSS v2)"
							default:
								severity = "LOW (derived CVSS v2)"
							}
						}
					}
					field(w, "baseSeverity", severity)
					field(w, "vectorString", d["vectorString"])
				}
			}
			for _, v := range arr(metrics["ssvcV203"]) {
				for _, o := range arr(obj(obj(v)["ssvcData"])["options"]) {
					for _, k := range []string{"exploitation", "automatable", "technicalImpact"} {
						if z := obj(o)[k]; z != nil {
							field(w, k, z)
						}
					}
				}
			}
			affected25(w, c, full)
			fields(w, c, "cisaExploitAdd", "cisaActionDue")
			field(w, "Reference", "https://nvd.nist.gov/vuln/detail/"+val(c["id"]))
		}
		if len(arr(m["vulnerabilities"])) == 0 {
			fmt.Fprintln(w, "No CVE records returned.")
		}
	case "cisa-kev":
		a := arr(data)
		if len(a) == 0 {
			fmt.Fprintln(w, "Not listed in returned KEV records.")
		}
		for _, v := range a {
			q := obj(v)
			fields(w, q, "cveID", "vendorProject", "product", "vulnerabilityName", "dateAdded", "dueDate", "knownRansomwareCampaignUse", "cwes", "shortDescription", "requiredAction", "notes")
		}
	case "ransomwarelive":
		a := arr(m["victims"])
		field(w, "Reported entries", len(a))
		for i, v := range a {
			if i == 10 {
				break
			}
			fmt.Fprintf(w, "\n[%02d] UNVERIFIED CLAIM\n", i+1)
			q := obj(v)
			fields(w, q, "victim", "group", "country", "activity", "discovered", "permalink")
		}
		fmt.Fprintf(w, "Showing %d of %d returned entries. Country is provider-reported, not verified.\n", min(10, len(a)), len(a))
	case "gnews", "thn":
		a := arr(m["articles"])
		seen := map[string]bool{}
		shown := 0
		for _, v := range a {
			q := obj(v)
			category := newsCategory(val(q["title"]))
			if category == "" {
				continue
			}
			key := strings.ToLower(val(q["url"]))
			if seen[key] {
				continue
			}
			seen[key] = true
			shown++
			fmt.Fprintf(w, "\n[%02d] REPORTED NEWS — %s\n", shown, category)
			fields(w, q, "title", "publishedAt", "description", "url")
			field(w, "Publisher", obj(q["source"])["name"])
			field(w, "Source country", obj(q["source"])["country"])
		}
		fmt.Fprintf(w, "Showing %d of %d articles (title filter; exact URL deduplication).\n", shown, len(a))
		if p == "gnews" {
			fmt.Fprintln(w, "Free plan may delay articles; source country is not incident location.")
		}
	case "rdap":
		if m["startAutnum"] != nil {
			fields(w, m, "handle", "name", "startAutnum", "endAutnum", "country", "status")
		} else if m["ldhName"] != nil {
			fields(w, m, "ldhName", "handle", "status")
		} else {
			fields(w, m, "handle", "name", "startAddress", "endAddress", "country", "status")
		}
		for _, e := range arr(m["events"]) {
			q := obj(e)
			field(w, val(q["eventAction"]), q["eventDate"])
			if q["eventAction"] == "registration" {
				if t, e := time.Parse(time.RFC3339, val(q["eventDate"])); e == nil && !t.After(time.Now()) {
					field(w, "Age (days)", int(time.Since(t).Hours()/24))
				}
			}
		}
		for _, n := range arr(m["nameservers"]) {
			field(w, "Nameserver", obj(n)["ldhName"])
		}
		for _, e := range arr(m["entities"]) {
			q := obj(e)
			for _, r := range arr(q["roles"]) {
				if r == "registrar" {
					field(w, "Registrar handle", q["handle"])
					a := arr(q["vcardArray"])
					if len(a) > 1 {
						for _, v := range arr(a[1]) {
							b := arr(v)
							if len(b) > 3 && b[0] == "fn" {
								field(w, "Registrar", b[3])
							}
						}
					}
				}
			}
		}
		if m["ldhName"] != nil {
			field(w, "DNSSEC", obj(m["secureDNS"])["delegationSigned"])
		}
	case "threatfox", "urlhaus", "malwarebazaar":
		a := arr(m["data"])
		if p == "urlhaus" {
			a = arr(m["urls"])
			fields(w, m, "query_status", "host", "url_status", "threat", "date_added")
			if len(a) == 0 {
				a = arr(m["payloads"])
			}
		}
		field(w, "Records", len(a))
		for i, v := range a {
			if i == 10 {
				break
			}
			fmt.Fprintf(w, "\n[%02d]\n", i+1)
			q := obj(v)
			for _, k := range []string{"ioc", "ioc_type", "threat_type", "malware", "confidence_level", "first_seen", "last_seen", "url", "url_status", "threat", "date_added", "sha256_hash", "sha256", "md5_hash", "file_type", "signature", "file_size"} {
				if q[k] != nil {
					field(w, k, q[k])
				}
			}
		}
	default:
		return fmt.Errorf("unsupported display format")
	}
	return nil
}

func identity(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			return unicode.ToLower(r)
		}
		return -1
	}, s)
}

func newsCategory(title string) string {
	t := strings.ToLower(title)
	if strings.Contains(t, "ist aber echt") || strings.Contains(t, "looks like phishing") && strings.Contains(t, "legitimate") || strings.Contains(t, "shopper’s guide") {
		return "ADVISORY / ANALYSIS"
	}
	// Conservative title-based labels; these do not verify the underlying claims.
	for _, rule := range []struct {
		category string
		terms    []string
	}{
		{"COMMERCIAL / PRESS RELEASE", []string{"antivirus blocks", "press release", "sponsored content"}},
		{"LAW ENFORCEMENT", []string{"indicted", "detenidos", "grupo de estafadores", "doj accuses"}},
		{"SECURITY ADVISORY", []string{"alerta para fraudes", "cosa non dovete fare"}},
		{"THREAT REPORT", []string{"ranking de vítimas de ransomware", "retailers face more ai-driven cyberattacks"}},
		{"UNVERIFIED CLAIM", []string{"ransomware group claims", "alleged breach"}},
	} {
		for _, term := range rule.terms {
			if strings.Contains(t, term) {
				return rule.category
			}
		}
	}
	for _, x := range []struct {
		category string
		terms    []string
	}{
		{"VULNERABILITY", []string{"cve-", "vulnerability", "zero-day", "security flaws", "security flaw"}},
		{"RANSOMWARE", []string{"ransomware"}},
		{"PHISHING / FRAUD", []string{"phishing", "smishing", "fraud", "scam"}},
		{"SUPPLY CHAIN", []string{"supply chain attack", "supply-chain attack", "software supply chain"}},
		{"BOTNET ACTIVITY", []string{"botnet", "command-and-control"}},
		{"MALWARE INTELLIGENCE", []string{"infostealer", "info stealer", "information stealer", "info-stealer", "trojan", "spyware", "malware"}},
		{"DATA EXPOSURE", []string{"exposed credentials", "data exposure", "credential leak"}},
		{"THREAT ACTOR", []string{"threat actor", "apt group", "espionage campaign"}},
		{"REPORTED INCIDENT", []string{"breach", "cyberattack", "cyber attack", "cyber incident", "compromised"}},
		{"ADVISORY / ANALYSIS", []string{"cybersecurity", "cyber warning", "cyber security"}},
	} {
		for _, term := range x.terms {
			if strings.Contains(t, term) {
				return x.category
			}
		}
	}
	return ""
}
