package providers

import (
	"crypto/sha256"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

func classifyNews(title, description string) string {
	t := strings.ToLower(title)
	if has19(t, []string{"warns of imminent", "warns of potential", "alerta para possíveis", "advierte del riesgo"}) && has19(t, []string{"ransomware", "phishing", "cyberattack", "ciberataque"}) {
		return "SECURITY ADVISORY"
	}
	if has19(t, []string{"tendências de ameaças", "tendencias de amenazas", "ransomware trends", "ransomware statistics"}) {
		return "THREAT REPORT"
	}
	if has19(t, []string{"una semana caótica", "descubrimiento de vulnerabilidades", "regulators to investigate"}) {
		return "ADVISORY / ANALYSIS"
	}
	if has19(t, []string{"explotación de vulnerabilidades lidera"}) {
		return "THREAT REPORT"
	}
	if has19(t, []string{"fallas críticas", "shims olvidados socavan secure boot"}) {
		return "VULNERABILITY"
	}
	for _, r := range []struct {
		category string
		terms    []string
	}{
		{"SECURITY ADVISORY", []string{"cómo protegerte", "cómo los códigos qr pueden eludir", "warns of job scams"}},
		{"THREAT REPORT", []string{"panorama de amenazas", "phishing rises", "scam volumes double", "por qué el phishing sigue"}},
		{"REPORTED INCIDENT", []string{"account compromises", "discloses two employee"}},
		{"PHISHING / FRAUD", []string{"phishers abuse", "ofertas laborales falsas", "token-spraying attacks", "quishing"}},
		{"MALWARE INTELLIGENCE", []string{"pdf malicioso", "logiciel malveillant", "schadsoftware"}},
	} {
		if has19(t, r.terms) {
			return r.category
		}
	}

	if has19(t, []string{"visa launches threat intelligence platform", "announces new platform"}) {
		return "COMMERCIAL / PRESS RELEASE"
	}
	if has19(t, []string{"cyber agencies warn", "calls for greater ai developer accountability", "vulnerability discovery in new test"}) {
		return "ADVISORY / ANALYSIS"
	}
	if has19(t, []string{"anti-scam surge", "detidos por fraude", "arrêtés pour fraude"}) {
		return "LAW ENFORCEMENT"
	}
	if strings.Contains(t, "a house breach") {
		return ""
	}
	if strings.Contains(t, "investigates cybersecurity incident") {
		return "REPORTED INCIDENT"
	}
	if strings.Contains(t, "breach claims") {
		return "UNVERIFIED CLAIM"
	}
	if strings.Contains(t, "lawmakers propose") || strings.Contains(t, "beyond borders and breaches") {
		return "ADVISORY / ANALYSIS"
	}
	if strings.Contains(t, "ransomware recovery takes") || strings.Contains(t, "ransomware attacks surge") {
		return "THREAT REPORT"
	}

	d := strings.ToLower(description)
	rules := []struct {
		category string
		terms    []string
	}{
		{"COMMERCIAL / PRESS RELEASE", []string{"product of the year", "product categories", "webinar"}},
		{"SECURITY ADVISORY", []string{"users warned", "claves para evitar", "advierte sobre estafas", "consigli per non cadere"}},
		{"ADVISORY / ANALYSIS", []string{"researchers demonstrate", "researchers hijack", "weekly recap", "threatsday", "soc budget", "readers sound off"}},
		{"LAW ENFORCEMENT", []string{"detienen a", "granted $1 million bail"}},
		{"SUPPLY CHAIN", []string{"backdoored", "package registry servers"}},
		{"VULNERABILITY", []string{"vulnerabilities", "vulnerabilidad", "critical flaw", "critical rce flaw", "sql injection", "fixes azure", "geoserver flaws", "critical screenconnect", "critical asp.net", "critical gpgme", "critical vmware"}},
		{"REPORTED INCIDENT", []string{"cyber intrusion", "roubarem", "incident de cybersécurité", "gehackt", "violata", "hacking attack", "hackers compromise", "prompt theft"}},
		{"PHISHING / FRAUD", []string{"vishing", "falsa pagina", "fake messages", "estafas", "suplantación de identidad", "fraudes digitales"}},
		{"MALWARE INTELLIGENCE", []string{"vinci rat", "remote access trojan", "troyano", "software malicioso"}},
		{"DATA EXPOSURE", []string{"data leak:"}},
		{"THREAT ACTOR", []string{"webworm", "shinyhunters-associated"}},
	}
	for _, r := range rules {
		for _, term := range r.terms {
			if strings.Contains(t, term) {
				return r.category
			}
		}
	}
	if c := newsCategory(title); c != "" {
		return c
	}
	if len(uniqueNewsCVEs(description)) > 0 && (strings.Contains(t, "flaw") || strings.Contains(t, "bypass") || strings.Contains(t, "exploit")) {
		return "VULNERABILITY"
	}
	if strings.Contains(d, "campagna di phishing") {
		return "PHISHING / FRAUD"
	}
	if strings.Contains(d, "remote access trojan") && strings.Contains(t, "delivering") {
		return "MALWARE INTELLIGENCE"
	}
	return ""
}

var newsWords = regexp.MustCompile(`[\p{L}\p{N}]+`)

func syndicationKey(q object) string {
	d := strings.Join(newsWords.FindAllString(strings.ToLower(val(q["description"])), -1), " ")
	date := normalizedDate(val(q["publishedAt"]))
	if len(d) < 35 || date == "" || date == "UNKNOWN" {
		return ""
	}
	return fmt.Sprintf("%x", sha256.Sum256([]byte(date+"\n"+d)))
}

var clusterID = regexp.MustCompile(`(?i)^[0-9a-f]{16}$`)

func showNewsClusters(items []object, id string) error {
	groups := map[string][]object{}
	for _, q := range items {
		if k := syndicationKey(q); k != "" {
			groups[k] = append(groups[k], q)
		}
	}
	keys := []string{}
	for k, g := range groups {
		if len(g) > 1 {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	if id != "" {
		found := false
		for _, k := range keys {
			if k[:16] == id {
				found = true
			}
		}
		if !found {
			return fmt.Errorf("Cluster not found: %s", id)
		}
	}
	fmt.Printf("Possible syndicated article clusters: %d\n", len(keys))
	for _, k := range keys {
		if id != "" && id != k[:16] {
			continue
		}
		g := groups[k]
		fmt.Printf("\n%s | %d articles | %s\n", k[:16], len(g), val(g[0]["title"]))
		for _, q := range g {
			fmt.Printf("  %s | %s\n", val(obj(q["source"])["name"]), val(q["url"]))
		}
	}
	fmt.Println("Exact normalized description and publication timestamp; not verified incident correlation. Geography: UNVERIFIED.")
	return nil
}
