package manual

import (
	"fmt"
	"io"
	"strings"
)

type module struct{ name, description string }

var groups = []struct {
	title   string
	modules []module
}{
	{"Threat Intelligence", []module{{"ioc", "Local indicator management."}, {"intel", "Enrichment and correlation."}, {"cve", "Vulnerability intelligence."}, {"rdap", "Registration intelligence."}, {"ransomware", "Ransomware intelligence."}, {"darkweb", "Indexed Dark Web metadata."}, {"news", "Global cybersecurity reports."}}},
	{"Analytics", []module{{"soc", "Offline CTI timeline, article detail, related coverage, statistics and JSON export."}}},
	{"Aurora Rules", []module{{"aurora", "Apply Sigma and YARA to investigation evidence and search reports or news for phrases."}}},
	{"Analyst Models", []module{{"mitre", "Explore the offline MITRE ATT&CK Enterprise matrix."}, {"kill chain", "View the Cyber Kill Chain phases."}, {"diamond", "View the Diamond Model of Intrusion Analysis."}}},
	{"Global Threat Monitor", []module{{"globe", "ASCII globe of cached geographic references."}}},
	{"Digital Risk Protection", []module{{"drp", "Cached brand, domain and exposure alerts."}}},
	{"Research", []module{{"research", "Investigation and evidence management."}}},
	{"Data Management", []module{{"db", "Local database status and statistics."}, {"cache", "Sanitized cached intelligence."}}},
	{"Security", []module{{"vault", "Encrypted credential management."}, {"providers", "Provider configuration."}}},
}

// HelpQuery recognizes help aliases before operational commands are dispatched.
func HelpQuery(input string) (string, bool) {
	f := strings.Fields(strings.ToLower(input))
	if len(f) == 0 {
		return "", false
	}
	if f[0] == "help" {
		if len(f) == 2 && (f[1] == "-h" || f[1] == "--help") {
			return "help", true
		}
		return strings.Join(f[1:], " "), true
	}
	if f[0] == "cls" {
		f[0] = "clear"
	} else if f[0] == "quit" {
		f[0] = "exit"
	} else if f[0] == "saved" {
		f[0] = "save"
	}
	if len(f) == 1 {
		if f[0] == "-h" || f[0] == "--help" {
			return "", true
		}
		for _, g := range groups {
			for _, m := range g.modules {
				if f[0] == m.name && m.name != "globe" && m.name != "mitre" && m.name != "diamond" {
					return m.name, true
				}
			}
		}
		return "", false
	}
	last := f[len(f)-1]
	if last != "-h" && last != "--help" && last != "help" {
		return "", false
	}
	q := strings.Join(f[:len(f)-1], " ")
	for _, g := range groups {
		for _, m := range g.modules {
			if q == m.name {
				return q, true
			}
		}
	}
	for _, p := range entries() {
		if q == p[1] || strings.HasPrefix(p[1], q+" ") {
			return q, true
		}
	}
	return "", false
}
func entries() [][]string {
	var out [][]string
	for _, line := range strings.Split(pages, "\n") {
		p := strings.Split(line, "|")
		if len(p) == 7 {
			out = append(out, p)
		}
	}
	return out
}
func row(w io.Writer, syntax, description string) {
	const indent = 26
	prefix := "  " + syntax
	if len(prefix) >= indent {
		fmt.Fprintln(w, prefix)
		prefix = strings.Repeat(" ", indent)
	} else {
		prefix += strings.Repeat(" ", indent-len(prefix))
	}
	line := prefix
	for _, word := range strings.Fields(description) {
		sep := ""
		if len(line) > indent {
			sep = " "
		}
		if len(line)+len(sep)+len(word) > 76 && len(line) > indent {
			fmt.Fprintln(w, line)
			line = strings.Repeat(" ", indent)
			sep = ""
		}
		line += sep + word
	}
	fmt.Fprintln(w, line)
}
func CommandHelp(w io.Writer, query string) {
	query = strings.ToLower(strings.Join(strings.Fields(query), " "))
	if query == "cls" {
		query = "clear"
	}
	if query == "quit" {
		query = "exit"
	}
	if query == "saved" {
		query = "save"
	}
	if query == "" {
		fmt.Fprintln(w, "SPIRAL - Command Reference\n\nusage: <command> [subcommand] [arguments] [options]\n\nGeneral:")
		for _, p := range entries() {
			if p[0] == "CORE" {
				row(w, p[2], p[3])
			}
		}
		for _, g := range groups {
			fmt.Fprintln(w, "\n"+g.title+":")
			for _, m := range g.modules {
				row(w, m.name, m.description)
			}
		}
		fmt.Fprintln(w, "\nUse <module> -h for subcommands; man <command> for details; man guide for the analyst manual.")
		return
	}
	var matches [][]string
	for _, p := range entries() {
		if p[1] == query || strings.HasPrefix(p[1], query+" ") {
			matches = append(matches, p)
		}
	}
	if len(matches) == 0 {
		fmt.Fprintln(w, "[!] Unknown help topic. Type 'help' for available commands.")
		return
	}
	fmt.Fprintf(w, "usage: %s", query)
	if len(matches) > 1 {
		fmt.Fprintln(w, " <subcommand> [arguments] [options]")
	} else {
		fmt.Fprintln(w)
		fmt.Fprintln(w, "Syntax:", matches[0][2])
	}
	fmt.Fprintln(w, "\ncommands:")
	for _, p := range matches {
		row(w, p[2], p[3])
	}
	fmt.Fprintln(w, "\noptions:")
	row(w, "-h, --help", "Display this help message.")
	fmt.Fprintln(w, "\nexamples:")
	for _, p := range matches {
		fmt.Fprintln(w, "  "+p[4])
	}
	fmt.Fprintln(w, "\nDetailed documentation: man "+query)
	if query == "soc" {
		fmt.Fprintln(w, "For quick triage, use soc timeline --triage --limit 10.")
		fmt.Fprintln(w, "Copy an ID from soc timeline to use with soc show or soc related.")
	} else if strings.HasPrefix(query, "soc ") || strings.HasPrefix(query, "aurora ") {
		fmt.Fprintln(w, "\n"+options(query, matches[0][2]))
	}
}
