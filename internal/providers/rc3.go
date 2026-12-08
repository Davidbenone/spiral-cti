package providers

import (
	"fmt"
	"io"
	"strings"
)

// Summary samples CPE expressions, prioritizing the affected-data vendor. It never
// evaluates applicability or treats non-vulnerable platform conditions as affected.
func cpeSummaryRC3(w io.Writer, c object) {
	vendors := map[string]bool{}
	for _, a := range arr(c["affected"]) {
		for _, d := range arr(obj(a)["affectedData"]) {
			words := strings.Fields(strings.ToLower(val(obj(d)["vendor"])))
			if len(words) > 0 && words[0] != "unknown" {
				vendors[words[0]] = true
			}
		}
	}
	var preferred, other []object
	total, vulnerable, conditions, unknown := 0, 0, 0, 0
	var visit func(object, int)
	visit = func(n object, depth int) {
		if depth > 32 {
			fmt.Fprintln(w, "[!] CPE depth limit reached; consult cached source data.")
			return
		}
		for _, v := range arr(n["cpeMatch"]) {
			q := obj(v)
			total++
			switch q["vulnerable"] {
			case true:
				vulnerable++
			case false:
				conditions++
			default:
				unknown++
			}
			parts := strings.SplitN(val(q["criteria"]), ":", 5)
			if len(parts) > 3 && vendors[strings.ToLower(parts[3])] {
				preferred = append(preferred, q)
			} else {
				other = append(other, q)
			}
		}
		for _, k := range []string{"nodes", "children"} {
			for _, v := range arr(n[k]) {
				visit(obj(v), depth+1)
			}
		}
	}
	for _, v := range arr(c["configurations"]) {
		visit(obj(v), 0)
	}
	fmt.Fprintf(w, "CPE summary: %d entries (%d vulnerable flags, %d platform conditions, %d unknown flags). Not an applicability evaluation.\n", total, vulnerable, conditions, unknown)
	rows := append(preferred, other...)
	shown := min(20, len(rows))
	for _, q := range rows[:shown] {
		fmt.Fprintf(w, "  CPE %s | vulnerable=%s", val(q["criteria"]), val(q["vulnerable"]))
		for _, k := range []string{"versionStartIncluding", "versionStartExcluding", "versionEndIncluding", "versionEndExcluding"} {
			if q[k] != nil {
				fmt.Fprintf(w, " | %s=%s", k, val(q[k]))
			}
		}
		fmt.Fprintln(w)
	}
	fmt.Fprintf(w, "Showing %d of %d CPE entries; %d omitted. Use cve intel <CVE-ID> --full for source logic.\n", shown, total, total-shown)
}
