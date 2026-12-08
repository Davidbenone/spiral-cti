package providers

import (
	"bytes"
	"database/sql"
	"fmt"
	"os"
	"sort"
	"strings"
)

func asciiCounts(counts map[string]int) {
	keys := make([]string, 0, len(counts))
	width, max := 0, 0
	for k, v := range counts {
		keys = append(keys, k)
		if len([]rune(k)) > width {
			width = len([]rune(k))
		}
		if v > max {
			max = v
		}
	}
	sort.Slice(keys, func(i, j int) bool {
		if counts[keys[i]] == counts[keys[j]] {
			return keys[i] < keys[j]
		}
		return counts[keys[i]] > counts[keys[j]]
	})
	for _, k := range keys {
		n := counts[k]
		bars := 0
		if max > 0 && n > 0 {
			bars = (n*30 + max - 1) / max
		}
		fmt.Printf("%-*s : %3d | %s\n", width, k, n, strings.Repeat("#", bars))
	}
}

func consolidatedCVE(db *sql.DB, id string, full bool) error {
	n, e := cached(db, "nvd", "cve", id)
	if e != nil {
		return e
	}
	k, e := cached(db, "cisa-kev", "cve", id)
	if e != nil {
		return e
	}
	fmt.Println("VULNERABILITY INTELLIGENCE —", id)
	var report bytes.Buffer
	if e = renderToMode(&report, "nvd", n, full); e != nil {
		return e
	}
	for _, line := range strings.Split(strings.TrimSuffix(report.String(), "\n"), "\n") {
		duplicate := false
		for _, v := range arr(k) {
			q := obj(v)
			if val(q["cveID"]) != id {
				continue
			}
			for _, pair := range [][2]string{{"cisaExploitAdd", "dateAdded"}, {"cisaActionDue", "dueDate"}} {
				if strings.HasPrefix(line, pair[0]+" ") && strings.TrimSpace(strings.SplitN(line, ":", 2)[1]) == val(q[pair[1]]) {
					duplicate = true
				}
			}
		}
		if !duplicate {
			fmt.Println(line)
		}
	}
	matched := false
	for _, v := range arr(k) {
		q := obj(v)
		if val(q["cveID"]) != id {
			continue
		}
		matched = true
		field(os.Stdout, "CISA KEV", "LISTED")
		fields(os.Stdout, q, "vendorProject", "product", "knownRansomwareCampaignUse", "dateAdded", "dueDate", "requiredAction", "notes")
	}
	if !matched {
		field(os.Stdout, "CISA KEV", "NOT LISTED IN CACHED RESPONSE")
	}
	fmt.Println("Sources: NVD + CISA KEV; matching identifiers do not constitute independent verification.")
	return nil
}
