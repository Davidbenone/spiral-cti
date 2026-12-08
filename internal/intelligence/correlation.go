package intelligence

import (
	"database/sql"
	"fmt"
	"net/url"
	"sort"
	"strings"
)

type relationNode struct {
	rid, id             int64
	kind, value, source string
	status              string
	confidence          int
}
type relation struct {
	a, b relationNode
	kind string
}

func deriveRelations(nodes []relationNode, rid int64) []relation {
	var out []relation
	for i, a := range nodes {
		for _, b := range nodes[i+1:] {
			if rid != 0 && a.rid != rid && b.rid != rid {
				continue
			}
			kind := ""
			if a.rid != b.rid {
				if a.id == b.id {
					kind = "SHARED_INDICATOR"
				}
			} else if urlHostMatch(a, b) || urlHostMatch(b, a) {
				kind = "URL_HOST"
			} else {
				kind = "CO_OBSERVED"
			}
			if kind != "" {
				out = append(out, relation{a, b, kind})
			}
		}
	}
	return out
}
func urlHostMatch(a, b relationNode) bool {
	if a.kind != "url" || b.kind != "domain" {
		return false
	}
	u, e := url.Parse(NormalizeDefanged(a.value))
	return e == nil && u.Hostname() != "" && strings.EqualFold(strings.TrimSuffix(u.Hostname(), "."), strings.TrimSuffix(b.value, "."))
}

// Relations computes a read-only view from currently approved links. No inferred
// relationship is persisted as a verified fact.
func Relations(db *sql.DB, rid int64, graph bool, options ...string) error {
	if rid != 0 {
		var id int64
		if e := db.QueryRow("SELECT id FROM research WHERE id=?", rid).Scan(&id); e != nil {
			return e
		}
	}
	rows, e := db.Query(`SELECT r.research_id,i.id,i.type,i.value,r.context,COALESCE(a.assessment,'UNVERIFIED'),COALESCE(a.confidence,0) FROM research_indicators r JOIN indicators i ON i.id=r.indicator_id LEFT JOIN research_assessment_log a ON a.id=(SELECT MAX(l.id) FROM research_assessment_log l WHERE l.research_id=r.research_id AND l.indicator_id=i.id) ORDER BY r.research_id,i.id`)
	if e != nil {
		return e
	}
	defer rows.Close()
	var nodes []relationNode
	for rows.Next() {
		var n relationNode
		if e = rows.Scan(&n.rid, &n.id, &n.kind, &n.value, &n.source, &n.status, &n.confidence); e != nil {
			return e
		}
		nodes = append(nodes, n)
	}
	if e = rows.Err(); e != nil {
		return e
	}
	rows.Close()
	rs := deriveRelations(nodes, rid)
	filter := ""
	if len(options) > 0 {
		filter = options[0]
	}
	shown := 0
	hidden := 0
	var lastGroup string
	fmt.Println("INTELLIGENCE RELATIONS (read-only)")
	fmt.Println("Shared indicators and co-observation do not establish common ownership or malicious use.")
	counts := map[string]int{}
	for _, r := range rs {
		if (filter == "" && r.kind == "CO_OBSERVED") || (filter != "" && filter != "--all" && filter != r.kind) {
			hidden++
			continue
		}
		shown++
		counts[r.kind]++
		a, b := r.a, r.b
		av := displayCandidate(ResearchIndicator{Type: a.kind, Value: a.value})
		bv := displayCandidate(ResearchIndicator{Type: b.kind, Value: b.value})
		group := fmt.Sprintf("R%d", a.rid)
		if a.rid != b.rid {
			group = fmt.Sprintf("R%d / R%d", a.rid, b.rid)
		}
		if group != lastGroup {
			fmt.Println("\n" + group)
			lastGroup = group
		}
		av += fmt.Sprintf(" [%s %d%%]", AssessmentColor(a.status), a.confidence)
		bv += fmt.Sprintf(" [%s %d%%]", AssessmentColor(b.status), b.confidence)
		if graph {
			fmt.Printf("[R%d %s %s] -- %s -- [R%d %s %s]\n", a.rid, a.kind, av, r.kind, b.rid, b.kind, bv)
		} else {
			fmt.Printf("%s\n  R%d %s %s\n  R%d %s %s\n  Sources A: %s\n  Sources B: %s\n", r.kind, a.rid, a.kind, av, b.rid, b.kind, bv, relationSource(a.source), relationSource(b.source))
		}
	}
	keys := []string{"CO_OBSERVED", "SHARED_INDICATOR", "URL_HOST"}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Printf("%-18s %d\n", k, counts[k])
	}
	fmt.Printf("Total relations: %d\nDatabase changes: None\n", shown)
	fmt.Printf("Hidden relations: %d (use --all)\n", hidden)
	return nil
}

func relationSource(s string) string {
	s = strings.ReplaceAll(s, "Research database snapshot", "Investigation report")
	s = strings.ReplaceAll(s, "Approved for research; unverified", "")
	return strings.Join(strings.FieldsFunc(strings.TrimSpace(s), func(r rune) bool { return r == '\n' || r == '\r' }), "; ")
}
func RelationOption(s string) bool {
	return s == "" || s == "--all" || s == "CO_OBSERVED" || s == "URL_HOST" || s == "SHARED_INDICATOR"
}
