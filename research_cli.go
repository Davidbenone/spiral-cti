package main

import (
	"bufio"
	"fmt"
	"strconv"
	"strings"

	"spiral/internal/intelligence"
)

var researchInput *bufio.Scanner

func showResearchHelp() {
	fmt.Println()
	fmt.Println(red + "RESEARCH INTELLIGENCE" + reset)
	fmt.Println("------------------------------------------------------------")
	fmt.Println("  research import <path>")
	fmt.Println("  research import public <path>")
	fmt.Println("  research import private <path>")
	fmt.Println("  research import confidential <path>")
	fmt.Println("  research list")
	fmt.Println("  research show <id>")
	fmt.Println("  research delete <id>")
	fmt.Println("  aurora research <id> [rule-name]")
	fmt.Println("  research rename <id> <title>")
	fmt.Println("  research extract <id> [--evidence <id>] [--all|--context]")
	fmt.Println("  research review <id> [--all|--context]")
	fmt.Println("  research approve <id> <candidate-key>")
	fmt.Println("  research reject <id> <candidate-key>")
	fmt.Println("  research indicators <id>")
	fmt.Println("  research assess <id> [--batch]")
	fmt.Println("  research approve <id> --select")
	fmt.Println("  research overview <id>")
	fmt.Println("  research attack <id> [set <technique> <status> <note> | remove <technique>]")
	fmt.Println("  " + researchModelsUsage)
	fmt.Println("  research correlate <id>")
	fmt.Println("  research relations <id>")
	fmt.Println("  research assessments <id>")
	fmt.Println("  research history <id>")
	fmt.Println("  research evidence <id>")
	fmt.Println("  research attach <id> <path>")
	fmt.Println("  research scan <id> <folder>")
	fmt.Println("  research verify <id>")
	fmt.Println("  research missing <id>")
	fmt.Println("  research detach <id> <evidence-id> [--confirm]")
	fmt.Println("  research relocate <id> <path>")
	fmt.Println("  research update <id> <path>")
	fmt.Println("  research stats")
	fmt.Println("  research help")
	fmt.Println()
}

func handleResearch(input string) {
	parts := strings.SplitN(strings.TrimSpace(input), " ", 2)

	action := strings.ToLower(parts[0])
	value := ""

	if len(parts) == 2 {
		value = strings.TrimSpace(parts[1])
	}

	var err error

	switch action {

	case "help", "":
		updateSpiral()
		showResearchHelp()

	case "import":
		if value == "" {
			fmt.Println("Usage: research import <path>")
			return
		}

		classification := "PRIVATE"

		for _, level := range []string{
			"public",
			"private",
			"confidential",
		} {
			if strings.HasPrefix(
				strings.ToLower(value),
				level+" ",
			) {
				classification = strings.ToUpper(level)
				value = strings.TrimSpace(
					value[len(level)+1:],
				)
				break
			}
		}

		if value == "" {
			fmt.Println("[!] Missing research file path.")
			return
		}

		updateSpiral()

		err = intelligence.ImportResearch(
			intelDB,
			value,
			classification,
		)

	case "attack":
		err = runResearchMITRE(value)

	case "models":
		err = runResearchModels(value)

	case "list":
		updateSpiral()
		err = intelligence.ListResearch(intelDB)

	case "stats":
		updateSpiral()
		err = intelligence.ResearchStats(intelDB)

	case "rename":
		args := strings.SplitN(value, " ", 2)

		if len(args) != 2 {
			fmt.Println(
				"Usage: research rename <id> <title>",
			)
			return
		}

		id, parseErr := strconv.ParseInt(args[0], 10, 64)

		if parseErr != nil || id <= 0 {
			fmt.Println("[!] Invalid research ID.")
			return
		}

		title := strings.Trim(
			strings.TrimSpace(args[1]),
			"\"",
		)

		if title == "" {
			fmt.Println("[!] Missing research title.")
			return
		}

		updateSpiral()

		err = intelligence.RenameResearch(
			intelDB,
			id,
			title,
		)

	case "attach", "scan", "relocate", "update":
		args := strings.SplitN(value, " ", 2)
		if len(args) != 2 || strings.TrimSpace(args[1]) == "" {
			fmt.Println("Usage: research " + action + " <id> <path>")
			return
		}
		id, parseErr := strconv.ParseInt(args[0], 10, 64)
		if parseErr != nil || id <= 0 {
			fmt.Println("[!] Invalid research ID.")
			return
		}
		updateSpiral()
		switch action {
		case "attach":
			err = intelligence.AttachEvidence(intelDB, id, args[1])
		case "scan":
			err = intelligence.ScanEvidence(intelDB, id, args[1])
		case "update":
			err = intelligence.UpdateResearch(intelDB, id, args[1])
		case "relocate":
			err = intelligence.RelocateResearch(intelDB, id, args[1])
		}
	case "extract", "review":
		args := strings.Fields(value)
		if len(args) == 0 {
			fmt.Println("Missing research ID")
			return
		}
		id, e := strconv.ParseInt(args[0], 10, 64)
		if e != nil || id <= 0 {
			fmt.Println("Invalid research ID")
			return
		}
		var eid int64
		mode := ""
		for i := 1; i < len(args); i++ {
			switch args[i] {
			case "--all", "--context":
				if mode != "" {
					fmt.Println("Duplicate mode")
					return
				}
				mode = args[i]
			case "--evidence":
				if eid != 0 || i+1 >= len(args) {
					fmt.Println("Invalid evidence option")
					return
				}
				i++
				eid, e = strconv.ParseInt(args[i], 10, 64)
				if e != nil || eid <= 0 {
					fmt.Println("Invalid evidence ID")
					return
				}
			default:
				fmt.Println("Unknown option")
				return
			}
		}
		updateSpiral()
		err = intelligence.ExtractMode(intelDB, id, eid, mode, action == "review")
	case "approve", "reject":
		args := strings.Fields(value)
		if len(args) != 2 {
			fmt.Println("Usage: research " + action + " <id> <candidate-key>")
			return
		}
		id, e := strconv.ParseInt(args[0], 10, 64)
		if e != nil || id <= 0 {
			fmt.Println("Invalid research ID")
			return
		}
		updateSpiral()
		if action == "approve" && args[1] == "--select" {
			err = approveInteractive(id)
		} else {
			err = intelligence.DecideCandidate(intelDB, id, args[1], action)
		}
	case "correlate", "relations", "graph":
		args := strings.Fields(value)
		if len(args) < 1 || len(args) > 2 {
			fmt.Println("Invalid arguments")
			return
		}
		option := ""
		if len(args) == 2 {
			option = args[1]
			if option != "--all" {
				option = strings.ToUpper(option)
			}
		}
		if !intelligence.RelationOption(option) {
			fmt.Println("Invalid relation filter")
			return
		}
		id, e := strconv.ParseInt(args[0], 10, 64)
		if e != nil || id <= 0 {
			fmt.Println("Invalid research ID")
			return
		}
		updateSpiral()
		err = intelligence.Relations(intelDB, id, action == "graph", option)
	case "indicators", "assessments", "history", "assess", "overview":
		args := strings.Fields(value)
		if len(args) == 0 || len(args) > 2 || (len(args) == 2 && (action != "assess" || args[1] != "--batch")) {
			fmt.Println("Invalid arguments")
			return
		}
		id, e := strconv.ParseInt(args[0], 10, 64)
		if e != nil || id <= 0 {
			fmt.Println("Invalid research ID")
			return
		}
		updateSpiral()
		if action == "assess" {
			err = assessInteractive(id, len(args) == 2)
		} else if action == "overview" {
			err = intelligence.Overview(intelDB, id)
		} else {
			err = intelligence.ListAssessments(intelDB, id, action == "history")
		}
	case "delete":
		id, parseErr := strconv.ParseInt(value, 10, 64)
		if parseErr != nil || id <= 0 {
			fmt.Println("Usage: research delete <id>")
			return
		}
		var deleted bool
		deleted, err = intelligence.DeleteResearch(intelDB, id, func(title string) bool {
			fmt.Printf("Permanently delete investigation %d (%q) and its local records? [y/N]: ", id, title)
			return researchInput != nil && researchInput.Scan() &&
				strings.EqualFold(strings.TrimSpace(researchInput.Text()), "y")
		})
		if err == nil {
			if deleted {
				fmt.Printf("[+] Investigation %d deleted. Original files preserved.\n", id)
			} else {
				fmt.Println("Deletion cancelled.")
			}
		}
	case "detach":
		args := strings.Fields(value)
		if len(args) < 2 || len(args) > 3 || (len(args) == 3 && args[2] != "--confirm") {
			fmt.Println("Usage: research detach <id> <evidence-id> [--confirm]")
			return
		}
		id, e := strconv.ParseInt(args[0], 10, 64)
		eid, e2 := strconv.ParseInt(args[1], 10, 64)
		if e != nil || e2 != nil || id <= 0 || eid <= 0 {
			fmt.Println("[!] Invalid ID")
			return
		}
		updateSpiral()
		err = intelligence.DetachEvidence(intelDB, id, eid, len(args) == 3)
	case "show", "evidence", "verify", "missing":
		id, parseErr := strconv.ParseInt(value, 10, 64)

		if parseErr != nil || id <= 0 {
			fmt.Println("[!] Invalid research ID.")
			return
		}

		updateSpiral()

		switch action {

		case "show":
			err = intelligence.ShowResearch(intelDB, id)

		case "evidence":
			err = intelligence.ResearchEvidence(intelDB, id)
		case "missing":
			err = intelligence.MissingEvidence(intelDB, id)
		case "verify":
			err = intelligence.VerifyEvidence(intelDB, id)
		}

	default:
		fmt.Println(
			red + "[!] Unknown research command." + reset,
		)

		fmt.Println(
			"Type 'research help' for available commands.",
		)
	}

	if err != nil {
		fmt.Println(red+"[!] Research error:"+reset, err)
	}

	fmt.Println()
}

func assessInteractive(id int64, batch bool) error {
	targets, err := intelligence.AssessmentTargets(intelDB, id)
	if err != nil {
		return err
	}
	if len(targets) == 0 {
		fmt.Println("No approved indicators.")
		return nil
	}
	for i, t := range targets {
		fmt.Printf("%d. %s\n", i+1, t.Display)
	}
	ask := func(prompt string) (string, bool) {
		fmt.Print(prompt)
		if researchInput == nil || !researchInput.Scan() {
			return "", false
		}
		v := strings.TrimSpace(researchInput.Text())
		return v, !strings.EqualFold(v, "cancel")
	}
	prompt := "Select indicator (or cancel): "
	if batch {
		prompt = "Select indicators (comma-separated, same assessment and rationale; or cancel): "
	}
	v, ok := ask(prompt)
	if !ok {
		return nil
	}
	indices, e := parseSelection(v, len(targets))
	if e != nil {
		return e
	}
	if !batch && len(indices) != 1 {
		return fmt.Errorf("select one indicator")
	}
	var ids []int64
	for _, n := range indices {
		ids = append(ids, targets[n].ID)
	}
	status, ok := ask("Assessment (UNVERIFIED/SUSPICIOUS/MALICIOUS/BENIGN/INCONCLUSIVE): ")
	if !ok {
		return nil
	}
	v, ok = ask("Confidence (0-100): ")
	if !ok {
		return nil
	}
	confidence, e := strconv.Atoi(v)
	if e != nil {
		return fmt.Errorf("invalid confidence")
	}
	reason, ok := ask("Rationale (no credentials): ")
	if !ok {
		return nil
	}
	for _, n := range indices {
		fmt.Printf("%s | %s | %d%%\n", targets[n].Display, intelligence.AssessmentColor(status), confidence)
	}
	v, ok = ask("Save assessment? (yes/no): ")
	if !ok || !strings.EqualFold(v, "yes") {
		fmt.Println("Cancelled.")
		return nil
	}
	return intelligence.RecordAssessmentBatch(intelDB, id, ids, status, confidence, reason)
}

func parseSelection(v string, max int) ([]int, error) {
	var out []int
	seen := map[int]bool{}
	for _, part := range strings.Split(v, ",") {
		n, e := strconv.Atoi(strings.TrimSpace(part))
		if e != nil || n < 1 || n > max || seen[n] {
			return nil, fmt.Errorf("invalid or duplicate selection")
		}
		seen[n] = true
		out = append(out, n-1)
	}
	return out, nil
}
func approveInteractive(id int64) error {
	cs, e := intelligence.PendingCandidates(intelDB, id)
	if e != nil {
		return e
	}
	if len(cs) == 0 {
		fmt.Println("No pending non-contextual candidates.")
		return nil
	}
	for i, c := range cs {
		fmt.Printf("%d. %s\n", i+1, c.Display)
	}
	fmt.Print("Select candidates (comma-separated or cancel): ")
	if researchInput == nil || !researchInput.Scan() {
		return nil
	}
	v := strings.TrimSpace(researchInput.Text())
	if strings.EqualFold(v, "cancel") {
		return nil
	}
	ns, e := parseSelection(v, len(cs))
	if e != nil {
		return e
	}
	var keys []string
	for _, n := range ns {
		keys = append(keys, cs[n].Key)
		fmt.Println(cs[n].Display)
	}
	fmt.Print("Approve selected candidates? (yes/no): ")
	if !researchInput.Scan() || !strings.EqualFold(strings.TrimSpace(researchInput.Text()), "yes") {
		return nil
	}
	return intelligence.ApproveSelection(intelDB, id, keys)
}
