package main

import (
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"spiral/internal/intelligence"
	"spiral/internal/mitre"
)

func printKillChain(w io.Writer) {
	fmt.Fprintln(w, "CYBER KILL CHAIN")
	for i, field := range intelligence.ResearchModelFields("chain") {
		if i > 0 {
			fmt.Fprintln(w, "      |\n      v")
		}
		fmt.Fprintf(w, "  %d. %-22s  %s\n", i+1, field.Label, field.Key)
	}
	fmt.Fprintln(w, "\nSource: Lockheed Martin Cyber Kill Chain framework.")
}

func printDiamond(w io.Writer) {
	fmt.Fprintln(w, `DIAMOND MODEL OF INTRUSION ANALYSIS

                     [Adversary]
                    /           \
          [Capability]     [Infrastructure]
                    \           /
                      [Victim]

  Fields: adversary, capability, infrastructure, victim
  Record evidence for each field you can assess.

Source: Sergio Caltagirone, Andrew Pendergast and Christopher Betz.`)
}

const researchModelsUsage = "research models ID [set MODEL FIELD STATUS NOTE | remove MODEL FIELD]"

func runResearchModels(value string) error {
	fields := strings.Fields(value)
	if len(fields) == 0 {
		return fmt.Errorf("usage: %s", researchModelsUsage)
	}
	id, err := strconv.ParseInt(fields[0], 10, 64)
	if err != nil || id < 1 {
		return fmt.Errorf("invalid investigation ID %q", fields[0])
	}
	if len(fields) == 1 {
		return printResearchModels(os.Stdout, id)
	}
	switch strings.ToLower(fields[1]) {
	case "set":
		if len(fields) < 6 {
			return fmt.Errorf("usage: research models ID set chain|diamond FIELD suspected|confirmed NOTE")
		}
		err := intelligence.SetResearchModelNote(intelDB, id, intelligence.ResearchModelNote{
			Model: fields[2], Field: fields[3], Status: fields[4], Note: strings.Join(fields[5:], " "),
		})
		if err != nil {
			return err
		}
		fmt.Printf("Saved %s / %s for investigation %d.\n", strings.ToLower(fields[2]), strings.ToLower(fields[3]), id)
	case "remove":
		if len(fields) != 4 {
			return fmt.Errorf("usage: research models ID remove chain|diamond FIELD")
		}
		if err := intelligence.RemoveResearchModelNote(intelDB, id, fields[2], fields[3]); err != nil {
			return err
		}
		fmt.Printf("Removed %s / %s from investigation %d.\n", strings.ToLower(fields[2]), strings.ToLower(fields[3]), id)
	default:
		return fmt.Errorf("usage: %s", researchModelsUsage)
	}
	return nil
}

func printResearchModels(w io.Writer, id int64) error {
	title, entries, err := intelligence.ResearchModels(intelDB, id)
	if err != nil {
		return err
	}
	catalog, err := mitre.Load()
	if err != nil {
		return err
	}
	fmt.Fprintf(w, "SPIRAL / RESEARCH / MODELS\nInvestigation %d  %s\n", id, strconv.QuoteToGraphic(title))
	for _, model := range []struct{ key, title string }{
		{"chain", "CYBER KILL CHAIN"},
		{"diamond", "DIAMOND MODEL"},
	} {
		fmt.Fprintln(w, "\n"+model.title)
		notes := make(map[string]intelligence.ResearchModelNote)
		for _, entry := range entries {
			if entry.Model == model.key {
				notes[entry.Field] = entry
			}
		}
		for _, field := range intelligence.ResearchModelFields(model.key) {
			note, ok := notes[field.Key]
			if !ok {
				fmt.Fprintf(w, "  %-22s unknown\n", field.Label)
				continue
			}
			fmt.Fprintf(w, "  %-22s %s\n    Evidence: %s\n", field.Label, note.Status, note.Note)
		}
	}
	fmt.Fprintln(w, "\nMITRE ATT&CK")
	linked := false
	for _, entry := range entries {
		if entry.Model != "attack" {
			continue
		}
		linked = true
		name := catalog.Techniques[entry.Field].Name
		if name == "" {
			name = "Not in this catalog version"
		}
		fmt.Fprintf(w, "  %-10s %-9s %s\n    Evidence: %s\n", entry.Field, entry.Status, name, entry.Note)
	}
	if !linked {
		fmt.Fprintln(w, "  No ATT&CK techniques recorded.")
	}
	return nil
}
