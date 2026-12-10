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

const diamondDiagram = `                     [ Adversary ]
                      /         \
                     /           \
        [ Capability ]         [ Infrastructure ]
                     \           /
                      \         /
                      [ Victim ]`

func runModelView(model string, args []string) error {
	if len(args) > 2 || len(args) == 2 && args[1] != "edit" {
		return fmt.Errorf("usage: kill chain [ID [edit]], diamond [ID [edit]], or kill diamond [ID [edit]]")
	}
	if len(args) > 0 {
		id, err := researchModelID(args[0])
		if err != nil {
			return err
		}
		if len(args) == 2 {
			return editResearchModels(os.Stdout, researchInput, id, model)
		}
		if model == "both" {
			return printResearchModels(os.Stdout, id)
		}
		title, entries, err := intelligence.ResearchModels(intelDB, id)
		if err != nil {
			return err
		}
		printModelCaseHeader(os.Stdout, id, title)
		printModelSection(os.Stdout, model, entries, true)
		return printAvailableModelSuggestions(os.Stdout, id, model, entries)
	}

	fmt.Println("SPIRAL / THREAT MODELS")
	if model == "both" {
		printModelSection(os.Stdout, "chain", nil, false)
		printModelSection(os.Stdout, "diamond", nil, false)
		fmt.Println("\nOpen a case with kill diamond ID.")
	} else {
		printModelSection(os.Stdout, model, nil, false)
		command := "diamond"
		if model == "chain" {
			command = "kill chain"
		}
		fmt.Printf("\nOpen a case with %s ID.\n", command)
	}
	return nil
}

func printModelSection(w io.Writer, model string, entries []intelligence.ResearchModelNote, showCase bool) {
	fields := intelligence.ResearchModelFields(model)
	if model == "chain" {
		fmt.Fprintln(w, "\nCYBER KILL CHAIN\n--------------------------------------------")
	} else {
		fmt.Fprintln(w, "\nDIAMOND MODEL\n--------------------------------------------")
		fmt.Fprintln(w, diamondDiagram)
		fmt.Fprintln(w)
	}
	if !showCase {
		if model == "chain" {
			for i, field := range fields {
				fmt.Fprintf(w, "  %d. %s\n", i+1, field.Label)
			}
			fmt.Fprintln(w, "\nUse lowercase field keys with hyphens, e.g. command-and-control.\nFramework by Lockheed Martin.")
		} else {
			fmt.Fprintln(w, "Model by Sergio Caltagirone, Andrew Pendergast and Christopher Betz.")
		}
		return
	}

	notes := make(map[string]intelligence.ResearchModelNote)
	for _, entry := range entries {
		if entry.Model == model {
			notes[entry.Field] = entry
		}
	}
	fmt.Fprintf(w, "  %-22s  %s\n", "Assessment area", "Status")
	fmt.Fprintln(w, "  ----------------------------------------")
	for _, field := range fields {
		note, ok := notes[field.Key]
		if !ok {
			fmt.Fprintf(w, "  %-22s  %s\n", field.Label, "unknown")
			continue
		}
		fmt.Fprintf(w, "  %-22s  %s\n    Evidence: %s\n", field.Label, note.Status, note.Note)
	}
}

func printModelCaseHeader(w io.Writer, id int64, title string) {
	fmt.Fprintf(w, "SPIRAL / RESEARCH / MODELS\nInvestigation %d  %s\n", id, strconv.QuoteToGraphic(title))
}

func researchModelID(value string) (int64, error) {
	id, err := strconv.ParseInt(value, 10, 64)
	if err != nil || id < 1 {
		return 0, fmt.Errorf("invalid investigation ID %q", value)
	}
	return id, nil
}

const researchModelsUsage = "research models ID [set MODEL FIELD STATUS NOTE | remove MODEL FIELD]"

func runResearchModels(value string) error {
	fields := strings.Fields(value)
	if len(fields) == 0 {
		return fmt.Errorf("usage: %s", researchModelsUsage)
	}
	id, err := researchModelID(fields[0])
	if err != nil {
		return err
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
	printModelCaseHeader(w, id, title)
	printModelSection(w, "chain", entries, true)
	printModelSection(w, "diamond", entries, true)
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
	return printAvailableModelSuggestions(w, id, "both", entries)
}

func printAvailableModelSuggestions(w io.Writer, id int64, model string, notes []intelligence.ResearchModelNote) error {
	suggestions, err := availableModelSuggestions(id, model, notes)
	if err != nil {
		return err
	}
	if len(suggestions) == 0 {
		return nil
	}
	fmt.Fprintln(w, "\nRESEARCH SUGGESTIONS / FOR REVIEW")
	for _, suggestion := range suggestions {
		fmt.Fprintf(w, "  %s/%s  %s\n    %s\n", suggestion.Model, suggestion.Field, suggestion.Status, suggestion.Note)
	}
	command := "kill diamond"
	if model == "chain" {
		command = "kill chain"
	} else if model == "diamond" {
		command = "diamond"
	}
	fmt.Fprintf(w, "\nOpen %s %d edit, type suggest to stage the drafts, then review and save.\n", command, id)
	return nil
}

func availableModelSuggestions(id int64, model string, notes []intelligence.ResearchModelNote) ([]intelligence.ResearchModelNote, error) {
	suggestions, err := intelligence.SuggestResearchModelNotes(intelDB, id)
	if err != nil {
		return nil, err
	}
	known := make(map[string]bool)
	for _, entry := range notes {
		known[entry.Model+"/"+entry.Field] = true
	}
	var available []intelligence.ResearchModelNote
	for _, suggestion := range suggestions {
		if (model == "both" || model == suggestion.Model) && !known[suggestion.Model+"/"+suggestion.Field] {
			available = append(available, suggestion)
		}
	}
	return available, nil
}
