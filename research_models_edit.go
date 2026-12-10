package main

import (
	"bufio"
	"cmp"
	"fmt"
	"io"
	"strconv"
	"strings"

	"spiral/internal/intelligence"
)

type modelEditField struct {
	model string
	intelligence.ResearchModelField
}

func editResearchModels(w io.Writer, input *bufio.Scanner, id int64, model string) error {
	if input == nil {
		return fmt.Errorf("the editor needs terminal input")
	}
	title, entries, err := intelligence.ResearchModels(intelDB, id)
	if err != nil {
		return err
	}

	var fields []modelEditField
	whenOpened := make(map[string]intelligence.ResearchModelNote)
	draft := make(map[string]intelligence.ResearchModelNote)
	for _, kind := range []string{"chain", "diamond"} {
		if model == kind || model == "both" {
			for _, field := range intelligence.ResearchModelFields(kind) {
				fields = append(fields, modelEditField{model: kind, ResearchModelField: field})
			}
		}
	}
	for _, entry := range entries {
		whenOpened[entry.Model+"/"+entry.Field] = entry
	}

	printModelCaseHeader(w, id, title)
	fmt.Fprintln(w, "\nEDIT ASSESSMENTS")
	fmt.Fprintln(w, "Type suggest to prepare drafts from Research.")
	for {
		fmt.Fprintln(w)
		for index, field := range fields {
			key := field.model + "/" + field.Key
			status := whenOpened[key].Status
			if status == "" {
				status = "unknown"
			}
			if pending, ok := draft[key]; ok {
				status = pending.Status + " (unsaved)"
			}
			fmt.Fprintf(w, "  %2d. %-30s %s\n", index+1, field.model+"/"+field.Label, status)
		}
		fmt.Fprint(w, "\nChoose a number or field key, type 'field status note', or enter save/cancel: ")
		if !input.Scan() {
			fmt.Fprintln(w, "\nEdit cancelled.")
			return input.Err()
		}
		line := strings.TrimSpace(input.Text())
		switch strings.ToLower(line) {
		case "cancel":
			fmt.Fprintln(w, "Edit cancelled.")
			return nil
		case "suggest":
			suggestions, err := availableModelSuggestions(id, model, entries)
			if err != nil {
				fmt.Fprintln(w, "[!] Could not suggest notes:", err)
				continue
			}
			count := 0
			for _, suggestion := range suggestions {
				key := suggestion.Model + "/" + suggestion.Field
				if _, exists := draft[key]; exists {
					continue
				}
				draft[key] = suggestion
				count++
				fmt.Fprintf(w, "Draft %s: %s\n", key, suggestion.Note)
			}
			if count == 0 {
				fmt.Fprintln(w, "No new suggestions for the empty fields.")
			} else {
				fmt.Fprintf(w, "Prepared %d draft(s). Review the notes and type save when ready.\n", count)
			}
			continue
		case "save":
			if len(draft) == 0 {
				fmt.Fprintln(w, "No changes to save.")
				return nil
			}
			var edits []intelligence.ResearchModelEdit
			for _, field := range fields {
				key := field.model + "/" + field.Key
				if pending, ok := draft[key]; ok {
					edit := intelligence.ResearchModelEdit{After: pending}
					if original, exists := whenOpened[key]; exists {
						edit.Before = &original
					}
					edits = append(edits, edit)
				}
			}
			if err := intelligence.SaveResearchModelEdits(intelDB, id, edits); err != nil {
				fmt.Fprintln(w, "[!] Could not save:", err)
				continue
			}
			fmt.Fprintf(w, "Saved %d assessment(s) for investigation %d.\n", len(edits), id)
			return nil
		case "":
			continue
		}

		parts := strings.Fields(line)
		field, ok := findModelEditField(fields, parts[0])
		if !ok {
			fmt.Fprintln(w, "Choose a field number or a key such as delivery or diamond/infrastructure.")
			continue
		}
		key := field.model + "/" + field.Key
		current := whenOpened[key]
		if pending, exists := draft[key]; exists {
			current = pending
		}

		var status, note string
		switch {
		case len(parts) == 1:
			if current.Note != "" {
				fmt.Fprintln(w, "Current evidence:", current.Note)
			}
			fmt.Fprintf(w, "Status [1: suspected, 2: confirmed; Enter keeps %s]: ", cmp.Or(current.Status, "unknown"))
			if !input.Scan() {
				fmt.Fprintln(w, "\nEdit cancelled.")
				return input.Err()
			}
			status = strings.ToLower(strings.TrimSpace(input.Text()))
			switch status {
			case "1":
				status = "suspected"
			case "2":
				status = "confirmed"
			case "":
				status = current.Status
			}
			if status != "suspected" && status != "confirmed" {
				fmt.Fprintln(w, "Choose suspected or confirmed.")
				continue
			}
			fmt.Fprint(w, "Evidence note [Enter keeps the current note]: ")
			if !input.Scan() {
				fmt.Fprintln(w, "\nEdit cancelled.")
				return input.Err()
			}
			note = strings.TrimSpace(input.Text())
			if note == "" {
				note = current.Note
			}
		case len(parts) >= 3:
			status, note = parts[1], strings.Join(parts[2:], " ")
		default:
			fmt.Fprintln(w, "Enter a field key, status and evidence note.")
			continue
		}
		entry, err := intelligence.ValidateResearchModelNote(intelligence.ResearchModelNote{
			Model: field.model, Field: field.Key, Status: status, Note: note,
		})
		if err != nil {
			fmt.Fprintln(w, "[!]", err)
			continue
		}
		if entry == whenOpened[key] {
			delete(draft, key)
		} else {
			draft[key] = entry
		}
	}
}

func findModelEditField(fields []modelEditField, key string) (modelEditField, bool) {
	key = strings.ToLower(key)
	if number, err := strconv.Atoi(key); err == nil && number > 0 && number <= len(fields) {
		return fields[number-1], true
	}
	for _, field := range fields {
		if key == field.Key || key == field.model+"/"+field.Key {
			return field, true
		}
	}
	return modelEditField{}, false
}
