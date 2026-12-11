package main

import (
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"
	"strings"

	"spiral/internal/intelligence"
	"spiral/internal/mitre"
)

func runMITRE(args []string) error {
	catalog, err := mitre.Load()
	if err != nil {
		return err
	}
	if len(args) > 1 {
		return fmt.Errorf("usage: mitre [TECHNIQUE-ID | --plain | --license]")
	}
	if len(args) == 1 {
		switch strings.ToLower(args[0]) {
		case "--plain":
			printMITRE(os.Stdout, catalog)
		case "--license":
			fmt.Print(catalog.License)
		default:
			id := strings.ToUpper(args[0])
			if _, ok := catalog.Techniques[id]; !ok {
				return fmt.Errorf("unknown ATT&CK technique %q", id)
			}
			printMITRETechnique(os.Stdout, catalog, id)
		}
		return nil
	}

	if _, _, tty := globeTerminalSize(); !tty {
		printMITRE(os.Stdout, catalog)
		return nil
	}
	restoreOutput, err := globeOutputMode()
	if err != nil {
		printMITRE(os.Stdout, catalog)
		return nil
	}
	interrupt := make(chan os.Signal, 1)
	signal.Notify(interrupt, os.Interrupt)
	defer signal.Stop(interrupt)
	defer restoreOutput()
	readKey, restoreInput, err := globeInputMode()
	if err != nil {
		printMITRE(os.Stdout, catalog)
		return nil
	}
	defer restoreInput()

	fmt.Print("\x1b[?1049h\x1b[?25l\x1b[?1000h\x1b[?1006h")
	defer fmt.Print("\x1b[?1006l\x1b[?1000l\x1b[?25h\x1b[?1049l")

	view := mitreMatrix{catalog: catalog, styled: os.Getenv("NO_COLOR") == ""}
	var previous string
	for {
		select {
		case <-interrupt:
			return nil
		default:
		}
		width, height, _ := globeTerminalSize()
		frame := view.render(width, height)
		if frame != previous {
			fmt.Print("\x1b[H\x1b[2J", frame)
			previous = frame
		}
		key, err := readKey()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if strings.HasPrefix(key, "!") {
			newWidth, newHeight, _ := globeTerminalSize()
			if newWidth != width || newHeight != height {
				continue
			}
		}
		if view.input(key) {
			return nil
		}
	}
}

func printMITRE(w io.Writer, catalog *mitre.Catalog) {
	fmt.Fprintf(w, "MITRE ATT&CK Enterprise v%s\n", catalog.Version)
	fmt.Fprintln(w, "See mitre --license for attribution and terms.")
	for _, tactic := range catalog.Tactics {
		fmt.Fprintf(w, "\n%s  %s\n", tactic.ID, tactic.Name)
		for _, id := range tactic.Techniques {
			fmt.Fprintf(w, "  %s  %s\n", id, catalog.Techniques[id].Name)
			for _, child := range catalog.Techniques[id].Children {
				fmt.Fprintf(w, "    %s  %s\n", child, catalog.Techniques[child].Name)
			}
		}
	}
}

func printMITRETechnique(w io.Writer, catalog *mitre.Catalog, id string) {
	technique := catalog.Techniques[id]
	fmt.Fprintf(w, "%s  %s\n", id, technique.Name)
	fmt.Fprintln(w, mitre.URL(id))
	for _, tactic := range catalog.Tactics {
		for _, ref := range technique.Tactics {
			if ref == tactic.ID {
				fmt.Fprintf(w, "Tactic: %s (%s)\n", tactic.Name, tactic.ID)
			}
		}
	}
	for _, child := range technique.Children {
		fmt.Fprintf(w, "  %s  %s\n", child, catalog.Techniques[child].Name)
	}
}

const researchAttackUsage = "research attack ID [suggest | accept TECHNIQUE | set TECHNIQUE STATUS NOTE | remove TECHNIQUE]"

func runResearchMITRE(value string) error {
	fields := strings.Fields(value)
	if len(fields) == 0 {
		return fmt.Errorf("usage: %s", researchAttackUsage)
	}
	id, err := strconv.ParseInt(fields[0], 10, 64)
	if err != nil || id < 1 {
		return fmt.Errorf("invalid investigation ID %q", fields[0])
	}
	if len(fields) == 1 {
		title, links, err := intelligence.ResearchTechniques(intelDB, id)
		if err != nil {
			return err
		}
		catalog, err := mitre.Load()
		if err != nil {
			return err
		}
		fmt.Printf("SPIRAL / RESEARCH / ATT&CK\nInvestigation %d  %s\n", id, strconv.QuoteToGraphic(title))
		if len(links) == 0 {
			fmt.Println("No ATT&CK techniques recorded.")
		}
		for _, link := range links {
			name := catalog.Techniques[link.ID].Name
			if name == "" {
				name = "Not in this catalog version"
			}
			fmt.Printf("\n%-10s %-9s %s\n  Evidence: %s\n", link.ID, link.Status, name, link.Note)
		}
		return nil
	}
	switch strings.ToLower(fields[1]) {
	case "suggest":
		if len(fields) != 2 {
			return fmt.Errorf("usage: research attack ID suggest")
		}
		title, suggestions, err := intelligence.SuggestResearchTechniques(intelDB, id)
		if err != nil {
			return err
		}
		fmt.Printf("SPIRAL / RESEARCH / ATT&CK SUGGESTIONS\nInvestigation %d  %s\n", id, strconv.QuoteToGraphic(title))
		if len(suggestions) == 0 {
			fmt.Println("No new ATT&CK suggestions from the case evidence.")
			return nil
		}
		catalog, err := mitre.Load()
		if err != nil {
			return err
		}
		for _, suggestion := range suggestions {
			fmt.Printf("\n%-10s %-9s %s\n  Evidence: %s\n", suggestion.ID, suggestion.Status, catalog.Techniques[suggestion.ID].Name, suggestion.Note)
			fmt.Printf("  Accept: research attack %d accept %s\n", id, suggestion.ID)
		}
	case "accept":
		if len(fields) != 3 {
			return fmt.Errorf("usage: research attack ID accept TECHNIQUE")
		}
		if err := intelligence.AcceptResearchTechnique(intelDB, id, fields[2]); err != nil {
			return err
		}
		fmt.Printf("Saved %s as suspected for investigation %d.\n", strings.ToUpper(fields[2]), id)
	case "set":
		if len(fields) < 5 {
			return fmt.Errorf("usage: research attack ID set TECHNIQUE suspected|confirmed NOTE")
		}
		if err := intelligence.SetResearchTechnique(intelDB, id, fields[2], fields[3], strings.Join(fields[4:], " ")); err != nil {
			return err
		}
		fmt.Printf("Saved %s for investigation %d.\n", strings.ToUpper(fields[2]), id)
	case "remove":
		if len(fields) != 3 {
			return fmt.Errorf("usage: research attack ID remove TECHNIQUE")
		}
		if err := intelligence.RemoveResearchTechnique(intelDB, id, fields[2]); err != nil {
			return err
		}
		fmt.Printf("Removed %s from investigation %d.\n", strings.ToUpper(fields[2]), id)
	default:
		return fmt.Errorf("usage: %s", researchAttackUsage)
	}
	return nil
}
