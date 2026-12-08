package providers

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	sigma "github.com/bradleyjkemp/sigma-go"
	"github.com/bradleyjkemp/sigma-go/evaluator"
	"gopkg.in/yaml.v3"
)

func scanSigmaEvidence(ctx context.Context, view socView, label, extension string, ruleData, evidence []byte) error {
	extension = strings.ToLower(extension)
	if extension != ".json" && extension != ".jsonl" && extension != ".ndjson" {
		return fmt.Errorf("Sigma evidence must contain JSON or JSON Lines events (.json, .jsonl, .ndjson)")
	}
	rule, err := singleSigmaRule(ruleData)
	if err != nil {
		return err
	}
	matcher := evaluator.ForRule(rule)
	var matches []int
	count, total := 0, 0
	evaluate := func(event map[string]any) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if event == nil {
			return fmt.Errorf("event %d must be a JSON object", count+1)
		}
		count++
		result, err := matcher.Matches(ctx, event)
		if err != nil {
			return fmt.Errorf("evaluate Sigma at event %d: %s", count, globeNewsTitle(err.Error()))
		}
		if result.Match {
			total++
			if len(matches) < 25 {
				matches = append(matches, count)
			}
		}
		return nil
	}
	if err := readSigmaEvents(evidence, extension == ".json", evaluate); err != nil {
		return err
	}
	logsource := []string{}
	for _, field := range []struct{ name, value string }{
		{"category", rule.Logsource.Category}, {"product", rule.Logsource.Product}, {"service", rule.Logsource.Service},
	} {
		if field.value != "" {
			logsource = append(logsource, field.name+"="+globeNewsTitle(field.value))
		}
	}
	view.heading("AURORA SIGMA", label)
	view.text("", "Rule: "+globeNewsTitle(rule.Title))
	view.text("", "Expected log source: "+strings.Join(logsource, " · "))
	view.text("", fmt.Sprintf("Events checked: %d · Matches: %d · Shown: %d", count, total, len(matches)))
	for _, index := range matches {
		view.text("  ", fmt.Sprintf("Event #%d", index))
	}
	return nil
}

func singleSigmaRule(data []byte) (sigma.Rule, error) {
	var rule sigma.Rule
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	if err := decoder.Decode(&rule); err != nil {
		return rule, fmt.Errorf("invalid Sigma rule: %s", globeNewsTitle(err.Error()))
	}
	var extra yaml.Node
	if err := decoder.Decode(&extra); err != io.EOF {
		return rule, fmt.Errorf("supply exactly one Sigma YAML document")
	}
	source := rule.Logsource
	if rule.Title == "" || (source.Category == "" && source.Product == "" && source.Service == "") ||
		len(rule.Detection.Conditions) == 0 || len(rule.Detection.Searches) == 0 {
		return rule, fmt.Errorf("Sigma requires a title, logsource, field selections and detection condition")
	}
	if _, ok := rule.AdditionalFields["correlation"]; ok || rule.Detection.Timeframe != 0 {
		return rule, fmt.Errorf("Sigma correlation and timeframes are outside single-event evaluation")
	}
	for _, condition := range rule.Detection.Conditions {
		if condition.Aggregation != nil {
			return rule, fmt.Errorf("Sigma aggregations are outside single-event evaluation")
		}
	}
	for _, search := range rule.Detection.Searches {
		if len(search.Keywords) > 0 {
			return rule, fmt.Errorf("Sigma keyword-only selections require a field mapping")
		}
		for _, fields := range search.EventMatchers {
			for _, field := range fields {
				for _, modifier := range field.Modifiers {
					switch modifier {
					case "contains", "startswith", "endswith", "all", "re":
					default:
						return rule, fmt.Errorf("unsupported Sigma field modifier %q", modifier)
					}
				}
			}
		}
	}
	return rule, nil
}

func readSigmaEvents(data []byte, singleJSON bool, evaluate func(map[string]any) error) error {
	data = bytes.TrimSpace(bytes.TrimPrefix(data, []byte{0xef, 0xbb, 0xbf}))
	decoder := json.NewDecoder(bytes.NewReader(data))
	readEvent := func() error {
		var event map[string]any
		if err := decoder.Decode(&event); err != nil {
			return fmt.Errorf("invalid event JSON: %w", err)
		}
		return evaluate(event)
	}
	if len(data) == 0 {
		return nil
	}
	if singleJSON && data[0] == '[' {
		if _, err := decoder.Token(); err != nil {
			return err
		}
		for decoder.More() {
			if err := readEvent(); err != nil {
				return err
			}
		}
		if _, err := decoder.Token(); err != nil {
			return fmt.Errorf("incomplete JSON event array: %w", err)
		}
	} else if singleJSON {
		if err := readEvent(); err != nil {
			return err
		}
	} else {
		for decoder.More() {
			if err := readEvent(); err != nil {
				return err
			}
		}
	}
	if _, err := decoder.Token(); err != io.EOF {
		return fmt.Errorf("unexpected data after the JSON events")
	}
	return nil
}
