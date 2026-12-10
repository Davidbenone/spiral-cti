// Package mitre provides a compact, offline ATT&CK Enterprise index.
package mitre

import (
	_ "embed"
	"encoding/json"
	"strings"
	"sync"
)

//go:embed catalog.json
var catalogJSON []byte

type Catalog struct {
	Version    string
	Tactics    []Tactic
	Techniques map[string]Technique
	License    string
}

type Tactic struct {
	ID         string
	Name       string
	Techniques []string
}

type Technique struct {
	Name     string
	Tactics  []string
	Children []string
}

var load = sync.OnceValues(func() (*Catalog, error) {
	var catalog Catalog
	if err := json.Unmarshal(catalogJSON, &catalog); err != nil {
		return nil, err
	}
	return &catalog, nil
})

// Load decodes the index on first use. Callers must treat it as read-only.
func Load() (*Catalog, error) { return load() }

func URL(id string) string {
	return "https://attack.mitre.org/techniques/" + strings.ReplaceAll(id, ".", "/") + "/"
}
