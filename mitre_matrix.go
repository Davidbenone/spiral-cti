package main

import (
	"fmt"
	"strings"

	"spiral/internal/mitre"
)

type mitreMatrix struct {
	catalog               *mitre.Catalog
	column, row           int
	firstColumn, firstRow int
	columns, rows, cell   int
	detail                string
	parent                string
	child, firstChild     int
}

func (m *mitreMatrix) render(width, height int) string {
	width, height = max(1, width), max(1, height)
	if width < 24 || height < 7 {
		return fitMITRE("Resize terminal or press q", width)
	}
	if m.detail != "" {
		return m.renderDetail(width, height)
	}

	m.columns = min(len(m.catalog.Tactics), max(1, width/28))
	m.cell = width / m.columns
	m.rows = height - 5
	m.firstColumn = max(0, min(m.firstColumn, m.column))
	m.firstColumn = max(m.firstColumn, m.column-m.columns+1)
	m.firstColumn = min(m.firstColumn, len(m.catalog.Tactics)-m.columns)
	m.firstRow = max(0, min(m.firstRow, m.row))
	m.firstRow = max(m.firstRow, m.row-m.rows+1)

	var b strings.Builder
	fmt.Fprintf(&b, "%s\r\n", fitMITRE("MITRE ATT&CK Enterprise v"+m.catalog.Version, width))
	fmt.Fprintf(&b, "%s\r\n", fitMITRE(fmt.Sprintf("Tactics %d-%d / %d", m.firstColumn+1, m.firstColumn+m.columns, len(m.catalog.Tactics)), width))
	fmt.Fprintf(&b, "%s\r\n", fitMITRE("Arrows/WASD  Enter/click  Esc/q", width))
	for i := m.firstColumn; i < m.firstColumn+m.columns; i++ {
		prefix := "  "
		if i == m.column {
			prefix = "* "
		}
		fmt.Fprintf(&b, "%-*s", m.cell, fitMITRE(prefix+m.catalog.Tactics[i].Name, m.cell-1))
	}
	b.WriteString("\r\n" + strings.Repeat("-", min(width, m.cell*m.columns)) + "\r\n")
	for y := 0; y < m.rows; y++ {
		if y > 0 {
			b.WriteString("\r\n")
		}
		row := m.firstRow + y
		for i := m.firstColumn; i < m.firstColumn+m.columns; i++ {
			ids := m.catalog.Tactics[i].Techniques
			label := ""
			if row < len(ids) {
				prefix := "  "
				if i == m.column && row == m.row {
					prefix = "> "
				}
				id := ids[row]
				label = fitMITRE(prefix+id+" "+m.catalog.Techniques[id].Name, m.cell-1)
			}
			fmt.Fprintf(&b, "%-*s", m.cell, label)
		}
	}
	return b.String()
}

func (m *mitreMatrix) renderDetail(width, height int) string {
	technique := m.catalog.Techniques[m.detail]
	m.rows = max(1, height-5)
	m.firstChild = max(0, min(m.firstChild, m.child))
	m.firstChild = max(m.firstChild, m.child-m.rows+1)
	var tactics []string
	for _, tactic := range m.catalog.Tactics {
		for _, id := range technique.Tactics {
			if id == tactic.ID {
				tactics = append(tactics, tactic.Name)
			}
		}
	}
	lines := []string{
		"MITRE ATT&CK / TECHNIQUE",
		m.detail + "  " + technique.Name,
		"Tactics: " + strings.Join(tactics, ", "),
		mitre.URL(m.detail),
		"Esc: back   q: exit",
	}
	if len(technique.Children) > 0 {
		lines[4] = "Arrows/Enter or click  Esc/q"
	}
	for i := m.firstChild; i < min(len(technique.Children), m.firstChild+m.rows); i++ {
		id := technique.Children[i]
		prefix := "  "
		if i == m.child {
			prefix = "> "
		}
		lines = append(lines, prefix+id+"  "+m.catalog.Techniques[id].Name)
	}
	for i := range lines {
		lines[i] = fitMITRE(lines[i], width)
	}
	return strings.Join(lines, "\r\n")
}

func (m *mitreMatrix) input(key string) bool {
	key = strings.ToLower(key)
	if key == "q" || key == "esc" && m.detail == "" {
		return true
	}
	if m.detail != "" {
		m.detailInput(key)
		return false
	}
	switch key {
	case "left", "a":
		m.column = max(0, m.column-1)
	case "right", "d":
		m.column = min(len(m.catalog.Tactics)-1, m.column+1)
	case "up", "w":
		m.row--
	case "down", "s":
		m.row++
	}
	m.row = min(max(0, m.row), len(m.catalog.Tactics[m.column].Techniques)-1)
	if key == "\r" || key == "\n" {
		m.detail = m.catalog.Tactics[m.column].Techniques[m.row]
	}
	var x, y int
	if n, _ := fmt.Sscanf(key, "!%d,%d", &x, &y); n == 2 && m.cell > 0 && x > 0 && y >= 4 {
		column := (x - 1) / m.cell
		if column < m.columns {
			column += m.firstColumn
			row := m.firstRow + y - 6
			ids := m.catalog.Tactics[column].Techniques
			if y == 4 {
				m.column, m.row = column, 0
			} else if row >= 0 && y >= 6 && y < 6+m.rows && row < len(ids) {
				m.column, m.row, m.detail = column, row, ids[row]
			}
		}
	}
	return false
}

func (m *mitreMatrix) detailInput(key string) {
	if key == "esc" {
		m.detail, m.parent = m.parent, ""
		m.child, m.firstChild = 0, 0
		return
	}
	children := m.catalog.Techniques[m.detail].Children
	if len(children) == 0 {
		return
	}
	var x, y int
	switch key {
	case "up", "w":
		m.child = max(0, m.child-1)
	case "down", "s":
		m.child = min(len(children)-1, m.child+1)
	case "\r", "\n":
		m.parent, m.detail = m.detail, children[m.child]
		m.child, m.firstChild = 0, 0
	default:
		if n, _ := fmt.Sscanf(key, "!%d,%d", &x, &y); n == 2 && x > 0 && y >= 6 && y < 6+m.rows {
			if child := m.firstChild + y - 6; child < len(children) {
				m.parent, m.detail = m.detail, children[child]
				m.child, m.firstChild = 0, 0
			}
		}
	}
}

func fitMITRE(text string, width int) string {
	// Normalize catalog text before writing it to a terminal.
	text = strings.Map(func(r rune) rune {
		if r < 32 || r > 126 {
			return '?'
		}
		return r
	}, text)
	if len(text) > width {
		if width > 3 {
			return text[:width-3] + "..."
		}
		return text[:width]
	}
	return text
}
