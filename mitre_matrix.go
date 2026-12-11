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
	width, childTop       int
	detail                string
	parent                string
	child, firstChild     int
	focus, styled         bool
}

func (m *mitreMatrix) render(width, height int) string {
	width, height = max(1, width), max(1, height)
	if width < 24 || height < 7 {
		m.width = 0
		return fitMITRE("Resize terminal or press q", width)
	}
	m.width = width
	if m.detail != "" {
		return m.renderDetail(width, height)
	}

	m.columns = min(len(m.catalog.Tactics), max(1, width/28))
	if m.focus {
		m.columns = 1
	}
	m.cell = width / m.columns
	m.rows = height - 5
	showSelection := height >= 9
	footerRows := 2
	if height >= 10 {
		footerRows++
	}
	if showSelection {
		m.rows -= footerRows
	}
	m.firstColumn = max(0, min(m.firstColumn, m.column))
	m.firstColumn = max(m.firstColumn, m.column-m.columns+1)
	m.firstColumn = min(m.firstColumn, len(m.catalog.Tactics)-m.columns)
	m.firstRow = max(0, min(m.firstRow, m.row))
	m.firstRow = max(m.firstRow, m.row-m.rows+1)

	visible := m.catalog.Tactics[m.firstColumn : m.firstColumn+m.columns]
	longest := 0
	for _, tactic := range visible {
		longest = max(longest, len(tactic.Techniques))
	}
	m.firstRow = min(m.firstRow, max(0, longest-m.rows))
	m.rows = min(m.rows, longest-m.firstRow)

	var b strings.Builder
	fmt.Fprintf(&b, "%s\r\n", fitMITRE("MITRE ATT&CK Enterprise v"+m.catalog.Version, width))
	fmt.Fprintf(&b, "%s\r\n", fitMITRE(fmt.Sprintf("Tactics %d-%d / %d", m.firstColumn+1, m.firstColumn+m.columns, len(m.catalog.Tactics)), width))
	view := "focus"
	if m.focus {
		view = "matrix"
	}
	controls := "Tab: " + view + "  Arrows/WASD  Enter/click  Esc/q"
	if len(controls) > width {
		controls = "Tab  Move  Open  Esc/q"
	}
	fmt.Fprintf(&b, "%s\r\n", controls)
	for i, tactic := range visible {
		selected := m.firstColumn+i == m.column
		prefix := "  "
		if selected {
			prefix = "* "
		}
		b.WriteString(m.matrixCell(prefix+tactic.Name, selected))
		if i+1 < len(visible) {
			b.WriteByte('|')
		}
	}
	divider := strings.Repeat(strings.Repeat("-", m.cell-1)+"+", m.columns)
	b.WriteString("\r\n" + strings.TrimSuffix(divider, "+") + "\r\n")
	for y := 0; y < m.rows; y++ {
		if y > 0 {
			b.WriteString("\r\n")
		}
		row := m.firstRow + y
		for i, tactic := range visible {
			ids := tactic.Techniques
			label := ""
			selected := m.firstColumn+i == m.column && row == m.row
			if row < len(ids) {
				prefix := "  "
				if selected {
					prefix = "> "
				}
				id := ids[row]
				label = prefix + id + " " + m.catalog.Techniques[id].Name
			}
			b.WriteString(m.matrixCell(label, selected))
			if i+1 < len(visible) {
				if row < len(ids) || row < len(visible[i+1].Techniques) {
					b.WriteByte('|')
				} else {
					b.WriteByte(' ')
				}
			}
		}
	}
	if showSelection {
		tactic := m.catalog.Tactics[m.column]
		id := tactic.Techniques[m.row]
		name := m.catalog.Techniques[id].Name
		lines := appendMITREWrapped(nil, id+"  "+name, width, 2)
		if len(lines) == 1 {
			lines = append(lines, fitMITRE(fmt.Sprintf("%s  [%d/%d]", tactic.Name, m.row+1, len(tactic.Techniques)), width))
		}
		if footerRows == 3 {
			b.WriteString("\r\n")
		}
		b.WriteString("\r\n" + strings.Join(lines, "\r\n"))
	}
	return b.String()
}

func (m *mitreMatrix) matrixCell(label string, selected bool) string {
	label = fitMITRE(label, m.cell-1)
	padding := strings.Repeat(" ", m.cell-1-len(label))
	if m.styled && selected {
		label = "\x1b[7m" + label + "\x1b[0m"
	}
	return label + padding
}

func (m *mitreMatrix) renderDetail(width, height int) string {
	technique := m.catalog.Techniques[m.detail]
	var tactics []string
	for _, tactic := range m.catalog.Tactics {
		for _, id := range technique.Tactics {
			if id == tactic.ID {
				tactics = append(tactics, tactic.Name)
			}
		}
	}
	lines := []string{"MITRE ATT&CK / TECHNIQUE"}
	// Keep room for the controls and a sub-technique on short screens.
	headerLimit := height - 2
	name := m.detail + "  " + technique.Name
	if len(name) <= width {
		lines = append(lines, name)
	} else {
		lines = append(lines, m.detail)
		lines = appendMITREWrapped(lines, technique.Name, width, headerLimit)
	}
	if len(lines) < headerLimit {
		lines = append(lines, "Tactics: "+strings.Join(tactics, ", "))
	}
	url := mitre.URL(m.detail)
	if len(lines)+(len(url)+width-1)/width <= headerLimit {
		lines = appendMITREWrapped(lines, url, width, headerLimit)
	}
	controls := "Esc: back   q: exit"
	if len(technique.Children) > 0 {
		controls = "Enter/click   Esc/q"
	}
	lines = append(lines, controls)
	m.childTop = len(lines) + 1
	m.rows = height - len(lines)
	if len(technique.Children) > 0 {
		m.firstChild = max(0, min(m.firstChild, m.child))
		m.firstChild = max(m.firstChild, m.child-m.rows+1)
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
	case "\t":
		m.focus = !m.focus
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
	if n, _ := fmt.Sscanf(key, "!%d,%d", &x, &y); n == 2 && x > 0 && x <= m.width && y >= 4 {
		column := (x - 1) / m.cell
		if column < m.columns && x%m.cell != 0 {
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
		if m.detail == "" {
			m.child, m.firstChild = 0, 0
		}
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
	default:
		if n, _ := fmt.Sscanf(key, "!%d,%d", &x, &y); n == 2 && x > 0 && x <= m.width && y >= m.childTop && y < m.childTop+m.rows {
			if child := m.firstChild + y - m.childTop; child < len(children) {
				m.child = child
				m.parent, m.detail = m.detail, children[child]
			}
		}
	}
}

func appendMITREWrapped(lines []string, text string, width, limit int) []string {
	text = asciiMITRE(text)
	for len(text) > width && len(lines)+1 < limit {
		end := strings.LastIndexByte(text[:width+1], ' ')
		if end <= 0 {
			end = width
		}
		lines = append(lines, text[:end])
		text = strings.TrimLeft(text[end:], " ")
	}
	return append(lines, fitMITRE(text, width))
}

func asciiMITRE(text string) string {
	// Normalize catalog text before writing it to a terminal.
	return strings.Map(func(r rune) rune {
		if r < 32 || r > 126 {
			return '?'
		}
		return r
	}, text)
}

func fitMITRE(text string, width int) string {
	text = asciiMITRE(text)
	if len(text) > width {
		if width > 3 {
			return text[:width-3] + "..."
		}
		return text[:width]
	}
	return text
}
