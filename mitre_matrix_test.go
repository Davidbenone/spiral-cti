package main

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"spiral/internal/mitre"
)

func testMITRE(t *testing.T) *mitreMatrix {
	t.Helper()
	catalog, err := mitre.Load()
	if err != nil {
		t.Fatal(err)
	}
	return &mitreMatrix{catalog: catalog}
}

func TestMITREReturnFromSubTechniqueRestoresSelection(t *testing.T) {
	m := testMITRE(t)
	m.detail = "T1566"
	m.input("down")
	// Record the selected child on a short terminal before opening it.
	m.render(80, 7)
	m.input("\r")
	if m.detail == "T1566" {
		t.Fatal("Enter did not open the selected sub-technique")
	}
	m.input("esc")
	if m.detail != "T1566" || m.child != 1 {
		t.Fatalf("return to parent = %s, selected child = %d, want T1566, 1", m.detail, m.child)
	}
}

func TestMITREClickAfterResize(t *testing.T) {
	m := testMITRE(t)
	m.render(90, 24)
	m.render(20, 6)
	m.input("!2,6")
	if m.detail != "" {
		t.Fatalf("a click on the resize message opened %s", m.detail)
	}
	m.render(32, 12)
	m.input("!32,6")
	if m.detail != "" {
		t.Fatalf("a click on the column's trailing space opened %s", m.detail)
	}
	m.input("!2,6")
	if m.detail != m.catalog.Tactics[0].Techniques[0] {
		t.Fatal("click did not open the visible first matrix row")
	}
}

func TestMITRECompactMatrixAndFocus(t *testing.T) {
	m := testMITRE(t)
	m.input("right")
	m.input("down")
	width, height := 112, 80
	plain := m.render(width, height)
	wantRows := 0
	for _, tactic := range m.catalog.Tactics[:m.columns] {
		wantRows = max(wantRows, len(tactic.Techniques))
	}
	if m.rows != wantRows || len(strings.Split(plain, "\r\n")) != wantRows+8 {
		t.Fatal("matrix did not put the selection directly below the populated rows")
	}
	m.styled = true
	styled := m.render(width, height)
	stripped := strings.NewReplacer("\x1b[7m", "", "\x1b[0m", "").Replace(styled)
	if styled == plain || stripped != plain {
		t.Fatal("highlighting must preserve visible text and alignment")
	}
	m.input("\t")
	frame := m.render(width, height)
	if m.columns != 1 || m.firstColumn != 1 || m.row != 1 || !strings.Contains(frame, "Tab: matrix") {
		t.Fatalf("focus view lost the selection:\n%s", frame)
	}
	m.input(fmt.Sprintf("!2,%d", 6+m.rows))
	if m.detail != "" {
		t.Fatal("click below the technique rows opened a detail")
	}
	m.input("!2,7")
	if m.detail != m.catalog.Tactics[1].Techniques[1] {
		t.Fatalf("click in focus view opened %q", m.detail)
	}
	m.input("esc")
	m.input("\t")
	m.render(width, height)
	if m.columns != 4 || m.column != 1 || m.row != 1 {
		t.Fatal("returning to the matrix lost the selection")
	}
}

func TestMITRETechniqueNameInNarrowTerminal(t *testing.T) {
	m := testMITRE(t)
	m.detail = "T1566.004"
	frame := m.render(24, 16)
	if !strings.Contains(strings.ReplaceAll(frame, "\r\n", " "), "Spearphishing Voice") {
		t.Fatalf("technique name is missing in a narrow terminal:\n%s", frame)
	}
	for _, line := range strings.Split(frame, "\r\n") {
		if len(line) > 24 {
			t.Fatalf("line exceeds terminal width: %q", line)
		}
	}
}

func TestMITRENarrowDetailMouse(t *testing.T) {
	m := testMITRE(t)
	m.detail = "T1566"
	frame := m.render(24, 13)
	ids := m.catalog.Techniques[m.detail].Children
	id := ids[1]
	row := slices.IndexFunc(strings.Split(frame, "\r\n"), func(line string) bool { return strings.Contains(line, id) })
	if row == -1 {
		t.Fatalf("child %s missing from frame:\n%s", id, frame)
	}
	m.input(fmt.Sprintf("!2,%d", row+1))
	if m.detail != id {
		t.Fatalf("click opened %s, want %s", m.detail, id)
	}
}

func TestTerminalDecoderEscapeAndKeys(t *testing.T) {
	for _, tc := range []struct {
		name, input string
		want        []string
	}{
		{"arrows", "\x1b[A\x1bOB\x1b[C\x1b[D", []string{"up", "down", "right", "left"}},
		{"mouse", "\x1b[<0;2;6M\x1b[<0;2;6m", []string{"!2,6", "^2,6"}},
		{"escape", "\x1b\x00", []string{"esc"}},
		{"two escapes", "\x1b\x1b\x00", []string{"esc", "esc"}},
		{"modified arrow", "\x1b[1;5C", []string{"right"}},
		{"tab", "\t", []string{"\t"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var decoder globeKeyDecoder
			var got []string
			for i := 0; i < len(tc.input); i++ {
				if key := decoder.feed(tc.input[i]); key != "" {
					got = append(got, key)
				}
			}
			if !slices.Equal(got, tc.want) {
				t.Fatalf("events = %q, want %q", got, tc.want)
			}
		})
	}
}
