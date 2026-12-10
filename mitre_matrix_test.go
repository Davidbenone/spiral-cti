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
