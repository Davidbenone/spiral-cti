package providers

import (
	"cmp"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/rivo/uniseg"
)

type socView struct {
	w     io.Writer
	width int
}

func newSOCView(w io.Writer, width int) socView {
	const defaultWidth = 96
	if width <= 0 {
		width = defaultWidth
	}
	return socView{w: w, width: min(max(width-1, 20), defaultWidth)}
}

func (v socView) text(indent, text string) {
	text = strings.Join(strings.Fields(text), " ")
	for text != "" {
		line, rest := splitDisplayLine(text, v.width-len(indent))
		fmt.Fprintln(v.w, indent+line)
		text = rest
	}
}

func (v socView) heading(title, summary string) {
	fmt.Fprintln(v.w)
	v.text("", title)
	v.text("", summary)
}

func (v socView) link(url string) {
	if url != "" {
		// Let the terminal wrap URLs so they stay intact when copied or piped.
		fmt.Fprintln(v.w, "  "+url)
	}
}

func (v socView) article(a socArticle, details ...string) {
	fmt.Fprintln(v.w)
	title := a.Title
	if a.OriginalTitle != "" {
		title = "[Edited] " + title
	}
	v.text("", title)
	date := a.PublishedUTC
	if date == "" {
		date = "Undated"
	}
	const indent = "  "
	source := a.Source + " · " + a.Category
	metadata := date + " · " + source
	switch {
	case uniseg.StringWidth(metadata) <= v.width-len(indent):
		v.text(indent, metadata)
	case uniseg.StringWidth(source) <= v.width-len(indent):
		v.text(indent, date)
		v.text(indent, source)
	default:
		v.text(indent, date)
		v.text(indent, a.Source)
		v.text(indent, a.Category)
	}
	v.text("  ", "["+a.ID+"]")
	for _, detail := range details {
		v.text("  ", detail)
	}
	v.link(a.URL)
}

func (v socView) counts(heading string, counts map[string]int) {
	fmt.Fprintln(v.w)
	v.text("", heading)
	if len(counts) == 0 {
		v.text("  ", "None in this selection.")
		return
	}
	labels := make([]string, 0, len(counts))
	for label := range counts {
		labels = append(labels, label)
	}
	slices.SortFunc(labels, func(a, b string) int {
		if order := cmp.Compare(counts[b], counts[a]); order != 0 {
			return order
		}
		return cmp.Compare(a, b)
	})
	digits := len(fmt.Sprint(counts[labels[0]]))
	for _, label := range labels {
		prefix := fmt.Sprintf("  %*d  ", digits, counts[label])
		line, rest := splitDisplayLine(strings.Join(strings.Fields(label), " "), v.width-len(prefix))
		fmt.Fprintln(v.w, prefix+line)
		v.text(strings.Repeat(" ", len(prefix)), rest)
	}
}
