package main

import "fmt"

// globeKeyDecoder accepts ordinary keys and xterm SGR mouse messages.
type globeKeyDecoder struct{ escape []byte }

func (d *globeKeyDecoder) feed(key byte) string {
	if key == 0 {
		pendingEscape := len(d.escape) == 1
		d.escape = d.escape[:0]
		if pendingEscape {
			return "esc"
		}
		return ""
	}
	if key == 27 {
		pendingEscape := len(d.escape) == 1
		d.escape = append(d.escape[:0], key)
		if pendingEscape {
			return "esc"
		}
		return ""
	}
	if len(d.escape) == 0 {
		return string(key)
	}
	d.escape = append(d.escape, key)
	if len(d.escape) == 2 && (key == '[' || key == 'O') {
		return ""
	}
	if len(d.escape) == 3 && key == '<' || len(d.escape) < 32 && (key >= '0' && key <= '9' || key == ';') {
		return ""
	}
	if d.escape[1] == 'O' || d.escape[1] == '[' && len(d.escape) >= 3 && d.escape[2] != '<' {
		d.escape = d.escape[:0]
		switch key {
		case 'A':
			return "up"
		case 'B':
			return "down"
		case 'C':
			return "right"
		case 'D':
			return "left"
		}
		return ""
	}
	var button, x, y int
	n, _ := fmt.Sscanf(string(d.escape), "\x1b[<%d;%d;%d", &button, &x, &y)
	d.escape = d.escape[:0]
	if n != 3 || (key != 'M' && key != 'm') {
		return ""
	}
	switch {
	case key == 'm':
		return fmt.Sprintf("^%d,%d", x, y)
	case button&67 == 0 && button&32 != 0:
		return fmt.Sprintf("~%d,%d", x, y)
	case button&99 == 0:
		return fmt.Sprintf("!%d,%d", x, y)
	default:
		return fmt.Sprintf("@%d,%d", x, y)
	}
}
