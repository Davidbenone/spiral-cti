//go:build !linux && !windows

package main

import "fmt"

func globeTerminalSize() (int, int, bool) { return 0, 0, false }

func globeOutputMode() (func(), error) { return func() {}, nil }

func globeInputMode() (func() (string, error), func(), error) {
	return nil, nil, fmt.Errorf("interactive input unavailable")
}
