package main

import (
	"database/sql"
	"fmt"
	"os"
	"os/signal"
	"spiral/internal/providers"
	"strings"
	"sync"
)

func runGlobe(db *sql.DB, args []string) error {
	if len(args) > 0 && args[0] == "animation" {
		if len(args) != 2 {
			return fmt.Errorf("usage: globe animation on|off|status")
		}
		v := args[1]
		if v == "status" {
			v = ""
		}
		on, e := providers.GlobeAnimation(db, v)
		if e == nil {
			fmt.Printf("Globe animation: %t\n", on)
		}
		return e
	}
	cols, rows, tty := globeTerminalSize()
	on, e := providers.GlobeAnimation(db, "")
	if e != nil {
		return e
	}
	if !tty || cols < 34 || rows < 24 || !on {
		if !tty {
			hasPlain := false
			for _, a := range args {
				if a == "--plain" || a == "connections" {
					hasPlain = true
				}
			}
			if !hasPlain {
				args = append(append([]string(nil), args...), "--plain")
			}
		}
		return providers.Globe(db, os.Stdout, args)
	}
	for _, a := range args {
		if a == "--static" || a == "--plain" || a == "rotate" || a == "connections" {
			return providers.Globe(db, os.Stdout, args)
		}
	}
	if e := providers.ValidateGlobe(args); e != nil {
		return e
	}
	restoreOutput, e := globeOutputMode()
	if e != nil {
		return providers.Globe(db, os.Stdout, append(args, "--plain"))
	}
	var outOnce sync.Once
	defer outOnce.Do(restoreOutput)
	readKey, restoreInput, e := globeInputMode()
	if e != nil {
		return providers.Globe(db, os.Stdout, args)
	}
	var inputOnce sync.Once
	restore := func() { inputOnce.Do(restoreInput) }
	defer restore()
	sig := make(chan os.Signal, 1)
	done := make(chan struct{})
	signal.Notify(sig, os.Interrupt)
	defer signal.Stop(sig)
	defer close(done)
	go func() {
		select {
		case <-sig:
			restore()
			fmt.Print("\x1b[?1003l\x1b[?1006l\x1b[0m\x1b[?25h\x1b[?1049l")
			outOnce.Do(restoreOutput)
			os.Exit(130)
		case <-done:
		}
	}()
	commands := make(chan string)
	stop := make(chan struct{})
	finished := make(chan error, 1)
	go func() {
		defer close(commands)
		for {
			select {
			case <-stop:
				finished <- nil
				return
			default:
			}
			key, err := readKey()
			if err != nil {
				finished <- err
				return
			}
			switch key {
			case " ":
				key = "p"
			case "\r", "\n", "y", "Y", "n", "N", "t", "T", "u", "U", "p", "a", "d", "w", "s", "+", "-", "r", "q", "l", "L", "e", "E", "[", "]", "1", "2", "3", "4", "5":
			default:
				if key == "" || !strings.ContainsRune("@!~^", rune(key[0])) {
					continue
				}
			}
			select {
			case commands <- key:
			case <-stop:
				finished <- nil
				return
			}
			if key == "q" {
				finished <- nil
				return
			}
		}
	}()
	e = providers.InteractiveGlobe(db, os.Stdout, args, commands, globeTerminalSize)
	close(stop)
	inputErr := <-finished
	if e != nil {
		return e
	}
	return inputErr
}
