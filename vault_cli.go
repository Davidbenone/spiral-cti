package main

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"os/signal"
	"spiral/internal/providers"
	"spiral/internal/vault"
	"strings"
)

var secureVault = vault.New("data/vault.enc", vault.DefaultTimeout)

// The same scanner is used for commands and secret input, with echo disabled.
// Interrupt restoration is best effort; no plaintext fallback is permitted.
func hiddenInput(scanner *bufio.Scanner, prompt string) ([]byte, error) {
	restore, e := vault.DisableEcho(os.Stdin)
	if e != nil {
		return nil, e
	}
	sig := make(chan os.Signal, 1)
	done := make(chan struct{})
	signal.Notify(sig, os.Interrupt)
	go func() {
		select {
		case <-sig:
			restore()
			os.Exit(130)
		case <-done:
		}
	}()
	defer func() { restore(); signal.Stop(sig); close(done); fmt.Println() }()
	fmt.Print(prompt)
	if !scanner.Scan() {
		return nil, fmt.Errorf("secret input cancelled")
	}
	p := append([]byte(nil), scanner.Bytes()...)
	vault.Wipe(scanner.Bytes())
	return p, nil
}
func confirmedSecret(scanner *bufio.Scanner, prompt string) ([]byte, error) {
	p, e := hiddenInput(scanner, prompt)
	if e != nil {
		return nil, e
	}
	q, e := hiddenInput(scanner, "Confirm: ")
	defer vault.Wipe(q)
	if e != nil || !bytes.Equal(p, q) {
		vault.Wipe(p)
		return nil, fmt.Errorf("secret confirmation failed")
	}
	return p, nil
}
func vaultCommand(s *vault.Store, args []string, read func(string, bool) ([]byte, error), confirm func(string) bool) error {
	if len(args) == 0 {
		return fmt.Errorf("use man vault")
	}
	n := len(args)
	op := args[0]
	if ((op == "set" || op == "remove") && n != 2) || ((op != "set" && op != "remove") && n != 1) {
		return fmt.Errorf("invalid vault arguments; never put secrets in commands")
	}
	switch op {
	case "status":
		state, count := s.Status()
		fmt.Println("Secure Vault:", state)
		if state == "UNLOCKED" {
			fmt.Println("Configured credentials:", count)
		}
		fmt.Println("Auto-lock: 10 minutes after last vault use. Legacy environment keys are not used by providers.")
		return nil
	case "lock":
		s.Lock()
		fmt.Println("Secure Vault locked.")
		return nil
	case "list":
		a, e := s.List()
		if e != nil {
			return e
		}
		for _, v := range a {
			if strings.HasPrefix(v, "CUSTOM_") {
				fmt.Printf("%s configured\n", v)
			}
		}
		for _, v := range vault.Names() {
			state := "not configured"
			for _, k := range a {
				if k == v {
					state = "configured"
				}
			}
			fmt.Printf("%-25s %s\n", v, state)
		}
		return nil
	case "init", "unlock":
		state, _ := s.Status()
		if op == "init" && state != "NOT INITIALIZED" {
			return fmt.Errorf("vault already exists")
		}
		if op == "unlock" && state != "LOCKED" {
			return fmt.Errorf("vault must exist and be locked")
		}
		p, e := read("Master password: ", op == "init")
		if e != nil {
			return e
		}
		defer vault.Wipe(p)
		if op == "init" {
			e = s.Init(p)
		} else {
			e = s.Unlock(p)
		}
		if e != nil {
			return e
		}
		fmt.Println("Secure Vault unlocked.")
		return nil
	case "set", "remove", "migrate", "passwd":
		state, _ := s.Status()
		if state != "UNLOCKED" {
			return vault.ErrLocked
		}
	default:
		return fmt.Errorf("unknown vault command; use man vault")
	}
	switch op {
	case "set", "remove":
		key := vault.EnvName(args[1])
		if key == "" {
			return fmt.Errorf("unknown authenticated provider")
		}
		if op == "set" {
			p, e := read("New API key: ", true)
			if e != nil {
				return e
			}
			defer vault.Wipe(p)
			if e = s.Set(key, p); e != nil {
				return e
			}
			fmt.Println("Encrypted credential saved.")
			return nil
		}
		if !confirm("Remove this credential? [y/N]: ") {
			return fmt.Errorf("cancelled")
		}
		if e := s.Remove(key); e != nil {
			return e
		}
		fmt.Println("Credential removed from current vault.")
		return nil
	case "passwd":
		old, e := read("Current master password: ", false)
		if e != nil {
			return e
		}
		defer vault.Wipe(old)
		p, e := read("New master password: ", true)
		if e != nil {
			return e
		}
		defer vault.Wipe(p)
		if e = s.ChangePassword(old, p); e != nil {
			return e
		}
		fmt.Println("Vault re-encrypted. Older backups retain their previous password.")
		return nil
	case "migrate":
		if !confirm("Import missing credentials from this process environment? Existing vault keys will not be overwritten. [y/N]: ") {
			return fmt.Errorf("cancelled")
		}
		m := map[string][]byte{}
		defer func() {
			for _, v := range m {
				vault.Wipe(v)
			}
		}()
		for _, n := range vault.Names() {
			if v := os.Getenv(n); v != "" {
				m[n] = []byte(v)
			}
		}
		report, e := s.Import(m)
		if e != nil {
			return e
		}
		for _, category := range []struct {
			label string
			names []string
		}{
			{"Imported", report.Added}, {"Already configured (preserved)", report.Skipped}, {"Rejected (invalid credential)", report.Rejected}, {"Missing environment variable", report.Missing},
		} {
			fmt.Printf("%s: %d\n", category.label, len(category.names))
			for _, n := range category.names {
				fmt.Println("  " + n)
			}
		}
		for _, n := range report.Added {
			if os.Unsetenv(n) != nil {
				fmt.Println("Could not clear process environment variable:", n)
			}
		}
		fmt.Println("Persistent Windows/Linux environment settings are unchanged. Verify the vault, then remove old environment entries manually. See docs/SECURE_VAULT.md.")
		return nil
	}
	return fmt.Errorf("invalid vault operation")
}
func runVaultCommand(scanner *bufio.Scanner, args []string) {
	e := vaultCommand(secureVault, args, func(prompt string, confirm bool) ([]byte, error) {
		if confirm {
			return confirmedSecret(scanner, prompt)
		}
		return hiddenInput(scanner, prompt)
	}, func(prompt string) bool {
		fmt.Print(prompt)
		return scanner.Scan() && strings.EqualFold(strings.TrimSpace(scanner.Text()), "y")
	})
	if e != nil {
		fmt.Println("[!]", e)
	}
}
func configureVault() { providers.UseCredentialStore(secureVault) }
