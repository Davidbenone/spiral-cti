package providers

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"sort"
	"strings"
)

// CredentialStore is installed at CLI startup. No authentication fallback to environment variables.
type CredentialStore interface {
	Get(string) string
	Peek(string) string
	Configured(string) bool
	Status() (string, int)
}

var credentialStore CredentialStore

func UseCredentialStore(s CredentialStore) { credentialStore = s }
func credential(n string) string {
	if credentialStore == nil || n == "" {
		return ""
	}
	return credentialStore.Get(n)
}
func credentialConfigured(n string) bool {
	return credentialStore != nil && credentialStore.Configured(n)
}
func credentialStatus() string {
	if credentialStore == nil {
		return "LOCKED"
	}
	s, _ := credentialStore.Status()
	return s
}
func secretVariants(key string) []string {
	if key == "" {
		return nil
	}
	j, _ := json.Marshal(key)
	return []string{key, url.QueryEscape(key), url.PathEscape(key), string(j[1 : len(j)-1])}
}
func redactKnown(s string) string {
	variants := map[string]bool{}
	for _, svc := range Services {
		if svc.Key == "" {
			continue
		}
		key := ""
		if credentialStore != nil {
			key = credentialStore.Peek(svc.Key)
		}
		for _, k := range []string{key, os.Getenv(svc.Key)} {
			for _, v := range secretVariants(k) {
				variants[v] = true
			}
		}
	}
	if store, ok := credentialStore.(interface{ SecretNames() []string }); ok {
		for _, n := range store.SecretNames() {
			for _, v := range secretVariants(credentialStore.Peek(n)) {
				variants[v] = true
			}
		}
	}
	a := make([]string, 0, len(variants))
	for v := range variants {
		a = append(a, v)
	}
	sort.Slice(a, func(i, j int) bool {
		if len(a[i]) != len(a[j]) {
			return len(a[i]) > len(a[j])
		}
		return a[i] < a[j]
	})
	for _, v := range a {
		s = strings.ReplaceAll(s, v, "[REDACTED]")
	}
	return s
}

// Reject responses that echo the active key, including decoded JSON strings and field names.
// This is a narrow guard, not general detection of all possible secrets or encodings.
func checkCredentialEcho(b []byte, key string) error {
	if key == "" {
		return nil
	}
	variants := secretVariants(key)
	contains := func(s string) bool {
		for _, v := range variants {
			if strings.Contains(s, v) {
				return true
			}
		}
		return false
	}
	if contains(string(b)) {
		return fmt.Errorf("provider response contains authentication material; response discarded")
	}
	var x any
	if json.Unmarshal(b, &x) == nil {
		var walk func(any) bool
		walk = func(v any) bool {
			switch z := v.(type) {
			case string:
				return contains(z)
			case []any:
				for _, i := range z {
					if walk(i) {
						return true
					}
				}
			case map[string]any:
				for k, i := range z {
					if contains(k) || walk(i) {
						return true
					}
				}
			}
			return false
		}
		if walk(x) {
			return fmt.Errorf("provider response contains authentication material; response discarded")
		}
	}
	return nil
}
