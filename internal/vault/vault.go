// Package vault stores API credentials in an authenticated encrypted local file.
package vault

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"sync"
	"time"
	"unicode/utf8"
)

const iterations = 600000
const magic = "SPV1PBK2"
const headerLen = len(magic) + 16 + 12
const maxFile = 1 << 20
const DefaultTimeout = 10 * time.Minute

var ErrLocked = errors.New("vault locked; use vault unlock")
var names = []string{"ABUSECH_AUTH_KEY", "GNEWS_API_KEY", "NVD_API_KEY", "ONIONSEARCH_API_KEY", "OTX_API_KEY", "RANSOMWARELIVE_API_KEY", "VIRUSTOTAL_API_KEY"}

func Names() []string { return append([]string(nil), names...) }
func EnvName(p string) string {
	switch p {
	case "abusech", "threatfox", "urlhaus", "malwarebazaar":
		return names[0]
	case "gnews":
		return names[1]
	case "nvd":
		return names[2]
	case "onionsearch":
		return names[3]
	case "otx":
		return names[4]
	case "ransomwarelive":
		return names[5]
	case "virustotal":
		return names[6]
	}
	return ""
}

var customName = regexp.MustCompile(`^CUSTOM_[a-f0-9]{64}$`)

func known(n string) bool {
	if customName.MatchString(n) {
		return true
	}
	for _, v := range names {
		if n == v {
			return true
		}
	}
	return false
}
func Wipe(b []byte)               { clear(b) }
func validPassword(p []byte) bool { return len(p) <= 1024 && utf8.Valid(p) && utf8.RuneCount(p) >= 15 }

// Ransomware.live credentials are opaque HTTP header values, not a fixed-length
// token format. Permit nonempty printable ASCII including interior spaces for
// that provider only; never permit control bytes or non-ASCII header values.
func validKey(n string, k []byte) bool { return keyProblem(n, k) == "" }
func keyProblem(n string, k []byte) string {
	min, low := 8, byte(33)
	if customName.MatchString(n) {
		low = 32
	}
	if n == "RANSOMWARELIVE_API_KEY" {
		min, low = 1, 32
	}
	if len(k) == 0 {
		return "credential is empty"
	}
	if len(k) < min || len(k) > 4096 {
		return fmt.Sprintf("credential length must be %d–4096 bytes", min)
	}
	if !bytes.Equal(k, bytes.Trim(k, " \t")) {
		return "credential has outer whitespace"
	}
	for _, b := range k {
		if b < 32 || b == 127 {
			return "credential contains a control character"
		}
		if b > 126 {
			return "credential contains a non-ASCII character"
		}
		if b < low {
			return "credential contains an internal space"
		}
	}
	return ""
}

// RFC 8018 PBKDF2 with HMAC-SHA256, exactly one 32-byte output block.
// The fixed format prevents attacker-controlled work factors and downgrade.
func derive(password, salt []byte, rounds int) []byte {
	mac := hmac.New(sha256.New, password)
	mac.Write(salt)
	mac.Write([]byte{0, 0, 0, 1})
	u := mac.Sum(nil)
	out := append([]byte(nil), u...)
	for i := 1; i < rounds; i++ {
		mac.Reset()
		mac.Write(u)
		u = mac.Sum(u[:0])
		for j := range out {
			out[j] ^= u[j]
		}
	}
	Wipe(u)
	return out
}
func aead(key []byte) (cipher.AEAD, error) {
	b, e := aes.NewCipher(key)
	if e != nil {
		return nil, e
	}
	return cipher.NewGCM(b)
}
func seal(key, salt []byte, entries map[string][]byte) ([]byte, error) {
	h := make([]byte, headerLen)
	copy(h, magic)
	copy(h[len(magic):], salt)
	if _, e := rand.Read(h[len(magic)+16:]); e != nil {
		return nil, e
	}
	g, e := aead(key)
	if e != nil {
		return nil, e
	}
	plain, e := json.Marshal(entries)
	if e != nil {
		return nil, e
	}
	defer Wipe(plain)
	return g.Seal(h, h[len(magic)+16:headerLen], plain, h), nil
}
func openFile(b, password []byte) ([]byte, []byte, map[string][]byte, error) {
	if len(b) < headerLen+16 || len(b) > maxFile || string(b[:len(magic)]) != magic {
		return nil, nil, nil, errors.New("invalid or unsupported vault format")
	}
	salt := append([]byte(nil), b[len(magic):len(magic)+16]...)
	key := derive(password, salt, iterations)
	g, e := aead(key)
	if e != nil {
		Wipe(key)
		return nil, nil, nil, e
	}
	plain, e := g.Open(nil, b[len(magic)+16:headerLen], b[headerLen:], b[:headerLen])
	if e != nil {
		Wipe(key)
		return nil, nil, nil, errors.New("vault authentication failed (wrong password or damaged file)")
	}
	defer Wipe(plain)
	entries := map[string][]byte{}
	e = json.Unmarshal(plain, &entries)
	if e != nil || entries == nil {
		wipeMap(entries)
		Wipe(key)
		return nil, nil, nil, errors.New("invalid vault payload")
	}
	for n, v := range entries {
		if !known(n) || !validKey(n, v) {
			wipeMap(entries)
			Wipe(key)
			return nil, nil, nil, errors.New("invalid vault credential")
		}
	}
	return key, salt, entries, nil
}
func wipeMap(m map[string][]byte) {
	for k, v := range m {
		Wipe(v)
		delete(m, k)
	}
}
func clone(m map[string][]byte) map[string][]byte {
	n := map[string][]byte{}
	for k, v := range m {
		n[k] = append([]byte(nil), v...)
	}
	return n
}
func readFile(path string) ([]byte, error) {
	fi, e := os.Lstat(path)
	if e != nil {
		return nil, e
	}
	if !fi.Mode().IsRegular() {
		return nil, errors.New("vault path is not a regular file")
	}
	f, e := os.Open(path)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, maxFile+1))
	if e != nil {
		return nil, e
	}
	if len(b) > maxFile {
		return nil, errors.New("vault too large")
	}
	return b, nil
}

// Store serializes mutations, detects stale concurrent writers and never writes plaintext.
type Store struct {
	mu        sync.Mutex
	path      string
	timeout   time.Duration
	key, salt []byte
	entries   map[string][]byte
	revision  [32]byte
	timer     *time.Timer
	expiry    time.Time
}

func New(path string, timeout time.Duration) *Store {
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	return &Store{path: path, timeout: timeout}
}
func (s *Store) lock() {
	if s.timer != nil {
		s.timer.Stop()
		s.timer = nil
	}
	Wipe(s.key)
	s.key = nil
	Wipe(s.salt)
	s.salt = nil
	wipeMap(s.entries)
	s.entries = nil
	s.expiry = time.Time{}
}
func (s *Store) Lock() { s.mu.Lock(); defer s.mu.Unlock(); s.lock() }
func (s *Store) active() bool {
	if s.key != nil && !time.Now().Before(s.expiry) {
		s.lock()
	}
	return s.key != nil
}
func (s *Store) touch() {
	s.expiry = time.Now().Add(s.timeout)
	if s.timer != nil {
		s.timer.Stop()
	}
	s.timer = time.AfterFunc(s.timeout, func() { s.mu.Lock(); defer s.mu.Unlock(); s.active() })
}
func (s *Store) Status() (string, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.active() {
		return "UNLOCKED", len(s.entries)
	}
	_, e := os.Lstat(s.path)
	if errors.Is(e, os.ErrNotExist) {
		return "NOT INITIALIZED", 0
	}
	return "LOCKED", 0
}
func (s *Store) Get(n string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.active() {
		return ""
	}
	v := s.entries[n]
	if len(v) > 0 {
		s.touch()
	}
	return string(v)
}

// Peek is for redaction only and does not extend the unlock timeout.
func (s *Store) Peek(n string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.active() {
		return ""
	}
	return string(s.entries[n])
}
func (s *Store) Configured(n string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.active() && len(s.entries[n]) > 0
}
func (s *Store) List() ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.active() {
		return nil, ErrLocked
	}
	a := []string{}
	for k := range s.entries {
		a = append(a, k)
	}
	sort.Strings(a)
	s.touch()
	return a, nil
}
func (s *Store) save(key, salt []byte, entries map[string][]byte, initial bool) error {
	if e := os.MkdirAll(filepath.Dir(s.path), 0700); e != nil {
		return e
	}
	lf, e := os.OpenFile(s.path+".lock", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return errors.New("vault write lock unavailable; another writer or stale lock")
	}
	lf.Close()
	defer os.Remove(s.path + ".lock")
	old, e := readFile(s.path)
	if initial {
		if !errors.Is(e, os.ErrNotExist) {
			return errors.New("vault already exists or cannot be checked")
		}
	} else {
		if e != nil || sha256.Sum256(old) != s.revision {
			return errors.New("vault changed on disk; lock and unlock before retrying")
		}
	}
	b, e := seal(key, salt, entries)
	if e != nil {
		return e
	}
	f, e := os.CreateTemp(filepath.Dir(s.path), ".vault-*.tmp")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if _, e = f.Write(b); e != nil {
		return e
	}
	if e = f.Sync(); e != nil {
		return e
	}
	if e = f.Close(); e != nil {
		return e
	}
	if e = os.Rename(f.Name(), s.path); e != nil {
		return e
	}
	s.revision = sha256.Sum256(b)
	return nil
}
func (s *Store) Init(password []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.active() {
		return errors.New("vault already unlocked")
	}
	if !validPassword(password) {
		return errors.New("master password must be 15 or more characters and at most 1024 bytes")
	}
	salt := make([]byte, 16)
	if _, e := rand.Read(salt); e != nil {
		return e
	}
	key := derive(password, salt, iterations)
	m := map[string][]byte{}
	if e := s.save(key, salt, m, true); e != nil {
		Wipe(key)
		return e
	}
	s.key = key
	s.salt = salt
	s.entries = m
	s.touch()
	return nil
}
func (s *Store) Unlock(password []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.active() {
		return errors.New("vault already unlocked")
	}
	if !validPassword(password) {
		return errors.New("invalid master password")
	}
	b, e := readFile(s.path)
	if e != nil {
		return e
	}
	key, salt, m, e := openFile(b, password)
	if e != nil {
		return e
	}
	s.key = key
	s.salt = salt
	s.entries = m
	s.revision = sha256.Sum256(b)
	s.touch()
	return nil
}
func (s *Store) replace(m map[string][]byte) error {
	if e := s.save(s.key, s.salt, m, false); e != nil {
		wipeMap(m)
		return e
	}
	wipeMap(s.entries)
	s.entries = m
	s.touch()
	return nil
}
func (s *Store) Set(n string, value []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.active() {
		return ErrLocked
	}
	if !known(n) {
		return errors.New("unknown authenticated provider")
	}
	value = bytes.Trim(value, " \t")
	if problem := keyProblem(n, value); problem != "" {
		return fmt.Errorf("%s: %s", n, problem)
	}
	m := clone(s.entries)
	Wipe(m[n])
	m[n] = append([]byte(nil), value...)
	return s.replace(m)
}
func (s *Store) Remove(n string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.active() {
		return ErrLocked
	}
	if !known(n) {
		return errors.New("unknown provider")
	}
	if _, ok := s.entries[n]; !ok {
		return errors.New("credential not configured")
	}
	m := clone(s.entries)
	Wipe(m[n])
	delete(m, n)
	return s.replace(m)
}

// ImportReport contains provider names only, never credential values.
type ImportReport struct{ Added, Skipped, Rejected, Missing []string }

// Import only missing valid keys, in one encrypted transaction. Invalid values
// do not block other providers. Existing keys are never overwritten.
func (s *Store) Import(values map[string][]byte) (ImportReport, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var report ImportReport
	if !s.active() {
		return report, ErrLocked
	}
	m := clone(s.entries)
	for _, n := range names {
		v, present := values[n]
		if len(m[n]) != 0 {
			report.Skipped = append(report.Skipped, n)
			continue
		}
		if !present {
			report.Missing = append(report.Missing, n)
			continue
		}
		v = bytes.Trim(v, " \t")
		if !validKey(n, v) {
			report.Rejected = append(report.Rejected, n)
			continue
		}
		m[n] = append([]byte(nil), v...)
		report.Added = append(report.Added, n)
	}
	if len(report.Added) == 0 {
		wipeMap(m)
		return report, nil
	}
	if e := s.replace(m); e != nil {
		return ImportReport{}, e
	}
	return report, nil
}
func (s *Store) ChangePassword(old, new []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.active() {
		return ErrLocked
	}
	if !validPassword(old) || !validPassword(new) {
		return errors.New("invalid master password length")
	}
	check := derive(old, s.salt, iterations)
	ok := hmac.Equal(check, s.key)
	Wipe(check)
	if !ok {
		return errors.New("current password incorrect")
	}
	if bytes.Equal(old, new) {
		return errors.New("new password must differ")
	}
	salt := make([]byte, 16)
	if _, e := rand.Read(salt); e != nil {
		return e
	}
	key := derive(new, salt, iterations)
	if e := s.save(key, salt, s.entries, false); e != nil {
		Wipe(key)
		return e
	}
	Wipe(s.key)
	Wipe(s.salt)
	s.key = key
	s.salt = salt
	s.touch()
	return nil
}

// SecretNames returns names only, without extending the idle timeout.
func (s *Store) SecretNames() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.active() {
		return nil
	}
	a := []string{}
	for k := range s.entries {
		a = append(a, k)
	}
	return a
}
