package providers

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"time"
)

const OTXKeyEnv = "OTX_API_KEY"

type otxReport struct {
	PulseInfo *struct {
		Count int `json:"count"`
	} `json:"pulse_info"`
}

func otxPath(kind, value string) (string, error) {
	switch kind {
	case "domain":
		kind = "domain"
	case "ip":
		if net.ParseIP(value).To4() != nil {
			kind = "IPv4"
		} else {
			kind = "IPv6"
		}
	case "hash":
		kind = "file"
	case "url":
		kind = "url"
	default:
		return "", fmt.Errorf("unsupported OTX indicator")
	}
	return kind + "/" + url.PathEscape(value) + "/general", nil
}
func lookupOTX(db *sql.DB, kind, value string, confirm func() bool) error {
	var raw string
	var fetched int64
	e := db.QueryRow(`SELECT response,fetched FROM provider_cache WHERE provider='otx' AND kind=? AND value=?`, kind, value).Scan(&raw, &fetched)
	if e == nil && time.Since(time.Unix(fetched, 0)) < ttl {
		return displayOTX(raw, fetched, "CACHE")
	}
	if e != nil && e != sql.ErrNoRows {
		return e
	}
	if !credentialConfigured(OTXKeyEnv) {
		return fmt.Errorf("%s unavailable; use vault unlock or vault set otx", OTXKeyEnv)
	}
	path, e := otxPath(kind, value)
	if e != nil {
		return e
	}
	fmt.Println("External provider: AlienVault OTX (GET existing intelligence)")
	fmt.Println("Indicator to disclose:", value)
	fmt.Println("Do not disclose private or confidential indicators.")
	if confirm == nil || !confirm() {
		return fmt.Errorf("lookup cancelled")
	}
	key := credential(OTXKeyEnv)
	if key == "" {
		return fmt.Errorf("vault locked or credential unavailable; lookup cancelled")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	req, e := http.NewRequestWithContext(ctx, http.MethodGet, "https://otx.alienvault.com/api/v1/indicators/"+path, nil)
	if e != nil {
		return fmt.Errorf("invalid OTX request")
	}
	req.Header.Set("X-OTX-API-KEY", key)
	req.Header.Set("Accept", "application/json")
	client := &http.Client{Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, e := client.Do(req)
	if e != nil {
		return fmt.Errorf("OTX connection failed")
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case 200:
	case 404:
		return fmt.Errorf("no existing OTX report found")
	case 401, 403:
		return fmt.Errorf("OTX authentication or permission denied")
	case 429:
		return fmt.Errorf("OTX rate limit reached")
	default:
		return fmt.Errorf("OTX HTTP %d", resp.StatusCode)
	}
	b, e := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if e != nil {
		return e
	}
	if e := checkCredentialEcho(b, key); e != nil {
		return e
	}
	var r otxReport
	if json.Unmarshal(b, &r) != nil || r.PulseInfo == nil {
		return fmt.Errorf("invalid or incomplete OTX response")
	}
	compact, e := json.Marshal(r)
	if e != nil {
		return e
	}
	fetched = time.Now().Unix()
	raw = string(compact)
	_, e = db.Exec(`INSERT INTO provider_cache(provider,kind,value,fetched,response) VALUES('otx',?,?,?,?) ON CONFLICT(provider,kind,value) DO UPDATE SET fetched=excluded.fetched,response=excluded.response`, kind, value, fetched, raw)
	if e != nil {
		return e
	}
	return displayOTX(raw, fetched, "LIVE")
}
func displayOTX(raw string, fetched int64, source string) error {
	var r otxReport
	if json.Unmarshal([]byte(raw), &r) != nil || r.PulseInfo == nil {
		return fmt.Errorf("invalid cached OTX response")
	}
	fmt.Println("ALIENVAULT OTX INTELLIGENCE —", source)
	fmt.Println("Fetched UTC:", time.Unix(fetched, 0).UTC().Format(time.RFC3339))
	fmt.Println("Associated pulses:", r.PulseInfo.Count)
	fmt.Println("Pulse associations are not investigator assessments or proof of malicious activity.")
	return nil
}
