# Digital Risk Protection — 0.7.2 preview
Created by @davidb3

DRP reviews existing local cached intelligence on demand. It never performs network requests, generates domain permutations, resolves DNS, opens onion sites or downloads leaked material. Refresh caches separately using the existing authorized provider commands. Only indexed public/authorized metadata is used; the sources can be incomplete, inaccurate or stale.

## Commands

| Command | Purpose |
|---|---|
| `drp add brand Example Bank` | Add a literal brand watch |
| `drp add domain example.com` | Add an ASCII domain watch |
| `drp list` | List current watches |
| `drp remove 1` | Remove a watch; retain its historical alerts |
| `drp scan` | Review cached news, ransomware claims and OnionSearch metadata; save candidates |
| `drp alerts` | List up to 100 open alerts |
| `drp history` | List up to 100 recent alerts including acknowledged ones |
| `drp ack 1` | Acknowledge an alert without deleting it; repeated calls do not change its timestamp |
| `drp stats` | Count all/open/acknowledged alerts |
| `drp export` | Print JSON report of up to 1000 recent alerts to terminal; copy manually; not a file writer |
| `drp -h` | List commands and examples |

## Detection and confidence

- Literal, case-insensitive brand/domain boundary matching across title and description (including indexed name, snippet and summary fallbacks), plus ransomware website metadata. Literal domain matching does not include subdomains; it is not a DNS lookup.
- Domain similarity: extract observed ASCII hostname-like tokens from cached title/description and ransomware website metadata; URLs contribute their hostname only; userinfo URLs, email addresses, IPs and onion hostnames excluded from similarity extraction. Compare first label at one edit (insertion/deletion/substitution/adjacent transposition) with same suffix, or identical first label with a different single-label suffix. Watched first label must contain at least four characters. No public suffix resolution, IDN/homograph analysis, DNS, registration, page inspection or active discovery. Candidate domains are not proven malicious.
- News mention: LOW risk / MEDIUM confidence. Ransomware claim: MEDIUM/MEDIUM. Dark Web indexed reference or similar-domain candidate: MEDIUM/LOW. These fixed triage labels are heuristic priorities and matching confidence, not calibrated probabilities or confirmed compromise.
- No credential dump search, leak validation or exposure verification. Exposure signals are limited to existing cached metadata. No automatic monitoring or notifications yet.

## Persistence and privacy

A new `drp_alerts` table is created lazily; existing watchlists remain intact. A scan inserts candidates atomically after reading cache rows. Deduplication uses a fingerprint of watch kind/value, provider, source kind, category, candidate, and best-effort sanitized title/description. Repeated scans keep acknowledgement state and update minimum/maximum cache retrieval timestamps; these are not event or attack times. Cross-provider mentions remain separate; edited or redaction-changed metadata can create another alert. No raw URLs or descriptions are persisted in the alert table. Free-text redaction is best effort, not a guarantee of anonymity. Watchlists, alerts and provider cache are **not encrypted by the Secure Vault**; keep the SQLite file and any exported reports private. Removing a watch stops future matching but deliberately preserves historical alerts. Scan display capped at 100; alert lists capped at 100; JSON includes `truncated` when capped at 1000. There is no pagination, retention policy or automated purge yet.

## Validation

`go test -count=1 -v -tags sqliteintegration ./...`, `go vet ./...`, `go build -o spiral.exe .`. See `TEST-0.7.2.txt` for actual environment and limitations. Use an isolated copy and synthetic fixtures when testing.
