# SPIRAL Command Reference — v0.8.0

This reference is generated from the embedded command catalog. Geographic references are not verified victim, attacker or infrastructure locations. Region assignments are operational groupings, not political claims. `--raw` displays sanitized cached data only; free-text redaction is best effort. Candidate correlations do not establish attribution.

## CLI help conventions

`spiral -h`, `spiral --help`, `spiral -V`, `spiral --version` and `spiral --no-animation` are executable options. Inside the session, `help` lists groups, `help <module>`, `<module> -h`, `<module> --help`, and `<module> help` display module help. `<command> -h` and `<command> --help` display a documented command. `man <command>` retains the detailed reference.

## help

`help [command]`

List commands or show module help

Example: `help`

Database: None; Network: None.

## man

`man [command]`

Read detailed command documentation; use man search <term> to search

Example: `man`

Database: None; Network: None.

## about

`about`

Display project information

Example: `about`

Database: None; Network: None.

## version

`version`

Display application version

Example: `version`

Database: None; Network: None.

## clear

`clear`

Clear the terminal and leave only the prompt (alias cls)

Example: `clear`

Database: None; Network: None.

## exit

`exit`

Close the session (alias quit)

Example: `exit`

Database: None; Network: None.

## db status

`db status`

Show database status

Example: `db status`

Database: Read-only; Network: None.

## db stats

`db stats`

Show database statistics

Example: `db stats`

Database: Read-only; Network: None.

## ioc add

`ioc add <value>`

Register an indicator

Example: `ioc add example.com`

Database: Write; Network: None.

## ioc lookup

`ioc lookup <value>`

Find an exact indicator

Example: `ioc lookup example.com`

Database: Read-only; Network: None.

## ioc search

`ioc search <query>`

Search local indicators

Example: `ioc search example.com`

Database: Read-only; Network: None.

## ioc list

`ioc list`

List recent indicators

Example: `ioc list`

Database: Read-only; Network: None.

## ioc stats

`ioc stats`

Show indicator statistics

Example: `ioc stats`

Database: Read-only; Network: None.

## intel correlate

`intel correlate [--all/URL_HOST/SHARED_INDICATOR/CO_OBSERVED]`

Compute local candidate relationships

Example: `intel correlate`

Database: Read-only; Network: None.

## intel relations

`intel relations [--all/URL_HOST/SHARED_INDICATOR/CO_OBSERVED]`

List local candidate relationships

Example: `intel relations`

Database: Read-only; Network: None.

## intel graph

`intel graph [--all/URL_HOST/SHARED_INDICATOR/CO_OBSERVED]`

Render local relationships in ASCII

Example: `intel graph`

Database: Read-only; Network: None.

## intel overview

`intel overview`

Show research intelligence overview

Example: `intel overview`

Database: Read-only; Network: None.

## intel stats

`intel stats`

Show research intelligence statistics

Example: `intel stats`

Database: Read-only; Network: None.

## intel cache

`intel cache`

Count cached provider reports

Example: `intel cache`

Database: Read-only; Network: None.

## intel enrich

`intel enrich <domain/ip/hash/url> <value> [provider/all]`

Query compatible providers; default VirusTotal. Non-public research indicators are blocked.

Example: `intel enrich domain example.com rdap`

Database: Cache write; Network: External lookup requires approval.

## providers list

`providers list`

Display provider configuration; not a live health check

Example: `providers list`

Database: None; Network: None.

## providers status

`providers status`

Display provider configuration; not a live health check

Example: `providers status`

Database: None; Network: None.

## cve search

`cve search <CVE-ID> [--raw]`

Query NVD; source-reported data, not independent verification.

Example: `cve search CVE-2024-3400`

Database: Cache write; Network: External lookup requires approval.

## cve kev

`cve kev <CVE-ID> [--raw]`

Query CISA KEV for a CVE; source-reported data, not independent verification.

Example: `cve kev CVE-2024-3400`

Database: Cache write; Network: External lookup requires approval.

## cve intel

`cve intel <CVE-ID> [--full]`

Default: compact CPE summary with omitted counts; `--full` prints source applicability expressions, not a flat affected list. Patch bounds are labeled by branch and build; ambiguous bounds remain unparsed.

Combine NVD and CISA KEV by identifier; source-reported data, not independent verification.

Example: `cve intel CVE-2024-3400`

Database: Cache write; Network: External lookup requires approval.

## rdap domain

`rdap domain <value>`

Retrieve public RDAP registration data; missing country stays UNKNOWN.

Example: `rdap domain example.com`

Database: Cache write; Network: External lookup requires approval.

## rdap ip

`rdap ip <value>`

Retrieve public RDAP registration data; missing country stays UNKNOWN.

Example: `rdap ip 8.8.8.8`

Database: Cache write; Network: External lookup requires approval.

## rdap asn

`rdap asn <value>`

Retrieve public RDAP registration data; missing country stays UNKNOWN.

Example: `rdap asn AS13335`

Database: Cache write; Network: External lookup requires approval.

## ransomware recent

`ransomware recent [--limit 1-100] [--country CC] [--group NAME]`

List unverified claims. Bare command can fetch; filters use cache. Default limit 10. Use bare recent with --raw for sanitized cache JSON.

Example: `ransomware recent --limit 5`

Database: Cache write for bare command; Network: Bare command may require approval.

## ransomware stats

`ransomware stats [group/country/sector] [--chart]`

Count cached unverified claims; group is default. Use explicit dimension with --chart.

Example: `ransomware stats sector --chart`

Database: Read-only; Network: None.

## news sources

`news sources`

List configured news sources; catalog entries may not be enabled

Example: `news sources`

Database: Read-only; Network: None.

## news sync

`news sync [thn/gnews/all/africa/asia/europe/northamerica/southamerica/oceania/antarctica]`

Fetch configured RSS or GNews; GNews may use cache. Default GNews.

Example: `news sync thn`

Database: Cache write; Network: External lookup requires approval.

## news latest

`news latest`

List cached reports newest first

Example: `news latest`

Database: Read-only; Network: None.

## news threatintel

`news threatintel`

List cached reports excluding advisory category

Example: `news threatintel`

Database: Read-only; Network: None.

## news vulnerabilities

`news vulnerabilities`

Filter vulnerability reports

Example: `news vulnerabilities`

Database: Read-only; Network: None.

## news cyberattacks

`news cyberattacks`

Filter reported incidents

Example: `news cyberattacks`

Database: Read-only; Network: None.

## news search

`news search <term> [--live] [--all] [--source gnews/thn] [--limit 1-100]`

Search cached titles and descriptions; --all includes uncategorized entries; --live queries GNews with approval or fresh cache

Example: `news search phishing`

Database: Read-only unless --live (cache write); Network: None unless --live.

## news unclassified

`news unclassified`

List uncategorized cached articles for analyst review

Example: `news unclassified`

Database: Read-only; Network: None.

## news stats

`news stats`

Count cached reports; canonical URL and same-publisher title/day deduplication

Example: `news stats`

Database: Read-only; Network: None.

## research help

`research help`

Show research commands

Example: `research help`

Database: Read-only; Network: None.

## research import

`research import [public/private/confidential] <path>`

Import research; default PRIVATE

Example: `research import private research/report.md`

Database: Write; Network: None.

## research list

`research list`

List investigations

Example: `research list`

Database: Read-only; Network: None.

## research show

`research show <id>`

Display investigation

Example: `research show 1`

Database: Read-only; Network: None.

## research delete

`research delete <id>`

Find the ID with `research list`, check the displayed title and type `y`. The command permanently removes the saved report, evidence references, indicator links and investigation history. Original files and shared indicators are preserved. Type n or press Enter to cancel.

Example `research delete 4`.

## research rename

`research rename <id> <title>`

Rename investigation

Example: `research rename 2 Example investigation`

Database: Write; Network: None.

## research extract

`research extract <id> [--evidence <id>] [--all/--context]`

Extract candidate indicators from evidence

Example: `research extract 2 --all`

Database: Read-only; Network: None.

## research review

`research review <id> [--all/--context]`

Review candidate indicators

Example: `research review 2 --context`

Database: Read-only; Network: None.

## research approve

`research approve <id> <candidate-key or --select>`

Approve candidates for research; not proof of maliciousness

Example: `research approve 2 --select`

Database: Write; Network: None.

## research reject

`research reject <id> <candidate-key>`

Reject a candidate

Example: `research reject <id> <candidate-key>`

Database: Write; Network: None.

## research indicators

`research indicators <id>`

List approved indicators and assessments

Example: `research indicators 1`

Database: Read-only; Network: None.

## research assess

`research assess <id> [--batch]`

Record investigator assessments interactively

Example: `research assess 2 --batch`

Database: Write; Network: None.

## research models

Run `research list` to find the investigation ID. Use `research models ID` or `kill diamond ID` to review the case across Cyber Kill Chain, Diamond Model and ATT&CK.

`research models ID set MODEL FIELD STATUS NOTE` saves an assessment immediately. Use `chain` or `diamond` as the model and a field key such as `actions-on-objectives` or `infrastructure`. Choose `suspected` for an analyst hypothesis or `confirmed` for a finding supported by evidence. Include the evidence and any uncertainty in the note.

In this fictional example, the analyst suspects the goal of a fake form. Whether it collected any data is unverified. Replace `4` with the ID of your investigation.

```text
research models 4 set chain actions-on-objectives suspected The page appears designed to collect personal information. Successful data collection is unverified.
kill chain 4
```

Use `set` again on the same field to update its note. For guided edits, run `kill chain 4 edit` or `diamond 4 edit`, and use `save` to apply the draft.

## research overview

`research overview <id>`

Show investigation overview

Example: `research overview 1`

Database: Read-only; Network: None.

## research correlate

`research correlate <id> [--all/URL_HOST/SHARED_INDICATOR/CO_OBSERVED]`

Compute candidate relations

Example: `research correlate 2`

Database: Read-only; Network: None.

## research relations

`research relations <id> [--all/URL_HOST/SHARED_INDICATOR/CO_OBSERVED]`

List candidate relations

Example: `research relations 2 URL_HOST`

Database: Read-only; Network: None.

## research graph

`research graph <id> [--all/URL_HOST/SHARED_INDICATOR/CO_OBSERVED]`

Render candidate relations

Example: `research graph 2 --all`

Database: Read-only; Network: None.

## research assessments

`research assessments <id>`

List current assessments

Example: `research assessments 1`

Database: Read-only; Network: None.

## research history

`research history <id>`

List assessment history

Example: `research history 1`

Database: Read-only; Network: None.

## research evidence

`research evidence <id>`

List evidence references

Example: `research evidence 1`

Database: Read-only; Network: None.

## research attach

`research attach <id> <path>`

Attach evidence

Example: `research attach 2 research/evidence.txt`

Database: Write; Network: None.

## research scan

`research scan <id> <folder>`

Scan folder for evidence

Example: `research scan 2 research`

Database: Write; Network: None.

## research verify

`research verify <id>`

Verify evidence integrity

Example: `research verify 1`

Database: Read-only; Network: None.

## research missing

`research missing <id>`

List missing evidence

Example: `research missing 1`

Database: Read-only; Network: None.

## research detach

`research detach <id> <evidence-id> [--confirm]`

Detach evidence reference with confirmation

Example: `research detach 2 15`

Database: Write; Network: None.

## research relocate

`research relocate <id> <path>`

Relocate research file reference

Example: `research relocate 2 research/report.md`

Database: Write; Network: None.

## research update

`research update <id> <path>`

Update research from file

Example: `research update 2 research/report.md`

Database: Write; Network: None.

## research stats

`research stats`

Show research statistics

Example: `research stats`

Database: Read-only; Network: None.

## news clusters

`news clusters`

List possible syndicated articles with identical normalized descriptions and timestamps

Example: `news clusters`

Database: Read-only; Network: None.

## news cluster

`news cluster <id>`

Show matching syndication cluster and sources

Example: `news cluster 0123456789abcdef`

Database: Read-only; Network: None.

## news correlate

`news correlate`

Compute possible syndication, entity and shared CVE groups; not incident verification

Example: `news correlate`

Database: Read-only; Network: None.

## news incidents

`news incidents`

List entity groups and generic candidate pairs; not verified incidents

Example: `news incidents`

Database: Read-only; Network: None.

## darkweb search

`darkweb search <public keyword> [--raw]`

Display sanitized indexed title and description, unverified; no addresses or direct Tor access

Example: `darkweb search phishing`

Database: Cache write; Network: External lookup requires approval.

## cache raw

`cache raw <provider> <kind> <value>`

Display sanitized allowlisted cached JSON; no network; free text redaction is best effort

Example: `cache raw gnews news phishing`

Database: Read-only; Network: None.

## news geo

`news geo`

Count explicit geographic references in cached articles; not victim attribution

Example: `news geo`

Database: Read-only; Network: None.

## news country

`news country <ISO code or unknown>`

Filter textual country references from ISO country and territory vocabulary; aliases incomplete

Example: `news country PT`

Database: Read-only; Network: None.

## news region

`news region <region or unknown>`

Filter textual geographic references; not publisher region

Example: `news region europe`

Database: Read-only; Network: None.

## Secure Vault

See [SECURE_VAULT.md](SECURE_VAULT.md) for setup, migration and limitations.

| Command | Purpose |
|---|---|
| `vault init` | Create a local encrypted vault |
| `vault unlock` | Unlock with master password |
| `vault lock` | Lock and discard in-memory credentials best effort |
| `vault status` | Show state and timeout |
| `vault list` | Show provider names and configured state only |
| `vault set <provider>` | Add or replace a key using hidden input |
| `vault remove <provider>` | Remove a key after confirmation |
| `vault migrate` | Import missing valid legacy keys and report rejected/missing providers |
| `vault passwd` | Change master password and re-encrypt |

## Digital Risk Protection

See [DRP.md](DRP.md). Commands: `drp add brand <name>`, `drp add domain <domain>`, `drp list`, `drp scan`, `drp remove <id>`, `drp alerts`, `drp history`, `drp ack <id>`, `drp stats`, `drp export`.


## globe

`globe [mode] [options]`

Render cached geographic references on an ASCII globe; options: --country CODE, --last DURATION, --center LONGITUDE, --latitude LATITUDE, --width 32..120, --plain

Example: `globe --country PT --last 24h`

Database: Read-only cache; Network: None.

## globe news

`globe news`

Classified cached news

Example: `globe news`

Database: Read-only cache; Network: None.

## globe phishing

`globe phishing`

Cached phishing and fraud news

Example: `globe phishing`

Database: Read-only cache; Network: None.

## globe cve

`globe cve`

Cached news mentioning CVE identifiers

Example: `globe cve`

Database: Read-only cache; Network: None.

## globe darkint

`globe darkint`

Cached indexed Dark Web textual references

Example: `globe darkint`

Database: Read-only cache; Network: None.

## globe ransomware

`globe ransomware`

Cached ransomware provider country claims

Example: `globe ransomware`

Database: Read-only cache; Network: None.

## globe rotate

`globe rotate`

Rotate through 12 views; --frames 2..24

Example: `globe rotate`

Database: Read-only cache; Network: None.

## globe connections

`globe connections`

Report absence of verified endpoint pairs; no inferred links

Example: `globe connections`

Database: Read-only cache; Network: None.

See [GLOBE.md](GLOBE.md) for shared options and limitations. Bare `globe` animates in supported interactive terminals; `globe --static` renders a snapshot; `globe -h` displays help.

## 0.8.0.1 commands

| Syntax | Description | Example |
|---|---|---|
| `globe animation <on/off/status>` | Persist animation preference; interactive terminals only | `globe animation off` |
| `news sources list` | List custom sources | `news sources list` |
| `news sources add ID HTTPS_URL [auth]` | Register immutable HTTPS endpoint; auth none/bearer/api-key | `news sources add example https://example.com/feed none` |
| `news sources remove ID` | Remove custom source after deleting its key; keep history | `news sources remove example` |
| `news sources enable ID` | Enable custom source | `news sources enable example` |
| `news sources disable ID` | Disable custom source | `news sources disable example` |
| `news sources info ID` | Show source status without credential values | `news sources info example` |
| `news sources test ID` | Validate supported response without caching | `news sources test example` |
| `news sources sync ID` | Retrieve and cache supported response | `news sources sync example` |
| `news sources results ID` | Display cached custom response | `news sources results example` |
| `news sources key ID` | Set or replace encrypted key through hidden prompt | `news sources key example` |
| `news sources unkey ID` | Remove encrypted key | `news sources unkey example` |
| `cve sources list` | List custom sources | `cve sources list` |
| `cve sources add ID HTTPS_URL [auth]` | Register immutable HTTPS endpoint; auth none/bearer/api-key | `cve sources add example https://example.com/feed none` |
| `cve sources remove ID` | Remove custom source after deleting its key; keep history | `cve sources remove example` |
| `cve sources enable ID` | Enable custom source | `cve sources enable example` |
| `cve sources disable ID` | Disable custom source | `cve sources disable example` |
| `cve sources info ID` | Show source status without credential values | `cve sources info example` |
| `cve sources test ID` | Validate supported response without caching | `cve sources test example` |
| `cve sources sync ID` | Retrieve and cache supported response | `cve sources sync example` |
| `cve sources results ID` | Display cached custom response | `cve sources results example` |
| `cve sources key ID` | Set or replace encrypted key through hidden prompt | `cve sources key example` |
| `cve sources unkey ID` | Remove encrypted key | `cve sources unkey example` |
| `providers custom list` | List custom sources | `providers custom list` |
| `providers custom add ID HTTPS_URL [auth]` | Register immutable HTTPS endpoint; auth none/bearer/api-key | `providers custom add example https://example.com/feed none` |
| `providers custom remove ID` | Remove custom source after deleting its key; keep history | `providers custom remove example` |
| `providers custom enable ID` | Enable custom source | `providers custom enable example` |
| `providers custom disable ID` | Disable custom source | `providers custom disable example` |
| `providers custom info ID` | Show source status without credential values | `providers custom info example` |
| `providers custom test ID` | Validate supported response without caching | `providers custom test example` |
| `providers custom sync ID` | Retrieve and cache supported response | `providers custom sync example` |
| `providers custom results ID` | Display cached custom response | `providers custom results example` |
| `providers custom key ID` | Set or replace encrypted key through hidden prompt | `providers custom key example` |
| `providers custom unkey ID` | Remove encrypted key | `providers custom unkey example` |
| `cve sources lookup ID CVE-ID` | Look up a CVE in a custom source cache | `cve sources lookup advisories CVE-2024-12345` |
