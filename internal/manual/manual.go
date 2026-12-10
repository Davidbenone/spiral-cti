package manual

import (
	_ "embed"
	"fmt"
	"io"
	"strings"
)

//go:embed pages.txt
var pages string

//go:embed analyst.txt
var analyst string

func Show(w io.Writer, query string, detailed bool) {
	query = strings.ToLower(strings.Join(strings.Fields(query), " "))
	if query == "guide" || query == "configuration" || query == "security" || query == "examples" || query == "troubleshooting" || query == "glossary" {
		fmt.Fprintln(w, analyst)
		return
	}
	if query == "cls" {
		query = "clear"
	}
	if query == "quit" {
		query = "exit"
	}
	if query == "saved" {
		query = "save"
	}
	search := strings.HasPrefix(query, "search ")
	found := false
	matches := 0
	if search {
		fmt.Fprintln(w, "SPIRAL MANUAL SEARCH")
	}
	group := ""
	for _, line := range strings.Split(strings.TrimSpace(pages), "\n") {
		p := strings.Split(line, "|")
		if len(p) != 7 {
			continue
		}
		if search {
			if !strings.Contains(strings.ToLower(line), strings.TrimPrefix(query, "search ")) {
				continue
			}
		} else if query != "" && p[1] != query && !strings.HasPrefix(p[1], query+" ") {
			continue
		}
		found = true
		matches++
		if search {
			fmt.Fprintf(w, "\n%s\n  %s\n  Example: %s\n  Full documentation: man %s\n", p[2], p[3], p[4], p[1])
			continue
		}
		if detailed && p[1] == query && !search {
			fmt.Fprintf(w, "SPIRAL MANUAL — %s(1)\n\nNAME\n  %s\n\nSYNOPSIS\n  %s\n\nDESCRIPTION\n  %s\n\nOPTIONS\n  %s\n\nEXAMPLES\n  %s\n\nDATABASE ACCESS\n  %s\n\nNETWORK ACCESS\n  %s\n\nDATA SOURCE\n  %s\n\nREQUIREMENTS\n  %s\n\nLIMITATIONS\n  %s\n\nSEE ALSO\n  help; man %s\n", strings.ToUpper(strings.ReplaceAll(p[1], " ", "-")), p[1], p[2], p[3], options(p[1], p[2]), p[4], p[5], p[6], source(p[0]), requirements(p[0], p[6]), limitations(p[0]), strings.Fields(p[1])[0])
			return
		}
		if group != p[0] {
			group = p[0]
			fmt.Fprintln(w, "\n"+group)
		}
		fmt.Fprintf(w, "  %s\n    %s\n", p[2], p[3])
		if query == "soc" || query == "aurora" {
			fmt.Fprintf(w, "    Example: %s\n    Details: man %s\n\n", p[4], p[1])
		}
	}
	if search {
		fmt.Fprintf(w, "\n%d matching command(s).\n", matches)
	}
	if !found {
		fmt.Fprintln(w, "No manual entry found.")
	}
	if query == "aurora" {
		fmt.Fprintln(w, "\nTRIBUTE\n  who is aurora\n    See Aurora's ASCII portrait and read the story behind the module's name.")
	}
	fmt.Fprintln(w, "\nUse man <command> for details; man search <term> to search; man guide for the analyst manual.")
}

func options(name, syntax string) string {
	switch name {
	case "uninstall":
		return "Kali .deb installation only. Exit SPIRAL and run Spiral uninstall from the system terminal. Confirm removal when APT asks. The command keeps your profile, including investigations, configuration, vault and translation model."
	case "soc timeline", "soc stats", "soc export":
		filters := `--last DURATION       Publication time in UTC, e.g. 24h or 168h (max. 8760h).
  --since YYYY-MM-DD    From this UTC calendar date, inclusive.
  --until YYYY-MM-DD    Through this UTC calendar date, inclusive.
  --classified         Exclude uncategorized articles.
  --triage             Exclude uncategorized articles and commercial press releases.
  --category NAME      Exact category, e.g. "REPORTED INCIDENT".
  --source NAME        Exact publisher or provider ID, case-insensitive.
  --country CODE       Country mentioned in the article, e.g. PT, or unknown.

  Use --last on its own or use --since and/or --until.`
		switch name {
		case "soc timeline":
			return filters + "\n  --limit N            Show 1–10000 articles (default 25).\n  " + socTitleOptions
		case "soc export":
			return filters + "\n  --limit N            Export up to 1–10000 articles (default all matches).\n  " + socTitleOptions + "\n  --out FILE.json      Required last option. Quote paths with spaces. Existing files are kept."
		default:
			return filters
		}
	case "soc show":
		return socArticleID + "\n  " + socTitleOptions
	case "soc related":
		return socArticleID + "\n  Suggestions share a category, at least two informative headline terms and publication times within 72 hours. Review each source before linking reports."
	case "aurora add":
		return "NAME uses 1–32 lowercase letters, digits or hyphens and starts with a letter or digit. PHRASE accepts up to 120 characters and must contain a letter or digit. A new rule starts enabled."
	case "aurora enable", "aurora disable":
		return "NAME is a saved rule name from aurora list. The new status is saved in the local database."
	case "aurora run":
		return "NAME selects one enabled rule. Omit it to use all enabled rules.\n  --last DURATION   Limit by publication time in UTC (e.g. 168h, maximum 8760h).\n  --limit N         Display 1–10000 matches (default 25).\n  Each match includes the rule name, excerpt, source and article ID for soc show."
	case "aurora research":
		return "ID is the numeric investigation ID from research list. NAME is an optional enabled rule from aurora list. Omit it to use all enabled rules. Results show the first excerpt per rule. The search covers the saved report and title."
	case "aurora sigma":
		return "Find the evidence ID with research evidence ID. Use one .yml or .yaml rule and attached JSON or JSON Lines events. Select evidence with the log source and field names expected by the rule. Supports single-event conditions. Correlation is outside this preview."
	case "aurora yara":
		return "Find the evidence ID with research evidence ID. Use a self-contained .yar or .yara source file. Keep the engines folder beside SPIRAL. Office Open XML evidence is scanned as a file and as decompressed parts."
	case "aurora generate":
		return "FORMAT is sigma or yara. Use the investigation ID from research list. Example: aurora generate sigma 1. By default, Sigma uses approved DNS domains when available and approved phone numbers otherwise. To choose a Sigma profile explicitly, add dns (QueryName), phone (DestinationNumber), or ip (DestinationIp). The ip profile requires review of the addresses as destinations in your evidence. Use save [path] to write the displayed code."
	case "providers status":
		return "public: no key needed. configured: a key is available in the vault. not configured: no key is stored for this provider. If the vault is locked or not initialized, use vault status first. See API KEYS AND PROVIDER STATUS in man guide."
	case "save":
		return "With no PATH, type y and press Enter to save in rules/. Type n or press Enter alone to cancel. SPIRAL chooses the filename from the investigation ID and rule format and adds a numeric suffix when needed. With PATH, use .yml or .yaml for Sigma and .yar or .yara for YARA. The specified parent directory must exist. saved is an alias for save."
	case "globe":
		return "Modes: news, phishing, cve, darkint, ransomware, rotate, connections. --country CODE or unknown; --last DURATION (cache fetch time); --center LONGITUDE; --latitude LATITUDE; --width 32..120; --plain; --static; --no-news-sync skips automatic public RSS refresh. The interactive Globe checks the catalog when opened and every 30 minutes while open. Use --title original or --title edited to show source-language titles. Opening the interactive Globe with a missing model displays \"Download model for offline English translation (1.12 GB)? [y/N]\". SPIRAL remembers if you decline. Press T to open the download prompt when the model is missing. Each download attempt requires confirmation. Interactive keys: Space or p, a/d, w/s, +/-, r, q. Press U to refresh public RSS feeds from the news source catalog in the background without an API key. The panel returns to the newest page after an update. A ~ marks an explicit Africa, Middle East, Arctic or Antarctica mention when the article identifies no country. It indicates a region reference. Use [ and ] to browse cached headlines with publication times (UTC). Select a headline and press L to toggle its attacker and target markers when available. The globe automatically checks publisher articles when cached news lacks geography. Press E to inspect evidence. globe animation on/off/status. Rotate supports --frames 2..24."
	case "globe rotate":
		return "--frames 2..24; default 12. Common globe filters apply. --plain prints without delay."
	case "ransomware stats":
		return "group: threat group; country: reported country; sector: industry; --chart: ASCII bars."
	case "ransomware recent":
		return "--limit: 1–100; --country: reported country code; --group: reported group name; bare recent --raw: sanitized cache only."
	case "research import":
		return "public/private/confidential: classification; default PRIVATE. <path>: local research file."
	case "research delete":
		return "Use the ID from research list. Check the displayed title and type y to permanently remove the saved report, evidence references, indicator links, and investigation history. Type n or press Enter to cancel. Original files and shared indicators are preserved."
	case "research models set":
		return "Use research list to find the case ID. MODEL is chain or diamond. FIELD is a lowercase key such as actions-on-objectives or infrastructure. STATUS is suspected for a hypothesis or confirmed for a finding supported by evidence. NOTE is the evidence and any uncertainty. Set saves immediately. Review the example with kill chain 4 after substituting your case ID."
	case "research assess":
		return "<id>: research ID; --batch: interactive batch assessment."
	case "news geo":
		return "None. Counts textual references only; unknown is not a verified location."
	case "news country":
		return "ISO alpha-2 country/territory code or unknown. Matches text, not source region or confirmed victim location."
	case "news region":
		return "africa, asia, europe, northamerica, southamerica, oceania, antarctica, unknown. Textual references only."
	case "cve intel":
		return "CVE-ID: vulnerability identifier; --full: all CPE applicability expressions; default: bounded summary with omitted counts."
	case "cve search", "cve kev":
		return "CVE-ID: vulnerability identifier; --raw: sanitized cached JSON, no network."
	case "darkweb search":
		return "Public keyword; --raw: sanitized cache only. Never accesses onion services directly."
	case "cache raw":
		return "Provider, kind, cache value. Allowlisted sanitized JSON; no network."
	case "news cluster":
		return "<id>: exactly 16 hexadecimal characters from news clusters."
	case "news search":
		return "<term>: text search; --all: include unclassified; --live: authorized GNews lookup; --source: gnews, thn or custom:news:ID; --limit: 1–100."
	case "news sync":
		return "thn: RSS; gnews: API; all: all enabled feeds and GNews; regional selectors: africa, asia, europe, northamerica, southamerica, oceania, antarctica. Default: gnews."
	}
	if syntax == name {
		return "None."
	}
	return "Arguments: " + strings.TrimPrefix(syntax, name+" ")
}

const socArticleID = "Copy the 16-character article ID inside brackets from soc timeline --triage. Omit the brackets. The example works when that article is in the local cache."
const socTitleOptions = "--title STYLE        original (source headline, default) or edited (display edits)."

func source(group string) string {
	switch group {
	case "GLOBE":
		return "Local cached reports and embedded Natural Earth geography"
	case "SECURE VAULT":
		return "Local encrypted vault (data/vault.enc)"
	case "VULNERABILITY":
		return "NVD and/or CISA KEV"
	case "RDAP":
		return "Public RDAP registries"
	case "RANSOMWARE":
		return "Ransomware.live"
	case "NEWS", "ANALYTICS":
		return "GNews and configured RSS/Atom feeds"
	case "AURORA":
		return "Local rule files, Research evidence and saved reports, or cached news"
	case "PROVIDERS":
		return "Configured provider or local configuration"
	default:
		return "Local SPIRAL data or session"
	}
}
func requirements(group, network string) string {
	if network != "None" {
		return "Cached response or authorized network access; API credentials where required."
	}
	if group == "SECURE VAULT" {
		return "Interactive Windows or Linux terminal for secret entry; master password for unlock."
	}
	if group == "RESEARCH" {
		return "Existing research ID where applicable; accessible local files for file operations."
	}
	return "Running SPIRAL session; local database where applicable."
}
func limitations(group string) string {
	switch group {
	case "GLOBE":
		return "Country references and provider claims are not verified incident coordinates. No inferred links or live attack traffic. Missing map points are counted separately."
	case "SECURE VAULT":
		return "Protects credentials at rest; not against a compromised host, memory dumps, or old plaintext copies. No password recovery."
	case "RANSOMWARE":
		return "Claims and geography are not independently verified."
	case "NEWS", "ANALYTICS":
		return "Cached reports, not verified incidents; canonical URL and same-publisher title/day deduplication; geographic references are not attribution."
	case "RDAP":
		return "Registration country is not physical location."
	case "VULNERABILITY":
		return "Source-reported version fields; consult vendor advisories."
	case "AURORA":
		return "Phrase searches match contiguous whole words in the selected source. Sigma and YARA require matching hashes for attached evidence and accept a rule file up to 1 MiB and an evidence file up to 32 MiB. A match is a lead for review."
	case "INTELLIGENCE", "RESEARCH":
		return "Candidate relations and assessments do not establish attribution."
	default:
		return "Results depend on available local or provider data."
	}
}

// ShowPaged optionally pauses every 22 lines; q returns to the command prompt.
func ShowPaged(w io.Writer, query string, detailed bool, next func() bool) {
	var b strings.Builder
	Show(&b, query, detailed)
	lines := strings.Split(b.String(), "\n")
	for i, line := range lines {
		if i > 0 && i%22 == 0 {
			fmt.Fprint(w, "-- Enter: next page; q: quit -- ")
			if !next() {
				return
			}
		}
		fmt.Fprintln(w, line)
	}
}
