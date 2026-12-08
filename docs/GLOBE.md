# Global Threat Monitor — 0.8.0.2 preview

Offline orthographic ASCII globe from Natural Earth low-resolution geography, with green land, black ocean (terminal background), red country markers and gray rim. The embedded mask and representative country points require no runtime downloads. `--plain` disables ANSI color and animation delays.

- `globe` — all supported cached references; animated by default in suitable interactive terminals.
- `globe news`, `globe phishing`, `globe cve`, `globe darkint`, `globe ransomware` — filter cached reports. CVE mode is geographic references in classified news mentioning CVEs, not NVD location data.
- `globe --country PT` — filter and center on Portugal (when a representative point exists).
- `globe --country unknown` — count reports without geographic references.
- `globe --last 24h` — filter by cache retrieval time, not incident time.
- `globe --center -60 --latitude 15 --width 64` — change viewpoint; width 32–120 characters.
- `globe rotate --frames 12` — bounded rotation; 2–24 frames at 250ms intervals (plain mode prints frames immediately).
- `globe connections` — explicitly reports no verified endpoint-pair dataset. No fabricated attack lines.
- `globe -h`, `man globe` — help.

Country markers are aggregate textual references or ransomware provider country claims, not attackers, victims, infrastructure coordinates or verified incidents. No inference from publisher, IP registration, or domain suffix. Counts may overlap across countries, and conservative deduplication is not incident correlation. Unknown locations, unmapped territories and far-side references are counted separately. The static view displays a country summary from the existing cache. A ~ marks an explicit Africa, Middle East, Arctic or Antarctica mention when the article identifies no country. It indicates a region reference. The interactive Globe refreshes public RSS feeds from the news source catalog when opened and every 30 minutes while open. Each feed is fetched only if its cache is missing or at least 30 minutes old. A failed request preserves the existing cache. Use `globe --no-news-sync` to skip the automatic RSS check. Press `U` to refresh public RSS feeds from the news source catalog in the background without an API key. The footer reports the result and the news panel returns to its first page after a successful refresh. Interactive keys are documented in the user manual; the static connections command reports the availability of verified endpoint pairs. Native Windows and NetHunter rendering still require validation.

`globe --static` renders one frame. `globe animation off` and `globe animation on` persist preferences. Press q to exit the animated view. See the user manual.

The interactive panel lists cached headlines by publication time in UTC, newest first. Missing publication times appear last. Countries are geographic references in the headline or description, plus any explicitly reported attacker and target countries. Use `]` for older news and `[` for newer news. In narrow terminals the panel is hidden.
Each headline lists the source-reported attacker and target countries. A dash means the source did not specify a mappable country for that role.

Drag the globe with the left mouse button to rotate or tilt it. Release the button to hold the view; press Space to resume automatic rotation.

Hover over a headline to highlight it and pulse its visible country markers. Click a headline or press its number (1–5) to rotate the globe to its mapped geography, including while paused. A headline without mapped geography leaves the view in place. Select a headline with both roles and click the A/T button or press `L` to show or hide the pulsing red markers. They start off and stay with the selection until you hide them or change articles. `A` marks the reported attacker country and `T` the reported target country. When the markers share a cell, they alternate. RSS and Atom sources can provide optional `attackerCountry` and `targetCountry` elements containing two-letter country codes. This layer shows source claims at country scale. It does not track live traffic or infer roles from country mentions.

### Automatic English headlines

Interactive news pages translate headlines to English in the SPIRAL process, using the Go inference engine goinfer and the Qwen2.5 1.5B Instruct model. On opening the interactive Globe, a missing model displays `Download model for offline English translation (1.12 GB)? [y/N]`. Press Y to download from Hugging Face or N or Enter to decline. SPIRAL remembers if you decline. Each download attempt requires confirmation. Keep the Globe open to see download progress and the estimated time remaining when available. SPIRAL verifies SHA-256 and stores the model in `data/news-translator/` for offline use. Saved translations appear immediately from SQLite. Headlines confidently identified as English are shown unchanged. After processing the visible page, SPIRAL prepares the next one in the background.

Original headlines stay visible during translation or when a translation is unavailable. The metadata and geographic attribution use the original records. Press T to retry a failed download or revisit a declined download. See the [README](../README.md#optional-offline-translation) for resource requirements.

With the model already installed, a Linux test took about 15 seconds for three new headlines (roughly 5 seconds each). The panel shows this as an estimate while translation is pending. Actual times vary with the computer and headline length. SQLite cache hits display immediately. The first model download is separate from this estimate.

### Geographic evidence

SPIRAL analyses the title, description, summary and other text already in the feed. It recognises country names, selected cities and regional references. A region such as Europe can appear without assigning a country or a map point. It stores the analysis in SQLite when news is cached and fills in older entries on first use. An explicit affected location can identify a target country. Headquarters and suspected links are listed separately. A worldwide impact is marked Global, and ordinary place mentions cannot establish an attacker country.

When the feed has no geography, the interactive globe automatically checks eligible publisher articles on the current and next page. It reads one article at a time, with a five-second time limit and a 256 KiB read limit per request. Redirects are skipped. The reader uses article paragraphs or published articleBody metadata when available. Results are saved locally, including articles read successfully that contain no geographic evidence. Failed requests are attempted once per headline per globe session. Press `E` to inspect the evidence for a selected headline. The displayed list keeps its current filter results until reopening the globe.

Translated headlines in the globe carry an `[Auto EN]` label. If a translation changes numeric tokens or removes the exact names pCloud or 1Password, SPIRAL shows the source headline.

Use `globe --title original` to view source-language headlines or `globe --title edited` for source-language headlines with the display edits documented in the README. Both modes skip automatic translation. Without this option, translated headlines carry the `[Auto EN]` label.
