package providers

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"os"
	"sort"
	"strings"
	"time"
	"unicode"
)

const globeModelPrompt = "Download model for offline English translation (1.12 GB)? [y/N]"
const spiralPreferencesSchema = `CREATE TABLE IF NOT EXISTS spiral_preferences (name TEXT PRIMARY KEY,value TEXT NOT NULL)`

func GlobeAnimation(db *sql.DB, value string) (bool, error) {
	if _, e := db.Exec(spiralPreferencesSchema); e != nil {
		return false, e
	}
	if value != "" {
		if value != "on" && value != "off" {
			return false, fmt.Errorf("usage: globe animation on|off|status")
		}
		_, e := db.Exec(`INSERT INTO spiral_preferences(name,value) VALUES('globe_animation',?) ON CONFLICT(name) DO UPDATE SET value=excluded.value`, value)
		return value == "on", e
	}
	var v string
	e := db.QueryRow(`SELECT value FROM spiral_preferences WHERE name='globe_animation'`).Scan(&v)
	if e == sql.ErrNoRows {
		return true, nil
	}
	return v == "on", e
}

// InteractiveGlobe redraws a single alternate-screen frame from cached data.
func InteractiveGlobe(db *sql.DB, w io.Writer, args []string, commands <-chan string, terminalSize func() (cols, rows int, ok bool)) error {
	return interactiveGlobe(db, w, args, commands, terminalSize, fetchRSS, downloadGlobeModel)
}

func interactiveGlobe(db *sql.DB, w io.Writer, args []string, commands <-chan string, terminalSize func() (cols, rows int, ok bool), fetch func(context.Context, string, string) ([]byte, int, error), download func(context.Context, string, func(string)) error) error {
	o, e := parseGlobe(args)
	if e != nil {
		return e
	}
	canRefreshNews := o.mode != "darkint" && o.mode != "ransomware"
	canOfferModel := canRefreshNews && o.titleStyle == ""
	now := time.Now()
	if e := initCache(db); e != nil {
		return e
	}
	var locations newsGeoCache
	if o.mode != "darkint" && o.mode != "ransomware" {
		locations = prepareNewsGeography(db)
	}
	r, e := collectGlobe(db, o, now, locations)
	if e != nil {
		return e
	}
	headlines, e := globeHeadlines(db, o, now, locations)
	if e != nil {
		return e
	}
	o.compact = true
	const frameSpace = 11 // Header, summary, controls, RSS status and spacing.
	var lastCols, lastRows, pageStart, pageSize, mouseX, mouseY int
	var mapWidth, mapHeight, dragX, dragY int
	dragging := false
	start := o
	hovered, selected := -1, -1
	markersEnabled := false
	buttonWidth := 0
	pulse := false
	var focus [2]float64
	focusing := false
	focusNews := func(index int) {
		if selected != index {
			markersEnabled = false
		}
		selected = index
		news := headlines[index]
		focusing = false
		var mapped []string
		for _, code := range news.countries {
			if _, ok := globeCenters[code]; ok {
				mapped = append(mapped, code)
			}
		}
		focusing = len(mapped) != 0
		if !focusing {
			return
		}
		if news.pair.complete() {
			focus[0], focus[1] = globeRolesCenter(&news.pair)
		} else {
			focus[0], focus[1] = globeCountryCenter(mapped)
		}
	}
	paused := o.country != ""
	toggleMarkers := func() {
		if selected < 0 || !headlines[selected].pair.complete() {
			return
		}
		markersEnabled = !markersEnabled
		if markersEnabled {
			focusNews(selected)
			paused = true
		}
	}
	speed := 3.0
	tick := time.NewTicker(125 * time.Millisecond)
	defer tick.Stop()
	if _, e = io.WriteString(w, "\x1b[?1049h\x1b[?25l\x1b[?1006h\x1b[?1003h"); e != nil {
		return e
	}
	defer io.WriteString(w, "\x1b[?1003l\x1b[?1006l\x1b[0m\x1b[?25h\x1b[?1049l")
	translatorCtx, stopTranslator := context.WithCancel(context.Background())
	defer stopTranslator()
	localTranslator := newGlobeLocalTranslator(translatorCtx)
	var modelChoice string
	modelFile, modelErr := os.Stat(globeModelPath)
	modelReady := modelErr == nil && modelFile.Mode().IsRegular() && modelFile.Size() > 0
	modelMissing := os.IsNotExist(modelErr)
	if canOfferModel && modelMissing {
		if _, err := db.Exec(spiralPreferencesSchema); err != nil {
			return err
		}
		if err := db.QueryRow("SELECT value FROM spiral_preferences WHERE name='globe_model_download'").Scan(&modelChoice); err != nil && err != sql.ErrNoRows {
			return err
		}
	}
	askModel := canOfferModel && modelMissing && modelChoice != "off"
	modelStatus := ""
	var modelNoticeExpiry <-chan time.Time
	modelProgress := make(chan string, 1)
	modelResult := make(chan error, 1)
	startModelDownload := func() {
		modelMissing = false
		modelStatus = "Downloading model (1.12 GB)..."
		go func() {
			modelResult <- download(translatorCtx, globeModelPath, func(status string) {
				select {
				case modelProgress <- status:
				default:
				}
			})
		}()
	}

	updates := make(chan globeTranslationUpdate)
	type articleUpdate struct {
		index  int
		result newsGeography
		err    error
	}
	articleUpdates := make(chan articleUpdate, 1)
	articleIndex := -1
	attemptedArticles := make(map[int]bool)
	showEvidence := false
	startArticleLookup := func(start, end int) {
		if articleIndex >= 0 {
			return
		}
		index := nextGlobeArticle(headlines, attemptedArticles, start, end)
		if index < 0 {
			return
		}
		articleIndex = index
		attemptedArticles[index] = true
		go func(index int, article object) {
			text, err := readNewsArticle(translatorCtx, customClient(), val(article["url"]))
			update := articleUpdate{index: index, err: err}
			if err == nil {
				update.result = analyzeNewsGeography(article, text)
				saveNewsGeography(translatorCtx, db, newsGeoKey(article), update.result)
			}
			articleUpdates <- update
		}(index, headlines[index].article)
	}
	articleStatus := func(index int) string {
		switch {
		case index == articleIndex:
			return "Reading publisher article..."
		case index < 0:
			return ""
		case headlines[index].geo.Article:
			if len(headlines[index].geo.Countries) > 0 || headlines[index].geo.Global {
				return "Publisher evidence | E"
			}
			return "No geography in article"
		case attemptedArticles[index]:
			return "Publisher article unavailable"
		default:
			return ""
		}
	}
	var stopTranslation context.CancelFunc
	defer func() {
		if stopTranslation != nil {
			stopTranslation()
		}
	}()
	translatedStart, translatedEnd, generation := -1, -1, 0
	var displayPage []globeHeadline
	var translationsPending int
	var translationFailed bool
	newsSyncStatus := ""
	type newsSyncResult struct {
		manual            bool
		succeeded, failed int
		err               error
	}
	var newsSync <-chan newsSyncResult
	reloadPending := false
	startNewsSync := func(manual bool) {
		if !canRefreshNews || newsSync != nil || reloadPending {
			return
		}
		result := make(chan newsSyncResult, 1)
		newsSync = result
		newsSyncStatus = "Updating RSS..."
		go func() {
			succeeded, failed, err := refreshGlobeCatalog(translatorCtx, db, manual, fetch)
			result <- newsSyncResult{manual: manual, succeeded: succeeded, failed: failed, err: err}
		}()
	}
	var newsRefresh <-chan time.Time
	if canRefreshNews && !o.noNewsSync {
		timer := time.NewTicker(globeRSSInterval)
		defer timer.Stop()
		newsRefresh = timer.C
		startNewsSync(false)
	}
	var pendingResult newsSyncResult
	reloadNews := func() error {
		reloadPending = false
		updatedAt := time.Now()
		report, err := collectGlobe(db, o, updatedAt, locations)
		if err != nil {
			return err
		}
		items, err := globeHeadlines(db, o, updatedAt, locations)
		if err != nil {
			return err
		}
		r, headlines, now = report, items, updatedAt
		pageStart, translatedStart = 0, -1
		selected, hovered = -1, -1
		showEvidence, markersEnabled, focusing = false, false, false
		clear(attemptedArticles)
		if len(headlines) > 0 {
			_, _ = db.ExecContext(translatorCtx, globeTranslationSchema)
		}
		return nil
	}
	if len(headlines) > 0 {
		_, _ = db.ExecContext(translatorCtx, globeTranslationSchema)
	}
	draw := func() error {
		cols, rows, ok := terminalSize()
		if !ok {
			return fmt.Errorf("terminal size unavailable")
		}
		lastCols, lastRows = cols, rows
		pageSize, mapWidth, mapHeight, buttonWidth = 0, 0, 0, 0
		hovered = -1
		var frame strings.Builder
		frame.WriteString("\x1b[H\x1b[2J")
		if cols < 34 || rows < 23 {
			frame.WriteString("Enlarge terminal; q to exit.")
		} else {
			view := o
			if markersEnabled && selected >= 0 {
				view.roles = &headlines[selected].pair
				view.pulse = pulse
			}
			view.legend = globeLegend(o.mode, cols-1)
			var translationLines []string
			if canRefreshNews {
				status := modelStatus
				switch {
				case askModel:
					status = globeModelPrompt
				case !canOfferModel:
					status = "Offline English translation disabled | Original language"
				case status != "":
					// Keep the download progress or failure message.
				case modelReady:
					// An installed model needs no persistent footer.
				case modelMissing:
					status = "Offline English translation skipped | T choose"
				default:
					status = "Offline English translation model unavailable"
				}
				for rest := status; rest != ""; {
					var line string
					line, rest = splitDisplayLine(rest, cols-1)
					translationLines = append(translationLines, line)
				}
			}
			footerRows := len(translationLines) + 1
			view.width = min(o.width, cols-2, (rows-frameSpace-len(view.legend)-footerRows)*2)
			if cols >= 80 {
				view.width = min(view.width, cols-36)
			}
			mapWidth, mapHeight = view.width, (view.width+1)/2
			if cols >= view.width+32 {
				height := mapHeight
				pageSize = min(5, (height-1)/5)
				pageEnd := min(pageStart+pageSize, len(headlines))
				startArticleLookup(pageStart, min(pageEnd+pageSize, len(headlines)))
				page := headlines[pageStart:pageEnd]
				if translatedStart != pageStart || translatedEnd != pageEnd {
					if stopTranslation != nil {
						stopTranslation()
					}
					translatedStart, translatedEnd = pageStart, pageEnd
					generation++
					translationsPending, translationFailed = 0, false
					if o.titleStyle != "" {
						displayPage = append([]globeHeadline(nil), page...)
						for i := range displayPage {
							if o.titleStyle == "edited" {
								edited := editHeadline(displayPage[i].title)
								displayPage[i].edited = edited != displayPage[i].title
								displayPage[i].title = edited
							}
						}
					} else {
						ctx, cancel := context.WithCancel(translatorCtx)
						stopTranslation = cancel
						var missing []int
						displayPage, missing = prepareGlobePage(ctx, db, page)
						if modelReady {
							translationsPending = len(missing)
							next := headlines[pageEnd:min(pageEnd+pageSize, len(headlines))]
							go func(generation int) {
								translateGlobePage(ctx, db, page, missing, generation, updates, localTranslator)
								if ctx.Err() == nil && len(next) > 0 {
									_, pending := prepareGlobePage(ctx, db, next)
									translateGlobePage(ctx, db, next, pending, generation, nil, localTranslator)
								}
							}(generation)
						}
					}
				}
				var spans []int
				view.newsPanel, spans = globeNewsPanel(displayPage, cols-view.width-5, height)
				if pageEnd > pageStart {
					view.newsPanel[0] = fmt.Sprintf("NEWS %d-%d / %d (UTC)", pageStart+1, pageEnd, len(headlines))
				}
				switch {
				case translationFailed:
					view.newsPanel[1] = "EN unavailable | Originals"
				case translationsPending > 0:
					view.newsPanel[1] = "EN: ~5s/title (varies)"
				}
				if articleIndex >= pageStart && articleIndex < pageEnd {
					view.newsPanel[1], _ = splitDisplayLine("Checking publisher geography", cols-view.width-5)
				}
				if selected >= pageStart && selected < pageEnd {
					if status := articleStatus(selected); status != "" {
						view.newsPanel[1], _ = splitDisplayLine(status, cols-view.width-5)
					}
				}
				if selected >= pageStart && selected < pageEnd && headlines[selected].pair.complete() {
					button := "[L] Show A/T (OFF)"
					if markersEnabled {
						button = "[L] Hide A/T (ON)"
					}
					buttonWidth = len(button)
					view.newsPanel[1] = "\x1b[1;36m" + button + "\x1b[0m"
				}
				row := mouseY - 3 // The panel starts below the two header rows.
				if !showEvidence && mouseX > view.width+3 && mouseX < cols && row >= 0 && row < len(spans) && spans[row] >= 0 {
					hovered = pageStart + spans[row]
				}
				active := hovered
				if active < 0 {
					active = selected
				}
				if active >= pageStart && active < pageEnd {
					news := headlines[active]
					view.pulseCountries, view.pulse = news.countries, pulse
					for line, index := range spans {
						if index < 0 {
							continue
						}
						switch pageStart + index {
						case selected:
							view.newsPanel[line] = "\x1b[1;36m" + view.newsPanel[line] + "\x1b[0m"
						case hovered:
							view.newsPanel[line] = "\x1b[36m" + view.newsPanel[line] + "\x1b[0m"
						}
					}
					switch {
					case news.pair.complete():
						view.newsPanel[0] = fmt.Sprintf("A %s -> T %s | Reported", news.pair.attacker, news.pair.target)
					case len(news.countries) == 0 && len(news.geo.Regions) > 0:
						view.newsPanel[0], _ = splitDisplayLine("Region: "+strings.Join(news.geo.Regions, ", "), cols-view.width-5)
					case len(news.countries) == 0:
						view.newsPanel[0] = "No country reference"
					default:
						view.newsPanel[0] = "No attacker/target pair"
						visible := false
						for _, code := range news.countries {
							if point, ok := globeCenters[code]; ok {
								_, _, front := globeProject(point[0], point[1], view.latitude, view.center)
								visible = visible || front
							}
						}
						if !visible {
							view.newsPanel[0] = "Off-screen | Click to focus"
						}
					}
				}
				if showEvidence && selected >= pageStart && selected < pageEnd {
					view.newsPanel = globeEvidencePanel(headlines[selected].geo, cols-view.width-5, height, articleStatus(selected))
					buttonWidth = 0
				}
			}
			motion := "AUTO"
			if paused {
				motion = "PAUSE"
			}
			if dragging {
				motion = "DRAG"
			}
			view.motion = fmt.Sprintf("%s x%.1f", motion, speed/3)
			if err := globeRender(&frame, view, r); err != nil {
				return err
			}
			frame.WriteString("Space pause/play   q quit\na/d rotate  w/s tilt  r reset\n+/- speed  [ ] pages  1-5 focus\nDrag globe | L A/T | E geo")
			if canRefreshNews {
				label := "U update news"
				if newsSyncStatus != "" {
					label += " | " + newsSyncStatus
				}
				line, _ := splitDisplayLine(label, cols-1)
				frame.WriteByte('\n')
				frame.WriteString(line)
			}
			if len(translationLines) > 0 {
				frame.WriteString("\n\n")
				if !view.plain {
					frame.WriteString("\x1b[94m")
				}
				frame.WriteString(strings.Join(translationLines, "\n"))
				if !view.plain {
					frame.WriteString("\x1b[0m")
				}
			}
		}
		_, err := io.WriteString(w, frame.String())
		return err
	}
	if e = draw(); e != nil {
		return e
	}
	for {
		select {
		case <-newsRefresh:
			startNewsSync(false)
			if e = draw(); e != nil {
				return e
			}
		case result := <-newsSync:
			newsSync = nil
			newsSyncStatus = refreshStatus(result.manual, result.succeeded, result.failed, result.err)
			if result.succeeded > 0 {
				newsSyncStatus = "Loading updated news..."
				if articleIndex < 0 {
					newsSyncStatus = refreshStatus(result.manual, result.succeeded, result.failed, reloadNews())
				} else {
					reloadPending = true
					pendingResult = result
				}
			}
			if e = draw(); e != nil {
				return e
			}
		case article := <-articleUpdates:
			articleIndex = -1
			if article.err == nil {
				headline := &headlines[article.index]
				headline.geo, headline.countries = article.result, article.result.Countries
				headline.pair = globeRoles{article.result.Attacker, article.result.Target}
				if i := article.index - translatedStart; i >= 0 && i < len(displayPage) {
					displayPage[i].geo, displayPage[i].countries, displayPage[i].pair = headline.geo, headline.countries, headline.pair
				}
				locations[newsGeoKey(headline.article)] = article.result
				if report, err := collectGlobe(db, o, now, locations); err == nil {
					r = report
				}
			}

			if reloadPending {
				newsSyncStatus = refreshStatus(pendingResult.manual, pendingResult.succeeded, pendingResult.failed, reloadNews())
			}
			if e = draw(); e != nil {
				return e
			}
		case status := <-modelProgress:
			if modelStatus != "" && !modelReady && !modelMissing {
				modelStatus = status
				if e = draw(); e != nil {
					return e
				}
			}
		case err := <-modelResult:
			// Discard queued progress before showing the final result.
			select {
			case <-modelProgress:
			default:
			}
			if err != nil {
				modelMissing = true
				modelStatus = "Model download failed | T retry"
			} else {
				modelReady = true
				modelStatus = "Offline English translation model installed"
				modelNoticeExpiry = time.After(3 * time.Second)
				translatedStart = -1
			}
			if e = draw(); e != nil {
				return e
			}
		case <-modelNoticeExpiry:
			modelNoticeExpiry = nil
			modelStatus = ""
			if e = draw(); e != nil {
				return e
			}
		case update := <-updates:
			if update.generation == generation && update.index < len(displayPage) {
				translationsPending--
				if update.text != "" {
					displayPage[update.index].setTranslation(update.text)
				} else {
					translationFailed = true
				}
				if e = draw(); e != nil {
					return e
				}
			}
		case cmd, ok := <-commands:
			if !ok {
				return nil
			}
			if cmd != "" && strings.ContainsRune("@!~^", rune(cmd[0])) {
				var x, y int
				if n, _ := fmt.Sscanf(cmd[1:], "%d,%d", &x, &y); n != 2 {
					continue
				}
				action := cmd[0]
				switch {
				case action == '!' && !dragging && y == 4 && x > mapWidth+3 && x <= mapWidth+3+buttonWidth:
					mouseX, mouseY = x, y
					toggleMarkers()
					if e = draw(); e != nil {
						return e
					}
					continue
				case action == '!' && globeMapHit(x, y, mapWidth, mapHeight):
					dragging, paused, focusing = true, true, false
					dragX, dragY = x, y
				case action == '~' && dragging && mapWidth > 0:
					o.center = math.Remainder(o.center-float64(x-dragX)*180/float64(mapWidth), 360)
					o.latitude = max(-90, min(90, o.latitude+float64(y-dragY)*180/float64(mapHeight)))
					dragX, dragY = x, y
				case action == '^' || action == '@':
					if !dragging && x == mouseX && y == mouseY {
						continue
					}
					dragging = false
				}
				if dragging {
					mouseX, mouseY = 0, 0
				} else {
					mouseX, mouseY = x, y
				}
				if e = draw(); e != nil {
					return e
				}
				if action == '!' && !dragging && hovered >= 0 {
					showEvidence = false
					focusNews(hovered)
					if focusing {
						paused = true
					}
					if e = draw(); e != nil {
						return e
					}
				}
				continue
			}
			if len(cmd) == 1 && cmd[0] >= '1' && cmd[0] <= '5' {
				index := int(cmd[0] - '1')
				if index < pageSize && pageStart+index < len(headlines) {
					mouseX, mouseY = 0, 0
					showEvidence = false
					focusNews(pageStart + index)
					if focusing {
						paused = true
					}
					if e = draw(); e != nil {
						return e
					}
				}
				continue
			}
			key := strings.ToLower(cmd)
			if askModel && lastCols >= 34 && lastRows >= 23 && (key == "y" || key == "n" || key == "\r" || key == "\n") {
				modelChoice = "off"
				if key == "y" {
					modelChoice = "on"
				}
				if _, err := db.ExecContext(translatorCtx, `INSERT INTO spiral_preferences(name,value)
					VALUES('globe_model_download',?) ON CONFLICT(name) DO UPDATE SET value=excluded.value`, modelChoice); err != nil {
					return err
				}
				askModel = false
				if modelChoice == "on" {
					startModelDownload()
				} else {
					modelStatus = ""
				}
				if e = draw(); e != nil {
					return e
				}
				continue
			}
			if key == "t" && canOfferModel && modelMissing {
				askModel = true
			}
			switch strings.TrimSpace(key) {
			case "q", "quit", "exit":
				return nil
			case "p", "":
				focusing = false
				paused = !paused
			case "a":
				focusing = false
				o.center -= 10
				paused = true
			case "d":
				focusing = false
				o.center += 10
				paused = true
			case "w":
				focusing = false
				o.latitude = math.Min(90, o.latitude+10)
				paused = true
			case "s":
				focusing = false
				o.latitude = math.Max(-90, o.latitude-10)
				paused = true
			case "+":
				speed = math.Min(15, speed+1)
			case "-":
				speed = math.Max(1, speed-1)
			case "l":
				toggleMarkers()
			case "e":
				if selected >= 0 {
					showEvidence = !showEvidence
				}

			case "[":
				showEvidence = false
				markersEnabled = false
				focusing = false
				pageStart = max(0, pageStart-pageSize)
				selected, mouseX, mouseY = -1, 0, 0
			case "]":
				showEvidence = false
				markersEnabled = false
				focusing = false
				if pageSize > 0 && pageStart+pageSize < len(headlines) {
					pageStart += pageSize
				}
				selected, mouseX, mouseY = -1, 0, 0
			case "u":
				startNewsSync(true)
			case "r":
				showEvidence = false
				translatedStart = -1
				focusing = false
				markersEnabled = false
				selected, mouseX, mouseY = -1, 0, 0
				o = start
				speed = 3
				paused = o.country != ""
			}
			o.center = math.Mod(o.center+540, 360) - 180
			if e = draw(); e != nil {
				return e
			}
		case <-tick.C:
			moving := focusing
			if focusing {
				dlon := math.Mod(focus[1]-o.center+540, 360) - 180
				dlat := focus[0] - o.latitude
				if math.Abs(dlon)+math.Abs(dlat) < 1 {
					o.latitude, o.center = focus[0], focus[1]
					focusing = false
				} else {
					o.latitude += dlat * .38
					o.center = math.Mod(o.center+dlon*.38+540, 360) - 180
				}
			} else if !paused {
				o.center = math.Mod(o.center+speed+540, 360) - 180
			}
			pulse = time.Now().UnixMilli()%700 < 350
			cols, rows, _ := terminalSize()
			if moving || hovered >= 0 || selected >= 0 || !paused || cols != lastCols || rows != lastRows {
				if e = draw(); e != nil {
					return e
				}
			}
		}
	}
}
func globeMapHit(x, y, width, height int) bool {
	if width <= 0 || height <= 0 || x < 1 || x > width || y < 3 || y >= height+3 {
		return false
	}
	dx := (2*float64(x)-1)/float64(width) - 1
	dy := (2*float64(y-2)-1)/float64(height) - 1
	return math.Hypot(dx, dy) <= 1
}

func ValidateGlobe(args []string) error { _, e := parseGlobe(args); return e }

// Keep printable Unicode, while removing terminal controls and hidden formatting.
func globeNewsTitle(title string) string {
	safe := strings.Map(func(r rune) rune {
		switch {
		case unicode.IsSpace(r):
			return ' '
		case unicode.IsControl(r), unicode.Is(unicode.Cf, r) && r != '\u200c' && r != '\u200d':
			return -1
		default:
			return r
		}
	}, title)
	return strings.Join(strings.Fields(safe), " ")
}

func globeNewsPanel(headlines []globeHeadline, width, height int) ([]string, []int) {
	lines := []string{"RECENT CACHED NEWS", ""}
	spans := []int{-1, -1}
	if len(headlines) == 0 {
		return append(lines, "No cached headlines"), nil
	}
	linesPerArticle := (height - len(lines) - len(headlines) + 1) / len(headlines)
	for index, headline := range headlines {
		remaining := globeNewsTitle(headline.title)
		date := "Date unavailable"
		if !headline.published.IsZero() {
			date = headline.published.UTC().Format("2006-01-02 15:04")
		}
		countries := strings.Join(headline.countries, ",")
		if headline.geo.Global {
			if countries == "" {
				countries = "Global"
			} else {
				countries += ", Global"
			}
		} else if countries == "" {
			if len(headline.geo.Regions) > 0 {
				countries = strings.Join(headline.geo.Regions, ", ")
			} else {
				countries = "No country"
			}
		}
		label := date + " | " + countries
		if len(label) > width-3 {
			label = label[:width-6] + "..."
		}
		for line := 0; line < linesPerArticle-2 && remaining != ""; line++ {
			prefix := "    "
			if line == 0 {
				prefix = fmt.Sprintf("[%d] ", index+1)
				if headline.translated {
					prefix += "[Auto EN] "
				} else if headline.edited {
					prefix += "[Edited] "
				}
			}
			available := width - len(prefix)
			part, rest := splitDisplayLine(remaining, available)
			if rest != "" && line == linesPerArticle-3 {
				part, _ = splitDisplayLine(remaining, available-3)
				part += "..."
			}
			lines = append(lines, prefix+part)
			spans = append(spans, index)
			remaining = rest
		}
		lines = append(lines, "   "+label)
		spans = append(spans, index)
		attacker, target := headline.pair.attacker, headline.pair.target
		if attacker == "" {
			attacker = "—"
		}
		if target == "" {
			target = "—"
		}
		lines = append(lines, fmt.Sprintf("  Attacker: %s | Target: %s", attacker, target))
		spans = append(spans, index)
		if index+1 < len(headlines) {
			lines = append(lines, "")
			spans = append(spans, -1)
		}
	}
	return lines, spans
}

func nextGlobeArticle(headlines []globeHeadline, attempted map[int]bool, start, end int) int {
	for i := start; i < end; i++ {
		h := headlines[i]
		if attempted[i] || h.geo.Article || len(h.geo.Countries) > 0 || h.geo.Global {
			continue
		}
		address := strings.SplitN(val(h.article["url"]), "#", 2)[0]
		if _, err := customEndpoint(address); err == nil {
			return i
		}
	}
	return -1
}

func globeEvidencePanel(analysis newsGeography, width, height int, status string) []string {
	lines := []string{"GEOGRAPHY | E back"}
	if status != "" {
		line, _ := splitDisplayLine(status, width)
		lines = append(lines, line)
	} else if analysis.Article {
		lines = append(lines, "Publisher article analysed")
	} else if len(analysis.Countries) == 0 && !analysis.Global {
		if len(analysis.Regions) == 0 {
			lines = append(lines, "No geography in feed")
		} else {
			lines = append(lines, "Regional reference only")
		}
	}
	for _, role := range []string{"Attacker", "Target", "Affected location", "Headquarters", "Suspected link", "Global impact", "Region", "Mention"} {
		for _, item := range analysis.Evidence {
			if (item.Role != role && !(role == "Region" && strings.HasPrefix(item.Role, "Region: "))) || len(lines)+1 >= height {
				continue
			}
			label := item.Role
			if item.Country != "" {
				label += ": " + item.Country
			}
			lines = append(lines, label)
			text, rest := splitDisplayLine(item.Text, width-2)
			if rest != "" {
				text, _ = splitDisplayLine(item.Text, width-5)
				text += "..."
			}
			lines = append(lines, "  "+text)
		}
	}
	return lines
}

type globeHeadline struct {
	edited     bool
	translated bool
	title      string
	published  time.Time
	countries  []string
	pair       globeRoles
	geo        newsGeography
	article    object
}

func globeHeadlines(db *sql.DB, o globeOptions, now time.Time, locations newsGeoCache) ([]globeHeadline, error) {
	rows, err := db.Query(`SELECT fetched,response FROM provider_cache WHERE kind='news' ORDER BY fetched DESC,provider,value`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var all []globeHeadline
	if o.mode == "darkint" || o.mode == "ransomware" {
		return nil, nil
	}
	for rows.Next() {
		var raw string
		var fetched int64
		if err := rows.Scan(&fetched, &raw); err != nil {
			return nil, err
		}
		if o.last > 0 && (fetched < now.Add(-o.last).Unix() || fetched > now.Unix()) {
			continue
		}
		var data object
		if json.Unmarshal([]byte(raw), &data) != nil {
			continue
		}
		for _, item := range arr(data["articles"]) {
			q := obj(item)
			title, desc := val(q["title"]), val(q["description"])
			category := classifyNews(title, desc)
			if title == "UNKNOWN" || category == "" || o.mode == "phishing" && category != "PHISHING / FRAUD" ||
				o.mode == "cve" && len(uniqueNewsCVEs(title+" "+desc)) == 0 {
				continue
			}
			rawTitle, ok := q["title"].(string)
			if !ok {
				rawTitle = title
			}
			h := globeHeadline{title: globeNewsTitle(redactTextRC2(redactKnown(rawTitle)))}
			h.published, _ = time.Parse(time.RFC3339, normalizedDate(val(q["publishedAt"])))
			h.article = q
			h.geo = locations.get(q)
			h.countries = h.geo.Countries
			h.pair = globeRoles{h.geo.Attacker, h.geo.Target}
			if (o.country == "unknown" && len(h.countries) != 0) ||
				(o.country != "" && o.country != "unknown" && !hasExact24(o.country, h.countries)) {
				continue
			}
			all = append(all, h)
		}
	}
	sort.SliceStable(all, func(i, j int) bool { return all[i].published.After(all[j].published) })
	seen := make(map[string]bool)
	unique := all[:0]
	for _, h := range all {
		key := strings.ToLower(h.title)
		if !seen[key] {
			seen[key] = true
			unique = append(unique, h)
		}
	}
	return unique, rows.Err()
}
