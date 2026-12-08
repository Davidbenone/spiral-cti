package providers

import (
	"database/sql"
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"
)

//go:embed globedata/land.bin
var globeLand []byte

//go:embed globedata/centers.json
var globeCentersJSON []byte
var globeCenters = func() map[string][2]float64 {
	var m map[string][2]float64
	if err := json.Unmarshal(globeCentersJSON, &m); err != nil {
		panic(err)
	}
	return m
}()

type globeOptions struct {
	mode, country         string
	titleStyle            string
	center, latitude      float64
	width, frames         int
	last                  time.Duration
	plain, explicitCenter bool
	static, compact       bool
	noNewsSync            bool
	newsPanel             []string
	legend                []string
	motion                string
	roles                 *globeRoles
	pulseCountries        []string
	pulse                 bool
}

func parseGlobe(args []string) (globeOptions, error) {
	o := globeOptions{mode: "all", width: 76, frames: 1, center: 0, latitude: 15}
	i := 0
	if len(args) > 0 && !strings.HasPrefix(args[0], "--") {
		o.mode = strings.ToLower(args[0])
		i++
	}
	switch o.mode {
	case "all", "news", "phishing", "cve", "darkint", "ransomware", "connections", "rotate":
	default:
		return o, fmt.Errorf("unknown globe mode; use globe -h")
	}
	seen := map[string]bool{}
	for i < len(args) {
		k := args[i]
		i++
		if seen[k] {
			return o, fmt.Errorf("duplicate globe option %s", k)
		}
		seen[k] = true
		if k == "--static" {
			o.static = true
			continue
		}
		if k == "--plain" {
			o.plain = true
			continue
		}
		if k == "--no-news-sync" {
			o.noNewsSync = true
			continue
		}
		if i == len(args) {
			return o, fmt.Errorf("missing value for %s", k)
		}
		v := args[i]
		i++
		switch k {
		case "--title":
			style, err := parseHeadlineStyle(v)
			if err != nil {
				return o, err
			}
			o.titleStyle = style
		case "--country":
			o.country = strings.ToUpper(v)
			if !geoValid("country", strings.ToLower(v)) {
				return o, fmt.Errorf("invalid country code")
			}
			if o.country == "UNKNOWN" {
				o.country = "unknown"
			}
		case "--center":
			n, e := strconv.ParseFloat(v, 64)
			if e != nil || math.IsNaN(n) || math.IsInf(n, 0) || n < -180 || n > 180 {
				return o, fmt.Errorf("center longitude must be -180..180")
			}
			o.center = n
			o.explicitCenter = true
		case "--latitude":
			n, e := strconv.ParseFloat(v, 64)
			if e != nil || math.IsNaN(n) || math.IsInf(n, 0) || n < -90 || n > 90 {
				return o, fmt.Errorf("center latitude must be -90..90")
			}
			o.latitude = n
		case "--width":
			n, e := strconv.Atoi(v)
			if e != nil || n < 32 || n > 120 {
				return o, fmt.Errorf("width must be 32..120")
			}
			o.width = n
		case "--last":
			d, e := time.ParseDuration(v)
			if e != nil || d <= 0 || d > 365*24*time.Hour {
				return o, fmt.Errorf("last must be a positive duration up to 8760h")
			}
			o.last = d
		case "--frames":
			n, e := strconv.Atoi(v)
			if e != nil || n < 2 || n > 24 || o.mode != "rotate" {
				return o, fmt.Errorf("frames must be 2..24 in rotate mode")
			}
			o.frames = n
		default:
			return o, fmt.Errorf("unknown globe option %s", k)
		}
	}
	if o.static && o.mode == "rotate" {
		return o, fmt.Errorf("--static conflicts with rotate")
	}
	if o.mode == "rotate" && o.frames == 1 {
		o.frames = 12
	}
	if o.country != "" && !o.explicitCenter {
		if p, ok := globeCenters[o.country]; ok {
			o.center = p[1]
			if !seen["--latitude"] {
				o.latitude = p[0]
			}
		}
	}
	return o, nil
}

// Display anchors indicate the region mentioned in an article.
var globeRegionAnchors = map[string][2]float64{
	"Africa":      {1, 21},
	"Middle East": {29, 46},
	"Arctic":      {86, 0},
	"Antarctica":  {-86, 0},
}

type globeReport struct {
	regions                 map[string]int
	counts                  map[string]int
	total, unknown, invalid int
}

func collectGlobe(db *sql.DB, o globeOptions, now time.Time, geography ...newsGeoCache) (globeReport, error) {
	r := globeReport{counts: map[string]int{}, regions: map[string]int{}}
	if err := initCache(db); err != nil {
		return r, err
	}
	var locations newsGeoCache
	if len(geography) > 0 {
		locations = geography[0]
	} else if o.mode != "darkint" && o.mode != "ransomware" {
		locations = prepareNewsGeography(db)
	}
	rows, e := db.Query(`SELECT provider,kind,fetched,response FROM provider_cache WHERE kind='news' OR (provider='ransomwarelive' AND kind='recent') OR (provider='onionsearch' AND kind='search') ORDER BY fetched DESC,provider,value`)
	if e != nil {
		return r, e
	}
	defer rows.Close()
	seen := map[string]bool{}
	for rows.Next() {
		var p, k, raw string
		var fetched int64
		if e = rows.Scan(&p, &k, &fetched, &raw); e != nil {
			return r, e
		}
		if o.last > 0 && (fetched < now.Add(-o.last).Unix() || fetched > now.Unix()) {
			continue
		}
		if (o.mode == "news" || o.mode == "phishing" || o.mode == "cve") && k != "news" || o.mode == "darkint" && k != "search" || o.mode == "ransomware" && k != "recent" {
			continue
		}
		var data any
		if json.Unmarshal([]byte(raw), &data) != nil {
			r.invalid++
			continue
		}
		field := "articles"
		if k == "recent" {
			field = "victims"
		}
		if k == "search" {
			field = "results"
		}
		items, ok := obj(data)[field].([]any)
		if !ok {
			r.invalid++
			continue
		}
		for _, item := range items {
			q := obj(item)
			if q == nil {
				continue
			}
			title, _ := indexTextRC3(q, "title", "name")
			desc, _ := indexTextRC3(q, "description", "snippet", "summary")
			if k == "recent" {
				title, _ = indexTextRC3(q, "victim")
			}
			if title == "" && desc == "" {
				continue
			}
			if k == "news" {
				cat := classifyNews(title, desc)
				if cat == "" || o.mode == "phishing" && cat != "PHISHING / FRAUD" || o.mode == "cve" && len(uniqueNewsCVEs(title+" "+desc)) == 0 {
					continue
				}
			}
			// Country fields are provider claims; text references are not location evidence.
			codes := []string{}
			var regions []string
			if k == "recent" {
				c := strings.ToUpper(val(q["country"]))
				if c != "UNKNOWN" && geoValid("country", strings.ToLower(c)) {
					codes = append(codes, c)
				}
			} else if k == "news" {
				location := locations.get(q)
				codes, regions = location.Countries, location.Regions
			} else {
				for _, c := range geoReferences(object{"title": title, "description": desc}) {
					codes = append(codes, c.code)
				}
			}
			key := k + "|" + strings.ToLower(title) + "|" + strings.ToLower(desc)
			if k == "news" {
				if u := newsArticleKey(q); u != "" && u != "UNKNOWN" {
					key = k + "|" + u
				}
			}
			if k == "recent" {
				key += "|" + val(q["group"]) + "|" + val(q["country"]) + "|" + val(q["discovered"])
			}
			if seen[key] {
				continue
			}
			seen[key] = true
			if o.country == "unknown" && len(codes) != 0 {
				continue
			}
			if o.country != "" && o.country != "unknown" {
				found := false
				for _, c := range codes {
					if c == o.country {
						found = true
					}
				}
				if !found {
					continue
				}
				codes = []string{o.country}
			}
			r.total++
			if len(codes) == 0 {
				r.unknown++
				for _, region := range regions {
					if _, ok := globeRegionAnchors[region]; ok {
						r.regions[region]++
					}
				}
			}
			for _, c := range codes {
				r.counts[c]++
			}
		}
	}
	return r, rows.Err()
}
func radians(v float64) float64 { return v * math.Pi / 180 }
func globeIsLand(lat, lon float64) bool {
	x := int(math.Floor((lon + 180) * 2))
	y := int(math.Floor((lat + 90) * 2))
	x = (x%720 + 720) % 720
	if y < 0 {
		y = 0
	}
	if y >= 360 {
		y = 359
	}
	i := y*720 + x
	return len(globeLand) == 32400 && globeLand[i/8]&(1<<uint(7-i%8)) != 0
}
func globeProject(lat, lon, clat, clon float64) (x, y float64, visible bool) {
	a, b, c := radians(lat), radians(lon-clon), radians(clat)
	return math.Cos(a) * math.Sin(b), math.Cos(c)*math.Sin(a) - math.Sin(c)*math.Cos(a)*math.Cos(b), math.Sin(c)*math.Sin(a)+math.Cos(c)*math.Cos(a)*math.Cos(b) >= 0
}

type globeRoles struct {
	attacker, target string
}

func (link globeRoles) complete() bool {
	return link.attacker != "" && link.target != ""
}

func globeNewsGeography(article object) ([]string, globeRoles) {
	geo := analyzeNewsGeography(article, "")
	return geo.Countries, globeRoles{geo.Attacker, geo.Target}
}

func globeCountryCenter(codes []string) (latitude, longitude float64) {
	var x, y, z float64
	for _, code := range codes {
		p, ok := globeCenters[code]
		if !ok {
			continue
		}
		lat, lon := radians(p[0]), radians(p[1])
		x += math.Cos(lat) * math.Cos(lon)
		y += math.Cos(lat) * math.Sin(lon)
		z += math.Sin(lat)
	}
	if math.Abs(x)+math.Abs(y)+math.Abs(z) < 1e-9 {
		p := globeCenters[codes[0]]
		return p[0], p[1]
	}
	return math.Atan2(z, math.Hypot(x, y)) * 180 / math.Pi, math.Atan2(y, x) * 180 / math.Pi
}

func globeRolesCenter(link *globeRoles) (latitude, longitude float64) {
	return globeCountryCenter([]string{link.attacker, link.target})
}

func drawGlobeRoles(grid [][]byte, o globeOptions) {
	height, width := len(grid), len(grid[0])
	point := func(code string) (x, y int, front bool) {
		p := globeCenters[code]
		dx, dy, front := globeProject(p[0], p[1], o.latitude, o.center)
		return min(width-1, max(0, int((dx+1)*float64(width)/2))),
			min(height-1, max(0, int((1-dy)*float64(height)/2))), front
	}
	ax, ay, attackerVisible := point(o.roles.attacker)
	tx, ty, targetVisible := point(o.roles.target)
	if attackerVisible && targetVisible && ax == tx && ay == ty {
		grid[ay][ax] = 'A'
		if !o.pulse && o.compact {
			grid[ay][ax] = 'T'
		}
		return
	}
	if attackerVisible {
		grid[ay][ax] = 'A'
	}
	if targetVisible {
		grid[ty][tx] = 'T'
	}
}

func globeLegend(mode string, width int) []string {
	text := []string{
		"# Land",
		"* Country mentioned in a news article",
		"~ Region mentioned in a news article, no country identified",
	}
	if mode == "darkint" || mode == "ransomware" {
		return []string{"# Land  * Country reference"}
	}
	if width <= 0 {
		return text
	}
	var lines []string
	for _, label := range text {
		line, rest := splitDisplayLine(label, width)
		lines = append(lines, line)
		for rest != "" {
			line, rest = splitDisplayLine(rest, width-2)
			lines = append(lines, "  "+line)
		}
	}
	return lines
}

func globeRender(w io.Writer, o globeOptions, r globeReport) error {
	// Terminal character cells are approximately twice as tall as wide.
	width := o.width
	height := int(math.Round(float64(width) / 2))
	grid := make([][]byte, height)
	clat, clon := radians(o.latitude), radians(o.center)
	for row := 0; row < height; row++ {
		grid[row] = make([]byte, width)
		for col := 0; col < width; col++ {
			x := (float64(col) + .5 - float64(width)/2) / (float64(width) / 2)
			y := (float64(height)/2 - float64(row) - .5) / (float64(height) / 2)
			rho := math.Hypot(x, y)
			ch := byte(' ')
			if rho <= 1 {
				z := math.Sqrt(math.Max(0, 1-rho*rho))
				lat := math.Asin(math.Max(-1, math.Min(1, z*math.Sin(clat)+y*math.Cos(clat))))
				lon := clon + math.Atan2(x, z*math.Cos(clat)-y*math.Sin(clat))
				if globeIsLand(lat*180/math.Pi, lon*180/math.Pi) {
					ch = '#'
				} else if rho > .965 {
					ch = '.'
				}
			}
			grid[row][col] = ch
		}
	}
	for region := range r.regions {
		point := globeRegionAnchors[region]
		x, y, front := globeProject(point[0], point[1], o.latitude, o.center)
		if front {
			col := min(width-1, max(0, int((x+1)*float64(width)/2)))
			row := min(height-1, max(0, int((1-y)*float64(height)/2)))
			grid[row][col] = '~'
		}
	}
	missing, hidden, visible := 0, 0, 0
	for code, n := range r.counts {
		p, ok := globeCenters[code]
		if !ok {
			missing += n
			continue
		}
		x, y, front := globeProject(p[0], p[1], o.latitude, o.center)
		if !front {
			hidden += n
			continue
		}
		col := int((x + 1) * float64(width) / 2)
		row := int((1 - y) * float64(height) / 2)
		if col == width {
			col--
		}
		if row == height {
			row--
		}
		if row >= 0 && row < height && col >= 0 && col < width {
			grid[row][col] = '*'
			visible += n
		}
	}
	for _, code := range o.pulseCountries {
		p, ok := globeCenters[code]
		if !ok {
			continue
		}
		x, y, front := globeProject(p[0], p[1], o.latitude, o.center)
		if !front {
			continue
		}
		col := min(width-1, max(0, int((x+1)*float64(width)/2)))
		row := min(height-1, max(0, int((1-y)*float64(height)/2)))
		grid[row][col] = 'o'
		if o.pulse {
			grid[row][col] = 'O'
		}
	}
	if o.roles != nil {
		drawGlobeRoles(grid, o)
	}
	var b strings.Builder
	if o.compact {
		fmt.Fprintf(&b, "SPIRAL / GLOBE / %s\n%+04.0f Lat %+04.0f Lon  %s\n", strings.ToUpper(o.mode), o.latitude, o.center, o.motion)
	} else {
		fmt.Fprintf(&b, "SPIRAL | GLOBAL THREAT MONITOR | %s\n", strings.ToUpper(o.mode))
		fmt.Fprintf(&b, "Center: %.0f lat / %.0f lon | Cached references only\n", o.latitude, o.center)
	}
	for ri, row := range grid {
		last := byte(0)
		for _, ch := range row {
			if !o.plain && ch != last {
				switch ch {
				case '#':
					b.WriteString("\x1b[32m")
				case '~':
					b.WriteString("\x1b[93m")
				case '*':
					b.WriteString("\x1b[91m")
				case 'A', 'T':
					if o.pulse || !o.compact {
						b.WriteString("\x1b[1;91m")
					} else {
						b.WriteString("\x1b[31m")
					}
				case 'O':
					b.WriteString("\x1b[1;96m")
				case 'o':
					b.WriteString("\x1b[36m")
				case '.':
					b.WriteString("\x1b[90m")
				default:
					b.WriteString("\x1b[0m")
				}
				last = ch
			}
			b.WriteByte(ch)
		}
		if !o.plain {
			b.WriteString("\x1b[0m")
		}
		if ri < len(o.newsPanel) {
			b.WriteString(" | ")
			b.WriteString(o.newsPanel[ri])
		}
		b.WriteByte('\n')
	}
	legend := o.legend
	if legend == nil {
		legend = globeLegend(o.mode, 0)
	}
	for _, line := range legend {
		fmt.Fprintln(&b, line)
	}
	b.WriteByte('\n')
	if o.compact {
		fmt.Fprintf(&b, "Reports %d | Unknown %d | Bad %d\nFront %d | Far %d | Unmapped %d\nCached data / Unverified geo\n", r.total, r.unknown, r.invalid, visible, hidden, missing)
		_, e := io.WriteString(w, b.String())
		return e
	}
	fmt.Fprintf(&b, "Reports: %d | Unknown: %d | Invalid cache: %d\nVisible refs: %d | Far side: %d | No map point: %d\n", r.total, r.unknown, r.invalid, visible, hidden, missing)
	keys := make([]string, 0, len(r.counts))
	for k := range r.counts {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if r.counts[keys[i]] == r.counts[keys[j]] {
			return keys[i] < keys[j]
		}
		return r.counts[keys[i]] > r.counts[keys[j]]
	})
	for i, k := range keys {
		if i == 12 {
			fmt.Fprintf(&b, "Other countries: %d\n", len(keys)-i)
			break
		}
		fmt.Fprintf(&b, "%s | %d references\n", k, r.counts[k])
	}
	regions := make([]string, 0, len(r.regions))
	for region := range r.regions {
		regions = append(regions, region)
	}
	sort.Strings(regions)
	for _, region := range regions {
		fmt.Fprintf(&b, "%s | %d region references\n", region, r.regions[region])
	}
	b.WriteString("Text mentions / provider claims; locations and attribution unverified.\nNo live attack traffic. No network requests.\n")
	if o.last > 0 {
		fmt.Fprintf(&b, "Window: %s by cache fetch time, not event time.\n", o.last)
	}
	_, e := io.WriteString(w, b.String())
	return e
}

// Globe uses only existing local cache. No inferred attacker-victim edges.
func Globe(db *sql.DB, w io.Writer, args []string) error {
	o, e := parseGlobe(args)
	if e != nil {
		return e
	}
	if o.mode == "connections" {
		if len(args) != 1 {
			return fmt.Errorf("usage: globe connections")
		}
		_, e = fmt.Fprintln(w, "Documented geographic connections: 0\nNo verified endpoint-pair dataset available; no inferred links rendered.")
		return e
	}
	r, e := collectGlobe(db, o, time.Now())
	if e != nil {
		return e
	}
	for i := 0; i < o.frames; i++ {
		if i > 0 && !o.plain {
			if _, e = io.WriteString(w, "\x1b[2J\x1b[H"); e != nil {
				return e
			}
		}
		if e = globeRender(w, o, r); e != nil {
			return e
		}
		o.center = math.Mod(o.center+360/float64(o.frames)+540, 360) - 180
		if i+1 < o.frames && !o.plain {
			time.Sleep(250 * time.Millisecond)
		}
	}
	return nil
}
