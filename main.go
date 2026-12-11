package main

import (
	"bufio"
	"database/sql"
	"fmt"
	"math"
	"os"
	"strings"
	"time"

	"spiral/internal/database"
	"spiral/internal/intelligence"
	"spiral/internal/manual"
	"spiral/internal/providers"
	"spiral/internal/vault"
)

const (
	version           = "0.9.4"
	creator           = "@davidb3"
	animationDuration = 1500 * time.Millisecond
	rotationDuration  = 1 * time.Second
	fps               = 60
	sectorWidth       = math.Pi / 5

	reset = "\033[0m"
	red   = "\033[91m"
	white = "\033[97m"
	gray  = "\033[90m"
	black = "\033[40m"
	green = "\033[92m"

	clearScreen = "\033[3J\033[2J\033[H"
	hideCursor  = "\033[?25l"
	showCursor  = "\033[?25h"
)

var (
	spiralAngle float64
	intelDB     *sql.DB
)

const spiral = `------------------------------------------------------------
------------------------------------------------------------
------------------------------------------------------------
------------------------------------------------------------
-------------------------=========--------------------------
------------------=======-==============--------------------
---------------===-=========================----------------
-------------========-----------------========--------------
-----------=======--------==========-----=======------------
----------======------=================-----======----------
--------======------======---------=======----=====---------
--------====------=====---------------=====-----=====-------
-------====------====-------------------====-----=====------
------=====-----===------========--------====-----====------
------=====-----===-----===------==-------====----====------
------=====----===-----===--------=-------====----====------
------=====----====----===---------------=====---=====------
------=====----====-----==--------------======---====-------
------=====----=====-----==-----------======----=====-------
-------=====-----====------===============----======--------
-------======-----=====---------======------=======---------
--------======-----=======---------------========-----------
---------=======-----==========-----==========--------------
-----------=======------===================-----------------
-------------==-=====--------==========---------=====-------
---------------=========--------------------========--------
------------------==============---==============-----------
---------------------========================---------------
-----------------------------========-----------------------
------------------------------------------------------------
------------------------------------------------------------
------------------------------------------------------------
------------------------------------------------------------`

// Render the original ASCII spiral.
func renderSpiral(angle float64) string {
	var output strings.Builder

	lines := strings.Split(spiral, "\n")

	centerX := float64(len(lines[0])-1) / 2
	centerY := float64(len(lines)-1) / 2

	output.WriteString(black)

	currentColor := ""

	for y, line := range lines {
		for x, char := range line {
			color := gray

			if char == '=' {
				color = white

				dx := float64(x) - centerX
				dy := (float64(y) - centerY) * 2

				pointAngle := math.Atan2(dy, dx)

				difference := math.Atan2(
					math.Sin(pointAngle-angle),
					math.Cos(pointAngle-angle),
				)

				if math.Abs(difference) < sectorWidth {
					color = red
				}
			}

			if color != currentColor {
				output.WriteString(color)
				currentColor = color
			}

			output.WriteRune(char)
		}

		output.WriteString("\n")
	}

	output.WriteString(reset)

	return output.String()
}

// Display startup animation in an alternate screen.
func animateSpiral() {
	const enterAlternateScreen = "\033[?1049h"
	const leaveAlternateScreen = "\033[?1049l"
	const disableWrap = "\033[?7l"
	const enableWrap = "\033[?7h"

	fmt.Print(enterAlternateScreen)
	fmt.Print(disableWrap)
	fmt.Print("\033[H\033[2J")
	fmt.Print(hideCursor)

	defer func() {
		fmt.Print(reset)
		fmt.Print(enableWrap)
		fmt.Print(showCursor)
		fmt.Print(leaveAlternateScreen)
	}()

	start := time.Now()

	ticker := time.NewTicker(time.Second / fps)
	defer ticker.Stop()

	for {
		elapsed := time.Since(start)

		if elapsed >= animationDuration {
			break
		}

		angle := float64(elapsed) /
			float64(rotationDuration) *
			2 * math.Pi

		frame := strings.TrimRight(
			renderSpiral(angle), "\n",
		)

		fmt.Print("\033[H\033[2J" + frame)

		<-ticker.C
	}

	spiralAngle = 0
}

// Display the main application banner.
func showBanner() {
	fmt.Print(renderSpiral(spiralAngle))

	fmt.Println()

	fmt.Println(
		white +
			"                       S P I R A L" +
			reset,
	)

	fmt.Println(
		"           Lightweight Cyber Threat Intelligence",
	)

	fmt.Println()

	fmt.Println(
		gray +
			"                        v" +
			version +
			reset,
	)

	fmt.Println()

	fmt.Println("                 Created by " + creator)
	fmt.Println()

	fmt.Println(
		"              Into the darkness. Follow the light.",
	)

	fmt.Println()
}

// Move the highlighted sector by 45 degrees.
func updateSpiral() {
	spiralAngle = math.Mod(
		spiralAngle+math.Pi/4,
		2*math.Pi,
	)

}

// Display available commands.
func showHelp() { manual.CommandHelp(os.Stdout, "") }

// Display project information.
func showAbout() {
	fmt.Println()

	fmt.Println(red + "ABOUT SPIRAL" + reset)
	fmt.Println("------------------------------------------------------------")

	fmt.Println("SPIRAL - Lightweight Cyber Threat Intelligence")
	fmt.Println("Version:", version)
	fmt.Println("Created by", creator)
	fmt.Println("Language: Go")
	fmt.Println("Database: SQLite")
	fmt.Println("Interface: Command Line")
	fmt.Println("Architecture: Modular")

	fmt.Println()

	fmt.Println("ACTIVE MODULES")
	fmt.Println("------------------------------------------------------------")
	fmt.Println("  SPIRAL Core")
	fmt.Println("  SQLite Intelligence Database")
	fmt.Println("  IOC Intelligence Engine")
	fmt.Println("  Research Intelligence Engine")
	fmt.Println("  Evidence Registration")
	fmt.Println("  SHA-256 Integrity Hashing")
	fmt.Println("  Research Classification")
	fmt.Println("  Intelligence Correlation")
	fmt.Println("  Digital Risk Protection (cached candidates)")
	fmt.Println("  Indexed Dark Web Intelligence")
	fmt.Println("  Global Threat Monitor")
	fmt.Println("  Analytics")
	fmt.Println("  Aurora Rules (cached news)")

	fmt.Println()

	fmt.Println("PLANNED MODULES")
	fmt.Println("------------------------------------------------------------")
	fmt.Println("  Collector and Private Intelligence API")
	fmt.Println("  Mobile (final phase)")

	fmt.Println()

	fmt.Println("Inspired by Alan Wake.")
	fmt.Println("Dedicated to Aurora.")

	fmt.Println()

}

// Display startup status.
func showStartupStatus() {
	fmt.Println(
		green +
			"[+] SPIRAL Core initialized" +
			reset,
	)

	fmt.Println(
		green +
			"[+] SQLite connection established" +
			reset,
	)

	fmt.Println(
		green +
			"[+] IOC Intelligence Engine ready" +
			reset,
	)

	fmt.Println(
		green +
			"[+] Research Intelligence Engine ready" +
			reset,
	)

	fmt.Println(
		green +
			"[+] Evidence registration ready" +
			reset,
	)

	fmt.Println(
		green +
			"[+] SHA-256 integrity hashing ready" +
			reset,
	)

	fmt.Println(
		gray +
			"[*] Intelligence Correlation: Planned" +
			reset,
	)

	fmt.Println(
		gray +
			"[+] Aurora Rules: Cached news phrase matching" +
			reset,
	)

	fmt.Println()
}

// Process indicator intelligence commands.
func handleIOC(input string) {
	parts := strings.SplitN(
		strings.TrimSpace(input),
		" ",
		2,
	)

	action := strings.ToLower(parts[0])

	value := ""

	if len(parts) == 2 {
		value = strings.TrimSpace(parts[1])
	}

	var err error

	switch action {
	case "add", "lookup", "search":
		if value == "" {
			fmt.Println(
				"Usage: ioc " +
					action +
					" <value>",
			)

			return
		}

		updateSpiral()

		switch action {
		case "add":
			err = intelligence.Add(
				intelDB,
				value,
			)

		case "lookup":
			err = intelligence.Lookup(
				intelDB,
				value,
			)

		case "search":
			err = intelligence.Search(
				intelDB,
				value,
			)
		}

	case "list":
		updateSpiral()

		err = intelligence.List(intelDB)

	case "stats":
		updateSpiral()

		err = intelligence.Stats(intelDB)

	default:
		fmt.Println(
			red +
				"[!] Unknown IOC command." +
				reset,
		)

		fmt.Println(
			"Type 'help' for available commands.",
		)
	}

	if err != nil {
		fmt.Println(
			red+"[!] Error:"+reset,
			err,
		)
	}

	fmt.Println()
}

// Start the interactive terminal session.
func runCLI() {
	configureVault()
	defer secureVault.Lock()
	scanner := bufio.NewScanner(os.Stdin)
	researchInput = scanner
	var ruleDraft *providers.AuroraRuleDraft

	for {
		fmt.Print(
			red +
				"spiral" +
				white +
				"@intel:~$ " +
				reset,
		)

		if !scanner.Scan() {
			if err := scanner.Err(); err != nil {
				fmt.Fprintln(os.Stderr, err)
			}

			return
		}

		input := strings.TrimSpace(
			scanner.Text(),
		)

		command := strings.ToLower(input)
		// Preserve the optional paged help syntax from previous releases.
		if strings.HasPrefix(command, "help ") && strings.HasSuffix(command, " --page") {
			query := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(command, "help "), " --page"))
			manual.ShowPaged(os.Stdout, query, false, func() bool { return scanner.Scan() && !strings.EqualFold(strings.TrimSpace(scanner.Text()), "q") })
			continue
		}
		if query, ok := manual.HelpQuery(command); ok {
			manual.CommandHelp(os.Stdout, query)
			continue
		}
		if command == "aurora generate" || strings.HasPrefix(command, "aurora generate ") {
			draft, err := providers.GenerateAuroraRule(intelDB, strings.Fields(command)[2:])
			ruleDraft = draft
			if err != nil {
				fmt.Println("[!]", err)
			} else {
				fmt.Print("\n" + draft.Source)
				fmt.Println("\nUse save to confirm saving in rules/, or save \"path\" to choose a file.")
			}
			continue
		}
		if verb, _, _ := strings.Cut(command, " "); verb == "save" || verb == "saved" {
			path := strings.TrimSpace(input[len(verb):])
			if ruleDraft != nil && path == "" {
				fmt.Print("Save rule to rules/ [y/N]? ")
				if !scanner.Scan() {
					if err := scanner.Err(); err != nil {
						fmt.Fprintln(os.Stderr, err)
					}
					return
				}
				switch strings.ToLower(strings.TrimSpace(scanner.Text())) {
				case "y", "yes":
				case "", "n", "no":
					fmt.Println("Save cancelled.")
					continue
				default:
					fmt.Println("[!] Enter y or n. Save cancelled.")
					continue
				}
			}
			if path == `""` {
				fmt.Println("[!] File path is empty. Use save without a path to save in rules/.")
				continue
			}
			path, err := ruleDraft.Save(strings.Trim(path, `"`))
			if err != nil {
				fmt.Println("[!]", err)
			} else {
				fmt.Printf("Rule saved to %s\n", path)
			}
			continue
		}

		handled := false
		for _, spec := range []struct{ prefix, kind string }{{"news sources", "news"}, {"cve sources", "cve"}, {"providers custom", "cti"}} {
			if strings.HasPrefix(command, spec.prefix+" ") || command == spec.prefix && spec.kind != "news" {
				args := strings.Fields(input)[2:]
				var err error
				if len(args) == 2 && (args[0] == "key" || args[0] == "unkey") {
					var src providers.CustomSource
					src, err = providers.CustomGet(intelDB, spec.kind, args[1])
					if err == nil {
						if state, _ := secureVault.Status(); state != "UNLOCKED" {
							err = vault.ErrLocked
						} else if src.Auth == "none" {
							err = fmt.Errorf("public source has no credential")
						} else if args[0] == "unkey" {
							fmt.Print("Remove this credential? [y/N]: ")
							if scanner.Scan() && strings.EqualFold(strings.TrimSpace(scanner.Text()), "y") {
								err = secureVault.Remove(src.Key())
							} else {
								err = fmt.Errorf("cancelled")
							}
						} else {
							var secret []byte
							secret, err = confirmedSecret(scanner, "New API key: ")
							if err == nil {
								err = secureVault.Set(src.Key(), secret)
							}
							vault.Wipe(secret)
						}
					}
					if err == nil {
						fmt.Println("Encrypted credential updated.")
					}
				} else {
					err = providers.CustomCommand(intelDB, os.Stdout, spec.kind, args, func() bool {
						fmt.Print("Proceed? [y/N]: ")
						return scanner.Scan() && strings.EqualFold(strings.TrimSpace(scanner.Text()), "y")
					})
				}
				if err != nil {
					fmt.Println("[!]", err)
				}
				handled = true
				break
			}
		}
		if handled {
			continue
		}
		if command == "who is aurora" || strings.HasPrefix(command, "soc ") || strings.HasPrefix(command, "aurora ") {
			width, _, tty := globeTerminalSize()
			if !tty {
				width = 0
			}
			if command == "who is aurora" {
				providers.ShowAuroraTribute(os.Stdout, width)
				continue
			}
			args := strings.Fields(input)[1:]
			run := providers.SOCWithWidth
			if strings.HasPrefix(command, "aurora ") {
				run = providers.Aurora
			}
			if err := run(intelDB, os.Stdout, args, width); err != nil {
				fmt.Println("[!]", err)
			}
			continue
		}
		if fields := strings.Fields(command); len(fields) > 0 {
			model, skip := "", 1
			switch {
			case fields[0] == "diamond":
				model = "diamond"
			case len(fields) > 1 && fields[0] == "kill" && fields[1] == "chain":
				model, skip = "chain", 2
			case len(fields) > 1 && fields[0] == "kill" && fields[1] == "diamond":
				model, skip = "both", 2
			}
			if model != "" {
				if err := runModelView(model, fields[skip:]); err != nil {
					fmt.Println("[!]", err)
				}
				continue
			}
		}
		if name, _, _ := strings.Cut(command, " "); name == "mitre" || name == "mittre" {
			if err := runMITRE(strings.Fields(input)[1:]); err != nil {
				fmt.Println("[!]", err)
			}
			continue
		}
		if command == "globe" || strings.HasPrefix(command, "globe ") {
			if err := runGlobe(intelDB, strings.Fields(input)[1:]); err != nil {
				fmt.Println("[!]", err)
			}
			continue
		}
		if command == "drp" || strings.HasPrefix(command, "drp ") {
			if err := providers.DRP(intelDB, os.Stdout, strings.Fields(input)[1:]); err != nil {
				fmt.Println("[!]", err)
			}
			continue
		}
		if command == "vault" || strings.HasPrefix(command, "vault ") {
			runVaultCommand(scanner, strings.Fields(command)[1:])
			continue
		}
		if command == "man" || strings.HasPrefix(command, "man ") {
			query := strings.TrimSpace(strings.TrimPrefix(command, "man"))
			detailed := true
			if strings.HasSuffix(query, " --page") {
				manual.ShowPaged(os.Stdout, strings.TrimSuffix(query, " --page"), detailed, func() bool { return scanner.Scan() && strings.ToLower(strings.TrimSpace(scanner.Text())) != "q" })
			} else {
				manual.Show(os.Stdout, query, detailed)
			}
			continue
		}
		switch command {
		case "":
			continue

		case "help":
			updateSpiral()
			showHelp()

		case "about":
			updateSpiral()
			showAbout()

		case "version":
			updateSpiral()

			fmt.Println(
				"SPIRAL v" + version,
			)

			fmt.Println(
				"Development stage: Digital Risk Protection",
			)

			fmt.Println()

		case "clear", "cls":
			fmt.Print("\033[2J\033[H")

		case "db status":
			updateSpiral()

			database.Status(intelDB)

			fmt.Println()

		case "db stats":
			updateSpiral()

			database.Stats(intelDB)

			fmt.Println()

		case "research":
			handleResearch("help")

		case "exit", "quit":
			fmt.Println()

			fmt.Println(
				"Closing intelligence database...",
			)

			fmt.Println(
				"Session terminated.",
			)

			fmt.Println()

			fmt.Println(
				gray +
					"Into the darkness. Follow the light." +
					reset,
			)

			return

		default:
			if command == "providers list" || command == "providers status" {
				updateSpiral()
				providers.Status()
				for _, k := range []string{"cti", "cve", "news"} {
					if err := providers.CustomCommand(intelDB, os.Stdout, k, []string{"list"}, nil); err != nil {
						fmt.Println("[!]", err)
					}
				}
			} else if strings.HasSuffix(command, " --raw") && (strings.HasPrefix(command, "darkweb search ") || strings.HasPrefix(command, "cve ") || strings.HasPrefix(command, "ransomware recent")) {
				if err := providers.RawCommand25(intelDB, strings.Fields(input)); err != nil {
					fmt.Println("[!]", err)
				}
			} else if strings.HasPrefix(command, "darkweb search ") {
				if err := providers.Special(intelDB, "onionsearch", "search", strings.TrimSpace(input[len("darkweb search "):]), func() bool {
					fmt.Print("Authorize public keyword lookup? [y/N]: ")
					return scanner.Scan() && strings.EqualFold(strings.TrimSpace(scanner.Text()), "y")
				}); err != nil {
					fmt.Println("[!]", err)
				}
			} else if strings.HasPrefix(command, "cache raw ") {
				if err := providers.SafeRaw(intelDB, strings.Fields(input)); err != nil {
					fmt.Println("[!]", err)
				}
			} else if strings.HasPrefix(command, "rdap domain ") || strings.HasPrefix(command, "rdap ip ") {
				f := strings.Fields(input)
				if len(f) != 3 {
					fmt.Println("Usage: rdap <domain|ip> <value>")
					continue
				}
				if err := providers.LookupProvider(intelDB, "rdap", strings.ToLower(f[1]), f[2], func() bool {
					fmt.Print("Authorize external lookup? [y/N]: ")
					return scanner.Scan() && strings.EqualFold(strings.TrimSpace(scanner.Text()), "y")
				}); err != nil {
					fmt.Println("[!]", err)
				}
			} else if strings.HasPrefix(command, "rdap asn ") || strings.HasPrefix(command, "cve intel ") || strings.HasPrefix(command, "news ") && command != "news sync" || strings.HasPrefix(command, "ransomware recent ") || (command == "ransomware stats" || strings.HasPrefix(command, "ransomware stats ")) {
				if err := providers.Advanced(intelDB, strings.Fields(input), func() bool {
					fmt.Print("Authorize external lookup? [y/N]: ")
					return scanner.Scan() && strings.EqualFold(strings.TrimSpace(scanner.Text()), "y")
				}); err != nil {
					fmt.Println("[!]", err)
				}
			} else if strings.HasPrefix(command, "cve search ") || strings.HasPrefix(command, "cve kev ") || command == "ransomware recent" || command == "news sync" {
				p, k, v := "nvd", "cve", ""
				f := strings.Fields(input)
				if command == "news sync" {
					p, k, v = "gnews", "news", "cybersecurity OR cyberattack OR phishing OR ransomware"
				} else if command == "ransomware recent" {
					p, k, v = "ransomwarelive", "recent", "recent"
				} else if len(f) == 3 {
					v = strings.ToUpper(f[2])
					if f[1] == "kev" {
						p = "cisa-kev"
					}
				} else {
					fmt.Println("Invalid command")
					continue
				}
				fmt.Printf("\n--- %s ---\n", strings.ToUpper(p))
				if err := providers.Special(intelDB, p, k, v, func() bool {
					fmt.Print("Authorize external lookup? [y/N]: ")
					return scanner.Scan() && strings.EqualFold(strings.TrimSpace(scanner.Text()), "y")
				}); err != nil {
					fmt.Println("[!]", err)
				}

				fmt.Println()

			} else if command == "intel cache" {
				updateSpiral()
				n, err := providers.CacheCount(intelDB)
				if err != nil {
					fmt.Println("[!]", err)
				} else {
					fmt.Println("Cached reports:", n)
				}
			} else if strings.HasPrefix(command, "intel enrich ") {
				fields := strings.Fields(input)
				if len(fields) != 4 && len(fields) != 5 {
					fmt.Println("Usage: intel enrich <domain|ip|hash|url> <value> [provider|all]")
					continue
				}
				updateSpiral()
				provider := "virustotal"
				if len(fields) == 5 {
					provider = strings.ToLower(fields[4])
				}
				if err := providers.LookupProvider(intelDB, provider, strings.ToLower(fields[2]), fields[3], func() bool {
					fmt.Print("Authorize external lookup? [y/N]: ")
					return scanner.Scan() && strings.EqualFold(strings.TrimSpace(scanner.Text()), "y")
				}); err != nil {
					fmt.Println("[!]", err)
				}
			} else if fields := strings.Fields(command); len(fields) >= 2 && fields[0] == "intel" && (fields[1] == "correlate" || fields[1] == "relations" || fields[1] == "graph") {
				option := ""
				if len(fields) == 3 {
					option = fields[2]
					if option != "--all" {
						option = strings.ToUpper(option)
					}
				}
				if len(fields) > 3 || !intelligence.RelationOption(option) {
					fmt.Println("Invalid relation filter")
					continue
				}
				updateSpiral()
				if err := intelligence.Relations(intelDB, 0, fields[1] == "graph", option); err != nil {
					fmt.Println("[!]", err)
				}
			} else if command == "intel overview" || command == "intel stats" {
				updateSpiral()
				if err := intelligence.Overview(intelDB, 0); err != nil {
					fmt.Println("[!]", err)
				}
			} else if strings.HasPrefix(command, "ioc ") {
				handleIOC(input[4:])

			} else if strings.HasPrefix(
				command,
				"research ",
			) {
				handleResearch(input[9:])

			} else {
				fmt.Println(
					red +
						"[!] Unknown command." +
						reset,
				)

				fmt.Println(
					"Type 'help' for available commands.",
				)
			}
		}
	}
}

// Display command-line options.
func showOptions() {
	fmt.Println("usage: spiral [options]\n\nSPIRAL - Lightweight Cyber Threat Intelligence")
	fmt.Println("Version:", version)
	fmt.Println("Created by", creator)
	fmt.Println("\noptions:")
	fmt.Println("  -h, --help          Show this help message and exit.")
	fmt.Println("  -V, --version       Display the current version and exit.")
	fmt.Println("  --no-animation      Start without the startup animation.")
	fmt.Println("\nInside SPIRAL: help; <module> -h; man <command>.")
}

// Application entry point.
func main() { os.Exit(runSpiral()) }

func runSpiral() int {
	noAnimation := false

	for _, arg := range os.Args[1:] {
		switch arg {
		case "--no-animation":
			noAnimation = true

		case "-V", "--version":
			fmt.Println(
				"SPIRAL v" + version,
			)

			return 0

		case "-h", "--help":
			showOptions()
			return 0

		default:
			fmt.Fprintln(
				os.Stderr,
				"Unknown option:",
				arg,
			)

			return 2
		}
	}

	defer fmt.Print(reset + showCursor)

	var err error

	// Initialize the SQLite database.
	intelDB, err = database.Initialize()

	if err != nil {
		fmt.Fprintln(
			os.Stderr,
			"Database initialization error:",
			err,
		)

		return 1
	}

	defer intelDB.Close()

	// Initialize the research intelligence schema.
	err = intelligence.InitializeResearch(intelDB)
	if err == nil {
		err = intelligence.InitReview(intelDB)
	}
	if err == nil {
		err = intelligence.InitAssessment(intelDB)
	}

	if err != nil {
		fmt.Fprintln(
			os.Stderr,
			"Research initialization error:",
			err,
		)

		return 1
	}

	// Display the startup animation.
	if !noAnimation {
		animateSpiral()
	}

	// Display the application interface.
	showBanner()
	fmt.Println("Type 'help' for commands or 'man' for documentation.")
	fmt.Println()

	// Start the interactive session.
	runCLI()
	return 0
}
