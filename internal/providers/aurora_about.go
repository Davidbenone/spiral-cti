package providers

import (
	"fmt"
	"io"
)

const auroraPortrait = `           .,----::,...
           -###%%####+-,,                                .,,,::::,:::
           +%**######+-==:  ,,.......,:::          :,.,,-=+#%%%%%####**+=
            #%#####@@=....,,,..........,:::,,::,.,-++*+*#%@@@@%%%@@%%%%%%*
             +%@@@@#:..,:::.......,:-=-==++====+*#%#**+*@@@@@@@@%%%%####%*
                +*-.,::-=:,.,:=*+-,,:-===+*+++==*%%++*#@@@@@@@@@%%%@@%%@%
                 .:==--=-.,:*%@@*=--:,:---=++*+=+@%#%@@@@@@@@@@@@@@@@@#
               ==**#+--:.:=*%@@@@@@@@#=--::-=++++*#@@%@@@@@@%%%%
              %@@**-,,,,-:+#%@@@@@@@@@%*+=-:::-=+**#==+%@@@%%*#
              %@@-..,,,::-+%@@@@@@@@@@@**##++===+##*%%#%%%@@##
            :::-::--:-=----++***%@%%###*****+++++*@%###%%#%@@+
        :-=+*+**+###+==+====++**********++++++++++%@#*%@@%**#
     +*#%@@@@####%@#==--==++===*****#*+++++++++++*%%%%*
    @@@@@@@@@@@@%#*+----====+===++++**+=++++++++=*%###=
    -#@@@@@@@@@@@%#***===+++++++++===+==+*++*+++++**#*=
     =@@@@@@@@@@@@@@@%#*===+++***++===+*****++++++++#*=
     -%@@@@@@@@@@@@%%@%%*=+++****++++++****++++++++*#*=
     :#%@@@@@@@@@@@@@@%*+++++++**++++++***++++++++***+=
      -#@@@@@@@@@@@@@%%%#*++**++++=++++++++++=+++++**+=
         =%@@@@@@@@@@@@%@@@@@@%===+==++++++++++++++**+=
           -#@@@@@%%%%%#%#%@#*+=+++*****++++++++++++*+=
              =+=+==---==-:---=**##*********++++++++*+=
                       \=**++*+++**********+++++++++*=|
                        \:*#***=++*###*****+*+++++==+=|
                         |,-++*+=+**##%#*+++**++++==++|
                         |:,-++*+--+++****+++++++=++++|
                         |,::-=++*+==++*****++++++++*==|
                         |,:--=+++##************++++*+=|
                         |-,:==++=+*#######***++++++*===\
                         |-:,-++++*#*****##**+++++++*==+=\
                         |:=::-==++*###******+*++++++===+=\
                        |.,--::-==+****#********+++*====+==\
                        /..:-:::-=+#*#***++*++++++**+-=+=++*%\
                      ....,,:::-=+****###***#**+++**+==+++=+#==
                    :.,.....,--===+*+*###*******+++++=+++=======
                    =-.,,,,,..:-=++=+**##***##**++++++++++==+====
                      \..,,,::--=+**####*****++++++==/
                          \::::--=+*****++++++==/
                               \____________/`

const auroraPortraitMedium = `        :==-:::
       :#*##**=::                   ,.,:-==----
        #%%%@@-,,,,......,:-::-:,:==-*%@@@@@@%%##
         +#@*:.,-,..,,,,:-=++===*%***@@@@@@%@%%@%
           ,:--=:.-#@%=-::--+**=#@#@@@@@@@@@%@%
          #**=:,,=%@@@@@@#=-::==+#%*%@@@#%
         +@+..,,:=%@@@@@@@***===*#*#*%@@%+
       -----+====-=+*#%#******+++%%#%@%%#
   *#%@@@%%%%+--=====*****+++++=+#@%*
   @@@@@@@@%*==-==++==+=++=++++++###-
   :@@@@@@@@@@%*==++**+==+***+++++**-
    %@@@@@@@@%@%+==+**++++**++++++**-
    =#@@@@@@@@@%%##%*++=++++++=+++*+-
       +@@@@@@@%%%@%+=++**++++++++++-
          ==----==--=*##*****+++++++-
                \+*#++*##*****++++++|
                 |-+*==+###++++++==+|
                 |:-+++==+***++++=++|
                |,:-=++#*#*#***+++*+=\
                 |:-+++*##*##*++++++==\
                |.=:-==+#*******+++==+=\
                /.-::-+*#**+**+++**==+=*\
              ....,:-=+**##*****+++=++==+=
              ,.,...:-++*##*****++++++=====
              \.,,::--=+*####***+++++===/
                  \::--=+***++++==/
                      \________/`

const auroraPortraitCompact = `    .--.        .--.
    \## '-.__.-' ##/
      /   o    .-'
  .--' @@     /
  \@@____    |
        \    |
        |    |
        \____/`

// ShowAuroraTribute displays the portrait and dedication for the hidden command.
func ShowAuroraTribute(w io.Writer, width int) {
	view := newSOCView(w, width)
	view.heading("IN MEMORY OF AURORA", "")
	fmt.Fprintln(view.w)
	portrait := auroraPortraitCompact
	switch {
	case view.width >= 74:
		portrait = auroraPortrait
	case view.width >= 49:
		portrait = auroraPortraitMedium
	}
	fmt.Fprintln(view.w, portrait)
	fmt.Fprintln(view.w)
	view.text("", "Aurora was my dog. She was still a puppy when three families turned her away. She had a skin condition. Many people looked down on her simply because she was a mixed-breed dog.")
	fmt.Fprintln(view.w)
	view.text("", "My family took her in. She lived with us for many years and passed away on November 2, 2026. She was gentle and affectionate, a real sweetheart.")
	fmt.Fprintln(view.w)
}

func showAuroraAbout(view socView) {
	view.heading("AURORA RULES", "Dedicated to Aurora.")
	fmt.Fprintln(view.w, "\nDETECTION IN RESEARCH")
	view.text("", "Aurora Rules is the SPIRAL module named in honor of Aurora. It supports the independent Sigma and YARA rule formats.")
	fmt.Fprintln(view.w)
	view.text("  ", "aurora sigma")
	view.text("    ", "Evaluate a local Sigma rule against attached JSON or JSON Lines events.")
	view.text("  ", "aurora yara")
	view.text("    ", "Scan an attached file with a local YARA rule using YARA-X.")
	fmt.Fprintln(view.w)
	view.text("", "Both commands work offline. Use research list and research evidence <id> to find the required IDs.")
	view.text("", "Use aurora generate sigma <id> or aurora generate yara <id> to preview a rule from approved indicators. Use save to write it to a file.")

	fmt.Fprintln(view.w, "\nPHRASE SEARCH")
	view.text("  ", "aurora research <id>")
	view.text("    ", "Search the saved investigation title and report.")
	view.text("  ", "aurora run")
	view.text("    ", "Search the news cache.")

	fmt.Fprintln(view.w)
	view.text("", "See man aurora for syntax and examples.")
}
