package providers

import (
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode"
)

type geoCountry struct {
	code, region string
	names        []string
}

// Explicit textual geographic references only. Never infer from publisher or URL.
var geoCountries = []geoCountry{
	{"PT", "europe", []string{"portugal", "portuguese", "português", "portuguesa"}},
	{"ES", "europe", []string{"spain", "españa", "espanha", "spanish", "barcelona", "girona"}},
	{"GB", "europe", []string{"uk", "united kingdom", "british", "reino unido"}},
	{"US", "northamerica", []string{"united states", "u s", "us treasury", "us air force", "estados unidos", "american"}},
	{"CA", "northamerica", []string{"canada", "canadian"}},
	{"MX", "northamerica", []string{"mexico", "méxico", "mexican"}},
	{"BR", "southamerica", []string{"brazil", "brasil", "brazilian"}},
	{"AR", "southamerica", []string{"argentina", "argentine"}},
	{"CH", "europe", []string{"switzerland", "swiss", "suiza", "suíça"}},
	{"FR", "europe", []string{"france", "french", "francia", "bordeaux"}},
	{"DE", "europe", []string{"germany", "german", "deutschland", "alemania"}},
	{"IT", "europe", []string{"italy", "italian", "italia"}},
	{"IN", "asia", []string{"india", "indian"}},
	{"CN", "asia", []string{"china", "chinese"}},
	{"VN", "asia", []string{"vietnam", "vietnamese"}},
	{"KP", "asia", []string{"north korea", "north korean"}},
	{"IR", "asia", []string{"iran", "iranian"}},
	{"SG", "asia", []string{"singapore", "singaporean"}},
	{"JP", "asia", []string{"japan", "japanese"}},
	{"RU", "europe", []string{"russia", "russian"}},
	{"AU", "oceania", []string{"australia", "australian"}},
	{"NZ", "oceania", []string{"new zealand"}},
	{"ZA", "africa", []string{"south africa", "south african"}},
	{"NG", "africa", []string{"nigeria", "nigerian"}},
	{"KE", "africa", []string{"kenya", "kenyan"}},
	{"EG", "africa", []string{"egypt", "egyptian"}},
	{"AL", "europe", []string{"Albania"}},
	{"AD", "europe", []string{"Andorra"}},
	{"AT", "europe", []string{"Austria", "Austria", "Austrian"}},
	{"BE", "europe", []string{"Belgium", "Belgium", "Belgian"}},
	{"BA", "europe", []string{"Bosnia and Herzegovina"}},
	{"BG", "europe", []string{"Bulgaria"}},
	{"BY", "europe", []string{"Belarus"}},
	{"HR", "europe", []string{"Croatia"}},
	{"CY", "europe", []string{"Cyprus"}},
	{"CZ", "europe", []string{"Czechia", "Czech Republic"}},
	{"DK", "europe", []string{"Denmark", "Danish"}},
	{"EE", "europe", []string{"Estonia"}},
	{"FI", "europe", []string{"Finland"}},
	{"GR", "europe", []string{"Greece"}},
	{"HU", "europe", []string{"Hungary"}},
	{"IS", "europe", []string{"Iceland"}},
	{"IE", "europe", []string{"Ireland", "Ireland", "Irish"}},
	{"LV", "europe", []string{"Latvia"}},
	{"LI", "europe", []string{"Liechtenstein"}},
	{"LT", "europe", []string{"Lithuania"}},
	{"LU", "europe", []string{"Luxembourg"}},
	{"MT", "europe", []string{"Malta"}},
	{"MD", "europe", []string{"Moldova, Republic of", "Moldova"}},
	{"MC", "europe", []string{"Monaco"}},
	{"ME", "europe", []string{"Montenegro"}},
	{"NL", "europe", []string{"Netherlands", "Dutch"}},
	{"MK", "europe", []string{"North Macedonia"}},
	{"NO", "europe", []string{"Norway", "Norwegian"}},
	{"PL", "europe", []string{"Poland", "Polish"}},
	{"RO", "europe", []string{"Romania"}},
	{"SM", "europe", []string{"San Marino"}},
	{"RS", "europe", []string{"Serbia"}},
	{"SK", "europe", []string{"Slovakia"}},
	{"SI", "europe", []string{"Slovenia"}},
	{"SE", "europe", []string{"Sweden", "Swedish"}},
	{"UA", "europe", []string{"Ukraine", "Ukrainian"}},
	{"VA", "europe", []string{"Holy See (Vatican City State)"}},
	{"GI", "europe", []string{"Gibraltar"}},
	{"FO", "europe", []string{"Faroe Islands"}},
	{"GG", "europe", []string{"Guernsey"}},
	{"IM", "europe", []string{"Isle of Man"}},
	{"JE", "europe", []string{"Jersey"}},
	{"AX", "europe", []string{"Åland Islands"}},
	{"SJ", "europe", []string{"Svalbard and Jan Mayen"}},
	{"AF", "asia", []string{"Afghanistan"}},
	{"AM", "asia", []string{"Armenia"}},
	{"AZ", "asia", []string{"Azerbaijan"}},
	{"BH", "asia", []string{"Bahrain"}},
	{"BD", "asia", []string{"Bangladesh"}},
	{"BT", "asia", []string{"Bhutan"}},
	{"BN", "asia", []string{"Brunei Darussalam", "Brunei"}},
	{"KH", "asia", []string{"Cambodia"}},
	{"GE", "asia", []string{"Georgia"}},
	{"HK", "asia", []string{"Hong Kong"}},
	{"ID", "asia", []string{"Indonesia", "Indonesia", "Indonesian"}},
	{"IQ", "asia", []string{"Iraq"}},
	{"IL", "asia", []string{"Israel"}},
	{"JO", "asia", []string{"Jordan"}},
	{"KZ", "asia", []string{"Kazakhstan"}},
	{"KW", "asia", []string{"Kuwait"}},
	{"KG", "asia", []string{"Kyrgyzstan"}},
	{"LA", "asia", []string{"Lao People's Democratic Republic", "Laos"}},
	{"LB", "asia", []string{"Lebanon"}},
	{"MO", "asia", []string{"Macao"}},
	{"MY", "asia", []string{"Malaysia", "Malaysia", "Malaysian"}},
	{"MV", "asia", []string{"Maldives"}},
	{"MN", "asia", []string{"Mongolia"}},
	{"MM", "asia", []string{"Myanmar"}},
	{"NP", "asia", []string{"Nepal"}},
	{"OM", "asia", []string{"Oman"}},
	{"PK", "asia", []string{"Pakistan"}},
	{"PS", "asia", []string{"Palestine, State of", "Palestine"}},
	{"PH", "asia", []string{"Philippines", "Philippines", "Philippine"}},
	{"QA", "asia", []string{"Qatar"}},
	{"SA", "asia", []string{"Saudi Arabia"}},
	{"KR", "asia", []string{"Korea, Republic of", "South Korea", "South Korean"}},
	{"LK", "asia", []string{"Sri Lanka"}},
	{"SY", "asia", []string{"Syrian Arab Republic", "Syria"}},
	{"TW", "asia", []string{"Taiwan, Province of China", "Taiwan"}},
	{"TJ", "asia", []string{"Tajikistan"}},
	{"TH", "asia", []string{"Thailand", "Thailand", "Thai"}},
	{"TL", "asia", []string{"Timor-Leste"}},
	{"TR", "asia", []string{"Türkiye", "Turkey"}},
	{"TM", "asia", []string{"Turkmenistan"}},
	{"AE", "asia", []string{"United Arab Emirates"}},
	{"UZ", "asia", []string{"Uzbekistan"}},
	{"YE", "asia", []string{"Yemen"}},
	{"DZ", "africa", []string{"Algeria"}},
	{"AO", "africa", []string{"Angola"}},
	{"BJ", "africa", []string{"Benin"}},
	{"BW", "africa", []string{"Botswana"}},
	{"BF", "africa", []string{"Burkina Faso"}},
	{"BI", "africa", []string{"Burundi"}},
	{"CV", "africa", []string{"Cabo Verde"}},
	{"CM", "africa", []string{"Cameroon"}},
	{"CF", "africa", []string{"Central African Republic"}},
	{"TD", "africa", []string{"Chad"}},
	{"KM", "africa", []string{"Comoros"}},
	{"CG", "africa", []string{"Congo", "Republic of the Congo"}},
	{"CD", "africa", []string{"Congo, The Democratic Republic of the", "Democratic Republic of the Congo"}},
	{"DJ", "africa", []string{"Djibouti"}},
	{"GQ", "africa", []string{"Equatorial Guinea"}},
	{"ER", "africa", []string{"Eritrea"}},
	{"SZ", "africa", []string{"Eswatini"}},
	{"ET", "africa", []string{"Ethiopia"}},
	{"GA", "africa", []string{"Gabon"}},
	{"GM", "africa", []string{"Gambia"}},
	{"GH", "africa", []string{"Ghana"}},
	{"GN", "africa", []string{"Guinea"}},
	{"GW", "africa", []string{"Guinea-Bissau"}},
	{"CI", "africa", []string{"Côte d'Ivoire", "Ivory Coast"}},
	{"LS", "africa", []string{"Lesotho"}},
	{"LR", "africa", []string{"Liberia"}},
	{"LY", "africa", []string{"Libya"}},
	{"MG", "africa", []string{"Madagascar"}},
	{"MW", "africa", []string{"Malawi"}},
	{"ML", "africa", []string{"Mali"}},
	{"MR", "africa", []string{"Mauritania"}},
	{"MU", "africa", []string{"Mauritius"}},
	{"MA", "africa", []string{"Morocco"}},
	{"MZ", "africa", []string{"Mozambique"}},
	{"NA", "africa", []string{"Namibia"}},
	{"NE", "africa", []string{"Niger"}},
	{"RW", "africa", []string{"Rwanda"}},
	{"ST", "africa", []string{"Sao Tome and Principe"}},
	{"SN", "africa", []string{"Senegal"}},
	{"SC", "africa", []string{"Seychelles"}},
	{"SL", "africa", []string{"Sierra Leone"}},
	{"SO", "africa", []string{"Somalia"}},
	{"SS", "africa", []string{"South Sudan"}},
	{"SD", "africa", []string{"Sudan"}},
	{"TZ", "africa", []string{"Tanzania, United Republic of", "Tanzania"}},
	{"TG", "africa", []string{"Togo"}},
	{"TN", "africa", []string{"Tunisia"}},
	{"UG", "africa", []string{"Uganda"}},
	{"ZM", "africa", []string{"Zambia"}},
	{"ZW", "africa", []string{"Zimbabwe"}},
	{"EH", "africa", []string{"Western Sahara"}},
	{"RE", "africa", []string{"Réunion"}},
	{"YT", "africa", []string{"Mayotte"}},
	{"SH", "africa", []string{"Saint Helena, Ascension and Tristan da Cunha"}},
	{"AG", "northamerica", []string{"Antigua and Barbuda"}},
	{"BS", "northamerica", []string{"Bahamas"}},
	{"BB", "northamerica", []string{"Barbados"}},
	{"BZ", "northamerica", []string{"Belize"}},
	{"CR", "northamerica", []string{"Costa Rica"}},
	{"CU", "northamerica", []string{"Cuba"}},
	{"DM", "northamerica", []string{"Dominica"}},
	{"DO", "northamerica", []string{"Dominican Republic"}},
	{"SV", "northamerica", []string{"El Salvador"}},
	{"GD", "northamerica", []string{"Grenada"}},
	{"GT", "northamerica", []string{"Guatemala"}},
	{"HT", "northamerica", []string{"Haiti"}},
	{"HN", "northamerica", []string{"Honduras"}},
	{"JM", "northamerica", []string{"Jamaica"}},
	{"NI", "northamerica", []string{"Nicaragua"}},
	{"PA", "northamerica", []string{"Panama"}},
	{"KN", "northamerica", []string{"Saint Kitts and Nevis"}},
	{"LC", "northamerica", []string{"Saint Lucia"}},
	{"VC", "northamerica", []string{"Saint Vincent and the Grenadines"}},
	{"TT", "northamerica", []string{"Trinidad and Tobago"}},
	{"AI", "northamerica", []string{"Anguilla"}},
	{"AW", "northamerica", []string{"Aruba"}},
	{"BM", "northamerica", []string{"Bermuda"}},
	{"BQ", "northamerica", []string{"Bonaire, Sint Eustatius and Saba"}},
	{"VG", "northamerica", []string{"Virgin Islands, British"}},
	{"KY", "northamerica", []string{"Cayman Islands"}},
	{"CW", "northamerica", []string{"Curaçao"}},
	{"GL", "northamerica", []string{"Greenland"}},
	{"GP", "northamerica", []string{"Guadeloupe"}},
	{"MQ", "northamerica", []string{"Martinique"}},
	{"MS", "northamerica", []string{"Montserrat"}},
	{"PR", "northamerica", []string{"Puerto Rico"}},
	{"BL", "northamerica", []string{"Saint Barthélemy"}},
	{"MF", "northamerica", []string{"Saint Martin (French part)"}},
	{"PM", "northamerica", []string{"Saint Pierre and Miquelon"}},
	{"SX", "northamerica", []string{"Sint Maarten (Dutch part)"}},
	{"TC", "northamerica", []string{"Turks and Caicos Islands"}},
	{"VI", "northamerica", []string{"Virgin Islands, U.S."}},
	{"BO", "southamerica", []string{"Bolivia, Plurinational State of", "Bolivia"}},
	{"CL", "southamerica", []string{"Chile", "Chile", "Chilean"}},
	{"CO", "southamerica", []string{"Colombia", "Colombia", "Colombian"}},
	{"EC", "southamerica", []string{"Ecuador"}},
	{"GY", "southamerica", []string{"Guyana"}},
	{"PY", "southamerica", []string{"Paraguay"}},
	{"PE", "southamerica", []string{"Peru", "Peru", "Perú", "Peruvian"}},
	{"SR", "southamerica", []string{"Suriname"}},
	{"UY", "southamerica", []string{"Uruguay"}},
	{"VE", "southamerica", []string{"Venezuela, Bolivarian Republic of", "Venezuela"}},
	{"FK", "southamerica", []string{"Falkland Islands (Malvinas)"}},
	{"GF", "southamerica", []string{"French Guiana"}},
	{"FJ", "oceania", []string{"Fiji"}},
	{"KI", "oceania", []string{"Kiribati"}},
	{"MH", "oceania", []string{"Marshall Islands"}},
	{"FM", "oceania", []string{"Micronesia, Federated States of"}},
	{"NR", "oceania", []string{"Nauru"}},
	{"NC", "oceania", []string{"New Caledonia"}},
	{"NU", "oceania", []string{"Niue"}},
	{"NF", "oceania", []string{"Norfolk Island"}},
	{"MP", "oceania", []string{"Northern Mariana Islands"}},
	{"PW", "oceania", []string{"Palau"}},
	{"PG", "oceania", []string{"Papua New Guinea"}},
	{"PN", "oceania", []string{"Pitcairn"}},
	{"WS", "oceania", []string{"Samoa"}},
	{"SB", "oceania", []string{"Solomon Islands"}},
	{"TK", "oceania", []string{"Tokelau"}},
	{"TO", "oceania", []string{"Tonga"}},
	{"TV", "oceania", []string{"Tuvalu"}},
	{"VU", "oceania", []string{"Vanuatu"}},
	{"WF", "oceania", []string{"Wallis and Futuna"}},
	{"AS", "oceania", []string{"American Samoa"}},
	{"CK", "oceania", []string{"Cook Islands"}},
	{"GU", "oceania", []string{"Guam"}},
	{"PF", "oceania", []string{"French Polynesia"}},
	{"UM", "oceania", []string{"United States Minor Outlying Islands"}},
	{"AQ", "antarctica", []string{"Antarctica"}},
	{"BV", "antarctica", []string{"Bouvet Island"}},
	{"GS", "antarctica", []string{"South Georgia and the South Sandwich Islands"}},
	{"HM", "antarctica", []string{"Heard Island and McDonald Islands"}},
	{"TF", "antarctica", []string{"French Southern Territories"}},
	{"CC", "asia", []string{"Cocos Islands", "Cocos (Keeling) Islands"}},
	{"CX", "asia", []string{"Christmas Island"}},
	{"IO", "asia", []string{"British Indian Ocean Territory"}},
}

func geoText(s string) string {
	return " " + strings.Join(newsWords.FindAllString(strings.ToLower(s), -1), " ") + " "
}
func geoReferences(q object) []geoCountry {
	t := geoText(val(q["title"]) + " " + val(q["description"]))
	// These aliases overlap longer names or ordinary English words.
	ambiguous := map[string]bool{"turkey": true, "chad": true, "georgia": true, "jordan": true, "guinea": true, "congo": true, "niger": true}

	var out []geoCountry
	for _, c := range geoCountries {
		for _, n := range c.names {
			if (!ambiguous[strings.ToLower(n)] && strings.Contains(t, geoText(n))) || (ambiguous[strings.ToLower(n)] && strings.Contains(t, geoText("republic of "+n))) {
				out = append(out, c)
				break
			}
		}
	}
	return out
}
func geoValid(kind, value string) bool {
	if value == "unknown" {
		return true
	}
	if kind == "region" {
		return hasExact24(value, []string{"africa", "asia", "europe", "northamerica", "southamerica", "oceania", "antarctica"})
	}
	for _, c := range geoCountries {
		if strings.EqualFold(c.code, value) {
			return true
		}
	}
	return false
}
func hasExact24(s string, a []string) bool {
	for _, v := range a {
		if s == v {
			return true
		}
	}
	return false
}
func geoMatch(q object, kind, value string) bool {
	g := geoReferences(q)
	if value == "unknown" {
		return len(g) == 0
	}
	for _, c := range g {
		if kind == "country" && strings.EqualFold(c.code, value) || kind == "region" && c.region == value {
			return true
		}
	}
	return false
}
func showGeo24(items []object, kind, value string) {
	counts := map[string]int{}
	unknown := 0
	for _, q := range items {
		refs := geoReferences(q)
		if len(refs) == 0 {
			unknown++
		}
		for _, c := range refs {
			counts[c.code]++
		}
		if kind != "geo" && geoMatch(q, kind, value) {
			fmt.Printf("%s | %s\n", val(q["title"]), val(q["url"]))
			printGeo24(q)
		}
	}
	if kind == "geo" {
		keys := []string{}
		for k := range counts {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Printf("%s | %d reports\n", k, counts[k])
		}
		fmt.Printf("Unknown geographic references: %d\n", unknown)
	}
	fmt.Println("Textual geographic references only; victim, attacker and infrastructure locations UNVERIFIED. Publisher region is separate. ISO country/territory vocabulary; geographic aliases are incomplete. Russia grouped in Europe for this filter.")
}
func printGeo24(q object) {
	codes := []string{}
	for _, c := range geoReferences(q) {
		codes = append(codes, c.code)
	}
	if len(codes) == 0 {
		codes = append(codes, "UNKNOWN")
	}
	fmt.Printf("  Geographic references: %s | Victim: UNVERIFIED | Origin: UNVERIFIED | Infrastructure: UNVERIFIED\n", strings.Join(codes, ", "))
}

// Generic candidate matching: shared distinctive title token, incident category,
// publication dates within 48 hours. No transitive merging; candidates are pairs.
func genericIncidentPairs24(items []object) [][2]object {
	stop := strings.Fields("research researchers investigation investigations report reports warning warnings major latest several multiple attack attackers affected update updates department ministry national united states security cybersecurity confirms claims suspected exposes disclosed disclosure europe european american british chinese international public private organizations organisation organization weeks days months year years today yesterday monday tuesday wednesday thursday friday saturday sunday hackers hacked hacking cyber cyberattack attack attacks breach data incident security systems system cloud compromised compromise reported report reports confirms confirmed new users stolen theft ransomware group agency critical after following offline accounts account company companies personal information financial investigation investigates suspected reveals warns exposed exposure vulnerability vulnerabilities government services service international global access network networks threat threats malicious digital online customer customers")
	tokens := func(q object) map[string]bool {
		m := map[string]bool{}
		for _, w := range newsWords.FindAllString(val(q["title"]), -1) {
			r := []rune(w)
			l := strings.ToLower(w)
			if len(r) >= 4 && unicode.IsUpper(r[0]) && !hasExact24(l, stop) {
				m[l] = true
			}
		}
		return m
	}
	var out [][2]object
	for i, a := range items {
		ca := classifyNews(val(a["title"]), val(a["description"]))
		if ca != "REPORTED INCIDENT" && ca != "UNVERIFIED CLAIM" {
			continue
		}
		ta, e := time.Parse(time.RFC3339, normalizedDate(val(a["publishedAt"])))
		if e != nil {
			continue
		}
		at := tokens(a)
		for _, b := range items[i+1:] {
			cb := classifyNews(val(b["title"]), val(b["description"]))
			if cb != ca {
				continue
			}
			tb, e := time.Parse(time.RFC3339, normalizedDate(val(b["publishedAt"])))
			if e != nil || ta.Sub(tb) > 48*time.Hour || tb.Sub(ta) > 48*time.Hour {
				continue
			}
			if newsURLKey(val(a["url"])) == newsURLKey(val(b["url"])) {
				continue
			}
			n := 0
			for k := range tokens(b) {
				if at[k] {
					n++
				}
			}
			if n >= 2 {
				out = append(out, [2]object{a, b})
			}
		}
	}
	return out
}
func showGeneric24(items []object) {
	p := genericIncidentPairs24(items)
	fmt.Printf("Generic incident candidate pairs: %d (shared title terms; not verified)\n", len(p))
	for _, x := range p {
		fmt.Printf("  %s | %s\n  %s | %s\n", val(x[0]["title"]), val(x[0]["url"]), val(x[1]["title"]), val(x[1]["url"]))
	}
}
