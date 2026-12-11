# Spiral CTI - Community

Lightweight command-line toolkit for cyber threat intelligence, local investigations, threat news monitoring, and Sigma and YARA rule generation.

Created by David Lima (@Davidbenone).

Development version 0.9.3 includes MITRE ATT&CK, Cyber Kill Chain and Diamond Model.

## Build from source

Use Go 1.27.4 or newer and run the build from the repository root.

| Platform | Command |
| --- | --- |
| Windows | `go build -o spiral.exe .` |
| Linux | `go build -o spiral .` |

For YARA file scans, place the YARA-X executable in `engines/` beside the compiled SPIRAL executable. Use `yr.exe` on Windows or `yr` on Linux. See [engine details](third-party/AURORA-ENGINES.md).

Builds for the published v0.9.2 and their OpenPGP signatures are available on the [v0.9.2 release page](https://github.com/Davidbenone/spiral-cti/releases/tag/v0.9.2).

The **Windows Portable** build is for running Spiral without installing it. Download the portable ZIP from the release page, extract it, and run Spiral from the extracted folder. You can also copy the extracted folder to a USB drive and run Spiral directly from it on Windows.

## MITRE ATT&CK

Type `mitre` inside Spiral to browse the offline ATT&CK Enterprise v20.1 matrix. Use the arrow keys or WASD to move, Tab to toggle a wider view of the selected tactic, Enter or a click to open a technique, and Esc to go back. Type `mitre T1566.004` to look up a technique directly, or `mitre --plain` to print the matrix.

Use `research attack 3` to list the techniques for investigation 3. Record an analyst assessment with `research attack 3 set T1566.004 suspected Evidence note`, using `confirmed` when the evidence supports it. The assessments are stored in the local case database.

Run `research attack 3 suggest` to review offline phishing suggestions based on case evidence. Each draft shows its source. Use the displayed command, such as `research attack 3 accept T1566`, to save it as suspected. Existing analyst assessments are kept. Use `research attack 3` or `kill diamond 3` to see the saved technique.

The compact catalog is generated from the [MITRE Enterprise ATT&CK STIX data](https://github.com/mitre-attack/attack-stix-data/blob/master/enterprise-attack/enterprise-attack-20.1.json) with `python3 scripts/build_attack_catalog.py enterprise-attack-20.1.json`. The [MITRE data license](third-party/MITRE-ATTACK-LICENSE.txt) is also available inside Spiral with `mitre --license`.

## Cyber Kill Chain and Diamond Model

Type `kill chain` to see the seven phases in ASCII or `diamond` to see the four Diamond Model fields. Use `kill diamond` for both references. The matrix shows the selected ATT&CK technique below its columns for easier reading.

Use `kill chain 3` or `diamond 3` to see the notes you recorded for that model in investigation 3. Run `research models 3` or `kill diamond 3` for a summary of the phases, fields and ATT&CK techniques recorded in investigation 3. You can add a phase or field with an analyst assessment and a note.

```text
research models 3 set chain delivery confirmed Message preserved in evidence
research models 3 set diamond infrastructure suspected Domain recorded in the message
research models 3 remove diamond infrastructure
```

To edit interactively, run `kill chain 3 edit`, `diamond 3 edit` or `kill diamond 3 edit`. Choose a number or enter a field key such as `delivery`. In the field prompts, Enter keeps the current value. You can also enter a whole edit on one line, for example `diamond/infrastructure suspected Domain recorded in the message`. Type `save` to apply the draft or `cancel` to discard it.

When suitable evidence is already in Research, the case views show suggestions for empty fields. Delivery suggestions use explicit SMS receipt in the case report or a recorded ATT&CK phishing technique. Infrastructure suggestions use approved indicators whose latest case assessment is suspicious or malicious. In the editor, type `suggest` to prepare these drafts, review them and type `save` to keep them locally.

Use lowercase field keys with hyphens for multiword phases, such as `command-and-control`. Fields without notes appear as unknown. These are case-level notes you enter and keep locally in Spiral. ATT&CK entries come from `research attack`.

References include the [Lockheed Martin Cyber Kill Chain](https://www.lockheedmartin.com/en-us/capabilities/cyber/cyber-kill-chain.html) and [The Diamond Model of Intrusion Analysis](https://www.activeresponse.org/wp-content/uploads/2013/07/diamond.pdf).

## Screenshots

The Research and Aurora Rules screenshots show examples from my own investigations. In Spiral, you build your own investigations with the findings and indicators you collect.

![SPIRAL Globe on Windows showing cached cyber news, country references, and a translated headline](docs/screenshots/windows-globe.webp)

*Globe on Windows with cached headlines, geographic references, and offline English translation.*

<details>
<summary>Windows</summary>

![Spiral startup screen on Windows](docs/screenshots/windows-startup.png)

*Spiral startup screen.*

![Research overview on Windows showing approved indicator assessments for three investigations](docs/screenshots/windows-research.webp)

*Research overview of smishing and callback phishing investigations.*

![Aurora Rules on Windows showing Sigma YAML and YARA source for an approved domain](docs/screenshots/windows-aurora-rules.webp)

*Aurora Rules generating Sigma and YARA source from approved indicators.*

</details>

<details>
<summary>Kali Linux</summary>

![Spiral startup screen on Kali Linux](docs/screenshots/kali-startup.webp)

*Spiral startup screen.*

![SPIRAL Globe on Kali showing cached cyber news and geographic references](docs/screenshots/kali-globe.webp)

*Globe on Kali Linux.*

![Research overview on Kali Linux showing approved indicator assessments for three investigations](docs/screenshots/kali-research.webp)

*Research overview of smishing and callback phishing investigations on Kali Linux.*

![Aurora Rules on Kali showing generated Sigma YAML and YARA source](docs/screenshots/kali-aurora-rules.webp)

*Aurora Rules generating Sigma and YARA source on Kali Linux.*

</details>

### Who is Aurora?

Curious about the name? Open Spiral and type `who is aurora` to see the tribute behind Aurora Rules.

## License

Spiral CTI - Community is licensed under the [Apache License 2.0](LICENSE). Third-party licenses and attributions are available in [third-party](third-party/).
