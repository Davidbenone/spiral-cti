# Spiral CTI - Community

Lightweight command-line toolkit for cyber threat intelligence, local investigations, threat news monitoring, and Sigma and YARA rule generation.

Created by David Lima (@Davidbenone).

## Build from source

Use Go 1.27.4 or newer and run the build from the repository root.

| Platform | Command |
| --- | --- |
| Windows | `go build -o spiral.exe .` |
| Linux | `go build -o spiral .` |

For YARA file scans, place the YARA-X executable in `engines/` beside the compiled SPIRAL executable. Use `yr.exe` on Windows or `yr` on Linux. See [engine details](third-party/AURORA-ENGINES.md).

Prebuilt packages and their OpenPGP signatures are available on the [v0.9.2 release page](https://github.com/Davidbenone/spiral-cti/releases/tag/v0.9.2).

## Screenshots

![SPIRAL Globe on Windows showing cached cyber news, country references, and a translated headline](docs/screenshots/windows-globe.webp)

*Globe on Windows with cached headlines, geographic references, and offline English translation.*

<details>
<summary>Windows</summary>

![Research overview on Windows showing approved indicator assessments for three investigations](docs/screenshots/windows-research.webp)

*Research overview of smishing and callback phishing investigations.*

![Aurora Rules on Windows showing Sigma YAML and YARA source for an approved domain](docs/screenshots/windows-aurora-rules.webp)

*Aurora Rules generating Sigma and YARA source from approved indicators.*

</details>

<details>
<summary>Kali Linux</summary>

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
