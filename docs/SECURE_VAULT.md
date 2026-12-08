# SPIRAL Secure Vault — v0.7.0.2

## First-time setup (Windows or Linux)

1. Close other SPIRAL instances. Back up the existing application and local intelligence data privately.
2. Build with the existing production Go module. Launch SPIRAL from the project directory in an interactive terminal.
3. Run `vault init`. Enter a unique master password (at least 15 characters, preferably a long randomly generated passphrase), then confirm it. Input is hidden. No password recovery is available.
4. For existing environment credentials, run `vault migrate` and approve. Only missing valid entries are imported; keys already in the vault are not overwritten. Invalid entries do not block valid ones. The report identifies imported, preserved, rejected and missing providers by name only. Only newly imported variables are unset in the running SPIRAL process after a successful encrypted save.
5. Run `vault list` and `providers status`. Verify each imported credential and test any authenticated provider you choose using a public indicator and authorized lookup. A cached response does not prove the key works live.
6. Lock, exit, restart, run `vault unlock`, and verify `vault list` again. Keep a private backup of `data/vault.enc` and keep the master password separately. Do not share either.
7. After verifying successful import, remove obsolete plaintext variables from the persistent environment as described below.

New users can skip migration and use `vault set virustotal`, `vault set otx`, `vault set abusech`, `vault set ransomwarelive`, `vault set nvd`, `vault set onionsearch`, `vault set gnews`. Abuse.ch's three providers (ThreatFox, URLhaus, MalwareBazaar) share one key; any of their names is an alias for that credential. Never type a key or password as a command argument. Do not paste a batch of commands containing passwords; wait for each hidden prompt.

## Commands

`vault status` shows whether the vault is initialized, locked or unlocked; `vault list` shows names and configured state only. `vault set <provider>` asks for a new key and confirmation, then replaces it in the encrypted file. `vault remove <provider>` removes the current copy after confirmation; revoke the old key at the provider if needed. `vault passwd` verifies the current password and requests a new one twice; old backup copies retain their old password. `vault lock` clears accessible vault key material on a best-effort basis; idle auto-lock is 10 minutes after the last successful credential access or vault operation. Listing provider status and redaction do not extend the timer. Closing the CLI locks the vault. Cached intelligence and public unauthenticated providers remain available while locked. An authenticated live lookup requires an unlocked vault and the provider key. No automatic plaintext environment authentication fallback exists.

## Credential validation (0.7.0.2)

Leading and trailing ASCII spaces and tabs are trimmed on set/import; internal control bytes, CR/LF and non-ASCII bytes are rejected. Ransomware.live uses an opaque nonempty printable ASCII header value (1–4096 bytes), including internal spaces. Other providers retain the previous 8–4096 non-space printable ASCII requirement. This is local validation only; it does not establish authentication or any official provider token format. Very short credentials may trigger conservative echo detection or excessive redaction; use a genuine provider-issued key. Existing encrypted SPV1PBK2 vaults remain readable; no reinitialization or password change is required.

## Cleanup of previous Windows environment settings

Migration cannot remove parent-process variables or persistent Windows user/system registry values. Do this only after confirming the encrypted copy exists and the keys work. The following PowerShell commands remove user-scope and current-shell copies **for the specified provider only** (no key values are printed):

```powershell
$name = 'VIRUSTOTAL_API_KEY'
[Environment]::SetEnvironmentVariable($name, $null, 'User')
Remove-Item -LiteralPath "Env:$name" -ErrorAction SilentlyContinue
```

Repeat for the other verified credentials: `OTX_API_KEY`, `ABUSECH_AUTH_KEY`, `RANSOMWARELIVE_API_KEY`, `NVD_API_KEY`, `ONIONSEARCH_API_KEY`, `GNEWS_API_KEY`. If set at machine scope, remove using Windows environment-variable settings with the required authorization; this release does not modify machine-wide settings. Close old shells and restart VS Code so children no longer inherit old values. On Linux, remove old exports from shell startup files or service configuration and unset them in current shells. Do not print or paste values to check them. Plaintext copies may remain in terminal history, backups, Git history or other software; rotate any exposed key at the provider. The vault does not retroactively encrypt those copies.

## File format and security boundary

- `data/vault.enc`: versioned binary format `SPV1PBK2`, random 16-byte salt, random 12-byte GCM nonce per save, and AES-256-GCM ciphertext/tag. The header is authenticated as additional data. The 32-byte key is derived using RFC 8018 PBKDF2-HMAC-SHA-256 with 600,000 iterations. This differs from the originally proposed Argon2id because the build environment cannot fetch that dependency. The KDF is a fixed single-output-block implementation using Go's standard HMAC and SHA-256, checked against independent reference vectors. No new module dependencies.
- Writes use a temporary encrypted file in the same directory, sync, and rename; a lock file and ciphertext revision check prevent cooperative concurrent writers from silently overwriting changes. If a crash leaves `data/vault.enc.lock`, ensure **all** SPIRAL instances are closed before deleting only that lock file. Do not delete the encrypted vault. Files on Linux are created with mode 0600; on Windows ACLs are inherited from the directory, so use a private user directory and appropriate ACLs. A power loss, hostile local process or shared/synchronized filesystem is outside the guarantees.
- The vault never writes plaintext credentials to its file. Keys are necessarily present in memory and HTTPS requests while used. Go strings, GC, crash dumps, swapping, process inspection and terminal software may retain copies; zeroing is best effort. In-flight HTTP requests can finish after automatic lock. Use BitLocker/LUKS as additional protection. Never use this as a substitute for securing the host.
- Known key echoes (literal, common URL escaping and decoded JSON strings) are rejected before new authenticated responses enter the cache. Known configured and legacy keys are best-effort redacted in provider metadata. This is not complete anonymization or detection of arbitrary encodings. Old cached responses or external data may contain sensitive information; do not distribute them. This update does not encrypt the research database, cache or unrelated files.
- The master password is not stored; losing it means losing access to the encrypted file. Removing a key or changing a password does not securely erase old backups or revoke credentials at the provider.
- Git ignore rules cover `data/`, research, rules, encrypted vaults, database files, backups and common credential files. Git ignores do not remove already tracked files or history. Inspect `git status` and `git ls-files` before publishing. Do not commit the vault even though it is encrypted. Never upload your own database, secrets, backups or research to public repositories. Distribute source and documentation only.
- Native secret input is implemented for Windows and Linux; other OSes fail closed. Redirected or piped secret input is rejected. Windows console execution and Linux ARM64 execution must be tested on the corresponding host; cross-compilation alone does not demonstrate runtime compatibility.

## Validation

Run `go test -count=1 -v -tags sqliteintegration ./...`, `go vet ./...`, and `go build -o spiral.exe .` on the production Windows Go toolchain. Unit tests use synthetic keys and temporary vaults; they do not import or disclose real environment credentials. The provider tests use a mock HTTP transport and a SQL fixture, not real API calls. The opt-in `TestVaultPTY` harness is for an interactive terminal test only. See the included release test report for actual execution results and limitations.

## Custom credentials (0.8.0.1)
Custom source keys are bound to the source kind, ID, exact HTTPS endpoint and authentication mode. Register a source, unlock the vault, and use `providers custom key ID`, `cve sources key ID` or `news sources key ID`. No secret is passed as a command argument. Use `unkey ID` to remove a credential before removing its source. Source configuration and cached intelligence remain unencrypted in SQLite; do not store credentials in URLs, identifiers or response bodies. Back up the vault before upgrading: once custom credential names have been stored, older releases cannot read that vault. Never downgrade over it. See `man guide` for supported formats and constraints.
